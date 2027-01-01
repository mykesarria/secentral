package unboundconfig

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Checks the generated files with the distribution's own programs. Run with
// scripts/test-system-packages.sh. dnscrypt-proxy downloads its server list.
func requireSystemPackages(t *testing.T) {
	t.Helper()
	if os.Getenv("SECENTRAL_TEST_SYSTEM_PACKAGES") != "1" {
		t.Skip("set SECENTRAL_TEST_SYSTEM_PACKAGES=1 in a disposable container")
	}
}

func TestSystemUnboundAcceptsGeneratedConfig(t *testing.T) {
	requireSystemPackages(t)
	for profile := range profiles {
		forward, err := RenderForward(profile, "")
		if err != nil {
			t.Fatal(err)
		}
		directory := t.TempDir()
		path := filepath.Join(directory, "unbound.conf")
		content := fmt.Sprintf("server:\n    chroot: \"\"\n    directory: %q\n%s\n%s", directory, RenderFeatures(FeaturesConfig{}), forward)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command("unbound-checkconf", path).CombinedOutput(); err != nil {
			t.Errorf("profile %s: %v: %s", profile, err, output)
		}
	}
}

func TestSystemDNSCryptAcceptsGeneratedConfig(t *testing.T) {
	requireSystemPackages(t)
	for _, anonymized := range []bool{false, true} {
		config := DefaultDNSCryptConfig()
		config.AnonymizedDNS = anonymized
		path := filepath.Join(t.TempDir(), "dnscrypt-proxy.toml")
		if err := os.WriteFile(path, RenderDNSCryptConfig(config), 0o644); err != nil {
			t.Fatal(err)
		}
		output, err := exec.Command("dnscrypt-proxy", "-config", path, "-check").CombinedOutput()
		if err != nil || strings.Contains(string(output), "[FATAL]") {
			t.Errorf("anonymized=%v: %v: %s", anonymized, err, output)
		}
	}
}
