package unboundconfig

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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

// Resolves a name through the encrypted upstreams, as the DNSCrypt profile does.
func TestSystemDNSCryptResolves(t *testing.T) {
	requireSystemPackages(t)
	for _, anonymized := range []bool{false, true} {
		t.Run(fmt.Sprintf("anonymized=%v", anonymized), func(t *testing.T) {
			directory := t.TempDir()
			config := DefaultDNSCryptConfig()
			config.AnonymizedDNS = anonymized
			config.CacheDir = directory
			path := filepath.Join(directory, "dnscrypt-proxy.toml")
			if err := os.WriteFile(path, RenderDNSCryptConfig(config), 0o644); err != nil {
				t.Fatal(err)
			}
			if output, err := exec.Command("dnscrypt-proxy", "-config", path, "-check").CombinedOutput(); err != nil {
				t.Fatalf("configuration refused: %v: %s", err, output)
			}
			ctx, cancel := context.WithCancel(context.Background())
			command := exec.CommandContext(ctx, "dnscrypt-proxy", "-config", path)
			var output bytes.Buffer
			command.Stdout, command.Stderr = &output, &output
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			stop := sync.OnceFunc(func() { cancel(); _ = command.Wait() })
			defer stop()
			var answer []byte
			for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
				answer, _ = exec.Command("dig", "+short", "+time=3", "+tries=1", "@127.0.0.1", "-p", "5354", "one.one.one.one", "A").Output()
				if strings.Contains(string(answer), "1.1.1.1") {
					requireUnboundForwardsToDNSCrypt(t)
					return
				}
			}
			stop()
			t.Fatalf("no answer through dnscrypt-proxy (%q): %s", answer, output.String())
		})
	}
}

func requireUnboundForwardsToDNSCrypt(t *testing.T) {
	t.Helper()
	forward, err := RenderForward("dnscrypt", "")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "unbound.conf")
	content := fmt.Sprintf("server:\n    interface: 127.0.0.1\n    port: 5355\n    chroot: \"\"\n    username: \"\"\n    directory: %q\n    use-syslog: no\n%s\n%s", directory, RenderFeatures(FeaturesConfig{UpstreamProfile: "dnscrypt"}), forward)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	command := exec.CommandContext(ctx, "unbound", "-d", "-c", path)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = command.Wait() }()
	var answer []byte
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		answer, _ = exec.Command("dig", "+short", "+time=3", "+tries=1", "@127.0.0.1", "-p", "5355", "one.one.one.one", "A").Output()
		if strings.Contains(string(answer), "1.1.1.1") {
			return
		}
	}
	t.Fatalf("Unbound did not answer through dnscrypt-proxy: %q", answer)
}
