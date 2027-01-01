package suricata

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

// These tests run the distribution's Suricata as root with the configuration
// SECENTRAL generates. They capture on loopback and, in IPS mode, queue ICMP to
// NFQUEUE, so run them only in a disposable container:
// scripts/test-system-packages.sh
func startSystemSuricata(t *testing.T, mode, rules string) Paths {
	t.Helper()
	if os.Getenv("SECENTRAL_TEST_SYSTEM_PACKAGES") != "1" {
		t.Skip("set SECENTRAL_TEST_SYSTEM_PACKAGES=1 in a disposable container")
	}
	directory := t.TempDir()
	paths := Paths{
		ConfigFile:    filepath.Join(directory, "suricata.yaml"),
		RulesDir:      filepath.Join(directory, "rules"),
		LogDir:        filepath.Join(directory, "log"),
		EVEFile:       filepath.Join(directory, "log", "suricata-eve.json"),
		Environment:   filepath.Join(directory, "suricata.env"),
		ServiceDropIn: filepath.Join(directory, "secentral.conf"),
	}
	config := model.SuricataConfig{
		Mode: mode, Profile: "balanced", Interface: "lo",
		HomeNetworks: []string{"127.0.0.0/8"}, MaxPending: 1024,
	}
	if err := WriteConfig(config, paths); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.RulesDir, "suricata.rules"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := TestConfig(ctx, paths.ConfigFile); err != nil {
		t.Fatal(err)
	}

	// Start the engine with the exact command line given to systemd.
	dropIn, err := os.ReadFile(paths.ServiceDropIn)
	if err != nil {
		t.Fatal(err)
	}
	var commandLine []string
	for _, line := range strings.Split(string(dropIn), "\n") {
		if value, found := strings.CutPrefix(line, "ExecStart=/"); found {
			commandLine = strings.Fields("/" + value)
		}
	}
	if len(commandLine) == 0 {
		t.Fatal("managed service has no ExecStart")
	}
	if err := os.MkdirAll("/run/suricata", 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove("/run/suricata.pid")
	command := exec.CommandContext(ctx, commandLine[0], commandLine[1:]...)
	command.Cancel = func() error { return command.Process.Signal(os.Interrupt) }
	command.WaitDelay = 20 * time.Second
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = command.Wait()
		if t.Failed() {
			log, _ := os.ReadFile(filepath.Join(paths.LogDir, "suricata.log"))
			t.Logf("suricata output:\n%s\n%s", output.String(), log)
		}
	})

	var ready error
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if ready = CheckReadiness(ctx, mode, []string{"lo"}); ready == nil {
			return paths
		}
	}
	t.Fatalf("Suricata did not become ready: %v", ready)
	return paths
}

func waitForSystemAlert(t *testing.T, paths Paths, signature int64) model.SuricataAlert {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		alerts, err := ReadAlerts(paths.EVEFile, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, alert := range alerts {
			if alert.SignatureID == signature {
				return alert
			}
		}
	}
	t.Fatalf("signature %d produced no alert", signature)
	return model.SuricataAlert{}
}

func TestSystemSuricataIDS(t *testing.T) {
	paths := startSystemSuricata(t, "ids",
		"alert icmp any any -> any any (msg:\"SECENTRAL TEST ping\"; itype:8; classtype:misc-activity; sid:9999001; rev:1;)\n")
	ctx := context.Background()
	if installed, version, nfq := Capabilities(); !installed || !nfq || !strings.Contains(version, ".") {
		t.Fatalf("capabilities = %v, %q, nfq %v", installed, version, nfq)
	}
	if output, err := exec.Command("ping", "-c", "2", "127.0.0.1").CombinedOutput(); err != nil {
		t.Fatalf("ping: %v: %s", err, output)
	}
	if alert := waitForSystemAlert(t, paths, 9999001); alert.Action != "allowed" {
		t.Fatalf("IDS alert action = %q", alert.Action)
	}
	if err := ReloadRules(ctx); err != nil {
		t.Fatalf("reload rules: %v", err)
	}
	if err := ReopenLogFiles(ctx); err != nil {
		t.Fatalf("reopen logs: %v", err)
	}
	var stats model.SuricataCaptureRuntime
	for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline) && stats.EngineAlerts == 0; time.Sleep(time.Second) {
		var err error
		if stats, err = ReadCaptureStats(paths.EVEFile, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if !stats.Fresh || stats.KernelPackets == 0 || stats.DecoderPackets == 0 || stats.EngineAlerts == 0 {
		t.Fatalf("incomplete capture statistics: %+v", stats)
	}
}

func TestSystemSuricataIPS(t *testing.T) {
	paths := startSystemSuricata(t, "ips",
		"drop icmp any any -> any any (msg:\"SECENTRAL TEST blocked ping\"; itype:8; classtype:misc-activity; sid:9999002; rev:1;)\n")
	table := exec.Command("nft", "-f", "-")
	table.Stdin = strings.NewReader(`table inet secentral_test {
	chain output {
		type filter hook output priority 0; policy accept;
		meta l4proto icmp queue num 0
	}
}
`)
	if output, err := table.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, output)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "secentral_test").Run() })
	if output, err := exec.Command("ping", "-c", "2", "-W", "1", "127.0.0.1").CombinedOutput(); err == nil {
		t.Fatalf("Suricata did not drop the packet: %s", output)
	}
	if alert := waitForSystemAlert(t, paths, 9999002); alert.Action != "blocked" {
		t.Fatalf("IPS alert action = %q", alert.Action)
	}
}
