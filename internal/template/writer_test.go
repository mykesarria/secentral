package template

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteSuricataConfigUsesManagedRulesAndLightweightOutputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "suricata.yaml")
	err := WriteSuricataConfig(SuricataConfig{
		Mode:        "ids",
		Interface:   "enp1s0",
		RulesDir:    "/tmp/secentral-rules",
		LogDir:      "/tmp/secentral-logs",
		HomeNetwork: "192.0.2.0/24,fd00::/64",
		MaxPending:  1024,
	}, path)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	config := string(contents)
	for _, required := range []string{
		"default-rule-path: /tmp/secentral-rules",
		"classification-file: /tmp/secentral-rules/classification.config",
		"reference-config-file: /tmp/secentral-rules/reference.config",
		"flow:\n  memcap: 32mb",
		"exception-policy: auto",
		"reassembly:\n    memcap: 64mb",
		"run-dir: /run/suricata/",
		"unix-command:\n  enabled: yes",
		"filename: /run/suricata/secentral-command.socket",
		"mmap-locked: no",
		"filename: /tmp/secentral-logs/suricata-eve.json",
		"verdict: yes",
		"- flow",
		"- http",
		"- dns",
		"- tls",
		"- ssh",
		"- dhcp",
		"dp: 443, 853",
	} {
		if !strings.Contains(config, required) {
			t.Errorf("generated config is missing %q", required)
		}
	}
	// Match actual YAML output entries, not explanatory comments. The managed
	// configuration intentionally mentions fast.log and stats.log while
	// explaining why those duplicate writers remain disabled.
	for _, duplicatedOutput := range []string{"\n  - fast:", "\n  - stats:"} {
		if strings.Contains(config, duplicatedOutput) {
			t.Errorf("generated config contains duplicate output %q", duplicatedOutput)
		}
	}
}

func TestWriteSuricataConfigIPSIsFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "suricata-ips.yaml")
	err := WriteSuricataConfig(SuricataConfig{
		Mode:        "ips",
		Interface:   "enp1s0",
		RulesDir:    "/tmp/secentral-rules",
		LogDir:      "/tmp/secentral-logs",
		HomeNetwork: "192.0.2.0/24",
		MaxPending:  1024,
	}, path)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	config := string(contents)
	for _, required := range []string{
		"exception-policy: auto",
		"nfq:\n  mode: accept\n  fail-open: no",
		"run-dir: /run/suricata/",
		"unix-command:\n  enabled: yes",
		"filename: /run/suricata/secentral-command.socket",
	} {
		if !strings.Contains(config, required) {
			t.Errorf("generated IPS config is missing %q", required)
		}
	}
	for _, forbidden := range []string{"memcap-policy: bypass", "memcap-policy: ignore", "fail-open: yes"} {
		if strings.Contains(config, forbidden) {
			t.Errorf("generated IPS config contains fail-open setting %q", forbidden)
		}
	}
}
