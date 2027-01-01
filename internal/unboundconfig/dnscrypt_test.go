package unboundconfig

import (
	"strings"
	"testing"
)

func TestRenderDNSCryptConfig(t *testing.T) {
	cfg := DefaultDNSCryptConfig()
	data := string(RenderDNSCryptConfig(cfg))

	if !strings.Contains(data, `listen_addresses = ["127.0.0.1:5354"]`) {
		t.Errorf("expected listen address 127.0.0.1:5354, got:\n%s", data)
	}
	if !strings.Contains(data, "require_dnssec = true") {
		t.Errorf("expected require_dnssec = true, got:\n%s", data)
	}
	if !strings.Contains(data, "quad9-dnscrypt-ip4-filter-pri") {
		t.Errorf("expected quad9 server, got:\n%s", data)
	}
}

func TestRenderDNSCryptConfigAnonymized(t *testing.T) {
	cfg := DefaultDNSCryptConfig()
	cfg.AnonymizedDNS = true
	data := string(RenderDNSCryptConfig(cfg))

	if !strings.Contains(data, "[anonymized_dns]") {
		t.Errorf("expected [anonymized_dns] section, got:\n%s", data)
	}
}
