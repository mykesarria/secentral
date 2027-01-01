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

// Without signed server lists, dnscrypt-proxy knows none of the names in
// server_names and stops with "No servers configured".
func TestRenderDNSCryptConfigDeclaresSignedSources(t *testing.T) {
	data := string(RenderDNSCryptConfig(DefaultDNSCryptConfig()))
	for _, expected := range []string{
		"[sources.'public-resolvers']",
		"/v3/public-resolvers.md'",
		`cache_file = "/var/cache/dnscrypt-proxy/public-resolvers.md"`,
		"minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'",
	} {
		if !strings.Contains(data, expected) {
			t.Errorf("generated configuration lacks %s", expected)
		}
	}
	if strings.Contains(data, "[sources.'relays']") {
		t.Error("relay list is only needed for anonymized DNS")
	}
	config := DefaultDNSCryptConfig()
	config.AnonymizedDNS = true
	if data = string(RenderDNSCryptConfig(config)); !strings.Contains(data, "[sources.'relays']") {
		t.Error("anonymized DNS lacks the relay list")
	}
}
