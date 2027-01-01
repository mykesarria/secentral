package unboundconfig

import (
	"strings"
	"testing"
)

func TestRenderForwardProfiles(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		want    []string
	}{
		{name: "default", profile: "", want: []string{"forward-tls-upstream: yes", "9.9.9.9@853#dns.quad9.net", "1.1.1.1@853#cloudflare-dns.com"}},
		{name: "cloudflare", profile: "cloudflare", want: []string{"1.1.1.1@853#cloudflare-dns.com"}},
		{name: "legacy-cloudflare", profile: "cf", want: []string{"1.0.0.1@853#cloudflare-dns.com"}},
		{name: "google", profile: "google", want: []string{"8.8.8.8@853#dns.google", "8.8.4.4@853#dns.google"}},
		{name: "opendns", profile: "opendns", want: []string{"208.67.222.222@853#dns.opendns.com"}},
		{name: "adguard", profile: "adguard", want: []string{"94.140.14.14@853#dns.adguard-dns.com"}},
		{name: "dnscrypt", profile: "dnscrypt", want: []string{"forward-addr: 127.0.0.1@5354"}},
		{name: "plain-custom", profile: "custom", want: []string{"forward-tls-upstream: no", "forward-addr: 192.0.2.53"}},
		{name: "tls-custom", profile: "custom", want: []string{"forward-tls-upstream: yes", "forward-addr: 192.0.2.53@853#resolver.example"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			custom := ""
			if test.name == "plain-custom" {
				custom = "192.0.2.53 198.51.100.53"
			}
			if test.name == "tls-custom" {
				custom = "192.0.2.53@853#resolver.example\n2001:db8::53@853#resolver.example"
			}
			output, err := RenderForward(test.profile, custom)
			if err != nil {
				t.Fatalf("RenderForward: %v", err)
			}
			text := string(output)
			for _, expected := range test.want {
				if !strings.Contains(text, expected) {
					t.Fatalf("output missing %q:\n%s", expected, text)
				}
			}
			if strings.Contains(text, "server:") {
				t.Fatalf("forward include must not duplicate a server clause:\n%s", text)
			}
		})
	}
}

func TestRenderFeatures(t *testing.T) {
	cfg := FeaturesConfig{
		DNSSECEnabled:    true,
		DoTLANEnabled:    true,
		TLSCertPath:      "/etc/secentral/tls/server.crt",
		TLSKeyPath:       "/etc/secentral/tls/server.key",
		QNAMEProtections: true,
		PrefetchEnabled:  true,
		ServeExpired:     true,
		CacheMinTTL:      120,
		CacheMaxTTL:      3600,
		HideIdentity:     true,
	}
	output := RenderFeatures(cfg)
	text := string(output)

	expected := []string{
		"tls-port: 853",
		`tls-service-pem: "/etc/secentral/tls/server.crt"`,
		`tls-service-key: "/etc/secentral/tls/server.key"`,
		"val-permissive-mode: no",
		"val-clean-additional: yes",
		"qname-minimisation: yes",
		"prefetch: yes",
		"serve-expired: yes",
		"cache-min-ttl: 120",
		"cache-max-ttl: 3600",
		"hide-identity: yes",
	}

	for _, exp := range expected {
		if !strings.Contains(text, exp) {
			t.Errorf("RenderFeatures output missing %q:\n%s", exp, text)
		}
	}
}

func TestRenderForwardRejectsInvalidCustomValues(t *testing.T) {
	for _, custom := range []string{
		"",
		"resolver.example",
		"192.0.2.53@853",
		"192.0.2.53 198.51.100.53@853#resolver.example",
		"192.0.2.53@443#resolver.example",
	} {
		if _, err := RenderForward("custom", custom); err == nil {
			t.Fatalf("expected %q to be rejected", custom)
		}
	}
}

func TestRenderForwardRejectsUnknownProfile(t *testing.T) {
	if _, err := RenderForward("unknown", ""); err == nil {
		t.Fatal("expected unknown profile to be rejected")
	}
}

// Unbound refuses loopback upstreams unless told otherwise, which would leave
// the DNSCrypt profile without answers.
func TestRenderFeaturesAllowsLoopbackUpstream(t *testing.T) {
	for _, test := range []struct {
		name   string
		config FeaturesConfig
		want   bool
	}{
		{"dnscrypt", FeaturesConfig{UpstreamProfile: "dnscrypt"}, true},
		{"custom IPv4", FeaturesConfig{UpstreamProfile: "custom", UpstreamCustom: "127.0.0.1@5300"}, true},
		{"custom IPv6", FeaturesConfig{UpstreamProfile: "custom", UpstreamCustom: "::1@5300"}, true},
		{"internal domain", FeaturesConfig{DomainForward: "corp.example 127.0.0.1"}, true},
		{"quad9", FeaturesConfig{UpstreamProfile: "quad9"}, false},
		{"unused custom value", FeaturesConfig{UpstreamProfile: "quad9", UpstreamCustom: "127.0.0.1"}, false},
		{"remote custom", FeaturesConfig{UpstreamProfile: "custom", UpstreamCustom: "192.0.2.53"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			output := string(RenderFeatures(test.config))
			if got := strings.Contains(output, "    do-not-query-localhost: no\n"); got != test.want {
				t.Errorf("loopback option present = %v, want %v:\n%s", got, test.want, output)
			}
		})
	}
}
