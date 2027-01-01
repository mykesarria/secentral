package requestmeta

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

func TestForwardedHeadersRequireTrustedPeer(t *testing.T) {
	t.Setenv("SECENTRAL_TRUST_PROXY", "true")
	t.Setenv("SECENTRAL_TRUSTED_PROXY_CIDRS", "127.0.0.0/8")

	untrusted := httptest.NewRequest("GET", "http://firewall.test/", nil)
	untrusted.RemoteAddr = "192.0.2.15:1234"
	untrusted.Header.Set("X-Forwarded-Proto", "https")
	untrusted.Header.Set("X-Forwarded-For", "198.51.100.20")
	if TrustProxy(untrusted) || Secure(untrusted) {
		t.Fatal("forwarded headers from an untrusted peer must be ignored")
	}
	if got := ClientIP(untrusted); got != "192.0.2.15" {
		t.Fatalf("client IP = %q, want direct peer", got)
	}

	trusted := httptest.NewRequest("GET", "http://firewall.test/", nil)
	trusted.RemoteAddr = "127.0.0.1:1234"
	trusted.Header.Set("X-Forwarded-Proto", "https")
	trusted.Header.Set("X-Forwarded-For", "198.51.100.20, 127.0.0.1")
	if !TrustProxy(trusted) || !Secure(trusted) {
		t.Fatal("forwarded HTTPS from a trusted proxy should be accepted")
	}
	if got := ClientIP(trusted); got != "198.51.100.20" {
		t.Fatalf("client IP = %q, want forwarded address", got)
	}
}

func TestTLSDoesNotRequireProxyTrust(t *testing.T) {
	t.Setenv("SECENTRAL_TRUST_PROXY", "false")
	r := httptest.NewRequest("GET", "https://firewall.test/", nil)
	r.TLS = &tls.ConnectionState{}
	if !Secure(r) {
		t.Fatal("direct TLS request must be secure")
	}
}

func TestInvalidForwardedIPFallsBackToPeer(t *testing.T) {
	t.Setenv("SECENTRAL_TRUST_PROXY", "true")
	t.Setenv("SECENTRAL_TRUSTED_PROXY_CIDRS", "127.0.0.0/8")
	r := httptest.NewRequest("GET", "http://firewall.test/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := ClientIP(r); got != "127.0.0.1" {
		t.Fatalf("client IP = %q, want peer fallback", got)
	}
}

func TestForwardedChainCannotSpoofClientIPBeforeRealPeer(t *testing.T) {
	t.Setenv("SECENTRAL_TRUST_PROXY", "true")
	t.Setenv("SECENTRAL_TRUSTED_PROXY_CIDRS", "127.0.0.0/8,10.0.0.0/8")
	r := httptest.NewRequest("GET", "http://firewall.test/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	// A caller supplied 203.0.113.99 before reaching trusted proxy 10.0.0.2.
	// The proxy appended the actual caller 198.51.100.44 and itself. The
	// application must resolve the right-most untrusted boundary, not the
	// attacker-controlled first value.
	r.Header.Set("X-Forwarded-For", "203.0.113.99, 198.51.100.44, 10.0.0.2")
	if got := ClientIP(r); got != "198.51.100.44" {
		t.Fatalf("client IP = %q, want right-most untrusted boundary", got)
	}
}
