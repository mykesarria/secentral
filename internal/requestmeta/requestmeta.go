// Package requestmeta centralizes the small amount of reverse-proxy metadata
// that SECENTRAL is willing to trust. Forwarded headers are ignored unless the
// feature is explicitly enabled and the direct TCP peer belongs to an allowed
// proxy network.
package requestmeta

import (
	"net"
	"net/http"
	"os"
	"strings"
)

const defaultTrustedProxyCIDRs = "127.0.0.0/8,::1/128"

// TrustProxy reports whether proxy headers are enabled and the request's direct
// peer is an explicitly trusted proxy. SECENTRAL_TRUSTED_PROXY_CIDRS accepts a
// comma-separated CIDR list and defaults to loopback only.
func TrustProxy(r *http.Request) bool {
	if r == nil || !envTruthy("SECENTRAL_TRUST_PROXY") {
		return false
	}
	peer := directPeerIP(r.RemoteAddr)
	if peer == nil {
		return false
	}
	return trustedProxyIP(peer)
}

// Secure reports whether the original client connection is HTTPS. Forwarded
// protocol is considered only for trusted proxy peers.
func Secure(r *http.Request) bool {
	if r != nil && r.TLS != nil {
		return true
	}
	return TrustProxy(r) && strings.EqualFold(firstHeaderValue(r.Header.Get("X-Forwarded-Proto")), "https")
}

// ClientIP returns the original client address when a trusted proxy supplied a
// valid forwarding header, otherwise the direct peer address.
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if TrustProxy(r) {
		// Walk X-Forwarded-For from the proxy-facing side toward the client.
		// Trusted proxies are skipped; the first untrusted address is the client
		// boundary. This prevents a caller from prepending an arbitrary spoofed IP
		// when a correctly configured proxy appends the real peer address.
		forwarded := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		for i := len(forwarded) - 1; i >= 0; i-- {
			ip := net.ParseIP(strings.TrimSpace(forwarded[i]))
			if ip == nil {
				continue
			}
			if trustedProxyIP(ip) {
				continue
			}
			return ip.String()
		}
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
			return ip.String()
		}
	}
	if ip := directPeerIP(r.RemoteAddr); ip != nil {
		return ip.String()
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func trustedProxyIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	configured := strings.TrimSpace(os.Getenv("SECENTRAL_TRUSTED_PROXY_CIDRS"))
	if configured == "" {
		configured = defaultTrustedProxyCIDRs
	}
	for _, raw := range strings.Split(configured, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		_, network, err := net.ParseCIDR(raw)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func envTruthy(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func firstHeaderValue(value string) string {
	return strings.TrimSpace(strings.Split(value, ",")[0])
}

func directPeerIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}
