// Package unboundconfig renders the small Unbound configuration fragments
// managed by SECENTRAL. Keeping rendering separate from file I/O makes the
// accepted profiles and custom resolver validation testable without root.
package unboundconfig

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var profiles = map[string][]string{
	"quad9-cf": {
		"9.9.9.9@853#dns.quad9.net",
		"149.112.112.112@853#dns.quad9.net",
		"2620:fe::fe@853#dns.quad9.net",
		"2620:fe::9@853#dns.quad9.net",
		"1.1.1.1@853#cloudflare-dns.com",
		"1.0.0.1@853#cloudflare-dns.com",
		"2606:4700:4700::1111@853#cloudflare-dns.com",
		"2606:4700:4700::1001@853#cloudflare-dns.com",
	},
	"quad9": {
		"9.9.9.9@853#dns.quad9.net",
		"149.112.112.112@853#dns.quad9.net",
		"2620:fe::fe@853#dns.quad9.net",
		"2620:fe::9@853#dns.quad9.net",
	},
	"cloudflare": {
		"1.1.1.1@853#cloudflare-dns.com",
		"1.0.0.1@853#cloudflare-dns.com",
		"2606:4700:4700::1111@853#cloudflare-dns.com",
		"2606:4700:4700::1001@853#cloudflare-dns.com",
	},
	"google": {
		"8.8.8.8@853#dns.google",
		"8.8.4.4@853#dns.google",
		"2001:4860:4860::8888@853#dns.google",
		"2001:4860:4860::8844@853#dns.google",
	},
	"opendns": {
		"208.67.222.222@853#dns.opendns.com",
		"208.67.220.220@853#dns.opendns.com",
		"2620:119:35::35@853#dns.opendns.com",
		"2620:119:53::53@853#dns.opendns.com",
	},
	"adguard": {
		"94.140.14.14@853#dns.adguard-dns.com",
		"94.140.15.15@853#dns.adguard-dns.com",
		"2a10:50c0::ad1:ff@853#dns.adguard-dns.com",
		"2a10:50c0::ad2:ff@853#dns.adguard-dns.com",
	},
	"dnscrypt": {
		"127.0.0.1@5354",
	},
}

// FeaturesConfig describes runtime orchestrator options for Unbound.
type FeaturesConfig struct {
	DNSSECEnabled    bool
	DoTLANEnabled    bool
	TLSCertPath      string
	TLSKeyPath       string
	QNAMEProtections bool
	PrefetchEnabled  bool
	ServeExpired     bool
	CacheMinTTL      int
	CacheMaxTTL      int
	HideIdentity     bool
	LocalDomain      string
	DomainForward    string
	UpstreamProfile  string
	UpstreamCustom   string
}

// forwardsToLoopback reports whether any upstream is on this machine, such as
// the dnscrypt-proxy of the dnscrypt profile.
func (cfg FeaturesConfig) forwardsToLoopback(entries []domainForwardEntry) bool {
	profile := strings.ToLower(strings.TrimSpace(cfg.UpstreamProfile))
	addresses := slices.Clone(profiles[profile])
	if profile == "custom" {
		addresses = strings.Fields(cfg.UpstreamCustom)
	}
	for _, entry := range entries {
		addresses = append(addresses, entry.Servers...)
	}
	return slices.ContainsFunc(addresses, func(address string) bool {
		host, _, _ := strings.Cut(address, "@")
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.IsLoopback()
	})
}

type domainForwardEntry struct {
	Domain  string
	Servers []string
}

func parseDomainForwardEntries(raw string) []domainForwardEntry {
	lines := strings.Split(raw, "\n")
	var entries []domainForwardEntry
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Handle formats: "empresa.local 10.0.0.53", "empresa.local@10.0.0.53", "empresa.local: 10.0.0.53"
		var domain string
		var serverPart string
		if strings.Contains(line, "@") {
			parts := strings.SplitN(line, "@", 2)
			domain = strings.TrimSpace(parts[0])
			serverPart = strings.TrimSpace(parts[1])
		} else if strings.Contains(line, ":") && !strings.Contains(line, "::") {
			parts := strings.SplitN(line, ":", 2)
			domain = strings.TrimSpace(parts[0])
			serverPart = strings.TrimSpace(parts[1])
		} else {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				domain = fields[0]
				serverPart = strings.Join(fields[1:], " ")
			}
		}
		domain = strings.Trim(domain, ".")
		if domain == "" || serverPart == "" {
			continue
		}
		servers := strings.Fields(strings.ReplaceAll(serverPart, ",", " "))
		if len(servers) > 0 {
			entries = append(entries, domainForwardEntry{
				Domain:  domain,
				Servers: servers,
			})
		}
	}
	return entries
}

// RenderFeatures returns the server: and optional forward-zone: clauses for Unbound orchestration.
func RenderFeatures(cfg FeaturesConfig) []byte {
	var buf bytes.Buffer
	buf.WriteString("# SECENTRAL Unbound Orchestration Features\n")
	buf.WriteString("server:\n")

	if cfg.DoTLANEnabled && cfg.TLSCertPath != "" && cfg.TLSKeyPath != "" {
		buf.WriteString("    # DNS-over-TLS downstream listener for LAN clients\n")
		buf.WriteString("    tls-port: 853\n")
		fmt.Fprintf(&buf, "    tls-service-pem: %q\n", cfg.TLSCertPath)
		fmt.Fprintf(&buf, "    tls-service-key: %q\n", cfg.TLSKeyPath)
	}

	if cfg.DNSSECEnabled {
		buf.WriteString("    # DNSSEC validation (strict)\n")
		buf.WriteString("    val-permissive-mode: no\n")
		buf.WriteString("    val-clean-additional: yes\n")
		buf.WriteString("    harden-dnssec-stripped: yes\n")
	} else {
		buf.WriteString("    # DNSSEC permissive mode\n")
		buf.WriteString("    val-permissive-mode: yes\n")
		buf.WriteString("    val-clean-additional: no\n")
		buf.WriteString("    harden-dnssec-stripped: no\n")
	}

	if cfg.QNAMEProtections {
		buf.WriteString("    # Privacy: QNAME minimisation\n")
		buf.WriteString("    qname-minimisation: yes\n")
		buf.WriteString("    qname-minimisation-strict: no\n")
	}

	if cfg.PrefetchEnabled {
		buf.WriteString("    # Cache prefetch tuning\n")
		buf.WriteString("    prefetch: yes\n")
		buf.WriteString("    prefetch-key: yes\n")
	} else {
		buf.WriteString("    prefetch: no\n")
		buf.WriteString("    prefetch-key: no\n")
	}

	if cfg.ServeExpired {
		buf.WriteString("    # High availability: serve expired cache records when upstreams fail\n")
		buf.WriteString("    serve-expired: yes\n")
		buf.WriteString("    serve-expired-ttl: 86400\n")
	} else {
		buf.WriteString("    serve-expired: no\n")
	}

	minTTL := cfg.CacheMinTTL
	if minTTL <= 0 {
		minTTL = 60
	}
	maxTTL := cfg.CacheMaxTTL
	if maxTTL <= 0 || maxTTL < minTTL {
		maxTTL = 86400
	}
	fmt.Fprintf(&buf, "    cache-min-ttl: %d\n", minTTL)
	fmt.Fprintf(&buf, "    cache-max-ttl: %d\n", maxTTL)

	if cfg.HideIdentity {
		buf.WriteString("    hide-identity: yes\n")
		buf.WriteString("    hide-version: yes\n")
	}

	// Local and Private Domains
	privateDomains := make(map[string]struct{})
	if strings.TrimSpace(cfg.LocalDomain) != "" {
		for _, d := range strings.Fields(strings.ReplaceAll(cfg.LocalDomain, ",", " ")) {
			d = strings.Trim(strings.TrimSpace(d), ".")
			if d != "" {
				privateDomains[d] = struct{}{}
			}
		}
	}

	forwardEntries := parseDomainForwardEntries(cfg.DomainForward)
	for _, entry := range forwardEntries {
		privateDomains[entry.Domain] = struct{}{}
	}

	if cfg.forwardsToLoopback(forwardEntries) {
		buf.WriteString("    # An upstream runs on this machine; Unbound refuses loopback by default\n")
		buf.WriteString("    do-not-query-localhost: no\n")
	}

	if len(privateDomains) > 0 {
		buf.WriteString("    # Local & Private Domain Protections (RFC 1918 / Active Directory)\n")
		for d := range privateDomains {
			fmt.Fprintf(&buf, "    private-domain: %q\n", d)
			fmt.Fprintf(&buf, "    domain-insecure: %q\n", d)
		}
	}

	// Internal forward zones
	if len(forwardEntries) > 0 {
		buf.WriteString("\n# Internal Domain Specific Upstreams\n")
		for _, entry := range forwardEntries {
			fmt.Fprintf(&buf, "forward-zone:\n")
			fmt.Fprintf(&buf, "    name: %q\n", entry.Domain+".")
			for _, s := range entry.Servers {
				fmt.Fprintf(&buf, "    forward-addr: %s\n", s)
			}
		}
	}

	return buf.Bytes()
}

// RenderForward returns a complete include-toplevel fragment containing one
// forward-zone. profile accepts quad9-cf, quad9, cloudflare (and legacy cf), or
// custom. Custom addresses may be separated by any whitespace.
func RenderForward(profile, custom string) ([]byte, error) {
	profile = strings.ToLower(strings.TrimSpace(profile))
	if profile == "" {
		profile = "quad9-cf"
	}
	if profile == "cf" { // compatibility with the early dashboard value
		profile = "cloudflare"
	}

	var addresses []string
	if profile == "custom" {
		addresses = strings.Fields(custom)
		if len(addresses) == 0 {
			return nil, fmt.Errorf("custom DNS profile requires at least one forward address")
		}
	} else {
		var found bool
		addresses, found = profiles[profile]
		if !found {
			return nil, fmt.Errorf("unsupported DNS upstream profile %q", profile)
		}
	}

	tlsMode := false
	plainMode := false
	for _, address := range addresses {
		usesTLS, err := validateForwardAddress(address)
		if err != nil {
			return nil, err
		}
		if usesTLS {
			tlsMode = true
		} else {
			plainMode = true
		}
	}
	if tlsMode && plainMode {
		return nil, fmt.Errorf("custom DNS profile cannot mix TLS and plain forward addresses")
	}

	var output bytes.Buffer
	fmt.Fprintf(&output, "# SECENTRAL managed upstream profile: %s\n", profile)
	output.WriteString("forward-zone:\n")
	output.WriteString("    name: \".\"\n")
	if tlsMode {
		output.WriteString("    forward-tls-upstream: yes\n")
	} else {
		output.WriteString("    forward-tls-upstream: no\n")
	}
	for _, address := range addresses {
		fmt.Fprintf(&output, "    forward-addr: %s\n", address)
	}
	return output.Bytes(), nil
}

// validateForwardAddress validates the subset of Unbound forward-addr syntax
// SECENTRAL accepts: IP, IP@port, or IP@port#TLS-auth-name.
func validateForwardAddress(value string) (usesTLS bool, err error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n\t \"") {
		return false, fmt.Errorf("invalid DNS forward address %q", value)
	}

	hostPort := value
	authName := ""
	if index := strings.IndexByte(value, '#'); index >= 0 {
		hostPort = value[:index]
		authName = value[index+1:]
		if authName == "" || strings.ContainsAny(authName, "#/@:") {
			return false, fmt.Errorf("invalid DNS-over-TLS authentication name in %q", value)
		}
		usesTLS = true
	}

	host := hostPort
	port := ""
	if index := strings.LastIndexByte(hostPort, '@'); index >= 0 {
		host = hostPort[:index]
		port = hostPort[index+1:]
		if port == "" {
			return false, fmt.Errorf("missing port in DNS forward address %q", value)
		}
		parsed, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || parsed == 0 {
			return false, fmt.Errorf("invalid port in DNS forward address %q", value)
		}
	}
	if net.ParseIP(host) == nil {
		return false, fmt.Errorf("forward address must use a literal IP: %q", value)
	}
	if usesTLS && port == "" {
		return false, fmt.Errorf("DNS-over-TLS forward address requires an explicit port: %q", value)
	}
	if usesTLS && port != "853" {
		return false, fmt.Errorf("DNS-over-TLS forward address must use port 853: %q", value)
	}
	if !usesTLS && port == "853" {
		return false, fmt.Errorf("port 853 requires a TLS authentication name: %q", value)
	}
	return usesTLS, nil
}
