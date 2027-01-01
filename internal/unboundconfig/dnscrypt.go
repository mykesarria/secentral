package unboundconfig

import (
	"bytes"
	"fmt"
	"strings"
)

// DNSCryptConfig contains settings for the dnscrypt-proxy daemon.
type DNSCryptConfig struct {
	ListenAddr        string   // Default: 127.0.0.1:5354
	ServerNames       []string // Default: quad9-dnscrypt-ip4-filter-pri, cloudflare, adguard-dns
	RequireDNSSEC     bool     // Default: true
	RequireNoLog      bool     // Default: true
	RequireNoFilter   bool     // Default: false
	AnonymizedDNS     bool     // Default: false
	FallbackResolvers []string // Default: 9.9.9.9:53, 1.1.1.1:53
}

// DefaultDNSCryptConfig returns standard hardened defaults for SECENTRAL.
func DefaultDNSCryptConfig() DNSCryptConfig {
	return DNSCryptConfig{
		ListenAddr: "127.0.0.1:5354",
		ServerNames: []string{
			"quad9-dnscrypt-ip4-filter-pri",
			"cloudflare",
			"adguard-dns",
		},
		RequireDNSSEC:     true,
		RequireNoLog:      true,
		RequireNoFilter:   false,
		AnonymizedDNS:     false,
		FallbackResolvers: []string{"9.9.9.9:53", "1.1.1.1:53"},
	}
}

// RenderDNSCryptConfig generates a valid TOML configuration for dnscrypt-proxy v2.
func RenderDNSCryptConfig(cfg DNSCryptConfig) []byte {
	listen := strings.TrimSpace(cfg.ListenAddr)
	if listen == "" {
		listen = "127.0.0.1:5354"
	}

	var buf bytes.Buffer
	buf.WriteString("# SECENTRAL Managed dnscrypt-proxy configuration\n")
	fmt.Fprintf(&buf, "listen_addresses = [%q]\n", listen)
	buf.WriteString("max_clients = 250\n")
	buf.WriteString("ipv4_servers = true\n")
	buf.WriteString("ipv6_servers = false\n")
	buf.WriteString("dnscrypt_servers = true\n")
	buf.WriteString("doh_servers = true\n")
	fmt.Fprintf(&buf, "require_dnssec = %t\n", cfg.RequireDNSSEC)
	fmt.Fprintf(&buf, "require_nolog = %t\n", cfg.RequireNoLog)
	fmt.Fprintf(&buf, "require_nofilter = %t\n", cfg.RequireNoFilter)

	if len(cfg.ServerNames) > 0 {
		quoted := make([]string, len(cfg.ServerNames))
		for i, s := range cfg.ServerNames {
			quoted[i] = fmt.Sprintf("%q", s)
		}
		fmt.Fprintf(&buf, "server_names = [%s]\n", strings.Join(quoted, ", "))
	} else {
		buf.WriteString("server_names = ['quad9-dnscrypt-ip4-filter-pri', 'cloudflare', 'adguard-dns']\n")
	}

	buf.WriteString("fallback_resolvers = ['9.9.9.9:53', '1.1.1.1:53']\n")
	buf.WriteString("ignore_system_dns = true\n")
	buf.WriteString("netprobe_timeout = 60\n")
	buf.WriteString("netprobe_address = '9.9.9.9:53'\n")
	buf.WriteString("offline_mode = false\n")

	if cfg.AnonymizedDNS {
		buf.WriteString("\n[anonymized_dns]\n")
		buf.WriteString("routes = [\n")
		buf.WriteString("    { server_name='*', via=['anon-cs-pt', 'anon-cs-es', 'anon-cs-fr'] }\n")
		buf.WriteString("]\n")
	}

	return buf.Bytes()
}
