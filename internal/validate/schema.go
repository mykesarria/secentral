// Package validate provides strict JSON schema validation for all
// API payloads entering the Manager. No payload reaches business logic
// or the IPC layer without passing these checks.
//
// Design principle: validate *intent*, not raw shell strings.
// A rule payload says "block IP 1.2.3.4" — we validate that it's a
// valid IP, not an injection vector like "1.2.3.4; rm -rf /".
package validate

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ── Errors ────────────────────────────────────────────────────

// ValidationError carries a map of field → error message.
type ValidationError struct {
	Fields map[string]string
}

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Fields))
	for k, v := range e.Fields {
		parts = append(parts, fmt.Sprintf("%s: %s", k, v))
	}
	return "validation failed: " + strings.Join(parts, "; ")
}

func newVE() *ValidationError                    { return &ValidationError{Fields: make(map[string]string)} }
func (e *ValidationError) add(field, msg string) { e.Fields[field] = msg }
func (e *ValidationError) any() bool             { return len(e.Fields) > 0 }

// ── Firewall rule ─────────────────────────────────────────────

var (
	validChains    = map[string]bool{"input": true, "forward": true, "output": true}
	validActions   = map[string]bool{"pass": true, "drop": true, "reject": true}
	validProtocols = map[string]bool{"tcp": true, "udp": true, "tcp/udp": true, "icmp": true, "any": true}
	validFamilies  = map[string]bool{"any": true, "ipv4": true, "ipv6": true}
	portRangeRe    = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$`)
	// Names are presentation metadata, but they still receive an allow-list.
	// Unicode letters and the punctuation used by SECENTRAL's own seeded rules
	// (for example "Anti-Lockout: SSH" and "Diagnóstico") must remain valid.
	safeNameRe = regexp.MustCompile(`^[\p{L}\p{M}\p{N} _.:/()+-]+$`)
)

type FirewallRuleInput struct {
	Priority    *int   `json:"priority,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Chain       string `json:"chain"`
	Family      string `json:"family"`
	Protocol    string `json:"protocol"`
	SrcAddr     string `json:"src_addr"`
	DstAddr     string `json:"dst_addr"`
	SrcPort     string `json:"src_port"`
	DstPort     string `json:"dst_port"`
	Action      string `json:"action"`
	Enabled     *bool  `json:"enabled"`
}

func FirewallRule(in FirewallRuleInput) error {
	ve := newVE()

	if in.Priority != nil && (*in.Priority < -10000 || *in.Priority > 10000) {
		ve.add("priority", "must be between -10000 and 10000")
	}

	// Name
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		ve.add("name", "required")
	} else if utf8.RuneCountInString(in.Name) > 80 {
		ve.add("name", "max 80 characters")
	} else if !safeNameRe.MatchString(in.Name) {
		ve.add("name", "only letters, digits, spaces and common punctuation allowed")
	}

	// Chain
	if !validChains[strings.ToLower(in.Chain)] {
		ve.add("chain", "must be input, forward or output")
	}

	// Address family. Empty remains compatible with older API clients and means
	// dual stack; the stored representation is normalized to "any".
	family := strings.ToLower(strings.TrimSpace(in.Family))
	if family == "" {
		family = "any"
	}
	if !validFamilies[family] {
		ve.add("family", "must be any, ipv4 or ipv6")
	}

	// Protocol
	if !validProtocols[strings.ToLower(in.Protocol)] {
		ve.add("protocol", "must be tcp, udp, tcp/udp, icmp or any")
	}

	// Action
	if !validActions[strings.ToLower(in.Action)] {
		ve.add("action", "must be pass, drop or reject")
	}

	var srcFamily, dstFamily string

	// Source address
	if in.SrcAddr != "" && in.SrcAddr != "any" {
		var err error
		srcFamily, err = validateAddr(in.SrcAddr)
		if err != nil {
			ve.add("src_addr", err.Error())
		}
	}

	// Destination address
	if in.DstAddr != "" && in.DstAddr != "any" {
		var err error
		dstFamily, err = validateAddr(in.DstAddr)
		if err != nil {
			ve.add("dst_addr", err.Error())
		}
	}
	if srcFamily != "" && dstFamily != "" && srcFamily != dstFamily {
		ve.add("dst_addr", "source and destination must use the same address family")
	}
	for field, addrFamily := range map[string]string{
		"src_addr": srcFamily,
		"dst_addr": dstFamily,
	} {
		if addrFamily != "" && family != "any" && family != addrFamily {
			ve.add(field, fmt.Sprintf("address does not match selected family %s", family))
		}
	}

	// Ports (only valid for TCP/UDP)
	proto := strings.ToLower(in.Protocol)
	if in.SrcPort != "" && in.SrcPort != "any" {
		if proto == "icmp" || proto == "any" {
			ve.add("src_port", "ports only apply to TCP or UDP")
		} else if err := validatePort(in.SrcPort); err != nil {
			ve.add("src_port", err.Error())
		}
	}
	if in.DstPort != "" && in.DstPort != "any" {
		if proto == "icmp" || proto == "any" {
			ve.add("dst_port", "ports only apply to TCP or UDP")
		} else if err := validatePort(in.DstPort); err != nil {
			ve.add("dst_port", err.Error())
		}
	}

	if ve.any() {
		return ve
	}
	return nil
}

// ── NAT rule ─────────────────────────────────────────────────

type NATRuleInput struct {
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Interface string `json:"interface"`
	ExtPort   string `json:"ext_port"`
	IntIP     string `json:"int_ip"`
	IntPort   string `json:"int_port"`
	Enabled   *bool  `json:"enabled"`
}

var ifaceRe = regexp.MustCompile(`^[a-z][a-z0-9\.\-_]{0,14}$`)

func NATRule(in NATRuleInput) error {
	ve := newVE()

	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		ve.add("name", "required")
	} else if !safeNameRe.MatchString(in.Name) {
		ve.add("name", "invalid characters")
	}

	if !map[string]bool{"tcp": true, "udp": true}[strings.ToLower(in.Protocol)] {
		ve.add("protocol", "must be tcp or udp")
	}

	if !ifaceRe.MatchString(in.Interface) {
		ve.add("interface", "invalid interface name")
	}

	if err := validateSinglePort(in.ExtPort); err != nil {
		ve.add("ext_port", err.Error())
	}

	// NAT66 is intentionally outside this readiness patch. Port forwarding
	// remains IPv4-only until its semantics and UI are designed explicitly.
	if ip, err := netip.ParseAddr(in.IntIP); err != nil || !ip.Is4() {
		ve.add("int_ip", "must be a valid IPv4 address (no CIDR)")
	}

	if err := validateSinglePort(in.IntPort); err != nil {
		ve.add("int_port", err.Error())
	}

	if ve.any() {
		return ve
	}
	return nil
}

// ── Login ─────────────────────────────────────────────────────

type LoginInput struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func Login(in LoginInput) error {
	ve := newVE()
	in.Username = strings.TrimSpace(in.Username)
	if in.Username == "" {
		ve.add("username", "required")
	} else if len(in.Username) > 64 {
		ve.add("username", "max 64 characters")
	}
	if in.Password == "" {
		ve.add("password", "required")
	} else if len([]byte(in.Password)) > 72 {
		// bcrypt rejects inputs longer than 72 bytes. Reject explicitly so a
		// password accepted by validation can always be verified later.
		ve.add("password", "max 72 bytes")
	}
	if ve.any() {
		return ve
	}
	return nil
}

// ── Helpers ───────────────────────────────────────────────────

// validateAddr accepts:
//   - "any"
//   - IPv4 or IPv6 single addresses
//   - IPv4 or IPv6 prefixes
//   - a leading "!" negation prefix, passed through to nftables
//
// It returns "ipv4" or "ipv6" for family consistency checks.
func validateAddr(addr string) (string, error) {
	s := strings.TrimPrefix(addr, "!")
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return "", errors.New("invalid CIDR notation")
		}
		if prefix.Addr().Is4() {
			return "ipv4", nil
		}
		return "ipv6", nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return "", errors.New("invalid IP address")
	}
	if ip.Is4() {
		return "ipv4", nil
	}
	return "ipv6", nil
}

// NormalizeFirewallFamily returns the effective persisted family after
// validation. An explicit IP/prefix necessarily narrows a rule selected as
// "any" to that address family, preventing the API and UI from labelling an
// impossible IPv4-address rule as dual stack.
func NormalizeFirewallFamily(selected string, addresses ...string) string {
	selected = strings.ToLower(strings.TrimSpace(selected))
	if selected == "" {
		selected = "any"
	}
	if selected != "any" {
		return selected
	}
	for _, address := range addresses {
		address = strings.TrimSpace(address)
		if address == "" || strings.EqualFold(address, "any") {
			continue
		}
		if family, err := validateAddr(address); err == nil {
			return family
		}
	}
	return "any"
}

// validatePort accepts:
//   - "80"
//   - "80,443"
//   - "1024-65535"
//   - "80,443,8080-8090"
func validateSinglePort(p string) error {
	p = strings.TrimSpace(p)
	if p == "" || strings.ContainsAny(p, ",- ") {
		return errors.New("must be a single port (1-65535)")
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("must be a single port (1-65535)")
	}
	return nil
}

func validatePort(p string) error {
	if !portRangeRe.MatchString(p) {
		return errors.New("invalid port — use 80, 80,443 or 1024-65535")
	}
	// Validate each number is in range
	for _, seg := range strings.Split(p, ",") {
		parts := strings.Split(seg, "-")
		for _, part := range parts {
			n := 0
			if _, err := fmt.Sscan(part, &n); err != nil || n < 1 || n > 65535 {
				return fmt.Errorf("port %s out of range (1-65535)", part)
			}
		}
		if len(parts) == 2 {
			var lo, hi int
			fmt.Sscan(parts[0], &lo)
			fmt.Sscan(parts[1], &hi)
			if lo >= hi {
				return errors.New("port range start must be less than end")
			}
		}
	}
	return nil
}
