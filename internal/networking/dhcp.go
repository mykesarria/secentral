package networking

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/secentral/secentral/internal/model"
)

var safeDomain = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,61}[a-zA-Z0-9])?$`)
var safeDUID = regexp.MustCompile(`^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){3,127}$`)
var dhcpScopeTagRe = regexp.MustCompile(`[^a-zA-Z0-9]+`)
var lookupNetworkInterface = net.InterfaceByName

func ValidateDHCPConfig(config model.DHCPConfig) error {
	if !config.Enabled {
		return nil
	}
	scopes := effectiveDHCScopes(config)
	if len(scopes) == 0 {
		return errors.New("at least one DHCP network is required")
	}
	prefixes := make(map[string]netip.Prefix, len(scopes))
	seenID, seenInterface, enabled := map[string]bool{}, map[string]bool{}, 0
	for index, scope := range scopes {
		if strings.TrimSpace(scope.ID) == "" || strings.TrimSpace(scope.Name) == "" {
			return fmt.Errorf("DHCP network %d requires an ID and name", index+1)
		}
		if seenID[scope.ID] {
			return fmt.Errorf("duplicate DHCP network ID %q", scope.ID)
		}
		seenID[scope.ID] = true
		if !scope.Enabled {
			continue
		}
		enabled++
		if seenInterface[scope.Interface] {
			return fmt.Errorf("interface %q already has an enabled DHCP network", scope.Interface)
		}
		seenInterface[scope.Interface] = true
		prefix, err := validateDHCPScope(scope)
		if err != nil {
			return fmt.Errorf("network %q: %w", scope.Name, err)
		}
		prefixes[scope.ID] = prefix
	}
	if enabled == 0 {
		return errors.New("at least one DHCP network must be enabled")
	}
	seenTag := make(map[string]string, len(scopes))
	for _, scope := range scopes {
		if !scope.Enabled {
			continue
		}
		tag := dhcpScopeTag(scope.ID)
		if previous, exists := seenTag[tag]; exists {
			return fmt.Errorf("DHCP network IDs %q and %q produce the same dnsmasq tag %q after sanitization", previous, scope.ID, tag)
		}
		seenTag[tag] = scope.ID
	}
	seenMAC, seenIP := map[string]bool{}, map[string]bool{}
	for _, reservation := range config.Reservations {
		prefix, exists := prefixes[reservation.ScopeID]
		if !exists && reservation.ScopeID == "" && len(prefixes) == 1 {
			for _, onlyPrefix := range prefixes {
				prefix, exists = onlyPrefix, true
			}
		}
		if !exists {
			return fmt.Errorf("reservation %q references an unavailable DHCP network", reservation.Hostname)
		}
		hostname := sanitizeHostname(reservation.Hostname)
		if reservation.Hostname != "" && (hostname == "" || len(hostname) > 63) {
			return fmt.Errorf("reservation hostname %q is invalid or too long", reservation.Hostname)
		}
		mac, err := net.ParseMAC(reservation.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 {
			return fmt.Errorf("reservation %q has invalid unicast MAC", reservation.Hostname)
		}
		ip, err := parseIPv4(reservation.IPv4, "reservation IPv4")
		if err != nil {
			return err
		}
		if !prefix.Contains(ip) {
			return fmt.Errorf("reservation %q is outside the DHCP subnet", reservation.Hostname)
		}
		if reservation.ClientID != "" && unsafeDHCPToken(reservation.ClientID) {
			return fmt.Errorf("reservation %q has an invalid client ID", reservation.Hostname)
		}
		if reservation.IPv6 != "" {
			ipv6, parseErr := netip.ParseAddr(strings.TrimSpace(reservation.IPv6))
			if parseErr != nil || !ipv6.Is6() || ipv6.IsMulticast() {
				return fmt.Errorf("reservation %q has an invalid IPv6 address", reservation.Hostname)
			}
			if !safeDUID.MatchString(strings.TrimSpace(reservation.DUID)) {
				return fmt.Errorf("reservation %q requires a hexadecimal DUID for static IPv6", reservation.Hostname)
			}
		}
		normalizedMAC := strings.ToLower(mac.String())
		if seenMAC[normalizedMAC] || seenIP[ip.String()] {
			return errors.New("duplicate MAC or IPv4 reservation")
		}
		seenMAC[normalizedMAC], seenIP[ip.String()] = true, true
	}
	return nil
}

func validateDHCPScope(scope model.DHCPScope) (netip.Prefix, error) {
	if strings.TrimSpace(scope.Interface) == "" {
		return netip.Prefix{}, errors.New("interface is required")
	}
	// Interface existence is validated as a warning only: VLAN sub-interfaces
	// managed by SECENTRAL may not exist yet at config-validation time (e.g.
	// during early boot before netdaemon has applied the link configuration).
	// dnsmasq uses bind-dynamic and will pick up the address once it appears.
	if _, err := lookupNetworkInterface(scope.Interface); err != nil {
		return netip.Prefix{}, fmt.Errorf("interface %q not found (it may not be created yet): %w", scope.Interface, err)
	}
	start, err := parseIPv4(scope.RangeStart, "range start")
	if err != nil {
		return netip.Prefix{}, err
	}
	end, err := parseIPv4(scope.RangeEnd, "range end")
	if err != nil {
		return netip.Prefix{}, err
	}
	gateway, err := parseIPv4(scope.Gateway, "gateway")
	if err != nil {
		return netip.Prefix{}, err
	}
	maskAddress, err := parseIPv4(scope.Netmask, "netmask")
	if err != nil {
		return netip.Prefix{}, err
	}
	maskBytes := maskAddress.As4()
	ones, bits := net.IPMask(maskBytes[:]).Size()
	if bits != 32 || ones < 8 || ones > 30 {
		return netip.Prefix{}, errors.New("netmask must be contiguous between /8 and /30")
	}
	prefix := netip.PrefixFrom(gateway, ones).Masked()
	if !prefix.Contains(start) || !prefix.Contains(end) {
		return netip.Prefix{}, errors.New("pool and gateway must be in the same subnet")
	}
	if compareIPv4(start, end) > 0 {
		return netip.Prefix{}, errors.New("range start must not be after range end")
	}
	if start.Compare(gateway) <= 0 && end.Compare(gateway) >= 0 {
		return netip.Prefix{}, errors.New("pool must not include the gateway address")
	}
	networkAddress, broadcastAddress := prefix.Addr(), ipv4Broadcast(prefix)
	if start == networkAddress || end == networkAddress || start == broadcastAddress || end == broadcastAddress {
		return netip.Prefix{}, errors.New("pool must not include the network or broadcast address")
	}
	if scope.LeaseTimeMinutes < 5 || scope.LeaseTimeMinutes > 10080 {
		return netip.Prefix{}, errors.New("lease time must be between 5 minutes and 7 days")
	}
	if scope.Domain != "" && !safeDomain.MatchString(scope.Domain) {
		return netip.Prefix{}, errors.New("invalid local domain")
	}
	for _, server := range scope.DNS {
		address, parseErr := netip.ParseAddr(strings.TrimSpace(server))
		if parseErr != nil || !address.Is4() {
			return netip.Prefix{}, fmt.Errorf("invalid IPv4 DNS server %q", server)
		}
	}
	mode := strings.ToLower(strings.TrimSpace(scope.IPv6Mode))
	if mode == "" {
		mode = "off"
	}
	if mode != "off" && mode != "slaac" && mode != "stateless" && mode != "stateful" {
		return netip.Prefix{}, fmt.Errorf("unsupported IPv6 mode %q", scope.IPv6Mode)
	}
	if mode != "off" {
		if scope.IPv6PrefixLength < 64 || scope.IPv6PrefixLength > 128 {
			return netip.Prefix{}, errors.New("IPv6 prefix length must be between 64 and 128")
		}
		for _, server := range scope.IPv6DNS {
			address, parseErr := netip.ParseAddr(strings.TrimSpace(server))
			if parseErr != nil || !address.Is6() || address.IsMulticast() {
				return netip.Prefix{}, fmt.Errorf("invalid IPv6 DNS server %q", server)
			}
		}
	}
	if mode == "stateful" {
		start6, startErr := netip.ParseAddr(strings.TrimSpace(scope.IPv6RangeStart))
		end6, endErr := netip.ParseAddr(strings.TrimSpace(scope.IPv6RangeEnd))
		if startErr != nil || endErr != nil || !start6.Is6() || !end6.Is6() || start6.Compare(end6) > 0 {
			return netip.Prefix{}, errors.New("stateful IPv6 requires an ordered IPv6 range")
		}
	}
	return prefix, nil
}

func WriteDNSMasqConfig(ctx context.Context, config model.DHCPConfig, path string) error {
	if err := ValidateDHCPConfig(config); err != nil {
		return err
	}
	if !config.Enabled {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return fmt.Errorf("create DHCP config directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".dnsmasq-dhcp-*.conf")
	if err != nil {
		return fmt.Errorf("create DHCP config: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0640); err != nil {
		temporary.Close()
		return err
	}
	w := bufio.NewWriter(temporary)
	scopes := effectiveDHCScopes(config)
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].ID < scopes[j].ID })
	fmt.Fprintln(w, "# SECENTRAL managed DHCPv4/DHCPv6 configuration")
	// SECENTRAL provisions the dedicated dnsmasq account and owns the isolated
	// lease database with that UID. Do not rely on dnsmasq's compiled default:
	// Debian's binary otherwise drops privileges to "nobody" when it is invoked
	// directly instead of through the distribution service wrapper.
	fmt.Fprintln(w, "user=dnsmasq")
	fmt.Fprintln(w, "port=0")
	fmt.Fprintln(w, "bind-dynamic")
	fmt.Fprintln(w, "except-interface=lo")
	fmt.Fprintln(w, "dhcp-leasefile=/var/lib/secentral/dhcp/dnsmasq.leases")
	interfaces, authoritative, enableRA := map[string]bool{}, false, false
	for _, scope := range scopes {
		if !scope.Enabled {
			continue
		}
		if !interfaces[scope.Interface] {
			fmt.Fprintf(w, "interface=%s\n", scope.Interface)
			interfaces[scope.Interface] = true
		}
		tag := dhcpScopeTag(scope.ID)
		fmt.Fprintf(w, "dhcp-range=set:%s,%s,%s,%s,%dm\n", tag, scope.RangeStart,
			scope.RangeEnd, scope.Netmask, scope.LeaseTimeMinutes)
		fmt.Fprintf(w, "dhcp-option=tag:%s,option:router,%s\n", tag, scope.Gateway)
		dns := append([]string(nil), scope.DNS...)
		if len(dns) == 0 {
			// Empty means "use the scope gateway / local SECENTRAL resolver". This
			// is explicit rather than dnsmasq's implicit router-as-DNS behavior
			// because dnsmasq itself runs with port=0 and is DHCP-only.
			dns = []string{scope.Gateway}
		}
		fmt.Fprintf(w, "dhcp-option=tag:%s,option:dns-server,%s\n", tag, strings.Join(dns, ","))
		if scope.Domain != "" {
			fmt.Fprintf(w, "dhcp-option=tag:%s,option:domain-name,%s\n", tag, strings.ToLower(scope.Domain))
		}
		mode := strings.ToLower(strings.TrimSpace(scope.IPv6Mode))
		if mode != "" && mode != "off" {
			enableRA = true
			start6, end6, modeToken := "::", "", "slaac"
			switch mode {
			case "stateless":
				modeToken = "ra-stateless"
			case "stateful":
				start6, end6, modeToken = scope.IPv6RangeStart, scope.IPv6RangeEnd, ""
			}
			parts := []string{"set:" + tag, start6}
			if end6 != "" {
				parts = append(parts, end6)
			}
			parts = append(parts, "constructor:"+scope.Interface)
			if modeToken != "" {
				parts = append(parts, modeToken)
			}
			parts = append(parts, fmt.Sprintf("%d", scope.IPv6PrefixLength), fmt.Sprintf("%dm", scope.LeaseTimeMinutes))
			fmt.Fprintf(w, "dhcp-range=%s\n", strings.Join(parts, ","))
			if len(scope.IPv6DNS) > 0 {
				values := make([]string, 0, len(scope.IPv6DNS))
				for _, server := range scope.IPv6DNS {
					values = append(values, "["+server+"]")
				}
				fmt.Fprintf(w, "dhcp-option=tag:%s,option6:dns-server,%s\n", tag, strings.Join(values, ","))
			}
			if scope.Domain != "" {
				fmt.Fprintf(w, "dhcp-option=tag:%s,option6:domain-search,%s\n", tag, strings.ToLower(scope.Domain))
			}
		}
		authoritative = authoritative || scope.Authoritative
	}
	if enableRA {
		fmt.Fprintln(w, "enable-ra")
	}
	if authoritative {
		fmt.Fprintln(w, "dhcp-authoritative")
	}
	reservations := append([]model.DHCPReservation(nil), config.Reservations...)
	sort.Slice(reservations, func(i, j int) bool { return reservations[i].IPv4 < reservations[j].IPv4 })
	for _, reservation := range reservations {
		scope, ok := findDHCPScope(scopes, reservation.ScopeID)
		if !ok || !scope.Enabled {
			continue
		}
		tag := dhcpScopeTag(scope.ID)
		parts := []string{strings.ToLower(reservation.MAC)}
		if reservation.ClientID != "" {
			parts = append(parts, "id:"+reservation.ClientID)
		}
		parts = append(parts, "tag:"+tag, reservation.IPv4)
		if hostname := sanitizeHostname(reservation.Hostname); hostname != "" {
			parts = append(parts, hostname)
		}
		parts = append(parts, "infinite")
		fmt.Fprintf(w, "dhcp-host=%s\n", strings.Join(parts, ","))
		if reservation.IPv6 != "" && reservation.DUID != "" {
			parts6 := []string{"id:" + strings.ToLower(reservation.DUID), "tag:" + tag,
				"[" + reservation.IPv6 + "]"}
			if hostname := sanitizeHostname(reservation.Hostname); hostname != "" {
				parts6 = append(parts6, hostname)
			}
			parts6 = append(parts6, "infinite")
			fmt.Fprintf(w, "dhcp-host=%s\n", strings.Join(parts6, ","))
		}
	}
	if err := w.Flush(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	command := exec.CommandContext(ctx, "dnsmasq", "--test", "--conf-file="+temporaryPath)
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("validate dnsmasq config: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install DHCP config: %w", err)
	}
	return syncDirectory(filepath.Dir(path))
}

func effectiveDHCScopes(config model.DHCPConfig) []model.DHCPScope {
	if len(config.Scopes) > 0 {
		return append([]model.DHCPScope(nil), config.Scopes...)
	}
	if strings.TrimSpace(config.Interface) == "" {
		return nil
	}
	return []model.DHCPScope{{ID: "legacy-main", Name: "LAN principal", Enabled: true,
		Interface: config.Interface, RangeStart: config.RangeStart, RangeEnd: config.RangeEnd,
		Netmask: config.Netmask, Gateway: config.Gateway, DNS: append([]string(nil), config.DNS...),
		Domain: config.Domain, LeaseTimeMinutes: config.LeaseTimeMinutes,
		Authoritative: config.Authoritative, IPv6Mode: "off", IPv6PrefixLength: 64}}
}

func findDHCPScope(scopes []model.DHCPScope, id string) (model.DHCPScope, bool) {
	for _, scope := range scopes {
		if scope.ID == id || id == "" && len(scopes) == 1 {
			return scope, true
		}
	}
	return model.DHCPScope{}, false
}

func dhcpScopeTag(id string) string {
	value := dhcpScopeTagRe.ReplaceAllString(id, "")
	if value == "" {
		value = "network"
	}
	return "secentral" + value
}

func unsafeDHCPToken(value string) bool {
	return strings.ContainsAny(value, ",\r\n")
}

func parseIPv4(value, field string) (netip.Addr, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || !address.Is4() {
		return netip.Addr{}, fmt.Errorf("%s must be a valid IPv4 address", field)
	}
	return address, nil
}

func compareIPv4(left, right netip.Addr) int {
	l, r := left.As4(), right.As4()
	for index := range l {
		if l[index] < r[index] {
			return -1
		}
		if l[index] > r[index] {
			return 1
		}
	}
	return 0
}

func ipv4Broadcast(prefix netip.Prefix) netip.Addr {
	address := prefix.Masked().Addr().As4()
	bits := prefix.Bits()
	for index := bits; index < 32; index++ {
		address[index/8] |= 1 << (7 - uint(index%8))
	}
	return netip.AddrFrom4(address)
}

func sanitizeHostname(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.Map(func(character rune) rune {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
			return character
		}
		return '-'
	}, value)
	return strings.Trim(value, "-")
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
