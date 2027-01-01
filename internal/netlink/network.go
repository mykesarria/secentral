package netlink

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/secentral/secentral/internal/model"
)

func GetNetworkSnapshot(mode model.OperatingMode, dhcpLeasePath string) (model.NetworkSnapshot, error) {
	links, err := vnl.LinkList()
	if err != nil {
		return model.NetworkSnapshot{}, fmt.Errorf("list interfaces: %w", err)
	}

	interfaces := make([]model.NetworkInterface, 0, len(links))
	linkNames := make(map[int]string, len(links))
	linkUp := make(map[int]bool, len(links))
	for _, link := range links {
		attrs := link.Attrs()
		if attrs == nil {
			continue
		}
		linkNames[attrs.Index] = attrs.Name
		linkUp[attrs.Index] = attrs.Flags&net.FlagUp != 0
	}

	routes, err := listKernelRoutes(linkNames, linkUp)
	if err != nil {
		return model.NetworkSnapshot{}, err
	}
	routeCount := make(map[string]int)
	defaultV4 := make(map[string]bool)
	defaultV6 := make(map[string]bool)
	for _, route := range routes {
		routeCount[route.Interface]++
		if route.Destination == "0.0.0.0/0" {
			defaultV4[route.Interface] = true
		}
		if route.Destination == "::/0" {
			defaultV6[route.Interface] = true
		}
	}

	for _, link := range links {
		attrs := link.Attrs()
		if attrs == nil {
			continue
		}
		entry := model.NetworkInterface{
			Name: attrs.Name, Index: attrs.Index, Kind: link.Type(),
			AdminUp: attrs.Flags&net.FlagUp != 0,
			Carrier: readCarrier(attrs.Name), MTU: attrs.MTU,
			MAC: attrs.HardwareAddr.String(), SpeedMbps: readSpeed(attrs.Name),
			Driver: readDriver(attrs.Name), Duplex: readLinkText(attrs.Name, "duplex"),
			Wireless:   isWireless(attrs.Name),
			RouteCount: routeCount[attrs.Name], DefaultIPv4: defaultV4[attrs.Name],
			DefaultIPv6: defaultV6[attrs.Name], IPv4: []string{}, IPv6: []string{},
		}
		if entry.AdminUp && entry.Carrier {
			entry.Status = "up"
		} else if entry.AdminUp {
			entry.Status = "no-carrier"
		} else {
			entry.Status = "down"
		}
		if attrs.OperState == vnl.OperUp {
			entry.Status = "up"
		}
		if attrs.Statistics != nil {
			entry.RXBytes = attrs.Statistics.RxBytes
			entry.TXBytes = attrs.Statistics.TxBytes
			entry.RXPackets = attrs.Statistics.RxPackets
			entry.TXPackets = attrs.Statistics.TxPackets
			entry.RXErrors = attrs.Statistics.RxErrors
			entry.TXErrors = attrs.Statistics.TxErrors
		}
		addresses, addressErr := vnl.AddrList(link, vnl.FAMILY_ALL)
		if addressErr == nil {
			for _, address := range addresses {
				value := address.String()
				if address.IP != nil && address.IP.To4() != nil {
					entry.IPv4 = append(entry.IPv4, value)
				} else {
					entry.IPv6 = append(entry.IPv6, value)
				}
			}
		}
		if attrs.ParentIndex > 0 {
			entry.Parent = linkNames[attrs.ParentIndex]
		}
		if attrs.MasterIndex > 0 {
			entry.Master = linkNames[attrs.MasterIndex]
		}
		if vlan, ok := link.(*vnl.Vlan); ok {
			entry.Kind = "vlan"
			entry.VLANID = vlan.VlanId
		}
		sort.Strings(entry.IPv4)
		sort.Strings(entry.IPv6)
		interfaces = append(interfaces, entry)
	}
	sort.Slice(interfaces, func(i, j int) bool {
		if interfaces[i].Name == "lo" {
			return false
		}
		if interfaces[j].Name == "lo" {
			return true
		}
		return interfaces[i].Index < interfaces[j].Index
	})

	neighbors, err := listUnicastNeighbors(links)
	if err != nil {
		return model.NetworkSnapshot{}, fmt.Errorf("list neighbors: %w", err)
	}
	leases, _ := ReadDNSMasqLeases(dhcpLeasePath)

	return model.NetworkSnapshot{
		Mode: mode, Interfaces: interfaces, Routes: routes,
		Neighbors: neighbors, DHCPLeases: leases, ObservedAt: time.Now().UTC(),
	}, nil
}

func listKernelRoutes(linkNames map[int]string, linkUp map[int]bool) ([]model.KernelRoute, error) {
	var all []vnl.Route
	for _, family := range []int{vnl.FAMILY_V4, vnl.FAMILY_V6} {
		routes, err := vnl.RouteList(nil, family)
		if err != nil {
			return nil, fmt.Errorf("list routes: %w", err)
		}
		all = append(all, routes...)
	}
	result := make([]model.KernelRoute, 0, len(all))
	for _, route := range all {
		family := "ipv4"
		destination := "0.0.0.0/0"
		if route.Dst != nil {
			destination = route.Dst.String()
			if route.Dst.IP.To4() == nil {
				family = "ipv6"
			}
		} else if route.Gw != nil && route.Gw.To4() == nil {
			family, destination = "ipv6", "::/0"
		}
		interfaceName := linkNames[route.LinkIndex]
		issues := []string{}
		if interfaceName == "" {
			issues = append(issues, "missing interface")
		} else if !linkUp[route.LinkIndex] {
			issues = append(issues, "interface down")
		}
		protocol := int(route.Protocol)
		entry := model.KernelRoute{
			Family: family, Destination: destination, Interface: interfaceName,
			Metric: route.Priority, Table: route.Table, Protocol: protocol,
			ProtocolName: routeProtocolName(protocol), Scope: int(route.Scope),
			Type: route.Type, Managed: protocol == model.ManagedRouteProtocol,
			Active: len(issues) == 0, Issues: issues,
		}
		if route.Gw != nil {
			entry.Gateway = route.Gw.String()
		}
		if route.Src != nil {
			entry.Source = route.Src.String()
		}
		entry.ID = routeID(entry)
		result = append(result, entry)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Table != result[j].Table {
			return result[i].Table < result[j].Table
		}
		if result[i].Destination != result[j].Destination {
			return result[i].Destination < result[j].Destination
		}
		return result[i].Metric < result[j].Metric
	})
	return result, nil
}

func routeID(route model.KernelRoute) string {
	value := strings.Join([]string{route.Family, route.Destination, route.Gateway,
		route.Interface, strconv.Itoa(route.Metric), strconv.Itoa(route.Table),
		strconv.Itoa(route.Protocol)}, "|")
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:8])
}

func routeProtocolName(protocol int) string {
	switch protocol {
	case unix.RTPROT_KERNEL:
		return "kernel"
	case unix.RTPROT_BOOT:
		return "boot"
	case unix.RTPROT_STATIC:
		return "static"
	case unix.RTPROT_DHCP:
		return "dhcp"
	case model.ManagedRouteProtocol:
		return "secentral"
	default:
		return strconv.Itoa(protocol)
	}
}

func listUnicastNeighbors(links []vnl.Link) ([]model.NetworkNeighbor, error) {
	now := time.Now().UTC()
	seen := make(map[string]struct{})
	result := []model.NetworkNeighbor{}
	for _, link := range links {
		attrs := link.Attrs()
		if attrs == nil || attrs.Name == "lo" {
			continue
		}
		neighbors, err := vnl.NeighList(attrs.Index, vnl.FAMILY_ALL)
		if err != nil {
			return nil, err
		}
		for _, neighbor := range neighbors {
			if !isUnicastNeighbor(neighbor.IP, neighbor.HardwareAddr, neighbor.State) {
				continue
			}
			key := strings.ToLower(neighbor.HardwareAddr.String()) + "|" + neighbor.IP.String()
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			result = append(result, model.NetworkNeighbor{
				IP: neighbor.IP.String(), MAC: strings.ToLower(neighbor.HardwareAddr.String()),
				Interface: attrs.Name, State: neighborStateName(neighbor.State), LastSeen: now,
			})
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Interface != result[j].Interface {
			return result[i].Interface < result[j].Interface
		}
		return result[i].IP < result[j].IP
	})
	return result, nil
}

func isUnicastNeighbor(ip net.IP, mac net.HardwareAddr, state int) bool {
	if ip == nil || len(mac) < 6 || mac[0]&1 != 0 {
		return false
	}
	allZero := true
	for _, value := range mac {
		if value != 0 {
			allZero = false
			break
		}
	}
	if allZero || state&(vnl.NUD_FAILED|vnl.NUD_INCOMPLETE) != 0 {
		return false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	if !address.IsValid() || address.IsUnspecified() || address.IsLoopback() ||
		address.IsMulticast() || address.IsLinkLocalMulticast() {
		return false
	}
	return address.String() != "255.255.255.255"
}

func neighborStateName(state int) string {
	for _, candidate := range []struct {
		flag int
		name string
	}{{vnl.NUD_REACHABLE, "reachable"}, {vnl.NUD_STALE, "stale"},
		{vnl.NUD_DELAY, "delay"}, {vnl.NUD_PROBE, "probe"},
		{vnl.NUD_PERMANENT, "permanent"}, {vnl.NUD_NOARP, "noarp"}} {
		if state&candidate.flag != 0 {
			return candidate.name
		}
	}
	return "unknown"
}

func readCarrier(name string) bool {
	value, err := os.ReadFile(filepath.Join("/sys/class/net", name, "carrier"))
	return err == nil && strings.TrimSpace(string(value)) == "1"
}

func readSpeed(name string) int {
	value, err := os.ReadFile(filepath.Join("/sys/class/net", name, "speed"))
	if err != nil {
		return 0
	}
	speed, _ := strconv.Atoi(strings.TrimSpace(string(value)))
	if speed < 0 {
		return 0
	}
	return speed
}

func readLinkText(name, property string) string {
	value, err := os.ReadFile(filepath.Join("/sys/class/net", name, property))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(value)))
}

func readDriver(name string) string {
	target, err := os.Readlink(filepath.Join("/sys/class/net", name, "device", "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

func isWireless(name string) bool {
	_, err := os.Stat(filepath.Join("/sys/class/net", name, "wireless"))
	return err == nil
}

func ReadDNSMasqLeases(path string) ([]model.DHCPLease, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []model.DHCPLease{}, nil
	}
	if err != nil {
		return nil, err
	}
	leases := []model.DHCPLease{}
	for lineNumber, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 4 {
			return nil, fmt.Errorf("invalid dnsmasq lease at line %d", lineNumber+1)
		}
		expiresUnix, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid dnsmasq lease expiry at line %d", lineNumber+1)
		}
		lease := model.DHCPLease{MAC: strings.ToLower(fields[1]), IP: fields[2]}
		if fields[3] != "*" {
			lease.Hostname = fields[3]
		}
		if len(fields) > 4 && fields[4] != "*" {
			lease.ClientID = fields[4]
		}
		if expiresUnix > 0 {
			expires := time.Unix(expiresUnix, 0).UTC()
			lease.ExpiresAt = &expires
		}
		leases = append(leases, lease)
	}
	return leases, nil
}

func CreateVLAN(config model.VLANConfig) error {
	parent, err := vnl.LinkByName(config.Parent)
	if err != nil {
		return fmt.Errorf("parent interface: %w", err)
	}
	if config.VLANID < 1 || config.VLANID > 4094 {
		return errors.New("VLAN ID must be between 1 and 4094")
	}
	if config.Name == config.Parent {
		return errors.New("VLAN name must differ from its parent")
	}
	if existing, existingErr := vnl.LinkByName(config.Name); existingErr == nil {
		vlan, ok := existing.(*vnl.Vlan)
		if !ok || vlan.VlanId != config.VLANID || existing.Attrs().ParentIndex != parent.Attrs().Index {
			return fmt.Errorf("interface %q already exists with a different topology", config.Name)
		}
		if config.MTU >= 576 && config.MTU <= 65535 && existing.Attrs().MTU != config.MTU {
			if err := vnl.LinkSetMTU(existing, config.MTU); err != nil {
				return fmt.Errorf("restore VLAN MTU: %w", err)
			}
		}
		if err := applyManagedAddresses(existing, config.IPv4, config.IPv6); err != nil {
			return fmt.Errorf("restore VLAN addresses: %w", err)
		}
		return setLinkAdministrativeState(existing, config.AdminUp)
	}
	attrs := vnl.NewLinkAttrs()
	attrs.Name = config.Name
	attrs.ParentIndex = parent.Attrs().Index
	attrs.MTU = config.MTU
	if attrs.MTU <= 0 {
		attrs.MTU = parent.Attrs().MTU
	}
	link := &vnl.Vlan{LinkAttrs: attrs, VlanId: config.VLANID}
	if err := vnl.LinkAdd(link); err != nil {
		return fmt.Errorf("create VLAN: %w", err)
	}
	if err := applyManagedAddresses(link, config.IPv4, config.IPv6); err != nil {
		_ = vnl.LinkDel(link)
		return fmt.Errorf("configure VLAN addresses: %w", err)
	}
	if err := setLinkAdministrativeState(link, config.AdminUp); err != nil {
		_ = vnl.LinkDel(link)
		return fmt.Errorf("set VLAN state: %w", err)
	}
	return nil
}

func DeleteVLAN(name string) error {
	link, err := vnl.LinkByName(name)
	if err != nil {
		return err
	}
	if _, ok := link.(*vnl.Vlan); !ok {
		return fmt.Errorf("interface %q is not a VLAN", name)
	}
	return vnl.LinkDel(link)
}

func ApplyVirtualInterface(config model.VirtualInterfaceConfig) error {
	if config.Kind != "bridge" && config.Kind != "dummy" {
		return fmt.Errorf("unsupported virtual interface kind %q", config.Kind)
	}
	if config.Name == "lo" {
		return errors.New("the system loopback interface cannot be replaced")
	}
	if config.MTU < 576 || config.MTU > 65535 {
		return errors.New("interface MTU must be between 576 and 65535")
	}

	link, err := vnl.LinkByName(config.Name)
	wasCreated := false
	if err != nil {
		attrs := vnl.NewLinkAttrs()
		attrs.Name = config.Name
		attrs.MTU = config.MTU
		switch config.Kind {
		case "bridge":
			link = &vnl.Bridge{LinkAttrs: attrs}
		case "dummy":
			link = &vnl.Dummy{LinkAttrs: attrs}
		}
		if err := vnl.LinkAdd(link); err != nil {
			return fmt.Errorf("create %s: %w", config.Kind, err)
		}
		wasCreated = true
	} else if link.Type() != config.Kind {
		return fmt.Errorf("interface %q already exists as %s", config.Name, link.Type())
	}

	cleanup := func(applyErr error) error {
		if wasCreated {
			_ = vnl.LinkDel(link)
		}
		return applyErr
	}
	if link.Attrs().MTU != config.MTU {
		if err := vnl.LinkSetMTU(link, config.MTU); err != nil {
			return cleanup(fmt.Errorf("set %s MTU: %w", config.Kind, err))
		}
	}
	if config.Kind == "bridge" {
		if err := applyBridgeMembers(link, config.Members); err != nil {
			return cleanup(err)
		}
	} else if len(config.Members) > 0 {
		return cleanup(errors.New("dummy interfaces cannot contain member links"))
	}
	if err := applyManagedAddresses(link, config.IPv4, config.IPv6); err != nil {
		return cleanup(fmt.Errorf("configure %s addresses: %w", config.Kind, err))
	}
	if err := setLinkAdministrativeState(link, config.AdminUp); err != nil {
		return cleanup(fmt.Errorf("set %s state: %w", config.Kind, err))
	}
	return nil
}

func DeleteVirtualInterface(name, kind string) error {
	link, err := vnl.LinkByName(name)
	if err != nil {
		return err
	}
	if name == "lo" || (kind != "bridge" && kind != "dummy") || link.Type() != kind {
		return fmt.Errorf("interface %q is not a managed %s", name, kind)
	}
	return vnl.LinkDel(link)
}

func applyBridgeMembers(bridge vnl.Link, members []string) error {
	desired := make(map[string]struct{}, len(members))
	for _, memberName := range members {
		memberName = strings.TrimSpace(memberName)
		if memberName == "" {
			continue
		}
		if memberName == bridge.Attrs().Name || memberName == "lo" {
			return fmt.Errorf("invalid bridge member %q", memberName)
		}
		if _, duplicate := desired[memberName]; duplicate {
			continue
		}
		member, err := vnl.LinkByName(memberName)
		if err != nil {
			return fmt.Errorf("bridge member %q: %w", memberName, err)
		}
		if member.Type() == "bridge" {
			return fmt.Errorf("bridge %q cannot be nested as a member", memberName)
		}
		if member.Attrs().MasterIndex != 0 && member.Attrs().MasterIndex != bridge.Attrs().Index {
			return fmt.Errorf("bridge member %q already belongs to another master", memberName)
		}
		desired[memberName] = struct{}{}
	}

	links, err := vnl.LinkList()
	if err != nil {
		return fmt.Errorf("list bridge members: %w", err)
	}
	for _, member := range links {
		if member.Attrs().MasterIndex != bridge.Attrs().Index {
			continue
		}
		if _, keep := desired[member.Attrs().Name]; !keep {
			if err := vnl.LinkSetNoMaster(member); err != nil {
				return fmt.Errorf("detach bridge member %q: %w", member.Attrs().Name, err)
			}
		}
	}
	for memberName := range desired {
		member, err := vnl.LinkByName(memberName)
		if err != nil {
			return fmt.Errorf("attach bridge member %q: interface not found: %w", memberName, err)
		}
		if member.Attrs().MasterIndex == bridge.Attrs().Index {
			continue
		}
		if err := vnl.LinkSetMaster(member, bridge); err != nil {
			return fmt.Errorf("attach bridge member %q: %w", memberName, err)
		}
	}
	return nil
}

func applyManagedAddresses(link vnl.Link, ipv4, ipv6 []string) error {
	desired := make(map[string]*vnl.Addr, len(ipv4)+len(ipv6))
	for _, item := range append(append([]string{}, ipv4...), ipv6...) {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil || !prefix.Addr().IsValid() || prefix.Addr().IsUnspecified() ||
			prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() {
			return fmt.Errorf("invalid unicast address prefix %q", item)
		}
		canonical := prefix.String()
		address, err := vnl.ParseAddr(canonical)
		if err != nil {
			return fmt.Errorf("parse address %q: %w", canonical, err)
		}
		desired[canonical] = address
	}
	existing, err := vnl.AddrList(link, vnl.FAMILY_ALL)
	if err != nil {
		return err
	}
	for index := range existing {
		address := existing[index]
		if address.IP == nil || address.IP.IsLinkLocalUnicast() {
			continue
		}
		if _, keep := desired[address.String()]; !keep {
			if err := vnl.AddrDel(link, &address); err != nil {
				return fmt.Errorf("remove address %s: %w", address.String(), err)
			}
		}
	}
	for _, address := range desired {
		if err := vnl.AddrReplace(link, address); err != nil {
			return fmt.Errorf("apply address %s: %w", address.String(), err)
		}
	}
	return nil
}

func setLinkAdministrativeState(link vnl.Link, up bool) error {
	if up {
		return vnl.LinkSetUp(link)
	}
	return vnl.LinkSetDown(link)
}

func SetInterface(config model.InterfaceLinkConfig) error {
	link, err := vnl.LinkByName(config.Name)
	if err != nil {
		return err
	}
	// MTU zero means "preserve the observed value". Initial provisioning seeds
	// the desired address ownership before the Manager has a live interface
	// snapshot, so it intentionally leaves MTU unspecified on first boot.
	if config.MTU != 0 {
		if config.MTU < 576 || config.MTU > 65535 {
			return errors.New("interface MTU must be between 576 and 65535")
		}
		if config.MTU != link.Attrs().MTU {
			if err := vnl.LinkSetMTU(link, config.MTU); err != nil {
				return fmt.Errorf("set MTU: %w", err)
			}
		}
	}
	// Physical links are system-managed by default. Address reconciliation is
	// opt-in so upgrades never erase DHCP/NetworkManager/Netplan state merely
	// because a role or MTU was saved in SECENTRAL. When enabled, the desired
	// IPv4/IPv6 prefixes are treated exactly like addresses on SECENTRAL-owned
	// VLAN/bridge links and survive reboots through Manager boot reconciliation.
	if config.ManageAddresses {
		if err := applyManagedAddresses(link, config.IPv4, config.IPv6); err != nil {
			return fmt.Errorf("apply interface addresses: %w", err)
		}
	}
	if config.AdminUp {
		return vnl.LinkSetUp(link)
	}
	return vnl.LinkSetDown(link)
}

func ReplaceManagedRoutes(configs []model.ManagedRoute) error {
	validated := make([]vnl.Route, 0, len(configs))
	for _, config := range configs {
		if !config.Enabled {
			continue
		}
		link, err := vnl.LinkByName(config.Interface)
		if err != nil {
			return fmt.Errorf("route %q interface: %w", config.ID, err)
		}
		prefix, err := netip.ParsePrefix(config.Destination)
		if err != nil {
			return fmt.Errorf("route %q destination: %w", config.ID, err)
		}
		prefix = prefix.Masked()
		_, destination, _ := net.ParseCIDR(prefix.String())
		route := vnl.Route{LinkIndex: link.Attrs().Index, Dst: destination,
			Priority: config.Metric, Table: unix.RT_TABLE_MAIN,
			Protocol: vnl.RouteProtocol(model.ManagedRouteProtocol)}
		if config.Gateway != "" {
			gateway := net.ParseIP(config.Gateway)
			if gateway == nil {
				return fmt.Errorf("route %q has invalid gateway", config.ID)
			}
			if prefix.Addr().Is4() != (gateway.To4() != nil) {
				return fmt.Errorf("route %q gateway family does not match destination", config.ID)
			}
			route.Gw = gateway
		}
		validated = append(validated, route)
	}

	old, err := managedKernelRoutes()
	if err != nil {
		return err
	}
	// Install new routes first to minimise the window where no path exists.
	// On failure, remove any partially-installed routes and restore the old set.
	installed := []vnl.Route{}
	for i := range validated {
		if err := vnl.RouteAdd(&validated[i]); err != nil {
			for j := range installed {
				_ = vnl.RouteDel(&installed[j])
			}
			return fmt.Errorf("install managed route: %w", err)
		}
		installed = append(installed, validated[i])
	}
	for i := range old {
		if err := vnl.RouteDel(&old[i]); err != nil {
			return fmt.Errorf("remove previous managed route: %w", err)
		}
	}
	return nil
}

func managedKernelRoutes() ([]vnl.Route, error) {
	result := []vnl.Route{}
	for _, family := range []int{vnl.FAMILY_V4, vnl.FAMILY_V6} {
		routes, err := vnl.RouteList(nil, family)
		if err != nil {
			return nil, err
		}
		for _, route := range routes {
			if int(route.Protocol) == model.ManagedRouteProtocol {
				result = append(result, route)
			}
		}
	}
	return result, nil
}
