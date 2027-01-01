package netlink

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"

	vnl "github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/secentral/secentral/internal/model"
)

// EnsureConntrack tries to load the nf_conntrack module.
func EnsureConntrack() {
	slog.Info("Ensuring nf_conntrack module is loaded")
	if out, err := exec.Command("modprobe", "nf_conntrack").CombinedOutput(); err != nil {
		slog.Warn("modprobe nf_conntrack failed (continuing without conntrack)", "err", err, "output", string(out))
	} else {
		slog.Info("nf_conntrack module loaded successfully")
	}

	// Accounting is disabled by default on many kernels. Without it the
	// conntrack tuples exist, but byte and packet counters remain zero. Enable
	// it here as a runtime safety net; the installer also persists the sysctl.
	const accountingPath = "/proc/sys/net/netfilter/nf_conntrack_acct"
	if err := os.WriteFile(accountingPath, []byte("1\n"), 0644); err != nil {
		slog.Warn("could not enable conntrack accounting", "path", accountingPath, "err", err)
	} else {
		slog.Info("conntrack flow accounting enabled")
	}
}

// ConnectionOptions describes how the current SECENTRAL instance is deployed.
type ConnectionOptions struct {
	Mode           model.OperatingMode
	HostIface      string
	WANIface       string
	LANIface       string
	InternalIfaces []string
	InternalCIDRs  []string
}

// ConnectionSnapshot is the complete live conntrack response returned to the Manager.
type ConnectionSnapshot struct {
	Mode                  model.OperatingMode         `json:"mode"`
	HostInterface         string                      `json:"host_interface,omitempty"`
	WANInterface          string                      `json:"wan_interface,omitempty"`
	LANInterface          string                      `json:"lan_interface,omitempty"`
	LANInterfaces         []string                    `json:"lan_interfaces,omitempty"`
	LANPrefixes           []string                    `json:"lan_prefixes,omitempty"`
	ClassificationReady   bool                        `json:"classification_ready"`
	ClassificationWarning string                      `json:"classification_warning,omitempty"`
	DNSAntiBypassReady    bool                        `json:"dns_anti_bypass_ready"`
	DNSAntiBypassError    string                      `json:"dns_anti_bypass_error,omitempty"`
	GeneratedAt           time.Time                   `json:"generated_at"`
	Accounting            bool                        `json:"accounting_enabled"`
	Connections           []Connection                `json:"connections"`
	FirewallEvents        model.FirewallEventSnapshot `json:"firewall_events"`
}

// Connection represents a live network flow tracked by the kernel.
type Connection struct {
	ID        string              `json:"id"`
	Mode      model.OperatingMode `json:"mode"`
	Direction string              `json:"direction"`
	Protocol  string              `json:"protocol"`

	Src     string `json:"src"`
	Dst     string `json:"dst"`
	SrcPort string `json:"src_port"`
	DstPort string `json:"dst_port"`

	ReplySrc     string `json:"reply_src,omitempty"`
	ReplyDst     string `json:"reply_dst,omitempty"`
	ReplySrcPort string `json:"reply_src_port,omitempty"`
	ReplyDstPort string `json:"reply_dst_port,omitempty"`

	ClientIP    string `json:"client_ip,omitempty"`
	ClientPort  string `json:"client_port,omitempty"`
	RemoteIP    string `json:"remote_ip,omitempty"`
	RemotePort  string `json:"remote_port,omitempty"`
	ServicePort string `json:"service_port,omitempty"`

	State string `json:"state,omitempty"`
	TTL   int    `json:"ttl"`

	BytesUp   int64  `json:"bytes_up"`
	BytesDn   int64  `json:"bytes_dn"`
	PacketsUp uint64 `json:"packets_up"`
	PacketsDn uint64 `json:"packets_dn"`

	NAT        bool      `json:"nat"`
	DNSFlow    bool      `json:"dns_flow"`
	ObservedAt time.Time `json:"observed_at"`

	ProcessPID  int    `json:"process_pid,omitempty"`
	ProcessUID  int    `json:"process_uid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	ProcessUser string `json:"process_user,omitempty"`
}

// GetConnections reads IPv4 and IPv6 conntrack tables via Netlink.
func GetConnections(opts ConnectionOptions) (*ConnectionSnapshot, error) {
	now := time.Now().UTC()
	mode := opts.Mode
	if mode != model.ModeHost && mode != model.ModeGateway {
		return nil, fmt.Errorf("invalid operating mode %q", mode)
	}

	snapshot := &ConnectionSnapshot{
		Mode:          mode,
		HostInterface: opts.HostIface,
		WANInterface:  opts.WANIface,
		LANInterface:  opts.LANIface,
		GeneratedAt:   now,
		Accounting:    conntrackAccountingEnabled(),
		Connections:   make([]Connection, 0),
	}

	localIPs := localInterfaceIPs()
	lanInterfaces := uniqueInterfaceNames(append([]string{opts.LANIface}, opts.InternalIfaces...))
	lanNetworks := interfaceNetworkSet(lanInterfaces)
	lanNetworks = append(lanNetworks, parseNetworkSet(opts.InternalCIDRs)...)
	snapshot.ClassificationReady = mode.IsHost() || len(lanNetworks) > 0
	if mode.IsGateway() {
		snapshot.LANInterfaces = lanInterfaces
		snapshot.LANPrefixes = networkStrings(lanNetworks)
		if !snapshot.ClassificationReady {
			snapshot.ClassificationWarning = fmt.Sprintf(
				"managed internal interfaces %q have no IP prefix; client flows cannot be accurately classified",
				strings.Join(lanInterfaces, ", "),
			)
		}
	}
	families := []vnl.InetFamily{unix.AF_INET, unix.AF_INET6}
	var listErrors []error

	for _, family := range families {
		flows, err := vnl.ConntrackTableList(vnl.ConntrackTable, family)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EAFNOSUPPORT) {
				continue
			}
			listErrors = append(listErrors, err)
			continue
		}

		for _, flow := range flows {
			if flow == nil {
				continue
			}
			protocol := protocolName(flow.Forward.Protocol)
			direction, clientIP, clientPort, remoteIP, remotePort, servicePort := classifyConnection(
				mode, flow.Forward, flow.Reverse, localIPs, lanNetworks,
			)
			if mode.IsHost() && direction == "outbound" &&
				hostProcessResolver.IsListening(protocol, clientIP, clientPort) {
				direction, servicePort = preferHostListeningService(
					protocol, direction, clientPort, servicePort, true,
				)
			}

			conn := Connection{
				ID:           connectionID(flow.FamilyType, flow.Forward),
				Mode:         mode,
				Direction:    direction,
				Protocol:     protocol,
				Src:          ipString(flow.Forward.SrcIP),
				Dst:          ipString(flow.Forward.DstIP),
				SrcPort:      portString(flow.Forward.SrcPort, protocol),
				DstPort:      portString(flow.Forward.DstPort, protocol),
				ReplySrc:     ipString(flow.Reverse.SrcIP),
				ReplyDst:     ipString(flow.Reverse.DstIP),
				ReplySrcPort: portString(flow.Reverse.SrcPort, protocol),
				ReplyDstPort: portString(flow.Reverse.DstPort, protocol),
				ClientIP:     clientIP,
				ClientPort:   clientPort,
				RemoteIP:     remoteIP,
				RemotePort:   remotePort,
				ServicePort:  servicePort,
				TTL:          int(flow.TimeOut),
				BytesUp:      int64(flow.Forward.Bytes),
				BytesDn:      int64(flow.Reverse.Bytes),
				PacketsUp:    flow.Forward.Packets,
				PacketsDn:    flow.Reverse.Packets,
				NAT:          isNATFlow(flow.Forward, flow.Reverse),
				DNSFlow:      isDNSFlow(protocol, flow.Forward.SrcPort, flow.Forward.DstPort),
				ObservedAt:   now,
			}
			if protocol == "tcp" && flow.ProtoInfo != nil {
				if tcpInfo, ok := flow.ProtoInfo.(*vnl.ProtoInfoTCP); ok {
					conn.State = tcpStateToString(tcpInfo.State)
				}
			}
			if mode.IsHost() {
				process := hostProcessResolver.Resolve(protocol, clientIP, clientPort, remoteIP, remotePort)
				conn.ProcessPID = process.PID
				conn.ProcessUID = process.UID
				conn.ProcessName = process.Name
				conn.ProcessUser = process.User
			}
			snapshot.Connections = append(snapshot.Connections, conn)
		}
	}

	if len(snapshot.Connections) == 0 && len(listErrors) == len(families) {
		return nil, fmt.Errorf("list conntrack tables: %w", errors.Join(listErrors...))
	}

	sort.Slice(snapshot.Connections, func(i, j int) bool {
		left := snapshot.Connections[i].BytesUp + snapshot.Connections[i].BytesDn
		right := snapshot.Connections[j].BytesUp + snapshot.Connections[j].BytesDn
		return left > right
	})
	return snapshot, nil
}

func conntrackAccountingEnabled() bool {
	data, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) != "0"
}

func protocolName(protocol uint8) string {
	switch protocol {
	case unix.IPPROTO_TCP:
		return "tcp"
	case unix.IPPROTO_UDP:
		return "udp"
	case unix.IPPROTO_ICMP:
		return "icmp"
	case unix.IPPROTO_ICMPV6:
		return "icmpv6"
	default:
		return fmt.Sprintf("%d", protocol)
	}
}

func portString(port uint16, protocol string) string {
	if protocol == "icmp" || protocol == "icmpv6" || port == 0 {
		return ""
	}
	return fmt.Sprintf("%d", port)
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func connectionID(family uint8, tuple vnl.IPTuple) string {
	raw := fmt.Sprintf("%d|%d|%s|%d|%s|%d", family, tuple.Protocol, tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16]) // 128-bit: negligible birthday collision probability
}

func preferHostListeningService(protocol, direction, localPort, servicePort string, listening bool) (string, string) {
	if strings.EqualFold(protocol, "tcp") && direction == "outbound" && listening && localPort != "" {
		return "inbound", localPort
	}
	return direction, servicePort
}

func classifyConnection(
	mode model.OperatingMode,
	forward vnl.IPTuple,
	reverse vnl.IPTuple,
	localIPs map[string]struct{},
	lanNetworks []*net.IPNet,
) (direction, clientIP, clientPort, remoteIP, remotePort, servicePort string) {
	fwdSrc := ipString(forward.SrcIP)
	fwdDst := ipString(forward.DstIP)
	revSrc := ipString(reverse.SrcIP)
	revDst := ipString(reverse.DstIP)
	protocol := protocolName(forward.Protocol)
	fwdSrcPort := portString(forward.SrcPort, protocol)
	fwdDstPort := portString(forward.DstPort, protocol)
	revSrcPort := portString(reverse.SrcPort, protocol)
	revDstPort := portString(reverse.DstPort, protocol)

	if mode.IsGateway() {
		srcLAN := ipInNetworks(forward.SrcIP, lanNetworks)
		dstLAN := ipInNetworks(forward.DstIP, lanNetworks)
		revSrcLAN := ipInNetworks(reverse.SrcIP, lanNetworks)
		revDstLAN := ipInNetworks(reverse.DstIP, lanNetworks)

		switch {
		case isLocalIP(fwdSrc, localIPs):
			// A gateway address may itself belong to a managed LAN prefix. Prefer
			// exact local ownership over topology membership so DNS probes and
			// other traffic created by the gateway are not reported as lateral or
			// inbound client traffic.
			return "local-outbound", fwdSrc, fwdSrcPort, fwdDst, fwdDstPort, fwdDstPort
		case revSrcLAN && isLocalIP(fwdDst, localIPs) && isNATFlow(forward, reverse):
			// DNAT/port-forward: the original destination is the local WAN
			// address, while the reverse source reveals the protected LAN
			// endpoint. This must remain ahead of the generic local-inbound case.
			return "inbound", revSrc, revSrcPort, fwdSrc, fwdSrcPort, revSrcPort
		case isLocalIP(fwdDst, localIPs):
			return "local-inbound", fwdDst, fwdDstPort, fwdSrc, fwdSrcPort, fwdDstPort
		case srcLAN && dstLAN:
			return "lateral", fwdSrc, fwdSrcPort, fwdDst, fwdDstPort, fwdDstPort
		case srcLAN:
			return "outbound", fwdSrc, fwdSrcPort, fwdDst, fwdDstPort, fwdDstPort
		case dstLAN:
			return "inbound", fwdDst, fwdDstPort, fwdSrc, fwdSrcPort, fwdDstPort
		case revSrcLAN:
			// DNAT/port-forward: the original destination is the WAN address,
			// while the reverse source reveals the protected LAN endpoint.
			return "inbound", revSrc, revSrcPort, fwdSrc, fwdSrcPort, revSrcPort
		case revDstLAN:
			return "outbound", revDst, revDstPort, fwdDst, fwdDstPort, fwdDstPort
		default:
			return "transit", fwdSrc, fwdSrcPort, fwdDst, fwdDstPort, fwdDstPort
		}
	}

	srcLocal := isLocalIP(fwdSrc, localIPs)
	dstLocal := isLocalIP(fwdDst, localIPs)
	switch {
	case srcLocal && dstLocal:
		return "local", fwdSrc, fwdSrcPort, fwdDst, fwdDstPort, fwdDstPort
	case srcLocal:
		return "outbound", fwdSrc, fwdSrcPort, fwdDst, fwdDstPort, fwdDstPort
	case dstLocal:
		return "inbound", fwdDst, fwdDstPort, fwdSrc, fwdSrcPort, fwdDstPort
	default:
		return "unknown", fwdSrc, fwdSrcPort, fwdDst, fwdDstPort, fwdDstPort
	}
}

func localInterfaceIPs() map[string]struct{} {
	result := make(map[string]struct{})
	links, err := vnl.LinkList()
	if err != nil {
		slog.Debug("conntrack: could not list local interfaces", "err", err)
		return result
	}
	for _, link := range links {
		addrs, err := vnl.AddrList(link, vnl.FAMILY_ALL)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if addr.IP != nil {
				result[addr.IP.String()] = struct{}{}
			}
		}
	}
	return result
}

func interfaceNetworks(name string) []*net.IPNet {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	link, err := vnl.LinkByName(name)
	if err != nil {
		slog.Debug("conntrack: LAN interface not found", "interface", name, "err", err)
		return nil
	}
	addrs, err := vnl.AddrList(link, vnl.FAMILY_ALL)
	if err != nil {
		slog.Debug("conntrack: could not read LAN prefixes", "interface", name, "err", err)
		return nil
	}
	result := make([]*net.IPNet, 0, len(addrs))
	for _, addr := range addrs {
		// Link-local prefixes are scoped by interface. Treating the repeated
		// fe80::/64 (or IPv4 autoconfiguration range) as a global protected
		// network would falsely merge unrelated LAN, VLAN and WAN endpoints.
		if addr.IPNet != nil && addr.IP != nil && !addr.IP.IsLinkLocalUnicast() {
			result = append(result, addr.IPNet)
		}
	}
	return result
}

func uniqueInterfaceNames(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func interfaceNetworkSet(interfaces []string) []*net.IPNet {
	result := make([]*net.IPNet, 0, len(interfaces)*2)
	for _, name := range interfaces {
		result = append(result, interfaceNetworks(name)...)
	}
	return result
}

func parseNetworkSet(values []string) []*net.IPNet {
	result := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(strings.TrimSpace(value))
		if err != nil || network == nil || network.IP.IsUnspecified() || network.IP.IsMulticast() {
			continue
		}
		result = append(result, network)
	}
	return result
}

func networkStrings(networks []*net.IPNet) []string {
	result := make([]string, 0, len(networks))
	seen := make(map[string]struct{}, len(networks))
	for _, network := range networks {
		if network == nil {
			continue
		}
		value := network.String()
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func isLocalIP(ip string, localIPs map[string]struct{}) bool {
	_, ok := localIPs[ip]
	return ok
}

func ipInNetworks(ip net.IP, networks []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func isNATFlow(forward, reverse vnl.IPTuple) bool {
	// Without NAT, the reverse tuple is the exact inversion of the original.
	return !forward.SrcIP.Equal(reverse.DstIP) ||
		!forward.DstIP.Equal(reverse.SrcIP) ||
		forward.SrcPort != reverse.DstPort ||
		forward.DstPort != reverse.SrcPort
}

func isDNSFlow(protocol string, srcPort, dstPort uint16) bool {
	return (protocol == "udp" || protocol == "tcp") && (srcPort == 53 || dstPort == 53)
}

// tcpStateToString maps the kernel conntrack TCP state to a readable string.
func tcpStateToString(state uint8) string {
	switch state {
	case nl.TCP_CONNTRACK_NONE:
		return "NONE"
	case nl.TCP_CONNTRACK_SYN_SENT:
		return "SYN_SENT"
	case nl.TCP_CONNTRACK_SYN_RECV:
		return "SYN_RECV"
	case nl.TCP_CONNTRACK_ESTABLISHED:
		return "ESTABLISHED"
	case nl.TCP_CONNTRACK_FIN_WAIT:
		return "FIN_WAIT"
	case nl.TCP_CONNTRACK_CLOSE_WAIT:
		return "CLOSE_WAIT"
	case nl.TCP_CONNTRACK_LAST_ACK:
		return "LAST_ACK"
	case nl.TCP_CONNTRACK_TIME_WAIT:
		return "TIME_WAIT"
	case nl.TCP_CONNTRACK_CLOSE:
		return "CLOSE"
	case nl.TCP_CONNTRACK_LISTEN:
		return "LISTEN"
	default:
		return "UNKNOWN"
	}
}
