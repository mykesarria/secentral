package netlink

import (
	"net"
	"testing"

	"github.com/secentral/secentral/internal/model"
	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func tcpTuple(src string, srcPort uint16, dst string, dstPort uint16) vnl.IPTuple {
	return vnl.IPTuple{
		SrcIP:    net.ParseIP(src),
		DstIP:    net.ParseIP(dst),
		SrcPort:  srcPort,
		DstPort:  dstPort,
		Protocol: unix.IPPROTO_TCP,
	}
}

func mustNetwork(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("parse network %q: %v", cidr, err)
	}
	return network
}

func TestClassifyConnectionHostOutbound(t *testing.T) {
	forward := tcpTuple("10.0.0.12", 51000, "203.0.113.20", 443)
	reverse := tcpTuple("203.0.113.20", 443, "10.0.0.12", 51000)
	locals := map[string]struct{}{"10.0.0.12": {}}

	direction, clientIP, clientPort, remoteIP, remotePort, servicePort := classifyConnection(
		model.ModeHost, forward, reverse, locals, nil,
	)

	if direction != "outbound" {
		t.Fatalf("direction = %q, want outbound", direction)
	}
	if clientIP != "10.0.0.12" || clientPort != "51000" {
		t.Fatalf("protected endpoint = %s:%s", clientIP, clientPort)
	}
	if remoteIP != "203.0.113.20" || remotePort != "443" || servicePort != "443" {
		t.Fatalf("remote/service = %s:%s service=%s", remoteIP, remotePort, servicePort)
	}
}

func TestClassifyConnectionGatewayOutbound(t *testing.T) {
	forward := tcpTuple("192.168.50.25", 53000, "198.51.100.10", 443)
	reverse := tcpTuple("198.51.100.10", 443, "203.0.113.2", 53000)

	direction, clientIP, clientPort, remoteIP, remotePort, servicePort := classifyConnection(
		model.ModeGateway, forward, reverse, nil, []*net.IPNet{mustNetwork(t, "192.168.50.0/24")},
	)

	if direction != "outbound" {
		t.Fatalf("direction = %q, want outbound", direction)
	}
	if clientIP != "192.168.50.25" || clientPort != "53000" {
		t.Fatalf("protected endpoint = %s:%s", clientIP, clientPort)
	}
	if remoteIP != "198.51.100.10" || remotePort != "443" || servicePort != "443" {
		t.Fatalf("remote/service = %s:%s service=%s", remoteIP, remotePort, servicePort)
	}
}

func TestClassifyConnectionGatewayDNATInbound(t *testing.T) {
	forward := tcpTuple("198.51.100.44", 55000, "203.0.113.2", 443)
	reverse := tcpTuple("192.168.50.10", 8443, "198.51.100.44", 55000)
	locals := map[string]struct{}{"203.0.113.2": {}}

	direction, clientIP, clientPort, remoteIP, remotePort, servicePort := classifyConnection(
		model.ModeGateway, forward, reverse, locals, []*net.IPNet{mustNetwork(t, "192.168.50.0/24")},
	)

	if direction != "inbound" {
		t.Fatalf("direction = %q, want inbound", direction)
	}
	if clientIP != "192.168.50.10" || clientPort != "8443" {
		t.Fatalf("protected endpoint = %s:%s, want 192.168.50.10:8443", clientIP, clientPort)
	}
	if remoteIP != "198.51.100.44" || remotePort != "55000" {
		t.Fatalf("remote endpoint = %s:%s", remoteIP, remotePort)
	}
	if servicePort != "8443" {
		t.Fatalf("service port = %q, want 8443", servicePort)
	}
	if !isNATFlow(forward, reverse) {
		t.Fatal("expected DNAT flow to be detected as NAT")
	}
}

func TestClassifyConnectionGatewayLocalWANToLAN(t *testing.T) {
	forward := tcpTuple("172.16.50.43", 38700, "10.0.0.53", 53)
	reverse := tcpTuple("10.0.0.53", 53, "172.16.50.43", 38700)
	locals := map[string]struct{}{"172.16.50.43": {}}

	direction, clientIP, _, remoteIP, _, _ := classifyConnection(
		model.ModeGateway, forward, reverse, locals, []*net.IPNet{mustNetwork(t, "192.168.10.0/24")},
	)
	if direction != "local-outbound" {
		t.Fatalf("direction = %q, want local-outbound", direction)
	}
	if clientIP != "172.16.50.43" || remoteIP != "10.0.0.53" {
		t.Fatalf("client/remote = %s/%s, want 172.16.50.43/10.0.0.53", clientIP, remoteIP)
	}
}

func TestClassifyConnectionGatewayLocalLANToLAN(t *testing.T) {
	forward := tcpTuple("192.168.10.1", 38658, "10.0.0.54", 53)
	reverse := tcpTuple("10.0.0.54", 53, "192.168.10.1", 38658)
	locals := map[string]struct{}{"192.168.10.1": {}}

	direction, _, _, _, _, _ := classifyConnection(
		model.ModeGateway, forward, reverse, locals, []*net.IPNet{mustNetwork(t, "192.168.10.0/24")},
	)
	if direction != "local-outbound" {
		t.Fatalf("direction = %q, want local-outbound", direction)
	}
}

func TestClassifyConnectionGatewayLANToLocalService(t *testing.T) {
	forward := tcpTuple("10.0.0.53", 53000, "192.168.10.1", 53)
	reverse := tcpTuple("192.168.10.1", 53, "10.0.0.53", 53000)
	locals := map[string]struct{}{"192.168.10.1": {}}

	direction, _, _, _, _, _ := classifyConnection(
		model.ModeGateway, forward, reverse, locals, []*net.IPNet{mustNetwork(t, "192.168.10.0/24")},
	)
	if direction != "local-inbound" {
		t.Fatalf("direction = %q, want local-inbound", direction)
	}
}

func TestClassifyConnectionGatewayIPv6Lateral(t *testing.T) {
	forward := tcpTuple("2001:db8:50::25", 53000, "2001:db8:50::80", 8443)
	reverse := tcpTuple("2001:db8:50::80", 8443, "2001:db8:50::25", 53000)

	direction, clientIP, clientPort, remoteIP, remotePort, servicePort := classifyConnection(
		model.ModeGateway, forward, reverse, nil, []*net.IPNet{mustNetwork(t, "2001:db8:50::/64")},
	)
	if direction != "lateral" {
		t.Fatalf("direction = %q, want lateral", direction)
	}
	if clientIP != "2001:db8:50::25" || clientPort != "53000" || remoteIP != "2001:db8:50::80" || remotePort != "8443" || servicePort != "8443" {
		t.Fatalf("lateral endpoints = %s:%s -> %s:%s service=%s", clientIP, clientPort, remoteIP, remotePort, servicePort)
	}
}

func TestClassifyConnectionGatewayInterVLANIsLateral(t *testing.T) {
	forward := tcpTuple("192.168.10.25", 53000, "192.168.20.80", 8443)
	reverse := tcpTuple("192.168.20.80", 8443, "192.168.10.25", 53000)

	direction, clientIP, _, remoteIP, _, _ := classifyConnection(
		model.ModeGateway, forward, reverse, nil, []*net.IPNet{
			mustNetwork(t, "192.168.10.0/24"), mustNetwork(t, "192.168.20.0/24"),
		},
	)
	if direction != "lateral" {
		t.Fatalf("direction = %q, want lateral", direction)
	}
	if clientIP != "192.168.10.25" || remoteIP != "192.168.20.80" {
		t.Fatalf("inter-VLAN endpoints = %s -> %s", clientIP, remoteIP)
	}
}

func TestClassifyConnectionGatewayExternalTransit(t *testing.T) {
	forward := tcpTuple("198.51.100.20", 51000, "203.0.113.80", 443)
	reverse := tcpTuple("203.0.113.80", 443, "198.51.100.20", 51000)

	direction, clientIP, _, remoteIP, _, _ := classifyConnection(
		model.ModeGateway, forward, reverse, nil, []*net.IPNet{mustNetwork(t, "192.168.50.0/24")},
	)
	if direction != "transit" {
		t.Fatalf("direction = %q, want transit", direction)
	}
	if clientIP != "198.51.100.20" || remoteIP != "203.0.113.80" {
		t.Fatalf("transit endpoints = %s -> %s", clientIP, remoteIP)
	}
}

func TestIsNATFlowFalseForExactReverse(t *testing.T) {
	forward := tcpTuple("10.0.0.12", 51000, "203.0.113.20", 443)
	reverse := tcpTuple("203.0.113.20", 443, "10.0.0.12", 51000)
	if isNATFlow(forward, reverse) {
		t.Fatal("exactly reversed tuple must not be classified as NAT")
	}
}

func TestPreferHostListeningServiceCorrectsReversedServerTuple(t *testing.T) {
	direction, servicePort := preferHostListeningService("tcp", "outbound", "22", "36494", true)
	if direction != "inbound" || servicePort != "22" {
		t.Fatalf("direction/service = %s/%s, want inbound/22", direction, servicePort)
	}
}

func TestPreferHostListeningServicePreservesClientFlow(t *testing.T) {
	direction, servicePort := preferHostListeningService("tcp", "outbound", "51000", "443", false)
	if direction != "outbound" || servicePort != "443" {
		t.Fatalf("direction/service = %s/%s, want outbound/443", direction, servicePort)
	}
}

func TestNetworkStringsAreStableAndUnique(t *testing.T) {
	networks := []*net.IPNet{
		mustNetwork(t, "192.168.50.0/24"),
		mustNetwork(t, "2001:db8:50::/64"),
		mustNetwork(t, "192.168.50.0/24"),
		nil,
	}
	got := networkStrings(networks)
	if len(got) != 2 || got[0] != "192.168.50.0/24" || got[1] != "2001:db8:50::/64" {
		t.Fatalf("networkStrings = %#v", got)
	}
}
