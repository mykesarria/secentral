package main

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func testIPv4TCPPacket(src, dst [4]byte, srcPort, dstPort uint16, flags byte) []byte {
	packet := make([]byte, 40)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 6
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	binary.BigEndian.PutUint16(packet[20:22], srcPort)
	binary.BigEndian.PutUint16(packet[22:24], dstPort)
	packet[32] = 0x50
	packet[33] = flags
	return packet
}

func TestParseAndIdentifyFirewallTCPProbe(t *testing.T) {
	prefixText := "SCFW1|default-input|input|drop|default-policy"
	prefix, ok := parseFirewallEventPrefix(&prefixText)
	if !ok {
		t.Fatal("valid SECENTRAL prefix was rejected")
	}
	packet, ok := parseFirewallPacket(testIPv4TCPPacket(
		[4]byte{203, 0, 113, 10}, [4]byte{192, 0, 2, 1}, 43120, 22, 0x02,
	))
	if !ok {
		t.Fatal("valid IPv4 TCP packet was rejected")
	}
	if packet.Protocol != "tcp" || packet.Src != "203.0.113.10" || packet.DstPort != "22" || packet.TCPFlags != "SYN" {
		t.Fatalf("unexpected packet decode: %+v", packet)
	}
	kind, label := identifyFirewallEvent(prefix, packet)
	if kind != "tcp-syn" || label != "Tentativa TCP SYN bloqueada pela política padrão" {
		t.Fatalf("unexpected identification %q/%q", kind, label)
	}
	if direction := classifyFirewallEventDirection(Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0"}, map[string]struct{}{"lan0": {}}, "input", "wan0", ""); direction != "local-inbound" {
		t.Fatalf("direction = %q, want local-inbound", direction)
	}
}

func TestClassifyFirewallEventDirectionGatewayForwarding(t *testing.T) {
	cfg := Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0"}
	tests := []struct {
		name string
		in   string
		out  string
		want string
	}{
		{name: "LAN to WAN", in: "lan0", out: "wan0", want: "outbound"},
		{name: "WAN to LAN", in: "wan0", out: "lan0", want: "inbound"},
		{name: "LAN lateral", in: "lan0", out: "lan0", want: "lateral"},
		{name: "LAN to VLAN lateral", in: "lan0", out: "lan0.20", want: "lateral"},
		{name: "VLAN to WAN", in: "lan0.20", out: "wan0", want: "outbound"},
		{name: "unmanaged transit", in: "dmz0", out: "wan0", want: "transit"},
	}
	internalIfaces := map[string]struct{}{"lan0": {}, "lan0.20": {}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyFirewallEventDirection(cfg, internalIfaces, "forward", test.in, test.out); got != test.want {
				t.Fatalf("direction = %q, want %q", got, test.want)
			}
		})
	}
}

func TestFirewallEventCollectorAggregatesTenSecondWindow(t *testing.T) {
	collector := NewFirewallEventCollector(Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0"})
	// Anchor 'now' to the start of the current 10-second window so that
	// both events (now and now+1s) always land in the same bucket,
	// regardless of the wall-clock second the test happens to run in.
	now := time.Now().UTC().Truncate(firewallEventWindow)
	event := model.FirewallEvent{
		Mode: model.ModeGateway, Direction: "local-inbound", Family: "ipv4", Protocol: "tcp",
		Src: "203.0.113.10", SrcPort: "43120", Dst: "192.0.2.1", DstPort: "22",
		RuleID: "default-input", Chain: "input", Action: "drop", Kind: "default-policy",
		FirstSeen: now, LastSeen: now, Count: 1, Bytes: 40,
	}
	collector.add(event)
	event.FirstSeen = now.Add(time.Second)
	event.LastSeen = event.FirstSeen
	collector.add(event)
	snapshot := collector.Snapshot(now.Add(-time.Minute), 10)
	if len(snapshot.Events) != 1 {
		t.Fatalf("events = %d, want one aggregate", len(snapshot.Events))
	}
	if snapshot.Events[0].Count != 2 || snapshot.Events[0].Bytes != 80 {
		t.Fatalf("unexpected aggregate: %+v", snapshot.Events[0])
	}
}
