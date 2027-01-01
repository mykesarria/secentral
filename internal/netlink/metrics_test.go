package netlink

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAddConntrackProtocolCountsAllProtocolStates(t *testing.T) {
	var stats ConntrackStats
	addConntrackProtocol(&stats, unix.IPPROTO_TCP)
	addConntrackProtocol(&stats, unix.IPPROTO_TCP)
	addConntrackProtocol(&stats, unix.IPPROTO_UDP)
	addConntrackProtocol(&stats, unix.IPPROTO_ICMP)

	if stats.Total != 4 || stats.TCP != 2 || stats.UDP != 1 {
		t.Fatalf("unexpected conntrack protocol totals: %+v", stats)
	}
}

func TestParseActiveSockets(t *testing.T) {
	input := "sockets: used 321\nTCP: inuse 10 orphan 0 tw 3 alloc 20 mem 4\n"
	if got := parseActiveSockets(strings.NewReader(input)); got != 321 {
		t.Fatalf("active sockets = %d, want 321", got)
	}
}

func TestParsePingSummary(t *testing.T) {
	input := []byte("3 packets transmitted, 3 received, 0% packet loss, time 2003ms\n" +
		"rtt min/avg/max/mdev = 0.423/0.578/0.701/0.114 ms\n")
	rtt, loss, ready := parsePingSummary(input)
	if !ready || rtt != 0.578 || loss != 0 {
		t.Fatalf("probe = ready:%v rtt:%v loss:%v", ready, rtt, loss)
	}
}

func TestParsePingSummaryKeepsFullLossAvailable(t *testing.T) {
	_, loss, ready := parsePingSummary([]byte(
		"3 packets transmitted, 0 received, 100% packet loss, time 2044ms\n",
	))
	if !ready || loss != 100 {
		t.Fatalf("full-loss probe = ready:%v loss:%v", ready, loss)
	}
}

func TestMonotonicDeltaRejectsCounterReset(t *testing.T) {
	if got := monotonicDelta(150, 100); got != 50 {
		t.Fatalf("normal delta = %d, want 50", got)
	}
	if got := monotonicDelta(10, 100); got != 0 {
		t.Fatalf("reset delta = %d, want 0", got)
	}
}

func TestIsWholeDiskDevice(t *testing.T) {
	tests := map[string]bool{
		"sda":       true,
		"sda1":      false,
		"vda":       true,
		"vda2":      false,
		"xvda":      true,
		"xvda1":     false,
		"nvme0n1":   true,
		"nvme0n1p1": false,
		"mmcblk0":   true,
		"mmcblk0p2": false,
		"loop0":     false,
	}
	for device, want := range tests {
		if got := isWholeDiskDevice(device); got != want {
			t.Errorf("isWholeDiskDevice(%q) = %v, want %v", device, got, want)
		}
	}
}
