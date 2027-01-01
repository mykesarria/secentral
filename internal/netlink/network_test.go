package netlink

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	vnl "github.com/vishvananda/netlink"
)

func TestIsUnicastNeighborRejectsProtocolMulticast(t *testing.T) {
	tests := []struct {
		name  string
		ip    string
		mac   string
		state int
		want  bool
	}{
		{"gateway", "192.168.122.1", "52:54:00:12:34:56", vnl.NUD_REACHABLE, true},
		{"igmp", "224.0.0.22", "01:00:5e:00:00:16", vnl.NUD_NOARP, false},
		{"mdns-v4", "224.0.0.251", "01:00:5e:00:00:fb", vnl.NUD_NOARP, false},
		{"all-routers-v6", "ff02::2", "33:33:00:00:00:02", vnl.NUD_NOARP, false},
		{"mdns-v6", "ff02::fb", "33:33:00:00:00:fb", vnl.NUD_NOARP, false},
		{"failed", "192.168.122.44", "52:54:00:11:22:33", vnl.NUD_FAILED, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := isUnicastNeighbor(net.ParseIP(test.ip), mustMAC(t, test.mac), test.state)
			if got != test.want {
				t.Fatalf("isUnicastNeighbor() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestReadDNSMasqLeasesKeepsUnknownExpiryUnset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.leases")
	data := "0 52:54:00:11:22:33 192.168.1.10 printer *\n1760000000 52:54:00:44:55:66 192.168.1.20 phone client\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	leases, err := ReadDNSMasqLeases(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 2 {
		t.Fatalf("got %d leases", len(leases))
	}
	if leases[0].ExpiresAt != nil {
		t.Fatal("zero/unknown dnsmasq expiry must stay unset")
	}
	if leases[1].ExpiresAt == nil {
		t.Fatal("positive expiry must be parsed")
	}
}

func mustMAC(t *testing.T, value string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(value)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}
