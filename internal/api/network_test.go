package api

import (
	"strings"
	"testing"

	"github.com/secentral/secentral/internal/model"
)

func TestValidObservedDeviceRejectsProtocolMulticast(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		mac  string
		want bool
	}{
		{"qemu gateway", "192.168.122.1", "52:54:00:12:34:56", true},
		{"igmp", "224.0.0.22", "01:00:5e:00:00:16", false},
		{"ssdp", "239.255.255.250", "01:00:5e:7f:ff:fa", false},
		{"ipv6 routers", "ff02::2", "33:33:00:00:00:02", false},
		{"zero mac", "192.168.122.50", "00:00:00:00:00:00", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validObservedDevice(test.ip, test.mac); got != test.want {
				t.Fatalf("validObservedDevice() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDHCPLocalResolverRequiredOnlyForEnabledGatewayDNS(t *testing.T) {
	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{{
		Enabled: true, Gateway: "192.168.20.1", DNS: []string{"192.168.20.1"},
	}}}
	if !dhcpLocalResolverRequired(config) {
		t.Fatal("enabled DHCP gateway DNS dependency was not detected")
	}
	config.Scopes[0].DNS = []string{"9.9.9.9", "1.1.1.1"}
	if dhcpLocalResolverRequired(config) {
		t.Fatal("external DHCP DNS was treated as a local resolver dependency")
	}
	config.Scopes[0].DNS = []string{"192.168.20.1"}
	config.Scopes[0].Enabled = false
	if dhcpLocalResolverRequired(config) {
		t.Fatal("disabled DHCP scope created a resolver dependency")
	}
}

func TestDHCPLocalResolverRequiredForImplicitGatewayDNS(t *testing.T) {
	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{{
		Enabled: true, Gateway: "192.168.20.1", DNS: []string{},
	}}}
	if !dhcpLocalResolverRequired(config) {
		t.Fatal("empty DNS list is rendered as the scope gateway and must require Unbound")
	}
}

func TestValidStoredDeviceRejectsLegacyMulticastRows(t *testing.T) {
	valid := model.NetworkDevice{
		MAC: "52:54:00:12:34:56", IPv4: "192.168.122.1", IPv6: []string{"fe80::5054:ff:fe12:3456"},
	}
	if !validStoredDevice(valid) {
		t.Fatal("real unicast neighbor should remain in inventory")
	}
	legacy := model.NetworkDevice{
		MAC: "52:54:00:12:34:56", IPv4: "230.10.20.30",
	}
	if validStoredDevice(legacy) {
		t.Fatal("legacy multicast address must be removed from inventory")
	}
}

func TestValidateGatewayAgainstSnapshot(t *testing.T) {
	snapshot := model.NetworkSnapshot{Interfaces: []model.NetworkInterface{{
		Name: "eth0", AdminUp: true, Carrier: true, Status: "up",
		IPv4: []string{"192.168.10.2/24"}, IPv6: []string{"fe80::2/64"},
	}}}
	valid := model.ManagedGateway{Name: "WAN", Family: "ipv4", Address: "192.168.10.1",
		Interface: "eth0", Metric: 10, Enabled: true}
	if err := validateManagedGateway(valid); err != nil {
		t.Fatal(err)
	}
	if err := validateGatewayAgainstSnapshot(valid, snapshot); err != nil {
		t.Fatalf("valid directly connected gateway rejected: %v", err)
	}

	outside := valid
	outside.Address = "192.168.20.1"
	if err := validateGatewayAgainstSnapshot(outside, snapshot); err == nil {
		t.Fatal("gateway outside the connected subnet must be rejected")
	}

	local := valid
	local.Address = "192.168.10.2"
	if err := validateGatewayAgainstSnapshot(local, snapshot); err == nil {
		t.Fatal("interface address cannot be its own gateway")
	}
}

func TestDesiredManagedRoutesIncludesGatewaysAndDeduplicates(t *testing.T) {
	stored := model.StoredRoute{ManagedRoute: model.ManagedRoute{ID: "legacy-default",
		Family: "ipv4", Destination: "0.0.0.0/0", Gateway: "192.168.10.1",
		Interface: "eth0", Metric: 10, Enabled: true}}
	gateway := model.ManagedGateway{ID: "wan", Family: "ipv4", Address: "192.168.10.1",
		Interface: "eth0", Metric: 10, Enabled: true}
	routes := desiredManagedRoutes([]model.StoredRoute{stored}, []model.ManagedGateway{gateway})
	if len(routes) != 1 {
		t.Fatalf("expected equivalent legacy route and gateway to be deduplicated, got %d", len(routes))
	}
}

func TestGatewayStatusesReportsInstalledRoute(t *testing.T) {
	gateway := model.ManagedGateway{ID: "wan", Name: "WAN", Family: "ipv4",
		Address: "192.168.10.1", Interface: "eth0", Metric: 10, Enabled: true}
	snapshot := model.NetworkSnapshot{
		Interfaces: []model.NetworkInterface{{Name: "eth0", AdminUp: true, Carrier: true, Status: "up"}},
		Routes: []model.KernelRoute{{Family: "ipv4", Destination: "0.0.0.0/0",
			Gateway: "192.168.10.1", Interface: "eth0", Metric: 10, Managed: true}},
		Neighbors: []model.NetworkNeighbor{{IP: "192.168.10.1", Interface: "eth0", State: "reachable"}},
	}
	statuses := gatewayStatuses([]model.ManagedGateway{gateway}, snapshot)
	if len(statuses) != 1 || statuses[0].State != "ready" || !statuses[0].Installed ||
		statuses[0].NeighborState != "reachable" {
		t.Fatalf("unexpected gateway status: %+v", statuses)
	}
}

func TestOnlyHostAndWANRolesAreUnique(t *testing.T) {
	profiles := map[string]model.InterfaceProfile{
		"enp1s0": {Name: "enp1s0", Role: "wan"},
		"enp2s0": {Name: "enp2s0", Role: "lan"},
	}
	if err := validateUniquePrimaryInterfaceRole(profiles, "enp3s0", "wan"); err == nil {
		t.Fatal("second WAN role was accepted")
	}
	if err := validateUniquePrimaryInterfaceRole(profiles, "enp1s0", "wan"); err != nil {
		t.Fatalf("editing current WAN was rejected: %v", err)
	}
	if err := validateUniquePrimaryInterfaceRole(profiles, "enp3s0", "guest"); err != nil {
		t.Fatalf("non-primary role was incorrectly restricted: %v", err)
	}
	if err := validateUniquePrimaryInterfaceRole(profiles, "enp3s0", "lan"); err != nil {
		t.Fatalf("reusable LAN role was incorrectly restricted: %v", err)
	}
	if err := validateUniquePrimaryInterfaceRole(profiles, "enp4s0", "internal"); err != nil {
		t.Fatalf("generic internal role was incorrectly restricted: %v", err)
	}
}

func TestDHCPInterfaceEnabledSupportsMultiNetworkAndLegacy(t *testing.T) {
	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{
		{Interface: "enp43s0", Enabled: false},
		{Interface: "enp43s0.20", Enabled: true},
	}}
	if dhcpInterfaceEnabled(config, "enp43s0") {
		t.Fatal("disabled native scope was treated as active")
	}
	if !dhcpInterfaceEnabled(config, "enp43s0.20") {
		t.Fatal("enabled VLAN scope was not detected")
	}
	if !dhcpInterfaceEnabled(model.DHCPConfig{Interface: "lan0"}, "lan0") {
		t.Fatal("legacy DHCP interface was not detected")
	}
}

func TestValidateManagedVLANExplainsParentNameConflict(t *testing.T) {
	input := model.ManagedInterfaceConfig{
		Name: "enp43s0", Kind: "vlan", Parent: "enp43s0", VLANID: 20,
		MTU: 1500, Role: "lan", IPv4: []string{"10.77.20.1/24"},
	}
	err := validateManagedInterfaceConfig(&input)
	if err == nil || !strings.Contains(err.Error(), "use enp43s0.20") {
		t.Fatalf("expected a precise VLAN name suggestion, got %v", err)
	}
}

func TestNormalizeAddressPrefixesRejectsIPv4NetworkAddress(t *testing.T) {
	if _, err := normalizeAddressPrefixes([]string{"10.77.20.0/24"}, true); err == nil ||
		!strings.Contains(err.Error(), "endereço da rede") {
		t.Fatalf("expected network-address guidance, got %v", err)
	}
	values, err := normalizeAddressPrefixes([]string{"10.77.20.1/24"}, true)
	if err != nil || len(values) != 1 || values[0] != "10.77.20.1/24" {
		t.Fatalf("usable VLAN gateway rejected: values=%v err=%v", values, err)
	}
}
