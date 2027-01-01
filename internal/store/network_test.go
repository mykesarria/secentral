package store

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/secentral/secentral/internal/model"
)

func TestNetworkTopologyConfigurationRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "network.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	profile := model.InterfaceProfile{
		Name: "eth0.20", Role: "lan", DisplayName: "LAN administrativa",
		LinkManaged: true, AdminUp: true, MTU: 1450,
	}
	if err := db.SaveInterfaceProfile(profile); err != nil {
		t.Fatal(err)
	}
	profiles, err := db.ListInterfaceProfiles()
	if err != nil {
		t.Fatal(err)
	}
	got := profiles[profile.Name]
	if !got.LinkManaged || !got.AdminUp || got.MTU != 1450 || got.Role != "lan" {
		t.Fatalf("unexpected interface profile: %+v", got)
	}

	vlan := model.VLANConfig{Name: "eth0.20", Parent: "eth0", VLANID: 20, MTU: 1450,
		IPv4: []string{"192.168.20.1/24"}, IPv6: []string{"2001:db8:20::1/64"}, AdminUp: true}
	if err := db.SaveVLANConfig(vlan); err != nil {
		t.Fatal(err)
	}
	vlans, err := db.ListVLANConfigs()
	if err != nil {
		t.Fatal(err)
	}
	if len(vlans) != 1 || !reflect.DeepEqual(vlans[0], vlan) {
		t.Fatalf("unexpected VLAN configuration: %+v", vlans)
	}
	if err := db.DeleteVLANConfig(vlan.Name); err != nil {
		t.Fatal(err)
	}

	virtual := model.VirtualInterfaceConfig{Name: "br-lan", Kind: "bridge",
		Members: []string{"eth1"}, MTU: 1500, IPv4: []string{"10.10.0.1/24"}, AdminUp: true}
	if err := db.SaveVirtualInterfaceConfig(virtual); err != nil {
		t.Fatal(err)
	}
	virtuals, err := db.ListVirtualInterfaceConfigs()
	if err != nil {
		t.Fatal(err)
	}
	if len(virtuals) != 1 || !reflect.DeepEqual(virtuals[0], virtual) {
		t.Fatalf("unexpected virtual interface configuration: %+v", virtuals)
	}
	if err := db.DeleteVirtualInterfaceConfig(virtual.Name); err != nil {
		t.Fatal(err)
	}

	gateway := model.ManagedGateway{ID: "gateway-wan", Name: "WAN principal",
		Family: "ipv4", Address: "192.168.122.1", Interface: "eth0", Metric: 10,
		Enabled: true, Description: "Saída principal"}
	if err := db.SaveManagedGateway(gateway); err != nil {
		t.Fatal(err)
	}
	gateways, err := db.ListManagedGateways()
	if err != nil {
		t.Fatal(err)
	}
	if len(gateways) != 1 || gateways[0].ID != gateway.ID ||
		gateways[0].Name != gateway.Name || gateways[0].Address != gateway.Address ||
		gateways[0].Metric != gateway.Metric || !gateways[0].Enabled {
		t.Fatalf("unexpected managed gateway: %+v", gateways)
	}
	if err := db.DeleteManagedGateway(gateway.ID); err != nil {
		t.Fatal(err)
	}
}

func TestMultiNetworkDHCPRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "dhcp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{
		{ID: "vlan-10", Name: "Usuários", Enabled: true, Interface: "eth0.10",
			RangeStart: "192.168.10.20", RangeEnd: "192.168.10.200",
			Netmask: "255.255.255.0", Gateway: "192.168.10.1", DNS: []string{"192.168.10.1"},
			Domain: "usuarios.lan", LeaseTimeMinutes: 720, Authoritative: true,
			IPv6Mode: "stateless", IPv6PrefixLength: 64, IPv6DNS: []string{"fd00:10::1"}},
		{ID: "vlan-20", Name: "Câmeras e IoT", Enabled: true, Interface: "eth0.20",
			RangeStart: "192.168.20.20", RangeEnd: "192.168.20.200",
			Netmask: "255.255.255.0", Gateway: "192.168.20.1", DNS: []string{},
			Domain: "iot.lan", LeaseTimeMinutes: 1440, Authoritative: true,
			IPv6Mode: "off", IPv6PrefixLength: 64, IPv6DNS: []string{}},
	}}
	if err := db.SaveDHCPConfig(config); err != nil {
		t.Fatal(err)
	}
	reservation := model.DHCPReservation{ID: "camera-1", ScopeID: "vlan-20",
		Hostname: "camera-portao", MAC: "52:54:00:11:22:33", IPv4: "192.168.20.50",
		DUID: "00:04:aa:bb:cc:dd", IPv6: "::50", DeviceType: "camera"}
	if err := db.SaveDHCPReservation(reservation); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.LoadDHCPConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Enabled || len(loaded.Scopes) != 2 || len(loaded.Reservations) != 1 {
		t.Fatalf("unexpected DHCP configuration: %+v", loaded)
	}
	if loaded.Reservations[0].ScopeID != "vlan-20" || loaded.Reservations[0].IPv6 != "::50" ||
		loaded.Reservations[0].DeviceType != "camera" {
		t.Fatalf("unexpected DHCP reservation: %+v", loaded.Reservations[0])
	}
	if loaded.Scopes[1].DNS == nil || loaded.Scopes[1].IPv6DNS == nil || loaded.DNS == nil || loaded.Reservations == nil {
		t.Fatalf("DHCP API collections must be empty arrays, not null: %+v", loaded)
	}
}
