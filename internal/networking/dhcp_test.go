package networking

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secentral/secentral/internal/model"
)

func TestValidateDHCPConfigRejectsInvalidPool(t *testing.T) {
	config := model.DHCPConfig{
		Enabled: true, Interface: "lo", RangeStart: "192.168.10.200",
		RangeEnd: "192.168.10.20", Netmask: "255.255.255.0",
		Gateway: "192.168.10.1", LeaseTimeMinutes: 720,
	}
	if err := ValidateDHCPConfig(config); err == nil {
		t.Fatal("expected reversed pool to fail")
	}
}

func TestWriteDNSMasqConfigRendersTaggedIPv4IPv6Scope(t *testing.T) {
	stubInterfaceLookup(t)
	bin := t.TempDir()
	dnsmasq := filepath.Join(bin, "dnsmasq")
	if err := os.WriteFile(dnsmasq, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{{
		ID: "vlan-10", Name: "Usuários", Enabled: true, Interface: "lo",
		RangeStart: "192.168.10.20", RangeEnd: "192.168.10.200",
		Netmask: "255.255.255.0", Gateway: "192.168.10.1",
		DNS: []string{"192.168.10.1"}, Domain: "usuarios.lan",
		LeaseTimeMinutes: 720, Authoritative: true, IPv6Mode: "stateful",
		IPv6RangeStart: "::100", IPv6RangeEnd: "::1fff", IPv6PrefixLength: 64,
		IPv6DNS: []string{"fd00:10::1"},
	}}, Reservations: []model.DHCPReservation{{
		ID: "host-1", ScopeID: "vlan-10", Hostname: "notebook",
		MAC: "52:54:00:11:22:33", IPv4: "192.168.10.50",
		DUID: "00:04:aa:bb:cc:dd", IPv6: "::50",
	}}}
	path := filepath.Join(t.TempDir(), "dnsmasq.conf")
	if err := WriteDNSMasqConfig(context.Background(), config, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{
		"user=dnsmasq",
		"dhcp-range=set:secentralvlan10,192.168.10.20,192.168.10.200,255.255.255.0,720m",
		"dhcp-option=tag:secentralvlan10,option:router,192.168.10.1",
		"dhcp-range=set:secentralvlan10,::100,::1fff,constructor:lo,64,720m",
		"dhcp-option=tag:secentralvlan10,option6:dns-server,[fd00:10::1]",
		"dhcp-host=id:00:04:aa:bb:cc:dd,tag:secentralvlan10,[::50],notebook,infinite",
		"enable-ra",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("generated dnsmasq config does not contain %q:\n%s", expected, text)
		}
	}
}

func TestValidateDHCPConfigRequiresDUIDForStaticIPv6(t *testing.T) {
	stubInterfaceLookup(t)
	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{{
		ID: "lan", Name: "LAN", Enabled: true, Interface: "lo",
		RangeStart: "192.168.10.20", RangeEnd: "192.168.10.200",
		Netmask: "255.255.255.0", Gateway: "192.168.10.1",
		LeaseTimeMinutes: 720, IPv6Mode: "slaac", IPv6PrefixLength: 64,
	}}, Reservations: []model.DHCPReservation{{ScopeID: "lan", Hostname: "host",
		MAC: "52:54:00:11:22:33", IPv4: "192.168.10.50", IPv6: "::50"}}}
	if err := ValidateDHCPConfig(config); err == nil || !strings.Contains(err.Error(), "DUID") {
		t.Fatalf("expected missing DUID to fail, got %v", err)
	}
}

func stubInterfaceLookup(t *testing.T) {
	t.Helper()
	previous := lookupNetworkInterface
	lookupNetworkInterface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 1}, nil
	}
	t.Cleanup(func() { lookupNetworkInterface = previous })
}

func TestValidateDHCPConfigRejectsMulticastReservation(t *testing.T) {
	config := model.DHCPConfig{
		Enabled: true, Interface: "lo", RangeStart: "192.168.10.20",
		RangeEnd: "192.168.10.200", Netmask: "255.255.255.0",
		Gateway: "192.168.10.1", LeaseTimeMinutes: 720,
		Reservations: []model.DHCPReservation{{
			Hostname: "mdns", MAC: "01:00:5e:00:00:fb", IPv4: "192.168.10.30",
		}},
	}
	if err := ValidateDHCPConfig(config); err == nil {
		t.Fatal("expected multicast MAC to fail")
	}
}

func TestDisabledDHCPConfigNeedsNoInterface(t *testing.T) {
	if err := ValidateDHCPConfig(model.DHCPConfig{}); err != nil {
		t.Fatal(err)
	}
}

func TestValidateDHCPConfigRejectsBroadcastPoolBoundary(t *testing.T) {
	config := model.DHCPConfig{
		Enabled: true, Interface: "lo", RangeStart: "192.168.10.20",
		RangeEnd: "192.168.10.255", Netmask: "255.255.255.0",
		Gateway: "192.168.10.1", LeaseTimeMinutes: 720,
	}
	if err := ValidateDHCPConfig(config); err == nil {
		t.Fatal("expected broadcast address in pool to fail")
	}
}

func TestValidateDHCPConfigRejectsIPv6DNSInDHCPv4(t *testing.T) {
	config := model.DHCPConfig{
		Enabled: true, Interface: "lo", RangeStart: "192.168.10.20",
		RangeEnd: "192.168.10.200", Netmask: "255.255.255.0",
		Gateway: "192.168.10.1", LeaseTimeMinutes: 720, DNS: []string{"2001:4860:4860::8888"},
	}
	if err := ValidateDHCPConfig(config); err == nil {
		t.Fatal("expected IPv6 DNS address in DHCPv4 option to fail")
	}
}

func TestValidateDHCPConfigRejectsGatewayAnywhereInsidePool(t *testing.T) {
	stubInterfaceLookup(t)
	config := model.DHCPConfig{
		Enabled: true, Interface: "lo", RangeStart: "192.168.10.20",
		RangeEnd: "192.168.10.200", Netmask: "255.255.255.0",
		Gateway: "192.168.10.100", LeaseTimeMinutes: 720,
	}
	if err := ValidateDHCPConfig(config); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("expected gateway inside pool to fail, got %v", err)
	}
}

func TestWriteDNSMasqConfigWithEmptyDNSAdvertisesGatewayResolver(t *testing.T) {
	stubInterfaceLookup(t)
	bin := t.TempDir()
	dnsmasq := filepath.Join(bin, "dnsmasq")
	if err := os.WriteFile(dnsmasq, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	config := model.DHCPConfig{Enabled: true, Interface: "lo", RangeStart: "192.168.10.20",
		RangeEnd: "192.168.10.90", Netmask: "255.255.255.0", Gateway: "192.168.10.1",
		LeaseTimeMinutes: 720, DNS: []string{}}
	path := filepath.Join(t.TempDir(), "dnsmasq.conf")
	if err := WriteDNSMasqConfig(context.Background(), config, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	expectedTag := dhcpScopeTag("legacy-main")
	if !strings.Contains(text, "dhcp-option=tag:"+expectedTag+",option:dns-server,192.168.10.1\n") {
		t.Fatalf("scope gateway was not advertised as the default DNS resolver for tag %q:\n%s", expectedTag, text)
	}
}
