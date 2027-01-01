package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secentral/secentral/internal/model"
)

func TestInternalNetworkPolicyFromDHCPKeepsEveryEnabledInterface(t *testing.T) {
	policy := internalNetworkPolicyFromDHCP(model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{
		{Interface: "enp43s0.20", Enabled: true},
		{Interface: "enp43s0.30", Enabled: true},
		{Interface: "enp43s0.20", Enabled: true},
		{Interface: "enp43s0.40", Enabled: false},
	}})
	if !policy.Enabled || strings.Join(policy.Interfaces, ",") != "enp43s0.20,enp43s0.30" {
		t.Fatalf("unexpected internal policy: %+v", policy)
	}
	disabled := internalNetworkPolicyFromDHCP(model.DHCPConfig{Enabled: false, Interface: "lan0"})
	if disabled.Enabled || disabled.Interfaces == nil || len(disabled.Interfaces) != 0 {
		t.Fatalf("disabled DHCP must close the dynamic policy: %+v", disabled)
	}
}

func TestDHCPLocalResolverGatewaysIncludesImplicitGatewayDNS(t *testing.T) {
	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{
		{Enabled: true, Gateway: "192.168.20.1", DNS: []string{}},
		{Enabled: true, Gateway: "192.168.30.1", DNS: []string{"192.168.30.1"}},
		{Enabled: true, Gateway: "192.168.40.1", DNS: []string{"9.9.9.9"}},
		{Enabled: false, Gateway: "192.168.50.1", DNS: []string{}},
	}}
	if got := strings.Join(dhcpLocalResolverGateways(config), ","); got != "192.168.20.1,192.168.30.1" {
		t.Fatalf("local resolver gateways = %q", got)
	}
}

// DNS Anti-Bypass redirects port 53 on every DHCP network to the appliance,
// including networks that advertise an external server. Unbound must listen
// there too, otherwise the redirect would leave those clients without DNS.
func TestDHCPUnboundListenersCoverNetworksWithExternalDNS(t *testing.T) {
	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{
		{Enabled: true, Gateway: "192.168.20.1", DNS: []string{}},
		{Enabled: true, Gateway: "192.168.40.1", DNS: []string{"9.9.9.9"}},
		{Enabled: false, Gateway: "192.168.50.1", DNS: []string{"9.9.9.9"}},
	}}
	rendered := string(renderDHCPUnboundNetworks(config))
	for _, gateway := range []string{"192.168.20.1", "192.168.40.1"} {
		if !strings.Contains(rendered, "interface: "+gateway+"\n") {
			t.Fatalf("missing listener for %s: %q", gateway, rendered)
		}
	}
	// VLAN addresses may appear after Unbound starts during boot.
	if !strings.Contains(rendered, "ip-freebind: yes\n") {
		t.Fatalf("listeners would fail before the VLAN address exists: %q", rendered)
	}
	if strings.Contains(rendered, "192.168.50.1") {
		t.Fatalf("disabled network received a listener: %q", rendered)
	}
}

func TestEnsureDHCPLeaseFileOwnedPreservesContentsAndRepairsMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "dnsmasq.leases")
	const content = "1234 aa:bb:cc:dd:ee:ff 192.0.2.10 host *\n"
	if err := os.WriteFile(path, []byte(content), 0666); err != nil {
		t.Fatal(err)
	}

	if err := ensureDHCPLeaseFileOwned(path, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content {
		t.Fatalf("lease contents changed: %q", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0640 {
		t.Fatalf("lease mode = %o, want 640", got)
	}
}

func TestEnsureDHCPLeaseFileOwnedCreatesMissingFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "dnsmasq.leases")
	if err := ensureDHCPLeaseFileOwned(path, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0640 {
		t.Fatalf("lease mode = %o, want 640", got)
	}
}

func TestEnsureDHCPLeaseFileOwnedRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "dnsmasq.leases")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := ensureDHCPLeaseFileOwned(path, os.Getuid(), os.Getgid()); err == nil || !strings.Contains(err.Error(), "must be a regular file") {
		t.Fatalf("symlink error = %v, want regular-file rejection", err)
	}
}
