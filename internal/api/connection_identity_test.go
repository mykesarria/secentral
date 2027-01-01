package api

import (
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func TestDisplayableRemoteHostNameRejectsSyntheticAndAddresses(t *testing.T) {
	for _, value := range []string{
		"", "_gateway", "_localdnsstub", "localhost", "localhost.localdomain",
		"node.localhost", "192.0.2.10", "2001:db8::10",
	} {
		if displayableRemoteHostName(value) {
			t.Errorf("%q must not be exposed as a remote hostname", value)
		}
	}
	for _, value := range []string{"notebook-ti", "servidor.arquivo.lan", "Notebook da Recepção"} {
		if !displayableRemoteHostName(value) {
			t.Errorf("%q should be accepted as a remote identity", value)
		}
	}
}

func TestPreferHostIdentityDoesNotDowngradeTrustedNames(t *testing.T) {
	now := time.Now().UTC()
	ptr := hostIdentity{Name: "ptr.example", Source: "ptr", Confidence: "low", ObservedAt: now}
	dhcp := hostIdentity{Name: "notebook-ti", Source: "dhcp", Confidence: "high", ObservedAt: now.Add(time.Second)}
	manual := hostIdentity{Name: "Notebook Financeiro", Source: "manual", Confidence: "high", ObservedAt: now.Add(2 * time.Second)}

	if got := preferHostIdentity(hostIdentity{}, ptr); got.Name != "ptr.example" {
		t.Fatalf("empty identity did not accept PTR: %+v", got)
	}
	if got := preferHostIdentity(ptr, dhcp); got.Name != "notebook-ti" || got.Source != "dhcp" {
		t.Fatalf("PTR was not upgraded to DHCP: %+v", got)
	}
	if got := preferHostIdentity(dhcp, manual); got.Name != "Notebook Financeiro" || got.Source != "manual" {
		t.Fatalf("DHCP was not upgraded to manual identity: %+v", got)
	}
	if got := preferHostIdentity(manual, ptr); got.Name != "Notebook Financeiro" {
		t.Fatalf("manual identity was downgraded by PTR: %+v", got)
	}
}

func TestBuildHostIdentityIndexUsesLiveIPMACBindingAndDHCP(t *testing.T) {
	now := time.Now().UTC()
	snapshot := model.NetworkSnapshot{
		ObservedAt: now,
		Neighbors: []model.NetworkNeighbor{{
			IP: "192.0.2.10", MAC: "52:54:00:00:00:10", Interface: "lan0", LastSeen: now,
		}},
		DHCPLeases: []model.DHCPLease{{
			IP: "192.0.2.10", MAC: "52:54:00:00:00:10", Hostname: "notebook-ti",
		}, {
			IP: "192.0.2.20", MAC: "52:54:00:00:00:20", Hostname: "impressora-rh",
		}},
	}
	config := model.DHCPConfig{Reservations: []model.DHCPReservation{{
		MAC: "52:54:00:00:00:30", IPv4: "192.0.2.30", Hostname: "camera-portao",
	}}}
	devices := []model.NetworkDevice{{
		MAC: "52:54:00:00:00:10", IPv4: "192.0.2.99", Hostname: "old-host",
		CustomName: "Notebook Financeiro", Source: "dhcp", Confidence: "high", LastSeen: now,
	}}

	index := buildHostIdentityIndex(snapshot, config, devices, now)
	if got := index["192.0.2.10"]; got.Name != "Notebook Financeiro" || got.Source != "manual" {
		t.Fatalf("live neighbour did not reuse manual identity: %+v", got)
	}
	if got := index["192.0.2.20"]; got.Name != "impressora-rh" || got.Source != "dhcp" {
		t.Fatalf("DHCP lease identity missing: %+v", got)
	}
	if got := index["192.0.2.30"]; got.Name != "camera-portao" || got.Source != "dhcp-reservation" {
		t.Fatalf("reservation identity missing: %+v", got)
	}
	if got := index["192.0.2.99"]; got.Name != "Notebook Financeiro" {
		t.Fatalf("recent stored-device fallback missing: %+v", got)
	}
}

func TestBuildHostIdentityIndexDropsStaleDeviceIPFallback(t *testing.T) {
	now := time.Now().UTC()
	devices := []model.NetworkDevice{{
		MAC: "52:54:00:00:00:40", IPv4: "192.0.2.40", CustomName: "Host antigo",
		LastSeen: now.Add(-storedDeviceIdentityMaxAge - time.Minute),
	}}
	index := buildHostIdentityIndex(model.NetworkSnapshot{}, model.DHCPConfig{}, devices, now)
	if _, exists := index["192.0.2.40"]; exists {
		t.Fatalf("stale IP identity must not survive: %+v", index["192.0.2.40"])
	}
}

func TestSplitStoredConnectionNameSeparatesDomainAndHost(t *testing.T) {
	domain, identity := splitStoredConnectionName("api.example", "dnstap", "high")
	if domain != "api.example" || identity.Name != "" {
		t.Fatalf("DNS destination was not kept as a domain: domain=%q identity=%+v", domain, identity)
	}

	domain, identity = splitStoredConnectionName("notebook-ti", "dhcp", "high")
	if domain != "" || identity.Name != "notebook-ti" || identity.Source != "dhcp" {
		t.Fatalf("device identity was not separated from domain: domain=%q identity=%+v", domain, identity)
	}

	domain, identity = splitStoredConnectionName("_gateway", "ptr", "low")
	if domain != "" || identity.Name != "" {
		t.Fatalf("synthetic PTR survived history normalization: domain=%q identity=%+v", domain, identity)
	}
}

func TestMergeHostIdentityFallbackPreservesLastGoodOnPartialRefresh(t *testing.T) {
	now := time.Now().UTC()
	previous := map[string]hostIdentity{
		"192.0.2.10": {
			Name:       "Notebook Financeiro",
			Source:     "manual",
			Confidence: "high",
			ObservedAt: now.Add(-time.Hour),
		},
		"192.0.2.20": {
			Name:       "lease-antigo",
			Source:     "dhcp",
			Confidence: "high",
			ObservedAt: now.Add(-time.Hour),
			ExpiresAt:  now.Add(-time.Minute),
		},
		"192.0.2.30": {
			Name:       "lease-anterior",
			Source:     "dhcp",
			Confidence: "high",
			ObservedAt: now.Add(-time.Hour),
		},
	}
	fresh := map[string]hostIdentity{
		"192.0.2.30": {
			Name:       "lease-atual",
			Source:     "dhcp",
			Confidence: "high",
			ObservedAt: now,
		},
	}

	merged := mergeHostIdentityFallback(fresh, previous, now)
	if got := merged["192.0.2.10"]; got.Name != "Notebook Financeiro" || got.Source != "manual" {
		t.Fatalf("last-known-good manual identity was lost: %+v", got)
	}
	if _, exists := merged["192.0.2.20"]; exists {
		t.Fatalf("expired DHCP identity was preserved: %+v", merged["192.0.2.20"])
	}
	if got := merged["192.0.2.30"]; got.Name != "lease-atual" {
		t.Fatalf("fresh identity did not replace same-rank fallback: %+v", got)
	}
}
