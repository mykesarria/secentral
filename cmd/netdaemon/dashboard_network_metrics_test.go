package main

import (
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func TestCountActiveLANClientsDeduplicatesNeighborsAndLeases(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)
	snapshot := model.NetworkSnapshot{
		Neighbors: []model.NetworkNeighbor{
			{IP: "192.168.20.10", Interface: "vlan20"},
			{IP: "192.168.10.10", Interface: "lan0"},
			{IP: "203.0.113.9", Interface: "wan0"},
		},
		DHCPLeases: []model.DHCPLease{
			{IP: "192.168.20.10", ExpiresAt: &future},
			{IP: "192.168.20.11", ExpiresAt: &future},
			{IP: "192.168.20.12", ExpiresAt: &past},
		},
	}
	if got := countActiveLANClients(snapshot, []string{"lan0", "vlan20"}, now); got != 3 {
		t.Fatalf("active clients = %d, want 3", got)
	}
}

func TestLateralMbpsUsesOnlyMonotonicPerFlowDeltas(t *testing.T) {
	previous := map[string]uint64{"a": 1000, "expired": 5000, "reset": 900}
	current := map[string]uint64{"a": 3000, "new": 10000, "reset": 100}
	got := lateralMbps(previous, current, 2*time.Second)
	if got != 0.008 {
		t.Fatalf("lateral rate = %v Mbps, want 0.008", got)
	}
}
