package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/api"
	"github.com/secentral/secentral/internal/model"
)

func TestFirewallEventUpsertAndHistory(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	event := model.FirewallEvent{
		ID: "nft-test", Sequence: 7, Mode: model.ModeGateway, Direction: "local-inbound",
		Family: "ipv4", Protocol: "tcp", Src: "203.0.113.10", SrcPort: "41000",
		Dst: "192.0.2.1", DstPort: "22", ClientIP: "192.0.2.1", RemoteIP: "203.0.113.10",
		ServicePort: "22", InputInterface: "wan0", Chain: "input", Action: "drop",
		RuleID: "default-input", RuleName: "Política padrão de entrada", Reason: "default-policy",
		Kind: "default-policy", Label: "Pacote bloqueado pela política padrão",
		FirstSeen: now.Add(-time.Second), LastSeen: now, Count: 1, Bytes: 40,
	}
	if err := db.UpsertFirewallEvent(event); err != nil {
		t.Fatal(err)
	}
	event.LastSeen = now.Add(time.Second)
	event.Count = 4
	event.Bytes = 160
	if err := db.UpsertFirewallEvent(event); err != nil {
		t.Fatal(err)
	}
	events, err := db.ListFirewallEvents(api.ConnectionLogFilter{
		Since: now.Add(-time.Minute), Until: now.Add(time.Minute), Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Count != 4 || events[0].Bytes != 160 || events[0].RuleName != event.RuleName {
		t.Fatalf("unexpected persisted events: %+v", events)
	}
}
