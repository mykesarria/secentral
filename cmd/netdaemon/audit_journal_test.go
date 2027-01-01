package main

import (
	"strings"
	"testing"
)

func TestParseManagedJournalNormalizesBoundedRecords(t *testing.T) {
	input := strings.Join([]string{
		`{"__CURSOR":"cursor-1","__REALTIME_TIMESTAMP":"1723400000000000","_SYSTEMD_UNIT":"unbound.service","SYSLOG_IDENTIFIER":"unbound","_PID":"42","PRIORITY":"4","MESSAGE":"upstream temporariamente indisponível"}`,
		`{"__CURSOR":"cursor-2","__REALTIME_TIMESTAMP":"1723400001000000","_SYSTEMD_UNIT":"suricata.service","SYSLOG_IDENTIFIER":"suricata","_PID":"43","PRIORITY":"3","MESSAGE":"assinatura inválida"}`,
	}, "\n")

	entries, err := parseManagedJournal([]byte(input), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if entries[0].Service != "unbound" || entries[0].Level != "warning" || entries[0].PID != 42 {
		t.Fatalf("unexpected first entry: %#v", entries[0])
	}
	if entries[1].Service != "suricata" || entries[1].Level != "error" {
		t.Fatalf("unexpected second entry: %#v", entries[1])
	}
}

func TestNormalizeJournalMessageDropsControlCharacters(t *testing.T) {
	message := normalizeJournalMessage("linha\x00 segura\ncontinua")
	if message != "linha segura\ncontinua" {
		t.Fatalf("message = %q", message)
	}
}
