package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeedDefaultFirewallRulesHostStartsIsolatedAndPreservesState(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "firewall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.SeedDefaultFirewallRules("2222,2200", false); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	checks := map[string]struct {
		enabled bool
		system  string
		srcPort string
		dstPort string
	}{
		"def-lo":          {enabled: true, system: "loopback"},
		"def-est":         {enabled: true, system: "established_related"},
		"def-ipv6-errors": {enabled: true, system: "host_ipv6_errors"},
		"def-ipv6-ndp":    {enabled: true, system: "host_ipv6_ndp"},
		"def-icmp":        {enabled: false},
		"def-ssh":         {enabled: false, system: "management_interface", dstPort: "2222,2200"},
		"def-web":         {enabled: false, system: "management_interface", dstPort: "1699"},
		"def-dhcp":        {enabled: true, system: "management_interface", srcPort: "67", dstPort: "68"},
		"def-dhcp6":       {enabled: true, system: "management_interface", srcPort: "547", dstPort: "546"},
		"def-dns":         {enabled: false, system: "management_interface", dstPort: "53"},
	}
	for id, want := range checks {
		rule, err := db.GetRule(id)
		if err != nil || rule == nil {
			t.Fatalf("%s missing: rule=%#v err=%v", id, rule, err)
		}
		if rule.Enabled != want.enabled || rule.SystemMatch != want.system || rule.SrcPort != want.srcPort || rule.DstPort != want.dstPort {
			t.Fatalf("%s = %#v, want enabled=%v system=%q src=%q dst=%q", id, rule, want.enabled, want.system, want.srcPort, want.dstPort)
		}
	}

	// A second installer/Manager startup must not re-seed or close a rule that
	// the operator explicitly changed in the existing SECENTRAL desired state.
	web, err := db.GetRule("def-web")
	if err != nil || web == nil {
		t.Fatalf("load web rule: %#v %v", web, err)
	}
	web.Enabled = true
	web.DstPort = "8443"
	if err := db.UpdateRule(*web); err != nil {
		t.Fatal(err)
	}
	if err := db.SeedDefaultFirewallRules("22", false); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	web, err = db.GetRule("def-web")
	if err != nil || web == nil {
		t.Fatalf("reload web rule: %#v %v", web, err)
	}
	if !web.Enabled || web.DstPort != "8443" {
		t.Fatalf("second seed overwrote operator state: %#v", web)
	}
}

func TestSeedDefaultFirewallRulesScopesGatewaySSHToManagementInterface(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gateway-firewall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.SeedDefaultFirewallRules("22", true); err != nil {
		t.Fatal(err)
	}
	rule, err := db.GetRule("def-ssh")
	if err != nil {
		t.Fatal(err)
	}
	if rule == nil || rule.SystemMatch != "management_interface" {
		t.Fatalf("Gateway SSH rule = %#v, want management_interface", rule)
	}
}

func TestUpdateRulePersistsSystemMatch(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "firewall-system-match.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.SeedDefaultFirewallRules("22", false); err != nil {
		t.Fatal(err)
	}
	rule, err := db.GetRule("def-web")
	if err != nil {
		t.Fatal(err)
	}
	if rule == nil {
		t.Fatal("def-web not found")
	}
	rule.SystemMatch = "management_wan_lan"
	if err := db.UpdateRule(*rule); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetRule("def-web")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.SystemMatch != "management_wan_lan" {
		t.Fatalf("system_match = %#v, want management_wan_lan", got)
	}
}

func TestMigratePrioritizesLegacyConnectionBlockRules(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "legacy-block.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, err = db.db.Exec(`
		INSERT INTO firewall_rules (
			id, priority, name, description, chain, protocol, src_addr, dst_addr,
			src_port, dst_port, action, enabled, created_at, updated_at, created_by, system_match
		) VALUES (
			'legacy-connection-block', 100, 'Bloquear exemplo',
			'Criada a partir da tela de Conexões (outbound).', 'output', 'tcp', 'any', '203.0.113.20',
			'', '443', 'drop', 1, datetime('now'), datetime('now'), 'admin', ''
		)
	`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(); err != nil {
		t.Fatal(err)
	}

	var priority int
	if err := db.db.QueryRow(`SELECT priority FROM firewall_rules WHERE id='legacy-connection-block'`).Scan(&priority); err != nil {
		t.Fatal(err)
	}
	if priority != -1000 {
		t.Fatalf("priority = %d, want -1000", priority)
	}
}

func TestMigratePreservesLegacyCustomRulesAsIPv4(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-family.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`
		CREATE TABLE firewall_rules (
			id TEXT PRIMARY KEY,
			priority INTEGER NOT NULL DEFAULT 100,
			name TEXT NOT NULL,
			description TEXT,
			chain TEXT NOT NULL,
			protocol TEXT NOT NULL,
			src_addr TEXT NOT NULL DEFAULT 'any',
			dst_addr TEXT NOT NULL DEFAULT 'any',
			src_port TEXT,
			dst_port TEXT,
			action TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			created_by TEXT NOT NULL,
			system_match TEXT NOT NULL DEFAULT ''
		);
		INSERT INTO firewall_rules VALUES
			('custom-old',100,'Regra antiga','Operador','output','tcp','any','203.0.113.20','','443','drop',1,datetime('now'),datetime('now'),'admin',''),
			('def-ssh',3,'Anti-Lockout: SSH','Sistema','input','tcp','any','any','','22','pass',1,datetime('now'),datetime('now'),'system','');
	`)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var customFamily, sshFamily string
	if err := db.db.QueryRow(`SELECT family FROM firewall_rules WHERE id='custom-old'`).Scan(&customFamily); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(`SELECT family FROM firewall_rules WHERE id='def-ssh'`).Scan(&sshFamily); err != nil {
		t.Fatal(err)
	}
	if customFamily != "ipv4" {
		t.Fatalf("legacy custom family=%q want=ipv4", customFamily)
	}
	if sshFamily != "any" {
		t.Fatalf("built-in SSH family=%q want=any", sshFamily)
	}
}

func TestMigrateRelabelsLegacyAntiLockoutRulesWithoutOverwritingOperatorPorts(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "legacy-labels.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, err = db.db.Exec(`
		INSERT INTO firewall_rules (
			id, priority, name, description, chain, family, protocol, src_addr, dst_addr,
			src_port, dst_port, action, enabled, created_at, updated_at, created_by, system_match
		) VALUES
			('def-ssh',3,'Anti-Lockout: SSH','Acesso administrativo via terminal','input','any','tcp','any','any','','2222','pass',1,datetime('now'),datetime('now'),'system',''),
			('def-web',4,'Anti-Lockout: Painel Web','Acesso à API Secentral','input','any','tcp','any','any','','443, 80','pass',1,datetime('now'),datetime('now'),'system','')
	`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(); err != nil {
		t.Fatal(err)
	}

	ssh, err := db.GetRule("def-ssh")
	if err != nil || ssh == nil {
		t.Fatalf("load migrated SSH rule: rule=%+v err=%v", ssh, err)
	}
	web, err := db.GetRule("def-web")
	if err != nil || web == nil {
		t.Fatalf("load migrated web rule: rule=%+v err=%v", web, err)
	}
	if ssh.Name != "Acesso administrativo SSH" || ssh.DstPort != "2222" {
		t.Fatalf("SSH migration changed operator policy: %+v", ssh)
	}
	if web.Name != "Acesso ao painel web" || web.DstPort != "443, 80" {
		t.Fatalf("web migration changed operator policy: %+v", web)
	}
	if !strings.Contains(web.Description, "não altera a porta HTTPS") {
		t.Fatalf("web migration does not explain firewall/listener separation: %q", web.Description)
	}
}

func TestMigrateMovesOnlyRecognizedLegacyWebDefaultsTo1699(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "legacy-web-defaults.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, err = db.db.Exec(`
		INSERT INTO firewall_rules (
			id, priority, name, description, chain, family, protocol, src_addr, dst_addr,
			src_port, dst_port, action, enabled, created_at, updated_at, created_by, system_match
		) VALUES
			('def-web',4,'Acesso ao painel web','Regra inicial','input','any','tcp','192.0.2.0/24','any','','8080','pass',1,datetime('now'),datetime('now'),'system','')
	`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(); err != nil {
		t.Fatal(err)
	}

	web, err := db.GetRule("def-web")
	if err != nil || web == nil {
		t.Fatalf("load migrated web rule: rule=%+v err=%v", web, err)
	}
	if web.DstPort != "1699" {
		t.Fatalf("legacy default web port = %q, want 1699", web.DstPort)
	}
	if web.SrcAddr != "192.0.2.0/24" {
		t.Fatalf("listener migration overwrote operator source restriction: %q", web.SrcAddr)
	}
}

func TestSeedDefaultFirewallRulesGatewayScopesLocalServices(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gateway-firewall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SeedDefaultFirewallRules("22", true); err != nil {
		t.Fatal(err)
	}
	checks := map[string]struct {
		system, src, dst, action string
	}{
		"def-invalid":     {system: "conntrack_invalid", action: "drop"},
		"def-dhcp":        {system: "wan_interface", src: "67", dst: "68", action: "pass"},
		"def-dhcp-server": {system: "lan_interface", src: "68", dst: "67", action: "pass"},
		"def-dns":         {system: "lan_interface", dst: "53", action: "pass"},
		"def-fwd-invalid": {system: "conntrack_invalid", action: "drop"},
		"def-fwd-est":     {system: "established_related", action: "pass"},
	}
	for id, want := range checks {
		rule, err := db.GetRule(id)
		if err != nil || rule == nil {
			t.Fatalf("%s missing: rule=%#v err=%v", id, rule, err)
		}
		if rule.SystemMatch != want.system || rule.SrcPort != want.src || rule.DstPort != want.dst || rule.Action != want.action {
			t.Fatalf("%s = %#v, want system=%q src=%q dst=%q action=%q", id, rule, want.system, want.src, want.dst, want.action)
		}
	}
}
