// Firewall and NAT persistence plus compatibility interface methods.
package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/api"
)

// ── Firewall rules ────────────────────────────────────────────

func (s *DB) ListRules() ([]api.FirewallRule, error) {
	rows, err := s.db.Query(`
		SELECT id,priority,name,description,chain,family,protocol,src_addr,dst_addr,
		       src_port,dst_port,action,enabled,created_at,updated_at,created_by,system_match
		FROM firewall_rules ORDER BY priority, created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rules []api.FirewallRule
	for rows.Next() {
		var r api.FirewallRule
		var enabled int
		var createdAt, updatedAt string
		err := rows.Scan(&r.ID, &r.Priority, &r.Name, &r.Description,
			&r.Chain, &r.Family, &r.Protocol, &r.SrcAddr, &r.DstAddr,
			&r.SrcPort, &r.DstPort, &r.Action, &enabled,
			&createdAt, &updatedAt, &r.CreatedBy, &r.SystemMatch)
		if err != nil {
			return nil, err
		}
		r.Enabled = enabled == 1
		r.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		r.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func (s *DB) GetRule(id string) (*api.FirewallRule, error) {
	var rule api.FirewallRule
	var enabled int
	var createdAt, updatedAt string
	err := s.db.QueryRow(`
		SELECT id,priority,name,description,chain,family,protocol,src_addr,dst_addr,
		       src_port,dst_port,action,enabled,created_at,updated_at,created_by,system_match
		FROM firewall_rules WHERE id=?`, id).Scan(
		&rule.ID, &rule.Priority, &rule.Name, &rule.Description, &rule.Chain, &rule.Family,
		&rule.Protocol, &rule.SrcAddr, &rule.DstAddr, &rule.SrcPort, &rule.DstPort,
		&rule.Action, &enabled, &createdAt, &updatedAt, &rule.CreatedBy, &rule.SystemMatch,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rule.Enabled = enabled == 1
	rule.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	rule.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
	return &rule, nil
}

func (s *DB) CreateRule(r api.FirewallRule) error {
	_, err := s.db.Exec(`
		INSERT INTO firewall_rules
		(id,priority,name,description,chain,family,protocol,src_addr,dst_addr,
		 src_port,dst_port,action,enabled,created_at,updated_at,created_by,system_match)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Priority, r.Name, r.Description, r.Chain, r.Family, r.Protocol,
		r.SrcAddr, r.DstAddr, r.SrcPort, r.DstPort, r.Action,
		boolInt(r.Enabled), r.CreatedAt.Format(time.RFC3339),
		r.UpdatedAt.Format(time.RFC3339), r.CreatedBy, r.SystemMatch)
	return err
}

func (s *DB) UpdateRule(r api.FirewallRule) error {
	res, err := s.db.Exec(`
		UPDATE firewall_rules SET
			priority=?,name=?,description=?,chain=?,family=?,protocol=?,src_addr=?,
			dst_addr=?,src_port=?,dst_port=?,action=?,enabled=?,updated_at=?,system_match=?
		WHERE id=?`,
		r.Priority, r.Name, r.Description, r.Chain, r.Family, r.Protocol,
		r.SrcAddr, r.DstAddr, r.SrcPort, r.DstPort, r.Action,
		boolInt(r.Enabled), r.UpdatedAt.Format(time.RFC3339), r.SystemMatch, r.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("rule %s not found", r.ID)
	}
	return nil
}

func (s *DB) DeleteRule(id string) error {
	res, err := s.db.Exec(`DELETE FROM firewall_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("rule %s not found", id)
	}
	return nil
}

// SeedDefaultFirewallRules populates the database with essential rules on first boot.
// It uses a flag in the config table to guarantee this only happens ONCE,
// respecting the operator's changes (even if they delete all rules later).
func (s *DB) SeedDefaultFirewallRules(sshPorts string, gateway bool) error {
	var seeded string
	if err := s.GetConfig("firewall_seeded", &seeded); err == nil && seeded == "true" {
		return nil // Already seeded
	}

	sshPorts = strings.TrimSpace(sshPorts)
	if sshPorts == "" {
		sshPorts = "22"
	}

	t := time.Now()
	// Host installs are deliberately isolated: no remotely reachable service is
	// opened merely because it exists on the machine. SSH, WebUI, ICMP echo and
	// DNS are present as operator-visible templates but start disabled. Only
	// loopback, established/related traffic, the minimum IPv6 control messages
	// required for a functional host stack, and interface-scoped DHCP client
	// replies are enabled. The IPv6 structural rules do not permit echo-request.
	// SeedDefaultFirewallRules runs only once; upgrades therefore preserve every
	// existing SECENTRAL rule and its enabled/disabled state.
	defaults := []api.FirewallRule{
		{ID: "def-lo", Priority: 0, Name: "Tráfego de Loopback", Description: "Permite apenas tráfego recebido pela interface lo", Chain: "input", Family: "any", Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "loopback"},
		{ID: "def-est", Priority: 1, Name: "Conexões Estabelecidas", Description: "Permite somente estados established e related", Chain: "input", Family: "any", Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "established_related"},
		{ID: "def-ipv6-errors", Priority: 2, Name: "Controle IPv6: erros essenciais", Description: "Permite apenas ICMPv6 tipos 1-4 na interface Host para PMTU e sinalização de erros; não libera ping", Chain: "input", Family: "ipv6", Protocol: "icmp", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "host_ipv6_errors"},
		{ID: "def-ipv6-ndp", Priority: 3, Name: "Controle IPv6: descoberta de vizinhos", Description: "Permite somente Router Advertisement e Neighbor Discovery (ICMPv6 134-136) na interface Host; não libera ping", Chain: "input", Family: "ipv6", Protocol: "icmp", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "host_ipv6_ndp"},
		{ID: "def-icmp", Priority: 4, Name: "Ping e Diagnóstico", Description: "ICMP e ICMPv6 de diagnóstico opcional; desabilitado por padrão no modo Host isolado", Chain: "input", Family: "any", Protocol: "icmp", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: false, CreatedAt: t, UpdatedAt: t, CreatedBy: "system"},
		{ID: "def-ssh", Priority: 5, Name: "Acesso administrativo SSH", Description: "Acesso SSH opcional; desabilitado por padrão no modo Host isolado. Controla o firewall; não altera a porta em que o serviço SSH escuta.", Chain: "input", Family: "any", Protocol: "tcp", SrcAddr: "any", DstAddr: "any", DstPort: sshPorts, Action: "pass", Enabled: false, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "management_interface"},
		{ID: "def-web", Priority: 6, Name: "Acesso ao painel web", Description: "Acesso remoto ao Manager/API opcional; desabilitado por padrão no modo Host isolado. O painel continua acessível localmente via loopback.", Chain: "input", Family: "any", Protocol: "tcp", SrcAddr: "any", DstAddr: "any", DstPort: "1699", Action: "pass", Enabled: false, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "management_interface"},
		{ID: "def-dhcp", Priority: 7, Name: "Cliente DHCP IPv4", Description: "Permite somente respostas DHCPv4 ao cliente pela interface Host protegida", Chain: "input", Family: "ipv4", Protocol: "udp", SrcAddr: "any", DstAddr: "any", SrcPort: "67", DstPort: "68", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "management_interface"},
		{ID: "def-dhcp6", Priority: 8, Name: "Cliente DHCP IPv6", Description: "Permite somente respostas DHCPv6 ao cliente pela interface Host protegida", Chain: "input", Family: "ipv6", Protocol: "udp", SrcAddr: "any", DstAddr: "any", SrcPort: "547", DstPort: "546", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "management_interface"},
		{ID: "def-dns", Priority: 9, Name: "Serviço DNS", Description: "Exposição de DNS opcional; desabilitada por padrão no modo Host isolado", Chain: "input", Family: "any", Protocol: "tcp/udp", SrcAddr: "any", DstAddr: "any", DstPort: "53", Action: "pass", Enabled: false, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "management_interface"},
		{ID: "def-fwd-est", Priority: 0, Name: "Encaminhamento Estabelecido", Description: "Permite somente estados established e related", Chain: "forward", Family: "any", Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "established_related"},
	}
	if gateway {
		defaults = []api.FirewallRule{
			{ID: "def-lo", Priority: 0, Name: "Tráfego de Loopback", Description: "Permite apenas tráfego recebido pela interface lo", Chain: "input", Family: "any", Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "loopback"},
			{ID: "def-invalid", Priority: 1, Name: "Descartar estado inválido", Description: "Descarta pacotes com estado conntrack invalid no Gateway", Chain: "input", Family: "any", Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "drop", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "conntrack_invalid"},
			{ID: "def-est", Priority: 2, Name: "Conexões Estabelecidas", Description: "Permite somente estados established e related", Chain: "input", Family: "any", Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "established_related"},
			{ID: "def-icmp", Priority: 3, Name: "Ping e Diagnóstico", Description: "ICMP e ICMPv6, incluindo descoberta de vizinhos", Chain: "input", Family: "any", Protocol: "icmp", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system"},
			{ID: "def-ssh", Priority: 4, Name: "Acesso administrativo SSH", Description: "Regra inicial de entrada para SSH, limitada à interface de gerenciamento selecionada na instalação. Controla o firewall; não altera a porta em que o serviço SSH escuta.", Chain: "input", Family: "any", Protocol: "tcp", SrcAddr: "any", DstAddr: "any", DstPort: sshPorts, Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "management_interface"},
			{ID: "def-web", Priority: 5, Name: "Acesso ao painel web", Description: "Regra inicial do Manager/API, limitada à interface de gerenciamento selecionada na instalação. Controla o firewall; não altera a porta HTTPS em que o Manager escuta.", Chain: "input", Family: "any", Protocol: "tcp", SrcAddr: "any", DstAddr: "any", DstPort: "1699", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "management_interface"},
			{ID: "def-dhcp", Priority: 6, Name: "Cliente DHCP WAN", Description: "Recebe respostas DHCPv4 apenas pela interface WAN", Chain: "input", Family: "ipv4", Protocol: "udp", SrcAddr: "any", DstAddr: "any", SrcPort: "67", DstPort: "68", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "wan_interface"},
			{ID: "def-dhcp-server", Priority: 7, Name: "Servidor DHCP LAN", Description: "Recebe solicitações DHCPv4 apenas pela interface LAN", Chain: "input", Family: "ipv4", Protocol: "udp", SrcAddr: "any", DstAddr: "any", SrcPort: "68", DstPort: "67", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "lan_interface"},
			{ID: "def-dns", Priority: 8, Name: "Serviço DNS LAN", Description: "Resolução DNS local disponível apenas pela interface LAN", Chain: "input", Family: "any", Protocol: "tcp/udp", SrcAddr: "any", DstAddr: "any", DstPort: "53", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "lan_interface"},
			{ID: "def-fwd-invalid", Priority: 0, Name: "Descartar encaminhamento inválido", Description: "Descarta encaminhamento com estado conntrack invalid no Gateway", Chain: "forward", Family: "any", Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "drop", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "conntrack_invalid"},
			{ID: "def-fwd-est", Priority: 1, Name: "Encaminhamento Estabelecido", Description: "Permite somente estados established e related", Chain: "forward", Family: "any", Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true, CreatedAt: t, UpdatedAt: t, CreatedBy: "system", SystemMatch: "established_related"},
		}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin firewall seed: %w", err)
	}
	defer tx.Rollback()

	for _, r := range defaults {
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO firewall_rules
			(id,priority,name,description,chain,family,protocol,src_addr,dst_addr,
			 src_port,dst_port,action,enabled,created_at,updated_at,created_by,system_match)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.Priority, r.Name, r.Description, r.Chain, r.Family, r.Protocol,
			r.SrcAddr, r.DstAddr, r.SrcPort, r.DstPort, r.Action,
			boolInt(r.Enabled), r.CreatedAt.Format(time.RFC3339),
			r.UpdatedAt.Format(time.RFC3339), r.CreatedBy, r.SystemMatch); err != nil {
			return fmt.Errorf("seed firewall rule %s: %w", r.ID, err)
		}
	}
	// Config values are JSON-encoded throughout this store.
	if _, err := tx.Exec(`
		INSERT INTO config(key,value) VALUES('firewall_seeded','"true"')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`); err != nil {
		return fmt.Errorf("mark firewall seed complete: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit firewall seed: %w", err)
	}
	return nil
}

// ── NAT rules ─────────────────────────────────────────────────

func (s *DB) ListNATRules() ([]api.NATRule, error) {
	rows, err := s.db.Query(
		`SELECT id,name,protocol,interface,ext_port,int_ip,int_port,enabled,created_at,created_by
		 FROM nat_rules ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []api.NATRule
	for rows.Next() {
		var r api.NATRule
		var enabled int
		var createdAt string
		if err := rows.Scan(&r.ID, &r.Name, &r.Protocol, &r.Interface,
			&r.ExtPort, &r.IntIP, &r.IntPort, &enabled, &createdAt, &r.CreatedBy); err != nil {
			return nil, err
		}
		r.Enabled = enabled == 1
		r.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		rules = append(rules, r)
	}
	if rules == nil {
		rules = []api.NATRule{}
	}
	return rules, rows.Err()
}

func (s *DB) GetNATRule(id string) (*api.NATRule, error) {
	var r api.NATRule
	var enabled int
	var createdAt string
	err := s.db.QueryRow(
		`SELECT id,name,protocol,interface,ext_port,int_ip,int_port,enabled,created_at,created_by
		 FROM nat_rules WHERE id=?`, id,
	).Scan(&r.ID, &r.Name, &r.Protocol, &r.Interface, &r.ExtPort, &r.IntIP, &r.IntPort, &enabled, &createdAt, &r.CreatedBy)
	if err != nil {
		return nil, err
	}
	r.Enabled = enabled == 1
	r.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	return &r, nil
}

func (s *DB) CreateNATRule(r api.NATRule) error {
	_, err := s.db.Exec(
		`INSERT INTO nat_rules(id,name,protocol,interface,ext_port,int_ip,int_port,enabled,created_at,created_by)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Name, r.Protocol, r.Interface, r.ExtPort, r.IntIP, r.IntPort,
		boolInt(r.Enabled), r.CreatedAt.Format(time.RFC3339), r.CreatedBy)
	return err
}

func (s *DB) ToggleNATRule(id string, enabled bool) error {
	res, err := s.db.Exec(`UPDATE nat_rules SET enabled=? WHERE id=?`, boolInt(enabled), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("nat rule %s not found", id)
	}
	return nil
}

func (s *DB) DeleteNATRule(id string) error {
	res, err := s.db.Exec(`DELETE FROM nat_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("nat rule %s not found", id)
	}
	return nil
}

// ── Interface adapters ───────────────────────────────────────
// These alias methods let the DB satisfy api.RuleStore and api.UserStore
// interfaces, which expect List/Get/Create/Update/Delete method names.

func (s *DB) List() ([]api.FirewallRule, error)        { return s.ListRules() }
func (s *DB) Get(id string) (*api.FirewallRule, error) { return s.GetRule(id) }
func (s *DB) Create(r api.FirewallRule) error          { return s.CreateRule(r) }
func (s *DB) Update(r api.FirewallRule) error          { return s.UpdateRule(r) }
func (s *DB) Delete(id string) error                   { return s.DeleteRule(id) }
