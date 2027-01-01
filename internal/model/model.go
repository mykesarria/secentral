package model

import (
	"encoding/json"
	"time"
)

// ── Firewall rule ────────────────────────────────────────────

type Action string

const (
	ActionPass   Action = "pass"
	ActionDrop   Action = "drop"
	ActionReject Action = "reject"
)

type Chain string

const (
	ChainInput   Chain = "input"
	ChainForward Chain = "forward"
	ChainOutput  Chain = "output"
)

// FirewallRule is the canonical representation of a firewall rule.
// The Net-Daemon translates this into an nftables rule via Netlink.
type FirewallRule struct {
	ID          string    `json:"id"`
	Priority    int       `json:"priority"` // Lower = evaluated first
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Chain       Chain     `json:"chain"`
	Family      string    `json:"family"`             // any, ipv4, ipv6
	Protocol    string    `json:"protocol"`           // tcp, udp, icmp, any
	SrcAddr     string    `json:"src_addr"`           // CIDR or "any"
	DstAddr     string    `json:"dst_addr"`           // CIDR or "any"
	SrcPort     string    `json:"src_port,omitempty"` // "22" or "1024-65535"
	DstPort     string    `json:"dst_port,omitempty"`
	Action      Action    `json:"action"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	CreatedBy   string    `json:"created_by"`
	SystemMatch string    `json:"system_match,omitempty"`
}

// ── NAT rule ─────────────────────────────────────────────────

type NATRule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Protocol  string    `json:"protocol"`
	Interface string    `json:"interface"` // WAN interface name
	ExtPort   string    `json:"ext_port"`  // Port exposed on WAN
	IntIP     string    `json:"int_ip"`    // LAN destination IP
	IntPort   string    `json:"int_port"`  // LAN destination port
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

// ── IPC daemon messages ───────────────────────────────────────

// DaemonAction is the operation the Net-Daemon should perform.
type DaemonAction string

const (
	DaemonApplyRules        DaemonAction = "apply_rules"
	DaemonApplyNAT          DaemonAction = "apply_nat"
	DaemonSetIPForward      DaemonAction = "set_ip_forward"
	DaemonReloadUnbound     DaemonAction = "reload_unbound"
	DaemonReloadSuricata    DaemonAction = "reload_suricata"
	DaemonGetMetrics        DaemonAction = "get_metrics"
	DaemonGetFirewallStatus DaemonAction = "get_firewall_status"
	DaemonGetNetworkState   DaemonAction = "get_network_state"
	DaemonCreateVLAN        DaemonAction = "create_vlan"
	DaemonDeleteVLAN        DaemonAction = "delete_vlan"
	DaemonApplyVirtual      DaemonAction = "apply_virtual_interface"
	DaemonDeleteVirtual     DaemonAction = "delete_virtual_interface"
	DaemonSetInterface      DaemonAction = "set_interface"
	DaemonReplaceRoutes     DaemonAction = "replace_routes"
	DaemonApplyDHCP         DaemonAction = "apply_dhcp"
)

// DaemonRequest is the message sent from Manager → Net-Daemon via UDS.
// It carries a desired state, never shell commands.
type DaemonRequest struct {
	ID      string          `json:"id"` // Correlation ID (UUID)
	Action  DaemonAction    `json:"action"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// DaemonResponse is the reply from Net-Daemon → Manager.
type DaemonResponse struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Payload any    `json:"payload,omitempty"`
}

// ── Metrics ──────────────────────────────────────────────────

type SystemMetrics struct {
	CPUPercent  float64            `json:"cpu_percent"`
	MemUsedMB   uint64             `json:"mem_used_mb"`
	MemTotalMB  uint64             `json:"mem_total_mb"`
	DiskUsedGB  float64            `json:"disk_used_gb"`
	DiskTotalGB float64            `json:"disk_total_gb"`
	UptimeMs    int64              `json:"uptime_ms"`
	Interfaces  []InterfaceMetrics `json:"interfaces"`
}

type InterfaceMetrics struct {
	Name    string   `json:"name"`
	IPv6    []string `json:"ipv6,omitempty"`
	RxBytes uint64   `json:"rx_bytes"`
	TxBytes uint64   `json:"tx_bytes"`
	RxPPS   uint64   `json:"rx_pps"`
	TxPPS   uint64   `json:"tx_pps"`
	SpeedMb float64  `json:"speed_mb"`
}
