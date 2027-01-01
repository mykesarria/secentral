package model

import "time"

// FirewallNFLogGroup is reserved for structured SECENTRAL firewall events.
// Rules only copy the network and transport headers to this group; application
// payload is neither required nor persisted.
const FirewallNFLogGroup uint16 = 100

// FirewallEvent is an aggregated packet-level decision emitted by nftables.
// It deliberately remains separate from conntrack flows: a blocked probe may
// never become a connection, but it is still valuable security telemetry.
type FirewallEvent struct {
	ID       string `json:"id"`
	Sequence uint64 `json:"sequence"`

	Mode      OperatingMode `json:"mode"`
	Direction string        `json:"direction"`
	Family    string        `json:"family"`
	Protocol  string        `json:"protocol"`

	Src     string `json:"src"`
	Dst     string `json:"dst"`
	SrcPort string `json:"src_port,omitempty"`
	DstPort string `json:"dst_port,omitempty"`

	ClientIP    string `json:"client_ip,omitempty"`
	ClientPort  string `json:"client_port,omitempty"`
	RemoteIP    string `json:"remote_ip,omitempty"`
	RemotePort  string `json:"remote_port,omitempty"`
	ServicePort string `json:"service_port,omitempty"`

	InputInterface  string `json:"input_interface,omitempty"`
	OutputInterface string `json:"output_interface,omitempty"`
	Chain           string `json:"chain"`
	Action          string `json:"action"`
	RuleID          string `json:"rule_id"`
	RuleName        string `json:"rule_name,omitempty"`
	Reason          string `json:"reason"`
	Kind            string `json:"kind"`
	Label           string `json:"label"`
	TCPFlags        string `json:"tcp_flags,omitempty"`
	ICMPType        int    `json:"icmp_type,omitempty"`
	ICMPCode        int    `json:"icmp_code,omitempty"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Count     uint64    `json:"count"`
	Bytes     uint64    `json:"bytes"`
}

type FirewallEventSnapshot struct {
	Running   bool            `json:"running"`
	LastError string          `json:"last_error,omitempty"`
	Dropped   uint64          `json:"dropped"`
	Events    []FirewallEvent `json:"events"`
}
