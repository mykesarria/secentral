// Package netlink contains all kernel communication for the Net-Daemon.
//
// ZERO SHELL EXECUTION — every operation talks directly to the kernel
// via the Netlink socket API (AF_NETLINK / NETLINK_NETFILTER).
//
// Libraries used:
//
//	github.com/google/nftables  — nftables rule management via Netlink
//	github.com/vishvananda/netlink — route/interface management via Netlink
//
// The FirewallManager owns the SECENTRAL nftables table. Filter and NAT
// chains are updated independently so editing a filter rule cannot erase
// active port forwards.
package netlink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/secentral/secentral/internal/model"
)

const (
	ipv4BlocklistSetName     = "blocklist_ipv4"
	ipv6BlocklistSetName     = "blocklist_ipv6"
	natForwardChainName      = "nat_forward"
	dnsRedirectChainName     = "dns_redirect"
	dnsForwardChainName      = "dns_forward"
	dnsInputChainName        = "dns_input"
	vpnInputChainName        = "vpn_input"
	vpnForwardChainName      = "vpn_forward"
	internalInputChainName   = "internal_input"
	internalForwardChainName = "internal_forward"
)

// ── FirewallRule (wire format matching Manager's JSON) ────────

type FirewallRule struct {
	ID          string `json:"id"`
	Priority    int    `json:"priority"`
	Chain       string `json:"chain"`
	Family      string `json:"family"`
	Protocol    string `json:"protocol"`
	SrcAddr     string `json:"src_addr"`
	DstAddr     string `json:"dst_addr"`
	SrcPort     string `json:"src_port"`
	DstPort     string `json:"dst_port"`
	Action      string `json:"action"`
	Enabled     bool   `json:"enabled"`
	SystemMatch string `json:"system_match,omitempty"`
}

type NATRule struct {
	ID        string `json:"id"`
	Protocol  string `json:"protocol"`
	Interface string `json:"interface"`
	ExtPort   string `json:"ext_port"`
	IntIP     string `json:"int_ip"`
	IntPort   string `json:"int_port"`
	Enabled   bool   `json:"enabled"`
}

// ── FirewallManager ───────────────────────────────────────────

type FirewallManager struct {
	wanIface        string
	lanIface        string
	mode            model.OperatingMode
	suricataEnabled bool // if true, accepted traffic is queued to NFQ 0
}

func NewFirewallManager(wan, lan string, mode model.OperatingMode) (*FirewallManager, error) {
	if mode != model.ModeHost && mode != model.ModeGateway {
		return nil, fmt.Errorf("invalid operating mode %q", mode)
	}
	if mode.IsGateway() {
		if strings.TrimSpace(wan) == "" || strings.TrimSpace(lan) == "" {
			return nil, fmt.Errorf("gateway mode requires WAN and LAN interfaces")
		}
		if wan == lan {
			return nil, fmt.Errorf("gateway WAN and LAN interfaces must be different")
		}
	}
	return &FirewallManager{wanIface: wan, lanIface: lan, mode: mode, suricataEnabled: false}, nil
}

func (fm *FirewallManager) SetSuricataEnabled(enabled bool) {
	fm.suricataEnabled = enabled
}

// Status validates the essential SECENTRAL dataplane structure in the live
// kernel. A table that merely exists is not sufficient: without correctly
// hooked base chains and fail-closed policies the host may be unprotected.
// nftables.service is intentionally not used as the runtime health signal.
func (fm *FirewallManager) Status() (string, error) {
	conn, err := nftables.New()
	if err != nil {
		return "unknown", fmt.Errorf("nftables new: %w", err)
	}
	tables, err := conn.ListTables()
	if err != nil {
		return "unknown", fmt.Errorf("list nftables tables: %w", err)
	}
	var table *nftables.Table
	for _, candidate := range tables {
		if candidate.Family == nftables.TableFamilyINet && candidate.Name == "secentral" {
			table = candidate
			break
		}
	}
	if table == nil {
		return "inactive", nil
	}

	chains, err := conn.ListChains()
	if err != nil {
		return "unknown", fmt.Errorf("list nftables chains: %w", err)
	}
	byName := make(map[string]*nftables.Chain)
	for _, chain := range chains {
		if chain.Table != nil && chain.Table.Family == nftables.TableFamilyINet && chain.Table.Name == table.Name {
			byName[chain.Name] = chain
		}
	}
	if !validBaseChain(byName["input"], nftables.ChainHookInput, nftables.ChainPolicyDrop) ||
		!validBaseChain(byName["output"], nftables.ChainHookOutput, nftables.ChainPolicyAccept) {
		return "degraded", nil
	}
	if fm.mode.IsGateway() && !validBaseChain(byName["forward"], nftables.ChainHookForward, nftables.ChainPolicyDrop) {
		return "degraded", nil
	}
	return "active", nil
}

func validBaseChain(chain *nftables.Chain, hook *nftables.ChainHook, policy nftables.ChainPolicy) bool {
	if chain == nil || chain.Type != nftables.ChainTypeFilter || chain.Hooknum == nil || hook == nil ||
		chain.Priority == nil || chain.Policy == nil {
		return false
	}
	return *chain.Hooknum == *hook && *chain.Priority == *nftables.ChainPriorityFilter && *chain.Policy == policy
}

// InitChains is retained for callers that explicitly need a SECENTRAL table,
// but startup must not use it as a health repair: creating an empty table can
// make the control plane look alive while no base chain is actually filtering.
func (fm *FirewallManager) InitChains() error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}
	conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nftables init flush: %w", err)
	}
	slog.Info("nftables base table ensured", "mode", fm.mode, "table", "secentral")
	return nil
}

// ApplySafeMode is the final in-kernel fallback when the persisted recovery
// bootstrap itself cannot be loaded. It must fail closed: recovery may reduce
// functionality, but it must never turn INPUT or FORWARD into ACCEPT.
func (fm *FirewallManager) ApplySafeMode() error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	tables, listErr := conn.ListTables()
	if listErr != nil {
		return fmt.Errorf("safemode list tables: %w", listErr)
	}
	found := false
	for _, candidate := range tables {
		if candidate.Family == nftables.TableFamilyINet && candidate.Name == "secentral" {
			table = candidate
			found = true
			break
		}
	}
	if !found {
		table = conn.AddTable(table)
	}
	inputChain := conn.AddChain(&nftables.Chain{
		Name: "input", Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter,
		Policy: pointerOf(nftables.ChainPolicyDrop),
	})
	outputChain := conn.AddChain(&nftables.Chain{
		Name: "output", Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter,
		Policy: pointerOf(nftables.ChainPolicyAccept),
	})
	conn.FlushChain(inputChain)
	conn.FlushChain(outputChain)

	if fm.mode.IsGateway() {
		forwardChain := conn.AddChain(&nftables.Chain{
			Name: "forward", Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter,
			Policy: pointerOf(nftables.ChainPolicyDrop),
		})
		conn.FlushChain(forwardChain)
	}

	// Keep only protocol-safe local essentials in this last-resort policy. The
	// richer SSH/Web/DHCP recovery policy is loaded by /etc/nftables.conf
	// from the root-only privileged state directory before this fallback is attempted.
	minimal := []FirewallRule{
		{ID: "recovery-lo", Chain: "input", Family: "any", Protocol: "any", Action: "pass", Enabled: true, SystemMatch: "loopback"},
		{ID: "recovery-invalid", Chain: "input", Family: "any", Protocol: "any", Action: "drop", Enabled: true, SystemMatch: "conntrack_invalid"},
		{ID: "recovery-est", Chain: "input", Family: "any", Protocol: "any", Action: "pass", Enabled: true, SystemMatch: "established_related"},
		{ID: "recovery-icmp", Chain: "input", Family: "any", Protocol: "icmp", SrcAddr: "any", DstAddr: "any", Action: "pass", Enabled: true},
	}
	for _, rule := range minimal {
		variants, buildErr := fm.buildRuleVariants(rule)
		if buildErr != nil {
			return fmt.Errorf("compile fail-closed recovery rule %s: %w", rule.ID, buildErr)
		}
		for _, expressions := range variants {
			if rule.Action == "drop" || rule.Action == "reject" {
				addFirewallEventLogRule(conn, table, inputChain, firewallEventMatch(expressions), rule.ID, rule.Action, firewallEventReason(rule))
			}
			conn.AddRule(&nftables.Rule{Table: table, Chain: inputChain, Exprs: expressions})
		}
	}
	addFirewallEventLogRule(conn, table, inputChain, nil, "default-input", "drop", "default-policy")
	if fm.mode.IsGateway() {
		forwardChain := &nftables.Chain{Name: "forward", Table: table}
		addFirewallEventLogRule(conn, table, forwardChain, nil, "default-forward", "drop", "default-policy")
	}

	// Remove any remaining NFQUEUE path. Recovery must not depend on a userspace
	// IPS process being healthy.
	ipsPriority := nftables.ChainPriorityRef(10)
	for name, hook := range map[string]*nftables.ChainHook{
		"ips_input": nftables.ChainHookInput, "ips_output": nftables.ChainHookOutput,
		"ips_forward": nftables.ChainHookForward,
	} {
		chain := conn.AddChain(&nftables.Chain{Name: name, Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: hook, Priority: ipsPriority, Policy: pointerOf(nftables.ChainPolicyAccept)})
		conn.FlushChain(chain)
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("fail-closed recovery flush: %w", err)
	}
	slog.Error("FAIL-CLOSED RECOVERY ACTIVATED — INPUT/FORWARD remain DROP; persisted management recovery policy was unavailable")
	return nil
}

// ApplyRules atomically replaces filter rules on the base chains.
// NAT chains are deliberately left untouched and are managed by ApplyNAT.
//
// Atomicity: nftables Flush() sends all operations as a single Netlink
// message batch. Either all rules are applied or none are (kernel guarantee).
func (fm *FirewallManager) ApplyRules(ctx context.Context, payload json.RawMessage) error {
	var rules []FirewallRule
	if err := json.Unmarshal(payload, &rules); err != nil {
		return fmt.Errorf("unmarshal rules: %w", err)
	}
	if fm.mode.IsHost() {
		for _, rule := range rules {
			if rule.Enabled && rule.Chain == "forward" && rule.ID != "def-fwd-est" {
				return fmt.Errorf("rule %s uses forward chain in Host mode", rule.ID)
			}
		}
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	ipBlocklistSet, err := getOrCreateIPv4BlocklistSet(conn, table)
	if err != nil {
		return fmt.Errorf("prepare IPv4 blocklist set: %w", err)
	}
	ipv6BlocklistSet, err := getOrCreateIPv6BlocklistSet(conn, table)
	if err != nil {
		return fmt.Errorf("prepare IPv6 blocklist set: %w", err)
	}

	// 1. Rebuild base filter chains (flush existing)
	inputChain := conn.AddChain(&nftables.Chain{Name: "input", Table: table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: pointerOf(nftables.ChainPolicyDrop)})
	outputChain := conn.AddChain(&nftables.Chain{Name: "output", Table: table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: pointerOf(nftables.ChainPolicyAccept)})
	dnsInputChain := conn.AddChain(&nftables.Chain{Name: dnsInputChainName, Table: table})
	dnsForwardChain := conn.AddChain(&nftables.Chain{Name: dnsForwardChainName, Table: table})
	vpnInputChain := conn.AddChain(&nftables.Chain{Name: vpnInputChainName, Table: table})
	vpnForwardChain := conn.AddChain(&nftables.Chain{Name: vpnForwardChainName, Table: table})
	internalInputChain := conn.AddChain(&nftables.Chain{Name: internalInputChainName, Table: table})
	internalForwardChain := conn.AddChain(&nftables.Chain{Name: internalForwardChainName, Table: table})

	conn.FlushChain(inputChain)
	conn.FlushChain(outputChain)

	var fwdChain *nftables.Chain
	var natForwardChain *nftables.Chain
	if fm.mode.IsGateway() {
		fwdChain = conn.AddChain(&nftables.Chain{Name: "forward", Table: table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: pointerOf(nftables.ChainPolicyDrop)})
		conn.FlushChain(fwdChain)
		// This regular chain is owned by ApplyNAT. Firewall reloads keep its
		// contents and only preserve a jump after explicit user forward rules.
		natForwardChain = conn.AddChain(&nftables.Chain{Name: natForwardChainName, Table: table})
	}

	// Suricata runs in dedicated base chains after the normal firewall filter
	// priority. Packets rejected by firewall/blocklist policy never reach the
	// IPS, while accepted traffic can be inspected without shadowing anti-
	// lockout rules. The chains always exist and are flushed on every apply so
	// disabling IPS removes all queue rules atomically.
	ipsPriority := nftables.ChainPriorityRef(10)
	ipsInputChain := conn.AddChain(&nftables.Chain{
		Name: "ips_input", Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: ipsPriority,
		Policy: pointerOf(nftables.ChainPolicyAccept),
	})
	ipsOutputChain := conn.AddChain(&nftables.Chain{
		Name: "ips_output", Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: ipsPriority,
		Policy: pointerOf(nftables.ChainPolicyAccept),
	})
	ipsForwardChain := conn.AddChain(&nftables.Chain{
		Name: "ips_forward", Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookForward, Priority: ipsPriority,
		Policy: pointerOf(nftables.ChainPolicyAccept),
	})
	conn.FlushChain(ipsInputChain)
	conn.FlushChain(ipsOutputChain)
	conn.FlushChain(ipsForwardChain)

	// IP/CIDR threat feeds such as Spamhaus are enforced directly by nftables,
	// not translated to DNS RPZ. The set is persistent across normal filter
	// rule reloads and is updated independently by ApplyIPBlocklist.
	addIPv4BlocklistRule(conn, table, inputChain, ipBlocklistSet, 12)
	addIPv4BlocklistRule(conn, table, outputChain, ipBlocklistSet, 16)
	if fwdChain != nil {
		addIPv4BlocklistRule(conn, table, fwdChain, ipBlocklistSet, 12)
		addIPv4BlocklistRule(conn, table, fwdChain, ipBlocklistSet, 16)
	}
	addIPv6BlocklistRule(conn, table, inputChain, ipv6BlocklistSet, 8)
	addIPv6BlocklistRule(conn, table, outputChain, ipv6BlocklistSet, 24)
	if fwdChain != nil {
		addIPv6BlocklistRule(conn, table, fwdChain, ipv6BlocklistSet, 8)
		addIPv6BlocklistRule(conn, table, fwdChain, ipv6BlocklistSet, 24)
	}

	// DNS anti-bypass is independent desired state. Its helper survives an
	// ordinary firewall edit and runs before permissive operator/default rules,
	// otherwise a broad LAN -> WAN allow could silently defeat this protection.
	if fwdChain != nil {
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: fwdChain,
			Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: dnsForwardChain.Name}},
		})
	}

	// Add each enabled rule from DB to the correct base chain
	for _, r := range rules {
		if !r.Enabled {
			continue
		}

		var targetChain *nftables.Chain
		switch r.Chain {
		case "input":
			targetChain = inputChain
		case "output":
			targetChain = outputChain
		case "forward":
			if !fm.mode.IsGateway() {
				// The shared SQLite seed contains the gateway state rule even on
				// host installations. It is intentionally inactive in host mode.
				continue
			}
			targetChain = fwdChain
		default:
			return fmt.Errorf("rule %s uses unsupported chain %q", r.ID, r.Chain)
		}

		variants, err := fm.buildRuleVariants(r)
		if err != nil {
			return fmt.Errorf("compile rule %s: %w", r.ID, err)
		}

		for _, expressions := range variants {
			if r.Action == "drop" || r.Action == "reject" {
				addFirewallEventLogRule(conn, table, targetChain, firewallEventMatch(expressions), r.ID, r.Action, firewallEventReason(r))
			}
			conn.AddRule(&nftables.Rule{
				Table: table,
				Chain: targetChain,
				Exprs: expressions,
			})
		}
	}

	// DNS listener access is independent desired state. An explicit operator
	// rule above can still deny it; otherwise this helper opens only the local
	// service path currently enabled in DNS settings.
	conn.AddRule(&nftables.Rule{
		Table: table, Chain: inputChain,
		Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: dnsInputChain.Name}},
	})

	// WireGuard access is an independent transaction owned by ApplyVPNPolicy.
	// Filter reloads preserve the helper chains and only restore their jumps,
	// so editing an unrelated firewall rule cannot silently close the VPN.
	conn.AddRule(&nftables.Rule{
		Table: table, Chain: inputChain,
		Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: vpnInputChain.Name}},
	})
	// DHCP-created internal networks are independent desired state. Their
	// helper survives ordinary firewall edits and opens only DHCP/DNS locally.
	conn.AddRule(&nftables.Rule{
		Table: table, Chain: inputChain,
		Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: internalInputChain.Name}},
	})
	if fwdChain != nil {
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: fwdChain,
			Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: vpnForwardChain.Name}},
		})
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: fwdChain,
			Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: internalForwardChain.Name}},
		})
	}

	// Port-forward accepts are populated atomically by ApplyNAT in a regular
	// helper chain. Explicit forward rules above can still deny a DNAT flow; if
	// none matches, the configured Port Forward is allowed here.
	if fwdChain != nil && natForwardChain != nil {
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: fwdChain,
			Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: natForwardChain.Name}},
		})
	}

	// Default gateway fallback. It is intentionally appended after user rules
	// and DNAT accepts, allowing explicit forward/drop policies to override the
	// permissive LAN-to-WAN default instead of being shadowed by it.
	if fwdChain != nil {
		conn.AddRule(&nftables.Rule{
			Table: table,
			Chain: fwdChain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(fm.lanIface)},
				&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(fm.wanIface)},
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		})
	}

	// Observe unmatched INPUT/FORWARD packets immediately before their base
	// chain policy drops them. Logging is a separate, rate-limited rule and does
	// not alter the fail-closed verdict.
	addFirewallEventLogRule(conn, table, inputChain, nil, "default-input", "drop", "default-policy")
	if fwdChain != nil {
		addFirewallEventLogRule(conn, table, fwdChain, nil, "default-forward", "drop", "default-policy")
	}

	// ── IPS hook (Suricata NFQUEUE) ─────────────────────
	if fm.suricataEnabled {
		// Queue 0 is strict fail-closed inspection. Queue 1 is reserved for
		// management recovery traffic. On a Gateway it is constrained to the
		// LAN side even when the normal firewall rule also exposes management on
		// WAN; WAN-to-Gateway management must remain under strict IPS policy.
		for _, rule := range rules {
			if !isIPSRecoveryManagementRule(rule) {
				continue
			}
			recoveryRule := fm.recoveryManagementRule(rule)
			inputVariants, err := fm.buildRuleVariants(recoveryRule)
			if err != nil {
				return fmt.Errorf("compile IPS recovery management %s: %w", rule.ID, err)
			}
			for _, expressions := range inputVariants {
				queued, queueErr := replaceTerminalVerdictWithQueue(expressions, 1, true)
				if queueErr != nil {
					return fmt.Errorf("compile IPS recovery queue %s: %w", rule.ID, queueErr)
				}
				conn.AddRule(&nftables.Rule{Table: table, Chain: ipsInputChain, Exprs: queued})
			}

			outputRule := reverseManagementRule(recoveryRule)
			outputVariants, err := fm.buildRuleVariants(outputRule)
			if err != nil {
				return fmt.Errorf("compile IPS recovery response %s: %w", rule.ID, err)
			}
			for _, expressions := range outputVariants {
				queued, queueErr := replaceTerminalVerdictWithQueue(expressions, 1, true)
				if queueErr != nil {
					return fmt.Errorf("compile IPS recovery response queue %s: %w", rule.ID, queueErr)
				}
				conn.AddRule(&nftables.Rule{Table: table, Chain: ipsOutputChain, Exprs: queued})
			}
		}

		conn.AddRule(&nftables.Rule{Table: table, Chain: ipsInputChain, Exprs: suricataQueueExpressions(0, false)})
		conn.AddRule(&nftables.Rule{Table: table, Chain: ipsOutputChain, Exprs: suricataQueueExpressions(0, false)})
		if fm.mode.IsGateway() {
			conn.AddRule(&nftables.Rule{Table: table, Chain: ipsForwardChain, Exprs: suricataQueueExpressions(0, false)})
		}
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nftables flush rules: %w", err)
	}
	slog.Info("rules applied successfully directly to base chains", "count", len(rules))
	return nil
}

// ApplyDNSPolicy atomically owns service-driven DNS permissions. DoT LAN opens
// TCP/853 only on the protected interface while external TCP/UDP 853 forwarded
// from a Gateway LAN is logged and blocked. Unbound's upstream DoT uses OUTPUT
// and is therefore unaffected. DNS-over-HTTPS on 443 remains outside this
// port-based policy and requires destination intelligence in a later layer.
// Anti-Bypass covers the LAN and every internal network that already has DNS
// access to the appliance (see ApplyInternalNetworkPolicy).
func (fm *FirewallManager) ApplyDNSPolicy(policy model.DNSFirewallPolicy) error {
	if (policy.AntiBypass || policy.DoTLAN) && !fm.mode.IsGateway() {
		return errors.New("DNS LAN firewall policy requires SECENTRAL Gateway mode")
	}
	status, err := fm.Status()
	if err != nil || status != "active" {
		if !policy.AntiBypass && !policy.DoTLAN {
			return nil
		}
		return fmt.Errorf("SECENTRAL firewall must be active before applying DNS service policy (status=%s)", status)
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	dnsInput := conn.AddChain(&nftables.Chain{Name: dnsInputChainName, Table: table})
	dnsRedirect := conn.AddChain(&nftables.Chain{Name: dnsRedirectChainName, Table: table})
	dnsForward := conn.AddChain(&nftables.Chain{Name: dnsForwardChainName, Table: table})
	conn.FlushChain(dnsInput)
	conn.FlushChain(dnsRedirect)
	conn.FlushChain(dnsForward)

	input := conn.AddChain(&nftables.Chain{
		Name: "input", Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter,
		Policy: pointerOf(nftables.ChainPolicyDrop),
	})
	if !nftChainHasJump(conn, table, input, dnsInputChainName) {
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: input,
			Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: dnsInputChainName}},
		})
	}

	if fm.mode.IsGateway() {
		natPre := conn.AddChain(&nftables.Chain{
			Name: "nat_pre", Table: table, Type: nftables.ChainTypeNAT,
			Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest,
		})
		if !nftChainHasJump(conn, table, natPre, dnsRedirectChainName) {
			conn.AddRule(&nftables.Rule{
				Table: table, Chain: natPre,
				Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: dnsRedirectChainName}},
			})
		}
		forward := conn.AddChain(&nftables.Chain{
			Name: "forward", Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter,
			Policy: pointerOf(nftables.ChainPolicyDrop),
		})
		if !nftChainHasJump(conn, table, forward, dnsForwardChainName) {
			conn.AddRule(&nftables.Rule{
				Table: table, Chain: forward,
				Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: dnsForwardChainName}},
			})
		}
	}

	if policy.DoTLAN {
		variants, buildErr := fm.buildRuleVariants(FirewallRule{
			ID: "dns-dot-lan", Chain: "input", Family: "any", Protocol: "tcp",
			SrcAddr: "any", DstAddr: "any", DstPort: "853", Action: "pass", Enabled: true,
			SystemMatch: "lan_interface",
		})
		if buildErr != nil {
			return fmt.Errorf("compile local DoT permission: %w", buildErr)
		}
		for _, expressions := range variants {
			conn.AddRule(&nftables.Rule{Table: table, Chain: dnsInput, Exprs: expressions})
		}
	}

	var enforced []string
	if policy.AntiBypass {
		internal, readErr := internalNetworkInterfaces(conn, table)
		if readErr != nil {
			return fmt.Errorf("read internal networks for DNS policy: %w", readErr)
		}
		enforced = fm.dnsAntiBypassInterfaces(internal)
		if err := fm.addDNSAntiBypassRules(conn, table, enforced); err != nil {
			return err
		}
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("replace DNS service firewall policy: %w", err)
	}
	slog.Info("DNS service firewall policy applied", "anti_bypass", policy.AntiBypass,
		"dot_lan", policy.DoTLAN, "lan_interface", fm.lanIface,
		"anti_bypass_interfaces", enforced, "plain_dns_redirected", policy.AntiBypass, "external_dot_blocked", policy.AntiBypass)
	return nil
}

// dnsAntiBypassInterfaces returns the LAN plus the given internal networks,
// sorted and without duplicates.
func (fm *FirewallManager) dnsAntiBypassInterfaces(internal []string) []string {
	interfaces := append([]string{fm.lanIface}, internal...)
	sort.Strings(interfaces)
	return slices.Compact(interfaces)
}

// addDNSAntiBypassRules queues the redirect and external DoT block for each
// interface. The caller flushes both helper chains in the same batch.
func (fm *FirewallManager) addDNSAntiBypassRules(conn *nftables.Conn, table *nftables.Table, interfaces []string) error {
	dnsRedirect := &nftables.Chain{Name: dnsRedirectChainName, Table: table}
	dnsForward := &nftables.Chain{Name: dnsForwardChainName, Table: table}
	for _, interfaceName := range interfaces {
		for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			expressions := append(ipv4FamilyExprs(),
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(interfaceName)},
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: htons(53)},
				&expr.Counter{},
				&expr.Immediate{Register: 1, Data: htons(53)},
				&expr.Redir{RegisterProtoMin: 1},
			)
			conn.AddRule(&nftables.Rule{Table: table, Chain: dnsRedirect, Exprs: expressions})
		}

		variants, err := buildRuleVariantsForManagement(FirewallRule{
			ID: "dns-external-encrypted", Chain: "forward", Family: "any", Protocol: "tcp/udp",
			SrcAddr: "any", DstAddr: "any", DstPort: "853", Action: "drop", Enabled: true,
			SystemMatch: "lan_ingress",
		}, interfaceName)
		if err != nil {
			return fmt.Errorf("compile external encrypted DNS block for %s: %w", interfaceName, err)
		}
		for _, expressions := range variants {
			addFirewallEventLogRule(conn, table, dnsForward, firewallEventMatch(expressions),
				"dns-external-encrypted", "drop", "dns-bypass")
			conn.AddRule(&nftables.Rule{Table: table, Chain: dnsForward, Exprs: expressions})
		}
	}
	return nil
}

// internalNetworkInterfaces reads the networks currently allowed to use the
// appliance from the kernel, so the answer survives a Net-Daemon restart.
func internalNetworkInterfaces(conn *nftables.Conn, table *nftables.Table) ([]string, error) {
	rules, err := chainRules(conn, table, internalInputChainName)
	if err != nil {
		return nil, err
	}
	return ruleInterfaces(rules, expr.MetaKeyIIFNAME), nil
}

// chainRules treats a helper chain that does not exist yet as empty.
func chainRules(conn *nftables.Conn, table *nftables.Table, name string) ([]*nftables.Rule, error) {
	rules, err := conn.GetRules(table, &nftables.Chain{Name: name, Table: table})
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	return rules, err
}

// ruleInterfaces lists, sorted and without duplicates, the interfaces that
// rules match through the given meta key.
func ruleInterfaces(rules []*nftables.Rule, key expr.MetaKey) []string {
	var interfaces []string
	for _, rule := range rules {
		for index := 0; index+1 < len(rule.Exprs); index++ {
			meta, isMeta := rule.Exprs[index].(*expr.Meta)
			match, isMatch := rule.Exprs[index+1].(*expr.Cmp)
			if isMeta && isMatch && meta.Key == key && match.Op == expr.CmpOpEq {
				interfaces = append(interfaces, string(bytes.TrimRight(match.Data, "\x00")))
			}
		}
	}
	sort.Strings(interfaces)
	return slices.Compact(interfaces)
}

// DNSDoTLANPolicyStatus confirms that the local TCP/853 permission is both
// present and reachable from INPUT. A disabled setting leaves the helper chain
// empty, so service stop/disable closes the port without rewriting user rules.
func (fm *FirewallManager) DNSDoTLANPolicyStatus() (bool, error) {
	conn, err := nftables.New()
	if err != nil {
		return false, err
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	input := &nftables.Chain{Name: "input", Table: table}
	if !nftChainHasJump(conn, table, input, dnsInputChainName) {
		return false, nil
	}
	rules, rulesErr := conn.GetRules(table, &nftables.Chain{Name: dnsInputChainName, Table: table})
	// TCP x IPv4/IPv6, restricted to the protected interface.
	return rulesErr == nil && len(rules) == 2, rulesErr
}

// DNSPolicyStatus verifies the helper chains and their reachability without
// relying on the persisted UI setting alone. The policy is ready only when it
// covers every internal network that is currently active.
func (fm *FirewallManager) DNSPolicyStatus() (bool, error) {
	if !fm.mode.IsGateway() {
		return false, nil
	}
	conn, err := nftables.New()
	if err != nil {
		return false, err
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	natPre := &nftables.Chain{Name: "nat_pre", Table: table}
	forward := &nftables.Chain{Name: "forward", Table: table}
	if !nftChainHasJump(conn, table, natPre, dnsRedirectChainName) ||
		!nftChainHasJump(conn, table, forward, dnsForwardChainName) {
		return false, nil
	}
	internal, err := internalNetworkInterfaces(conn, table)
	if err != nil {
		return false, err
	}
	interfaces := fm.dnsAntiBypassInterfaces(internal)
	redirectRules, err := chainRules(conn, table, dnsRedirectChainName)
	if err != nil {
		return false, err
	}
	forwardRules, err := chainRules(conn, table, dnsForwardChainName)
	if err != nil {
		return false, err
	}
	// Per interface: TCP/UDP redirects, and TCP/UDP x IPv4/IPv6 blocks with a
	// separate NFLOG rule before each verdict.
	return len(redirectRules) == 2*len(interfaces) && len(forwardRules) == 8*len(interfaces) &&
		slices.Equal(ruleInterfaces(redirectRules, expr.MetaKeyIIFNAME), interfaces) &&
		slices.Equal(ruleInterfaces(forwardRules, expr.MetaKeyIIFNAME), interfaces), nil
}

// ApplyInternalNetworkPolicy converges the narrow firewall contract required
// by every enabled SECENTRAL DHCP network. It intentionally does not allow
// lateral forwarding between LANs/VLANs: each interface receives DHCP and DNS
// access to the appliance plus IPv4 egress to WAN, while segmentation remains
// controlled by explicit firewall and VPN rules. When DNS Anti-Bypass is active
// its coverage follows the new set of networks in the same transaction.
func (fm *FirewallManager) ApplyInternalNetworkPolicy(policy model.InternalNetworkFirewallPolicy) error {
	interfaces, err := fm.validateInternalNetworkPolicy(policy)
	if err != nil {
		return err
	}
	status, err := fm.Status()
	if err != nil || status != "active" {
		if !policy.Enabled {
			return nil
		}
		return fmt.Errorf("SECENTRAL firewall must be active before applying internal network policy (status=%s)", status)
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	inputChain := conn.AddChain(&nftables.Chain{Name: internalInputChainName, Table: table})
	forwardChain := conn.AddChain(&nftables.Chain{Name: internalForwardChainName, Table: table})
	redirectRules, err := chainRules(conn, table, dnsRedirectChainName)
	if err != nil {
		return fmt.Errorf("read DNS policy before changing internal networks: %w", err)
	}
	conn.FlushChain(inputChain)
	conn.FlushChain(forwardChain)

	if policy.Enabled {
		for _, interfaceName := range interfaces {
			interfaceMatch := func(key expr.MetaKey) []expr.Any {
				return []expr.Any{
					&expr.Meta{Key: key, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(interfaceName)},
				}
			}

			dhcpVariants, buildErr := fm.buildRuleVariants(FirewallRule{
				ID: "internal-dhcp-" + interfaceName, Chain: "input", Family: "ipv4", Protocol: "udp",
				SrcPort: "68", DstPort: "67", Action: "pass", Enabled: true,
			})
			if buildErr != nil {
				return fmt.Errorf("compile DHCP permission for %s: %w", interfaceName, buildErr)
			}
			for _, expressions := range dhcpVariants {
				conn.AddRule(&nftables.Rule{Table: table, Chain: inputChain,
					Exprs: append(interfaceMatch(expr.MetaKeyIIFNAME), expressions...)})
			}

			dnsVariants, buildErr := fm.buildRuleVariants(FirewallRule{
				ID: "internal-dns-" + interfaceName, Chain: "input", Family: "any", Protocol: "tcp/udp",
				DstPort: "53", Action: "pass", Enabled: true,
			})
			if buildErr != nil {
				return fmt.Errorf("compile DNS permission for %s: %w", interfaceName, buildErr)
			}
			for _, expressions := range dnsVariants {
				conn.AddRule(&nftables.Rule{Table: table, Chain: inputChain,
					Exprs: append(interfaceMatch(expr.MetaKeyIIFNAME), expressions...)})
			}

			conn.AddRule(&nftables.Rule{Table: table, Chain: forwardChain,
				Exprs: append(ipv4FamilyExprs(),
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(interfaceName)},
					&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(fm.wanIface)},
					&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictAccept},
				)})
		}
	}

	if len(redirectRules) > 0 {
		conn.FlushChain(&nftables.Chain{Name: dnsRedirectChainName, Table: table})
		conn.FlushChain(&nftables.Chain{Name: dnsForwardChainName, Table: table})
		if err := fm.addDNSAntiBypassRules(conn, table, fm.dnsAntiBypassInterfaces(interfaces)); err != nil {
			return err
		}
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("replace internal network firewall policy: %w", err)
	}
	slog.Info("internal network firewall policy applied", "enabled", policy.Enabled, "interfaces", interfaces)
	return nil
}

func (fm *FirewallManager) validateInternalNetworkPolicy(policy model.InternalNetworkFirewallPolicy) ([]string, error) {
	if !policy.Enabled {
		return nil, nil
	}
	if !fm.mode.IsGateway() {
		return nil, errors.New("internal DHCP networks require SECENTRAL Gateway mode")
	}
	if len(policy.Interfaces) == 0 || len(policy.Interfaces) > 64 {
		return nil, errors.New("internal network policy requires between one and 64 interfaces")
	}
	seen := make(map[string]struct{}, len(policy.Interfaces))
	interfaces := make([]string, 0, len(policy.Interfaces))
	for _, raw := range policy.Interfaces {
		name := strings.TrimSpace(raw)
		if name == "" || name == "lo" || name == fm.wanIface || name == "secentral-wg0" || len(name) > 15 {
			return nil, fmt.Errorf("invalid internal network interface %q", raw)
		}
		if _, err := net.InterfaceByName(name); err != nil {
			return nil, fmt.Errorf("internal network interface %q is unavailable", name)
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		interfaces = append(interfaces, name)
	}
	sort.Strings(interfaces)
	return interfaces, nil
}

// ApplyVPNPolicy atomically replaces only the WireGuard helper chains. The
// base filter policy remains fail-closed and keeps explicit user rules ahead
// of these managed permissions.
func (fm *FirewallManager) ApplyVPNPolicy(policy model.VPNFirewallPolicy) error {
	if err := fm.validateVPNPolicy(policy); err != nil {
		return err
	}
	status, err := fm.Status()
	if err != nil || status != "active" {
		if !policy.Enabled {
			// With no active fail-closed base chains there is no reachable VPN
			// helper path to clear. This also keeps rollback of a disabled tunnel
			// possible while the base firewall is being recovered separately.
			return nil
		}
		return fmt.Errorf("SECENTRAL firewall must be active before applying VPN access policy (status=%s)", status)
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	inputChain := conn.AddChain(&nftables.Chain{Name: vpnInputChainName, Table: table})
	forwardChain := conn.AddChain(&nftables.Chain{Name: vpnForwardChainName, Table: table})
	conn.FlushChain(inputChain)
	conn.FlushChain(forwardChain)

	if policy.Enabled {
		variants, buildErr := fm.buildRuleVariants(FirewallRule{
			ID: "vpn-wireguard-ingress", Chain: "input", Family: "any", Protocol: "udp",
			DstPort: strconv.Itoa(policy.ListenPort), Action: "pass", Enabled: true,
			SystemMatch: "wan_interface",
		})
		if buildErr != nil {
			return fmt.Errorf("compile VPN ingress permission: %w", buildErr)
		}
		for _, expressions := range variants {
			conn.AddRule(&nftables.Rule{Table: table, Chain: inputChain, Exprs: expressions})
		}
		// A narrow ICMP health path lets an operator prove the encrypted tunnel
		// independently before testing a LAN host. Other services on the
		// appliance remain governed by the normal INPUT policy.
		for _, peer := range policy.Peers {
			for _, source := range peer.SourceNetworks {
				variants, buildErr := fm.buildRuleVariants(FirewallRule{
					ID: "vpn-health-" + peer.ID, Chain: "input", Family: "ipv4", Protocol: "icmp",
					SrcAddr: source, Action: "pass", Enabled: true,
				})
				if buildErr != nil {
					return fmt.Errorf("compile VPN health permission for peer %s: %w", peer.ID, buildErr)
				}
				for _, expressions := range variants {
					interfaceMatch := []expr.Any{
						&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(policy.InterfaceName)},
					}
					conn.AddRule(&nftables.Rule{Table: table, Chain: inputChain,
						Exprs: append(interfaceMatch, expressions...)})
				}
			}
		}

		if fm.mode.IsGateway() {
			for _, peer := range policy.Peers {
				addPeerRules := func(destination string, interfaceMatch ...expr.Any) error {
					for _, source := range peer.SourceNetworks {
						variants, err := fm.buildRuleVariants(FirewallRule{
							ID: "vpn-peer-" + peer.ID, Chain: "forward", Family: "ipv4", Protocol: "any",
							SrcAddr: source, DstAddr: destination, Action: "pass", Enabled: true,
						})
						if err != nil {
							return fmt.Errorf("compile VPN route permission for peer %s: %w", peer.ID, err)
						}
						for _, expressions := range variants {
							conn.AddRule(&nftables.Rule{Table: table, Chain: forwardChain,
								Exprs: append(slices.Clone(interfaceMatch), expressions...)})
						}
					}
					return nil
				}
				fromTunnel := []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(policy.InterfaceName)},
				}
				for _, destination := range peer.Destinations {
					if err := addPeerRules(destination, fromTunnel...); err != nil {
						return err
					}
				}
				if peer.InternetAccess {
					// Internet means the WAN only. Without the output interface this
					// rule would also open every LAN and VLAN behind the appliance.
					toWAN := append(slices.Clone(fromTunnel),
						&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(fm.wanIface)})
					if err := addPeerRules("any", toWAN...); err != nil {
						return err
					}
				}
				if peer.Mode == "site_to_site" {
					// Site-to-site is symmetric: hosts behind SECENTRAL must be able
					// to initiate traffic towards the branch networks as well. Return
					// traffic is already covered by the global established/related rule.
					for _, localNetwork := range peer.Destinations {
						for _, remoteNetwork := range peer.SourceNetworks {
							variants, buildErr := fm.buildRuleVariants(FirewallRule{
								ID: "vpn-site-reverse-" + peer.ID, Chain: "forward", Family: "ipv4", Protocol: "any",
								SrcAddr: localNetwork, DstAddr: remoteNetwork, Action: "pass", Enabled: true,
							})
							if buildErr != nil {
								return fmt.Errorf("compile reverse VPN route permission for peer %s: %w", peer.ID, buildErr)
							}
							for _, expressions := range variants {
								interfaceMatch := []expr.Any{
									&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
									&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(policy.InterfaceName)},
								}
								conn.AddRule(&nftables.Rule{Table: table, Chain: forwardChain,
									Exprs: append(interfaceMatch, expressions...)})
							}
						}
					}
				}
			}
		}
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("replace VPN firewall policy: %w", err)
	}
	slog.Info("VPN firewall policy applied", "enabled", policy.Enabled, "peers", len(policy.Peers),
		"listen_port", policy.ListenPort)
	return nil
}

func (fm *FirewallManager) validateVPNPolicy(policy model.VPNFirewallPolicy) error {
	if !policy.Enabled {
		return nil
	}
	if policy.InterfaceName != "secentral-wg0" {
		return fmt.Errorf("VPN firewall policy uses an unexpected interface")
	}
	if policy.IngressInterface != fm.wanIface || strings.TrimSpace(policy.IngressInterface) == "" {
		return fmt.Errorf("VPN ingress must use the configured WAN or Host interface")
	}
	if policy.ListenPort < 1 || policy.ListenPort > 65535 {
		return fmt.Errorf("VPN firewall policy requires a fixed UDP listen port")
	}
	for _, peer := range policy.Peers {
		// Empty is the pre-site-to-site persisted representation and retains
		// the former one-way remote-access behavior during upgrade/rollback.
		if peer.Mode != "" && peer.Mode != "remote_access" && peer.Mode != "site_to_site" {
			return fmt.Errorf("VPN peer %s uses an invalid connection mode", peer.ID)
		}
		if (len(peer.Destinations) > 0 || peer.InternetAccess) && !fm.mode.IsGateway() {
			return fmt.Errorf("routed VPN access requires SECENTRAL Gateway mode")
		}
		if (len(peer.Destinations) > 0 || peer.InternetAccess) && len(peer.SourceNetworks) == 0 {
			return fmt.Errorf("VPN peer %s has no IPv4 source address for routed access", peer.ID)
		}
		if peer.Mode == "site_to_site" && (len(peer.Destinations) == 0 || len(peer.SourceNetworks) == 0 || peer.InternetAccess) {
			return fmt.Errorf("VPN site-to-site peer %s requires explicit local and remote networks without Internet mode", peer.ID)
		}
		for _, raw := range append(append([]string{}, peer.SourceNetworks...), peer.Destinations...) {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() || prefix != prefix.Masked() || prefix.String() != raw || prefix.Bits() == 0 {
				return fmt.Errorf("VPN peer %s contains an invalid IPv4 access prefix %q", peer.ID, raw)
			}
		}
	}
	return nil
}

// VPNPolicyStatus checks both the helper-chain rules and the jumps that make
// them reachable from the fail-closed base chains.
func (fm *FirewallManager) VPNPolicyStatus(policy model.VPNFirewallPolicy) (bool, error) {
	if !policy.Enabled {
		return false, nil
	}
	conn, err := nftables.New()
	if err != nil {
		return false, err
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	input := &nftables.Chain{Name: "input", Table: table}
	vpnInput := &nftables.Chain{Name: vpnInputChainName, Table: table}
	if !nftChainHasJump(conn, table, input, vpnInputChainName) {
		return false, nil
	}
	inputRules, err := conn.GetRules(table, vpnInput)
	expectedInputRules := 2 // UDP listener, one rule for IPv4 and one for IPv6.
	for _, peer := range policy.Peers {
		expectedInputRules += len(peer.SourceNetworks) // IPv4 ICMP health rule.
	}
	if err != nil || len(inputRules) != expectedInputRules {
		return false, err
	}
	needsForward := false
	expectedForwardRules := 0
	expectedInternetRules := 0
	for _, peer := range policy.Peers {
		needsForward = needsForward || len(peer.Destinations) > 0 || peer.InternetAccess
		expectedForwardRules += len(peer.SourceNetworks) * len(peer.Destinations)
		if peer.InternetAccess {
			expectedInternetRules += len(peer.SourceNetworks)
		}
		if peer.Mode == "site_to_site" {
			expectedForwardRules += len(peer.Destinations) * len(peer.SourceNetworks)
		}
	}
	if !needsForward {
		return true, nil
	}
	forward := &nftables.Chain{Name: "forward", Table: table}
	vpnForward := &nftables.Chain{Name: vpnForwardChainName, Table: table}
	if !nftChainHasJump(conn, table, forward, vpnForwardChainName) {
		return false, nil
	}
	forwardRules, err := conn.GetRules(table, vpnForward)
	if err != nil {
		return false, err
	}
	// Internet rules are counted by their WAN restriction: a rule without it
	// would also expose the internal networks and must never look healthy.
	internetRules := 0
	for _, rule := range forwardRules {
		if slices.Contains(ruleInterfaces([]*nftables.Rule{rule}, expr.MetaKeyOIFNAME), fm.wanIface) {
			internetRules++
		}
	}
	return internetRules == expectedInternetRules &&
		len(forwardRules) == expectedForwardRules+expectedInternetRules, nil
}

func nftChainHasJump(conn *nftables.Conn, table *nftables.Table, chain *nftables.Chain, target string) bool {
	rules, err := conn.GetRules(table, chain)
	if err != nil {
		return false
	}
	for _, rule := range rules {
		for _, expression := range rule.Exprs {
			if verdict, ok := expression.(*expr.Verdict); ok && verdict.Kind == expr.VerdictJump && verdict.Chain == target {
				return true
			}
		}
	}
	return false
}

func suricataQueueExpressions(queue uint16, bypass bool) []expr.Any {
	queueExpr := &expr.Queue{Num: queue}
	if bypass {
		queueExpr.Flag = expr.QueueFlagBypass
	}
	return []expr.Any{
		&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: []byte{14, 0, 0, 0}, // NEW(0x08)|ESTABLISHED(0x02)|RELATED(0x04)
			Xor:  []byte{0, 0, 0, 0},
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
		&expr.Counter{},
		queueExpr,
	}
}

func replaceTerminalVerdictWithQueue(expressions []expr.Any, queue uint16, bypass bool) ([]expr.Any, error) {
	if len(expressions) == 0 {
		return nil, errors.New("empty management rule expression")
	}
	if _, ok := expressions[len(expressions)-1].(*expr.Verdict); !ok {
		return nil, errors.New("management rule does not end in a verdict")
	}
	queued := append([]expr.Any(nil), expressions[:len(expressions)-1]...)
	queueExpr := &expr.Queue{Num: queue}
	if bypass {
		queueExpr.Flag = expr.QueueFlagBypass
	}
	queued = append(queued, queueExpr)
	return queued, nil
}

func isIPSRecoveryManagementRule(rule FirewallRule) bool {
	if !rule.Enabled || rule.Action != "pass" || rule.Chain != "input" || rule.Protocol != "tcp" {
		return false
	}
	return rule.ID == "def-ssh" || rule.ID == "def-web"
}

func (fm *FirewallManager) recoveryManagementRule(rule FirewallRule) FirewallRule {
	clone := rule
	// Recovery availability is deliberately local. In Gateway mode this forces
	// both SSH and Web recovery traffic to LAN only; WAN management continues
	// through the strict queue. In Host mode management_interface resolves to
	// the single configured interface.
	clone.SystemMatch = "management_interface"
	return clone
}

func reverseManagementRule(rule FirewallRule) FirewallRule {
	systemMatch := rule.SystemMatch
	if systemMatch == "management_interface" {
		systemMatch = "management_egress"
	} else if systemMatch == "management_wan_lan" {
		systemMatch = "management_wan_lan_egress"
	}
	return FirewallRule{
		ID:          rule.ID + "-response",
		Chain:       "output",
		SystemMatch: systemMatch,
		Family:      rule.Family,
		Protocol:    rule.Protocol,
		SrcAddr:     rule.DstAddr,
		DstAddr:     rule.SrcAddr,
		SrcPort:     rule.DstPort,
		DstPort:     rule.SrcPort,
		Action:      "pass",
		Enabled:     true,
	}
}

func getOrCreateIPv4BlocklistSet(conn *nftables.Conn, table *nftables.Table) (*nftables.Set, error) {
	return getOrCreateIPBlocklistSet(
		conn,
		table,
		ipv4BlocklistSetName,
		nftables.TypeIPAddr,
		"SECENTRAL IPv4 threat intelligence",
	)
}

func getOrCreateIPv6BlocklistSet(conn *nftables.Conn, table *nftables.Table) (*nftables.Set, error) {
	return getOrCreateIPBlocklistSet(
		conn,
		table,
		ipv6BlocklistSetName,
		nftables.TypeIP6Addr,
		"SECENTRAL IPv6 threat intelligence",
	)
}

func getOrCreateIPBlocklistSet(
	conn *nftables.Conn,
	table *nftables.Table,
	name string,
	keyType nftables.SetDatatype,
	comment string,
) (*nftables.Set, error) {
	sets, err := conn.GetSets(table)
	if err != nil {
		return nil, err
	}
	for _, set := range sets {
		if set.Name == name {
			return set, nil
		}
	}

	set := &nftables.Set{
		Table:        table,
		Name:         name,
		KeyType:      keyType,
		KeyByteOrder: binaryutil.BigEndian,
		Interval:     true,
		AutoMerge:    true,
		Comment:      comment,
	}
	if err := conn.AddSet(set, nil); err != nil {
		return nil, err
	}
	return set, nil
}

func addIPv4BlocklistRule(conn *nftables.Conn, table *nftables.Table, chain *nftables.Chain, set *nftables.Set, offset uint32) {
	addIPBlocklistRule(conn, table, chain, set, unix.NFPROTO_IPV4, offset, 4)
}

func addIPv6BlocklistRule(conn *nftables.Conn, table *nftables.Table, chain *nftables.Chain, set *nftables.Set, offset uint32) {
	addIPBlocklistRule(conn, table, chain, set, unix.NFPROTO_IPV6, offset, 16)
}

func addIPBlocklistRule(
	conn *nftables.Conn,
	table *nftables.Table,
	chain *nftables.Chain,
	set *nftables.Set,
	nfproto byte,
	offset uint32,
	length uint32,
) {
	match := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
	}
	addFirewallEventLogRule(conn, table, chain, match, "ip-blocklist", "drop", "blocklist")
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: append(append([]expr.Any(nil), match...),
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		),
	})
}

// ApplyIPBlocklist atomically replaces the independent IPv4 and IPv6 interval
// sets used by the built-in input/output/forward drop rules. It accepts
// addresses and prefixes, compacts overlapping ranges and clears stale entries
// in both families when cidrs is empty.
func (fm *FirewallManager) ApplyIPBlocklist(cidrs []string) error {
	ipv4Elements, err := ipCIDRsToSetElements(cidrs, 4)
	if err != nil {
		return err
	}
	ipv6Elements, err := ipCIDRsToSetElements(cidrs, 6)
	if err != nil {
		return err
	}
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	ipv4Set, err := getOrCreateIPv4BlocklistSet(conn, table)
	if err != nil {
		return fmt.Errorf("prepare IPv4 blocklist set: %w", err)
	}
	ipv6Set, err := getOrCreateIPv6BlocklistSet(conn, table)
	if err != nil {
		return fmt.Errorf("prepare IPv6 blocklist set: %w", err)
	}
	conn.FlushSet(ipv4Set)
	conn.FlushSet(ipv6Set)
	if len(ipv4Elements) > 0 {
		if err := conn.SetAddElements(ipv4Set, ipv4Elements); err != nil {
			return fmt.Errorf("queue IPv4 blocklist elements: %w", err)
		}
	}
	if len(ipv6Elements) > 0 {
		if err := conn.SetAddElements(ipv6Set, ipv6Elements); err != nil {
			return fmt.Errorf("queue IPv6 blocklist elements: %w", err)
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("replace IP blocklist set: %w", err)
	}
	return nil
}

type ipRange struct {
	start *big.Int
	end   *big.Int // exclusive
}

func ipv4CIDRsToSetElements(cidrs []string) ([]nftables.SetElement, error) {
	return ipCIDRsToSetElements(cidrs, 4)
}

func ipv6CIDRsToSetElements(cidrs []string) ([]nftables.SetElement, error) {
	return ipCIDRsToSetElements(cidrs, 6)
}

func ipCIDRsToSetElements(cidrs []string, family int) ([]nftables.SetElement, error) {
	addressBits := 32
	addressBytes := 4
	familyName := "IPv4"
	if family == 6 {
		addressBits = 128
		addressBytes = 16
		familyName = "IPv6"
	} else if family != 4 {
		return nil, fmt.Errorf("unsupported IP family %d", family)
	}

	ranges := make([]ipRange, 0, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			addr, addrErr := netip.ParseAddr(raw)
			if addrErr != nil {
				return nil, fmt.Errorf("invalid IP address or prefix %q", raw)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if (family == 4 && !prefix.Addr().Is4()) ||
			(family == 6 && prefix.Addr().Is4()) {
			continue
		}
		prefix = prefix.Masked()
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("%s prefix expands to the entire address space and is unsafe", familyName)
		}
		start := new(big.Int).SetBytes(prefix.Addr().AsSlice())
		size := new(big.Int).Lsh(big.NewInt(1), uint(addressBits-prefix.Bits()))
		end := new(big.Int).Add(new(big.Int).Set(start), size)
		ranges = append(ranges, ipRange{start: start, end: end})
	}

	sort.Slice(ranges, func(i, j int) bool {
		if cmp := ranges[i].start.Cmp(ranges[j].start); cmp == 0 {
			return ranges[i].end.Cmp(ranges[j].end) < 0
		}
		return ranges[i].start.Cmp(ranges[j].start) < 0
	})
	merged := ranges[:0]
	for _, current := range ranges {
		if len(merged) == 0 ||
			current.start.Cmp(merged[len(merged)-1].end) > 0 {
			merged = append(merged, current)
			continue
		}
		if current.end.Cmp(merged[len(merged)-1].end) > 0 {
			merged[len(merged)-1].end = current.end
		}
	}

	elements := make([]nftables.SetElement, 0, 2*len(merged))
	addressSpaceEnd := new(big.Int).Lsh(big.NewInt(1), uint(addressBits))
	for _, item := range merged {
		start := bigIntAddressBytes(item.start, addressBytes)
		if item.end.Cmp(addressSpaceEnd) > 0 {
			return nil, fmt.Errorf("%s interval ends outside the address space", familyName)
		}
		if item.end.Cmp(addressSpaceEnd) == 0 {
			// An exclusive end cannot encode 2^32 or 2^128 in an address-sized
			// key. NFTA_SET_ELEM_KEY_END represents the inclusive closing key
			// directly, so terminal prefixes such as FireHOL's 224.0.0.0/3 and
			// an IPv6 prefix ending at ffff:... remain valid.
			inclusiveEnd := new(big.Int).Sub(new(big.Int).Set(item.end), big.NewInt(1))
			elements = append(elements, nftables.SetElement{
				Key:    start,
				KeyEnd: bigIntAddressBytes(inclusiveEnd, addressBytes),
			})
			continue
		}
		elements = append(elements, nftables.SetElement{Key: start})
		end := bigIntAddressBytes(item.end, addressBytes)
		elements = append(elements, nftables.SetElement{Key: end, IntervalEnd: true})
	}
	return elements, nil
}

func bigIntAddressBytes(value *big.Int, size int) []byte {
	result := make([]byte, size)
	bytes := value.Bytes()
	copy(result[size-len(bytes):], bytes)
	return result
}

// compiledNATRule is the validated kernel form of one enabled Port Forward.
// Validation happens for the entire desired state before any Netlink mutation
// is queued, so one legacy/corrupt entry cannot be silently skipped while the
// API reports that the NAT policy is synchronized.
type compiledNATRule struct {
	rule     NATRule
	dstIP    []byte
	extPort  uint16
	intPort  uint16
	protoNum byte
}

func (fm *FirewallManager) compileNATRules(rules []NATRule) ([]compiledNATRule, error) {
	if !fm.mode.IsGateway() {
		for _, rule := range rules {
			if rule.Enabled {
				return nil, fmt.Errorf("NAT Port Forward %s is enabled in Host mode", rule.ID)
			}
		}
		return nil, nil
	}

	compiled := make([]compiledNATRule, 0, len(rules))
	seenExternal := make(map[string]string)
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if strings.TrimSpace(rule.Interface) == "" {
			return nil, fmt.Errorf("NAT rule %s has no ingress interface", rule.ID)
		}
		if rule.Interface != fm.wanIface {
			return nil, fmt.Errorf("NAT rule %s uses ingress interface %q; configured WAN is %q", rule.ID, rule.Interface, fm.wanIface)
		}
		dstIP := net.ParseIP(strings.TrimSpace(rule.IntIP)).To4()
		if dstIP == nil {
			return nil, fmt.Errorf("NAT rule %s has invalid IPv4 destination %q", rule.ID, rule.IntIP)
		}
		intPort, err := parseSinglePort(rule.IntPort)
		if err != nil {
			return nil, fmt.Errorf("NAT rule %s internal port: %w", rule.ID, err)
		}
		extPort, err := parseSinglePort(rule.ExtPort)
		if err != nil {
			return nil, fmt.Errorf("NAT rule %s external port: %w", rule.ID, err)
		}
		protoNum, err := protocolNumber(rule.Protocol)
		if err != nil || (protoNum != 6 && protoNum != 17) {
			return nil, fmt.Errorf("NAT rule %s has invalid protocol %q", rule.ID, rule.Protocol)
		}
		conflictKey := fmt.Sprintf("%s|%s|%d", rule.Interface, strings.ToLower(rule.Protocol), extPort)
		if previousID, exists := seenExternal[conflictKey]; exists {
			return nil, fmt.Errorf("NAT rules %s and %s expose the same %s/%d on %s", previousID, rule.ID, strings.ToUpper(rule.Protocol), extPort, rule.Interface)
		}
		seenExternal[conflictKey] = rule.ID
		compiled = append(compiled, compiledNATRule{
			rule: rule, dstIP: dstIP, extPort: extPort, intPort: intPort, protoNum: protoNum,
		})
	}
	return compiled, nil
}

func (fm *FirewallManager) natDNATExpressions(rule compiledNATRule) []expr.Any {
	expressions := make([]expr.Any, 0, 14)
	expressions = append(expressions, ipv4FamilyExprs()...)
	expressions = append(expressions,
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(rule.rule.Interface)},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{rule.protoNum}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: htons(rule.extPort)},
		&expr.Counter{},
		// NAT reads the address and port from these registers, so they must be
		// populated before the NAT expression is evaluated.
		&expr.Immediate{Register: 1, Data: rule.dstIP},
		&expr.Immediate{Register: 2, Data: htons(rule.intPort)},
		&expr.NAT{
			Type: expr.NATTypeDestNAT, Family: uint32(nftables.TableFamilyIPv4),
			RegAddrMin: 1, RegProtoMin: 2,
		},
	)
	return expressions
}

// natForwardExpressions permits the post-DNAT tuple in the normal forward
// hook. The jump to this chain is placed after explicit user forward rules, so
// a deliberate deny can still override a Port Forward. Without this helper a
// DNAT rule existed in prerouting but the default forward policy dropped every
// new WAN->LAN connection, making the NAT screen appear functional while no
// Port Forward could actually pass traffic.
//
// The destination may live behind the LAN or any VLAN, so the output interface
// is whatever the routing table selects for that exact host, except the ingress
// interface itself.
func (fm *FirewallManager) natForwardExpressions(rule compiledNATRule) []expr.Any {
	expressions := make([]expr.Any, 0, 14)
	expressions = append(expressions, ipv4FamilyExprs()...)
	expressions = append(expressions,
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(rule.rule.Interface)},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifaceBytes(rule.rule.Interface)},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{rule.protoNum}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: rule.dstIP},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: htons(rule.intPort)},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)
	return expressions
}

// ApplyNAT rebuilds all DNAT, source-NAT and Port-Forward acceptance state in
// one Netlink batch. Firewall-only updates never flush these chains, so a port
// forward cannot disappear merely because an unrelated filter rule was edited.
func (fm *FirewallManager) ApplyNAT(ctx context.Context, payload json.RawMessage) error {
	var rules []NATRule
	if err := json.Unmarshal(payload, &rules); err != nil {
		return fmt.Errorf("unmarshal nat rules: %w", err)
	}
	compiled, err := fm.compileNATRules(rules)
	if err != nil {
		return err
	}
	if !fm.mode.IsGateway() {
		return nil
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables new: %w", err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	natPreChain := conn.AddChain(&nftables.Chain{
		Name: "nat_pre", Table: table, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest,
	})
	natPostChain := conn.AddChain(&nftables.Chain{
		Name: "nat_post", Table: table, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource,
	})
	dnsRedirectChain := conn.AddChain(&nftables.Chain{Name: dnsRedirectChainName, Table: table})
	natForwardChain := conn.AddChain(&nftables.Chain{Name: natForwardChainName, Table: table})
	conn.FlushChain(natPreChain)
	conn.FlushChain(natPostChain)
	conn.FlushChain(natForwardChain)

	// Plain DNS interception is managed independently from user Port Forwards.
	// Preserve its helper and restore the jump whenever NAT desired state is
	// rebuilt so a WAN change cannot silently remove LAN DNS enforcement.
	conn.AddRule(&nftables.Rule{
		Table: table, Chain: natPreChain,
		Exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictJump, Chain: dnsRedirectChain.Name}},
	})

	// Gateway source NAT is part of the NAT desired state and is recreated
	// together with Port Forwards.
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: natPostChain,
		Exprs: append(ipv4FamilyExprs(),
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(fm.wanIface)},
			&expr.Counter{},
			&expr.Masq{},
		),
	})

	for _, rule := range compiled {
		conn.AddRule(&nftables.Rule{Table: table, Chain: natPreChain, Exprs: fm.natDNATExpressions(rule)})
		conn.AddRule(&nftables.Rule{Table: table, Chain: natForwardChain, Exprs: fm.natForwardExpressions(rule)})
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nftables flush NAT: %w", err)
	}
	slog.Info("NAT rules applied", "configured", len(rules), "enabled", len(compiled))
	return nil
}

// SetIPForward controls the currently supported routing plane. Gateway
// stabilization is IPv4-only: IPv6 forwarding stays disabled until WAN IPv6,
// prefix delegation, LAN RA/DHCPv6 and firewall policy are provisioned together.
func (fm *FirewallManager) SetIPForward(enable bool) error {
	ipv4Val := []byte("0\n")
	if enable {
		ipv4Val = []byte("1\n")
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", ipv4Val, 0644); err != nil {
		return fmt.Errorf("set IPv4 forwarding: %w", err)
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("0\n"), 0644); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("disable IPv6 forwarding: %w", err)
	}
	slog.Info("ip forwarding state applied", "ipv4_enabled", enable, "ipv6_enabled", false)
	return nil
}

// ── Route management (vishvananda/netlink) ────────────────────

// AddRoute adds a static route via Netlink — no `ip route add` shell call.
func AddRoute(dst string, gw string, ifaceName string) error {
	iface, err := vnl.LinkByName(ifaceName)
	if err != nil {
		return fmt.Errorf("interface %s not found: %w", ifaceName, err)
	}
	dstNet, gateway, err := parseRouteDestinationGateway(dst, gw)
	if err != nil {
		return err
	}
	return vnl.RouteAdd(&vnl.Route{
		LinkIndex: iface.Attrs().Index,
		Dst:       dstNet,
		Gw:        gateway,
	})
}

func parseRouteDestinationGateway(dst, gw string) (*net.IPNet, net.IP, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(dst))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid destination CIDR: %w", err)
	}
	gateway, err := netip.ParseAddr(strings.TrimSpace(gw))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid gateway address: %w", err)
	}
	if prefix.Addr().Is4() != gateway.Is4() {
		return nil, nil, fmt.Errorf("route destination and gateway use different address families")
	}
	_, destination, err := net.ParseCIDR(prefix.Masked().String())
	if err != nil {
		return nil, nil, fmt.Errorf("normalize destination CIDR: %w", err)
	}
	return destination, net.IP(gateway.AsSlice()), nil
}

// ListInterfaces returns current interface state using Netlink.
func ListInterfaces() ([]InterfaceInfo, error) {
	links, err := vnl.LinkList()
	if err != nil {
		return nil, err
	}
	var result []InterfaceInfo
	for _, l := range links {
		attrs := l.Attrs()
		addrs, _ := vnl.AddrList(l, vnl.FAMILY_ALL)
		var ipAddrs []string
		for _, a := range addrs {
			ipAddrs = append(ipAddrs, a.IPNet.String())
		}
		result = append(result, InterfaceInfo{
			Name:      attrs.Name,
			State:     attrs.OperState.String(),
			MAC:       attrs.HardwareAddr.String(),
			MTU:       attrs.MTU,
			Flags:     attrs.Flags.String(),
			IPAddrs:   ipAddrs,
			RxBytes:   attrs.Statistics.RxBytes,
			TxBytes:   attrs.Statistics.TxBytes,
			RxPackets: attrs.Statistics.RxPackets,
			TxPackets: attrs.Statistics.TxPackets,
		})
	}
	return result, nil
}

type InterfaceInfo struct {
	Name      string   `json:"name"`
	State     string   `json:"state"`
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	Flags     string   `json:"flags"`
	IPAddrs   []string `json:"ip_addrs"`
	RxBytes   uint64   `json:"rx_bytes"`
	TxBytes   uint64   `json:"tx_bytes"`
	RxPackets uint64   `json:"rx_packets"`
	TxPackets uint64   `json:"tx_packets"`
}

// ── Expression builders ───────────────────────────────────────

// buildRuleVariants translates one logical rule into one or more nftables
// rules. Lists, ranges and the tcp/udp pseudo-protocol require expansion so
// their semantics remain OR rather than accidentally becoming AND.
func buildRuleVariants(r FirewallRule) ([][]expr.Any, error) {
	return buildRuleVariantsForManagement(r, "")
}

func (fm *FirewallManager) buildRuleVariants(r FirewallRule) ([][]expr.Any, error) {
	if r.SystemMatch == "wan_interface" {
		if !fm.mode.IsGateway() || strings.TrimSpace(fm.wanIface) == "" {
			return nil, fmt.Errorf("WAN interface match requires Gateway mode")
		}
		return buildRuleVariantsForManagement(r, fm.wanIface)
	}
	if r.SystemMatch == "lan_interface" || r.SystemMatch == "lan_ingress" {
		if !fm.mode.IsGateway() || strings.TrimSpace(fm.lanIface) == "" {
			return nil, fmt.Errorf("LAN interface match requires Gateway mode")
		}
		return buildRuleVariantsForManagement(r, fm.lanIface)
	}
	if r.SystemMatch == "management_wan_lan" || r.SystemMatch == "management_wan_lan_egress" {
		// The initial provisioning workflow can explicitly expose the Manager on
		// both Gateway interfaces. Keep this as a distinct system match instead
		// of weakening management_interface, whose invariant remains LAN-only in
		// Gateway mode. Host mode naturally collapses to its single interface.
		ifaces := []string{fm.wanIface}
		if fm.mode.IsGateway() {
			ifaces = []string{fm.wanIface, fm.lanIface}
		}
		seen := map[string]struct{}{}
		variants := make([][]expr.Any, 0, len(ifaces))
		for _, iface := range ifaces {
			iface = strings.TrimSpace(iface)
			if iface == "" {
				continue
			}
			if _, exists := seen[iface]; exists {
				continue
			}
			seen[iface] = struct{}{}
			clone := r
			if r.SystemMatch == "management_wan_lan" {
				clone.SystemMatch = "management_interface"
			} else {
				clone.SystemMatch = "management_egress"
			}
			built, err := buildRuleVariantsForManagement(clone, iface)
			if err != nil {
				return nil, err
			}
			variants = append(variants, built...)
		}
		if len(variants) == 0 {
			return nil, fmt.Errorf("management interfaces are not configured")
		}
		return variants, nil
	}

	managementIface := fm.wanIface
	if fm.mode.IsGateway() {
		managementIface = fm.lanIface
	}
	return buildRuleVariantsForManagement(r, managementIface)
}

func buildRuleVariantsForManagement(r FirewallRule, managementIface string) ([][]expr.Any, error) {
	var systemPrefix []expr.Any
	if r.SystemMatch != "" {
		expressions, err := systemMatchExprs(r, managementIface)
		if err != nil {
			return nil, err
		}
		if r.SystemMatch != "management_interface" && r.SystemMatch != "management_egress" &&
			r.SystemMatch != "wan_interface" && r.SystemMatch != "lan_interface" &&
			r.SystemMatch != "lan_ingress" {
			verdict, err := verdictExpr(r.Action)
			if err != nil {
				return nil, err
			}
			return [][]expr.Any{append(expressions, &expr.Counter{}, verdict)}, nil
		}
		systemPrefix = expressions
	}

	families, err := ruleFamilies(r)
	if err != nil {
		return nil, err
	}

	portVariants, err := portExprVariants(r.SrcPort, r.DstPort)
	if err != nil {
		return nil, err
	}
	verdict, err := verdictExpr(r.Action)
	if err != nil {
		return nil, err
	}

	var variants [][]expr.Any
	for _, family := range families {
		protocolVariants, err := protocolExprVariants(r.Protocol, family)
		if err != nil {
			return nil, err
		}
		addressExprs := familyExprs(family)
		if r.SrcAddr != "" && r.SrcAddr != "any" {
			expressions, err := addrExprs(r.SrcAddr, true, family)
			if err != nil {
				return nil, err
			}
			addressExprs = append(addressExprs, expressions...)
		}
		if r.DstAddr != "" && r.DstAddr != "any" {
			expressions, err := addrExprs(r.DstAddr, false, family)
			if err != nil {
				return nil, err
			}
			addressExprs = append(addressExprs, expressions...)
		}
		for _, protocolExpressions := range protocolVariants {
			for _, portExpressions := range portVariants {
				expressions := make([]expr.Any, 0, len(systemPrefix)+len(protocolExpressions)+len(addressExprs)+len(portExpressions)+1)
				expressions = append(expressions, systemPrefix...)
				expressions = append(expressions, addressExprs...)
				expressions = append(expressions, protocolExpressions...)
				expressions = append(expressions, portExpressions...)
				expressions = append(expressions, &expr.Counter{}, verdict)
				variants = append(variants, expressions)
			}
		}
	}
	return variants, nil
}

func ruleFamilies(r FirewallRule) ([]int, error) {
	selected := strings.ToLower(strings.TrimSpace(r.Family))
	if selected == "" {
		selected = "any"
	}
	var addressFamily int
	for _, raw := range []string{r.SrcAddr, r.DstAddr} {
		family, err := addressFamilyOf(raw)
		if err != nil {
			return nil, err
		}
		if family == 0 {
			continue
		}
		if addressFamily != 0 && addressFamily != family {
			return nil, fmt.Errorf("source and destination use different address families")
		}
		addressFamily = family
	}

	switch selected {
	case "any":
		if addressFamily != 0 {
			return []int{addressFamily}, nil
		}
		return []int{4, 6}, nil
	case "ipv4":
		if addressFamily == 6 {
			return nil, fmt.Errorf("IPv6 address does not match selected IPv4 family")
		}
		return []int{4}, nil
	case "ipv6":
		if addressFamily == 4 {
			return nil, fmt.Errorf("IPv4 address does not match selected IPv6 family")
		}
		return []int{6}, nil
	default:
		return nil, fmt.Errorf("unsupported address family %q", r.Family)
	}
}

func addressFamilyOf(raw string) (int, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "!"))
	if raw == "" || strings.EqualFold(raw, "any") {
		return 0, nil
	}
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		if prefix.Addr().Is4() {
			return 4, nil
		}
		return 6, nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid IP address or prefix %q", raw)
	}
	if addr.Is4() {
		return 4, nil
	}
	return 6, nil
}

func systemMatchExprs(r FirewallRule, managementIface string) ([]expr.Any, error) {
	switch r.SystemMatch {
	case "loopback":
		var key expr.MetaKey
		switch r.Chain {
		case "input":
			key = expr.MetaKeyIIFNAME
		case "output":
			key = expr.MetaKeyOIFNAME
		default:
			return nil, fmt.Errorf("loopback system match is invalid on chain %s", r.Chain)
		}
		return []expr.Any{
			&expr.Meta{Key: key, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes("lo")},
		}, nil
	case "established_related":
		return establishedRelatedMatchExprs(), nil
	case "conntrack_invalid":
		return invalidConntrackMatchExprs(), nil
	case "host_ipv6_errors":
		return hostIPv6ControlMatchExprs(r, managementIface, 1, 4)
	case "host_ipv6_ndp":
		return hostIPv6ControlMatchExprs(r, managementIface, 134, 136)
	case "management_interface", "management_egress", "wan_interface", "lan_interface", "lan_ingress":
		managementIface = strings.TrimSpace(managementIface)
		if managementIface == "" {
			return nil, fmt.Errorf("management interface is not configured")
		}
		key := expr.MetaKeyIIFNAME
		if r.SystemMatch == "lan_ingress" {
			if r.Chain != "forward" {
				return nil, fmt.Errorf("LAN ingress match is invalid on chain %s", r.Chain)
			}
		} else if r.SystemMatch == "management_interface" || r.SystemMatch == "wan_interface" || r.SystemMatch == "lan_interface" {
			if r.Chain != "input" {
				return nil, fmt.Errorf("management interface match is invalid on chain %s", r.Chain)
			}
		} else {
			if r.Chain != "output" {
				return nil, fmt.Errorf("management egress match is invalid on chain %s", r.Chain)
			}
			key = expr.MetaKeyOIFNAME
		}
		return []expr.Any{
			&expr.Meta{Key: key, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(managementIface)},
		}, nil
	default:
		return nil, fmt.Errorf("unknown system match: %s", r.SystemMatch)
	}
}

func hostIPv6ControlMatchExprs(r FirewallRule, managementIface string, firstType, lastType byte) ([]expr.Any, error) {
	if r.Chain != "input" {
		return nil, fmt.Errorf("Host IPv6 control match is invalid on chain %s", r.Chain)
	}
	managementIface = strings.TrimSpace(managementIface)
	if managementIface == "" {
		return nil, fmt.Errorf("Host IPv6 control match requires the protected interface")
	}
	expressions := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(managementIface)},
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(unix.NFPROTO_IPV6)}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{58}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
	}
	if firstType == lastType {
		expressions = append(expressions, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{firstType}})
	} else {
		expressions = append(expressions, &expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: []byte{firstType}, ToData: []byte{lastType}})
	}
	return expressions, nil
}

func ipv4FamilyExprs() []expr.Any {
	return familyExprs(4)
}

func familyExprs(family int) []expr.Any {
	nfproto := byte(unix.NFPROTO_IPV4)
	if family == 6 {
		nfproto = byte(unix.NFPROTO_IPV6)
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
	}
}

func protocolExprVariants(protocol string, family int) ([][]expr.Any, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "", "any":
		return [][]expr.Any{{}}, nil
	case "tcp/udp":
		return [][]expr.Any{protocolMatchExprs(6), protocolMatchExprs(17)}, nil
	case "tcp":
		return [][]expr.Any{protocolMatchExprs(6)}, nil
	case "udp":
		return [][]expr.Any{protocolMatchExprs(17)}, nil
	case "icmp":
		if family == 6 {
			return [][]expr.Any{protocolMatchExprs(58)}, nil
		}
		return [][]expr.Any{protocolMatchExprs(1)}, nil
	default:
		return nil, fmt.Errorf("unknown protocol: %s", protocol)
	}
}

func protocolMatchExprs(protocol byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
	}
}

func addrExprs(addr string, isSrc bool, family int) ([]expr.Any, error) {
	addr = strings.TrimSpace(addr)
	negate := strings.HasPrefix(addr, "!")
	addr = strings.TrimSpace(strings.TrimPrefix(addr, "!"))

	var prefix netip.Prefix
	if strings.Contains(addr, "/") {
		parsed, err := netip.ParsePrefix(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address: %s", addr)
		}
		prefix = parsed.Masked()
	} else {
		parsed, err := netip.ParseAddr(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address: %s", addr)
		}
		prefix = netip.PrefixFrom(parsed, parsed.BitLen())
	}

	if (family == 4 && !prefix.Addr().Is4()) ||
		(family == 6 && prefix.Addr().Is4()) {
		return nil, fmt.Errorf("address %s does not match IPv%d", addr, family)
	}

	addressBits := 32
	length := uint32(4)
	offset := uint32(16)
	if family == 6 {
		addressBits = 128
		length = 16
		offset = 24
	}
	if isSrc {
		if family == 6 {
			offset = 8
		} else {
			offset = 12
		}
	}
	expressions := []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
	}
	mask := net.CIDRMask(prefix.Bits(), addressBits)
	if prefix.Bits() < addressBits {
		expressions = append(expressions, &expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            length,
			Mask:           []byte(mask),
			Xor:            make([]byte, length),
		})
	}

	op := expr.CmpOpEq
	if negate {
		op = expr.CmpOpNeq
	}
	expressions = append(expressions, &expr.Cmp{
		Op:       op,
		Register: 1,
		Data:     []byte(net.IP(prefix.Addr().AsSlice()).Mask(mask)),
	})
	return expressions, nil
}

type portInterval struct {
	from uint16
	to   uint16
}

func portExprVariants(srcSpec, dstSpec string) ([][]expr.Any, error) {
	source, err := parsePortSpec(srcSpec)
	if err != nil {
		return nil, fmt.Errorf("source port: %w", err)
	}
	destination, err := parsePortSpec(dstSpec)
	if err != nil {
		return nil, fmt.Errorf("destination port: %w", err)
	}
	if len(source) == 0 {
		source = []portInterval{{}}
	}
	if len(destination) == 0 {
		destination = []portInterval{{}}
	}

	variants := make([][]expr.Any, 0, len(source)*len(destination))
	for _, sourceRange := range source {
		for _, destinationRange := range destination {
			var expressions []expr.Any
			if sourceRange.from != 0 {
				expressions = append(expressions, portMatchExprs(0, sourceRange)...)
			}
			if destinationRange.from != 0 {
				expressions = append(expressions, portMatchExprs(2, destinationRange)...)
			}
			variants = append(variants, expressions)
		}
	}
	return variants, nil
}

func portMatchExprs(offset uint32, interval portInterval) []expr.Any {
	expressions := []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2},
	}
	if interval.from == interval.to {
		return append(expressions, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: htons(interval.from)})
	}
	return append(expressions, &expr.Range{
		Op:       expr.CmpOpEq,
		Register: 1,
		FromData: htons(interval.from),
		ToData:   htons(interval.to),
	})
}

func parsePortSpec(spec string) ([]portInterval, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "any" || spec == "—" {
		return nil, nil
	}

	segments := strings.Split(spec, ",")
	intervals := make([]portInterval, 0, len(segments))
	for _, segment := range segments {
		segment = strings.TrimSpace(segment)
		parts := strings.Split(segment, "-")
		if len(parts) > 2 {
			return nil, fmt.Errorf("invalid port segment %q", segment)
		}
		from, err := parseSinglePort(parts[0])
		if err != nil {
			return nil, err
		}
		to := from
		if len(parts) == 2 {
			to, err = parseSinglePort(parts[1])
			if err != nil {
				return nil, err
			}
			if from >= to {
				return nil, fmt.Errorf("range start must be less than end")
			}
		}
		intervals = append(intervals, portInterval{from: from, to: to})
	}
	return intervals, nil
}

func parseSinglePort(raw string) (uint16, error) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value < 1 || value > 65535 {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	return uint16(value), nil
}

func invalidConntrackMatchExprs() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: []byte{1, 0, 0, 0}, Xor: []byte{0, 0, 0, 0},
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
	}
}

func establishedRelatedMatchExprs() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask:           []byte{6, 0, 0, 0},
			Xor:            []byte{0, 0, 0, 0},
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
	}
}

func verdictExpr(action string) (expr.Any, error) {
	switch action {
	case "pass":
		return &expr.Verdict{Kind: expr.VerdictAccept}, nil
	case "drop":
		return &expr.Verdict{Kind: expr.VerdictDrop}, nil
	case "reject":
		// ICMPX port-unreachable is valid in an inet table for both IPv4 and
		// IPv6. The previous IPv4-only ICMP reject could make a dual-stack
		// atomic apply fail when the same rule generated an IPv6 variant.
		return &expr.Reject{
			Type: uint32(unix.NFT_REJECT_ICMPX_UNREACH),
			Code: uint8(unix.NFT_REJECT_ICMPX_PORT_UNREACH),
		}, nil
	default:
		return nil, fmt.Errorf("unknown action: %s", action)
	}
}

func protocolNumber(protocol string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	case "icmp":
		return 1, nil
	default:
		return 0, fmt.Errorf("unknown protocol: %s", protocol)
	}
}

func htons(port uint16) []byte {
	return []byte{byte(port >> 8), byte(port)}
}

func ifaceBytes(name string) []byte {
	b := make([]byte, 16)
	copy(b, name)
	return b
}

func pointerOf[T any](v T) *T { return &v }
