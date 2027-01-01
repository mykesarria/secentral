package netlink

import (
	"strings"
	"unicode"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/secentral/secentral/internal/model"
)

const (
	firewallEventPrefixVersion = "SCFW1"
	firewallEventLogRate       = 25
	firewallEventLogBurst      = 50
	firewallEventSnaplen       = 128
)

func firewallEventReason(rule FirewallRule) string {
	switch rule.SystemMatch {
	case "conntrack_invalid":
		return "invalid"
	default:
		return "policy"
	}
}

func sanitizeFirewallEventPrefixField(value string, max int) string {
	value = strings.TrimSpace(value)
	var b strings.Builder
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_.:", r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= max {
			break
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func firewallEventPrefix(ruleID, chain, action, reason string) []byte {
	fields := []string{
		firewallEventPrefixVersion,
		sanitizeFirewallEventPrefixField(ruleID, 48),
		sanitizeFirewallEventPrefixField(chain, 12),
		sanitizeFirewallEventPrefixField(action, 10),
		sanitizeFirewallEventPrefixField(reason, 20),
	}
	return []byte(strings.Join(fields, "|"))
}

func firewallEventLogExpressions(match []expr.Any, ruleID, chain, action, reason string) []expr.Any {
	result := make([]expr.Any, 0, len(match)+2)
	result = append(result, match...)
	result = append(result,
		&expr.Limit{
			Type:  expr.LimitTypePkts,
			Rate:  firewallEventLogRate,
			Unit:  expr.LimitTimeSecond,
			Burst: firewallEventLogBurst,
		},
		&expr.Log{
			Key: uint32(
				(1 << unix.NFTA_LOG_GROUP) |
					(1 << unix.NFTA_LOG_PREFIX) |
					(1 << unix.NFTA_LOG_SNAPLEN) |
					(1 << unix.NFTA_LOG_QTHRESHOLD),
			),
			Group:      model.FirewallNFLogGroup,
			Snaplen:    firewallEventSnaplen,
			QThreshold: 1,
			Data:       firewallEventPrefix(ruleID, chain, action, reason),
		},
	)
	return result
}

// firewallEventMatch removes the terminal counter/verdict pair from a compiled
// policy variant. The resulting expressions are used by a separate logging
// rule, so a rate limit can never bypass the real drop/reject verdict.
func firewallEventMatch(expressions []expr.Any) []expr.Any {
	end := len(expressions)
	if end > 0 {
		switch expressions[end-1].(type) {
		case *expr.Verdict, *expr.Reject:
			end--
		}
	}
	if end > 0 {
		if _, ok := expressions[end-1].(*expr.Counter); ok {
			end--
		}
	}
	return append([]expr.Any(nil), expressions[:end]...)
}

func addFirewallEventLogRule(
	conn *nftables.Conn,
	table *nftables.Table,
	chain *nftables.Chain,
	match []expr.Any,
	ruleID, action, reason string,
) {
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: firewallEventLogExpressions(match, ruleID, chain.Name, action, reason),
	})
}
