package netlink

import (
	"strings"
	"testing"

	"github.com/google/nftables/expr"

	"github.com/secentral/secentral/internal/model"
)

func TestFirewallEventMatchKeepsLoggingSeparateFromVerdict(t *testing.T) {
	for name, terminal := range map[string]expr.Any{
		"drop":   &expr.Verdict{Kind: expr.VerdictDrop},
		"reject": &expr.Reject{},
	} {
		t.Run(name, func(t *testing.T) {
			matchExpr := &expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}
			compiled := []expr.Any{matchExpr, &expr.Counter{}, terminal}
			match := firewallEventMatch(compiled)
			if len(match) != 1 || match[0] != matchExpr {
				t.Fatalf("event match = %#v, want only original match", match)
			}
			logged := firewallEventLogExpressions(match, "rule-1", "input", name, "policy")
			if len(logged) != 3 {
				t.Fatalf("logged expressions = %d, want match + limit + log", len(logged))
			}
			if _, ok := logged[1].(*expr.Limit); !ok {
				t.Fatalf("second expression = %T, want *expr.Limit", logged[1])
			}
			logExpr, ok := logged[2].(*expr.Log)
			if !ok {
				t.Fatalf("last expression = %T, want *expr.Log", logged[2])
			}
			if logExpr.Group != model.FirewallNFLogGroup || logExpr.Snaplen != firewallEventSnaplen {
				t.Fatalf("unexpected NFLOG config: %+v", logExpr)
			}
			if !strings.HasPrefix(string(logExpr.Data), "SCFW1|rule-1|input|"+name+"|policy") {
				t.Fatalf("unexpected prefix %q", logExpr.Data)
			}
		})
	}
}

func TestFirewallEventPrefixSanitizesUntrustedFields(t *testing.T) {
	prefix := string(firewallEventPrefix("rule|bad\n", "input", "drop", "policy"))
	if strings.Count(prefix, "|") != 4 || strings.Contains(prefix, "\n") || strings.Contains(prefix, "rule|bad") {
		t.Fatalf("unsafe event prefix %q", prefix)
	}
}
