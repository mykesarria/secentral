package blocklist

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFetchUsesLastKnownGoodSourceAfterTransientFailure(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("SECENTRAL_BLOCKLIST_SOURCE_CACHE", cacheDir)

	fail := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail {
			http.Error(w, "temporary source failure", http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintln(w, "0.0.0.0 ads.example.test")
	}))
	defer server.Close()

	previousClient := httpClient
	httpClient = server.Client()
	defer func() { httpClient = previousClient }()

	list := ListDef{
		ID:       "cache-test",
		URL:      server.URL,
		Category: "dns",
		Format:   FormatHosts,
	}
	first := Fetch(context.Background(), list)
	if first.Error != nil {
		t.Fatalf("first Fetch: %v", first.Error)
	}
	if first.FromCache || first.Count != 1 {
		t.Fatalf("first result=%+v", first)
	}

	fail = true
	second := Fetch(context.Background(), list)
	if second.Error != nil {
		t.Fatalf("cached Fetch: %v", second.Error)
	}
	if !second.FromCache || second.Count != first.Count {
		t.Fatalf("cached result=%+v first=%+v", second, first)
	}
	if !strings.Contains(second.Warning, "última cópia válida") {
		t.Fatalf("warning=%q", second.Warning)
	}
}

func TestFetchFailsWhenSourceAndCacheAreUnavailable(t *testing.T) {
	t.Setenv("SECENTRAL_BLOCKLIST_SOURCE_CACHE", t.TempDir())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusBadGateway)
	}))
	defer server.Close()

	previousClient := httpClient
	httpClient = server.Client()
	defer func() { httpClient = previousClient }()

	result := Fetch(context.Background(), ListDef{
		ID:       "uncached-test",
		URL:      server.URL,
		Category: "dns",
		Format:   FormatHosts,
	})
	if result.Error == nil {
		t.Fatal("Fetch unexpectedly succeeded without a valid source or cache")
	}
	if result.FromCache {
		t.Fatalf("unexpected cache result=%+v", result)
	}
}

func TestFetchRetriesTransientSourceFailure(t *testing.T) {
	t.Setenv("SECENTRAL_BLOCKLIST_SOURCE_CACHE", t.TempDir())
	attempts := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		if attempts < 3 {
			http.Error(w, "temporary failure", http.StatusBadGateway)
			return
		}
		_, _ = fmt.Fprintln(w, "0.0.0.0 retry.example.test")
	}))
	defer server.Close()

	previousClient := httpClient
	httpClient = server.Client()
	defer func() { httpClient = previousClient }()

	result := Fetch(context.Background(), ListDef{
		ID:       "retry-test",
		URL:      server.URL,
		Category: "dns",
		Format:   FormatHosts,
	})
	if result.Error != nil {
		t.Fatalf("Fetch: %v", result.Error)
	}
	if attempts != 3 || result.FromCache || result.Count != 1 {
		t.Fatalf("attempts=%d result=%+v", attempts, result)
	}
}

func TestCIDRParserAcceptsDShieldTabularRanges(t *testing.T) {
	input := strings.Join([]string{
		"# DShield Recommended Block List",
		"45.194.67.0\t45.194.67.255\t24\t344\tExample-AS\tBR",
		"2001:db8:10::\t2001:db8:10::ffff\t112\t10\tExample-v6",
		"198.51.100.0\t198.51.100.127\t24\tinvalid-end",
		"not-an-ip\tstill-not-an-ip\t24",
	}, "\n")

	cidrs, stats, err := parseCIDRListWithStats(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"2001:db8:10::/112", "45.194.67.0/24"}
	if strings.Join(cidrs, ",") != strings.Join(want, ",") {
		t.Fatalf("cidrs=%v want=%v", cidrs, want)
	}
	if stats.Blocks != 2 || stats.SkippedComments != 1 || stats.SkippedMalformed != 2 {
		t.Fatalf("stats=%+v", stats)
	}
}

func TestCIDRParserRejectsUnsupportedNonEmptyFeed(t *testing.T) {
	result := parseFetchedSource(ListDef{
		ID:       "unsupported-ip-feed",
		Category: "ip",
		Format:   FormatCIDR,
	}, strings.NewReader("start,end,prefix,metadata\n"))
	if result.Error == nil {
		t.Fatalf("unsupported non-empty feed was accepted: %+v", result)
	}
}

func TestSanitizeIPBlocklistCIDRsProtectsManagementNetworks(t *testing.T) {
	cidrs, stats, err := SanitizeIPBlocklistCIDRs([]string{
		"45.41.128.0/22",
		"45.41.128.0/22",
		"10.0.0.0/8",
		"192.168.0.0/16",
		"224.0.0.0/3",
		"2001:db8::/32",
		"2001:4860::/32",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"2001:4860::/32", "45.41.128.0/22"}
	if strings.Join(cidrs, ",") != strings.Join(want, ",") {
		t.Fatalf("cidrs=%v want=%v", cidrs, want)
	}
	if stats.Accepted != 2 || stats.Duplicates != 1 || stats.SkippedProtected != 4 {
		t.Fatalf("stats=%+v", stats)
	}
}

func TestSanitizeIPBlocklistCIDRsRejectsWholeAddressSpace(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		if _, _, err := SanitizeIPBlocklistCIDRs([]string{cidr}); err == nil {
			t.Fatalf("%s was accepted", cidr)
		}
	}
}

func TestParseBrowserDNSRulesSafely(t *testing.T) {
	input := strings.Join([]string{
		"! comment",
		"||facebook.com^",
		"^^||facebook.com",
		"facebook.com##.sponsored",
		"||cdn.example.com/path.js",
		"||scripts.example.com^$script",
		"||important.example.com^$important",
		"@@||allowed.example.com^",
		"@@||scoped.example.com^$domain=site.example",
		"||disabled.example.com^",
		"||disabled.example.com^$badfilter",
		"0.0.0.0 hosts-entry.example",
	}, "\n")

	blocks, important, exceptions, stats, err := parseDomainList(strings.NewReader(input), FormatUBlock)
	if err != nil {
		t.Fatalf("parseDomainList: %v", err)
	}

	if got, want := strings.Join(blocks.Exact, ","), "hosts-entry.example"; got != want {
		t.Fatalf("exact blocks=%v want=%s", blocks.Exact, want)
	}
	if got, want := strings.Join(blocks.Subtrees, ","), "facebook.com"; got != want {
		t.Fatalf("subtree blocks=%v want=%s", blocks.Subtrees, want)
	}
	if len(important.Subtrees) != 1 || important.Subtrees[0] != "important.example.com" {
		t.Fatalf("important=%+v", important)
	}
	if len(exceptions.Subtrees) != 1 || exceptions.Subtrees[0] != "allowed.example.com" {
		t.Fatalf("exceptions=%+v", exceptions)
	}
	if stats.SkippedCosmetic != 1 {
		t.Fatalf("SkippedCosmetic=%d want=1", stats.SkippedCosmetic)
	}
	if stats.SkippedContextual < 2 {
		t.Fatalf("SkippedContextual=%d want>=2", stats.SkippedContextual)
	}
	if stats.SkippedMalformed < 1 {
		t.Fatalf("SkippedMalformed=%d want>=1", stats.SkippedMalformed)
	}
	if stats.DisabledByBadfilter != 1 {
		t.Fatalf("DisabledByBadfilter=%d want=1", stats.DisabledByBadfilter)
	}
}

func TestBadfilterBeforeRule(t *testing.T) {
	input := "||disabled.example^$badfilter\n||disabled.example^\n"
	blocks, important, _, stats, err := parseDomainList(strings.NewReader(input), FormatUBlock)
	if err != nil {
		t.Fatal(err)
	}
	if blocks.Count() != 0 || important.Count() != 0 {
		t.Fatalf("blocks=%+v important=%+v want empty", blocks, important)
	}
	if stats.DisabledByBadfilter != 1 {
		t.Fatalf("DisabledByBadfilter=%d want=1", stats.DisabledByBadfilter)
	}
}

func TestNormalizeDomainRejectsPublicSuffixAndMalformedFilter(t *testing.T) {
	for _, raw := range []string{"com", "co.uk", "^^||facebook.com", "bad_domain.example", "https://example.com"} {
		if _, err := NormalizeDomain(raw); err == nil {
			t.Fatalf("NormalizeDomain(%q) unexpectedly succeeded", raw)
		}
	}

	got, err := NormalizeDomain("*.Exämple.COM.")
	if err != nil {
		t.Fatalf("NormalizeDomain IDN: %v", err)
	}
	if got != "xn--exmple-cua.com" {
		t.Fatalf("got=%q", got)
	}
}

func TestHostsParserPreservesExactSemantics(t *testing.T) {
	input := "0.0.0.0 one.example two.example # comment\n127.0.0.1 localhost three.example\n"
	blocks, _, _, _, err := parseDomainList(strings.NewReader(input), FormatHosts)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"one.example", "three.example", "two.example"}
	if strings.Join(blocks.Exact, ",") != strings.Join(want, ",") {
		t.Fatalf("exact blocks=%v want=%v", blocks.Exact, want)
	}
	if len(blocks.Subtrees) != 0 {
		t.Fatalf("HOSTS entries became subtree blocks: %v", blocks.Subtrees)
	}
}

func TestPlainDomainsPreserveExactAndExplicitWildcard(t *testing.T) {
	input := "host.example.com\n*.wild.example.com\n"
	blocks, _, _, _, err := parseDomainList(strings.NewReader(input), FormatDomains)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(blocks.Exact, ","); got != "host.example.com" {
		t.Fatalf("exact=%v", blocks.Exact)
	}
	if got := strings.Join(blocks.Descendants, ","); got != "wild.example.com" {
		t.Fatalf("descendants=%v", blocks.Descendants)
	}
	if len(blocks.Subtrees) != 0 {
		t.Fatalf("explicit wildcard was broadened to subtree: %v", blocks.Subtrees)
	}
}

func TestWildcardDomainsNeverBroadenApex(t *testing.T) {
	blocks, _, _, _, err := parseDomainList(strings.NewReader("*.facebook.com\n"), FormatDomains)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks.Exact) != 0 || len(blocks.Subtrees) != 0 {
		t.Fatalf("wildcard source broadened apex: %+v", blocks)
	}
	if got := strings.Join(blocks.Descendants, ","); got != "facebook.com" {
		t.Fatalf("Descendants=%v", blocks.Descendants)
	}
}

func TestDeclaredWildcardFeedBareDomainMeansSubtree(t *testing.T) {
	blocks, _, _, _, err := parseDomainList(strings.NewReader("facebook.com\n*.children.facebook.com\n"), FormatDomainsWildcard)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(blocks.Subtrees, ","); got != "facebook.com" {
		t.Fatalf("Subtrees=%v", blocks.Subtrees)
	}
	if got := strings.Join(blocks.Descendants, ","); got != "children.facebook.com" {
		t.Fatalf("Descendants=%v", blocks.Descendants)
	}
}

func TestUnboundLocalZoneParserPreservesBlockingZoneSemantics(t *testing.T) {
	input := strings.Join([]string{
		"server:",
		`local-zone: "ads.example.com" always_nxdomain`,
		`local-zone: "tracking.example.net." always_null`,
		`local-zone: "transparent.example.org" transparent`,
		`forward-zone:`,
	}, "\n")
	blocks, _, _, stats, err := parseDomainList(strings.NewReader(input), FormatUnbound)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(blocks.Subtrees, ","); got != "ads.example.com,tracking.example.net" {
		t.Fatalf("Subtrees=%v", blocks.Subtrees)
	}
	if stats.Blocks != 2 || stats.SkippedContextual < 2 {
		t.Fatalf("stats=%+v", stats)
	}
}

func TestRegexParserOnlyCompilesProvablyEquivalentDNSRules(t *testing.T) {
	input := strings.Join([]string{
		`^ads\.example\.com$`,
		`^.*\.tracking\.example\.com$`,
		`(^|\.)telemetry\.example\.com$`,
		`^(one|two)\.finite\.example\.com$`,
		`^ads[0-9]+\.example\.com$`,
	}, "\n")
	blocks, _, _, stats, err := parseDomainList(strings.NewReader(input), FormatRegex)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(blocks.Exact, ","); got != "ads.example.com,one.finite.example.com,two.finite.example.com" {
		t.Fatalf("Exact=%v", blocks.Exact)
	}
	if got := strings.Join(blocks.Descendants, ","); got != "tracking.example.com" {
		t.Fatalf("Descendants=%v", blocks.Descendants)
	}
	if got := strings.Join(blocks.Subtrees, ","); got != "telemetry.example.com" {
		t.Fatalf("Subtrees=%v", blocks.Subtrees)
	}
	if stats.SkippedContextual != 1 {
		t.Fatalf("SkippedContextual=%d want=1", stats.SkippedContextual)
	}
}

func TestBrowserPlainHostnameAndImportantPrecedence(t *testing.T) {
	input := strings.Join([]string{
		"plain.example.com",
		"||priority.example.com^$important",
		"@@||priority.example.com^",
	}, "\n")

	blocks, important, exceptions, stats, err := parseDomainList(strings.NewReader(input), FormatUBlock)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks.Exact) != 1 || blocks.Exact[0] != "plain.example.com" {
		t.Fatalf("blocks=%+v", blocks)
	}
	if len(important.Subtrees) != 1 || important.Subtrees[0] != "priority.example.com" {
		t.Fatalf("important=%+v", important)
	}
	if len(exceptions.Subtrees) != 1 || exceptions.Subtrees[0] != "priority.example.com" {
		t.Fatalf("exceptions=%+v", exceptions)
	}
	if stats.ImportantBlocks != 1 {
		t.Fatalf("ImportantBlocks=%d", stats.ImportantBlocks)
	}
}

func TestPassthruMayProtectPublicSuffixButBlockMayNot(t *testing.T) {
	if _, err := NormalizeDomain("github.io"); err == nil {
		t.Fatal("blocking a private public suffix should be rejected")
	}
	got, err := NormalizeDomainForPassthru("github.io")
	if err != nil || got != "github.io" {
		t.Fatalf("passthru got=%q err=%v", got, err)
	}
}

func TestBadfilterMatchesImportantSemanticRule(t *testing.T) {
	input := "||priority.example^$important\n||priority.example^$important,badfilter\n"
	blocks, important, _, stats, err := parseDomainList(strings.NewReader(input), FormatUBlock)
	if err != nil {
		t.Fatal(err)
	}
	if blocks.Count() != 0 || important.Count() != 0 {
		t.Fatalf("blocks=%+v important=%+v", blocks, important)
	}
	if stats.DisabledByBadfilter != 1 {
		t.Fatalf("DisabledByBadfilter=%d", stats.DisabledByBadfilter)
	}
}

func stubRPZOwnership(t *testing.T) {
	t.Helper()
	previousLookup := lookupUnboundGroup
	previousChown := chownRPZFile
	lookupUnboundGroup = func(string) (*user.Group, error) {
		return &user.Group{Gid: "0"}, nil
	}
	chownRPZFile = func(string, int, int) error { return nil }
	t.Cleanup(func() {
		lookupUnboundGroup = previousLookup
		chownRPZFile = previousChown
	})
}

func TestWriteUnboundRPZPreservesExactVsSubtreeAndRollback(t *testing.T) {
	stubRPZOwnership(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "secentral.rpz")
	if err := os.WriteFile(path, []byte("old zone\n"), 0640); err != nil {
		t.Fatal(err)
	}

	tx, err := WriteUnboundRPZ(RPZPolicy{
		ZoneName:            "secentral.rpz",
		BlockExact:          []string{"host-only.example.com"},
		BlockDescendants:    []string{"children-only-block.example.com"},
		BlockSubtrees:       []string{"ads.example.com", "tracker.example.com"},
		PassthruExact:       []string{"archive.ubuntu.com", "github.io"},
		PassthruSubtrees:    []string{"allowed.example.com"},
		PassthruDescendants: []string{"children-only.example.com"},
	}, path)
	if err != nil {
		t.Fatalf("WriteUnboundRPZ: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, fragment := range []string{
		"$ORIGIN secentral.rpz.",
		"host-only.example.com CNAME .",
		"*.children-only-block.example.com CNAME .",
		"ads.example.com CNAME .",
		"*.ads.example.com CNAME .",
		"archive.ubuntu.com CNAME rpz-passthru.",
		"github.io CNAME rpz-passthru.",
		"allowed.example.com CNAME rpz-passthru.",
		"*.allowed.example.com CNAME rpz-passthru.",
		"*.children-only.example.com CNAME rpz-passthru.",
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("zone missing %q\n%s", fragment, text)
		}
	}
	if strings.Contains(text, "*.host-only.example.com CNAME .") {
		t.Fatalf("exact HOSTS-style block was broadened to wildcard:\n%s", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "children-only-block.example.com CNAME ." {
			t.Fatalf("descendants-only block was broadened to apex:\n%s", text)
		}
	}

	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != "old zone\n" {
		t.Fatalf("restored=%q", restored)
	}
}

func TestCompactSubtrees(t *testing.T) {
	got := CompactSubtrees([]string{
		"ads.example.com",
		"deep.ads.example.com",
		"tracker.example.net",
	})
	want := []string{"ads.example.com", "tracker.example.net"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got=%v want=%v", got, want)
	}
}

func TestCompactRPZPolicyRemovesCoveredRecords(t *testing.T) {
	policy := CompactRPZPolicy(RPZPolicy{
		BlockExact: []string{
			"pixel.ads.example.com",
			"standalone.example.net",
		},
		BlockSubtrees: []string{
			"ads.example.com",
			"deep.ads.example.com",
		},
		PassthruExact: []string{
			"api.allowed.example.com",
			"standalone.allowed.example.net",
		},
		PassthruSubtrees: []string{
			"allowed.example.com",
			"deep.allowed.example.com",
		},
		PassthruDescendants: []string{
			"child.allowed.example.com",
			"descendants.example.org",
			"deep.descendants.example.org",
		},
	})

	if got := strings.Join(policy.BlockExact, ","); got != "standalone.example.net" {
		t.Fatalf("BlockExact=%v", policy.BlockExact)
	}
	if got := strings.Join(policy.BlockSubtrees, ","); got != "ads.example.com" {
		t.Fatalf("BlockSubtrees=%v", policy.BlockSubtrees)
	}
	if got := strings.Join(policy.PassthruExact, ","); got != "standalone.allowed.example.net" {
		t.Fatalf("PassthruExact=%v", policy.PassthruExact)
	}
	if got := strings.Join(policy.PassthruSubtrees, ","); got != "allowed.example.com" {
		t.Fatalf("PassthruSubtrees=%v", policy.PassthruSubtrees)
	}
	if got := strings.Join(policy.PassthruDescendants, ","); got != "descendants.example.org" {
		t.Fatalf("PassthruDescendants=%v", policy.PassthruDescendants)
	}
	if got, want := policy.RecordCount(), 7; got != want {
		t.Fatalf("RecordCount=%d want=%d", got, want)
	}
}

func TestWriteUnboundRPZUsesMonotonicSerial(t *testing.T) {
	stubRPZOwnership(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "secentral.rpz")
	futureSerial := uint32(time.Now().Unix() + 3600)
	oldZone := fmt.Sprintf("$ORIGIN secentral.rpz.\n@ IN SOA localhost. root.localhost. (\n    %d ; serial\n)\n", futureSerial)
	if err := os.WriteFile(path, []byte(oldZone), 0640); err != nil {
		t.Fatal(err)
	}

	if _, err := WriteUnboundRPZ(RPZPolicy{
		ZoneName:   "secentral.rpz",
		BlockExact: []string{"bad.example.com"},
	}, path); err != nil {
		t.Fatal(err)
	}

	serial, ok := readManagedRPZSerial(path)
	if !ok {
		t.Fatal("generated serial not found")
	}
	if serial != futureSerial+1 {
		t.Fatalf("serial=%d want=%d", serial, futureSerial+1)
	}
}

func TestMergeDNSPolicyKeepsExactAndSubtreeSemantics(t *testing.T) {
	policy := MergeDNSPolicy(DNSPolicyInput{
		NativeBlocks: DomainRules{
			Exact:    []string{"hosts-only.example.com", "hard.allowed.example.com"},
			Subtrees: []string{"malware.example.net"},
		},
		BrowserBlocks: DomainRules{
			Exact:    []string{"pixel.example.com"},
			Subtrees: []string{"ads.example.com", "mixed.example.com"},
		},
		BrowserImportant: DomainRules{
			Subtrees: []string{"priority.example.com"},
		},
		BrowserExceptions: DomainRules{
			Exact:    []string{"mixed.example.com"},
			Subtrees: []string{"ads.example.com", "allowed.example.com", "priority.example.com"},
		},
		ManualWhitelist: []string{"manual.example.com"},
		ManualBlacklist: []string{"blocked.example.com"},
		ProtectedExact:  []string{"cloudflare.com"},
	})

	assertContains := func(values []string, value string) {
		t.Helper()
		for _, candidate := range values {
			if candidate == value {
				return
			}
		}
		t.Fatalf("%q not found in %v", value, values)
	}
	assertNotContains := func(values []string, value string) {
		t.Helper()
		for _, candidate := range values {
			if candidate == value {
				t.Fatalf("%q unexpectedly found in %v", value, values)
			}
		}
	}

	assertContains(policy.BlockExact, "hosts-only.example.com")
	assertContains(policy.BlockExact, "hard.allowed.example.com")
	assertContains(policy.BlockExact, "pixel.example.com")
	assertContains(policy.BlockSubtrees, "malware.example.net")
	assertContains(policy.BlockSubtrees, "blocked.example.com")
	assertContains(policy.BlockDescendants, "mixed.example.com") // exact exception leaves descendants blocked
	assertContains(policy.BlockSubtrees, "priority.example.com")
	assertNotContains(policy.BlockSubtrees, "ads.example.com")
	assertContains(policy.PassthruExact, "mixed.example.com")
	assertContains(policy.PassthruSubtrees, "allowed.example.com")
	assertContains(policy.PassthruSubtrees, "manual.example.com")
	assertNotContains(policy.PassthruSubtrees, "priority.example.com") // $important ignores browser exception
}

func TestMergeDNSPolicyImportsNativePassthruWithoutOverridingHardFeeds(t *testing.T) {
	policy := MergeDNSPolicy(DNSPolicyInput{
		NativeBlocks:     DomainRules{Subtrees: []string{"hard.example.com"}},
		NativeExceptions: DomainRules{Subtrees: []string{"hard.example.com", "browser.example.com"}},
		BrowserBlocks:    DomainRules{Subtrees: []string{"browser.example.com"}},
	})

	if got := strings.Join(policy.BlockSubtrees, ","); got != "hard.example.com" {
		t.Fatalf("BlockSubtrees=%v", policy.BlockSubtrees)
	}
	if got := strings.Join(policy.PassthruSubtrees, ","); got != "browser.example.com" {
		t.Fatalf("PassthruSubtrees=%v", policy.PassthruSubtrees)
	}
}

func TestMergeDNSPolicyHardExactKeepsApexWhileExceptionAllowsDescendants(t *testing.T) {
	policy := MergeDNSPolicy(DNSPolicyInput{
		NativeBlocks:      DomainRules{Exact: []string{"service.example.com"}},
		BrowserExceptions: DomainRules{Subtrees: []string{"service.example.com"}},
	})
	if got := strings.Join(policy.BlockExact, ","); got != "service.example.com" {
		t.Fatalf("BlockExact=%v", policy.BlockExact)
	}
	if got := strings.Join(policy.PassthruDescendants, ","); got != "service.example.com" {
		t.Fatalf("PassthruDescendants=%v", policy.PassthruDescendants)
	}
	if len(policy.PassthruSubtrees) != 0 {
		t.Fatalf("conflicting apex PASSTHRU generated: %v", policy.PassthruSubtrees)
	}
}

func TestProtectedApexRejectsBroadBlockButAllowsSpecificTenant(t *testing.T) {
	policy := MergeDNSPolicy(DNSPolicyInput{
		NativeBlocks:   DomainRules{Subtrees: []string{"github.io", "bad.github.io"}},
		ProtectedExact: []string{"github.io"},
	})
	if len(policy.BlockSubtrees) != 1 || policy.BlockSubtrees[0] != "bad.github.io" {
		t.Fatalf("BlockSubtrees=%v", policy.BlockSubtrees)
	}
	if len(policy.PassthruExact) != 1 || policy.PassthruExact[0] != "github.io" {
		t.Fatalf("PassthruExact=%v", policy.PassthruExact)
	}
}

func TestBrowserExceptionsSplitSubtreeWithoutConflictingRPZOwners(t *testing.T) {
	apexAllowed := MergeDNSPolicy(DNSPolicyInput{
		BrowserBlocks:     DomainRules{Subtrees: []string{"facebook.com"}},
		BrowserExceptions: DomainRules{Exact: []string{"facebook.com"}},
	})
	if got := strings.Join(apexAllowed.BlockDescendants, ","); got != "facebook.com" {
		t.Fatalf("apex exception should leave only descendants blocked: %+v", apexAllowed)
	}
	if len(apexAllowed.BlockExact) != 0 || len(apexAllowed.BlockSubtrees) != 0 {
		t.Fatalf("apex exception left conflicting block owner: %+v", apexAllowed)
	}
	if got := strings.Join(apexAllowed.PassthruExact, ","); got != "facebook.com" {
		t.Fatalf("PassthruExact=%v", apexAllowed.PassthruExact)
	}

	descendantsAllowed := MergeDNSPolicy(DNSPolicyInput{
		BrowserBlocks:     DomainRules{Subtrees: []string{"facebook.com"}},
		BrowserExceptions: DomainRules{Descendants: []string{"facebook.com"}},
	})
	if got := strings.Join(descendantsAllowed.BlockExact, ","); got != "facebook.com" {
		t.Fatalf("descendants exception should leave only apex blocked: %+v", descendantsAllowed)
	}
	if len(descendantsAllowed.BlockDescendants) != 0 || len(descendantsAllowed.BlockSubtrees) != 0 {
		t.Fatalf("descendants exception left conflicting wildcard owner: %+v", descendantsAllowed)
	}
	if got := strings.Join(descendantsAllowed.PassthruDescendants, ","); got != "facebook.com" {
		t.Fatalf("PassthruDescendants=%v", descendantsAllowed.PassthruDescendants)
	}
}

func TestProtectedExactSplitsSubtreeInsteadOfDiscardingDescendants(t *testing.T) {
	policy := MergeDNSPolicy(DNSPolicyInput{
		NativeBlocks:   DomainRules{Subtrees: []string{"facebook.com"}},
		ProtectedExact: []string{"facebook.com"},
	})
	if got := strings.Join(policy.BlockDescendants, ","); got != "facebook.com" {
		t.Fatalf("BlockDescendants=%v", policy.BlockDescendants)
	}
	if len(policy.BlockExact) != 0 || len(policy.BlockSubtrees) != 0 {
		t.Fatalf("protected apex was broadened or source descendants lost: %+v", policy)
	}
	if got := strings.Join(policy.PassthruExact, ","); got != "facebook.com" {
		t.Fatalf("PassthruExact=%v", policy.PassthruExact)
	}
}

func TestProtectedApexDoesNotCancelDescendantsOnlyBlock(t *testing.T) {
	policy := MergeDNSPolicy(DNSPolicyInput{
		NativeBlocks:   DomainRules{Descendants: []string{"facebook.com"}},
		ProtectedExact: []string{"facebook.com"},
	})
	if len(policy.BlockExact) != 0 || len(policy.BlockSubtrees) != 0 {
		t.Fatalf("protected apex changed descendants scope: %+v", policy)
	}
	if got := strings.Join(policy.BlockDescendants, ","); got != "facebook.com" {
		t.Fatalf("BlockDescendants=%v", policy.BlockDescendants)
	}
	if got := strings.Join(policy.PassthruExact, ","); got != "facebook.com" {
		t.Fatalf("PassthruExact=%v", policy.PassthruExact)
	}
}

func TestCompactionCanonicalizesExactPlusDescendantsWithoutBroadening(t *testing.T) {
	policy := CompactRPZPolicy(RPZPolicy{
		BlockExact:       []string{"combined.example.com", "facebook.com"},
		BlockDescendants: []string{"combined.example.com", "facebook.net"},
	})
	if got := strings.Join(policy.BlockSubtrees, ","); got != "combined.example.com" {
		t.Fatalf("BlockSubtrees=%v", policy.BlockSubtrees)
	}
	if got := strings.Join(policy.BlockExact, ","); got != "facebook.com" {
		t.Fatalf("BlockExact=%v", policy.BlockExact)
	}
	if got := strings.Join(policy.BlockDescendants, ","); got != "facebook.net" {
		t.Fatalf("BlockDescendants=%v", policy.BlockDescendants)
	}
}

func TestParseNativeRPZPreservesQNAMEPolicy(t *testing.T) {
	input := strings.Join([]string{
		"$TTL 3600",
		"@ IN SOA localhost. root.localhost. 1 3600 600 86400 60",
		"@ IN NS localhost.",
		"exact.example.com CNAME .",
		"tree.example.com CNAME .",
		"*.tree.example.com CNAME .",
		"allow.example.com CNAME rpz-passthru.",
		"*.allow.example.com CNAME rpz-passthru.",
		"*.wildcard-only.example.com CNAME .",
		"drop.example.com CNAME rpz-drop.",
		"24.0.2.0.192.rpz-ip CNAME .",
	}, "\n")

	blocks, exceptions, stats, err := parseRPZList(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(blocks.Exact, ","); got != "exact.example.com" {
		t.Fatalf("exact=%v", blocks.Exact)
	}
	if got := strings.Join(blocks.Subtrees, ","); got != "tree.example.com" {
		t.Fatalf("subtrees=%v", blocks.Subtrees)
	}
	if got := strings.Join(blocks.Descendants, ","); got != "wildcard-only.example.com" {
		t.Fatalf("descendants=%v", blocks.Descendants)
	}
	if got := strings.Join(exceptions.Subtrees, ","); got != "allow.example.com" {
		t.Fatalf("exceptions=%v", exceptions)
	}
	if stats.Blocks != 3 || stats.Exceptions != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.SkippedContextual < 2 {
		t.Fatalf("SkippedContextual=%d want>=2", stats.SkippedContextual)
	}
}

func TestParseNativeRPZRejectsPublicSuffixBlock(t *testing.T) {
	input := "com CNAME .\n*.com CNAME .\n"
	blocks, _, stats, err := parseRPZList(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if blocks.Count() != 0 {
		t.Fatalf("unsafe public suffix block accepted: %+v", blocks)
	}
	if stats.SkippedPublicSuffix != 2 {
		t.Fatalf("SkippedPublicSuffix=%d want=2", stats.SkippedPublicSuffix)
	}
}

func TestBlocklistAddressAllowedRejectsInternalNetworks(t *testing.T) {
	for _, raw := range []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "198.18.0.1", "::1", "fc00::1", "fe80::1",
	} {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatal(err)
		}
		if blocklistAddressAllowed(addr) {
			t.Fatalf("internal address %s unexpectedly allowed", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !blocklistAddressAllowed(addr) {
			t.Fatalf("public address %s unexpectedly rejected", raw)
		}
	}
}

func TestValidateBlocklistURLRequiresHTTPSWithoutCredentials(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/list.txt",
		"https://user:pass@example.com/list.txt",
		"file:///etc/passwd",
		"https:///missing-host",
	} {
		u, err := url.Parse(raw)
		if err == nil && validateBlocklistURL(u) == nil {
			t.Fatalf("unsafe URL %q unexpectedly accepted", raw)
		}
	}
	u, err := url.Parse("https://example.com/list.txt")
	if err != nil || validateBlocklistURL(u) != nil {
		t.Fatalf("valid HTTPS URL rejected: %v", err)
	}
}

func TestParseNativeRPZStripsDeclaredOriginFromAbsoluteOwners(t *testing.T) {
	input := strings.Join([]string{
		"$ORIGIN policy.example.",
		"bad.test.policy.example. CNAME .",
		"*.bad.test.policy.example. CNAME .",
		"outside.example. CNAME .",
	}, "\n")
	blocks, _, stats, err := parseRPZList(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(blocks.Subtrees, ","); got != "bad.test" {
		t.Fatalf("subtrees=%v", blocks.Subtrees)
	}
	if stats.SkippedContextual < 1 {
		t.Fatalf("outside-zone absolute owner was not skipped: %+v", stats)
	}
}

func TestIPBlocklistSnapshotRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ip-cidrs.txt")
	if err := WriteIPBlocklistSnapshot([]string{
		"192.0.2.1",
		"198.51.100.0/24",
		"192.0.2.1/32",
		"2001:db8::/32",
	}, path); err != nil {
		t.Fatal(err)
	}
	got, err := ReadIPBlocklistSnapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1/32", "198.51.100.0/24", "2001:db8::/32"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got=%v want=%v", got, want)
	}
}

func TestDetectDNSFormat(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		format Format
	}{
		{
			name:   "native rpz",
			input:  "$ORIGIN policy.example.\nbad.test CNAME .\n",
			format: FormatRPZ,
		},
		{
			name:   "ublock and easylist",
			input:  "! Title: Example\n||tracker.example^\nexample.com##.ad\n",
			format: FormatUBlock,
		},
		{
			name:   "hosts",
			input:  "0.0.0.0 ads.example\n127.0.0.1 tracker.example\n",
			format: FormatHosts,
		},
		{
			name:   "unbound local-zone",
			input:  "server:\nlocal-zone: \"ads.example\" always_nxdomain\n",
			format: FormatUnbound,
		},
		{
			name:   "dns regex",
			input:  `(^|\.)ads\.example$` + "\n",
			format: FormatRegex,
		},
		{
			name:   "domains",
			input:  "ads.example\n*.tracker.example\n",
			format: FormatDomains,
		},
		{
			name:   "malformed browser syntax is not a domain",
			input:  "^^||facebook.com\n",
			format: FormatDomains,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectDNSFormat([]byte(tc.input)); got != tc.format {
				t.Fatalf("detectDNSFormat=%s want=%s", got.String(), tc.format.String())
			}
		})
	}
}

func TestAutoDetectedMalformedBrowserRuleIsRejected(t *testing.T) {
	format := detectDNSFormat([]byte("^^||facebook.com\n"))
	blocks, important, exceptions, stats, err := parseDomainList(strings.NewReader("^^||facebook.com\n"), format)
	if err != nil {
		t.Fatal(err)
	}
	if blocks.Count()+important.Count()+exceptions.Count() != 0 {
		t.Fatalf("malformed browser syntax produced policy: blocks=%+v important=%+v exceptions=%+v", blocks, important, exceptions)
	}
	if stats.SkippedMalformed != 1 {
		t.Fatalf("SkippedMalformed=%d want=1", stats.SkippedMalformed)
	}
}

func TestOISDBuiltinUsesOfficialUnboundFeed(t *testing.T) {
	for _, list := range DNSLists {
		if list.ID != "oisd-big" {
			continue
		}
		if list.URL != "https://big.oisd.nl/unbound" {
			t.Fatalf("OISD URL=%q", list.URL)
		}
		if list.Format != FormatUnbound {
			t.Fatalf("OISD format=%s", list.Format.String())
		}
		return
	}
	t.Fatal("oisd-big seed not found")
}

func TestBlocklistLimitUsesBoundedEnvironmentValues(t *testing.T) {
	t.Setenv("SECENTRAL_TEST_LIMIT", "250")
	if got := blocklistLimit("SECENTRAL_TEST_LIMIT", 100, 10, 500); got != 250 {
		t.Fatalf("valid limit=%d", got)
	}

	t.Setenv("SECENTRAL_TEST_LIMIT", "999")
	if got := blocklistLimit("SECENTRAL_TEST_LIMIT", 100, 10, 500); got != 100 {
		t.Fatalf("out-of-range limit=%d", got)
	}

	t.Setenv("SECENTRAL_TEST_LIMIT", "not-a-number")
	if got := blocklistLimit("SECENTRAL_TEST_LIMIT", 100, 10, 500); got != 100 {
		t.Fatalf("invalid limit=%d", got)
	}
}

func TestFetchAllCachedUsesLastKnownGoodSourceWithoutNetwork(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("SECENTRAL_BLOCKLIST_SOURCE_CACHE", cacheDir)
	list := ListDef{ID: "cached-only", Name: "Cached", URL: "https://example.test/list.txt", Category: "dns", Format: FormatHosts}
	cachePath := sourceCachePath(list)
	if err := os.MkdirAll(filepath.Dir(cachePath), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cachePath, []byte("0.0.0.0 blocked.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	results := FetchAllCached([]ListDef{list})
	if len(results) != 1 || results[0].Error != nil || !results[0].FromCache || results[0].Count != 1 {
		t.Fatalf("unexpected cache-only result: %+v", results)
	}
	if results[0].Warning != "" {
		t.Fatalf("cache-only reapply exposed a false source warning: %q", results[0].Warning)
	}
}
