package blocklist

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestRealBlocklistCompatibility is intentionally opt-in because it downloads
// live third-party feeds. It protects SECENTRAL against upstream format drift
// in the large lists we advertise as supported without making the default test
// suite depend on the network.
func TestRealBlocklistCompatibility(t *testing.T) {
	if os.Getenv("SECENTRAL_TEST_BLOCKLISTS") != "1" {
		t.Skip("set SECENTRAL_TEST_BLOCKLISTS=1 to download live feeds")
	}

	tests := []struct {
		name       string
		list       ListDef
		minCount   int
		wantScope  string
		wantFormat Format
	}{
		{
			name: "hagezi native rpz",
			list: ListDef{
				ID: "hagezi-normal", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/multi.txt",
				Category: "dns", Format: FormatAuto,
			},
			minCount:   100_000,
			wantScope:  "subtree",
			wantFormat: FormatRPZ,
		},
		{
			name: "oisd official unbound",
			list: ListDef{
				ID: "oisd-big", URL: "https://big.oisd.nl/unbound",
				Category: "dns", Format: FormatAuto,
			},
			minCount:   100_000,
			wantScope:  "subtree",
			wantFormat: FormatUnbound,
		},
		{
			name: "ublock badware",
			list: ListDef{
				ID: "ublock-badware", URL: "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
				Category: "dns", Format: FormatAuto,
			},
			minCount:   500,
			wantScope:  "any",
			wantFormat: FormatUBlock,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			result := Fetch(ctx, tc.list)
			if result.Error != nil {
				t.Fatal(result.Error)
			}
			if result.Count < tc.minCount {
				t.Fatalf("accepted %d rules, expected at least %d; upstream format may have changed", result.Count, tc.minCount)
			}
			if result.Format != tc.wantFormat {
				t.Fatalf("detected format %s, want %s", result.Format.String(), tc.wantFormat.String())
			}
			if tc.wantScope == "subtree" && len(result.Blocks.Subtrees) == 0 {
				t.Fatalf("feed produced no subtree rules: %+v", result.Stats)
			}
		})
	}

}

// TestRealIPBlocklistCompatibility can either download the advertised IP feeds
// or parse exact files previously downloaded with curl. The fixture route is
// useful in restricted build sandboxes while still testing current upstream
// bytes rather than a shortened sample.
func TestRealIPBlocklistCompatibility(t *testing.T) {
	if os.Getenv("SECENTRAL_TEST_IP_BLOCKLISTS") != "1" {
		t.Skip("set SECENTRAL_TEST_IP_BLOCKLISTS=1 to validate live IP feeds")
	}
	fixtureDir := os.Getenv("SECENTRAL_TEST_IP_BLOCKLIST_FIXTURES")
	tests := []struct {
		name     string
		list     ListDef
		fixture  string
		minCount int
	}{
		{
			name: "FireHOL Level 1",
			list: ListDef{
				ID: "firehol-level1", URL: "https://iplists.firehol.org/files/firehol_level1.netset",
				Category: "ip", Format: FormatCIDR,
			},
			fixture:  "firehol-level1.netset",
			minCount: 1_000,
		},
		{
			name: "DShield tabular ranges",
			list: ListDef{
				ID: "dshield-recommended", URL: "https://feeds.dshield.org/block.txt",
				Category: "ip", Format: FormatCIDR,
			},
			fixture:  "dshield-block.txt",
			minCount: 10,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var result FetchResult
			if fixtureDir != "" {
				source, err := os.Open(filepath.Join(fixtureDir, tc.fixture))
				if err != nil {
					t.Fatal(err)
				}
				defer source.Close()
				result = parseFetchedSource(tc.list, source)
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				result = Fetch(ctx, tc.list)
			}
			if result.Error != nil {
				t.Fatal(result.Error)
			}
			if result.Count < tc.minCount {
				t.Fatalf("accepted %d CIDRs, expected at least %d; upstream format may have changed", result.Count, tc.minCount)
			}
			sanitized, stats, err := SanitizeIPBlocklistCIDRs(result.CIDRs)
			if err != nil {
				t.Fatal(err)
			}
			if len(sanitized) == 0 {
				t.Fatal("sanitized feed produced no applicable CIDRs")
			}
			t.Logf("parsed=%d applicable=%d protected=%d", result.Count, len(sanitized), stats.SkippedProtected)
		})
	}
}
