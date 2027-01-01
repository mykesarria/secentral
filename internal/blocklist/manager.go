// Package blocklist downloads, parses and formats IP/DNS blocklists.
//
// Supported sources:
//   - uBlock Origin filter lists (EasyList, EasyPrivacy, uBO filters)
//   - AdGuard DNS filter lists
//   - Spamhaus DROP/EDROP (IP blocklists for nftables)
//   - Firehol IP sets
//   - Native RPZ zone files
//   - Unbound local-zone blocklists
//   - Plain exact and wildcard-domain lists
//   - Conservative DNS-reducible regex lists
//   - Custom hosts-format files
//
// Output formats:
//   - Unbound RPZ zone file (DNS blocklists)
//   - nftables interval sets managed directly through Netlink (IP blocklists)
//
// Why these lists work for DNS blocking even though they were made for browser:
// uBlock Origin's filter lists use "||domain.example^" syntax. We parse only
// the domain-blocking entries (||domain^) and ignore cosmetic/script rules.
// This gives us a high-quality DNS blocklist from the same source your browser uses.
package blocklist

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// ── Predefined lists ──────────────────────────────────────────

// DNSLists are the default DNS blocklists seeded into the database on install.
// These are the same sources uBlock Origin and AdGuard use.
var DNSLists = []ListDef{
	// ── uBlock Origin DEFAULT lists (enabled) ────────────────────────
	// These 5 lists ship enabled by default in uBlock Origin.
	{
		ID:       "ublock-filters",
		Name:     "uBlock Origin Filters",
		URL:      "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt",
		Category: "dns",
		Format:   FormatUBlock,
		Desc:     "uBlock Origin's own supplementary filters",
		Enabled:  true,
	},
	{
		ID:       "ublock-badware",
		Name:     "uBlock Origin Badware",
		URL:      "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
		Category: "dns",
		Format:   FormatUBlock,
		Desc:     "Malware and phishing domains (uBlock default)",
		Enabled:  true,
	},
	{
		ID:       "ublock-privacy",
		Name:     "uBlock Origin Privacy",
		URL:      "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt",
		Category: "dns",
		Format:   FormatUBlock,
		Desc:     "uBlock Origin privacy filters (default)",
		Enabled:  true,
	},
	{
		ID:       "easylist",
		Name:     "EasyList",
		URL:      "https://easylist.to/easylist/easylist.txt",
		Category: "dns",
		Format:   FormatUBlock,
		Desc:     "Ads — the original and most widely used filter list (uBlock default)",
		Enabled:  true,
	},
	{
		ID:       "easyprivacy",
		Name:     "EasyPrivacy",
		URL:      "https://easylist.to/easylist/easyprivacy.txt",
		Category: "dns",
		Format:   FormatUBlock,
		Desc:     "Tracking & analytics domains (uBlock default)",
		Enabled:  true,
	},

	// ── uBlock Origin BUILT-IN but off by default ────────────────────
	// The user (operator) can enable these from the dashboard.
	{
		ID:       "peter-lowe",
		Name:     "Peter Lowe's Ad and Tracking Server List",
		URL:      "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=1&mimetype=plaintext",
		Category: "dns",
		Format:   FormatHosts,
		Desc:     "Well-curated ad/tracking server list by Peter Lowe",
		Enabled:  false,
	},
	{
		ID:       "dan-pollock",
		Name:     "Dan Pollock's Hosts File",
		URL:      "https://someonewhocares.org/hosts/hosts",
		Category: "dns",
		Format:   FormatHosts,
		Desc:     "Comprehensive hosts file maintained by Dan Pollock",
		Enabled:  false,
	},
	{
		ID:       "urlhaus",
		Name:     "URLhaus Malicious URL Blocklist",
		URL:      "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
		Category: "dns",
		Format:   FormatHosts,
		Desc:     "Online malicious URL blocklist (uBlock built-in)",
		Enabled:  false,
	},

	// ── Third-party lists (pre-configured, off by default) ──────────
	{
		ID:       "adguard-base",
		Name:     "AdGuard Base Filter",
		URL:      "https://filters.adtidy.org/extension/ublock/filters/2_optimized.txt",
		Category: "dns",
		Format:   FormatAdGuard,
		Desc:     "Ads — AdGuard base filter (uBlock-optimized variant)",
		Enabled:  false,
	},
	{
		ID:       "adguard-dns",
		Name:     "AdGuard DNS Filter",
		URL:      "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
		Category: "dns",
		Format:   FormatAdGuard,
		Desc:     "Ads + tracking — designed for DNS-level blocking",
		Enabled:  false,
	},
	{
		ID:       "hagezi-normal",
		Name:     "HaGeZi Normal (RPZ)",
		URL:      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/multi.txt",
		Category: "dns",
		Format:   FormatRPZ,
		Desc:     "Balanced native RPZ feed for Unbound",
		Enabled:  false,
	},
	{
		ID:       "hagezi-pro",
		Name:     "HaGeZi Pro (RPZ)",
		URL:      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/pro.txt",
		Category: "dns",
		Format:   FormatRPZ,
		Desc:     "Large balanced native RPZ feed; enable after testing",
		Enabled:  false,
	},
	{
		ID:       "hagezi-tif",
		Name:     "HaGeZi TIF Medium (RPZ)",
		URL:      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif.medium.txt",
		Category: "dns",
		Format:   FormatRPZ,
		Desc:     "Large threat-intelligence RPZ feed; medium variant for practical memory use",
		Enabled:  false,
	},
	{
		ID:       "hagezi-tif-full-1",
		Name:     "HaGeZi TIF Full RPZ (part 1/2)",
		URL:      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif-1.txt",
		Category: "dns",
		Format:   FormatRPZ,
		Desc:     "Extremely large TIF RPZ part 1; enable together with part 2 only on high-memory systems",
		Enabled:  false,
	},
	{
		ID:       "hagezi-tif-full-2",
		Name:     "HaGeZi TIF Full RPZ (part 2/2)",
		URL:      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif-2.txt",
		Category: "dns",
		Format:   FormatRPZ,
		Desc:     "Extremely large TIF RPZ part 2; enable together with part 1 only on high-memory systems",
		Enabled:  false,
	},
	{
		ID:       "oisd-big",
		Name:     "OISD Big",
		URL:      "https://big.oisd.nl/unbound",
		Category: "dns",
		Format:   FormatUnbound,
		Desc:     "Official OISD Big feed for Unbound; preserves apex + descendant blocking semantics",
		Enabled:  false,
	},
	{
		ID:       "stevenblack",
		Name:     "StevenBlack Hosts",
		URL:      "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		Category: "dns",
		Format:   FormatHosts,
		Desc:     "Unified hosts — ads + malware (110k+ entries)",
		Enabled:  false,
	},
	{
		ID:       "malware-domains",
		Name:     "Malware Domain List",
		URL:      "https://www.malwaredomainlist.com/hostslist/hosts.txt",
		Category: "dns",
		Format:   FormatHosts,
		Desc:     "Known malware distribution domains",
		Enabled:  false,
	},
	{
		ID:       "phishing-army",
		Name:     "Phishing Army",
		URL:      "https://phishing.army/download/phishing_army_blocklist.txt",
		Category: "dns",
		Format:   FormatDomains,
		Desc:     "Phishing domains (one domain per line)",
		Enabled:  false,
	},
}

// IPLists are the default IP blocklists seeded on install (used by nftables sets).
var IPLists = []ListDef{
	{
		ID:       "spamhaus-drop",
		Name:     "Spamhaus DROP",
		URL:      "https://www.spamhaus.org/drop/drop.txt",
		Category: "ip",
		Format:   FormatCIDR,
		Desc:     "Espaços de endereços controlados por operações maliciosas — Spamhaus Don't Route Or Peer",
		Enabled:  false,
	},
	{
		ID:       "firehol-level1",
		Name:     "Firehol Level 1",
		URL:      "https://iplists.firehol.org/files/firehol_level1.netset",
		Category: "ip",
		Format:   FormatCIDR,
		Desc:     "Fontes de alta confiança consolidadas pelo FireHOL Level 1",
		Enabled:  false,
	},
	{
		ID:       "abuse-feodo",
		Name:     "Abuse.ch Feodo Tracker",
		URL:      "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
		Category: "ip",
		Format:   FormatCIDR,
		Desc:     "Endereços de servidores de comando e controle rastreados pelo Feodo Tracker",
		Enabled:  false,
	},
}

// ── Types ─────────────────────────────────────────────────────

type Format int

const (
	FormatHosts           Format = iota // 0.0.0.0 domain.example or 127.0.0.1 domain.example
	FormatUBlock                        // DNS-compatible uBlock/ABP hostname rules only
	FormatAdGuard                       // DNS-compatible AdGuard hostname rules only
	FormatDomains                       // one domain per line, plain text
	FormatCIDR                          // one IP or CIDR per line (comments with #)
	FormatRPZ                           // native RPZ QNAME CNAME policies
	FormatAuto                          // detect Unbound, RPZ, browser, HOSTS, regex or plain-domain input
	FormatDomainsWildcard               // one policy root per line; bare domain means apex + descendants
	FormatRegex                         // conservative DNS-reducible regular expressions only
	FormatUnbound                       // Unbound local-zone blocklist directives
)

func (f Format) IsBrowserFilter() bool {
	return f == FormatUBlock || f == FormatAdGuard
}

func (f Format) String() string {
	switch f {
	case FormatHosts:
		return "hosts"
	case FormatUBlock:
		return "ublock"
	case FormatAdGuard:
		return "adguard"
	case FormatDomains:
		return "domains"
	case FormatCIDR:
		return "cidr"
	case FormatRPZ:
		return "rpz"
	case FormatAuto:
		return "auto"
	case FormatDomainsWildcard:
		return "domains_wildcard"
	case FormatRegex:
		return "regex"
	case FormatUnbound:
		return "unbound"
	default:
		return "unknown"
	}
}

type ListDef struct {
	ID       string
	Name     string
	URL      string
	Category string // "dns" or "ip"
	Format   Format
	Desc     string
	Enabled  bool // whether to enable by default on first install
}

// ParseStats describes how a source was translated to DNS policy. It is
// intentionally explicit: browser filter lists contain many rule types that
// cannot be represented faithfully at DNS level.
type ParseStats struct {
	DetectedFormat      string `json:"detected_format,omitempty"`
	Lines               int    `json:"lines"`
	Blocks              int    `json:"blocks"`
	ImportantBlocks     int    `json:"important_blocks"`
	Exceptions          int    `json:"exceptions"`
	DisabledByBadfilter int    `json:"disabled_by_badfilter"`
	SkippedComments     int    `json:"skipped_comments"`
	SkippedCosmetic     int    `json:"skipped_cosmetic"`
	SkippedContextual   int    `json:"skipped_contextual"`
	SkippedMalformed    int    `json:"skipped_malformed"`
	SkippedPublicSuffix int    `json:"skipped_public_suffix"`
}

// DomainRules preserves source semantics without silently widening scope.
// Exact matches only the listed hostname. Descendants matches only names below
// the listed hostname (the RPZ wildcard owner, *.example.com). Subtrees matches
// both the apex and every descendant. Keeping all three scopes distinct is
// essential for large service domains such as facebook.com.
type DomainRules struct {
	Exact       []string `json:"exact"`
	Descendants []string `json:"descendants"`
	Subtrees    []string `json:"subtrees"`
}

func (r DomainRules) Count() int {
	return len(r.Exact) + len(r.Descendants) + len(r.Subtrees)
}

type FetchResult struct {
	ListID          string
	Format          Format
	Blocks          DomainRules // ordinary block rules
	ImportantBlocks DomainRules // unconditional $important browser rules
	Exceptions      DomainRules // DNS-safe exception/PASSTHRU rules
	CIDRs           []string    // for IP lists
	Count           int
	Stats           ParseStats
	FromCache       bool
	Warning         string
	Error           error
}

// RPZPolicy is the aggregate policy written to the Unbound response policy
// zone. Exact, descendants-only and subtree scopes stay distinct so wildcard
// source rules are never widened to include an apex unintentionally.
type RPZPolicy struct {
	ZoneName            string
	BlockExact          []string
	BlockDescendants    []string // wildcard-only block; apex remains governed separately
	BlockSubtrees       []string
	PassthruExact       []string
	PassthruSubtrees    []string
	PassthruDescendants []string // wildcard-only PASSTHRU; apex remains governed separately
}

// RPZTransaction represents an atomically installed zone and its previous
// version. Rollback is cheap because the previous file is retained as a hard
// link whenever possible.
type RPZTransaction struct {
	Path       string
	BackupPath string
	HadOld     bool
}

func (t *RPZTransaction) Rollback() error {
	if t == nil {
		return nil
	}
	if !t.HadOld {
		if err := os.Remove(t.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncDirectory(filepath.Dir(t.Path))
	}
	if err := os.Rename(t.BackupPath, t.Path); err != nil {
		return fmt.Errorf("restore previous RPZ: %w", err)
	}
	return syncDirectory(filepath.Dir(t.Path))
}

// ── Fetcher ───────────────────────────────────────────────────

var httpClient = newSafeHTTPClient()

func newSafeHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The privileged daemon must never inherit an HTTP proxy pointing at an
	// internal service. Every blocklist connection is resolved and checked by
	// safeDialContext before the TCP connection is opened.
	transport.Proxy = nil
	transport.DialContext = safeDialContext
	transport.MaxIdleConns = 16
	transport.MaxIdleConnsPerHost = 2
	transport.IdleConnTimeout = 30 * time.Second

	return &http.Client{
		Transport: transport,
		Timeout:   120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many blocklist redirects")
			}
			if err := validateBlocklistURL(req.URL); err != nil {
				return err
			}
			return nil
		},
	}
}

func validateBlocklistURL(u *url.URL) error {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return errors.New("blocklist URL must be an absolute HTTPS URL without credentials")
	}
	return nil
}

func safeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid blocklist endpoint %q: %w", address, err)
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve blocklist host %q: %w", host, err)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("blocklist host %q returned no addresses", host)
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, candidate := range addresses {
		addr, ok := netip.AddrFromSlice(candidate.IP)
		if !ok || !blocklistAddressAllowed(addr.Unmap()) {
			lastErr = fmt.Errorf("blocklist host %q resolved to disallowed address %s", host, candidate.IP)
			continue
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errors.New("no usable address")
	}
	return nil, fmt.Errorf("connect to blocklist host %q: %w", host, lastErr)
}

func blocklistAddressAllowed(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	// Carrier-grade NAT and IPv4 benchmarking ranges are commonly used inside
	// provider or laboratory networks and must not be reachable through a
	// user-controlled blocklist URL.
	for _, prefix := range []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("198.18.0.0/15"),
	} {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func blocklistLimit(name string, fallback, minimum, maximum int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < minimum || value > maximum {
		slog.Warn("ignoring invalid blocklist safety limit", "name", name, "value", raw, "fallback", fallback)
		return fallback
	}
	return value
}

func parseFetchedSource(list ListDef, source io.Reader) FetchResult {
	// Bound individual downloads. LimitedReader receives one extra byte so a
	// truncated feed is rejected instead of silently installing a partial RPZ.
	// High-memory deployments may raise the limit explicitly, but an invalid or
	// excessive value falls back to the conservative default.
	maxDownloadBytes := int64(blocklistLimit("SECENTRAL_BLOCKLIST_MAX_DOWNLOAD_MIB", 128, 16, 512)) << 20
	body := &io.LimitedReader{R: source, N: maxDownloadBytes + 1}
	result := FetchResult{ListID: list.ID, Format: list.Format}
	var parserInput io.Reader = body
	effectiveFormat := list.Format
	if list.Category != "ip" && effectiveFormat == FormatAuto {
		// Inspect at most the first 256 KiB, then replay those bytes to the
		// selected streaming parser. This keeps automatic detection bounded and
		// avoids loading large HaGeZi/OISD feeds into memory just to identify the
		// syntax.
		buffered := bufio.NewReaderSize(body, 256<<10)
		sample, peekErr := buffered.Peek(256 << 10)
		if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
			result.Error = fmt.Errorf("inspect blocklist format: %w", peekErr)
			return result
		}
		effectiveFormat = detectDNSFormat(sample)
		parserInput = buffered
		result.Format = effectiveFormat
	}

	if list.Category == "ip" {
		result.Format = FormatCIDR
		result.CIDRs, result.Stats, result.Error = parseCIDRListWithStats(parserInput)
		result.Count = len(result.CIDRs)
		if result.Error == nil && result.Count == 0 && result.Stats.SkippedMalformed > 0 {
			result.Error = fmt.Errorf(
				"IP blocklist contains no valid IP/CIDR entries (%d data lines were not recognized)",
				result.Stats.SkippedMalformed,
			)
		}
	} else if effectiveFormat == FormatRPZ {
		result.Blocks, result.Exceptions, result.Stats, result.Error = parseRPZList(parserInput)
		result.Count = result.Blocks.Count() + result.Exceptions.Count()
	} else {
		result.Blocks, result.ImportantBlocks, result.Exceptions, result.Stats, result.Error = parseDomainList(parserInput, effectiveFormat)
		result.Count = result.Blocks.Count() + result.ImportantBlocks.Count() + result.Exceptions.Count()
	}
	result.Stats.DetectedFormat = result.Format.String()
	if body.N <= 0 {
		result.Blocks = DomainRules{}
		result.ImportantBlocks = DomainRules{}
		result.Exceptions = DomainRules{}
		result.CIDRs = nil
		result.Count = 0
		result.Error = fmt.Errorf("blocklist exceeds %d MiB download limit", maxDownloadBytes>>20)
	}

	return result
}

func sourceCachePath(list ListDef) string {
	cacheDir := strings.TrimSpace(os.Getenv("SECENTRAL_BLOCKLIST_SOURCE_CACHE"))
	if cacheDir == "" {
		cacheDir = "/var/lib/secentral/blocklist/cache"
	}
	sum := sha256.Sum256([]byte(list.ID + "\x00" + list.URL))
	return filepath.Join(cacheDir, fmt.Sprintf("%x.source", sum))
}

func cachedFetchResult(list ListDef, liveErr error) FetchResult {
	cachePath := sourceCachePath(list)
	source, err := os.Open(cachePath)
	if err != nil {
		return FetchResult{ListID: list.ID, Error: liveErr}
	}
	defer source.Close()

	result := parseFetchedSource(list, source)
	if result.Error != nil {
		result.Error = fmt.Errorf(
			"%w; cached copy for %s is unusable: %v",
			liveErr,
			list.ID,
			result.Error,
		)
		return result
	}
	result.FromCache = true
	result.Warning = fmt.Sprintf(
		"%s: fonte indisponível (%v); aplicada a última cópia válida",
		list.ID,
		liveErr,
	)
	return result
}

func prepareSourceCache(list ListDef) (*os.File, string, error) {
	cachePath := sourceCachePath(list)
	if err := os.MkdirAll(filepath.Dir(cachePath), 0750); err != nil {
		return nil, "", err
	}
	temp, err := os.CreateTemp(filepath.Dir(cachePath), ".source-*.tmp")
	if err != nil {
		return nil, "", err
	}
	if err := temp.Chmod(0640); err != nil {
		_ = temp.Close()
		_ = os.Remove(temp.Name())
		return nil, "", err
	}
	return temp, cachePath, nil
}

func commitSourceCache(temp *os.File, cachePath string) error {
	tempPath := temp.Name()
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Rename(tempPath, cachePath); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return syncDirectory(filepath.Dir(cachePath))
}

func logFetchResult(list ListDef, result FetchResult) {
	if result.Error != nil {
		return
	}
	slog.Info("blocklist fetched",
		"id", list.ID,
		"accepted", result.Count,
		"from_cache", result.FromCache,
		"block_exact", len(result.Blocks.Exact),
		"block_descendants", len(result.Blocks.Descendants),
		"block_subtrees", len(result.Blocks.Subtrees),
		"important", result.ImportantBlocks.Count(),
		"exceptions", result.Exceptions.Count(),
		"format", result.Format.String(),
		"skipped_contextual", result.Stats.SkippedContextual,
		"skipped_cosmetic", result.Stats.SkippedCosmetic,
		"skipped_malformed", result.Stats.SkippedMalformed)
}

func retryableBlocklistStatus(status int) bool {
	return status == http.StatusTooManyRequests ||
		status == http.StatusInternalServerError ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func waitForBlocklistRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func fetchBlocklistResponse(ctx context.Context, sourceURL string) (*http.Response, error) {
	const attempts = 3
	var lastErr error

	for attempt := 1; attempt <= attempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "SECENTRAL/1.0 (blocklist updater)")

		resp, err := httpClient.Do(req)
		if err == nil && !retryableBlocklistStatus(resp.StatusCode) {
			return resp, nil
		}
		if err == nil && attempt == attempts {
			return resp, nil
		}
		if err != nil {
			lastErr = err
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
		} else {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			_ = resp.Body.Close()
		}

		if err := waitForBlocklistRetry(
			ctx,
			time.Duration(attempt*attempt)*250*time.Millisecond,
		); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

// Fetch downloads and validates a source. A successfully parsed response is
// retained as a per-source last-known-good copy. A later network/source failure
// may use that copy without ever replacing the aggregate with partial policy.
func Fetch(ctx context.Context, list ListDef) FetchResult {
	parsedURL, err := url.Parse(list.URL)
	if err != nil {
		return FetchResult{ListID: list.ID, Error: fmt.Errorf("parse blocklist URL: %w", err)}
	}
	if err := validateBlocklistURL(parsedURL); err != nil {
		return FetchResult{ListID: list.ID, Error: err}
	}
	resp, err := fetchBlocklistResponse(ctx, parsedURL.String())
	if err != nil {
		result := cachedFetchResult(list, fmt.Errorf("fetch %s: %w", list.URL, err))
		logFetchResult(list, result)
		return result
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		result := cachedFetchResult(
			list,
			fmt.Errorf("HTTP %d for %s", resp.StatusCode, list.URL),
		)
		logFetchResult(list, result)
		return result
	}

	cacheFile, cachePath, cacheErr := prepareSourceCache(list)
	var source io.Reader = resp.Body
	if cacheFile != nil {
		source = io.TeeReader(resp.Body, cacheFile)
	}

	result := parseFetchedSource(list, source)
	if result.Error != nil {
		if cacheFile != nil {
			_ = cacheFile.Close()
			_ = os.Remove(cacheFile.Name())
		}
		result = cachedFetchResult(list, result.Error)
		logFetchResult(list, result)
		return result
	}

	if cacheFile != nil {
		if err := commitSourceCache(cacheFile, cachePath); err != nil {
			result.Warning = fmt.Sprintf(
				"%s: atualização aplicada, mas a cópia de segurança não pôde ser salva: %v",
				list.ID,
				err,
			)
		}
	} else if cacheErr != nil {
		result.Warning = fmt.Sprintf(
			"%s: atualização aplicada, mas a cópia de segurança não pôde ser criada: %v",
			list.ID,
			cacheErr,
		)
	}
	logFetchResult(list, result)
	return result
}

// detectDNSFormat chooses the safest parser for a custom DNS source. The
// detector intentionally prefers a format only when its syntax is positively
// identified. Browser filters and RPZ records are never fed to the plain-domain
// parser, which prevents strings such as "^^||facebook.com" from becoming a
// literal or broadened DNS block.
func detectDNSFormat(sample []byte) Format {
	var unboundScore, rpzScore, browserScore, hostsScore, regexScore, domainScore int
	scanner := bufio.NewScanner(strings.NewReader(string(sample)))
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	meaningful := 0
	for scanner.Scan() && meaningful < 1200 {
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		upper := strings.ToUpper(line)
		if strings.HasPrefix(lower, "local-zone:") {
			unboundScore += 10
			meaningful++
			continue
		}
		if strings.HasPrefix(upper, "$ORIGIN ") || strings.HasPrefix(upper, "$TTL ") ||
			strings.Contains(upper, " IN SOA ") || strings.Contains(upper, " CNAME RPZ-") ||
			strings.HasSuffix(upper, " CNAME .") {
			rpzScore += 8
			meaningful++
			continue
		}
		if strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") {
			// Headers/comments alone are weak evidence, but are common at the top
			// of EasyList and uBlock assets.
			browserScore++
			meaningful++
			continue
		}
		if strings.HasPrefix(line, "||") || strings.HasPrefix(line, "@@||") ||
			strings.Contains(line, "##") || strings.Contains(line, "#@#") {
			browserScore += 6
			meaningful++
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && net.ParseIP(fields[0]) != nil {
			hostsScore += 5
			meaningful++
			continue
		}
		if looksLikeDNSRegex(line) {
			regexScore += 5
			meaningful++
			continue
		}
		if len(fields) == 1 {
			candidate := strings.TrimPrefix(strings.TrimSuffix(fields[0], "."), "*.")
			if _, reason := normalizeDomainSyntax(candidate); reason == skipNone {
				domainScore += 2
				meaningful++
			}
		}
	}

	switch {
	case unboundScore > 0 && unboundScore >= rpzScore && unboundScore >= browserScore && unboundScore >= hostsScore:
		return FormatUnbound
	case rpzScore > 0 && rpzScore >= browserScore && rpzScore >= hostsScore:
		return FormatRPZ
	case browserScore > 0 && browserScore >= hostsScore && browserScore >= domainScore && browserScore >= regexScore:
		return FormatUBlock
	case hostsScore > 0 && hostsScore >= domainScore:
		return FormatHosts
	case regexScore > 0 && regexScore > domainScore:
		return FormatRegex
	default:
		return FormatDomains
	}
}

func looksLikeDNSRegex(line string) bool {
	line = strings.TrimSpace(line)
	if !strings.HasSuffix(line, "$") {
		return false
	}
	return (strings.HasPrefix(line, "^") || strings.HasPrefix(line, "(^|\\.)")) &&
		strings.Contains(line, "\\.")
}

// FetchAll downloads all enabled lists concurrently with a concurrency limit.
func FetchAll(ctx context.Context, lists []ListDef, maxConcurrent int) []FetchResult {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	sem := make(chan struct{}, maxConcurrent)
	resultCh := make(chan FetchResult, len(lists))

	for _, l := range lists {
		go func(list ListDef) {
			sem <- struct{}{}
			defer func() { <-sem }()
			resultCh <- Fetch(ctx, list)
		}(l)
	}

	results := make([]FetchResult, 0, len(lists))
	for range lists {
		results = append(results, <-resultCh)
	}
	return results
}

// FetchAllCached rebuilds a policy exclusively from the last-known-good raw
// source cache. It is used for local override changes so applying one domain
// block never triggers network downloads or becomes dependent on a remote feed.
func FetchAllCached(lists []ListDef) []FetchResult {
	results := make([]FetchResult, 0, len(lists))
	for _, list := range lists {
		result := cachedFetchResult(list, errors.New("cache-only policy reapply requested"))
		if result.Error == nil {
			result.Warning = ""
		}
		results = append(results, result)
	}
	return results
}

// ── DNS list parser ───────────────────────────────────────────

type ruleScope uint8

const (
	scopeExact ruleScope = iota
	scopeDescendants
	scopeSubtree
)

type parsedRule struct {
	Domain    string
	Scope     ruleScope
	Exception bool
	Important bool
	Badfilter bool
}

type skipReason int

const (
	skipNone skipReason = iota
	skipComment
	skipCosmetic
	skipContextual
	skipMalformed
	skipPublicSuffix
)

// parseDomainList extracts only rules that can be represented faithfully at
// DNS level. Cosmetic rules, URL/path rules, unsupported regex constructs,
// request-type options and first/third-party conditions are deliberately ignored
// instead of being broadened into unsafe whole-domain blocks.
func parseDomainList(r io.Reader, format Format) (blocks, importantBlocks, exceptions DomainRules, stats ParseStats, err error) {
	blockRules := make(map[string]parsedRule)
	importantRules := make(map[string]parsedRule)
	allowRules := make(map[string]parsedRule)
	disabled := make(map[string]struct{})
	maxDNSPolicyEntries := blocklistLimit("SECENTRAL_BLOCKLIST_MAX_SOURCE_RULES", 2_000_000, 10_000, 10_000_000)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 2<<20)
	for scanner.Scan() {
		stats.Lines++
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))

		var rules []parsedRule
		var reason skipReason
		switch format {
		case FormatUBlock, FormatAdGuard:
			// uBO can consume HOSTS entries inside filter-list resources. HOSTS
			// records are exact hostnames, not implicit subtree policies.
			if hostRules, hostReason := parseHostsRules(line); hostReason == skipNone {
				rules = hostRules
			} else {
				var rule parsedRule
				rule, reason = parseBrowserDNSRule(line)
				if reason == skipNone && rule.Domain != "" {
					rules = []parsedRule{rule}
				}
			}
		case FormatHosts:
			rules, reason = parseHostsRules(line)
		case FormatDomains:
			var rule parsedRule
			rule, reason = parsePlainDomainRule(line)
			if reason == skipNone && rule.Domain != "" {
				rules = []parsedRule{rule}
			}
		case FormatDomainsWildcard:
			var rule parsedRule
			rule, reason = parseWildcardDomainRule(line)
			if reason == skipNone && rule.Domain != "" {
				rules = []parsedRule{rule}
			}
		case FormatRegex:
			rules, reason = parseRegexDNSRules(line)
		case FormatUnbound:
			var rule parsedRule
			rule, reason = parseUnboundLocalZoneRule(line)
			if reason == skipNone && rule.Domain != "" {
				rules = []parsedRule{rule}
			}
		default:
			reason = skipMalformed
		}

		if reason != skipNone {
			addSkipStat(&stats, reason)
			continue
		}

		for _, rule := range rules {
			key := ruleKey(rule)
			if rule.Badfilter {
				disabled[key] = struct{}{}
				removed := false
				target := blockRules
				if rule.Exception {
					target = allowRules
				} else if rule.Important {
					target = importantRules
				}
				if _, ok := target[key]; ok {
					delete(target, key)
					removed = true
				}
				if removed {
					stats.DisabledByBadfilter++
				}
				continue
			}
			if _, isDisabled := disabled[key]; isDisabled {
				stats.DisabledByBadfilter++
				continue
			}
			if rule.Exception {
				allowRules[key] = rule
			} else if rule.Important {
				importantRules[key] = rule
				delete(blockRules, ruleKey(parsedRule{Domain: rule.Domain, Scope: rule.Scope}))
			} else {
				importantKey := ruleKey(parsedRule{Domain: rule.Domain, Scope: rule.Scope, Important: true})
				if _, isImportant := importantRules[importantKey]; !isImportant {
					blockRules[key] = rule
				}
			}
		}
		if len(blockRules)+len(importantRules)+len(allowRules)+len(disabled) > maxDNSPolicyEntries {
			return DomainRules{}, DomainRules{}, DomainRules{}, stats,
				fmt.Errorf("DNS policy exceeds %d accepted rules", maxDNSPolicyEntries)
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return DomainRules{}, DomainRules{}, DomainRules{}, stats, fmt.Errorf("scan blocklist: %w", scanErr)
	}

	blocks = rulesToDomainRules(blockRules)
	importantBlocks = rulesToDomainRules(importantRules)
	exceptions = rulesToDomainRules(allowRules)
	stats.Blocks = blocks.Count()
	stats.ImportantBlocks = importantBlocks.Count()
	stats.Exceptions = exceptions.Count()
	return blocks, importantBlocks, exceptions, stats, nil
}

// parseRPZList imports QNAME policies from a native RPZ zone without copying
// SOA/NS metadata or non-QNAME triggers. Only NXDOMAIN (CNAME .) and PASSTHRU
// (CNAME rpz-passthru.) are merged into SECENTRAL's aggregate zone.
//
// Exact, wildcard-only and apex+wildcard source semantics are all preserved.
// A wildcard-only owner becomes Descendants; an exact+wildcard pair is safely
// canonicalized as a Subtree. No source rule is widened merely to fit the
// internal representation.
func parseRPZList(r io.Reader) (blocks, exceptions DomainRules, stats ParseStats, err error) {
	blockExact := make(map[string]struct{})
	blockWildcard := make(map[string]struct{})
	allowExact := make(map[string]struct{})
	allowWildcard := make(map[string]struct{})
	maxRPZEntries := blocklistLimit("SECENTRAL_BLOCKLIST_MAX_SOURCE_RPZ_RECORDS", 2_500_000, 10_000, 12_000_000)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	origin := ""
	for scanner.Scan() {
		stats.Lines++
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		if strings.HasPrefix(strings.ToUpper(line), "$ORIGIN ") {
			fields := strings.Fields(line)
			if len(fields) == 2 {
				if normalized, reason := normalizeZoneName(fields[1]); reason == skipNone {
					origin = normalized
				} else {
					stats.SkippedMalformed++
				}
			}
			stats.SkippedComments++
			continue
		}
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") ||
			strings.HasPrefix(line, "$") || strings.HasPrefix(line, "(") || strings.HasPrefix(line, ")") {
			stats.SkippedComments++
			continue
		}
		if idx := strings.IndexByte(line, ';'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] == "@" {
			stats.SkippedComments++
			continue
		}

		cnameAt := -1
		for i, field := range fields {
			if strings.EqualFold(field, "CNAME") {
				cnameAt = i
				break
			}
		}
		if cnameAt < 1 || cnameAt+1 >= len(fields) {
			// SOA, NS, A/AAAA local-data and RPZ IP/client triggers are not
			// translated into SECENTRAL's QNAME-only aggregate policy.
			stats.SkippedContextual++
			continue
		}

		rawOwner := fields[0]
		absoluteOwner := strings.HasSuffix(rawOwner, ".")
		owner := strings.TrimSuffix(rawOwner, ".")
		target := strings.ToLower(strings.TrimSpace(fields[cnameAt+1]))
		wildcard := strings.HasPrefix(owner, "*.")
		if wildcard {
			owner = strings.TrimPrefix(owner, "*.")
		}
		// When a native zone declares $ORIGIN, fully-qualified owners include
		// the policy-zone suffix. Strip only that exact suffix. Relative owners
		// such as "bad.example" are already the QNAME trigger itself.
		if absoluteOwner && origin != "" {
			lowerOwner := strings.ToLower(owner)
			if lowerOwner == origin {
				stats.SkippedComments++
				continue
			}
			suffix := "." + origin
			if !strings.HasSuffix(lowerOwner, suffix) {
				stats.SkippedContextual++
				continue
			}
			owner = strings.TrimSuffix(lowerOwner, suffix)
		}
		if owner == "" || owner == "@" || strings.Contains(owner, "rpz-") {
			stats.SkippedContextual++
			continue
		}

		var domain string
		var reason skipReason
		switch target {
		case ".":
			domain, reason = normalizeDomain(owner)
		case "rpz-passthru.", "rpz-passthru":
			domain, reason = normalizeDomainSyntax(owner)
		default:
			stats.SkippedContextual++
			continue
		}
		if reason != skipNone {
			addSkipStat(&stats, reason)
			continue
		}

		switch target {
		case ".":
			if wildcard {
				blockWildcard[domain] = struct{}{}
			} else {
				blockExact[domain] = struct{}{}
			}
		default:
			if wildcard {
				allowWildcard[domain] = struct{}{}
			} else {
				allowExact[domain] = struct{}{}
			}
		}
		if len(blockExact)+len(blockWildcard)+len(allowExact)+len(allowWildcard) > maxRPZEntries {
			return DomainRules{}, DomainRules{}, stats,
				fmt.Errorf("RPZ policy exceeds %d QNAME records", maxRPZEntries)
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return DomainRules{}, DomainRules{}, stats, fmt.Errorf("scan RPZ: %w", scanErr)
	}

	for domain := range blockExact {
		if _, wildcard := blockWildcard[domain]; wildcard {
			blocks.Subtrees = append(blocks.Subtrees, domain)
			delete(blockWildcard, domain)
		} else {
			blocks.Exact = append(blocks.Exact, domain)
		}
	}
	for domain := range blockWildcard {
		blocks.Descendants = append(blocks.Descendants, domain)
	}
	for domain := range allowExact {
		if _, wildcard := allowWildcard[domain]; wildcard {
			exceptions.Subtrees = append(exceptions.Subtrees, domain)
			delete(allowWildcard, domain)
		} else {
			exceptions.Exact = append(exceptions.Exact, domain)
		}
	}
	for domain := range allowWildcard {
		exceptions.Descendants = append(exceptions.Descendants, domain)
	}

	sort.Strings(blocks.Exact)
	sort.Strings(blocks.Descendants)
	sort.Strings(blocks.Subtrees)
	sort.Strings(exceptions.Exact)
	sort.Strings(exceptions.Descendants)
	sort.Strings(exceptions.Subtrees)
	stats.Blocks = blocks.Count()
	stats.Exceptions = exceptions.Count()
	return blocks, exceptions, stats, nil
}

func rulesToDomainRules(values map[string]parsedRule) DomainRules {
	exact := make(map[string]struct{})
	descendants := make(map[string]struct{})
	subtrees := make(map[string]struct{})
	for _, rule := range values {
		switch rule.Scope {
		case scopeSubtree:
			subtrees[rule.Domain] = struct{}{}
		case scopeDescendants:
			descendants[rule.Domain] = struct{}{}
		default:
			exact[rule.Domain] = struct{}{}
		}
	}
	return DomainRules{
		Exact: sortedKeys(exact), Descendants: sortedKeys(descendants), Subtrees: sortedKeys(subtrees),
	}
}

func addSkipStat(stats *ParseStats, reason skipReason) {
	switch reason {
	case skipComment:
		stats.SkippedComments++
	case skipCosmetic:
		stats.SkippedCosmetic++
	case skipContextual:
		stats.SkippedContextual++
	case skipPublicSuffix:
		stats.SkippedPublicSuffix++
	default:
		stats.SkippedMalformed++
	}
}

func ruleKey(rule parsedRule) string {
	kind := "block"
	if rule.Exception {
		kind = "allow"
	} else if rule.Important {
		kind = "important"
	}
	scope := "exact"
	switch rule.Scope {
	case scopeDescendants:
		scope = "descendants"
	case scopeSubtree:
		scope = "subtree"
	}
	return kind + "|" + scope + "|" + rule.Domain
}

func parseBrowserDNSRule(line string) (parsedRule, skipReason) {
	if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") {
		return parsedRule{}, skipComment
	}

	// Extended/cosmetic filters have no DNS equivalent.
	if strings.Contains(line, "##") || strings.Contains(line, "#@#") ||
		strings.Contains(line, "#?#") || strings.Contains(line, "#$#") ||
		strings.Contains(line, "#%#") || strings.Contains(line, "#@?#") {
		return parsedRule{}, skipCosmetic
	}

	exception := false
	if strings.HasPrefix(line, "@@") {
		exception = true
		line = strings.TrimPrefix(line, "@@")
	}

	// A lone valid hostname is accepted with HOSTS semantics: exact name only.
	// URL substrings, regexes and paths are never widened into DNS policy. This
	// deliberately rejects malformed input such as "^^||facebook.com".
	if !strings.HasPrefix(line, "||") {
		if !exception && !strings.ContainsAny(line, " \t/$|@^?*=:#;") {
			if domain, reason := normalizeDomain(line); reason == skipNone {
				return parsedRule{Domain: domain, Scope: scopeExact}, skipNone
			}
		}
		return parsedRule{}, skipContextual
	}
	line = strings.TrimPrefix(line, "||")

	boundary := strings.IndexByte(line, '^')
	if boundary <= 0 {
		return parsedRule{}, skipMalformed
	}
	host := line[:boundary]
	remainder := line[boundary+1:]
	if strings.ContainsAny(host, "/:*?=|@") {
		return parsedRule{}, skipContextual
	}

	domain, reason := normalizeDomain(host)
	if reason != skipNone {
		return parsedRule{}, reason
	}

	badfilter := false
	important := false
	if remainder != "" {
		if !strings.HasPrefix(remainder, "$") {
			return parsedRule{}, skipMalformed
		}
		options := strings.Split(strings.TrimPrefix(remainder, "$"), ",")
		if len(options) == 0 {
			return parsedRule{}, skipMalformed
		}
		for _, raw := range options {
			option := strings.ToLower(strings.TrimSpace(raw))
			switch option {
			case "important":
				if exception {
					return parsedRule{}, skipContextual
				}
				important = true
			case "all", "match-case":
				// These do not narrow hostname scope for the DNS translation.
			case "badfilter":
				badfilter = true
			case "":
				return parsedRule{}, skipMalformed
			default:
				// Resource types, domain=/from=/to=, party constraints, methods,
				// redirects, CSP, removeparam, dnsrewrite and negated options are
				// contextual/browser-specific and are not safe RPZ translations.
				return parsedRule{}, skipContextual
			}
		}
	}

	return parsedRule{
		Domain: domain, Scope: scopeSubtree, Exception: exception,
		Important: important, Badfilter: badfilter,
	}, skipNone
}

func parseHostsRules(line string) ([]parsedRule, skipReason) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "!") {
		return nil, skipComment
	}
	if idx := strings.IndexAny(line, "#;"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || net.ParseIP(fields[0]) == nil {
		return nil, skipMalformed
	}

	rules := make([]parsedRule, 0, len(fields)-1)
	for _, raw := range fields[1:] {
		lower := strings.ToLower(strings.TrimSuffix(raw, "."))
		if lower == "localhost" || lower == "localhost.localdomain" || lower == "broadcasthost" ||
			strings.HasSuffix(lower, ".localhost") {
			continue
		}
		domain, reason := normalizeDomain(raw)
		if reason == skipNone {
			rules = append(rules, parsedRule{Domain: domain, Scope: scopeExact})
		}
	}
	if len(rules) == 0 {
		return nil, skipMalformed
	}
	return rules, skipNone
}

func parsePlainDomainRule(line string) (parsedRule, skipReason) {
	return parsePlainDomainRuleWithDefault(line, scopeExact)
}

// parseWildcardDomainRule is for sources whose contract says each bare domain
// represents the domain and its descendants (for example a domains-wildcard
// feed). An explicit *.domain remains descendants-only; we never add the apex
// merely because the source contains a wildcard owner.
func parseWildcardDomainRule(line string) (parsedRule, skipReason) {
	return parsePlainDomainRuleWithDefault(line, scopeSubtree)
}

func parsePlainDomainRuleWithDefault(line string, defaultScope ruleScope) (parsedRule, skipReason) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "!") {
		return parsedRule{}, skipComment
	}
	if idx := strings.IndexAny(line, "#;"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	fields := strings.Fields(line)
	if len(fields) != 1 {
		return parsedRule{}, skipMalformed
	}
	raw := fields[0]
	scope := defaultScope
	if strings.HasPrefix(raw, "*.") {
		scope = scopeDescendants
		raw = strings.TrimPrefix(raw, "*.")
	}
	domain, reason := normalizeDomain(raw)
	if reason != skipNone {
		return parsedRule{}, reason
	}
	return parsedRule{Domain: domain, Scope: scope}, skipNone
}

var unboundLocalZoneRuleRE = regexp.MustCompile(`(?i)^local-zone:\s*(?:"([^"]+)"|'([^']+)'|([^\s]+))\s+([a-z_]+)\s*$`)

// parseUnboundLocalZoneRule imports only declarative blocking local-zone lines.
// The source is never included verbatim in unbound.conf: doing so would let a
// remote list inject unrelated resolver directives. Each accepted zone is
// normalized into SECENTRAL's RPZ policy and keeps the existing validation,
// precedence, canary and rollback path.
func parseUnboundLocalZoneRule(line string) (parsedRule, skipReason) {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
		return parsedRule{}, skipComment
	}
	if strings.EqualFold(line, "server:") {
		return parsedRule{}, skipComment
	}
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	match := unboundLocalZoneRuleRE.FindStringSubmatch(line)
	if match == nil {
		return parsedRule{}, skipContextual
	}
	rawDomain := match[1]
	if rawDomain == "" {
		rawDomain = match[2]
	}
	if rawDomain == "" {
		rawDomain = match[3]
	}
	action := strings.ToLower(match[4])
	switch action {
	case "always_nxdomain", "always_nodata", "always_refuse", "always_deny", "always_null", "refuse", "deny", "inform_deny":
		// These actions block the entire local zone, including the zone apex and
		// names below it. Represent that explicitly as a subtree policy.
	default:
		return parsedRule{}, skipContextual
	}
	domain, reason := normalizeDomain(rawDomain)
	if reason != skipNone {
		return parsedRule{}, reason
	}
	return parsedRule{Domain: domain, Scope: scopeSubtree}, skipNone
}

// parseRegexDNSRules accepts only a small set of regex forms whose QNAME set
// can be proven equivalent to exact/descendants/subtree DNS policy. Anything
// richer remains unsupported instead of being approximated by a broader
// wildcard. This keeps regex ingestion useful without turning it into a
// per-query regex engine.
func parseRegexDNSRules(line string) ([]parsedRule, skipReason) {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "!") {
		return nil, skipComment
	}
	if fields := strings.Fields(line); len(fields) != 1 {
		return nil, skipMalformed
	}

	// Some feeds labelled regex also contain literal hostnames. Preserving an
	// exact hostname is safe and does not broaden it.
	if domain, reason := normalizeDomain(line); reason == skipNone {
		return []parsedRule{{Domain: domain, Scope: scopeExact}}, skipNone
	}

	if !strings.HasSuffix(line, "$") {
		return nil, skipContextual
	}

	// Common suffix form: (^|\.)example\.com$ means apex OR any descendant.
	if strings.HasPrefix(line, `(^|\.)`) {
		if domain, reason := regexLiteralDomain(strings.TrimSuffix(strings.TrimPrefix(line, `(^|\.)`), "$")); reason == skipNone {
			return []parsedRule{{Domain: domain, Scope: scopeSubtree}}, skipNone
		}
		return nil, skipContextual
	}

	if !strings.HasPrefix(line, "^") {
		return nil, skipContextual
	}
	body := strings.TrimSuffix(strings.TrimPrefix(line, "^"), "$")

	for _, prefix := range []string{`(?:.*\.)?`, `(.*\.)?`} {
		if strings.HasPrefix(body, prefix) {
			domain, reason := regexLiteralDomain(strings.TrimPrefix(body, prefix))
			if reason != skipNone {
				return nil, reason
			}
			return []parsedRule{{Domain: domain, Scope: scopeSubtree}}, skipNone
		}
	}
	for _, prefix := range []string{`.*\.`, `.+\.`} {
		if strings.HasPrefix(body, prefix) {
			domain, reason := regexLiteralDomain(strings.TrimPrefix(body, prefix))
			if reason != skipNone {
				return nil, reason
			}
			return []parsedRule{{Domain: domain, Scope: scopeDescendants}}, skipNone
		}
	}

	// Finite first-label alternation is exactly expandable without changing the
	// matched set: ^(ads|track)\.example\.com$ -> two exact QNAME rules.
	if strings.HasPrefix(body, "(") {
		closeAt := strings.IndexByte(body, ')')
		if closeAt > 1 && strings.HasPrefix(body[closeAt+1:], `\.`) {
			alternatives := strings.Split(body[1:closeAt], "|")
			if len(alternatives) >= 2 && len(alternatives) <= 64 {
				suffix, reason := regexLiteralDomain(strings.TrimPrefix(body[closeAt+1:], `\.`))
				if reason != skipNone {
					return nil, reason
				}
				rules := make([]parsedRule, 0, len(alternatives))
				seen := make(map[string]struct{}, len(alternatives))
				for _, label := range alternatives {
					if !validDNSLabelLiteral(label) {
						return nil, skipContextual
					}
					domain, reason := normalizeDomain(label + "." + suffix)
					if reason != skipNone {
						return nil, reason
					}
					if _, ok := seen[domain]; ok {
						continue
					}
					seen[domain] = struct{}{}
					rules = append(rules, parsedRule{Domain: domain, Scope: scopeExact})
				}
				return rules, skipNone
			}
		}
	}

	if domain, reason := regexLiteralDomain(body); reason == skipNone {
		return []parsedRule{{Domain: domain, Scope: scopeExact}}, skipNone
	}
	return nil, skipContextual
}

func regexLiteralDomain(raw string) (string, skipReason) {
	if raw == "" {
		return "", skipMalformed
	}
	// Only escaped DNS separators and escaped hyphens are reducible here. Any
	// remaining regex metacharacter means the match set is richer than RPZ can
	// represent exactly.
	raw = strings.ReplaceAll(raw, `\.`, ".")
	raw = strings.ReplaceAll(raw, `\-`, "-")
	if strings.ContainsAny(raw, `\\[](){}+*?|^$`) {
		return "", skipContextual
	}
	return normalizeDomain(raw)
}

func validDNSLabelLiteral(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

func normalizeDomain(raw string) (string, skipReason) {
	domain, reason := normalizeDomainSyntax(raw)
	if reason != skipNone {
		return "", reason
	}

	// A block on a registry/public suffix would disable an entire namespace.
	// x/net/publicsuffix includes both ICANN and private suffix boundaries;
	// both are intentionally rejected for block rules.
	suffix, _ := publicsuffix.PublicSuffix(domain)
	if suffix == domain {
		return "", skipPublicSuffix
	}
	return domain, skipNone
}

func normalizeDomainSyntax(raw string) (string, skipReason) {
	raw = strings.TrimSpace(strings.TrimSuffix(raw, "."))
	raw = strings.TrimPrefix(raw, "*.")
	if raw == "" || len(raw) > 253 || strings.ContainsAny(raw, "/:@^$|?*=\\") {
		return "", skipMalformed
	}

	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return "", skipMalformed
	}
	domain := strings.ToLower(strings.TrimSuffix(ascii, "."))
	if net.ParseIP(domain) != nil || domain == "localhost" {
		return "", skipMalformed
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", skipMalformed
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", skipMalformed
			}
		}
	}
	return domain, skipNone
}

func parseCIDRList(r io.Reader) []string {
	cidrs, _, _ := parseCIDRListWithStats(r)
	return cidrs
}

// parseCIDRListWithStats accepts the common IP-feed formats used by Spamhaus,
// FireHOL and abuse.ch, plus DShield's tab-separated range format:
//
//	start-address  end-address  prefix-length  metadata...
//
// DShield ranges are accepted only when the advertised start, end and prefix
// describe the same exact network. This avoids turning arbitrary columns into
// a broader firewall rule.
func parseCIDRListWithStats(r io.Reader) ([]string, ParseStats, error) {
	seen := make(map[string]struct{})
	stats := ParseStats{DetectedFormat: FormatCIDR.String()}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		stats.Lines++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			stats.SkippedComments++
			continue
		}
		if idx := strings.IndexAny(line, ";#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			stats.SkippedComments++
			continue
		}
		if cidr, ok := canonicalIPBlockEntry(line); ok {
			seen[cidr] = struct{}{}
			continue
		}
		if cidr, ok := parseTabularIPRange(line); ok {
			seen[cidr] = struct{}{}
			continue
		}
		stats.SkippedMalformed++
	}
	if err := scanner.Err(); err != nil {
		return nil, stats, fmt.Errorf("scan IP blocklist: %w", err)
	}
	result := sortedKeys(seen)
	stats.Blocks = len(result)
	return result, stats, nil
}

func canonicalIPBlockEntry(raw string) (string, bool) {
	if prefix, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
		prefix = prefix.Masked()
		if prefix.Addr().Is4In6() {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
		}
		return prefix.String(), true
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).String(), true
}

func parseTabularIPRange(line string) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return "", false
	}
	start, startErr := netip.ParseAddr(fields[0])
	end, endErr := netip.ParseAddr(fields[1])
	prefixBits, bitsErr := strconv.Atoi(strings.TrimPrefix(fields[2], "/"))
	if startErr != nil || endErr != nil || bitsErr != nil {
		return "", false
	}
	start = start.Unmap()
	end = end.Unmap()
	if start.BitLen() != end.BitLen() || prefixBits < 0 || prefixBits > start.BitLen() {
		return "", false
	}
	prefix := netip.PrefixFrom(start, prefixBits).Masked()
	if prefix.Addr() != start || !prefix.Contains(end) {
		return "", false
	}
	if next := end.Next(); next.IsValid() && prefix.Contains(next) {
		return "", false
	}
	return prefix.String(), true
}

// IPSanitizeStats reports the safety normalization applied before a downloaded
// IP feed becomes a global input/output/forward policy.
type IPSanitizeStats struct {
	Input            int `json:"input"`
	Accepted         int `json:"accepted"`
	Duplicates       int `json:"duplicates"`
	SkippedProtected int `json:"skipped_protected"`
}

var protectedGlobalBlocklistPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// SanitizeIPBlocklistCIDRs keeps downloaded threat intelligence from
// accidentally blocking loopback, the management LAN, link-local traffic or
// multicast. Operators can still block those networks deliberately with an
// explicit firewall rule, whose scope and direction are visible in the UI.
func SanitizeIPBlocklistCIDRs(cidrs []string) ([]string, IPSanitizeStats, error) {
	stats := IPSanitizeStats{Input: len(cidrs)}
	accepted := make(map[string]struct{}, len(cidrs))
	for _, raw := range cidrs {
		cidr, ok := canonicalIPBlockEntry(raw)
		if !ok {
			return nil, stats, fmt.Errorf("invalid IP blocklist entry %q", raw)
		}
		prefix := netip.MustParsePrefix(cidr)
		if prefix.Bits() == 0 {
			return nil, stats, fmt.Errorf("%s prefix expands to the entire address space and is unsafe", ipFamilyName(prefix.Addr()))
		}
		if overlapsProtectedGlobalPrefix(prefix) {
			stats.SkippedProtected++
			continue
		}
		if _, duplicate := accepted[cidr]; duplicate {
			stats.Duplicates++
			continue
		}
		accepted[cidr] = struct{}{}
	}
	result := sortedKeys(accepted)
	stats.Accepted = len(result)
	return result, stats, nil
}

func overlapsProtectedGlobalPrefix(prefix netip.Prefix) bool {
	for _, protected := range protectedGlobalBlocklistPrefixes {
		if prefix.Addr().BitLen() != protected.Addr().BitLen() {
			continue
		}
		if protected.Contains(prefix.Addr()) || prefix.Contains(protected.Addr()) {
			return true
		}
	}
	return false
}

func ipFamilyName(addr netip.Addr) string {
	if addr.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

func sortedKeys[T any](m map[string]T) []string {
	result := make([]string, 0, len(m))
	for key := range m {
		result = append(result, key)
	}
	sort.Strings(result)
	return result
}

// CompactSubtrees removes entries already covered by a parent entry. It keeps
// generated RPZ zones smaller when multiple feeds contain both a domain and
// its descendants.
func CompactSubtrees(domains []string) []string {
	ordered := append([]string(nil), domains...)
	sort.Slice(ordered, func(i, j int) bool {
		li := strings.Count(ordered[i], ".")
		lj := strings.Count(ordered[j], ".")
		if li == lj {
			return ordered[i] < ordered[j]
		}
		return li < lj
	})
	kept := make(map[string]struct{})
	result := make([]string, 0, len(ordered))
	for _, domain := range ordered {
		if CoveredBySubtree(domain, kept) {
			continue
		}
		kept[domain] = struct{}{}
		result = append(result, domain)
	}
	sort.Strings(result)
	return result
}

// CompactRPZPolicy removes records that are already covered by broader
// records with identical semantics. Besides reducing Unbound startup and
// reload time, this keeps large aggregate feeds such as HaGeZi and OISD from
// producing millions of redundant RPZ owner names.
func CompactRPZPolicy(policy RPZPolicy) RPZPolicy {
	policy.BlockExact, policy.BlockDescendants, policy.BlockSubtrees = compactDomainScopes(
		policy.BlockExact, policy.BlockDescendants, policy.BlockSubtrees, false,
	)
	policy.PassthruExact, policy.PassthruDescendants, policy.PassthruSubtrees = compactDomainScopes(
		policy.PassthruExact, policy.PassthruDescendants, policy.PassthruSubtrees, true,
	)
	return policy
}

func compactDomainScopes(exact, descendants, subtrees []string, passthru bool) ([]string, []string, []string) {
	normalize := uniqueValidBlockDomains
	if passthru {
		normalize = uniqueValidPassthruDomains
	}

	exactSet := sliceSet(normalize(exact))
	descendantSet := sliceSet(normalize(descendants))
	subtreeSet := sliceSet(normalize(subtrees))

	// EXACT(root) + DESCENDANTS(root) is exactly SUBTREE(root). This is a safe
	// canonicalization because it does not add any QNAME that was not already
	// covered by the two source policies.
	for domain := range exactSet {
		if _, ok := descendantSet[domain]; ok {
			subtreeSet[domain] = struct{}{}
			delete(exactSet, domain)
			delete(descendantSet, domain)
		}
	}

	finalSubtrees := CompactSubtrees(sortedKeys(subtreeSet))
	subtreeRoots := sliceSet(finalSubtrees)

	filteredDescendants := make([]string, 0, len(descendantSet))
	for domain := range descendantSet {
		if CoveredBySubtree(domain, subtreeRoots) {
			continue
		}
		filteredDescendants = append(filteredDescendants, domain)
	}
	finalDescendants := CompactSubtrees(filteredDescendants)
	descendantRoots := sliceSet(finalDescendants)

	finalExact := make([]string, 0, len(exactSet))
	for domain := range exactSet {
		if CoveredBySubtree(domain, subtreeRoots) || CoveredByDescendants(domain, descendantRoots) {
			continue
		}
		finalExact = append(finalExact, domain)
	}
	sort.Strings(finalExact)
	return finalExact, finalDescendants, finalSubtrees
}

func filterUncovered(domains []string, roots map[string]struct{}) []string {
	result := make([]string, 0, len(domains))
	for _, domain := range domains {
		if CoveredBySubtree(domain, roots) {
			continue
		}
		result = append(result, domain)
	}
	return result
}

// BlockDomainCount is the number of distinct exact/descendants/subtree policy
// roots after compaction. It intentionally counts policy roots, not emitted DNS
// records: a subtree root emits both the apex and wildcard RPZ records.
func (p RPZPolicy) BlockDomainCount() int {
	return len(p.BlockExact) + len(p.BlockDescendants) + len(p.BlockSubtrees)
}

// RecordCount returns the actual number of RPZ policy records emitted by the
// writer (SOA and NS records are not included).
func (p RPZPolicy) RecordCount() int {
	return len(p.BlockExact) +
		len(p.BlockDescendants) +
		2*len(p.BlockSubtrees) +
		len(p.PassthruExact) +
		2*len(p.PassthruSubtrees) +
		len(p.PassthruDescendants)
}

// CoveredBySubtree reports whether domain is equal to, or a descendant of, an
// entry in roots.
func CoveredBySubtree(domain string, roots map[string]struct{}) bool {
	candidate := domain
	for {
		if _, ok := roots[candidate]; ok {
			return true
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			return false
		}
		candidate = candidate[dot+1:]
	}
}

// CoveredByDescendants reports whether domain is a strict descendant of a root.
// The root itself is deliberately excluded: *.facebook.com must never be
// treated as a block for facebook.com.
func CoveredByDescendants(domain string, roots map[string]struct{}) bool {
	candidate := domain
	for {
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			return false
		}
		candidate = candidate[dot+1:]
		if _, ok := roots[candidate]; ok {
			return true
		}
	}
}

// NormalizeDomain exposes the same strict normalization used by list parsers
// for manual overrides and policy merging.
func NormalizeDomain(raw string) (string, error) {
	domain, reason := normalizeDomain(raw)
	if reason != skipNone {
		return "", fmt.Errorf("invalid or unsafe block domain %q", raw)
	}
	return domain, nil
}

// NormalizeDomainForPassthru validates a name used only for an allow/PASSTHRU
// policy. Public suffix boundaries are allowed here because protecting a
// namespace such as github.io is safe, while blocking it would not be.
func NormalizeDomainForPassthru(raw string) (string, error) {
	domain, reason := normalizeDomainSyntax(raw)
	if reason != skipNone {
		return "", fmt.Errorf("invalid passthru domain %q", raw)
	}
	return domain, nil
}

// DNSPolicyInput contains normalized policy fragments from all enabled sources.
// Native blocks are authoritative DNS/hosts feeds. Browser blocks/exceptions
// come from uBlock/AdGuard syntax and retain exact/descendants/subtree scope.
type DNSPolicyInput struct {
	NativeBlocks      DomainRules
	BrowserBlocks     DomainRules
	BrowserImportant  DomainRules
	BrowserExceptions DomainRules
	NativeExceptions  DomainRules // native RPZ PASSTHRU, lower priority than hard feeds
	ManualWhitelist   []string    // subtree PASSTHRU; administrator wins
	ManualBlacklist   []string    // subtree block
	ProtectedExact    []string
	ProtectedSubtrees []string
}

// MergeDNSPolicy applies deterministic precedence without broadening source
// semantics. In order of authority: administrator whitelist and protected
// canaries, native/manual hard blocks, browser $important blocks, ordinary
// browser blocks, then browser exceptions. All three QNAME scopes (exact,
// descendants-only and subtree) remain distinct through the merge.
func MergeDNSPolicy(input DNSPolicyInput) RPZPolicy {
	nativeExact := sliceSet(input.NativeBlocks.Exact)
	nativeDescendants := sliceSet(input.NativeBlocks.Descendants)
	nativeSubtrees := sliceSet(input.NativeBlocks.Subtrees)
	hardExact := cloneSet(nativeExact)
	hardDescendants := cloneSet(nativeDescendants)
	hardSubtrees := cloneSet(nativeSubtrees)
	for _, domain := range input.ManualBlacklist {
		hardSubtrees[domain] = struct{}{}
	}

	browserExact := sliceSet(input.BrowserBlocks.Exact)
	browserDescendants := sliceSet(input.BrowserBlocks.Descendants)
	browserSubtrees := sliceSet(input.BrowserBlocks.Subtrees)
	importantExact := sliceSet(input.BrowserImportant.Exact)
	importantDescendants := sliceSet(input.BrowserImportant.Descendants)
	importantSubtrees := sliceSet(input.BrowserImportant.Subtrees)
	exceptionExact := sliceSet(input.BrowserExceptions.Exact)
	exceptionDescendants := sliceSet(input.BrowserExceptions.Descendants)
	exceptionSubtrees := sliceSet(input.BrowserExceptions.Subtrees)
	for _, domain := range input.NativeExceptions.Exact {
		exceptionExact[domain] = struct{}{}
	}
	for _, domain := range input.NativeExceptions.Descendants {
		exceptionDescendants[domain] = struct{}{}
	}
	for _, domain := range input.NativeExceptions.Subtrees {
		exceptionSubtrees[domain] = struct{}{}
	}
	manualWhitelist := sliceSet(input.ManualWhitelist)
	protectedExact := sliceSet(input.ProtectedExact)
	protectedSubtrees := sliceSet(input.ProtectedSubtrees)

	blockExact := make(map[string]struct{})
	blockDescendants := make(map[string]struct{})
	blockSubtrees := make(map[string]struct{})
	passthruExact := cloneSet(protectedExact)
	passthruSubtrees := cloneSet(protectedSubtrees)
	passthruDescendants := make(map[string]struct{})
	for domain := range manualWhitelist {
		passthruSubtrees[domain] = struct{}{}
	}

	isProtectedExactName := func(domain string) bool {
		if _, ok := protectedExact[domain]; ok {
			return true
		}
		return CoveredBySubtree(domain, protectedSubtrees)
	}
	isManuallyAllowed := func(domain string) bool {
		return CoveredBySubtree(domain, manualWhitelist)
	}
	addExact := func(domain string) {
		if isProtectedExactName(domain) || isManuallyAllowed(domain) {
			return
		}
		blockExact[domain] = struct{}{}
	}
	addDescendants := func(domain string) {
		// A protected apex alone does not protect its descendants. This is what
		// lets *.facebook.com remain distinct from the apex while public-suffix safety still applies.
		if CoveredBySubtree(domain, protectedSubtrees) || isManuallyAllowed(domain) {
			return
		}
		blockDescendants[domain] = struct{}{}
	}
	addSubtree := func(domain string) {
		_, protectedApex := protectedExact[domain]
		if CoveredBySubtree(domain, protectedSubtrees) || isManuallyAllowed(domain) {
			return
		}
		if protectedApex {
			// An exact protected name is an apex-only exception. Preserve the
			// source block below it instead of discarding the whole subtree.
			blockDescendants[domain] = struct{}{}
			delete(blockExact, domain)
			delete(blockSubtrees, domain)
			return
		}
		blockSubtrees[domain] = struct{}{}
		delete(blockExact, domain)
		delete(blockDescendants, domain)
	}

	for domain := range hardExact {
		addExact(domain)
	}
	for domain := range hardDescendants {
		addDescendants(domain)
	}
	for domain := range hardSubtrees {
		addSubtree(domain)
	}
	// uBO $important blocks ignore browser exceptions, but administrator and
	// protected-canary PASSTHRU policies still win.
	for domain := range importantExact {
		addExact(domain)
	}
	for domain := range importantDescendants {
		addDescendants(domain)
	}
	for domain := range importantSubtrees {
		addSubtree(domain)
	}

	for domain := range browserExact {
		if _, allowed := exceptionExact[domain]; allowed ||
			CoveredByDescendants(domain, exceptionDescendants) ||
			CoveredBySubtree(domain, exceptionSubtrees) {
			continue
		}
		addExact(domain)
	}
	for domain := range browserDescendants {
		// A descendants exception at the same root (or an ancestor) cancels the
		// descendants-only rule. An exact exception cannot do so.
		if CoveredBySubtree(domain, exceptionDescendants) ||
			CoveredBySubtree(domain, exceptionSubtrees) {
			continue
		}
		addDescendants(domain)
	}
	for domain := range browserSubtrees {
		// Preserve the exact exception scope instead of emitting conflicting
		// CNAME actions for the same RPZ owner. An apex-only exception turns a
		// same-root subtree block into descendants-only; a descendants-only
		// exception turns it into an exact apex block. Together they cancel it.
		_, exactAtRoot := exceptionExact[domain]
		_, descendantsAtRoot := exceptionDescendants[domain]
		if CoveredBySubtree(domain, exceptionSubtrees) || CoveredByDescendants(domain, exceptionDescendants) {
			continue
		}
		switch {
		case exactAtRoot && descendantsAtRoot:
			continue
		case exactAtRoot:
			addDescendants(domain)
		case descendantsAtRoot:
			addExact(domain)
		default:
			addSubtree(domain)
		}
	}

	authoritativeExact := cloneSet(hardExact)
	for domain := range importantExact {
		authoritativeExact[domain] = struct{}{}
	}
	authoritativeDescendants := cloneSet(hardDescendants)
	for domain := range importantDescendants {
		authoritativeDescendants[domain] = struct{}{}
	}
	authoritativeSubtrees := cloneSet(hardSubtrees)
	for domain := range importantSubtrees {
		authoritativeSubtrees[domain] = struct{}{}
	}

	for domain := range exceptionExact {
		if _, hard := authoritativeExact[domain]; hard ||
			CoveredByDescendants(domain, authoritativeDescendants) ||
			CoveredBySubtree(domain, authoritativeSubtrees) {
			continue
		}
		passthruExact[domain] = struct{}{}
	}
	for domain := range exceptionDescendants {
		if CoveredBySubtree(domain, authoritativeDescendants) ||
			CoveredBySubtree(domain, authoritativeSubtrees) {
			continue
		}
		passthruDescendants[domain] = struct{}{}
	}
	for domain := range exceptionSubtrees {
		if CoveredBySubtree(domain, authoritativeSubtrees) || CoveredByDescendants(domain, authoritativeDescendants) {
			continue
		}
		_, hardAtApex := authoritativeExact[domain]
		_, hardBelowApex := authoritativeDescendants[domain]
		switch {
		case hardAtApex && hardBelowApex:
			// The hard policy already covers the complete subtree.
			continue
		case hardAtApex:
			// Preserve the authoritative exact block while allowing descendants.
			passthruDescendants[domain] = struct{}{}
		case hardBelowApex:
			// Preserve the authoritative descendants block while allowing only the apex.
			passthruExact[domain] = struct{}{}
		default:
			passthruSubtrees[domain] = struct{}{}
		}
	}

	return CompactRPZPolicy(RPZPolicy{
		BlockExact:          sortedKeys(blockExact),
		BlockDescendants:    sortedKeys(blockDescendants),
		BlockSubtrees:       sortedKeys(blockSubtrees),
		PassthruExact:       sortedKeys(passthruExact),
		PassthruSubtrees:    sortedKeys(passthruSubtrees),
		PassthruDescendants: sortedKeys(passthruDescendants),
	})
}

func sliceSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}

func cloneSet(source map[string]struct{}) map[string]struct{} {
	result := make(map[string]struct{}, len(source))
	for value := range source {
		result[value] = struct{}{}
	}
	return result
}

// ── RPZ writer ────────────────────────────────────────────────

// WriteUnboundRPZ installs a complete standards-based RPZ zone file. A block
// emits exact and wildcard QNAME triggers with the NXDOMAIN action (CNAME .).
// PASSTHRU records create explicit holes for safe exceptions and whitelists.
var (
	lookupUnboundGroup = user.LookupGroup
	chownRPZFile       = os.Chown
)

func applyUnboundOwnership(path string) error {
	group, err := lookupUnboundGroup("unbound")
	if err != nil {
		return nil
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return nil
	}
	if err := chownRPZFile(path, 0, gid); err != nil {
		return fmt.Errorf("chown RPZ: %w", err)
	}
	return nil
}

func WriteUnboundRPZ(policy RPZPolicy, path string) (*RPZTransaction, error) {
	zoneName, reason := normalizeZoneName(policy.ZoneName)
	if reason != skipNone {
		return nil, fmt.Errorf("invalid RPZ zone name %q", policy.ZoneName)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, fmt.Errorf("create RPZ directory: %w", err)
	}

	policy = CompactRPZPolicy(policy)
	blockExact := policy.BlockExact
	blockDescendants := policy.BlockDescendants
	blockSubtrees := policy.BlockSubtrees
	passthruExact := policy.PassthruExact
	passthruSubtrees := policy.PassthruSubtrees
	passthruDescendants := policy.PassthruDescendants

	f, err := os.CreateTemp(filepath.Dir(path), ".secentral-rpz-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temporary RPZ: %w", err)
	}
	tmpPath := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}

	w := bufio.NewWriterSize(f, 1<<20)
	now := time.Now().UTC()
	serial := nextRPZSerial(path, now)
	fmt.Fprintf(w, "; SECENTRAL managed RPZ — generated %s\n", now.Format(time.RFC3339))
	fmt.Fprintf(w, "; block_exact=%d block_descendants=%d block_subtrees=%d passthru_exact=%d passthru_subtrees=%d passthru_descendants=%d\n",
		len(blockExact), len(blockDescendants), len(blockSubtrees), len(passthruExact), len(passthruSubtrees), len(passthruDescendants))
	fmt.Fprintln(w, "$TTL 60")
	fmt.Fprintf(w, "$ORIGIN %s.\n", zoneName)
	fmt.Fprintln(w, "@ IN SOA localhost. root.localhost. (")
	fmt.Fprintf(w, "    %d ; serial\n", serial)
	fmt.Fprintln(w, "    3600 ; refresh")
	fmt.Fprintln(w, "    600 ; retry")
	fmt.Fprintln(w, "    86400 ; expire")
	fmt.Fprintln(w, "    60 ; minimum")
	fmt.Fprintln(w, ")")
	fmt.Fprintln(w, "@ IN NS localhost.")
	fmt.Fprintln(w)

	for _, domain := range blockExact {
		fmt.Fprintf(w, "%s CNAME .\n", domain)
	}
	for _, domain := range blockDescendants {
		fmt.Fprintf(w, "*.%s CNAME .\n", domain)
	}
	for _, domain := range blockSubtrees {
		fmt.Fprintf(w, "%s CNAME .\n", domain)
		fmt.Fprintf(w, "*.%s CNAME .\n", domain)
	}
	for _, domain := range passthruExact {
		fmt.Fprintf(w, "%s CNAME rpz-passthru.\n", domain)
	}
	for _, domain := range passthruSubtrees {
		fmt.Fprintf(w, "%s CNAME rpz-passthru.\n", domain)
		fmt.Fprintf(w, "*.%s CNAME rpz-passthru.\n", domain)
	}
	for _, domain := range passthruDescendants {
		fmt.Fprintf(w, "*.%s CNAME rpz-passthru.\n", domain)
	}

	if err := w.Flush(); err != nil {
		cleanup()
		return nil, fmt.Errorf("flush RPZ: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return nil, fmt.Errorf("sync RPZ: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("close RPZ: %w", err)
	}
	if err := os.Chmod(tmpPath, 0640); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("chmod RPZ: %w", err)
	}
	if err := applyUnboundOwnership(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}

	tx := &RPZTransaction{Path: path, BackupPath: path + ".previous"}
	if _, statErr := os.Stat(path); statErr == nil {
		tx.HadOld = true
		_ = os.Remove(tx.BackupPath)
		if linkErr := os.Link(path, tx.BackupPath); linkErr != nil {
			if copyErr := copyFile(path, tx.BackupPath, 0640); copyErr != nil {
				_ = os.Remove(tmpPath)
				return nil, fmt.Errorf("backup previous RPZ: %w", copyErr)
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("stat previous RPZ: %w", statErr)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("install RPZ: %w", err)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("sync RPZ directory: %w", err)
	}
	return tx, nil
}

// nextRPZSerial is monotonic even when two updates happen in the same second
// or the system clock moves backwards. Unbound uses the SOA serial to detect
// zone changes, so repeating a serial can leave an otherwise valid update
// unapplied.
func nextRPZSerial(path string, now time.Time) uint32 {
	candidate := uint32(now.Unix())
	previous, ok := readManagedRPZSerial(path)
	if !ok || previous < candidate {
		return candidate
	}
	if previous == ^uint32(0) {
		// This can only occur after the 32-bit serial space has been exhausted.
		// Falling back to the current epoch value is preferable to overflowing
		// silently to zero.
		return candidate
	}
	return previous + 1
}

func readManagedRPZSerial(path string) (uint32, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()

	scanner := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.Contains(line, "; serial") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return 0, false
		}
		value, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return 0, false
		}
		return uint32(value), true
	}
	return 0, false
}

func normalizeZoneName(raw string) (string, skipReason) {
	raw = strings.TrimSpace(strings.TrimSuffix(raw, "."))
	if raw == "" || !strings.Contains(raw, ".") {
		return "", skipMalformed
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return "", skipMalformed
	}
	return strings.ToLower(ascii), skipNone
}

func uniqueValidBlockDomains(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		if domain, reason := normalizeDomain(raw); reason == skipNone {
			seen[domain] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

func uniqueValidPassthruDomains(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		if domain, reason := normalizeDomainSyntax(raw); reason == skipNone {
			seen[domain] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func copyFile(source, destination string, mode os.FileMode) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// WriteIPBlocklistSnapshot persists the canonical CIDR policy used to rebuild
// the runtime nftables interval set after reboot. The snapshot is data, not an
// executable nftables fragment, and therefore belongs under /var/lib.
func WriteIPBlocklistSnapshot(cidrs []string, path string) error {
	normalized := parseCIDRList(strings.NewReader(strings.Join(cidrs, "\n")))
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".secentral-ip-policy-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	for _, cidr := range normalized {
		if _, err := fmt.Fprintln(f, cidr); err != nil {
			cleanup()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, 0640); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func ReadIPBlocklistSnapshot(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	return parseCIDRList(f), nil
}
