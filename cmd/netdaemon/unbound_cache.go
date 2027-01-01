// Unbound cache and statistics parsing used by DNS correlation.
package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/unboundconfig"
)

type dnsCacheRecord struct {
	Name string `json:"name"`
	TTL  int    `json:"ttl"`
	Type string `json:"type"`
	Data string `json:"data"`
}

const maxDNSCacheRecords = 50000

type dnsCacheSnapshot struct {
	GeneratedAt time.Time        `json:"generated_at"`
	Records     []dnsCacheRecord `json:"records"`
	Truncated   bool             `json:"truncated"`
}

func emptyDNSCacheSnapshot(generatedAt time.Time) *dnsCacheSnapshot {
	return &dnsCacheSnapshot{
		GeneratedAt: generatedAt.UTC(),
		Records:     make([]dnsCacheRecord, 0),
	}
}

// collectDNSCache executes the privileged Unbound control command inside the
// net-daemon and returns only structured cache records to the Manager.
func collectDNSCache(ctx context.Context) (*dnsCacheSnapshot, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	raw, err := exec.CommandContext(cmdCtx, "unbound-control", "dump_cache").Output()
	if err != nil {
		return nil, fmt.Errorf("unbound cache unavailable: %w", err)
	}

	return parseDNSCache(bytes.NewReader(raw), time.Now().UTC())
}

func parseDNSCache(reader io.Reader, generatedAt time.Time) (*dnsCacheSnapshot, error) {
	snapshot := emptyDNSCacheSnapshot(generatedAt)
	snapshot.Records = make([]dnsCacheRecord, 0, 256)

	scanner := bufio.NewScanner(reader)
	// Cache lines are normally small, but allow long CNAME/RR data safely.
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "msg") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 5 || fields[2] != "IN" {
			continue
		}

		rtype := strings.ToUpper(fields[3])
		if rtype != "A" && rtype != "AAAA" && rtype != "CNAME" {
			continue
		}

		ttl, err := strconv.Atoi(fields[1])
		if err != nil || ttl < 0 {
			ttl = 0
		}

		name := strings.ToLower(strings.TrimSuffix(fields[0], "."))
		data := strings.TrimSuffix(fields[4], ".")
		if name == "" || data == "" {
			continue
		}
		if (rtype == "A" || rtype == "AAAA") && net.ParseIP(data) == nil {
			continue
		}

		snapshot.Records = append(snapshot.Records, dnsCacheRecord{
			Name: name,
			TTL:  ttl,
			Type: rtype,
			Data: data,
		})
		if len(snapshot.Records) >= maxDNSCacheRecords {
			snapshot.Truncated = true
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read unbound cache: %w", err)
	}

	return snapshot, nil
}

func emptyDNSStats() map[string]any {
	return map[string]any{
		"available":          false,
		"queries_total":      0,
		"cache_hits":         0,
		"cache_misses":       0,
		"recursive":          0,
		"nxdomain":           0,
		"category_cache":     0,
		"category_recursive": 0,
		"category_blocked":   0,
		"category_nxdomain":  0,
		"hit_rate_pct":       0.0,
		"blocked":            0,
		"allowed":            0,
	}
}

// collectDNSStats runs `unbound-control stats` and returns a parsed summary.
// Returns zeroed stats (not an error) when Unbound is inactive.
func collectDNSStats(ctx context.Context) (map[string]any, error) {
	out := emptyDNSStats()

	cmdCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	raw, err := exec.CommandContext(cmdCtx, "unbound-control", "stats_noreset").Output()
	if err != nil {
		// Unbound not running — return zeros, not an error
		slog.Debug("unbound-control stats unavailable", "err", err)
		return out, nil
	}
	return parseDNSStats(raw)
}

func parseDNSStats(raw []byte) (map[string]any, error) {
	out := emptyDNSStats()
	out["available"] = true
	vals := make(map[string]float64)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		if err != nil {
			continue
		}
		vals[strings.TrimSpace(parts[0])] = v
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read unbound statistics: %w", err)
	}

	total := int(vals["total.num.queries"])
	hits := int(vals["total.num.cachehits"])
	misses := int(vals["total.num.cachemisses"])
	recursive := int(unboundCounter(vals, "num.recursivereplies"))
	if recursive == 0 && misses > 0 {
		recursive = misses
	}
	nxdomain := int(unboundCounter(vals, "num.answer.rcode.NXDOMAIN"))
	rpzNXDomain := int(unboundCounter(vals, "num.rpz.action.nxdomain"))
	blocked := rpzNXDomain +
		int(unboundCounter(vals, "num.rpz.action.nodata")) +
		int(unboundCounter(vals, "num.rpz.action.drop"))
	allowed := max(0, total-blocked)

	// The raw Unbound counters overlap: recursive replies can be NXDOMAIN and
	// RPZ NXDOMAIN contributes to both the blocked and NXDOMAIN totals. Export a
	// second, mutually exclusive view for the dashboard donut while preserving
	// the original counters for diagnostics and compatibility.
	categoryBlocked := min(total, max(0, blocked))
	remaining := max(0, total-categoryBlocked)
	categoryNXDomain := min(remaining, max(0, nxdomain-rpzNXDomain))
	remaining -= categoryNXDomain
	categoryCache := min(remaining, max(0, hits))
	remaining -= categoryCache
	categoryRecursive := remaining

	var hitRate float64
	if total > 0 {
		hitRate = float64(hits) / float64(total) * 100
	}

	out["queries_total"] = total
	out["cache_hits"] = hits
	out["cache_misses"] = misses
	out["recursive"] = recursive
	out["nxdomain"] = nxdomain
	out["category_cache"] = categoryCache
	out["category_recursive"] = categoryRecursive
	out["category_blocked"] = categoryBlocked
	out["category_nxdomain"] = categoryNXDomain
	out["hit_rate_pct"] = math.Round(hitRate*10) / 10
	out["blocked"] = blocked
	out["allowed"] = allowed
	return out, nil
}

func unboundCounter(vals map[string]float64, key string) float64 {
	if value, ok := vals[key]; ok {
		return value
	}
	if value, ok := vals["total."+key]; ok {
		return value
	}

	var total float64
	suffix := "." + key
	for metric, value := range vals {
		if strings.HasPrefix(metric, "thread") &&
			strings.HasSuffix(metric, suffix) {
			total += value
		}
	}
	return total
}

func renderUnboundForwardConfig(config map[string]string) ([]byte, error) {
	profile := config["dns_upstream_profile"]
	custom := config["dns_upstream_custom"]
	content, err := unboundconfig.RenderForward(profile, custom)
	if err != nil {
		return nil, err
	}
	return content, nil
}

func copySecretFile(src, dst string, perm os.FileMode, gid int) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	_ = os.Chown(tmp, 0, gid)
	_ = os.Chmod(tmp, perm)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install %s: %w", dst, err)
	}
	return nil
}

func ensureUnboundTLSCertificates(ctx context.Context) error {
	tlsDir := "/etc/unbound/tls"
	if err := os.MkdirAll(tlsDir, 0750); err != nil {
		return fmt.Errorf("create unbound tls directory: %w", err)
	}
	gid, err := unboundGroupGID()
	if err != nil {
		return err
	}
	_ = os.Chown(tlsDir, 0, gid)
	_ = os.Chmod(tlsDir, 0750)

	certSrc := getenv("SECENTRAL_TLS_CERT", "/etc/secentral/tls/server.crt")
	keySrc := getenv("SECENTRAL_TLS_KEY", "/etc/secentral/tls/server.key")

	certDst := filepath.Join(tlsDir, "secentral-dot.crt")
	keyDst := filepath.Join(tlsDir, "secentral-dot.key")

	if err := copySecretFile(certSrc, certDst, 0640, gid); err != nil {
		return err
	}
	if err := copySecretFile(keySrc, keyDst, 0640, gid); err != nil {
		return err
	}
	return nil
}

func renderUnboundFeaturesConfig(ctx context.Context, config map[string]string) ([]byte, error) {
	dotLAN := config["dot_lan_enabled"] == "true"
	var certPath, keyPath string
	if dotLAN {
		if err := ensureUnboundTLSCertificates(ctx); err != nil {
			return nil, fmt.Errorf("prepare Unbound TLS certificates for DoT LAN: %w", err)
		}
		certPath = "/etc/unbound/tls/secentral-dot.crt"
		keyPath = "/etc/unbound/tls/secentral-dot.key"
	}

	minTTL, _ := strconv.Atoi(config["cache_min_ttl"])
	maxTTL, _ := strconv.Atoi(config["cache_max_ttl"])

	cfg := unboundconfig.FeaturesConfig{
		DNSSECEnabled:    config["dnssec_enabled"] == "true",
		DoTLANEnabled:    dotLAN,
		TLSCertPath:      certPath,
		TLSKeyPath:       keyPath,
		QNAMEProtections: config["qname_protections"] != "false",
		PrefetchEnabled:  config["prefetch_enabled"] != "false",
		ServeExpired:     config["serve_expired"] == "true",
		CacheMinTTL:      minTTL,
		CacheMaxTTL:      maxTTL,
		HideIdentity:     config["hide_identity"] != "false",
		LocalDomain:      config["local_domain"],
		DomainForward:    config["domain_forward"],
		UpstreamProfile:  config["dns_upstream_profile"],
		UpstreamCustom:   config["dns_upstream_custom"],
	}

	return unboundconfig.RenderFeatures(cfg), nil
}

func installUnboundFeaturesConfig(content []byte) error {
	dir := "/etc/unbound/unbound.conf.d"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create Unbound include directory: %w", err)
	}

	f, err := os.CreateTemp(dir, "secentral-feat-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary features config: %w", err)
	}
	tmpPath := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := f.Write(content); err != nil {
		cleanup()
		return fmt.Errorf("write features config: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync features config: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close features config: %w", err)
	}
	if err := os.Chmod(tmpPath, 0640); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod features config: %w", err)
	}
	gid, err := unboundGroupGID()
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chown(tmpPath, 0, gid); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chown features config: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, "secentral-features.conf")); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install features config: %w", err)
	}
	return nil
}

func installUnboundForwardConfig(content []byte) error {
	dir := "/etc/unbound/unbound.conf.d"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create Unbound include directory: %w", err)
	}

	f, err := os.CreateTemp(dir, "secentral-fwd-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary forward config: %w", err)
	}
	tmpPath := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := f.Write(content); err != nil {
		cleanup()
		return fmt.Errorf("write forward config: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync forward config: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close forward config: %w", err)
	}
	if err := os.Chmod(tmpPath, 0640); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod forward config: %w", err)
	}
	gid, err := unboundGroupGID()
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chown(tmpPath, 0, gid); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chown forward config: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, "secentral-forward.conf")); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install forward config: %w", err)
	}
	return nil
}

// ensureUnboundManagedFiles recreates the managed RPZ zone if an operator or
// package cleanup removed it. The static Unbound rpz: clause always points to
// this path, so the file must remain a syntactically valid DNS zone even when
// no blocklists are active.
