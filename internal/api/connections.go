package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/dnsobserver"
	"github.com/secentral/secentral/internal/ipc"
	"github.com/secentral/secentral/internal/model"
)

// ConnectionView is the normalized live-flow model returned by the API.
// The original and reply conntrack tuples are preserved for diagnostics, while
// ClientIP and RemoteIP provide a mode-aware view for the dashboard.
type ConnectionView struct {
	ID        string `json:"id"`
	Mode      string `json:"mode"`
	Direction string `json:"direction"`
	Protocol  string `json:"protocol"`

	Src     string `json:"src"`
	Dst     string `json:"dst"`
	SrcPort string `json:"src_port"`
	DstPort string `json:"dst_port"`

	ReplySrc     string `json:"reply_src,omitempty"`
	ReplyDst     string `json:"reply_dst,omitempty"`
	ReplySrcPort string `json:"reply_src_port,omitempty"`
	ReplyDstPort string `json:"reply_dst_port,omitempty"`

	ClientIP    string `json:"client_ip,omitempty"`
	ClientPort  string `json:"client_port,omitempty"`
	RemoteIP    string `json:"remote_ip,omitempty"`
	RemotePort  string `json:"remote_port,omitempty"`
	ServicePort string `json:"service_port,omitempty"`

	State string `json:"state,omitempty"`
	TTL   int    `json:"ttl"`

	BytesUp   int64   `json:"bytes_up"`
	BytesDn   int64   `json:"bytes_dn"`
	PacketsUp uint64  `json:"packets_up"`
	PacketsDn uint64  `json:"packets_dn"`
	RateUpBps float64 `json:"rate_up_bps"`
	RateDnBps float64 `json:"rate_dn_bps"`

	NAT     bool `json:"nat"`
	DNSFlow bool `json:"dns_flow"`

	Domain        string     `json:"domain,omitempty"`
	DstHost       string     `json:"dst_host,omitempty"` // compatibility with existing UI/history
	DNSAliases    []string   `json:"dns_aliases,omitempty"`
	DNSQueryType  string     `json:"dns_query_type,omitempty"`
	DNSSource     string     `json:"dns_source,omitempty"`
	DNSConfidence string     `json:"dns_confidence,omitempty"`
	DNSObservedAt *time.Time `json:"dns_observed_at,omitempty"`

	RemoteHost           string     `json:"remote_host,omitempty"`
	RemoteHostSource     string     `json:"remote_host_source,omitempty"`
	RemoteHostConfidence string     `json:"remote_host_confidence,omitempty"`
	RemoteHostObservedAt *time.Time `json:"remote_host_observed_at,omitempty"`
	Service              string     `json:"service,omitempty"`

	PolicyStatus string `json:"policy_status,omitempty"`
	PolicySource string `json:"policy_source,omitempty"`
	PolicyName   string `json:"policy_name,omitempty"`
	PolicyAction string `json:"policy_action,omitempty"`

	ProcessPID  int    `json:"process_pid,omitempty"`
	ProcessUID  int    `json:"process_uid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	ProcessUser string `json:"process_user,omitempty"`
	LocalHost   string `json:"local_host,omitempty"`

	ObservedAt      time.Time `json:"observed_at"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	DurationSeconds int64     `json:"duration_seconds"`
}

type ConnectionStats struct {
	Total          int `json:"total"`
	TCP            int `json:"tcp"`
	TCPEstablished int `json:"tcp_established"`
	UDP            int `json:"udp"`
	Other          int `json:"other"`
	Inbound        int `json:"inbound"`
	Outbound       int `json:"outbound"`
	WithDomain     int `json:"with_domain"`
	DNSFlows       int `json:"dns_flows"`
	Blocked        int `json:"blocked"`
}

type DNSCorrelationInfo struct {
	Method                 string `json:"method"`
	ClientSpecific         bool   `json:"client_specific"`
	Fallback               string `json:"fallback"`
	AccuracyNote           string `json:"accuracy_note"`
	DnstapEnabled          bool   `json:"dnstap_enabled"`
	DnstapRunning          bool   `json:"dnstap_running"`
	DnstapStreams          int    `json:"dnstap_streams"`
	DnstapEntries          int    `json:"dnstap_entries"`
	DnstapLastEvent        string `json:"dnstap_last_event,omitempty"`
	DnstapLastError        string `json:"dnstap_last_error,omitempty"`
	UnboundEntries         int    `json:"unbound_entries"`
	LastUnboundRefreshTime string `json:"last_unbound_refresh,omitempty"`
	LastUnboundAttemptTime string `json:"last_unbound_attempt,omitempty"`
	UnboundLastError       string `json:"unbound_last_error,omitempty"`
	AntiBypassConfigured   bool   `json:"anti_bypass_configured"`
	AntiBypassReady        bool   `json:"anti_bypass_ready"`
	AntiBypassError        string `json:"anti_bypass_error,omitempty"`
}

type ConnectionSnapshot struct {
	Mode                  string                      `json:"mode"`
	HostInterface         string                      `json:"host_interface,omitempty"`
	WANInterface          string                      `json:"wan_interface,omitempty"`
	LANInterface          string                      `json:"lan_interface,omitempty"`
	LANInterfaces         []string                    `json:"lan_interfaces,omitempty"`
	LANPrefixes           []string                    `json:"lan_prefixes,omitempty"`
	ClassificationReady   bool                        `json:"classification_ready"`
	ClassificationWarning string                      `json:"classification_warning,omitempty"`
	DNSAntiBypassReady    bool                        `json:"dns_anti_bypass_ready"`
	DNSAntiBypassError    string                      `json:"dns_anti_bypass_error,omitempty"`
	GeneratedAt           time.Time                   `json:"generated_at"`
	Accounting            bool                        `json:"accounting_enabled"`
	Connections           []ConnectionView            `json:"connections"`
	Stats                 ConnectionStats             `json:"stats"`
	DNSCorrelation        DNSCorrelationInfo          `json:"dns_correlation"`
	FirewallEvents        model.FirewallEventSnapshot `json:"firewall_events"`
}

type ConnectionLog struct {
	ID                   int64    `json:"id"`
	TS                   string   `json:"ts"`
	FirstSeen            string   `json:"first_seen,omitempty"`
	LastSeen             string   `json:"last_seen,omitempty"`
	Mode                 string   `json:"mode,omitempty"`
	Direction            string   `json:"direction,omitempty"`
	Protocol             string   `json:"protocol"`
	Src                  string   `json:"src"`
	SrcPort              string   `json:"src_port"`
	Dst                  string   `json:"dst"`
	DstPort              string   `json:"dst_port"`
	ClientIP             string   `json:"client_ip,omitempty"`
	ClientPort           string   `json:"client_port,omitempty"`
	RemoteIP             string   `json:"remote_ip,omitempty"`
	RemotePort           string   `json:"remote_port,omitempty"`
	ServicePort          string   `json:"service_port,omitempty"`
	DstHost              string   `json:"dst_host"`
	Domain               string   `json:"domain,omitempty"`
	RemoteHost           string   `json:"remote_host,omitempty"`
	RemoteHostSource     string   `json:"remote_host_source,omitempty"`
	RemoteHostConfidence string   `json:"remote_host_confidence,omitempty"`
	RemoteHostObservedAt string   `json:"remote_host_observed_at,omitempty"`
	LocalHost            string   `json:"local_host,omitempty"`
	DNSAliases           []string `json:"dns_aliases,omitempty"`
	DNSQueryType         string   `json:"dns_query_type,omitempty"`
	DNSSource            string   `json:"dns_source,omitempty"`
	DNSConfidence        string   `json:"dns_confidence,omitempty"`
	DNSObservedAt        string   `json:"dns_observed_at,omitempty"`
	Service              string   `json:"service,omitempty"`
	PolicyStatus         string   `json:"policy_status,omitempty"`
	PolicySource         string   `json:"policy_source,omitempty"`
	PolicyName           string   `json:"policy_name,omitempty"`
	PolicyAction         string   `json:"policy_action,omitempty"`
	ProcessPID           int      `json:"process_pid,omitempty"`
	ProcessUID           int      `json:"process_uid,omitempty"`
	ProcessName          string   `json:"process_name,omitempty"`
	ProcessUser          string   `json:"process_user,omitempty"`
	State                string   `json:"state"`
	TTL                  int      `json:"ttl"`
	BytesUp              int64    `json:"bytes_up"`
	BytesDn              int64    `json:"bytes_dn"`
	NAT                  bool     `json:"nat,omitempty"`
}

type ConnectionLogFilter struct {
	Since time.Time
	Until time.Time
	Limit int
	Order string
}

type ConnectionTimelineFilter struct {
	Since         time.Time
	Until         time.Time
	BucketSeconds int
	BucketCount   int
	Protocol      string
	Direction     string
	State         string
	Client        string
	RemotePort    string
	Search        string
	DomainOnly    bool
	IncludeLocal  bool
}

type ConnectionTimelinePoint struct {
	BucketIndex    int       `json:"-"`
	Timestamp      time.Time `json:"timestamp"`
	Total          int       `json:"total"`
	TCP            int       `json:"tcp"`
	UDP            int       `json:"udp"`
	ICMP           int       `json:"icmp"`
	OtherProtocol  int       `json:"other_protocol"`
	Inbound        int       `json:"inbound"`
	Outbound       int       `json:"outbound"`
	OtherDirection int       `json:"other_direction"`
	ServiceHTTPS   int       `json:"service_https"`
	ServiceHTTP    int       `json:"service_http"`
	ServiceDNS     int       `json:"service_dns"`
	ServiceSSH     int       `json:"service_ssh"`
	ServiceNTP     int       `json:"service_ntp"`
	ServiceQUIC    int       `json:"service_quic"`
	ServiceICMP    int       `json:"service_icmp"`
	ServiceOther   int       `json:"service_other"`
	Established    int       `json:"established"`
	SYNSent        int       `json:"syn_sent"`
	SYNRecv        int       `json:"syn_recv"`
	TimeWait       int       `json:"time_wait"`
	CloseWait      int       `json:"close_wait"`
	OtherTCPState  int       `json:"other_tcp_state"`
}

type ConnectionTopItem struct {
	Domain   string `json:"domain,omitempty"`
	RemoteIP string `json:"remote_ip,omitempty"`
	Service  string `json:"service,omitempty"`
	Count    int    `json:"count"`
	Bytes    int64  `json:"bytes"`
}

type ConnectionLogStore interface {
	ListConnectionLogs(filter ConnectionLogFilter) ([]ConnectionLog, error)
	AggregateConnectionTimeline(filter ConnectionTimelineFilter) ([]ConnectionTimelinePoint, error)
	AggregateTopConnections(filter ConnectionTimelineFilter, limit int) ([]ConnectionTopItem, error)
	ListRules() ([]FirewallRule, error)
	ListDNSOverrides(overrideType string) ([]DNSOverride, error)
}

type connectionConfigStore interface {
	GetAllConfigs() (map[string]string, error)
}

type firewallEventLogStore interface {
	ListFirewallEvents(filter ConnectionLogFilter) ([]model.FirewallEvent, error)
}

type dnsResolution struct {
	Name       string
	Aliases    []string
	QueryType  uint16
	Source     string
	Confidence string
	ObservedAt time.Time
	ExpiresAt  time.Time
}

type liveConnectionState struct {
	FirstSeen  time.Time
	LastSeen   time.Time
	LastSample time.Time
	BytesUp    int64
	BytesDn    int64
	DNS        dnsResolution
	Host       hostIdentity
}

const ptrLookupConcurrency = 16

type cachedPolicy struct {
	rules     []FirewallRule
	blacklist []DNSOverride
	whitelist []DNSOverride
	loadedAt  time.Time
}

const policyCacheTTL = 10 * time.Second

type ConnectionsHandler struct {
	daemon *ipc.Client
	db     ConnectionLogStore

	ptrMu       sync.RWMutex
	ptrCache    map[string]dnsResolution
	ptrInFlight map[string]struct{}
	ptrSem      chan struct{}

	unboundMu          sync.RWMutex
	unboundCache       map[string]dnsResolution
	unboundLastRefresh time.Time
	unboundLastAttempt time.Time
	unboundLastError   string

	dnsIndex      *dnsobserver.Index
	dnsObserver   *dnsobserver.Observer
	dnstapEnabled bool

	hostIdentities hostIdentityCache

	liveMu sync.Mutex
	live   map[string]liveConnectionState

	policyMu    sync.RWMutex
	policyCache cachedPolicy
}

func NewConnectionsHandler(daemon *ipc.Client, db ConnectionLogStore) *ConnectionsHandler {
	return &ConnectionsHandler{
		daemon:         daemon,
		db:             db,
		ptrCache:       make(map[string]dnsResolution),
		ptrInFlight:    make(map[string]struct{}),
		ptrSem:         make(chan struct{}, ptrLookupConcurrency),
		unboundCache:   make(map[string]dnsResolution),
		hostIdentities: hostIdentityCache{entries: make(map[string]hostIdentity)},
		live:           make(map[string]liveConnectionState),
	}
}

// SetDNSObserver enables high-confidence client-specific DNS correlation.
// The observer runs in the unprivileged Manager process; failures do not stop
// the Connections API because the Unbound cache and PTR remain fallbacks.
func (h *ConnectionsHandler) SetDNSObserver(index *dnsobserver.Index, observer *dnsobserver.Observer, enabled bool) {
	h.dnsIndex = index
	h.dnsObserver = observer
	h.dnstapEnabled = enabled
}

// StartUnboundCacheWorker periodically builds an IP-to-domain index from the
// Unbound forward cache. While the cache is empty it retries quickly so names
// begin appearing soon after Unbound is enabled; once populated it returns to
// the lower-cost 30 second cadence.
func (h *ConnectionsHandler) StartUnboundCacheWorker(ctx context.Context) {
	go func() {
		interval := 5 * time.Second
		for {
			refreshCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := h.RefreshUnboundCache(refreshCtx)
			cancel()
			if err != nil {
				slog.Debug("Unbound cache refresh deferred", "err", err)
			}

			h.unboundMu.RLock()
			entries := len(h.unboundCache)
			h.unboundMu.RUnlock()
			if entries > 0 {
				interval = 30 * time.Second
			} else {
				interval = 5 * time.Second
			}

			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
}

// RefreshUnboundCache performs one immediate medium-confidence cache refresh.
// It is exported so Manager startup reconciliation can populate domains as soon
// as resolver ownership and dnstap are repaired.
func (h *ConnectionsHandler) RefreshUnboundCache(ctx context.Context) error {
	if h.daemon == nil {
		return errors.New("net-daemon client is unavailable")
	}
	h.unboundMu.Lock()
	h.unboundLastAttempt = time.Now().UTC()
	h.unboundMu.Unlock()

	raw, err := h.daemon.GetDNSCache(ctx)
	if err != nil {
		h.recordUnboundRefreshError(err)
		return err
	}

	type cacheRecord struct {
		Name string `json:"name"`
		TTL  int    `json:"ttl"`
		Type string `json:"type"`
		Data string `json:"data"`
	}
	type cacheSnapshot struct {
		GeneratedAt time.Time     `json:"generated_at"`
		Records     []cacheRecord `json:"records"`
	}

	var snapshot cacheSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		h.recordUnboundRefreshError(err)
		return fmt.Errorf("decode Unbound cache snapshot: %w", err)
	}

	type addressRecord struct {
		name string
		ttl  time.Duration
	}

	now := snapshot.GeneratedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	aRecords := make(map[string]addressRecord)
	cnames := make(map[string]string)

	for _, record := range snapshot.Records {
		name := normalizeDomain(record.Name)
		data := strings.TrimSuffix(strings.TrimSpace(record.Data), ".")
		ttlSeconds := record.TTL
		// Apply a modest floor so very short-TTL records survive at least one
		// polling cycle (30 s), but do NOT force a 2-hour minimum: CDN and
		// dynamic-DNS records with real TTLs of 60-300 s must expire normally
		// so that recycled IPs do not show the previous owner's domain name.
		if ttlSeconds < 60 {
			ttlSeconds = 60
		}
		ttl := time.Duration(ttlSeconds) * time.Second

		switch strings.ToUpper(record.Type) {
		case "A", "AAAA":
			parsedIP := net.ParseIP(data)
			if parsedIP == nil {
				continue
			}
			ipKey := parsedIP.String()
			existing, exists := aRecords[ipKey]
			if !exists || preferDomain(name, existing.name) {
				aRecords[ipKey] = addressRecord{name: name, ttl: ttl}
			}
		case "CNAME":
			if name != "" && data != "" {
				cnames[name] = normalizeDomain(data)
			}
		case "HTTPS", "SVCB":
			// HTTPS/SVCB RR format: "<priority> <target> [params...]"
			// e.g. "1 cloudflare.com. alpn=h3" or "1 . alpn=h2"
			// A target of "." means the owner name itself (no redirect).
			// Extract the target and record it as a synthetic CNAME so the
			// owner name (the name the user queried) maps through to any
			// A/AAAA records resolved for that target.
			parts := strings.Fields(data)
			if len(parts) >= 2 {
				target := normalizeDomain(parts[1])
				if target != "" && target != "." && name != "" {
					cnames[name] = target
				}
			}
		}
	}

	canonToAlias := make(map[string]string)
	for alias, firstTarget := range cnames {
		target := firstTarget
		for i := 0; i < 16; i++ {
			next, ok := cnames[target]
			if !ok {
				break
			}
			target = next
		}
		if current, ok := canonToAlias[target]; !ok || preferDomain(alias, current) {
			canonToAlias[target] = alias
		}
	}

	newCache := make(map[string]dnsResolution, len(aRecords))
	for ip, record := range aRecords {
		display := record.name
		if alias, ok := canonToAlias[record.name]; ok {
			display = alias
		}
		newCache[ip] = dnsResolution{
			Name:       display,
			Source:     "unbound-cache",
			Confidence: "medium",
			ObservedAt: now,
			ExpiresAt:  now.Add(record.ttl),
		}
	}

	h.unboundMu.Lock()
	if h.unboundCache == nil {
		h.unboundCache = make(map[string]dnsResolution)
	}
	// Retain expired entries within a stale grace window unless the new
	// snapshot already provides a fresher record for that IP. This prevents
	// long-lived TCP sessions (streaming, SSH) from losing their domain name
	// mid-connection simply because the DNS TTL expired before the connection
	// closed. The grace window is intentionally short (5 min) to avoid
	// showing wrong domain names for recycled CDN IPs.
	const staleGrace = 5 * time.Minute
	for ip, res := range h.unboundCache {
		if !res.ExpiresAt.IsZero() && now.After(res.ExpiresAt) {
			_, hasNewRecord := newCache[ip]
			if !hasNewRecord && now.Before(res.ExpiresAt.Add(staleGrace)) {
				continue // keep stale — still within grace window
			}
			delete(h.unboundCache, ip)
		}
	}
	for ip, res := range newCache {
		h.unboundCache[ip] = res
	}
	recovered := h.unboundLastError != ""
	h.unboundLastRefresh = now
	h.unboundLastError = ""
	totalPairs := len(h.unboundCache)
	h.unboundMu.Unlock()

	if recovered {
		slog.Info("Unbound cache correlation recovered", "ip_domain_pairs", totalPairs)
	} else {
		slog.Debug("Unbound forward cache refreshed", "ip_domain_pairs", totalPairs)
	}
	return nil
}

func (h *ConnectionsHandler) recordUnboundRefreshError(err error) {
	message := strings.TrimSpace(err.Error())
	h.unboundMu.Lock()
	changed := message != h.unboundLastError
	h.unboundLastError = message
	h.unboundMu.Unlock()
	if changed {
		slog.Warn("Unbound cache correlation unavailable", "err", err)
	}
}

func normalizeDomain(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

func displayablePTRName(value string) bool {
	value = normalizeDomain(value)
	if value == "" || strings.HasPrefix(value, "_") || net.ParseIP(value) != nil {
		return false
	}
	return value != "localhost" && value != "localhost.localdomain" && !strings.HasSuffix(value, ".localhost")
}

// preferDomain returns true if candidate should be used instead of current.
// More DNS labels are preferred because the leaf CNAME (the name the user
// actually queried, e.g. "www.google.com") has more labels than the CDN
// canonical target (e.g. "ghs.l.google.com" resolved to "acme.cdn.net").
// Within the same label depth, the longer name is preferred for specificity.
// A tie is broken by lexicographic order for determinism.
func preferDomain(candidate, current string) bool {
	if current == "" {
		return true
	}
	candidateLabels := strings.Count(candidate, ".")
	currentLabels := strings.Count(current, ".")
	if candidateLabels != currentLabels {
		return candidateLabels > currentLabels // MORE labels = user-visible alias
	}
	if len(candidate) != len(current) {
		return len(candidate) > len(current) // longer = more specific
	}
	return candidate < current // deterministic tiebreak
}

// ResolveDNSInfo returns a domain and explicitly states how reliable that
// association is. It is intended for outbound destinations; inbound peers
// should use resolveDNSInfo with allowForwardCache=false.
func (h *ConnectionsHandler) ResolveDNSInfo(ip string) dnsResolution {
	return h.resolveDNSInfo(ip, true)
}

func (h *ConnectionsHandler) resolveDNSInfo(ip string, allowForwardCache bool) dnsResolution {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return dnsResolution{}
	}
	ip = parsed.String()

	now := time.Now().UTC()
	if allowForwardCache {
		h.unboundMu.RLock()
		unboundResult, ok := h.unboundCache[ip]
		h.unboundMu.RUnlock()
		if ok && (unboundResult.ExpiresAt.IsZero() || now.Before(unboundResult.ExpiresAt)) {
			return unboundResult
		}
	}

	h.ptrMu.RLock()
	ptrResult, cached := h.ptrCache[ip]
	h.ptrMu.RUnlock()
	if cached && (ptrResult.ExpiresAt.IsZero() || now.Before(ptrResult.ExpiresAt)) {
		return ptrResult
	}

	h.startPTRLookup(ip)
	return dnsResolution{}
}

func canUseForwardDNS(direction string) bool {
	switch direction {
	case "outbound", "local-outbound", "lateral":
		return true
	default:
		return false
	}
}

// ResolveDNS is kept for callers that only need a display string.
func (h *ConnectionsHandler) ResolveDNS(ip string) string {
	resolution := h.ResolveDNSInfo(ip)
	if resolution.Name != "" {
		return resolution.Name
	}
	return ip
}

func (h *ConnectionsHandler) startPTRLookup(ip string) {
	h.ptrMu.Lock()
	if _, running := h.ptrInFlight[ip]; running {
		h.ptrMu.Unlock()
		return
	}
	h.ptrInFlight[ip] = struct{}{}
	h.ptrMu.Unlock()

	// PTR is a low-confidence identity fallback. Never let a large conntrack
	// snapshot create an unbounded number of resolver goroutines. When all
	// slots are busy the lookup is deferred to a later snapshot.
	select {
	case h.ptrSem <- struct{}{}:
	default:
		h.ptrMu.Lock()
		delete(h.ptrInFlight, ip)
		h.ptrMu.Unlock()
		return
	}

	go func() {
		defer func() {
			<-h.ptrSem
			h.ptrMu.Lock()
			delete(h.ptrInFlight, ip)
			h.ptrMu.Unlock()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		now := time.Now().UTC()
		result := dnsResolution{ExpiresAt: now.Add(30 * time.Minute)}
		if err == nil && len(names) > 0 && displayablePTRName(names[0]) {
			result.Name = normalizeDomain(names[0])
			result.Source = "ptr"
			result.Confidence = "low"
			result.ObservedAt = now
		}

		now2 := time.Now().UTC()
		h.ptrMu.Lock()
		if len(h.ptrCache) > 5000 {
			// Partial eviction: remove expired entries first.
			for k, v := range h.ptrCache {
				if !v.ExpiresAt.IsZero() && now2.After(v.ExpiresAt) {
					delete(h.ptrCache, k)
				}
			}
			// If still over limit, evict 25% of remaining entries (oldest by ExpiresAt).
			// This avoids the catastrophic full-flush that caused all connections
			// to momentarily show bare IPs instead of their resolved names.
			if len(h.ptrCache) > 5000 {
				type kv struct {
					key string
					exp time.Time
				}
				pairs := make([]kv, 0, len(h.ptrCache))
				for k, v := range h.ptrCache {
					pairs = append(pairs, kv{k, v.ExpiresAt})
				}
				// Sort oldest first.
				for i := 1; i < len(pairs); i++ {
					for j := i; j > 0 && pairs[j].exp.Before(pairs[j-1].exp); j-- {
						pairs[j], pairs[j-1] = pairs[j-1], pairs[j]
					}
				}
				evict := len(pairs) / 4
				for _, p := range pairs[:evict] {
					delete(h.ptrCache, p.key)
				}
			}
		}
		h.ptrCache[ip] = result
		h.ptrMu.Unlock()
	}()
}

// FetchSnapshot retrieves the daemon snapshot and enriches it with stable
// timing, traffic rates, service names and DNS correlation metadata.
func (h *ConnectionsHandler) FetchSnapshot(ctx context.Context) (*ConnectionSnapshot, error) {
	payload, err := h.daemon.GetConnections(ctx)
	if err != nil {
		return nil, err
	}

	var snapshot ConnectionSnapshot
	if err := json.Unmarshal(payload, &snapshot); err != nil {
		// Compatibility with older net-daemons that returned a bare array.
		var conns []ConnectionView
		if arrayErr := json.Unmarshal(payload, &conns); arrayErr != nil {
			return nil, fmt.Errorf("decode connection snapshot: %w", err)
		}
		snapshot.Mode = "host"
		snapshot.GeneratedAt = time.Now().UTC()
		snapshot.Connections = conns
	}
	if snapshot.GeneratedAt.IsZero() {
		snapshot.GeneratedAt = time.Now().UTC()
	}
	if snapshot.Mode != "gateway" {
		snapshot.Mode = "host"
		// Older net-daemons do not publish LAN classification diagnostics.
		// Host mode has no LAN prefix dependency, so the local scope is ready.
		snapshot.ClassificationReady = true
	}

	h.maybeRefreshHostIdentities()
	localHost, _ := os.Hostname()
	localHost = strings.TrimSpace(localHost)
	currentIDs := make(map[string]struct{}, len(snapshot.Connections))
	h.liveMu.Lock()
	for i := range snapshot.Connections {
		conn := &snapshot.Connections[i]
		if conn.ID == "" {
			conn.ID = fallbackConnectionID(*conn)
		}
		if conn.Mode == "" {
			conn.Mode = snapshot.Mode
		}
		if conn.LocalHost == "" {
			conn.LocalHost = localHost
		}
		if conn.ObservedAt.IsZero() {
			conn.ObservedAt = snapshot.GeneratedAt
		}
		if conn.RemoteIP == "" {
			conn.RemoteIP, conn.RemotePort = fallbackRemoteEndpoint(*conn)
		}
		if conn.ClientIP == "" {
			conn.ClientIP = conn.Src
		}
		if conn.ClientPort == "" {
			conn.ClientPort = fallbackClientPort(*conn)
		}
		if conn.ServicePort == "" {
			conn.ServicePort = fallbackServicePort(*conn)
		}

		state, exists := h.live[conn.ID]
		if !exists {
			state = liveConnectionState{
				FirstSeen:  conn.ObservedAt,
				LastSeen:   conn.ObservedAt,
				LastSample: conn.ObservedAt,
				BytesUp:    conn.BytesUp,
				BytesDn:    conn.BytesDn,
			}
		} else {
			deltaSeconds := conn.ObservedAt.Sub(state.LastSample).Seconds()
			if deltaSeconds > 0 {
				upDelta := conn.BytesUp - state.BytesUp
				dnDelta := conn.BytesDn - state.BytesDn
				if upDelta >= 0 {
					conn.RateUpBps = float64(upDelta) / deltaSeconds
				}
				if dnDelta >= 0 {
					conn.RateDnBps = float64(dnDelta) / deltaSeconds
				}
			}
			state.LastSeen = conn.ObservedAt
			state.LastSample = conn.ObservedAt
			state.BytesUp = conn.BytesUp
			state.BytesDn = conn.BytesDn
		}

		conn.FirstSeen = state.FirstSeen
		conn.LastSeen = state.LastSeen
		conn.DurationSeconds = maxInt64(0, int64(conn.LastSeen.Sub(conn.FirstSeen).Seconds()))
		conn.Service = serviceName(conn.Protocol, conn.ServicePort)

		// DNS destination and remote-host identity are independent. The DNS
		// correlation describes the name requested by an application, while the
		// host identity describes the peer itself. Keeping them separate prevents
		// weak PTR aliases from being presented as high-value destination data.
		candidate := h.resolveConnectionDNS(*conn, state.FirstSeen)
		resolution := preferDNSResolution(state.DNS, candidate)
		if resolution.Name != "" {
			state.DNS = resolution
			conn.Domain = resolution.Name
			conn.DstHost = resolution.Name
			conn.DNSAliases = append([]string(nil), resolution.Aliases...)
			conn.DNSQueryType = dnsQueryTypeName(resolution.QueryType)
			conn.DNSSource = resolution.Source
			conn.DNSConfidence = resolution.Confidence
			observedAt := resolution.ObservedAt
			conn.DNSObservedAt = &observedAt
		}

		hostCandidate := h.resolveRemoteHost(conn.RemoteIP)
		identity := preferHostIdentity(state.Host, hostCandidate)
		if identity.Name != "" {
			state.Host = identity
			conn.RemoteHost = identity.Name
			conn.RemoteHostSource = identity.Source
			conn.RemoteHostConfidence = identity.Confidence
			observedAt := identity.ObservedAt
			conn.RemoteHostObservedAt = &observedAt
		}

		h.live[conn.ID] = state
		currentIDs[conn.ID] = struct{}{}
	}
	for id := range h.live {
		if _, present := currentIDs[id]; !present {
			delete(h.live, id)
		}
	}
	h.liveMu.Unlock()

	if err := h.applyCurrentPolicy(snapshot.Connections); err != nil {
		return nil, fmt.Errorf("load active policy for connection correlation: %w", err)
	}
	if err := h.enrichFirewallEvents(snapshot.FirewallEvents.Events); err != nil {
		return nil, fmt.Errorf("identify firewall events: %w", err)
	}
	snapshot.Stats = calculateConnectionStats(snapshot.Connections)
	dnsCorrelation := h.currentDNSCorrelationInfo()
	dnsCorrelation.AntiBypassReady = snapshot.DNSAntiBypassReady
	dnsCorrelation.AntiBypassError = snapshot.DNSAntiBypassError
	if configStore, ok := h.db.(connectionConfigStore); ok {
		if configs, configErr := configStore.GetAllConfigs(); configErr == nil {
			dnsCorrelation.AntiBypassConfigured = strings.EqualFold(
				strings.TrimSpace(configs["block_dns_bypass"]), "true",
			)
		}
	}
	snapshot.DNSCorrelation = dnsCorrelation
	return &snapshot, nil
}

func (h *ConnectionsHandler) enrichFirewallEvents(events []model.FirewallEvent) error {
	if len(events) == 0 {
		return nil
	}
	rules, err := h.db.ListRules()
	if err != nil {
		return err
	}
	names := make(map[string]string, len(rules))
	for _, rule := range rules {
		names[rule.ID] = rule.Name
	}
	for index := range events {
		event := &events[index]
		if event.RuleName != "" {
			continue
		}
		switch event.RuleID {
		case "default-input":
			event.RuleName = "Default input policy"
		case "default-forward":
			event.RuleName = "Default forward policy"
		case "ip-blocklist":
			event.RuleName = "IP blocklist"
		default:
			event.RuleName = names[event.RuleID]
			if event.RuleName == "" {
				event.RuleName = "Rule " + event.RuleID
			}
		}
	}
	return nil
}

// currentDNSCorrelationInfo reports the health of the correlation pipeline itself,
// not the age of the rows being displayed. History and live snapshots therefore
// expose the same operational signal instead of marking historical views as
// unavailable simply because they are served by a different endpoint.
func (h *ConnectionsHandler) currentDNSCorrelationInfo() DNSCorrelationInfo {
	h.unboundMu.RLock()
	unboundEntries := len(h.unboundCache)
	lastRefresh := h.unboundLastRefresh
	lastAttempt := h.unboundLastAttempt
	unboundLastError := h.unboundLastError
	h.unboundMu.RUnlock()

	dnsInfo := DNSCorrelationInfo{
		Method:         "unbound-cache-ip-correlation",
		ClientSpecific: false,
		Fallback:       "unbound-cache",
		AccuracyNote:   "Domain names are resolved from the Unbound forward cache; PTR records are reserved for remote host identity and are never used as domain names.",
		DnstapEnabled:  h.dnstapEnabled,
		UnboundEntries: unboundEntries,
	}
	if h.dnsObserver != nil {
		status := h.dnsObserver.Status()
		dnsInfo.DnstapRunning = status.Running
		dnsInfo.DnstapStreams = status.Streams
		dnsInfo.DnstapEntries = status.Stats.Records
		dnsInfo.DnstapLastError = status.LastErr
		if !status.Stats.LastEvent.IsZero() {
			dnsInfo.DnstapLastEvent = status.Stats.LastEvent.Format(time.RFC3339)
		}
		if status.Running {
			dnsInfo.Method = "dnstap-client-correlation"
			dnsInfo.ClientSpecific = true
			dnsInfo.AccuracyNote = "dnstap events correlate the client, resolved IP, and query time within TTL. The global Unbound cache remains available as a domain fallback; PTR identifies the remote host only."
		}
	}
	if !lastRefresh.IsZero() {
		dnsInfo.LastUnboundRefreshTime = lastRefresh.Format(time.RFC3339)
	}
	if !lastAttempt.IsZero() {
		dnsInfo.LastUnboundAttemptTime = lastAttempt.Format(time.RFC3339)
	}
	dnsInfo.UnboundLastError = unboundLastError
	return dnsInfo
}

func (h *ConnectionsHandler) resolveConnectionDNS(conn ConnectionView, connectionStarted time.Time) dnsResolution {
	if conn.RemoteIP == "" || !canUseForwardDNS(conn.Direction) {
		return dnsResolution{}
	}
	if h.dnsIndex != nil {
		var resolution dnsobserver.Resolution
		var ok bool

		// 1. Exact client-specific dnstap lookup (highest fidelity)
		resolution, ok = h.dnsIndex.Lookup(conn.ClientIP, conn.RemoteIP, connectionStarted)

		// 2. If not found and direction is local or mode is host, check loopback observer
		if !ok && (strings.HasPrefix(conn.Direction, "local-") || conn.Direction == "local" || conn.Mode != "gateway") {
			resolution, ok = h.dnsIndex.LookupLoopbackClient(conn.RemoteIP, connectionStarted)
		}

		// 3. An observation from another LAN client is not a safe identity for
		// a Gateway flow: CDNs routinely reuse one address for unrelated names.
		// Any-client fallback is therefore limited to Host traffic. Gateway
		// clients fall back to the global Unbound cache with medium confidence.
		if !ok && conn.Mode != "gateway" {
			resolution, ok = h.dnsIndex.LookupAnyClient(conn.RemoteIP, connectionStarted)
		}

		if ok {
			return dnsResolution{
				Name:       resolution.Name,
				Aliases:    append([]string(nil), resolution.Aliases...),
				QueryType:  resolution.QueryType,
				Source:     resolution.Source,
				Confidence: resolution.Confidence,
				ObservedAt: resolution.ObservedAt,
				ExpiresAt:  resolution.ExpiresAt,
			}
		}
	}
	return h.resolveForwardDNSInfo(conn.RemoteIP)
}

func (h *ConnectionsHandler) resolveForwardDNSInfo(ip string) dnsResolution {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return dnsResolution{}
	}
	ip = parsed.String()
	now := time.Now().UTC()
	h.unboundMu.RLock()
	result, ok := h.unboundCache[ip]
	h.unboundMu.RUnlock()
	if ok && (result.ExpiresAt.IsZero() || now.Before(result.ExpiresAt)) {
		return result
	}
	return dnsResolution{}
}

func normalizeDNSResolution(value dnsResolution) dnsResolution {
	// Treat an expired entry as empty so it cannot block a fresher candidate,
	// even if the expired one had higher confidence (e.g. a dnstap result
	// that expired while the Unbound cache has a valid medium-confidence hit).
	if !value.ExpiresAt.IsZero() && time.Now().UTC().After(value.ExpiresAt) {
		return dnsResolution{}
	}
	value.Name = normalizeDomain(value.Name)
	aliases := make([]string, 0, len(value.Aliases))
	seen := make(map[string]struct{}, len(value.Aliases))
	for _, alias := range value.Aliases {
		alias = normalizeDomain(alias)
		if alias == "" {
			continue
		}
		if _, exists := seen[alias]; exists {
			continue
		}
		seen[alias] = struct{}{}
		aliases = append(aliases, alias)
	}
	value.Aliases = aliases
	if value.Name == "" && len(value.Aliases) > 0 {
		value.Name = value.Aliases[0]
	}
	if value.Name == "" {
		// Confidence and source without a displayable name are misleading and
		// violate the Connections API contract.
		value.Source = ""
		value.Confidence = ""
		value.QueryType = 0
		value.ObservedAt = time.Time{}
		value.ExpiresAt = time.Time{}
	}
	return value
}

func dnsConfidenceRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// preferDNSResolution keeps an existing correlation unless the new candidate
// is more trustworthy. This prevents a later PTR lookup from downgrading a
// dnstap result while allowing live flows to progress from low -> medium ->
// high as telemetry becomes available.
func preferDNSResolution(current, candidate dnsResolution) dnsResolution {
	current = normalizeDNSResolution(current)
	candidate = normalizeDNSResolution(candidate)
	if candidate.Name == "" {
		return current
	}
	if current.Name == "" {
		return candidate
	}

	currentRank := dnsConfidenceRank(current.Confidence)
	candidateRank := dnsConfidenceRank(candidate.Confidence)
	if candidateRank > currentRank {
		return candidate
	}
	if candidateRank < currentRank {
		return current
	}

	// At equal confidence, prefer the fresher observation. This matters when a
	// shared CDN address is reused and dnstap provides a newer client-specific
	// answer for the same active flow.
	if candidate.ObservedAt.After(current.ObservedAt) {
		return candidate
	}
	return current
}

func dnsQueryTypeName(value uint16) string {
	switch value {
	case 1:
		return "A"
	case 28:
		return "AAAA"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	default:
		if value == 0 {
			return ""
		}
		return strconv.Itoa(int(value))
	}
}

func fallbackConnectionID(conn ConnectionView) string {
	return strings.Join([]string{conn.Protocol, conn.Src, conn.SrcPort, conn.Dst, conn.DstPort}, "|")
}

func fallbackRemoteEndpoint(conn ConnectionView) (string, string) {
	switch conn.Direction {
	case "inbound", "local-inbound":
		return conn.Src, conn.SrcPort
	default:
		return conn.Dst, conn.DstPort
	}
}

func fallbackClientPort(conn ConnectionView) string {
	switch conn.Direction {
	case "inbound", "local-inbound":
		return conn.DstPort
	default:
		return conn.SrcPort
	}
}

func fallbackServicePort(conn ConnectionView) string {
	switch conn.Direction {
	case "inbound", "local-inbound":
		return conn.ClientPort
	default:
		return conn.RemotePort
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func calculateConnectionStats(conns []ConnectionView) ConnectionStats {
	stats := ConnectionStats{Total: len(conns)}
	for _, conn := range conns {
		switch strings.ToLower(conn.Protocol) {
		case "tcp":
			stats.TCP++
			if strings.EqualFold(conn.State, "ESTABLISHED") {
				stats.TCPEstablished++
			}
		case "udp":
			stats.UDP++
		default:
			stats.Other++
		}
		if strings.Contains(conn.Direction, "inbound") {
			stats.Inbound++
		}
		if strings.Contains(conn.Direction, "outbound") {
			stats.Outbound++
		}
		if conn.Domain != "" {
			stats.WithDomain++
		}
		if conn.DNSFlow {
			stats.DNSFlows++
		}
		if conn.PolicyStatus == "blocked" {
			stats.Blocked++
		}
	}
	return stats
}

func serviceName(protocol, port string) string {
	if port == "" {
		return strings.ToUpper(protocol)
	}
	services := map[string]string{
		"20": "FTP data", "21": "FTP", "22": "SSH", "25": "SMTP",
		"53": "DNS", "67": "DHCP", "68": "DHCP", "80": "HTTP",
		"110": "POP3", "123": "NTP", "143": "IMAP", "443": "HTTPS",
		"465": "SMTPS", "587": "SMTP submission", "853": "DNS over TLS",
		"993": "IMAPS", "995": "POP3S", "3389": "RDP", "51820": "WireGuard",
	}
	if name, ok := services[port]; ok {
		return name
	}
	return strings.ToUpper(protocol) + "/" + port
}

type connectionPolicy struct {
	Status string
	Source string
	Name   string
	Action string
}

func (h *ConnectionsHandler) loadCurrentPolicy() ([]FirewallRule, []DNSOverride, []DNSOverride, error) {
	if h.db == nil {
		return nil, nil, nil, errors.New("connection policy store is unavailable")
	}
	// Serve from cache when fresh enough. Policy changes are applied within
	// policyCacheTTL; the small staleness window is negligible for connection
	// display purposes and eliminates 3 SQLite queries per second.
	h.policyMu.RLock()
	cached := h.policyCache
	h.policyMu.RUnlock()
	if !cached.loadedAt.IsZero() && time.Since(cached.loadedAt) < policyCacheTTL {
		return cached.rules, cached.blacklist, cached.whitelist, nil
	}

	rules, err := h.db.ListRules()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read firewall rules: %w", err)
	}
	black, err := h.db.ListDNSOverrides("black")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read DNS blacklist overrides: %w", err)
	}
	white, err := h.db.ListDNSOverrides("white")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read DNS whitelist overrides: %w", err)
	}
	h.policyMu.Lock()
	h.policyCache = cachedPolicy{rules: rules, blacklist: black, whitelist: white, loadedAt: time.Now().UTC()}
	h.policyMu.Unlock()
	return rules, black, white, nil
}

func (h *ConnectionsHandler) applyCurrentPolicy(connections []ConnectionView) error {
	if len(connections) == 0 {
		return nil
	}
	rules, black, white, err := h.loadCurrentPolicy()
	if err != nil {
		return err
	}
	for i := range connections {
		policy := evaluateConnectionPolicy(connections[i], rules, black, white)
		connections[i].PolicyStatus = policy.Status
		connections[i].PolicySource = policy.Source
		connections[i].PolicyName = policy.Name
		connections[i].PolicyAction = policy.Action
	}
	return nil
}

func evaluateConnectionPolicy(conn ConnectionView, rules []FirewallRule, black, white []DNSOverride) connectionPolicy {
	if dnsPolicyName, ok := matchingDNSPolicy(conn, black, white); ok {
		return connectionPolicy{Status: "blocked", Source: "dns", Name: dnsPolicyName, Action: "nxdomain"}
	}
	for _, rule := range rules {
		if !rule.Enabled || (rule.Action != "drop" && rule.Action != "reject") {
			continue
		}
		if firewallRuleMatchesConnection(rule, conn) {
			return connectionPolicy{Status: "blocked", Source: "firewall", Name: rule.Name, Action: rule.Action}
		}
	}
	return connectionPolicy{Status: "allowed"}
}

func matchingDNSPolicy(conn ConnectionView, black, white []DNSOverride) (string, bool) {
	if conn.Domain == "" || strings.EqualFold(conn.DNSSource, "ptr") {
		return "", false
	}
	domain := normalizeDomain(conn.Domain)
	for _, item := range white {
		if domainMatchesPolicy(domain, item.Domain) {
			return "", false
		}
	}
	for _, item := range black {
		if domainMatchesPolicy(domain, item.Domain) {
			return item.Domain, true
		}
	}
	return "", false
}

func domainMatchesPolicy(domain, policy string) bool {
	domain = normalizeDomain(domain)
	policy = normalizeDomain(strings.TrimPrefix(strings.TrimSpace(policy), "*."))
	return domain != "" && policy != "" && (domain == policy || strings.HasSuffix(domain, "."+policy))
}

func firewallRuleMatchesConnection(rule FirewallRule, conn ConnectionView) bool {
	if rule.SystemMatch != "" || rule.Chain != connectionChain(conn) {
		return false
	}
	if !protocolMatches(rule.Protocol, conn.Protocol) {
		return false
	}
	srcIP, srcPort, dstIP, dstPort := normalizedPolicyTuple(conn)
	if !familyMatches(rule.Family, srcIP, dstIP) {
		return false
	}
	if !addressMatches(rule.SrcAddr, srcIP) || !addressMatches(rule.DstAddr, dstIP) {
		return false
	}
	if !portMatches(rule.SrcPort, srcPort) || !portMatches(rule.DstPort, dstPort) {
		return false
	}
	return true
}

func normalizedPolicyTuple(conn ConnectionView) (srcIP, srcPort, dstIP, dstPort string) {
	if strings.Contains(strings.ToLower(conn.Direction), "inbound") {
		return conn.RemoteIP, conn.RemotePort, conn.ClientIP, firstNonEmpty(conn.ServicePort, conn.ClientPort)
	}
	return conn.ClientIP, conn.ClientPort, conn.RemoteIP, firstNonEmpty(conn.RemotePort, conn.ServicePort)
}

func connectionChain(conn ConnectionView) string {
	direction := strings.ToLower(conn.Direction)
	if conn.Mode == "gateway" && !strings.HasPrefix(direction, "local-") {
		return "forward"
	}
	if strings.Contains(direction, "inbound") {
		return "input"
	}
	return "output"
}

func protocolMatches(spec, protocol string) bool {
	spec = strings.ToLower(strings.TrimSpace(spec))
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	return spec == "" ||
		spec == "any" ||
		spec == protocol ||
		(spec == "icmp" && protocol == "icmpv6") ||
		(spec == "tcp/udp" && (protocol == "tcp" || protocol == "udp"))
}

func familyMatches(spec string, rawIPs ...string) bool {
	spec = strings.ToLower(strings.TrimSpace(spec))
	if spec == "" || spec == "any" {
		return true
	}
	for _, rawIP := range rawIPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			continue
		}
		if spec == "ipv4" {
			return ip.Is4()
		}
		if spec == "ipv6" {
			return !ip.Is4()
		}
		return false
	}
	return false
}

func addressMatches(spec, rawIP string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "any") {
		return true
	}
	negated := strings.HasPrefix(spec, "!")
	spec = strings.TrimSpace(strings.TrimPrefix(spec, "!"))
	ip, err := netip.ParseAddr(rawIP)
	if err != nil {
		return false
	}
	matched := false
	if prefix, err := netip.ParsePrefix(spec); err == nil {
		matched = prefix.Contains(ip)
	} else if addr, err := netip.ParseAddr(spec); err == nil {
		matched = addr == ip
	}
	if negated {
		return !matched
	}
	return matched
}

func portMatches(spec, rawPort string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "any") || spec == "—" {
		return true
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	for _, segment := range strings.Split(spec, ",") {
		segment = strings.TrimSpace(segment)
		parts := strings.Split(segment, "-")
		start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}
		end := start
		if len(parts) == 2 {
			end, err = strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil {
				continue
			}
		}
		if port >= start && port <= end {
			return true
		}
	}
	return false
}

func parseHistoryTime(raw string) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, nil
	}
	value, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid RFC3339 timestamp %q", raw)
	}
	return value.UTC(), nil
}

func connectionHistoryRange(r *http.Request) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	minutes := 15
	if parsed, err := strconv.Atoi(r.URL.Query().Get("minutes")); err == nil && parsed > 0 {
		minutes = parsed
	}

	since := now.Add(-time.Duration(minutes) * time.Minute)
	until := now
	if raw := r.URL.Query().Get("from"); raw != "" {
		parsed, err := parseHistoryTime(raw)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		since = parsed
	}
	if raw := r.URL.Query().Get("to"); raw != "" {
		parsed, err := parseHistoryTime(raw)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		until = parsed
	}
	if since.IsZero() || until.IsZero() || !since.Before(until) {
		return time.Time{}, time.Time{}, errors.New("from must be earlier than to")
	}
	if until.Sub(since) > 90*24*time.Hour {
		return time.Time{}, time.Time{}, errors.New("history range cannot exceed 90 days")
	}
	return since, until, nil
}

// GET /api/connections
func (h *ConnectionsHandler) Get(w http.ResponseWriter, r *http.Request) {
	snapshot, err := h.FetchSnapshot(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to fetch connections: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

// GET /api/connections/history?minutes=15&from=<RFC3339>&to=<RFC3339>&order=newest
func (h *ConnectionsHandler) GetHistory(w http.ResponseWriter, r *http.Request) {
	since, until, err := connectionHistoryRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	limit := 5000
	if parsed, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && parsed > 0 {
		limit = parsed
	}
	if limit > 10000 {
		limit = 10000
	}
	order := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("order")))
	if order != "oldest" {
		order = "newest"
	}

	logs, err := h.db.ListConnectionLogs(ConnectionLogFilter{Since: since, Until: until, Limit: limit, Order: order})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to fetch connection history: "+err.Error())
		return
	}
	var firewallEvents []model.FirewallEvent
	if eventStore, ok := h.db.(firewallEventLogStore); ok {
		firewallEvents, err = eventStore.ListFirewallEvents(ConnectionLogFilter{Since: since, Until: until, Limit: limit, Order: order})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to fetch firewall event history: "+err.Error())
			return
		}
	}
	if err := h.enrichFirewallEvents(firewallEvents); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to identify firewall events: "+err.Error())
		return
	}

	rules, black, white, err := h.loadCurrentPolicy()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to correlate connection policy: "+err.Error())
		return
	}
	stats := ConnectionStats{Total: len(logs)}
	for i := range logs {
		entry := &logs[i]
		// New rows persist DNS destination and peer identity independently.
		// Only legacy rows need dst_host to be decoded. Never enrich historical
		// rows from the current IP->host map: a DHCP lease may have changed
		// owner since the flow was recorded.
		if entry.Domain == "" && entry.RemoteHost == "" {
			domain, identity := splitStoredConnectionName(entry.DstHost, entry.DNSSource, entry.DNSConfidence)
			entry.Domain = domain
			if identity.Name != "" {
				entry.RemoteHost = identity.Name
				entry.RemoteHostSource = identity.Source
				entry.RemoteHostConfidence = identity.Confidence
				if !identity.ObservedAt.IsZero() {
					entry.RemoteHostObservedAt = identity.ObservedAt.UTC().Format(time.RFC3339)
				}
			}
		}
		if entry.Domain != "" {
			entry.Domain = normalizeDomain(entry.Domain)
			entry.DstHost = entry.Domain
		} else if entry.RemoteHost != "" {
			identity := normalizeHostIdentity(hostIdentity{
				Name: entry.RemoteHost, Source: entry.RemoteHostSource, Confidence: entry.RemoteHostConfidence,
			})
			entry.RemoteHost = identity.Name
			entry.RemoteHostSource = identity.Source
			entry.RemoteHostConfidence = identity.Confidence
			entry.DstHost = entry.RemoteHost
		}
		policy := evaluateConnectionPolicy(ConnectionView{
			Mode: entry.Mode, Direction: entry.Direction, Protocol: entry.Protocol,
			Src: entry.Src, SrcPort: entry.SrcPort, Dst: entry.Dst, DstPort: entry.DstPort,
			ClientIP: entry.ClientIP, ClientPort: entry.ClientPort, RemoteIP: entry.RemoteIP,
			RemotePort: entry.RemotePort, ServicePort: entry.ServicePort, Domain: entry.Domain,
			DNSSource: entry.DNSSource,
		}, rules, black, white)
		entry.PolicyStatus = policy.Status
		entry.PolicySource = policy.Source
		entry.PolicyName = policy.Name
		entry.PolicyAction = policy.Action

		switch strings.ToLower(entry.Protocol) {
		case "tcp":
			stats.TCP++
			if strings.EqualFold(entry.State, "ESTABLISHED") {
				stats.TCPEstablished++
			}
		case "udp":
			stats.UDP++
		default:
			stats.Other++
		}
		if entry.Domain != "" {
			stats.WithDomain++
		}
		if strings.Contains(entry.Direction, "inbound") {
			stats.Inbound++
		}
		if strings.Contains(entry.Direction, "outbound") {
			stats.Outbound++
		}
		if entry.PolicyStatus == "blocked" {
			stats.Blocked++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at":    time.Now().UTC(),
		"connections":     logs,
		"firewall_events": model.FirewallEventSnapshot{Events: firewallEvents},
		"stats":           stats,
		"dns_correlation": h.currentDNSCorrelationInfo(),
		"history":         true,
		"from":            since,
		"to":              until,
		"order":           order,
	})
}

// GET /api/connections/timeline
// Returns an all-row histogram for the selected period. Unlike the history
// table, this aggregation is not truncated by the 10,000-row presentation
// limit, so longer periods remain useful for quick trend analysis.
func (h *ConnectionsHandler) GetTimeline(w http.ResponseWriter, r *http.Request) {
	since, until, err := connectionHistoryRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	bucketCount := 60
	if parsed, err := strconv.Atoi(r.URL.Query().Get("buckets")); err == nil {
		bucketCount = parsed
	}
	if bucketCount < 24 {
		bucketCount = 24
	}
	if bucketCount > 120 {
		bucketCount = 120
	}
	rangeSeconds := int(until.Sub(since) / time.Second)
	bucketSeconds := (rangeSeconds + bucketCount - 1) / bucketCount
	if bucketSeconds < 1 {
		bucketSeconds = 1
	}

	query := r.URL.Query()
	filter := ConnectionTimelineFilter{
		Since:         since,
		Until:         until,
		BucketSeconds: bucketSeconds,
		BucketCount:   bucketCount,
		Protocol:      strings.TrimSpace(query.Get("protocol")),
		Direction:     strings.TrimSpace(query.Get("direction")),
		State:         strings.TrimSpace(query.Get("state")),
		Client:        strings.TrimSpace(query.Get("client")),
		RemotePort:    strings.TrimSpace(query.Get("remote_port")),
		Search:        strings.TrimSpace(query.Get("search")),
		DomainOnly:    query.Get("domain_only") == "1",
		IncludeLocal:  query.Get("include_local") == "1",
	}
	rows, err := h.db.AggregateConnectionTimeline(filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to aggregate connection timeline: "+err.Error())
		return
	}
	topConnections, err := h.db.AggregateTopConnections(filter, 25)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to aggregate top connections: "+err.Error())
		return
	}

	points := make([]ConnectionTimelinePoint, bucketCount)
	for index := range points {
		points[index].BucketIndex = index
		points[index].Timestamp = since.Add(
			time.Duration(index*bucketSeconds) * time.Second,
		)
	}
	for _, row := range rows {
		if row.BucketIndex < 0 || row.BucketIndex >= len(points) {
			continue
		}
		row.Timestamp = points[row.BucketIndex].Timestamp
		points[row.BucketIndex] = row
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"from":            since,
		"to":              until,
		"bucket_seconds":  bucketSeconds,
		"points":          points,
		"top_connections": topConnections,
	})
}
