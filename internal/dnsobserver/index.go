package dnsobserver

import (
	"net"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxKeys        = 100000
	defaultMaxPerKey      = 8
	defaultRecentEvents   = 200
	telemetryRateWindow   = 10 * time.Second
	connectionTimeSkew    = 2 * time.Minute
	defaultObservationTTL = 24 * time.Hour
	minObservationTTL     = 10 * time.Minute
)

type indexRecord struct {
	Resolution
	ClientIP string
	AnswerIP string
}

// Stats describes the current in-memory observation index.
type Stats struct {
	Keys          int
	Records       int
	LastEvent     time.Time
	DroppedEvents uint64
	QueriesTotal  uint64
	BlockedTotal  uint64
	AllowedTotal  uint64
}

type rateBucket struct {
	blocked uint64
	allowed uint64
}

// Index stores short-lived client + answer IP correlations.
type Index struct {
	mu           sync.RWMutex
	records      map[string][]indexRecord
	loopback     map[string][]indexRecord
	byAnswer     map[string][]indexRecord
	maxKeys      int
	maxPerKey    int
	maxRecent    int
	lastEvent    time.Time
	dropped      uint64
	queriesTotal uint64
	blockedTotal uint64
	allowedTotal uint64
	recent       []Event
	rateBuckets  map[int64]rateBucket
}

func NewIndex() *Index {
	return &Index{
		records:     make(map[string][]indexRecord),
		loopback:    make(map[string][]indexRecord),
		byAnswer:    make(map[string][]indexRecord),
		maxKeys:     defaultMaxKeys,
		maxPerKey:   defaultMaxPerKey,
		maxRecent:   defaultRecentEvents,
		rateBuckets: make(map[int64]rateBucket),
	}
}

func makeKey(clientIP, answerIP string) string {
	return clientIP + "|" + answerIP
}

// Add indexes each A/AAAA answer under the client that received it.
func (i *Index) Add(observation Observation) {
	clientIP := normalizeIP(observation.ClientIP)
	queryName := normalizeDomain(observation.QueryName)
	if clientIP == "" || queryName == "" {
		return
	}

	now := observation.ObservedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	expiresAt := observation.ExpiresAt.UTC()
	if expiresAt.IsZero() || expiresAt.Sub(now) < minObservationTTL {
		expiresAt = now.Add(minObservationTTL)
	}
	if expiresAt.Sub(now) > defaultObservationTTL {
		expiresAt = now.Add(defaultObservationTTL)
	}

	event := Event{
		ClientIP:     clientIP,
		Domain:       queryName,
		QueryType:    observation.QueryType,
		ResponseCode: observation.ResponseCode,
		Blocked:      observation.Blocked,
		Action:       observation.Action,
		Transport:    observation.Transport,
		ObservedAt:   now,
	}
	if event.Action == "" {
		if event.Blocked {
			event.Action = "rpz-nxdomain"
		} else {
			event.Action = "allowed"
		}
	}

	i.mu.Lock()
	i.recordTelemetryLocked(event)
	if len(observation.AnswerIPs) == 0 {
		i.mu.Unlock()
		return
	}

	aliases := make([]string, 0, len(observation.CNAMEs))
	seenAliases := make(map[string]struct{})
	for _, alias := range observation.CNAMEs {
		alias = normalizeDomain(alias)
		if alias == "" || alias == queryName {
			continue
		}
		if _, exists := seenAliases[alias]; exists {
			continue
		}
		seenAliases[alias] = struct{}{}
		aliases = append(aliases, alias)
	}

	defer i.mu.Unlock()

	for _, answer := range observation.AnswerIPs {
		answerIP := normalizeIP(answer)
		if answerIP == "" {
			continue
		}
		key := makeKey(clientIP, answerIP)
		if _, exists := i.records[key]; !exists && len(i.records) >= i.maxKeys {
			i.dropped++
			continue
		}

		record := indexRecord{
			ClientIP: clientIP,
			AnswerIP: answerIP,
			Resolution: Resolution{
				Name:       queryName,
				Aliases:    append([]string(nil), aliases...),
				QueryType:  observation.QueryType,
				Source:     "dnstap",
				Confidence: "high",
				ObservedAt: now,
				ExpiresAt:  expiresAt,
			},
		}

		i.records[key] = appendIndexRecord(i.records[key], record, now, i.maxPerKey)
		i.byAnswer[answerIP] = appendIndexRecord(i.byAnswer[answerIP], record, now, i.maxPerKey)
		if client := net.ParseIP(clientIP); client != nil && client.IsLoopback() {
			i.loopback[answerIP] = appendIndexRecord(i.loopback[answerIP], record, now, i.maxPerKey)
		}
	}
}

func (i *Index) recordTelemetryLocked(event Event) {
	i.queriesTotal++
	bucket := i.rateBuckets[event.ObservedAt.Unix()]
	if event.Blocked {
		i.blockedTotal++
		bucket.blocked++
	} else {
		i.allowedTotal++
		bucket.allowed++
	}
	i.rateBuckets[event.ObservedAt.Unix()] = bucket

	i.recent = append(i.recent, event)
	if len(i.recent) > i.maxRecent {
		copy(i.recent, i.recent[len(i.recent)-i.maxRecent:])
		i.recent = i.recent[:i.maxRecent]
	}
	if event.ObservedAt.After(i.lastEvent) {
		i.lastEvent = event.ObservedAt
	}
	i.pruneRateBucketsLocked(event.ObservedAt)
}

func (i *Index) pruneRateBucketsLocked(now time.Time) {
	cutoff := now.Add(-2 * time.Minute).Unix()
	for second := range i.rateBuckets {
		if second < cutoff {
			delete(i.rateBuckets, second)
		}
	}
}

// Lookup returns the most recent non-expired observation for one client and IP.
func (i *Index) Lookup(clientIP, answerIP string, connectionStarted time.Time) (Resolution, bool) {
	clientIP = normalizeIP(clientIP)
	answerIP = normalizeIP(answerIP)
	if clientIP == "" || answerIP == "" {
		return Resolution{}, false
	}
	return i.lookupKey(makeKey(clientIP, answerIP), connectionStarted)
}

// LookupLoopbackClient is intended only for host mode, where local applications
// query Unbound over loopback while the conntrack flow uses another local IP.
// Restricting the fallback to loopback prevents a LAN client's observation from
// being attributed to the protected host.
func (i *Index) LookupLoopbackClient(answerIP string, connectionStarted time.Time) (Resolution, bool) {
	answerIP = normalizeIP(answerIP)
	if answerIP == "" {
		return Resolution{}, false
	}

	return i.lookupRecords(answerIP, connectionStarted, true)
}

// LookupAnyClient returns the most recent non-expired observation for an answer IP,
// regardless of which client queried it.
func (i *Index) LookupAnyClient(answerIP string, connectionStarted time.Time) (Resolution, bool) {
	answerIP = normalizeIP(answerIP)
	if answerIP == "" {
		return Resolution{}, false
	}

	return i.lookupRecordsByAnswer(answerIP, connectionStarted)
}

func (i *Index) lookupKey(key string, connectionStarted time.Time) (Resolution, bool) {
	return i.lookupRecords(key, connectionStarted, false)
}

func preferDomain(candidate, current string) bool {
	if current == "" {
		return true
	}
	candidateLower := strings.ToLower(candidate)
	currentLower := strings.ToLower(current)

	isCandidateCDN := strings.HasPrefix(candidateLower, "cdn-") || strings.HasPrefix(candidateLower, "cdn.") || strings.HasPrefix(candidateLower, "static.") || strings.HasPrefix(candidateLower, "assets.") || strings.HasPrefix(candidateLower, "img.") || strings.HasPrefix(candidateLower, "media.")
	isCurrentCDN := strings.HasPrefix(currentLower, "cdn-") || strings.HasPrefix(currentLower, "cdn.") || strings.HasPrefix(currentLower, "static.") || strings.HasPrefix(currentLower, "assets.") || strings.HasPrefix(currentLower, "img.") || strings.HasPrefix(currentLower, "media.")

	if isCandidateCDN != isCurrentCDN {
		return !isCandidateCDN
	}

	candidateLabels := strings.Count(candidate, ".")
	currentLabels := strings.Count(current, ".")
	if candidateLabels != currentLabels {
		return candidateLabels < currentLabels
	}
	return len(candidate) < len(current)
}

func (i *Index) lookupRecords(key string, connectionStarted time.Time, loopback bool) (Resolution, bool) {
	now := time.Now().UTC()
	latestAllowed := normalizeConnectionTime(connectionStarted).Add(connectionTimeSkew)

	i.mu.RLock()
	defer i.mu.RUnlock()
	items := i.records[key]
	if loopback {
		items = i.loopback[key]
	}
	var best Resolution
	var found bool
	for position := len(items) - 1; position >= 0; position-- {
		item := items[position]
		if item.ExpiresAt.After(now) && !item.ObservedAt.After(latestAllowed) {
			if !found || preferDomain(item.Resolution.Name, best.Name) {
				best = item.Resolution
				found = true
			}
		}
	}
	if found {
		return best, true
	}
	return Resolution{}, false
}

func (i *Index) lookupRecordsByAnswer(answerIP string, connectionStarted time.Time) (Resolution, bool) {
	now := time.Now().UTC()
	latestAllowed := normalizeConnectionTime(connectionStarted).Add(connectionTimeSkew)

	i.mu.RLock()
	defer i.mu.RUnlock()
	items := i.byAnswer[answerIP]
	var best Resolution
	var found bool
	for position := len(items) - 1; position >= 0; position-- {
		item := items[position]
		if item.ExpiresAt.After(now) && !item.ObservedAt.After(latestAllowed) {
			if !found || preferDomain(item.Resolution.Name, best.Name) {
				best = item.Resolution
				found = true
			}
		}
	}
	if found {
		return best, true
	}
	return Resolution{}, false
}

func appendIndexRecord(items []indexRecord, record indexRecord, now time.Time, maxPerKey int) []indexRecord {
	filtered := items[:0]
	for _, item := range items {
		if item.ExpiresAt.After(now) && item.Name != record.Name {
			filtered = append(filtered, item)
		}
	}
	filtered = append(filtered, record)
	if len(filtered) > maxPerKey {
		filtered = filtered[len(filtered)-maxPerKey:]
	}
	return filtered
}

func normalizeConnectionTime(value time.Time) time.Time {
	if value.IsZero() {
		return time.Now().UTC()
	}
	return value.UTC()
}

// Cleanup removes expired records and returns the number removed.
func (i *Index) Cleanup(now time.Time) int {
	now = now.UTC()
	removed := 0
	i.mu.Lock()
	for key, items := range i.records {
		filtered, expired := filterExpiredRecords(items, now)
		removed += expired
		if len(filtered) == 0 {
			delete(i.records, key)
		} else {
			i.records[key] = filtered
		}
	}
	for key, items := range i.loopback {
		filtered, _ := filterExpiredRecords(items, now)
		if len(filtered) == 0 {
			delete(i.loopback, key)
		} else {
			i.loopback[key] = filtered
		}
	}
	for key, items := range i.byAnswer {
		filtered, _ := filterExpiredRecords(items, now)
		if len(filtered) == 0 {
			delete(i.byAnswer, key)
		} else {
			i.byAnswer[key] = filtered
		}
	}
	i.pruneRateBucketsLocked(now)
	i.mu.Unlock()
	return removed
}

func filterExpiredRecords(items []indexRecord, now time.Time) ([]indexRecord, int) {
	filtered := items[:0]
	removed := 0
	for _, item := range items {
		if item.ExpiresAt.After(now) {
			filtered = append(filtered, item)
		} else {
			removed++
		}
	}
	return filtered, removed
}

func (i *Index) Stats() Stats {
	i.mu.RLock()
	defer i.mu.RUnlock()
	stats := Stats{
		Keys:          len(i.records),
		LastEvent:     i.lastEvent,
		DroppedEvents: i.dropped,
		QueriesTotal:  i.queriesTotal,
		BlockedTotal:  i.blockedTotal,
		AllowedTotal:  i.allowedTotal,
	}
	for _, items := range i.records {
		stats.Records += len(items)
	}
	return stats
}

// Telemetry returns cumulative counters and a newest-first copy of recent
// client response events. Rates use complete per-second buckets from the last
// ten seconds, avoiding an unbounded per-query rate queue.
func (i *Index) Telemetry(now time.Time) Telemetry {
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Unix() - int64(telemetryRateWindow/time.Second) + 1

	i.mu.RLock()
	result := Telemetry{
		Source:       "dnstap-rpz-ra",
		QueriesTotal: i.queriesTotal,
		BlockedTotal: i.blockedTotal,
		AllowedTotal: i.allowedTotal,
		Recent:       make([]Event, len(i.recent)),
	}
	for second, bucket := range i.rateBuckets {
		if second >= cutoff && second <= now.Unix() {
			result.BlockedRate += float64(bucket.blocked)
			result.AllowedRate += float64(bucket.allowed)
		}
	}
	for position := range i.recent {
		result.Recent[position] = i.recent[len(i.recent)-1-position]
	}
	i.mu.RUnlock()

	seconds := telemetryRateWindow.Seconds()
	result.BlockedRate /= seconds
	result.AllowedRate /= seconds
	return result
}
