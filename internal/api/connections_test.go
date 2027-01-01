package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/dnsobserver"
	"github.com/secentral/secentral/internal/model"
)

type connectionTimelineStore struct {
	filter    ConnectionTimelineFilter
	topFilter ConnectionTimelineFilter
	topLimit  int
	logs      []ConnectionLog
	events    []model.FirewallEvent
}

func (s *connectionTimelineStore) ListFirewallEvents(ConnectionLogFilter) ([]model.FirewallEvent, error) {
	return append([]model.FirewallEvent(nil), s.events...), nil
}

func (s *connectionTimelineStore) ListConnectionLogs(ConnectionLogFilter) ([]ConnectionLog, error) {
	return append([]ConnectionLog(nil), s.logs...), nil
}

func (s *connectionTimelineStore) AggregateConnectionTimeline(filter ConnectionTimelineFilter) ([]ConnectionTimelinePoint, error) {
	s.filter = filter
	return []ConnectionTimelinePoint{{
		BucketIndex:  2,
		Total:        4,
		TCP:          4,
		ServiceHTTPS: 4,
		Established:  4,
	}}, nil
}

func (s *connectionTimelineStore) AggregateTopConnections(filter ConnectionTimelineFilter, limit int) ([]ConnectionTopItem, error) {
	s.topFilter = filter
	s.topLimit = limit
	return []ConnectionTopItem{{
		Domain:   "example.test",
		RemoteIP: "203.0.113.10",
		Service:  "HTTPS",
		Count:    7,
		Bytes:    2048,
	}}, nil
}

func (s *connectionTimelineStore) ListRules() ([]FirewallRule, error) {
	return nil, nil
}

func (s *connectionTimelineStore) ListDNSOverrides(string) ([]DNSOverride, error) {
	return nil, nil
}

func TestGetTimelineFillsBucketsAndForwardsFilters(t *testing.T) {
	store := &connectionTimelineStore{}
	handler := NewConnectionsHandler(nil, store)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/connections/timeline?minutes=60&buckets=30&protocol=tcp&direction=outbound&state=ESTABLISHED&client=192.0.2&remote_port=443&search=example&domain_only=1&include_local=1",
		nil,
	)
	response := httptest.NewRecorder()

	handler.GetTimeline(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	var payload struct {
		BucketSeconds  int                       `json:"bucket_seconds"`
		Points         []ConnectionTimelinePoint `json:"points"`
		TopConnections []ConnectionTopItem       `json:"top_connections"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Points) != 30 || payload.BucketSeconds < 1 {
		t.Fatalf("unexpected timeline shape: buckets=%d seconds=%d", len(payload.Points), payload.BucketSeconds)
	}
	if payload.Points[2].TCP != 4 ||
		payload.Points[2].ServiceHTTPS != 4 ||
		payload.Points[2].Established != 4 {
		t.Fatalf("aggregated bucket was not preserved: %+v", payload.Points[2])
	}
	if payload.Points[1].Timestamp.IsZero() || payload.Points[1].Total != 0 {
		t.Fatalf("empty bucket was not filled correctly: %+v", payload.Points[1])
	}
	if len(payload.TopConnections) != 1 ||
		payload.TopConnections[0].Domain != "example.test" ||
		payload.TopConnections[0].Count != 7 {
		t.Fatalf("top connections were not preserved: %+v", payload.TopConnections)
	}
	if store.filter.BucketCount != 30 ||
		store.filter.BucketSeconds != payload.BucketSeconds ||
		store.filter.Protocol != "tcp" ||
		store.filter.Direction != "outbound" ||
		store.filter.State != "ESTABLISHED" ||
		store.filter.Client != "192.0.2" ||
		store.filter.RemotePort != "443" ||
		store.filter.Search != "example" ||
		!store.filter.DomainOnly ||
		!store.filter.IncludeLocal {
		t.Fatalf("filters were not forwarded: %+v", store.filter)
	}
	if store.topLimit != 25 ||
		store.topFilter.Protocol != store.filter.Protocol ||
		store.topFilter.Direction != store.filter.Direction ||
		store.topFilter.Search != store.filter.Search ||
		store.topFilter.DomainOnly != store.filter.DomainOnly ||
		store.topFilter.IncludeLocal != store.filter.IncludeLocal {
		t.Fatalf("top-connections filters were not forwarded: limit=%d filter=%+v", store.topLimit, store.topFilter)
	}
}

func TestGetHistoryPreservesStoredHostIdentity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := &connectionTimelineStore{logs: []ConnectionLog{{
		ID: 1, TS: now.Add(-time.Minute).Format(time.RFC3339),
		FirstSeen: now.Add(-2 * time.Minute).Format(time.RFC3339),
		LastSeen:  now.Add(-time.Minute).Format(time.RFC3339),
		Mode:      "host", Direction: "outbound", Protocol: "tcp",
		ClientIP: "192.0.2.10", RemoteIP: "192.0.2.50",
		ServicePort: "443", DstHost: "host-observado",
		DNSSource: "dhcp", DNSConfidence: "high", Service: "HTTPS",
	}}}
	handler := NewConnectionsHandler(nil, store)
	// Simulate the same address being assigned later to another device.
	handler.hostIdentities.entries["192.0.2.50"] = hostIdentity{
		Name: "host-atual", Source: "dhcp", Confidence: "high", ObservedAt: now,
	}

	request := httptest.NewRequest(
		http.MethodGet,
		"/api/connections/history?minutes=10",
		nil,
	)
	response := httptest.NewRecorder()
	handler.GetHistory(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Connections    []ConnectionLog    `json:"connections"`
		DNSCorrelation DNSCorrelationInfo `json:"dns_correlation"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Connections) != 1 {
		t.Fatalf("history rows = %d, want 1", len(payload.Connections))
	}
	got := payload.Connections[0]
	if got.Domain != "" || got.RemoteHost != "host-observado" || got.RemoteHostSource != "dhcp" {
		t.Fatalf("historical identity was relabelled: %+v", got)
	}
	if got.LocalHost != "" {
		t.Fatalf("history must not invent the current local hostname: %+v", got)
	}
	if payload.DNSCorrelation.Fallback != "unbound-cache" {
		t.Fatalf("history omitted DNS correlation health: %+v", payload.DNSCorrelation)
	}
}

func TestGetHistoryIncludesIdentifiedFirewallEvents(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := &connectionTimelineStore{events: []model.FirewallEvent{{
		ID: "nft-1", Mode: model.ModeGateway, Direction: "local-inbound",
		Protocol: "tcp", Src: "203.0.113.8", Dst: "192.0.2.1", DstPort: "22",
		RuleID: "default-input", Action: "drop", Reason: "default-policy", Kind: "tcp-syn",
		Label:     "Tentativa TCP SYN bloqueada pela política padrão",
		FirstSeen: now.Add(-time.Minute), LastSeen: now.Add(-time.Minute), Count: 3, Bytes: 120,
	}}}
	handler := NewConnectionsHandler(nil, store)
	response := httptest.NewRecorder()
	handler.GetHistory(response, httptest.NewRequest(http.MethodGet, "/api/connections/history?minutes=10", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		FirewallEvents model.FirewallEventSnapshot `json:"firewall_events"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.FirewallEvents.Events) != 1 ||
		payload.FirewallEvents.Events[0].RuleName != "Default input policy" ||
		payload.FirewallEvents.Events[0].Count != 3 {
		t.Fatalf("unexpected firewall history: %+v", payload.FirewallEvents.Events)
	}
}

func TestGetHistoryPreservesIndependentDomainAndRemoteHost(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := &connectionTimelineStore{logs: []ConnectionLog{{
		ID: 1, TS: now.Add(-time.Minute).Format(time.RFC3339),
		LastSeen: now.Add(-time.Minute).Format(time.RFC3339),
		Mode:     "host", Direction: "outbound", Protocol: "tcp",
		ClientIP: "192.0.2.10", RemoteIP: "203.0.113.20", ServicePort: "443",
		DstHost: "api.example.test", Domain: "api.example.test",
		DNSSource: "dnstap", DNSConfidence: "high", DNSObservedAt: now.Add(-70 * time.Second).Format(time.RFC3339),
		RemoteHost: "edge-20.example.net", RemoteHostSource: "ptr", RemoteHostConfidence: "low",
		RemoteHostObservedAt: now.Add(-80 * time.Second).Format(time.RFC3339),
		LocalHost:            "secentral-test", Service: "HTTPS",
	}}}
	handler := NewConnectionsHandler(nil, store)
	response := httptest.NewRecorder()
	handler.GetHistory(response, httptest.NewRequest(http.MethodGet, "/api/connections/history?minutes=10", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Connections []ConnectionLog `json:"connections"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Connections) != 1 {
		t.Fatalf("history rows = %d, want 1", len(payload.Connections))
	}
	got := payload.Connections[0]
	if got.Domain != "api.example.test" || got.RemoteHost != "edge-20.example.net" ||
		got.DNSSource != "dnstap" || got.RemoteHostSource != "ptr" ||
		got.DNSObservedAt == "" || got.RemoteHostObservedAt == "" || got.LocalHost != "secentral-test" {
		t.Fatalf("domain and peer identity were not preserved independently: %+v", got)
	}
}

func TestServiceName(t *testing.T) {
	tests := []struct {
		protocol string
		port     string
		want     string
	}{
		{"tcp", "443", "HTTPS"},
		{"udp", "53", "DNS"},
		{"tcp", "8443", "TCP/8443"},
		{"icmp", "", "ICMP"},
	}
	for _, test := range tests {
		if got := serviceName(test.protocol, test.port); got != test.want {
			t.Errorf("serviceName(%q, %q) = %q, want %q", test.protocol, test.port, got, test.want)
		}
	}
}

func TestDNSQueryTypeNamesModernAddressRecords(t *testing.T) {
	for value, want := range map[uint16]string{1: "A", 28: "AAAA", 64: "SVCB", 65: "HTTPS"} {
		if got := dnsQueryTypeName(value); got != want {
			t.Errorf("dnsQueryTypeName(%d) = %q, want %q", value, got, want)
		}
	}
}

func TestFallbackPortsInbound(t *testing.T) {
	conn := ConnectionView{
		Direction:  "inbound",
		SrcPort:    "55000",
		DstPort:    "8443",
		RemotePort: "55000",
	}
	if got := fallbackClientPort(conn); got != "8443" {
		t.Fatalf("client port = %q, want 8443", got)
	}
	conn.ClientPort = fallbackClientPort(conn)
	if got := fallbackServicePort(conn); got != "8443" {
		t.Fatalf("service port = %q, want 8443", got)
	}
}

func TestCalculateConnectionStats(t *testing.T) {
	connections := []ConnectionView{
		{Protocol: "tcp", State: "ESTABLISHED", Direction: "outbound", Domain: "example.org"},
		{Protocol: "tcp", State: "SYN_SENT", Direction: "outbound"},
		{Protocol: "udp", Direction: "inbound", DNSFlow: true},
		{Protocol: "icmp", Direction: "local-inbound"},
	}
	stats := calculateConnectionStats(connections)
	if stats.Total != 4 || stats.TCP != 2 || stats.TCPEstablished != 1 ||
		stats.UDP != 1 || stats.Other != 1 {
		t.Fatalf("unexpected protocol stats: %+v", stats)
	}
	if stats.Outbound != 2 || stats.Inbound != 2 || stats.WithDomain != 1 || stats.DNSFlows != 1 {
		t.Fatalf("unexpected direction/DNS stats: %+v", stats)
	}
}

func TestPreferDomain(t *testing.T) {
	// The user-visible leaf alias (more labels) should be preferred over a
	// CDN canonical endpoint (fewer labels). Before this fix the logic was
	// reversed, causing CDN internal names like "akadns.net" to win over
	// brand names like "www.example.com".
	if !preferDomain("edge.example.org", "example.org") {
		t.Fatal("leaf alias with more labels should be preferred over shorter canonical")
	}
	if preferDomain("example.org", "edge.example.org") {
		t.Fatal("shorter domain with fewer labels should NOT be preferred over leaf alias")
	}
	// At equal label depth, the longer (more specific) name wins.
	if !preferDomain("very-long.example.org", "cdn.example.org") {
		t.Fatal("longer domain with same label count should be preferred for specificity")
	}
	// An empty current should always accept any candidate.
	if !preferDomain("example.org", "") {
		t.Fatal("any name should be preferred over empty current")
	}
	// Tiebreaker is lexicographic for determinism.
	if !preferDomain("aaa.example.org", "zzz.example.org") {
		t.Fatal("lexicographically smaller name should win tiebreaker")
	}
}

func TestCanUseForwardDNS(t *testing.T) {
	for _, direction := range []string{"outbound", "local-outbound", "lateral"} {
		if !canUseForwardDNS(direction) {
			t.Errorf("direction %q should permit forward DNS correlation", direction)
		}
	}
	for _, direction := range []string{"inbound", "local-inbound", "transit", "unknown"} {
		if canUseForwardDNS(direction) {
			t.Errorf("direction %q must not use forward DNS cache", direction)
		}
	}
}

func TestPreferDNSResolutionUpgradesConfidenceWithoutDowngrade(t *testing.T) {
	now := time.Now().UTC()
	low := dnsResolution{Name: "ptr.example", Source: "ptr", Confidence: "low", ObservedAt: now}
	medium := dnsResolution{Name: "cache.example", Source: "unbound-cache", Confidence: "medium", ObservedAt: now.Add(time.Second)}
	high := dnsResolution{Name: "client.example", Source: "dnstap", Confidence: "high", ObservedAt: now.Add(2 * time.Second)}

	if got := preferDNSResolution(dnsResolution{}, low); got.Name != low.Name {
		t.Fatalf("empty resolution did not accept low confidence candidate: %+v", got)
	}
	if got := preferDNSResolution(low, medium); got.Name != medium.Name || got.Confidence != "medium" {
		t.Fatalf("low confidence resolution was not upgraded to medium: %+v", got)
	}
	if got := preferDNSResolution(medium, high); got.Name != high.Name || got.Confidence != "high" {
		t.Fatalf("medium confidence resolution was not upgraded to high: %+v", got)
	}
	if got := preferDNSResolution(high, medium); got.Name != high.Name || got.Confidence != "high" {
		t.Fatalf("high confidence resolution was downgraded: %+v", got)
	}
	if got := preferDNSResolution(high, dnsResolution{}); got.Name != high.Name {
		t.Fatalf("empty candidate replaced an existing resolution: %+v", got)
	}
}

func TestResolveConnectionDNSUsesClientSpecificDnstap(t *testing.T) {
	index := dnsobserver.NewIndex()
	now := time.Now().UTC().Add(-time.Second)
	index.Add(dnsobserver.Observation{
		ClientIP:   "192.168.1.20",
		QueryName:  "alpha.example",
		QueryType:  1,
		AnswerIPs:  []string{"203.0.113.50"},
		CNAMEs:     []string{"edge.example"},
		ObservedAt: now,
		ExpiresAt:  now.Add(time.Minute),
	})
	index.Add(dnsobserver.Observation{
		ClientIP:   "192.168.1.30",
		QueryName:  "beta.example",
		QueryType:  1,
		AnswerIPs:  []string{"203.0.113.50"},
		ObservedAt: now,
		ExpiresAt:  now.Add(time.Minute),
	})
	handler := NewConnectionsHandler(nil, nil)
	handler.SetDNSObserver(index, nil, true)
	resolution := handler.resolveConnectionDNS(ConnectionView{
		Mode:      "gateway",
		Direction: "outbound",
		ClientIP:  "192.168.1.20",
		RemoteIP:  "203.0.113.50",
	}, now.Add(time.Second))
	if resolution.Name != "alpha.example" || resolution.Source != "dnstap" || resolution.Confidence != "high" {
		t.Fatalf("resolution = %+v", resolution)
	}
	if len(resolution.Aliases) != 1 || resolution.Aliases[0] != "edge.example" {
		t.Fatalf("aliases = %#v", resolution.Aliases)
	}
}

func TestResolveConnectionDNSGatewayLocalOutboundUsesLoopbackDnstap(t *testing.T) {
	index := dnsobserver.NewIndex()
	now := time.Now().UTC().Add(-time.Second)
	index.Add(dnsobserver.Observation{
		ClientIP:   "127.0.0.1",
		QueryName:  "debian.org",
		QueryType:  1,
		AnswerIPs:  []string{"194.71.11.122"},
		ObservedAt: now,
		ExpiresAt:  now.Add(time.Minute),
	})
	handler := NewConnectionsHandler(nil, nil)
	handler.SetDNSObserver(index, nil, true)
	resolution := handler.resolveConnectionDNS(ConnectionView{
		Mode:      "gateway",
		Direction: "local-outbound",
		ClientIP:  "172.16.50.43",
		RemoteIP:  "194.71.11.122",
	}, now.Add(time.Second))
	if resolution.Name != "debian.org" || resolution.Source != "dnstap" || resolution.Confidence != "high" {
		t.Fatalf("gateway local-outbound DNS resolution = %+v, want debian.org (dnstap/high)", resolution)
	}
}

func TestResolveConnectionDNSGatewayOutboundRejectsOtherClientFallback(t *testing.T) {
	index := dnsobserver.NewIndex()
	now := time.Now().UTC().Add(-time.Second)
	index.Add(dnsobserver.Observation{
		ClientIP:   "127.0.0.1",
		QueryName:  "jaruonline.com.br",
		QueryType:  1,
		AnswerIPs:  []string{"172.67.177.198"},
		ObservedAt: now,
		ExpiresAt:  now.Add(time.Minute),
	})
	handler := NewConnectionsHandler(nil, nil)
	handler.SetDNSObserver(index, nil, true)
	resolution := handler.resolveConnectionDNS(ConnectionView{
		Mode:      "gateway",
		Direction: "outbound",
		ClientIP:  "192.168.10.120",
		RemoteIP:  "172.67.177.198",
	}, now.Add(time.Second))
	if resolution.Name != "" {
		t.Fatalf("gateway flow inherited another client's DNS observation: %+v", resolution)
	}

	handler.unboundCache = map[string]dnsResolution{
		"172.67.177.198": {
			Name:       "jaruonline.com.br",
			Source:     "unbound-cache",
			Confidence: "medium",
			ObservedAt: now,
			ExpiresAt:  now.Add(time.Minute),
		},
	}
	resolution = handler.resolveConnectionDNS(ConnectionView{
		Mode:      "gateway",
		Direction: "outbound",
		ClientIP:  "192.168.10.120",
		RemoteIP:  "172.67.177.198",
	}, now.Add(time.Second))
	if resolution.Name != "jaruonline.com.br" || resolution.Source != "unbound-cache" || resolution.Confidence != "medium" {
		t.Fatalf("gateway cache fallback = %+v, want jaruonline.com.br (unbound-cache/medium)", resolution)
	}
}

func TestResolveConnectionDNSDoesNotUseForwardDataForInbound(t *testing.T) {
	index := dnsobserver.NewIndex()
	now := time.Now().UTC().Add(-time.Second)
	index.Add(dnsobserver.Observation{ClientIP: "192.168.1.20", QueryName: "wrong.example", AnswerIPs: []string{"203.0.113.50"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)})
	handler := NewConnectionsHandler(nil, nil)
	handler.SetDNSObserver(index, nil, true)
	resolution := handler.resolveConnectionDNS(ConnectionView{Mode: "gateway", Direction: "inbound", ClientIP: "192.168.1.20", RemoteIP: "203.0.113.50"}, now.Add(time.Second))
	if resolution.Name != "" {
		t.Fatalf("inbound connection received forward DNS result: %+v", resolution)
	}
}

func TestEvaluateConnectionPolicyDNSOverride(t *testing.T) {
	conn := ConnectionView{Domain: "www.google.com", DNSSource: "dnstap"}
	policy := evaluateConnectionPolicy(conn, nil,
		[]DNSOverride{{Domain: "google.com", Type: "black"}}, nil)
	if policy.Status != "blocked" || policy.Source != "dns" || policy.Name != "google.com" {
		t.Fatalf("unexpected DNS policy: %+v", policy)
	}

	policy = evaluateConnectionPolicy(conn, nil,
		[]DNSOverride{{Domain: "google.com", Type: "black"}},
		[]DNSOverride{{Domain: "www.google.com", Type: "white"}})
	if policy.Status != "allowed" {
		t.Fatalf("whitelist should override manual DNS block: %+v", policy)
	}

	conn.DNSSource = "ptr"
	policy = evaluateConnectionPolicy(conn, nil,
		[]DNSOverride{{Domain: "google.com", Type: "black"}}, nil)
	if policy.Status != "allowed" {
		t.Fatalf("PTR names must not be treated as queried domains: %+v", policy)
	}
}

func TestEvaluateConnectionPolicyQuickFirewallBlock(t *testing.T) {
	conn := ConnectionView{
		Mode: "host", Direction: "outbound", Protocol: "tcp",
		Src: "192.0.2.10", SrcPort: "50000", Dst: "203.0.113.20", DstPort: "443",
		ClientIP: "192.0.2.10", ClientPort: "50000", RemoteIP: "203.0.113.20", RemotePort: "443", ServicePort: "443",
	}
	rules := []FirewallRule{{
		Name: "Bloquear IP 203.0.113.20", Chain: "output", Protocol: "any",
		SrcAddr: "any", DstAddr: "203.0.113.20", Action: "drop", Enabled: true,
	}}
	policy := evaluateConnectionPolicy(conn, rules, nil, nil)
	if policy.Status != "blocked" || policy.Source != "firewall" {
		t.Fatalf("unexpected firewall policy: %+v", policy)
	}
}

func TestEvaluateConnectionPolicyIPv6Family(t *testing.T) {
	conn := ConnectionView{
		Mode: "host", Direction: "outbound", Protocol: "icmpv6",
		Src: "2001:db8::10", Dst: "2001:db8:ffff::20",
		ClientIP: "2001:db8::10", RemoteIP: "2001:db8:ffff::20",
	}
	rules := []FirewallRule{{
		Name: "Bloquear rede IPv6", Chain: "output", Family: "ipv6",
		Protocol: "icmp", SrcAddr: "any", DstAddr: "2001:db8:ffff::/48",
		Action: "drop", Enabled: true,
	}}
	policy := evaluateConnectionPolicy(conn, rules, nil, nil)
	if policy.Status != "blocked" || policy.Source != "firewall" {
		t.Fatalf("unexpected IPv6 firewall policy: %+v", policy)
	}

	rules[0].Family = "ipv4"
	policy = evaluateConnectionPolicy(conn, rules, nil, nil)
	if policy.Status != "allowed" {
		t.Fatalf("IPv4 rule must not match IPv6 connection: %+v", policy)
	}
}

func TestAddressAndPortPolicyMatching(t *testing.T) {
	if !addressMatches("203.0.113.0/24", "203.0.113.20") {
		t.Fatal("CIDR should match address")
	}
	if addressMatches("!203.0.113.0/24", "203.0.113.20") {
		t.Fatal("negated CIDR should not match address inside prefix")
	}
	if !portMatches("80,443,1000-2000", "443") || !portMatches("80,443,1000-2000", "1500") {
		t.Fatal("port list/range should match")
	}
	if portMatches("80,443", "22") {
		t.Fatal("unlisted port should not match")
	}
}

func TestNormalizeDNSResolutionUsesAliasAndClearsOrphanConfidence(t *testing.T) {
	resolved := normalizeDNSResolution(dnsResolution{
		Aliases:    []string{"", "Edge.Example.", "edge.example"},
		Source:     "dnstap",
		Confidence: "high",
	})
	if resolved.Name != "edge.example" {
		t.Fatalf("alias fallback name = %q", resolved.Name)
	}
	if len(resolved.Aliases) != 1 || resolved.Aliases[0] != "edge.example" {
		t.Fatalf("normalized aliases = %#v", resolved.Aliases)
	}
	if resolved.Source != "dnstap" || resolved.Confidence != "high" {
		t.Fatalf("valid correlation metadata was lost: %+v", resolved)
	}

	orphan := normalizeDNSResolution(dnsResolution{Source: "unbound-cache", Confidence: "medium"})
	if orphan.Name != "" || orphan.Source != "" || orphan.Confidence != "" {
		t.Fatalf("orphan confidence survived without a name: %+v", orphan)
	}
}

func TestDisplayablePTRNameRejectsSyntheticResolverAliases(t *testing.T) {
	for _, value := range []string{"_gateway", "_localdnsstub", "localhost", "localhost.localdomain", "node.localhost", "192.0.2.10"} {
		if displayablePTRName(value) {
			t.Errorf("%q must not be exposed as a remote hostname", value)
		}
	}
	for _, value := range []string{"host.example", "gateway.lan"} {
		if !displayablePTRName(value) {
			t.Errorf("%q should be accepted as a PTR hostname", value)
		}
	}
}
