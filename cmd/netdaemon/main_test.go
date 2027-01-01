package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/blocklist"
	"github.com/secentral/secentral/internal/model"
)

func TestParseDNSCache(t *testing.T) {
	input := `;rrset 4 1 0 8 3
example.org. 240 IN A 203.0.113.10
example.org. 240 IN AAAA 2001:db8::10
www.example.org. 120 IN CNAME example.org.
ignored.example. 60 IN MX 10 mail.example.
invalid.example. 60 IN A not-an-ip
msg example.org. IN A 32896 1 240 4 0 0 0 0
`
	generatedAt := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)
	snapshot, err := parseDNSCache(strings.NewReader(input), generatedAt)
	if err != nil {
		t.Fatalf("parseDNSCache: %v", err)
	}
	if !snapshot.GeneratedAt.Equal(generatedAt) {
		t.Fatalf("generated_at = %v, want %v", snapshot.GeneratedAt, generatedAt)
	}
	if snapshot.Truncated {
		t.Fatal("small input must not be marked truncated")
	}
	if len(snapshot.Records) != 3 {
		t.Fatalf("records = %d, want 3: %+v", len(snapshot.Records), snapshot.Records)
	}
	if snapshot.Records[0].Name != "example.org" || snapshot.Records[0].Data != "203.0.113.10" {
		t.Fatalf("unexpected A record: %+v", snapshot.Records[0])
	}
	if snapshot.Records[2].Type != "CNAME" || snapshot.Records[2].Data != "example.org" {
		t.Fatalf("unexpected CNAME record: %+v", snapshot.Records[2])
	}
}

func TestEmptyDNSCacheSnapshotUsesAnEmptyArray(t *testing.T) {
	generatedAt := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	snapshot := emptyDNSCacheSnapshot(generatedAt)
	if snapshot.Records == nil || len(snapshot.Records) != 0 {
		t.Fatalf("records = %#v, want a non-nil empty slice", snapshot.Records)
	}
	if !snapshot.GeneratedAt.Equal(generatedAt) {
		t.Fatalf("generated_at = %v, want %v", snapshot.GeneratedAt, generatedAt)
	}
}

func TestParseDNSStatsUsesOnlyRPZBlockActions(t *testing.T) {
	stats, err := parseDNSStats([]byte(`
total.num.queries=100
total.num.cachehits=60
total.num.cachemisses=40
num.answer.rcode.NXDOMAIN=37
num.rpz.action.nxdomain=12
num.rpz.action.nodata=5
num.rpz.action.drop=3
num.rpz.action.passthru=7
`))
	if err != nil {
		t.Fatal(err)
	}
	if stats["available"] != true ||
		stats["queries_total"] != 100 ||
		stats["cache_hits"] != 60 ||
		stats["cache_misses"] != 40 ||
		stats["blocked"] != 20 ||
		stats["allowed"] != 80 ||
		stats["hit_rate_pct"] != 60.0 {
		t.Fatalf("unexpected DNS statistics: %#v", stats)
	}
	// The raw Unbound counters overlap (for example, NXDOMAIN answers may also
	// be cache hits). The dashboard contract removes that overlap in priority
	// order so every query belongs to one and only one donut slice.
	if stats["category_cache"] != 55 ||
		stats["category_recursive"] != 0 ||
		stats["category_blocked"] != 20 ||
		stats["category_nxdomain"] != 25 {
		t.Fatalf("DNS donut categories are not exclusive: %#v", stats)
	}
	total := stats["category_cache"].(int) +
		stats["category_recursive"].(int) +
		stats["category_blocked"].(int) +
		stats["category_nxdomain"].(int)
	if total != stats["queries_total"] {
		t.Fatalf("DNS donut total = %d, want %v", total, stats["queries_total"])
	}
}

func TestParseDNSStatsAcceptsThreadScopedRPZCounters(t *testing.T) {
	stats, err := parseDNSStats([]byte(`
total.num.queries=25
total.num.cachehits=10
total.num.cachemisses=15
thread0.num.rpz.action.nxdomain=2
thread1.num.rpz.action.nxdomain=3
thread0.num.rpz.action.drop=1
thread1.num.rpz.action.passthru=4
`))
	if err != nil {
		t.Fatal(err)
	}
	if stats["blocked"] != 6 || stats["allowed"] != 19 {
		t.Fatalf("unexpected thread-scoped statistics: %#v", stats)
	}
}

func TestCounterRateHandlesReset(t *testing.T) {
	if got := counterRate(10, 16, 3); got != 2 {
		t.Fatalf("rate = %v, want 2", got)
	}
	if got := counterRate(16, 4, 3); got != 0 {
		t.Fatalf("reset rate = %v, want 0", got)
	}
}

func TestBlocklistPolicySignatureIsOrderIndependent(t *testing.T) {
	lists := []blocklist.ListDef{
		{ID: "one", URL: "https://example.test/one", Category: "dns", Format: blocklist.FormatHosts},
		{ID: "two", URL: "https://example.test/two", Category: "dns", Format: blocklist.FormatUBlock},
	}
	whitelist := map[string]struct{}{"allowed.example": {}}
	blacklist := map[string]struct{}{"blocked.example": {}}

	first := blocklistPolicySignature(lists, whitelist, blacklist)
	lists[0], lists[1] = lists[1], lists[0]
	second := blocklistPolicySignature(lists, whitelist, blacklist)
	if first != second {
		t.Fatalf("signature changed after source reordering: %q != %q", first, second)
	}

	lists[0].URL = "https://example.test/changed"
	if changed := blocklistPolicySignature(lists, whitelist, blacklist); changed == first {
		t.Fatal("signature did not change after a policy source changed")
	}
}

func TestCountCIDRFamilies(t *testing.T) {
	ipv4, ipv6 := countCIDRFamilies([]string{
		"192.0.2.0/24",
		"198.51.100.10",
		"2001:db8::/32",
		"2001:db8:ffff::10",
		"invalid",
	})
	if ipv4 != 2 || ipv6 != 2 {
		t.Fatalf("IPv4=%d IPv6=%d, want 2/2", ipv4, ipv6)
	}
}

func TestBlocklistCanaryStateMigratesLegacyCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist-domain-count")
	if err := os.WriteFile(path, []byte("20558\n"), 0644); err != nil {
		t.Fatal(err)
	}

	legacy, comparable, err := readBlocklistCanaryState(path)
	if err != nil {
		t.Fatal(err)
	}
	if comparable || legacy.DomainCount != 20558 {
		t.Fatalf("legacy state = %+v comparable=%v", legacy, comparable)
	}

	const signature = "policy-signature"
	if err := writeBlocklistCanaryState(path, 169944, signature); err != nil {
		t.Fatal(err)
	}
	current, comparable, err := readBlocklistCanaryState(path)
	if err != nil {
		t.Fatal(err)
	}
	if !comparable || current.DomainCount != 169944 ||
		current.PolicySignature != signature {
		t.Fatalf("current state = %+v comparable=%v", current, comparable)
	}
}

func TestBlocklistCanaryCountUsesThePolicySignature(t *testing.T) {
	previous := blocklistCanaryState{
		Version:         blocklistCanaryStateVersion,
		DomainCount:     20558,
		PolicySignature: "old-policy",
	}

	if err := blocklistCanaryCountError(
		previous,
		false,
		169944,
		"old-policy",
		false,
	); err != nil {
		t.Fatalf("legacy snapshot must recalibrate, got %v", err)
	}
	if err := blocklistCanaryCountError(
		previous,
		true,
		169944,
		"new-policy",
		false,
	); err != nil {
		t.Fatalf("changed policy must recalibrate, got %v", err)
	}
	if err := blocklistCanaryCountError(
		previous,
		true,
		169944,
		"old-policy",
		false,
	); err == nil {
		t.Fatal("same-policy growth above 300% must remain blocked")
	}
}

func TestConfigValidateOperatingModes(t *testing.T) {
	tests := []struct {
		name    string
		config  Config
		wantErr bool
	}{
		{
			name: "host",
			config: Config{
				SocketPath:         "/run/secentral/fw-daemon.sock",
				ModeSysctlPath:     "/etc/sysctl.d/99-secentral.conf",
				PrivilegedStateDir: "/var/lib/secentral-privileged",
				Mode:               model.ModeHost,
				Iface:              "eth0",
			},
		},
		{
			name: "gateway",
			config: Config{
				SocketPath:         "/run/secentral/fw-daemon.sock",
				ModeSysctlPath:     "/etc/sysctl.d/99-secentral.conf",
				PrivilegedStateDir: "/var/lib/secentral-privileged",
				Mode:               model.ModeGateway,
				WANIface:           "eth0",
				LANIface:           "eth1",
			},
		},
		{
			name: "invalid mode",
			config: Config{
				SocketPath:         "/run/secentral/fw-daemon.sock",
				ModeSysctlPath:     "/etc/sysctl.d/99-secentral.conf",
				PrivilegedStateDir: "/var/lib/secentral-privileged",
				Mode:               model.OperatingMode("router"),
				WANIface:           "eth0",
				LANIface:           "eth1",
			},
			wantErr: true,
		},
		{
			name: "host without interface",
			config: Config{
				SocketPath:         "/run/secentral/fw-daemon.sock",
				ModeSysctlPath:     "/etc/sysctl.d/99-secentral.conf",
				PrivilegedStateDir: "/var/lib/secentral-privileged",
				Mode:               model.ModeHost,
			},
			wantErr: true,
		},
		{
			name: "gateway same interfaces",
			config: Config{
				SocketPath:         "/run/secentral/fw-daemon.sock",
				ModeSysctlPath:     "/etc/sysctl.d/99-secentral.conf",
				PrivilegedStateDir: "/var/lib/secentral-privileged",
				Mode:               model.ModeGateway,
				WANIface:           "eth0",
				LANIface:           "eth0",
			},
			wantErr: true,
		},
		{
			name: "relative privileged state directory",
			config: Config{
				SocketPath:         "/run/secentral/fw-daemon.sock",
				ModeSysctlPath:     "/etc/sysctl.d/99-secentral.conf",
				PrivilegedStateDir: "var/lib/secentral-privileged",
				Mode:               model.ModeHost,
				Iface:              "eth0",
			},
			wantErr: true,
		},
		{
			name: "root privileged state directory",
			config: Config{
				SocketPath:         "/run/secentral/fw-daemon.sock",
				ModeSysctlPath:     "/etc/sysctl.d/99-secentral.conf",
				PrivilegedStateDir: "/",
				Mode:               model.ModeHost,
				Iface:              "eth0",
			},
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.config.Validate()
			if (err != nil) != test.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestAuthorizedIPCUID(t *testing.T) {
	if !isAuthorizedIPCUID(0, 1000) {
		t.Fatal("root must remain trusted by the local privileged daemon")
	}
	if !isAuthorizedIPCUID(1000, 1000) {
		t.Fatal("configured Manager UID must be accepted")
	}
	if isAuthorizedIPCUID(1001, 1000) {
		t.Fatal("unrelated group member UID must be rejected")
	}
}

func TestDecodePayloadStrictSchema(t *testing.T) {
	type payload struct {
		Name string `json:"name"`
	}

	tests := []struct {
		name    string
		input   json.RawMessage
		want    string
		wantErr bool
	}{
		{name: "valid", input: json.RawMessage(`{"name":"netdaemon"}`), want: "netdaemon"},
		{name: "empty", input: nil, wantErr: true},
		{name: "null", input: json.RawMessage(`null`), wantErr: true},
		{name: "unknown field", input: json.RawMessage(`{"name":"netdaemon","command":"rm"}`), wantErr: true},
		{name: "trailing document", input: json.RawMessage(`{"name":"netdaemon"} {"name":"other"}`), wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var decoded payload
			err := decodePayload(test.input, &decoded)
			if (err != nil) != test.wantErr {
				t.Fatalf("decodePayload() error = %v, wantErr %v", err, test.wantErr)
			}
			if err == nil && decoded.Name != test.want {
				t.Fatalf("decoded name = %q, want %q", decoded.Name, test.want)
			}
		})
	}
}

func TestDecodeOptionalPayload(t *testing.T) {
	type payload struct {
		Force bool `json:"force"`
	}

	var omitted payload
	if err := decodeOptionalPayload(nil, &omitted); err != nil {
		t.Fatalf("omitted optional payload: %v", err)
	}

	var valid payload
	if err := decodeOptionalPayload(json.RawMessage(`{"force":true}`), &valid); err != nil {
		t.Fatalf("valid optional payload: %v", err)
	}
	if !valid.Force {
		t.Fatal("optional payload was not decoded")
	}

	if err := decodeOptionalPayload(json.RawMessage(`null`), &valid); err == nil {
		t.Fatal("explicit null optional payload must be rejected")
	}
}

func TestParseAPTUpgradable(t *testing.T) {
	packages := parseAPTUpgradable(`Listing...
curl/noble-security 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]
linux-image-generic/noble-updates,noble-security 6.8.0-65.68 amd64 [upgradable from: 6.8.0-64.67]
malformed-line
curl/noble-security 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]
`)
	if len(packages) != 2 {
		t.Fatalf("packages = %d, want 2: %+v", len(packages), packages)
	}
	if packages[0].Name != "curl" || packages[0].Version != "8.5.0-2ubuntu10.6" || packages[0].Arch != "amd64" {
		t.Fatalf("unexpected first package: %+v", packages[0])
	}
	if packages[1].Name != "linux-image-generic" {
		t.Fatalf("packages are not sorted: %+v", packages)
	}
}

func TestAPTRefreshRunsInFreshTransientServiceWithoutDisablingAPTSandbox(t *testing.T) {
	args := aptRefreshSystemdArgs("/usr/bin/apt-get", "update", "-qq")
	joined := strings.Join(args, " ")
	for _, required := range []string{
		"--wait",
		"--pipe",
		"--collect",
		"--service-type=exec",
		"--property=NoNewPrivileges=no",
		"--property=PrivateTmp=yes",
		"--property=ProtectHome=yes",
		"--property=ProtectSystem=full",
		"--property=RuntimeMaxSec=130s",
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		"--setenv=APT_LISTCHANGES_FRONTEND=none",
		"--setenv=LC_ALL=C",
		"--setenv=LANG=C",
		"--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"/usr/bin/apt-get update -qq",
	} {
		if !strings.Contains(joined, required) {
			t.Fatalf("APT refresh transient unit missing %q: %s", required, joined)
		}
	}
	if strings.Contains(joined, "APT::Sandbox::User=root") {
		t.Fatalf("APT sandbox was disabled instead of preserving the _apt privilege drop: %s", joined)
	}
}

func TestCountSecurityUpdates(t *testing.T) {
	output := `Inst curl [8.5.0] (8.5.1 Ubuntu:24.04/noble-security [amd64])
Inst regular [1.0] (1.1 Ubuntu:24.04/noble-updates [amd64])
Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])
Conf curl (8.5.1 Ubuntu:24.04/noble-security [amd64])`
	if got := countSecurityUpdates(output); got != 2 {
		t.Fatalf("security updates = %d, want 2", got)
	}
}

func TestRenderModeSysctl(t *testing.T) {
	host := string(renderModeSysctl(model.ModeHost))
	if !strings.Contains(host, "net.ipv4.ip_forward = 0") ||
		!strings.Contains(host, "net.ipv6.conf.all.forwarding = 0") {
		t.Fatalf("host sysctl must disable forwarding:\n%s", host)
	}
	gateway := string(renderModeSysctl(model.ModeGateway))
	if !strings.Contains(gateway, "net.ipv4.ip_forward = 1") ||
		!strings.Contains(gateway, "net.ipv6.conf.all.forwarding = 0") ||
		!strings.Contains(gateway, "net.ipv6.conf.default.forwarding = 0") {
		t.Fatalf("gateway sysctl must enable only IPv4 forwarding during stabilization:\n%s", gateway)
	}
}

func TestVerifyConnectivityBaselineWithoutCanary(t *testing.T) {
	if err := verifyConnectivityBaseline(connectivityBaseline{}); err != nil {
		t.Fatalf("an isolated host without a pre-change baseline must not trigger rollback: %v", err)
	}
}

func TestReadIPCRequestFrameWaitsForEndOfOneRequestStream(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	type result struct {
		request Request
		err     error
	}
	done := make(chan result, 1)
	go func() {
		request, err := readIPCRequestFrame(server)
		done <- result{request: request, err: err}
	}()

	encoded, err := json.Marshal(Request{ID: "metrics-1", Action: "get_metrics"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(append(encoded, '\n')); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-done:
		t.Fatalf("request dispatched before the client ended its write stream: %+v err=%v", got.request, got.err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatal(got.err)
		}
		if got.request.ID != "metrics-1" || got.request.Action != "get_metrics" {
			t.Fatalf("request = %+v", got.request)
		}
	case <-time.After(time.Second):
		t.Fatal("request framing did not finish after EOF")
	}
}

func TestReadIPCRequestFrameAcceptsHalfClosedRequestWithoutNewline(t *testing.T) {
	encoded, err := json.Marshal(Request{ID: "metrics-2", Action: "get_metrics"})
	if err != nil {
		t.Fatal(err)
	}
	request, err := readIPCRequestFrame(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	if request.ID != "metrics-2" || request.Action != "get_metrics" {
		t.Fatalf("request = %+v", request)
	}
}

func TestReadIPCRequestFrameRejectsTrailingDocument(t *testing.T) {
	_, err := readIPCRequestFrame(strings.NewReader(
		`{"id":"one","action":"get_metrics"}` + "\n" +
			`{"id":"two","action":"get_metrics"}` + "\n",
	))
	if err == nil {
		t.Fatal("second newline-delimited JSON document was accepted")
	}
}

func TestShouldAuditIPCAction(t *testing.T) {
	if shouldAuditIPCAction("get_metrics") {
		t.Fatal("high-frequency metrics reads must not flood the privileged audit log")
	}
	if shouldAuditIPCAction("get_lynis_status") {
		t.Fatal("read-only Lynis status must not flood the privileged audit log")
	}
	if shouldAuditIPCAction("get_chkrootkit_status") {
		t.Fatal("read-only chkrootkit status must not flood the privileged audit log")
	}
	if shouldAuditIPCAction("get_vpn_overview") {
		t.Fatal("read-only VPN overview must not flood the privileged audit log")
	}
	for _, action := range []string{"apply_rules", "control_service", "restore_database", "run_diagnostic", "run_lynis_audit", "run_chkrootkit_scan", "apply_vpn_config", "control_vpn", "generate_vpn_peer_identity"} {
		if !shouldAuditIPCAction(action) {
			t.Fatalf("security-relevant action %q was not selected for audit logging", action)
		}
	}
}

func TestBlocklistUpdatePayloadAcceptsManagerMetadata(t *testing.T) {
	raw := json.RawMessage(`{
		"lists":[{
			"id":"spamhaus-drop",
			"name":"Spamhaus DROP",
			"url":"https://example.test/drop.txt",
			"category":"ip",
			"description":"Known malicious networks",
			"format":"cidr",
			"enabled":true,
			"last_fetched":"2026-08-05T15:00:00Z",
			"entry_count":123
		}],
		"overrides":[{"domain":"allowed.example","type":"white"}],
		"cache_only":true
	}`)
	var payload blocklistUpdatePayload
	if err := decodePayload(raw, &payload); err != nil {
		t.Fatalf("decodePayload rejected Manager blocklist metadata: %v", err)
	}
	if len(payload.Lists) != 1 || payload.Lists[0].Description == "" ||
		!payload.Lists[0].Enabled || payload.Lists[0].EntryCount != 123 || !payload.CacheOnly {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestResolvConfUsesLocalResolvedStub(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(regular, []byte("nameserver 127.0.0.53\noptions edns0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ok, err := resolvConfUsesLocalResolvedStubAt(regular)
	if err != nil || !ok {
		t.Fatalf("resolved regular file: ok=%v err=%v", ok, err)
	}

	if err := os.WriteFile(regular, []byte("nameserver 9.9.9.9\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ok, err = resolvConfUsesLocalResolvedStubAt(regular)
	if err != nil || ok {
		t.Fatalf("external resolver file: ok=%v err=%v", ok, err)
	}

	link := filepath.Join(dir, "resolved-link")
	if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", link); err != nil {
		t.Fatal(err)
	}
	ok, err = resolvConfUsesLocalResolvedStubAt(link)
	if err != nil || !ok {
		t.Fatalf("resolved symlink: ok=%v err=%v", ok, err)
	}
}

func TestParseUnboundTotalQueries(t *testing.T) {
	total, err := parseUnboundTotalQueries([]byte("thread0.num.queries=12\nthread1.num.queries=8\ntotal.num.queries=20\n"))
	if err != nil {
		t.Fatal(err)
	}
	if total != 20 {
		t.Fatalf("total queries = %d, want 20", total)
	}

	total, err = parseUnboundTotalQueries([]byte("thread0.num.queries=7\nthread1.num.queries=5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if total != 12 {
		t.Fatalf("thread query sum = %d, want 12", total)
	}

	if _, err := parseUnboundTotalQueries([]byte("total.num.cachehits=9\n")); err == nil {
		t.Fatal("missing query counter was accepted")
	}
}

func TestIPCOperationTimeoutsLeaveClientResponseMargin(t *testing.T) {
	tests := map[string]time.Duration{
		"get_metrics":                4 * time.Second,
		"apply_rules":                40 * time.Second,
		"apply_nat":                  12 * time.Second,
		"apply_general_settings":     17 * time.Second,
		"update_blocklists":          110 * time.Second,
		"update_suricata_rules":      9*time.Minute + 30*time.Second,
		"get_system_updates":         5 * time.Minute,
		"get_lynis_status":           12 * time.Second,
		"run_lynis_audit":            8 * time.Minute,
		"get_chkrootkit_status":      12 * time.Second,
		"run_chkrootkit_scan":        10 * time.Minute,
		"get_vpn_overview":           12 * time.Second,
		"apply_vpn_config":           40 * time.Second,
		"control_vpn":                20 * time.Second,
		"generate_vpn_peer_identity": 12 * time.Second,
		"start_unbound":              35 * time.Second,
		"ensure_unbound":             35 * time.Second,
		"reconcile_unbound":          35 * time.Second,
	}
	for action, want := range tests {
		if got := ipcOperationTimeout(action); got != want {
			t.Fatalf("ipcOperationTimeout(%q) = %s, want %s", action, got, want)
		}
	}
}

func TestRecoveryFirewallFollowsGatewayManagementAccess(t *testing.T) {
	cfg := Config{
		Mode:             model.ModeGateway,
		WANIface:         "wan0",
		LANIface:         "lan0",
		RecoverySSHPorts: "2222,22",
		ManagerPort:      1699,
	}
	rules := []model.FirewallRule{
		{ID: "def-web", Chain: model.ChainInput, Action: model.ActionPass, Enabled: true, SystemMatch: "management_wan_lan"},
		{ID: "def-ssh", Chain: model.ChainInput, Action: model.ActionPass, Enabled: true, SystemMatch: "management_wan_lan"},
	}
	data, err := renderRecoveryFirewall(cfg, rules)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		`iifname "wan0" tcp dport 22 counter accept`,
		`iifname "lan0" tcp dport 22 counter accept`,
		`iifname "wan0" tcp dport 2222 counter accept`,
		`iifname "lan0" tcp dport 2222 counter accept`,
		`iifname "wan0" tcp dport 1699 counter accept`,
		`iifname "lan0" tcp dport 1699 counter accept`,
		`policy drop`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("recovery policy missing %q:\n%s", want, text)
		}
	}

	rules[0].SystemMatch = "management_interface"
	rules[1].SystemMatch = "management_interface"
	data, err = renderRecoveryFirewall(cfg, rules)
	if err != nil {
		t.Fatal(err)
	}
	text = string(data)
	if strings.Contains(text, `iifname "wan0" tcp dport 1699 counter accept`) ||
		strings.Contains(text, `iifname "wan0" tcp dport 22 counter accept`) {
		t.Fatalf("LAN-only recovery policy still exposes administration on WAN:\n%s", text)
	}
	for _, want := range []string{`iifname "lan0" tcp dport 1699 counter accept`, `iifname "lan0" tcp dport 22 counter accept`} {
		if !strings.Contains(text, want) {
			t.Fatalf("LAN-only recovery policy missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, `iifname "lan0" tcp dport 1699 counter accept`) {
		t.Fatalf("LAN-only recovery policy lost LAN Manager continuity:\n%s", text)
	}
}

func TestRecoveryFirewallPreservesLegacyUnscopedGatewaySSH(t *testing.T) {
	cfg := Config{
		Mode:             model.ModeGateway,
		WANIface:         "wan0",
		LANIface:         "lan0",
		RecoverySSHPorts: "22",
		ManagerPort:      1699,
	}
	rules := []model.FirewallRule{{
		ID:          "def-ssh",
		Chain:       model.ChainInput,
		Action:      model.ActionPass,
		Enabled:     true,
		SystemMatch: "",
	}}
	data, err := renderRecoveryFirewall(cfg, rules)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, `tcp dport 22 counter accept`) {
		t.Fatalf("legacy Gateway recovery policy lost historical unscoped SSH continuity:\n%s", text)
	}
	if strings.Contains(text, `iifname "lan0" tcp dport 22 counter accept`) ||
		strings.Contains(text, `iifname "wan0" tcp dport 22 counter accept`) {
		t.Fatalf("legacy unscoped SSH rule was silently narrowed during recovery migration:\n%s", text)
	}
}

func TestRecoveryFirewallHostRejectsAmbiguousLegacySSH(t *testing.T) {
	cfg := Config{Mode: model.ModeHost, Iface: "eth0", RecoverySSHPorts: "22", ManagerPort: 1699}
	rules := []model.FirewallRule{{
		ID:          "def-ssh",
		Chain:       model.ChainInput,
		Action:      model.ActionPass,
		Enabled:     true,
		SystemMatch: "",
	}}
	data, err := renderRecoveryFirewall(cfg, rules)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "tcp dport 22 counter accept") {
		t.Fatalf("Host recovery synthesized SSH from an ambiguous legacy rule:\n%s", data)
	}
}

func TestRecoveryFirewallHostFollowsConfirmedIsolationState(t *testing.T) {
	cfg := Config{Mode: model.ModeHost, Iface: "eth0", RecoverySSHPorts: "22", ManagerPort: 1699}
	rules := []model.FirewallRule{
		{ID: "def-icmp", Chain: model.ChainInput, Action: model.ActionPass, Enabled: false},
		{ID: "def-ssh", Chain: model.ChainInput, Protocol: "tcp", DstPort: "2222", Action: model.ActionPass, Enabled: false, SystemMatch: "management_interface"},
		{ID: "def-web", Chain: model.ChainInput, Protocol: "tcp", DstPort: "1699", Action: model.ActionPass, Enabled: false, SystemMatch: "management_interface"},
		{ID: "def-dhcp", Chain: model.ChainInput, Protocol: "udp", SrcPort: "67", DstPort: "68", Action: model.ActionPass, Enabled: true, SystemMatch: "management_interface"},
		{ID: "def-dhcp6", Chain: model.ChainInput, Protocol: "udp", SrcPort: "547", DstPort: "546", Action: model.ActionPass, Enabled: true, SystemMatch: "management_interface"},
	}
	data, err := renderRecoveryFirewall(cfg, rules)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, forbidden := range []string{"tcp dport 2222", "tcp dport 1699", "ip protocol icmp counter accept", "ip6 nexthdr icmpv6 counter accept"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("isolated Host recovery unexpectedly opened %q:\n%s", forbidden, text)
		}
	}
	for _, want := range []string{
		`iifname "eth0" icmpv6 type { 1, 2, 3, 4, 134, 135, 136 } counter accept`,
		`iifname "eth0" udp sport 67 udp dport 68 counter accept`,
		`iifname "eth0" udp sport 547 udp dport 546 counter accept`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("isolated Host recovery missing %q:\n%s", want, text)
		}
	}

	rules[0].Enabled = true
	rules[1].Enabled = true
	rules[2].Enabled = true
	data, err = renderRecoveryFirewall(cfg, rules)
	if err != nil {
		t.Fatal(err)
	}
	text = string(data)
	for _, want := range []string{
		`iifname "eth0" tcp dport 2222 counter accept`,
		`iifname "eth0" tcp dport 1699 counter accept`,
		`ip protocol icmp counter accept`,
		`ip6 nexthdr icmpv6 counter accept`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("confirmed Host recovery opening missing %q:\n%s", want, text)
		}
	}
}

func TestPersistRecoveryFirewallReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	fakeNft := filepath.Join(dir, "nft")
	if err := os.WriteFile(fakeNft, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECENTRAL_NFT_BINARY", fakeNft)
	path := filepath.Join(dir, "nftables.conf")
	if err := os.WriteFile(path, []byte("old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Mode:                 model.ModeHost,
		Iface:                "eth0",
		RecoveryNftablesPath: path,
		RecoverySSHPorts:     "22",
		ManagerPort:          1699,
	}
	rules := []model.FirewallRule{{
		ID:          "def-web",
		Chain:       model.ChainInput,
		Action:      model.ActionPass,
		Enabled:     true,
		SystemMatch: "management_interface",
	}}
	if err := persistRecoveryFirewall(path, cfg, rules); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `iifname "eth0" tcp dport 1699 counter accept`) {
		t.Fatalf("persisted policy missing host management rule:\n%s", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("mode = %o, want 600", got)
	}
}

func TestRecoveryFirewallOmitsDisabledManagementRule(t *testing.T) {
	cfg := Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0", RecoverySSHPorts: "22", ManagerPort: 1699}
	rules := []model.FirewallRule{{ID: "def-web", Chain: model.ChainInput, Action: model.ActionPass, Enabled: false, SystemMatch: "management_wan_lan"}}
	data, err := renderRecoveryFirewall(cfg, rules)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "recovery Manager continuity") {
		t.Fatalf("disabled def-web must not be re-opened by recovery policy:\n%s", data)
	}
}

func TestRecoveryFirewallScopesGatewayDHCP(t *testing.T) {
	cfg := Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0", RecoverySSHPorts: "22",
		ManagerPort: 1699, RecoveryLANDHCPEnabled: true}
	data, err := renderRecoveryFirewall(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		`iifname "wan0" udp sport 67 udp dport 68 counter accept`,
		`iifname "lan0" udp sport 68 udp dport 67 counter accept`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("recovery policy missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "    udp sport 67 udp dport 68 accept") {
		t.Fatalf("Gateway recovery DHCP client is not interface-scoped:\n%s", text)
	}
	if strings.Contains(text, "udp sport 547 udp dport 546") {
		t.Fatalf("Gateway recovery policy unexpectedly enables DHCPv6 before IPv6 provisioning:\n%s", text)
	}

	cfg.RecoveryLANDHCPEnabled = false
	data, err = renderRecoveryFirewall(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `udp sport 68 udp dport 67`) {
		t.Fatalf("disabled LAN DHCP was reopened by recovery policy:\n%s", data)
	}
}

func TestRecoveryLANDHCPStatePersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	if err := persistRecoveryLANDHCPState(dir, true); err != nil {
		t.Fatal(err)
	}
	enabled, found, err := loadRecoveryLANDHCPState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !found || !enabled {
		t.Fatalf("state found=%v enabled=%v, want true/true", found, enabled)
	}
	if err := persistRecoveryLANDHCPState(dir, false); err != nil {
		t.Fatal(err)
	}
	enabled, found, err = loadRecoveryLANDHCPState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !found || enabled {
		t.Fatalf("state found=%v enabled=%v, want true/false", found, enabled)
	}
	info, err := os.Stat(recoveryLANDHCPStatePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("mode = %o, want 600", got)
	}
}

func TestPersistRecoveryFirewallValidatesBeforeReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nftables.conf")
	if err := os.WriteFile(path, []byte("old-policy\\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fakeNft := filepath.Join(dir, "nft-fail")
	if err := os.WriteFile(fakeNft, []byte("#!/bin/sh\\necho invalid >&2\\nexit 1\\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECENTRAL_NFT_BINARY", fakeNft)
	cfg := Config{Mode: model.ModeHost, Iface: "eth0", RecoverySSHPorts: "22", ManagerPort: 1699}
	if err := persistRecoveryFirewall(path, cfg, nil); err == nil {
		t.Fatal("expected nft --check failure")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old-policy\\n" {
		t.Fatalf("invalid policy replaced the persistent file: %q", data)
	}
}
