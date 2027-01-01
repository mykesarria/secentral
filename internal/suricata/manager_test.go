package suricata

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func TestPrepareConfigRestoresAllManagedFilesAfterStrictValidationFailure(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	fakeSuricata := filepath.Join(binDir, "suricata")
	if err := os.WriteFile(fakeSuricata, []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	paths := Paths{
		ConfigFile:    filepath.Join(root, "suricata.yaml"),
		RulesDir:      filepath.Join(root, "rules"),
		LogDir:        filepath.Join(root, "logs"),
		Environment:   filepath.Join(root, "suricata.env"),
		ServiceDropIn: filepath.Join(root, "secentral.conf"),
	}
	previous := map[string]string{
		paths.ConfigFile:    "previous config\n",
		paths.Environment:   "previous environment\n",
		paths.ServiceDropIn: "previous drop-in\n",
	}
	for path, contents := range previous {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config := model.SuricataConfig{
		Mode: "ids", Profile: "essential", Interface: "enp1s0",
		HomeNetworks: []string{"192.0.2.0/24"}, MaxPending: 1024,
	}
	if err := PrepareConfig(context.Background(), config, paths); err == nil {
		t.Fatal("PrepareConfig accepted a configuration rejected by Suricata")
	}
	for path, expected := range previous {
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(contents) != expected {
			t.Fatalf("%s was not restored: got %q, want %q", path, contents, expected)
		}
	}
}

func TestValidateConfigSupportsIPv4AndIPv6HomeNet(t *testing.T) {
	config := model.SuricataConfig{
		Mode: "ids", Profile: "balanced", Interface: "enp1s0",
		HomeNetworks: []string{"192.168.10.0/24", "fd00:10::/64"},
		MaxPending:   1024,
	}
	if err := ValidateConfig(config); err != nil {
		t.Fatalf("ValidateConfig returned an error: %v", err)
	}
	config.HomeNetworks = []string{"192.168.10.999/24"}
	if err := ValidateConfig(config); err == nil {
		t.Fatal("ValidateConfig accepted an invalid HOME_NET")
	}
}

func TestCountRulesIgnoresCommentsAndDisabledRules(t *testing.T) {
	directory := t.TempDir()
	contents := []byte(`# comment
alert tcp any any -> any 22 (msg:"test"; sid:1;)
# alert tcp any any -> any 80 (msg:"disabled"; sid:2;)
drop udp any any -> any 53 (msg:"drop"; sid:3;)
`)
	if err := os.WriteFile(filepath.Join(directory, "suricata.rules"), contents, 0600); err != nil {
		t.Fatal(err)
	}
	count, err := CountRules(directory)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("CountRules = %d, want 2", count)
	}
	total, blocking, err := CountRuleActions(directory)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || blocking != 1 {
		t.Fatalf("CountRuleActions = (%d, %d), want (2, 1)", total, blocking)
	}
}

func TestDropPolicyPreservesAlertsInIDS(t *testing.T) {
	policy := dropPolicy(model.SuricataConfig{Mode: "ids", Profile: "strict"})
	if strings.Contains(policy, "metadata:") || strings.Contains(policy, "re:classtype") {
		t.Fatalf("IDS policy unexpectedly converts rules to drop: %q", policy)
	}
}

func TestDropPolicyEscalatesConservativelyByProfile(t *testing.T) {
	essential := dropPolicy(model.SuricataConfig{Mode: "ips", Profile: "essential"})
	balanced := dropPolicy(model.SuricataConfig{Mode: "ips", Profile: "balanced"})
	strict := dropPolicy(model.SuricataConfig{Mode: "ips", Profile: "strict"})
	if !strings.Contains(essential, "signature_severity\\s+Critical") || strings.Contains(essential, "signature_severity\\s+Major") {
		t.Fatalf("unexpected essential policy: %q", essential)
	}
	if !strings.Contains(balanced, "signature_severity\\s+Major") || strings.Contains(balanced, "classtype:") {
		t.Fatalf("unexpected balanced policy: %q", balanced)
	}
	if !strings.Contains(strict, "signature_severity\\s+Major") || !strings.Contains(strict, "classtype:") {
		t.Fatalf("unexpected strict policy: %q", strict)
	}
	for name, policy := range map[string]string{"essential": essential, "balanced": balanced, "strict": strict} {
		if !strings.Contains(policy, "deployment\\s+alert_only") {
			t.Fatalf("%s policy can promote alert_only rules: %q", name, policy)
		}
	}
}

func TestSupportsNFQReadsBuildInfo(t *testing.T) {
	if !supportsNFQ("Features:\n  NFQ support: yes\n") {
		t.Fatal("NFQ support was not detected")
	}
	if supportsNFQ("NFQ support: no") {
		t.Fatal("disabled NFQ support was reported as available")
	}
}

func TestReadAlertsReturnsNewestFirstAndNormalizesAction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	contents := []byte(`{"timestamp":"2026-08-03T10:00:00.000000-04:00","event_type":"alert","src_ip":"192.0.2.10","src_port":42300,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"action":"allowed","signature_id":1001,"signature":"first","category":"test","severity":2}}
{"timestamp":"2026-08-03T10:01:00.000000-04:00","event_type":"flow","src_ip":"192.0.2.10"}
{"timestamp":"2026-08-03T10:02:00.000000-04:00","event_type":"alert","src_ip":"192.0.2.11","dest_ip":"198.51.100.21","proto":"UDP","alert":{"action":"blocked","signature_id":1002,"signature":"second","category":"malware","severity":1}}
`)
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	alerts, err := ReadAlerts(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 2 {
		t.Fatalf("ReadAlerts returned %d alerts, want 2", len(alerts))
	}
	if alerts[0].Signature != "second" || alerts[0].Action != "blocked" {
		t.Fatalf("unexpected newest alert: %#v", alerts[0])
	}
	if alerts[1].Action != "allowed" {
		t.Fatalf("unexpected normalized action: %q", alerts[1].Action)
	}
}

func TestReadAlertsAcceptsSuricataNumericTimezoneWithoutColon(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	contents := []byte(`{"timestamp":"2026-08-03T14:24:24.123456-0400","event_type":"alert","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","alert":{"action":"allowed","signature_id":1001,"signature":"timezone","category":"test","severity":3}}
`)
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	alerts, err := ReadAlerts(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("ReadAlerts returned %d alerts, want 1", len(alerts))
	}
	if alerts[0].Timestamp.IsZero() || alerts[0].Timestamp.Year() != 2026 {
		t.Fatalf("unexpected timestamp: %v", alerts[0].Timestamp)
	}
}

func TestParseEVETimestampRejectsMalformedValue(t *testing.T) {
	if _, err := parseEVETimestamp("not-a-timestamp"); err == nil {
		t.Fatal("malformed EVE timestamp was accepted")
	}
}

func TestNormalizeActionPrefersFinalVerdict(t *testing.T) {
	if action := normalizeAction("allowed", "drop"); action != "blocked" {
		t.Fatalf("final drop verdict normalized as %q", action)
	}
	if action := normalizeAction("blocked", "pass"); action != "allowed" {
		t.Fatalf("final pass verdict normalized as %q", action)
	}
}

func TestDisabledRulesPolicyCoversIndustrialDistributionEvents(t *testing.T) {
	policy := disabledRulesPolicy()
	for _, required := range []string{
		"group:dnp3-events.rules", "group:modbus-events.rules",
		"2270000", "2270004", "2250001", "2250009",
	} {
		if !strings.Contains(policy, required+"\n") {
			t.Errorf("compatibility policy is missing %q", required)
		}
	}
}

func TestQueryAlertsReadsRotationsFiltersAndPaginates(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "suricata-eve.json")
	current := `{"timestamp":"2026-08-03T10:03:00Z","event_type":"alert","src_ip":"192.0.2.13","dest_ip":"198.51.100.23","proto":"TCP","alert":{"action":"allowed","signature_id":1004,"signature":"newest info","category":"test","severity":3}}
{"timestamp":"2026-08-03T10:02:00Z","event_type":"alert","src_ip":"192.0.2.12","dest_ip":"198.51.100.22","proto":"TCP","alert":{"action":"blocked","signature_id":1003,"signature":"blocked critical","category":"malware","severity":1}}
`
	if err := os.WriteFile(path, []byte(current), 0600); err != nil {
		t.Fatal(err)
	}
	rotated := `{"timestamp":"2026-08-03T10:01:00Z","event_type":"alert","src_ip":"192.0.2.11","dest_ip":"198.51.100.21","proto":"UDP","alert":{"action":"allowed","signature_id":1002,"signature":"older medium","category":"test","severity":2}}
`
	if err := os.WriteFile(path+".1", []byte(rotated), 0600); err != nil {
		t.Fatal(err)
	}
	gzipFile, err := os.Create(path + ".2.gz")
	if err != nil {
		t.Fatal(err)
	}
	gzipWriter := gzip.NewWriter(gzipFile)
	_, err = gzipWriter.Write([]byte(`{"timestamp":"2026-08-03T10:00:00Z","event_type":"alert","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","alert":{"action":"blocked","signature_id":1001,"signature":"oldest critical","category":"malware","severity":1}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipFile.Close(); err != nil {
		t.Fatal(err)
	}

	since := time.Date(2026, 8, 3, 9, 0, 0, 0, time.UTC)
	until := time.Date(2026, 8, 3, 11, 0, 0, 0, time.UTC)
	page, err := QueryAlerts(path, model.SuricataAlertQuery{
		Since: since, Until: until, Limit: 2, Offset: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page.PeriodTotal != 4 || page.PeriodBlocked != 2 || page.Total != 4 {
		t.Fatalf("unexpected totals: %#v", page)
	}
	if page.FilesRead != 3 || len(page.Alerts) != 2 || page.Alerts[0].SignatureID != 1003 || page.Alerts[1].SignatureID != 1002 {
		t.Fatalf("unexpected page: %#v", page)
	}

	filtered, err := QueryAlerts(path, model.SuricataAlertQuery{
		Since: since, Until: until, Limit: 10,
		Severity: "high", Action: "blocked", Search: "malware",
	})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Total != 2 || len(filtered.Alerts) != 2 {
		t.Fatalf("unexpected filtered alerts: %#v", filtered)
	}
}

func TestQueryAlertsReturnsAnEmptyArrayForAPeriodWithoutEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "suricata-eve.json")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 8, 3, 9, 0, 0, 0, time.UTC)
	page, err := QueryAlerts(path, model.SuricataAlertQuery{
		Since: since, Until: since.Add(time.Hour), Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page.Alerts == nil {
		t.Fatal("empty Suricata alert page must contain a non-nil alerts slice")
	}
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"alerts":[]`)) {
		t.Fatalf("empty alert page encoded with an unstable contract: %s", encoded)
	}
}

func TestMergeManagedLocalRulesPreservesCustomRulesAndAddsSingleDoTCanary(t *testing.T) {
	custom := []byte("# user rules\nalert tcp any any -> any 22 (msg:\"custom\"; sid:9000001; rev:1;)\n")
	first, err := mergeManagedLocalRules(custom)
	if err != nil {
		t.Fatal(err)
	}
	second, err := mergeManagedLocalRules(first)
	if err != nil {
		t.Fatal(err)
	}
	text := string(second)
	if !strings.Contains(text, "sid:9000001") {
		t.Fatal("custom local rule was removed")
	}
	if strings.Count(text, "sid:9900001") != 1 || strings.Count(text, managedLocalRulesBegin) != 1 {
		t.Fatalf("managed DoT canary was not idempotent: %s", text)
	}
}

func TestReadCaptureStatsReturnsLatestFreshEVEStats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	contents := `{"timestamp":"2026-08-07T15:00:00-04:00","event_type":"stats","stats":{"decoder":{"pkts":100},"capture":{"kernel_packets":95,"kernel_drops":5},"detect":{"alert":2}}}
{"timestamp":"2026-08-07T15:00:10-04:00","event_type":"stats","stats":{"decoder":{"pkts":250},"capture":{"kernel_packets":245,"kernel_drops":5},"detect":{"alert":4}}}
`
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 7, 19, 0, 30, 0, time.UTC)
	stats, err := ReadCaptureStats(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if !stats.Available || !stats.Fresh || stats.DecoderPackets != 250 || stats.KernelPackets != 245 || stats.KernelDrops != 5 || stats.EngineAlerts != 4 {
		t.Fatalf("unexpected capture stats: %+v", stats)
	}
}

func TestDetectSuricataUpdateWarningsRecognizesSilentFallback(t *testing.T) {
	warnings := detectSuricataUpdateWarnings("Failed to fetch https://rules.example/rules.tar.gz\nWarning: No index exists, will use bundled index")
	if len(warnings) < 2 {
		t.Fatalf("degraded feed output was not classified: %#v", warnings)
	}
	if got := detectSuricataUpdateWarnings("Done. 42000 rules written."); len(got) != 0 {
		t.Fatalf("healthy update produced warnings: %#v", got)
	}
}

func TestParseAvailableSuricataSourcesUsesOnlyRecognizedCatalogIDs(t *testing.T) {
	output := `Name: et/open
Vendor: Proofpoint
Name: oisf/trafficid
Name: ptrules/open
Name: unknown/vendor
`
	available := parseAvailableSuricataSources(output)
	for _, id := range []string{"et/open", "oisf/trafficid", "ptrules/open"} {
		if _, ok := available[id]; !ok {
			t.Fatalf("expected %s to be discovered in %#v", id, available)
		}
	}
	if _, ok := available["unknown/vendor"]; ok {
		t.Fatal("unmanaged source escaped the allowlist")
	}
}

func TestUpdateRulesSkipsSelectedSourceAbsentFromBundledCatalog(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	fakeSuricata := filepath.Join(binDir, "suricata")
	if err := os.WriteFile(fakeSuricata, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	fakeUpdate := filepath.Join(binDir, "suricata-update")
	updateScript, err := os.ReadFile(filepath.Join("testdata", "fake-suricata-update.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeUpdate, []byte(updateScript), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	paths := Paths{
		ConfigFile:    filepath.Join(root, "suricata.yaml"),
		RulesDir:      filepath.Join(root, "rules"),
		LogDir:        filepath.Join(root, "logs"),
		Environment:   filepath.Join(root, "suricata.env"),
		ServiceDropIn: filepath.Join(root, "suricata.conf"),
	}
	config := model.SuricataConfig{
		Mode: "ids", Profile: "strict", Interface: "enp1s0",
		HomeNetworks: []string{"192.168.0.0/16"}, MaxPending: 1024,
	}
	result, _, err := UpdateRules(context.Background(), []string{"et/open", "ptrules/open"}, config, paths)
	if err != nil {
		t.Fatalf("UpdateRules failed because one selected source was absent from the bundled catalog: %v", err)
	}
	if !result.Degraded {
		t.Fatal("catalog fallback should be reported as degraded")
	}
	joined := strings.Join(result.Warnings, "\n")
	if !strings.Contains(joined, "ptrules/open") || !strings.Contains(joined, "catálogo online") {
		t.Fatalf("missing source/catalog warnings: %#v", result.Warnings)
	}
	localRules, err := os.ReadFile(filepath.Join(paths.RulesDir, "local.rules"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(localRules), "sid:9900001") {
		t.Fatal("managed DoT canary was not preserved by a degraded source update")
	}
}

func TestWriteConfigDisablesSystemdRestartLoop(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	fakeSuricata := filepath.Join(binDir, "suricata")
	if err := os.WriteFile(fakeSuricata, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	paths := Paths{
		ConfigFile: filepath.Join(root, "suricata.yaml"), RulesDir: filepath.Join(root, "rules"),
		LogDir: filepath.Join(root, "logs"), Environment: filepath.Join(root, "suricata.env"),
		ServiceDropIn: filepath.Join(root, "suricata.conf"),
	}
	config := model.SuricataConfig{
		Mode: "ids", Profile: "essential", Interface: "enp1s0",
		HomeNetworks: []string{"192.168.0.0/16"}, MaxPending: 1024,
	}
	if err := WriteConfig(config, paths); err != nil {
		t.Fatal(err)
	}
	dropIn, err := os.ReadFile(paths.ServiceDropIn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dropIn), "Restart=no") || strings.Contains(string(dropIn), "Restart=on-failure") {
		t.Fatalf("managed Suricata unit still hides startup failures in a restart loop:\n%s", dropIn)
	}
	if !strings.Contains(string(dropIn), "RuntimeDirectory=suricata") || strings.Contains(string(dropIn), "RuntimeDirectory=secentral-suricata") {
		t.Fatalf("managed Suricata unit must use the packaged runtime directory:\n%s", dropIn)
	}
	if strings.Contains(string(dropIn), "--unix-socket") {
		t.Fatalf("managed Suricata unit must not select UNIX_SOCKET capture mode; unix-command in YAML owns the control socket:\n%s", dropIn)
	}
	environment, err := os.ReadFile(paths.Environment)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(environment)) != `SURICATA_CAPTURE_ARGS="--af-packet"` {
		t.Fatalf("IDS environment must explicitly select AF_PACKET capture: %q", environment)
	}
	if !strings.Contains(string(dropIn), "--set unix-command.enabled=yes") ||
		!strings.Contains(string(dropIn), "--set unix-command.filename="+controlSocketConfigValue) {
		t.Fatalf("managed Suricata unit must pin the standard-mode command socket without --unix-socket:\n%s", dropIn)
	}
	if strings.Contains(string(dropIn), "$SURICATA_CAPTURE_ARGS") || strings.Contains(string(dropIn), "EnvironmentFile=") {
		t.Fatalf("managed Suricata unit must not rely on environment expansion for capture mode:\n%s", dropIn)
	}
	if !strings.Contains(string(dropIn), " --af-packet") {
		t.Fatalf("IDS ExecStart must explicitly select AF_PACKET capture:\n%s", dropIn)
	}
}

func TestWriteConfigSelectsNFQForIPS(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	fakeSuricata := filepath.Join(binDir, "suricata")
	if err := os.WriteFile(fakeSuricata, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	paths := Paths{
		ConfigFile: filepath.Join(root, "suricata.yaml"), RulesDir: filepath.Join(root, "rules"),
		LogDir: filepath.Join(root, "logs"), Environment: filepath.Join(root, "suricata.env"),
		ServiceDropIn: filepath.Join(root, "suricata.conf"),
	}
	config := model.SuricataConfig{
		Mode: "ips", Profile: "essential", Interface: "enp1s0",
		HomeNetworks: []string{"192.168.0.0/16"}, MaxPending: 1024,
	}
	if err := WriteConfig(config, paths); err != nil {
		t.Fatal(err)
	}
	environment, err := os.ReadFile(paths.Environment)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(environment)) != `SURICATA_CAPTURE_ARGS="-q 0"` {
		t.Fatalf("IPS environment must explicitly select NFQUEUE 0: %q", environment)
	}
	dropIn, err := os.ReadFile(paths.ServiceDropIn)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dropIn), "$SURICATA_CAPTURE_ARGS") || !strings.Contains(string(dropIn), " -q 0") {
		t.Fatalf("IPS ExecStart must explicitly select NFQUEUE 0 without environment expansion:\n%s", dropIn)
	}
}
