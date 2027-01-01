package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func TestSecurityFindingsNormalizeWithoutCorrelating(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "security-findings.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	lynis := model.LynisScanResult{
		Status: "completed", StartedAt: now.Add(-time.Minute).Format(time.RFC3339), CompletedAt: now.Format(time.RFC3339),
		DurationMS: 60_000, Version: "3.1.4", OperatingMode: "host", HardeningIndex: 82, TestsPerformed: 200,
		WarningCount: 1, SuggestionCount: 1, ReportBytes: 2048,
		Findings: []model.LynisFinding{
			{Kind: "warning", TestID: "SSH-7408", Message: "SSH setting requires review", Context: "/etc/ssh/sshd_config"},
			{Kind: "suggestion", TestID: "AUTH-9282", Message: "Consider additional hardening"},
		},
	}
	if _, err := db.SaveLynisRun(lynis); err != nil {
		t.Fatal(err)
	}
	// Persist the same source observation in another run. S6 must not collapse it.
	lynis.StartedAt = now.Add(time.Minute).Format(time.RFC3339)
	lynis.CompletedAt = now.Add(2 * time.Minute).Format(time.RFC3339)
	if _, err := db.SaveLynisRun(lynis); err != nil {
		t.Fatal(err)
	}
	chk := model.ChkrootkitScanResult{
		Status: "completed", StartedAt: now.Add(-2 * time.Minute).Format(time.RFC3339), CompletedAt: now.Add(-time.Minute).Format(time.RFC3339),
		DurationMS: 60_000, Version: "0.59", OperatingMode: "host", TestsChecked: 20, CleanCount: 18, SignalCount: 1, IncompleteCount: 1,
		Findings: []model.ChkrootkitFinding{
			{Kind: "infected_indicator", Test: "chk_syslog", Message: "INFECTED indicator returned"},
			{Kind: "not_tested", Test: "chk_wtmpx", Message: "not tested"},
		},
	}
	if _, err := db.SaveChkrootkitRun(chk); err != nil {
		t.Fatal(err)
	}

	findings, truncated, err := db.ListSecurityFindings(model.SecurityFindingQuery{
		Since: now.Add(-time.Hour), Until: now.Add(time.Hour), Source: "all", Class: "all", Severity: "all", Status: "all", Limit: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Fatal("unexpected truncation")
	}
	if len(findings) != 6 {
		t.Fatalf("findings = %d, want 6 (repeated runs must remain separate in S6)", len(findings))
	}

	mediumLynis, _, err := db.ListSecurityFindings(model.SecurityFindingQuery{
		Since: now.Add(-time.Hour), Until: now.Add(time.Hour), Source: "lynis", Class: "posture", Severity: "medium", Status: "review_required", Limit: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(mediumLynis) != 2 {
		t.Fatalf("normalized Lynis warnings = %d, want 2", len(mediumLynis))
	}
	for _, finding := range mediumLynis {
		if finding.Source != "lynis" || finding.Class != "posture" || finding.Scope != "local_host" || finding.SourceRef == "" {
			t.Fatalf("unexpected normalized Lynis finding: %+v", finding)
		}
	}

	highChk, _, err := db.ListSecurityFindings(model.SecurityFindingQuery{
		Since: now.Add(-time.Hour), Until: now.Add(time.Hour), Source: "chkrootkit", Class: "compromise_indicator", Severity: "high", Status: "review_required", Limit: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(highChk) != 1 || highChk[0].Category != "infected_indicator" {
		t.Fatalf("unexpected chkrootkit normalization: %+v", highChk)
	}
}
