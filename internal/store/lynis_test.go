package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func lynisRuntime() model.LynisRuntimeStatus {
	return model.LynisRuntimeStatus{
		Installed: true, Ready: true, Version: "3.1.4", ScheduleSafe: true,
		OperatingMode: "host",
	}
}

func TestLynisRunLifecyclePersistsRunningCompletedAndFindings(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	started := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	run, err := db.StartLynisRun(lynisRuntime(), started)
	if err != nil {
		t.Fatal(err)
	}
	if run.Summary.Status != "running" || run.Summary.CompletedAt != "" {
		t.Fatalf("unexpected running audit: %+v", run.Summary)
	}
	active, err := db.ActiveLynisRun()
	if err != nil || active == nil || active.ID != run.Summary.ID {
		t.Fatalf("active=%+v err=%v", active, err)
	}
	latest, err := db.LatestLynisRun()
	if err != nil || latest != nil {
		t.Fatalf("latest terminal before completion=%+v err=%v", latest, err)
	}

	result := model.LynisScanResult{
		Status: "completed", StartedAt: started.Add(time.Second).Format(time.RFC3339),
		CompletedAt: started.Add(31 * time.Second).Format(time.RFC3339), DurationMS: 30000,
		Version: "3.1.4", OperatingMode: "host", HardeningIndex: 82, TestsPerformed: 231,
		WarningCount: 1, SuggestionCount: 1, ReportBytes: 8192,
		Findings: []model.LynisFinding{{Kind: "warning", TestID: "AUTH-9282", Message: "Revisar política"}},
		Report:   []model.LynisReportEntry{{Key: "hardening_index", Value: "82"}},
	}
	completed, err := db.CompleteLynisRun(run.Summary.ID, result)
	if err != nil {
		t.Fatal(err)
	}
	if completed.Summary.Status != "completed" || completed.Summary.HardeningIndex != 82 || len(completed.Findings) != 1 || len(completed.Report) != 1 {
		t.Fatalf("unexpected completed audit: %+v", completed)
	}
	active, err = db.ActiveLynisRun()
	if err != nil || active != nil {
		t.Fatalf("active after completion=%+v err=%v", active, err)
	}
}

func TestLynisFailedAndInterruptedRunsAreDurable(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	started := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	failedRun, err := db.StartLynisRun(lynisRuntime(), started)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := db.FailLynisRun(failedRun.Summary.ID, started.Add(10*time.Second), "timeout", "A auditoria excedeu o limite.")
	if err != nil {
		t.Fatal(err)
	}
	if failed.Summary.Status != "failed" || failed.Summary.ErrorCode != "timeout" || failed.Summary.ErrorMessage == "" {
		t.Fatalf("unexpected failed audit: %+v", failed.Summary)
	}

	interrupted, err := db.StartLynisRun(lynisRuntime(), started.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	count, err := db.RecoverInterruptedLynisRuns(started.Add(3 * time.Minute))
	if err != nil || count != 1 {
		t.Fatalf("recovered=%d err=%v", count, err)
	}
	recovered, err := db.GetLynisRun(interrupted.Summary.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Summary.Status != "failed" || recovered.Summary.ErrorCode != "manager_restarted" {
		t.Fatalf("unexpected recovered audit: %+v", recovered.Summary)
	}
}

func TestLynisRunPersistenceAndHistoryBound(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for i := 0; i < maxStoredLynisRuns+3; i++ {
		result := model.LynisScanResult{
			Status: "completed", StartedAt: fmt.Sprintf("2026-08-19T10:%02d:00Z", i%60),
			CompletedAt: fmt.Sprintf("2026-08-19T11:%02d:%02dZ", i%60, i%60),
			DurationMS:  1000, Version: "3.1.4", OperatingMode: "host",
			HardeningIndex: 80 + i%5, TestsPerformed: 200, WarningCount: 1,
			Findings: []model.LynisFinding{{Kind: "warning", TestID: "TEST-1", Message: "finding"}},
		}
		if _, err := db.SaveLynisRun(result); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := db.ListLynisRuns(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != maxStoredLynisRuns {
		t.Fatalf("stored runs = %d, want %d", len(runs), maxStoredLynisRuns)
	}
	latest, err := db.LatestLynisRun()
	if err != nil || latest == nil {
		t.Fatalf("latest: %+v err=%v", latest, err)
	}
	run, err := db.GetLynisRun(latest.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Findings) != 1 || run.Findings[0].TestID != "TEST-1" {
		t.Fatalf("findings not persisted: %+v", run.Findings)
	}
}
