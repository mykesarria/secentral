package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func openChkrootkitTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func chkrootkitRuntime() model.ChkrootkitRuntimeStatus {
	return model.ChkrootkitRuntimeStatus{
		Installed: true, Ready: true, Version: "0.58b", ScheduleSafe: true,
		OperatingMode: "host",
	}
}

func TestChkrootkitRunLifecyclePersistsRunningCompletedAndFindings(t *testing.T) {
	db := openChkrootkitTestDB(t)
	started := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	run, err := db.StartChkrootkitRun(chkrootkitRuntime(), started)
	if err != nil {
		t.Fatal(err)
	}
	if run.Summary.Status != "running" || run.Summary.CompletedAt != "" {
		t.Fatalf("unexpected running run: %+v", run.Summary)
	}
	active, err := db.ActiveChkrootkitRun()
	if err != nil || active == nil || active.ID != run.Summary.ID {
		t.Fatalf("active=%+v err=%v", active, err)
	}
	latest, err := db.LatestChkrootkitRun()
	if err != nil || latest != nil {
		t.Fatalf("latest terminal before completion=%+v err=%v", latest, err)
	}

	result := model.ChkrootkitScanResult{
		Status: "completed", StartedAt: started.Add(time.Second).Format(time.RFC3339),
		CompletedAt: started.Add(31 * time.Second).Format(time.RFC3339), DurationMS: 30000,
		Version: "0.58b", OperatingMode: "host", TestsChecked: 74, CleanCount: 70,
		SignalCount: 1, IncompleteCount: 2, OutputBytes: 8192,
		Findings: []model.ChkrootkitFinding{{Kind: "infected_indicator", Test: "bindshell", Message: "INFECTED (PORTS: 6667)"}},
	}
	completed, err := db.CompleteChkrootkitRun(run.Summary.ID, result)
	if err != nil {
		t.Fatal(err)
	}
	if completed.Summary.Status != "completed" || completed.Summary.SignalCount != 1 || len(completed.Findings) != 1 {
		t.Fatalf("unexpected completed run: %+v", completed)
	}
	active, err = db.ActiveChkrootkitRun()
	if err != nil || active != nil {
		t.Fatalf("active after completion=%+v err=%v", active, err)
	}
}

func TestChkrootkitFailedRunPersistsSafeFailure(t *testing.T) {
	db := openChkrootkitTestDB(t)
	started := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	run, err := db.StartChkrootkitRun(chkrootkitRuntime(), started)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := db.FailChkrootkitRun(run.Summary.ID, started.Add(10*time.Second), "timeout", "A varredura excedeu o limite.")
	if err != nil {
		t.Fatal(err)
	}
	if failed.Summary.Status != "failed" || failed.Summary.ErrorCode != "timeout" || failed.Summary.ErrorMessage == "" {
		t.Fatalf("unexpected failed run: %+v", failed.Summary)
	}
	if len(failed.Findings) != 0 {
		t.Fatalf("failed run must not contain findings: %+v", failed.Findings)
	}
}

func TestChkrootkitInterruptedRunRecovery(t *testing.T) {
	db := openChkrootkitTestDB(t)
	started := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	run, err := db.StartChkrootkitRun(chkrootkitRuntime(), started)
	if err != nil {
		t.Fatal(err)
	}
	count, err := db.RecoverInterruptedChkrootkitRuns(started.Add(2 * time.Minute))
	if err != nil || count != 1 {
		t.Fatalf("recovered=%d err=%v", count, err)
	}
	recovered, err := db.GetChkrootkitRun(run.Summary.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Summary.Status != "failed" || recovered.Summary.ErrorCode != "manager_restarted" {
		t.Fatalf("unexpected recovered run: %+v", recovered.Summary)
	}
}

func TestChkrootkitHistoryBoundKeepsLatestTerminalRuns(t *testing.T) {
	db := openChkrootkitTestDB(t)
	base := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	for i := 0; i < maxStoredChkrootkitRuns+3; i++ {
		started := base.Add(time.Duration(i) * time.Minute)
		run, err := db.StartChkrootkitRun(chkrootkitRuntime(), started)
		if err != nil {
			t.Fatal(err)
		}
		result := model.ChkrootkitScanResult{
			Status: "completed", StartedAt: started.Format(time.RFC3339),
			CompletedAt: started.Add(time.Second).Format(time.RFC3339), DurationMS: 1000,
			Version: "0.58b", OperatingMode: "host", TestsChecked: 70, CleanCount: 66,
			SignalCount: 1, IncompleteCount: 3,
			Findings: []model.ChkrootkitFinding{{Kind: "warning", Test: fmt.Sprintf("test-%d", i), Message: "WARNING"}},
		}
		if _, err := db.CompleteChkrootkitRun(run.Summary.ID, result); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := db.ListChkrootkitRuns(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != maxStoredChkrootkitRuns {
		t.Fatalf("stored runs = %d, want %d", len(runs), maxStoredChkrootkitRuns)
	}
	latest, err := db.LatestChkrootkitRun()
	if err != nil || latest == nil {
		t.Fatalf("latest: %+v err=%v", latest, err)
	}
	if latest.ID != runs[0].ID {
		t.Fatalf("latest id=%d history first=%d", latest.ID, runs[0].ID)
	}
}
