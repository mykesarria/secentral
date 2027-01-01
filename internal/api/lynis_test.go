package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

type fakeLynisDaemon struct {
	status  model.LynisRuntimeStatus
	release chan struct{}
	result  model.LynisScanResult
	err     error
}

func (d *fakeLynisDaemon) GetLynisStatus(context.Context) (model.LynisRuntimeStatus, error) {
	return d.status, nil
}

func (d *fakeLynisDaemon) RunLynisAudit(ctx context.Context) (model.LynisScanResult, error) {
	if d.release != nil {
		select {
		case <-d.release:
		case <-ctx.Done():
			return model.LynisScanResult{}, ctx.Err()
		}
	}
	return d.result, d.err
}

type fakeLynisStore struct {
	mu     sync.Mutex
	nextID int64
	runs   map[int64]model.LynisRun
	order  []int64
}

func newFakeLynisStore() *fakeLynisStore {
	return &fakeLynisStore{nextID: 1, runs: map[int64]model.LynisRun{}}
}

func (s *fakeLynisStore) ActiveLynisRun() (*model.LynisScanSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.order {
		run := s.runs[id]
		if run.Summary.Status == "running" {
			copy := run.Summary
			return &copy, nil
		}
	}
	return nil, nil
}

func (s *fakeLynisStore) LatestLynisRun() (*model.LynisScanSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.order {
		run := s.runs[id]
		if run.Summary.Status == "completed" || run.Summary.Status == "failed" {
			copy := run.Summary
			return &copy, nil
		}
	}
	return nil, nil
}

func (s *fakeLynisStore) ListLynisRuns(limit int) ([]model.LynisScanSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.LynisScanSummary, 0, limit)
	for _, id := range s.order {
		if len(out) >= limit {
			break
		}
		out = append(out, s.runs[id].Summary)
	}
	return out, nil
}

func (s *fakeLynisStore) GetLynisRun(id int64) (model.LynisRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run, ok := s.runs[id]
	if !ok {
		return model.LynisRun{}, sql.ErrNoRows
	}
	return run, nil
}

func (s *fakeLynisStore) StartLynisRun(runtime model.LynisRuntimeStatus, startedAt time.Time) (model.LynisRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID
	s.nextID++
	run := model.LynisRun{Summary: model.LynisScanSummary{
		ID: id, Status: "running", StartedAt: startedAt.UTC().Format(time.RFC3339),
		Version: runtime.Version, OperatingMode: runtime.OperatingMode, HardeningIndex: -1,
	}, Findings: []model.LynisFinding{}, Report: []model.LynisReportEntry{}}
	s.runs[id] = run
	s.order = append([]int64{id}, s.order...)
	return run, nil
}

func (s *fakeLynisStore) CompleteLynisRun(id int64, result model.LynisScanResult) (model.LynisRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run, ok := s.runs[id]
	if !ok {
		return model.LynisRun{}, sql.ErrNoRows
	}
	run.Summary = model.LynisScanSummary{
		ID: id, Status: "completed", StartedAt: result.StartedAt, CompletedAt: result.CompletedAt,
		DurationMS: result.DurationMS, Version: result.Version, OperatingMode: result.OperatingMode,
		HardeningIndex: result.HardeningIndex, TestsPerformed: result.TestsPerformed,
		WarningCount: result.WarningCount, SuggestionCount: result.SuggestionCount,
		ReportBytes: result.ReportBytes, Notice: result.Notice,
	}
	run.Findings = result.Findings
	run.Report = result.Report
	s.runs[id] = run
	return run, nil
}

func (s *fakeLynisStore) FailLynisRun(id int64, completedAt time.Time, code, message string) (model.LynisRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run, ok := s.runs[id]
	if !ok {
		return model.LynisRun{}, sql.ErrNoRows
	}
	run.Summary.Status = "failed"
	run.Summary.CompletedAt = completedAt.UTC().Format(time.RFC3339)
	run.Summary.ErrorCode = code
	run.Summary.ErrorMessage = message
	s.runs[id] = run
	return run, nil
}

func readyLynisStatus() model.LynisRuntimeStatus {
	return model.LynisRuntimeStatus{
		Installed: true, Ready: true, ScheduleSafe: true, Version: "3.1.4", OperatingMode: "host",
	}
}

func TestLynisAuditReturnsAcceptedAndExposesRunningLifecycle(t *testing.T) {
	release := make(chan struct{})
	daemon := &fakeLynisDaemon{status: readyLynisStatus(), release: release, result: model.LynisScanResult{
		Status: "completed", StartedAt: "2026-08-24T17:00:01Z", CompletedAt: "2026-08-24T17:00:31Z", DurationMS: 30000,
		Version: "3.1.4", OperatingMode: "host", HardeningIndex: 82, TestsPerformed: 231,
		WarningCount: 1, SuggestionCount: 1,
		Findings: []model.LynisFinding{{Kind: "warning", TestID: "AUTH-9282", Message: "Revisar política"}},
		Report:   []model.LynisReportEntry{{Key: "hardening_index", Value: "82"}},
	}}
	store := newFakeLynisStore()
	audit := &recordingSecurityAuditStore{}
	handler := NewLynisHandler(daemon, store, audit)

	recorder := httptest.NewRecorder()
	handler.Audit(recorder, httptest.NewRequest(http.MethodPost, "/api/security/lynis/audit", nil))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var accepted model.LynisRun
	if err := json.Unmarshal(recorder.Body.Bytes(), &accepted); err != nil {
		t.Fatal(err)
	}
	if accepted.Summary.Status != "running" || accepted.Summary.ID < 1 {
		t.Fatalf("accepted=%+v", accepted)
	}
	if events := audit.snapshot(); len(events) != 1 || events[0].Action != "security.lynis.audit" || events[0].TargetID != "1" {
		t.Fatalf("audit events=%+v", events)
	}

	overviewRecorder := httptest.NewRecorder()
	handler.Overview(overviewRecorder, httptest.NewRequest(http.MethodGet, "/api/security/lynis/overview", nil))
	var overview model.LynisOverview
	if err := json.Unmarshal(overviewRecorder.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if overview.ScanState != "running" || overview.Active == nil {
		t.Fatalf("overview=%+v", overview)
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		run, _ := store.GetLynisRun(accepted.Summary.ID)
		if run.Summary.Status == "completed" {
			if len(run.Findings) != 1 || len(run.Report) != 1 || run.Summary.HardeningIndex != 82 {
				t.Fatalf("completed=%+v", run)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("audit did not reach completed state")
}

func TestLynisAuditFailurePersistsSafeErrorOnly(t *testing.T) {
	daemon := &fakeLynisDaemon{
		status: readyLynisStatus(),
		err:    errors.New("unsafe Lynis runtime layout at /secret/path"),
	}
	store := newFakeLynisStore()
	handler := NewLynisHandler(daemon, store)
	recorder := httptest.NewRecorder()
	handler.Audit(recorder, httptest.NewRequest(http.MethodPost, "/api/security/lynis/audit", nil))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		latest, _ := store.LatestLynisRun()
		if latest != nil && latest.Status == "failed" {
			if latest.ErrorCode != "runtime_integrity" {
				t.Fatalf("latest=%+v", latest)
			}
			if strings.Contains(latest.ErrorMessage, "/secret/path") {
				t.Fatalf("privileged path leaked: %q", latest.ErrorMessage)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("failed audit was not persisted")
}

func TestLynisPreflightAndPublicFailureClassification(t *testing.T) {
	status, message := lynisPreflightError(model.LynisRuntimeStatus{
		Installed: true, IssueCode: "runtime_integrity", ScheduleSafe: true,
	})
	if status != http.StatusConflict || !strings.Contains(message, "integridade") {
		t.Fatalf("status=%d message=%q", status, message)
	}
	code, _ := lynisPublicFailure(context.DeadlineExceeded)
	if code != "timeout" {
		t.Fatalf("timeout code=%q", code)
	}
	code, message = lynisPublicFailure(errors.New("parse Lynis report failed at /secret/path"))
	if code != "parse_failed" || strings.Contains(message, "/secret/path") {
		t.Fatalf("code=%q message=%q", code, message)
	}
}
