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

type fakeChkrootkitDaemon struct {
	status  model.ChkrootkitRuntimeStatus
	release chan struct{}
	result  model.ChkrootkitScanResult
	err     error
}

func (d *fakeChkrootkitDaemon) GetChkrootkitStatus(context.Context) (model.ChkrootkitRuntimeStatus, error) {
	return d.status, nil
}
func (d *fakeChkrootkitDaemon) RunChkrootkitScan(ctx context.Context) (model.ChkrootkitScanResult, error) {
	if d.release != nil {
		select {
		case <-d.release:
		case <-ctx.Done():
			return model.ChkrootkitScanResult{}, ctx.Err()
		}
	}
	return d.result, d.err
}

type fakeChkrootkitStore struct {
	mu     sync.Mutex
	nextID int64
	runs   map[int64]model.ChkrootkitRun
	order  []int64
}

func newFakeChkrootkitStore() *fakeChkrootkitStore {
	return &fakeChkrootkitStore{nextID: 1, runs: map[int64]model.ChkrootkitRun{}}
}
func (s *fakeChkrootkitStore) ActiveChkrootkitRun() (*model.ChkrootkitScanSummary, error) {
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
func (s *fakeChkrootkitStore) LatestChkrootkitRun() (*model.ChkrootkitScanSummary, error) {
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
func (s *fakeChkrootkitStore) ListChkrootkitRuns(limit int) ([]model.ChkrootkitScanSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ChkrootkitScanSummary, 0, limit)
	for _, id := range s.order {
		if len(out) >= limit {
			break
		}
		out = append(out, s.runs[id].Summary)
	}
	return out, nil
}
func (s *fakeChkrootkitStore) GetChkrootkitRun(id int64) (model.ChkrootkitRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run, ok := s.runs[id]
	if !ok {
		return model.ChkrootkitRun{}, sql.ErrNoRows
	}
	return run, nil
}
func (s *fakeChkrootkitStore) StartChkrootkitRun(runtime model.ChkrootkitRuntimeStatus, startedAt time.Time) (model.ChkrootkitRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID
	s.nextID++
	run := model.ChkrootkitRun{Summary: model.ChkrootkitScanSummary{ID: id, Status: "running", StartedAt: startedAt.UTC().Format(time.RFC3339), Version: runtime.Version, OperatingMode: runtime.OperatingMode}, Findings: []model.ChkrootkitFinding{}}
	s.runs[id] = run
	s.order = append([]int64{id}, s.order...)
	return run, nil
}
func (s *fakeChkrootkitStore) CompleteChkrootkitRun(id int64, result model.ChkrootkitScanResult) (model.ChkrootkitRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run, ok := s.runs[id]
	if !ok {
		return model.ChkrootkitRun{}, sql.ErrNoRows
	}
	run.Summary.Status = "completed"
	run.Summary.StartedAt = result.StartedAt
	run.Summary.CompletedAt = result.CompletedAt
	run.Summary.DurationMS = result.DurationMS
	run.Summary.Version = result.Version
	run.Summary.OperatingMode = result.OperatingMode
	run.Summary.TestsChecked = result.TestsChecked
	run.Summary.CleanCount = result.CleanCount
	run.Summary.SignalCount = result.SignalCount
	run.Summary.IncompleteCount = result.IncompleteCount
	run.Summary.OutputBytes = result.OutputBytes
	run.Summary.Notice = result.Notice
	run.Findings = result.Findings
	s.runs[id] = run
	return run, nil
}
func (s *fakeChkrootkitStore) FailChkrootkitRun(id int64, completedAt time.Time, code, message string) (model.ChkrootkitRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run, ok := s.runs[id]
	if !ok {
		return model.ChkrootkitRun{}, sql.ErrNoRows
	}
	run.Summary.Status = "failed"
	run.Summary.CompletedAt = completedAt.UTC().Format(time.RFC3339)
	run.Summary.ErrorCode = code
	run.Summary.ErrorMessage = message
	s.runs[id] = run
	return run, nil
}

func readyChkrootkitStatus() model.ChkrootkitRuntimeStatus {
	return model.ChkrootkitRuntimeStatus{Installed: true, Ready: true, ScheduleSafe: true, Version: "0.58b", OperatingMode: "host"}
}

func TestChkrootkitScanReturnsAcceptedAndExposesRunningLifecycle(t *testing.T) {
	release := make(chan struct{})
	daemon := &fakeChkrootkitDaemon{status: readyChkrootkitStatus(), release: release, result: model.ChkrootkitScanResult{
		Status: "completed", StartedAt: "2026-08-20T17:00:01Z", CompletedAt: "2026-08-20T17:00:31Z", DurationMS: 30000,
		Version: "0.58b", OperatingMode: "host", TestsChecked: 70, CleanCount: 68, SignalCount: 1, IncompleteCount: 1,
		Findings: []model.ChkrootkitFinding{{Kind: "warning", Test: "Linux/Ebury", Message: "WARNING"}},
	}}
	store := newFakeChkrootkitStore()
	audit := &recordingSecurityAuditStore{}
	handler := NewChkrootkitHandler(daemon, store, audit)

	recorder := httptest.NewRecorder()
	handler.Scan(recorder, httptest.NewRequest(http.MethodPost, "/api/security/chkrootkit/scan", nil))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var accepted model.ChkrootkitRun
	if err := json.Unmarshal(recorder.Body.Bytes(), &accepted); err != nil {
		t.Fatal(err)
	}
	if accepted.Summary.Status != "running" || accepted.Summary.ID < 1 {
		t.Fatalf("accepted=%+v", accepted)
	}
	if events := audit.snapshot(); len(events) != 1 || events[0].Action != "security.chkrootkit.scan" || events[0].TargetID != "1" {
		t.Fatalf("audit events=%+v", events)
	}

	overviewRecorder := httptest.NewRecorder()
	handler.Overview(overviewRecorder, httptest.NewRequest(http.MethodGet, "/api/security/chkrootkit/overview", nil))
	var overview model.ChkrootkitOverview
	if err := json.Unmarshal(overviewRecorder.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if overview.ScanState != "running" || overview.Active == nil {
		t.Fatalf("overview=%+v", overview)
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		run, _ := store.GetChkrootkitRun(accepted.Summary.ID)
		if run.Summary.Status == "completed" {
			if len(run.Findings) != 1 || run.Summary.SignalCount != 1 {
				t.Fatalf("completed=%+v", run)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scan did not reach completed state")
}

func TestChkrootkitScanFailurePersistsSafeErrorOnly(t *testing.T) {
	daemon := &fakeChkrootkitDaemon{status: readyChkrootkitStatus(), err: errors.New("daemon error: run_chkrootkit_scan: unsafe chkrootkit helper symlink: /secret/path")}
	store := newFakeChkrootkitStore()
	handler := NewChkrootkitHandler(daemon, store)
	recorder := httptest.NewRecorder()
	handler.Scan(recorder, httptest.NewRequest(http.MethodPost, "/api/security/chkrootkit/scan", nil))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		latest, _ := store.LatestChkrootkitRun()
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
	t.Fatal("failed scan was not persisted")
}

func TestChkrootkitPreflightPrioritizesRuntimeDependencyOverUnevaluatedSchedule(t *testing.T) {
	status, message := chkrootkitPreflightError(model.ChkrootkitRuntimeStatus{
		Installed:    true,
		IssueCode:    "runtime_dependency",
		ScheduleSafe: false,
	})
	if status != http.StatusConflict || !strings.Contains(message, "utilitários locais") {
		t.Fatalf("status=%d message=%q", status, message)
	}
}

func TestChkrootkitPublicFailureClassifiesTimeoutAndParserFailure(t *testing.T) {
	code, _ := chkrootkitPublicFailure(context.DeadlineExceeded)
	if code != "timeout" {
		t.Fatalf("timeout code=%q", code)
	}
	code, message := chkrootkitPublicFailure(errors.New("chkrootkit output did not contain recognized test records"))
	if code != "parse_failed" || message == "" {
		t.Fatalf("code=%q message=%q", code, message)
	}
	code, _ = chkrootkitPublicFailure(errors.New("chkrootkit scan exited with status 1 before valid output: chkrootkit output is empty"))
	if code != "scanner_exit" {
		t.Fatalf("empty non-zero scanner exit code=%q", code)
	}
	code, _ = chkrootkitPublicFailure(errors.New("chkrootkit runtime dependency unavailable: strings"))
	if code != "runtime_dependency" {
		t.Fatalf("runtime dependency code=%q", code)
	}
	code, message = chkrootkitPublicFailure(errors.New("daemon error: chkrootkit NFS exclusion option is incompatible with the installed package: trusted grep/find bootstrap was rejected"))
	if code != "runtime_compatibility" || !strings.Contains(message, "exclusão segura de NFS") {
		t.Fatalf("runtime compatibility code=%q message=%q", code, message)
	}
	code, _ = chkrootkitPublicFailure(errors.New("chkrootkit output exceeded the safety limit"))
	if code != "output_limit" {
		t.Fatalf("output limit code=%q", code)
	}
}
