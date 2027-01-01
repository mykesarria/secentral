package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/secentral/secentral/internal/model"
)

const maxStoredChkrootkitRuns = 100

// SaveChkrootkitRun remains as a transactional compatibility helper for tests
// and import paths that already hold a completed normalized result. New live
// scans use Start/Complete/Fail so running and failed attempts stay observable.
func (s *DB) SaveChkrootkitRun(result model.ChkrootkitScanResult) (model.ChkrootkitRun, error) {
	started, err := time.Parse(time.RFC3339, result.StartedAt)
	if err != nil {
		started = time.Now().UTC()
	}
	run, err := s.StartChkrootkitRun(model.ChkrootkitRuntimeStatus{
		Installed: true, Ready: true, Version: result.Version, ScheduleSafe: true,
		OperatingMode: result.OperatingMode,
	}, started)
	if err != nil {
		return model.ChkrootkitRun{}, err
	}
	completed, err := s.CompleteChkrootkitRun(run.Summary.ID, result)
	if err != nil {
		_, _ = s.FailChkrootkitRun(run.Summary.ID, time.Now().UTC(), "persistence_failed", "A varredura concluída não pôde ser armazenada.")
		return model.ChkrootkitRun{}, err
	}
	return completed, nil
}

// StartChkrootkitRun persists the lifecycle before privileged execution starts.
// This makes a running scan observable from another browser session and leaves a
// durable attempt that can be recovered if the Manager is restarted.
func (s *DB) StartChkrootkitRun(runtime model.ChkrootkitRuntimeStatus, startedAt time.Time) (model.ChkrootkitRun, error) {
	started := startedAt.UTC().Format(time.RFC3339)
	result, err := s.db.Exec(`
		INSERT INTO chkrootkit_scan_runs
		(status,started_at,completed_at,duration_ms,version,operating_mode,
		 tests_checked,clean_count,signal_count,incomplete_count,output_bytes,notice,error_code,error_message)
		VALUES ('running',?,'',0,?,?,0,0,0,0,0,'','','')`,
		started, runtime.Version, normalizeChkrootkitMode(runtime.OperatingMode))
	if err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("start chkrootkit run: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("read chkrootkit run id: %w", err)
	}
	return s.GetChkrootkitRun(id)
}

// CompleteChkrootkitRun atomically replaces a running attempt with the
// normalized result and its findings. Raw chkrootkit output is never stored.
func (s *DB) CompleteChkrootkitRun(id int64, result model.ChkrootkitScanResult) (model.ChkrootkitRun, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("begin chkrootkit completion: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.Exec(`
		UPDATE chkrootkit_scan_runs SET
		 status='completed', started_at=?, completed_at=?, duration_ms=?, version=?, operating_mode=?,
		 tests_checked=?, clean_count=?, signal_count=?, incomplete_count=?, output_bytes=?, notice=?,
		 error_code='', error_message=''
		WHERE id=? AND status='running'`,
		result.StartedAt, result.CompletedAt, result.DurationMS, result.Version,
		normalizeChkrootkitMode(result.OperatingMode), result.TestsChecked, result.CleanCount,
		result.SignalCount, result.IncompleteCount, result.OutputBytes, result.Notice, id)
	if err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("complete chkrootkit run: %w", err)
	}
	if err := requireSingleChkrootkitMutation(res); err != nil {
		return model.ChkrootkitRun{}, err
	}
	if _, err := tx.Exec(`DELETE FROM chkrootkit_findings WHERE run_id=?`, id); err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("clear chkrootkit findings: %w", err)
	}
	for ordinal, finding := range result.Findings {
		if _, err := tx.Exec(`
			INSERT INTO chkrootkit_findings
			(run_id,ordinal,kind,test_name,message)
			VALUES (?,?,?,?,?)`, id, ordinal, finding.Kind, finding.Test, finding.Message); err != nil {
			return model.ChkrootkitRun{}, fmt.Errorf("insert chkrootkit finding: %w", err)
		}
	}
	if err := pruneChkrootkitRuns(tx); err != nil {
		return model.ChkrootkitRun{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("commit chkrootkit completion: %w", err)
	}
	return s.GetChkrootkitRun(id)
}

// FailChkrootkitRun records only an operator-safe SECENTRAL error code/message.
// The privileged daemon's raw error/output is intentionally not persisted.
func (s *DB) FailChkrootkitRun(id int64, completedAt time.Time, errorCode, errorMessage string) (model.ChkrootkitRun, error) {
	row := s.db.QueryRow(`SELECT started_at FROM chkrootkit_scan_runs WHERE id=? AND status='running'`, id)
	var startedRaw string
	if err := row.Scan(&startedRaw); err != nil {
		return model.ChkrootkitRun{}, err
	}
	started, _ := time.Parse(time.RFC3339, startedRaw)
	duration := int64(0)
	if !started.IsZero() {
		duration = completedAt.UTC().Sub(started).Milliseconds()
		if duration < 0 {
			duration = 0
		}
	}
	res, err := s.db.Exec(`
		UPDATE chkrootkit_scan_runs SET
		 status='failed', completed_at=?, duration_ms=?, error_code=?, error_message=?
		WHERE id=? AND status='running'`,
		completedAt.UTC().Format(time.RFC3339), duration, errorCode, errorMessage, id)
	if err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("fail chkrootkit run: %w", err)
	}
	if err := requireSingleChkrootkitMutation(res); err != nil {
		return model.ChkrootkitRun{}, err
	}
	if err := s.pruneChkrootkitRuns(); err != nil {
		return model.ChkrootkitRun{}, err
	}
	return s.GetChkrootkitRun(id)
}

// RecoverInterruptedChkrootkitRuns closes attempts left running by a previous
// Manager process. It is safe to call at startup before requests are served.
func (s *DB) RecoverInterruptedChkrootkitRuns(now time.Time) (int64, error) {
	res, err := s.db.Exec(`
		UPDATE chkrootkit_scan_runs SET
		 status='failed', completed_at=?,
		 duration_ms=CASE
		   WHEN julianday(?) >= julianday(started_at)
		   THEN CAST((julianday(?) - julianday(started_at)) * 86400000 AS INTEGER)
		   ELSE duration_ms END,
		 error_code='manager_restarted',
		 error_message='A varredura foi interrompida porque o serviço SECENTRAL foi reiniciado.'
		WHERE status='running'`,
		now.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, fmt.Errorf("recover chkrootkit runs: %w", err)
	}
	count, _ := res.RowsAffected()
	if count > 0 {
		if err := s.pruneChkrootkitRuns(); err != nil {
			return count, err
		}
	}
	return count, nil
}

func (s *DB) ActiveChkrootkitRun() (*model.ChkrootkitScanSummary, error) {
	row := s.db.QueryRow(`
		SELECT id,status,started_at,completed_at,duration_ms,version,operating_mode,
		       tests_checked,clean_count,signal_count,incomplete_count,output_bytes,notice,error_code,error_message
		FROM chkrootkit_scan_runs WHERE status='running' ORDER BY id DESC LIMIT 1`)
	summary, err := scanChkrootkitSummary(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &summary, nil
}

// LatestChkrootkitRun returns the most recent terminal attempt. A running scan
// is exposed separately through ActiveChkrootkitRun so the UI can keep the
// previous result visible while a new scan is in progress.
func (s *DB) LatestChkrootkitRun() (*model.ChkrootkitScanSummary, error) {
	row := s.db.QueryRow(`
		SELECT id,status,started_at,completed_at,duration_ms,version,operating_mode,
		       tests_checked,clean_count,signal_count,incomplete_count,output_bytes,notice,error_code,error_message
		FROM chkrootkit_scan_runs WHERE status IN ('completed','failed') ORDER BY id DESC LIMIT 1`)
	summary, err := scanChkrootkitSummary(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &summary, nil
}

func (s *DB) ListChkrootkitRuns(limit int) ([]model.ChkrootkitScanSummary, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > maxStoredChkrootkitRuns {
		limit = maxStoredChkrootkitRuns
	}
	rows, err := s.db.Query(`
		SELECT id,status,started_at,completed_at,duration_ms,version,operating_mode,
		       tests_checked,clean_count,signal_count,incomplete_count,output_bytes,notice,error_code,error_message
		FROM chkrootkit_scan_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list chkrootkit runs: %w", err)
	}
	defer rows.Close()

	result := make([]model.ChkrootkitScanSummary, 0, limit)
	for rows.Next() {
		summary, err := scanChkrootkitSummary(rows)
		if err != nil {
			return nil, fmt.Errorf("scan chkrootkit run: %w", err)
		}
		result = append(result, summary)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate chkrootkit runs: %w", err)
	}
	return result, nil
}

func (s *DB) GetChkrootkitRun(id int64) (model.ChkrootkitRun, error) {
	row := s.db.QueryRow(`
		SELECT id,status,started_at,completed_at,duration_ms,version,operating_mode,
		       tests_checked,clean_count,signal_count,incomplete_count,output_bytes,notice,error_code,error_message
		FROM chkrootkit_scan_runs WHERE id = ?`, id)
	summary, err := scanChkrootkitSummary(row)
	if err != nil {
		return model.ChkrootkitRun{}, err
	}
	rows, err := s.db.Query(`
		SELECT kind,test_name,message
		FROM chkrootkit_findings WHERE run_id = ? ORDER BY ordinal ASC`, id)
	if err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("list chkrootkit findings: %w", err)
	}
	defer rows.Close()

	findings := make([]model.ChkrootkitFinding, 0)
	for rows.Next() {
		var finding model.ChkrootkitFinding
		if err := rows.Scan(&finding.Kind, &finding.Test, &finding.Message); err != nil {
			return model.ChkrootkitRun{}, fmt.Errorf("scan chkrootkit finding: %w", err)
		}
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return model.ChkrootkitRun{}, fmt.Errorf("iterate chkrootkit findings: %w", err)
	}
	return model.ChkrootkitRun{Summary: summary, Findings: findings}, nil
}

func normalizeChkrootkitMode(mode string) string {
	if mode == "gateway" {
		return "gateway"
	}
	return "host"
}

func requireSingleChkrootkitMutation(result sql.Result) error {
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read chkrootkit mutation count: %w", err)
	}
	if count != 1 {
		return fmt.Errorf("chkrootkit run is no longer active")
	}
	return nil
}

func pruneChkrootkitRuns(tx *sql.Tx) error {
	_, err := tx.Exec(`
		DELETE FROM chkrootkit_scan_runs
		WHERE status <> 'running' AND id NOT IN (
			SELECT id FROM chkrootkit_scan_runs
			WHERE status <> 'running' ORDER BY id DESC LIMIT ?
		)`, maxStoredChkrootkitRuns)
	if err != nil {
		return fmt.Errorf("prune chkrootkit history: %w", err)
	}
	return nil
}

func (s *DB) pruneChkrootkitRuns() error {
	_, err := s.db.Exec(`
		DELETE FROM chkrootkit_scan_runs
		WHERE status <> 'running' AND id NOT IN (
			SELECT id FROM chkrootkit_scan_runs
			WHERE status <> 'running' ORDER BY id DESC LIMIT ?
		)`, maxStoredChkrootkitRuns)
	if err != nil {
		return fmt.Errorf("prune chkrootkit history: %w", err)
	}
	return nil
}

type chkrootkitRowScanner interface {
	Scan(dest ...any) error
}

func scanChkrootkitSummary(row chkrootkitRowScanner) (model.ChkrootkitScanSummary, error) {
	var summary model.ChkrootkitScanSummary
	err := row.Scan(&summary.ID, &summary.Status, &summary.StartedAt, &summary.CompletedAt,
		&summary.DurationMS, &summary.Version, &summary.OperatingMode, &summary.TestsChecked,
		&summary.CleanCount, &summary.SignalCount, &summary.IncompleteCount, &summary.OutputBytes,
		&summary.Notice, &summary.ErrorCode, &summary.ErrorMessage)
	return summary, err
}
