package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/secentral/secentral/internal/model"
)

const maxStoredLynisRuns = 100

// SaveLynisRun remains as a compatibility helper for callers that already hold
// a completed normalized audit. Live requests use Start/Complete/Fail so the
// lifecycle remains observable while the privileged audit is running.
func (s *DB) SaveLynisRun(result model.LynisScanResult) (model.LynisRun, error) {
	started, err := time.Parse(time.RFC3339, result.StartedAt)
	if err != nil {
		started = time.Now().UTC()
	}
	run, err := s.StartLynisRun(model.LynisRuntimeStatus{
		Installed: true, Ready: true, Version: result.Version, ScheduleSafe: true,
		OperatingMode: result.OperatingMode,
	}, started)
	if err != nil {
		return model.LynisRun{}, err
	}
	completed, err := s.CompleteLynisRun(run.Summary.ID, result)
	if err != nil {
		_, _ = s.FailLynisRun(run.Summary.ID, time.Now().UTC(), "persistence_failed", "A auditoria concluída não pôde ser armazenada.")
		return model.LynisRun{}, err
	}
	return completed, nil
}

func (s *DB) StartLynisRun(runtime model.LynisRuntimeStatus, startedAt time.Time) (model.LynisRun, error) {
	result, err := s.db.Exec(`
		INSERT INTO lynis_scan_runs
		(status,started_at,completed_at,duration_ms,version,operating_mode,
		 hardening_index,tests_performed,warning_count,suggestion_count,report_bytes,notice,error_code,error_message)
		VALUES ('running',?,'',0,?,?,-1,0,0,0,0,'','','')`,
		startedAt.UTC().Format(time.RFC3339), runtime.Version, normalizeLynisMode(runtime.OperatingMode))
	if err != nil {
		return model.LynisRun{}, fmt.Errorf("start Lynis run: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return model.LynisRun{}, fmt.Errorf("read Lynis run id: %w", err)
	}
	return s.GetLynisRun(id)
}

func (s *DB) CompleteLynisRun(id int64, result model.LynisScanResult) (model.LynisRun, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return model.LynisRun{}, fmt.Errorf("begin Lynis completion: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.Exec(`
		UPDATE lynis_scan_runs SET
		 status='completed', started_at=?, completed_at=?, duration_ms=?, version=?, operating_mode=?,
		 hardening_index=?, tests_performed=?, warning_count=?, suggestion_count=?, report_bytes=?, notice=?,
		 error_code='', error_message=''
		WHERE id=? AND status='running'`,
		result.StartedAt, result.CompletedAt, result.DurationMS, result.Version,
		normalizeLynisMode(result.OperatingMode), result.HardeningIndex, result.TestsPerformed,
		result.WarningCount, result.SuggestionCount, result.ReportBytes, result.Notice, id)
	if err != nil {
		return model.LynisRun{}, fmt.Errorf("complete Lynis run: %w", err)
	}
	if err := requireSingleLynisMutation(res); err != nil {
		return model.LynisRun{}, err
	}
	if _, err := tx.Exec(`DELETE FROM lynis_findings WHERE run_id=?`, id); err != nil {
		return model.LynisRun{}, fmt.Errorf("clear Lynis findings: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM lynis_report_entries WHERE run_id=?`, id); err != nil {
		return model.LynisRun{}, fmt.Errorf("clear Lynis report entries: %w", err)
	}
	for ordinal, entry := range result.Report {
		if _, err := tx.Exec(`
			INSERT INTO lynis_report_entries
			(run_id,ordinal,field_key,field_value)
			VALUES (?,?,?,?)`, id, ordinal, entry.Key, entry.Value); err != nil {
			return model.LynisRun{}, fmt.Errorf("insert Lynis report entry: %w", err)
		}
	}
	for ordinal, finding := range result.Findings {
		if _, err := tx.Exec(`
			INSERT INTO lynis_findings
			(run_id,ordinal,kind,test_id,message,context,solution)
			VALUES (?,?,?,?,?,?,?)`, id, ordinal, finding.Kind, finding.TestID,
			finding.Message, finding.Context, finding.Solution); err != nil {
			return model.LynisRun{}, fmt.Errorf("insert Lynis finding: %w", err)
		}
	}
	if err := pruneLynisRuns(tx); err != nil {
		return model.LynisRun{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.LynisRun{}, fmt.Errorf("commit Lynis completion: %w", err)
	}
	return s.GetLynisRun(id)
}

func (s *DB) FailLynisRun(id int64, completedAt time.Time, errorCode, errorMessage string) (model.LynisRun, error) {
	row := s.db.QueryRow(`SELECT started_at FROM lynis_scan_runs WHERE id=? AND status='running'`, id)
	var startedRaw string
	if err := row.Scan(&startedRaw); err != nil {
		return model.LynisRun{}, err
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
		UPDATE lynis_scan_runs SET
		 status='failed', completed_at=?, duration_ms=?, error_code=?, error_message=?
		WHERE id=? AND status='running'`,
		completedAt.UTC().Format(time.RFC3339), duration, errorCode, errorMessage, id)
	if err != nil {
		return model.LynisRun{}, fmt.Errorf("fail Lynis run: %w", err)
	}
	if err := requireSingleLynisMutation(res); err != nil {
		return model.LynisRun{}, err
	}
	if err := s.pruneLynisRuns(); err != nil {
		return model.LynisRun{}, err
	}
	return s.GetLynisRun(id)
}

func (s *DB) RecoverInterruptedLynisRuns(now time.Time) (int64, error) {
	stamp := now.UTC().Format(time.RFC3339)
	res, err := s.db.Exec(`
		UPDATE lynis_scan_runs SET
		 status='failed', completed_at=?,
		 duration_ms=CASE
		   WHEN julianday(?) >= julianday(started_at)
		   THEN CAST((julianday(?) - julianday(started_at)) * 86400000 AS INTEGER)
		   ELSE duration_ms END,
		 error_code='manager_restarted',
		 error_message='A auditoria foi interrompida porque o serviço SECENTRAL foi reiniciado.'
		WHERE status='running'`, stamp, stamp, stamp)
	if err != nil {
		return 0, fmt.Errorf("recover Lynis runs: %w", err)
	}
	count, _ := res.RowsAffected()
	if count > 0 {
		if err := s.pruneLynisRuns(); err != nil {
			return count, err
		}
	}
	return count, nil
}

func (s *DB) ActiveLynisRun() (*model.LynisScanSummary, error) {
	row := s.db.QueryRow(`
		SELECT id,status,started_at,completed_at,duration_ms,version,operating_mode,
		       hardening_index,tests_performed,warning_count,suggestion_count,report_bytes,notice,error_code,error_message
		FROM lynis_scan_runs WHERE status='running' ORDER BY id DESC LIMIT 1`)
	summary, err := scanLynisSummary(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &summary, nil
}

func (s *DB) LatestLynisRun() (*model.LynisScanSummary, error) {
	row := s.db.QueryRow(`
		SELECT id,status,started_at,completed_at,duration_ms,version,operating_mode,
		       hardening_index,tests_performed,warning_count,suggestion_count,report_bytes,notice,error_code,error_message
		FROM lynis_scan_runs WHERE status IN ('completed','failed') ORDER BY id DESC LIMIT 1`)
	summary, err := scanLynisSummary(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &summary, nil
}

func (s *DB) ListLynisRuns(limit int) ([]model.LynisScanSummary, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > maxStoredLynisRuns {
		limit = maxStoredLynisRuns
	}
	rows, err := s.db.Query(`
		SELECT id,status,started_at,completed_at,duration_ms,version,operating_mode,
		       hardening_index,tests_performed,warning_count,suggestion_count,report_bytes,notice,error_code,error_message
		FROM lynis_scan_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list Lynis runs: %w", err)
	}
	defer rows.Close()

	result := make([]model.LynisScanSummary, 0, limit)
	for rows.Next() {
		summary, err := scanLynisSummary(rows)
		if err != nil {
			return nil, fmt.Errorf("scan Lynis run: %w", err)
		}
		result = append(result, summary)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate Lynis runs: %w", err)
	}
	return result, nil
}

func (s *DB) GetLynisRun(id int64) (model.LynisRun, error) {
	row := s.db.QueryRow(`
		SELECT id,status,started_at,completed_at,duration_ms,version,operating_mode,
		       hardening_index,tests_performed,warning_count,suggestion_count,report_bytes,notice,error_code,error_message
		FROM lynis_scan_runs WHERE id = ?`, id)
	summary, err := scanLynisSummary(row)
	if err != nil {
		return model.LynisRun{}, err
	}
	rows, err := s.db.Query(`
		SELECT kind,test_id,message,context,solution
		FROM lynis_findings WHERE run_id = ? ORDER BY ordinal ASC`, id)
	if err != nil {
		return model.LynisRun{}, fmt.Errorf("list Lynis findings: %w", err)
	}
	defer rows.Close()

	findings := make([]model.LynisFinding, 0)
	for rows.Next() {
		var finding model.LynisFinding
		if err := rows.Scan(&finding.Kind, &finding.TestID, &finding.Message, &finding.Context, &finding.Solution); err != nil {
			return model.LynisRun{}, fmt.Errorf("scan Lynis finding: %w", err)
		}
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return model.LynisRun{}, fmt.Errorf("iterate Lynis findings: %w", err)
	}
	if err := rows.Close(); err != nil {
		return model.LynisRun{}, fmt.Errorf("close Lynis findings: %w", err)
	}
	reportRows, err := s.db.Query(`
		SELECT field_key,field_value
		FROM lynis_report_entries WHERE run_id = ? ORDER BY ordinal ASC`, id)
	if err != nil {
		return model.LynisRun{}, fmt.Errorf("list Lynis report entries: %w", err)
	}
	defer reportRows.Close()

	report := make([]model.LynisReportEntry, 0)
	for reportRows.Next() {
		var entry model.LynisReportEntry
		if err := reportRows.Scan(&entry.Key, &entry.Value); err != nil {
			return model.LynisRun{}, fmt.Errorf("scan Lynis report entry: %w", err)
		}
		report = append(report, entry)
	}
	if err := reportRows.Err(); err != nil {
		return model.LynisRun{}, fmt.Errorf("iterate Lynis report entries: %w", err)
	}
	return model.LynisRun{Summary: summary, Findings: findings, Report: report}, nil
}

func normalizeLynisMode(mode string) string {
	if mode == "gateway" {
		return "gateway"
	}
	return "host"
}

func requireSingleLynisMutation(result sql.Result) error {
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read Lynis mutation count: %w", err)
	}
	if count != 1 {
		return errors.New("Lynis run is no longer active")
	}
	return nil
}

func pruneLynisRuns(tx *sql.Tx) error {
	_, err := tx.Exec(`
		DELETE FROM lynis_scan_runs
		WHERE status <> 'running' AND id NOT IN (
			SELECT id FROM lynis_scan_runs
			WHERE status <> 'running' ORDER BY id DESC LIMIT ?
		)`, maxStoredLynisRuns)
	if err != nil {
		return fmt.Errorf("prune Lynis history: %w", err)
	}
	return nil
}

func (s *DB) pruneLynisRuns() error {
	_, err := s.db.Exec(`
		DELETE FROM lynis_scan_runs
		WHERE status <> 'running' AND id NOT IN (
			SELECT id FROM lynis_scan_runs
			WHERE status <> 'running' ORDER BY id DESC LIMIT ?
		)`, maxStoredLynisRuns)
	if err != nil {
		return fmt.Errorf("prune Lynis history: %w", err)
	}
	return nil
}

type lynisRowScanner interface {
	Scan(dest ...any) error
}

func scanLynisSummary(row lynisRowScanner) (model.LynisScanSummary, error) {
	var summary model.LynisScanSummary
	err := row.Scan(&summary.ID, &summary.Status, &summary.StartedAt, &summary.CompletedAt,
		&summary.DurationMS, &summary.Version, &summary.OperatingMode, &summary.HardeningIndex,
		&summary.TestsPerformed, &summary.WarningCount, &summary.SuggestionCount,
		&summary.ReportBytes, &summary.Notice, &summary.ErrorCode, &summary.ErrorMessage)
	return summary, err
}
