package api

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/model"
)

type chkrootkitPrivilegedClient interface {
	GetChkrootkitStatus(context.Context) (model.ChkrootkitRuntimeStatus, error)
	RunChkrootkitScan(context.Context) (model.ChkrootkitScanResult, error)
}

type chkrootkitStore interface {
	ActiveChkrootkitRun() (*model.ChkrootkitScanSummary, error)
	LatestChkrootkitRun() (*model.ChkrootkitScanSummary, error)
	ListChkrootkitRuns(limit int) ([]model.ChkrootkitScanSummary, error)
	GetChkrootkitRun(id int64) (model.ChkrootkitRun, error)
	StartChkrootkitRun(runtime model.ChkrootkitRuntimeStatus, startedAt time.Time) (model.ChkrootkitRun, error)
	CompleteChkrootkitRun(id int64, result model.ChkrootkitScanResult) (model.ChkrootkitRun, error)
	FailChkrootkitRun(id int64, completedAt time.Time, errorCode, errorMessage string) (model.ChkrootkitRun, error)
}

type ChkrootkitHandler struct {
	daemon chkrootkitPrivilegedClient
	store  chkrootkitStore
	audit  SettingsAuditStore
	scanMu sync.Mutex
}

func NewChkrootkitHandler(daemon chkrootkitPrivilegedClient, store chkrootkitStore, audit ...SettingsAuditStore) *ChkrootkitHandler {
	handler := &ChkrootkitHandler{daemon: daemon, store: store}
	if len(audit) > 0 {
		handler.audit = audit[0]
	}
	return handler
}

func (h *ChkrootkitHandler) Overview(w http.ResponseWriter, r *http.Request) {
	if h.daemon == nil || h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "chkrootkit controller is unavailable")
		return
	}
	status, err := h.daemon.GetChkrootkitStatus(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "chkrootkit runtime status unavailable")
		return
	}
	active, err := h.store.ActiveChkrootkitRun()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chkrootkit active scan state unavailable")
		return
	}
	latest, err := h.store.LatestChkrootkitRun()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chkrootkit history unavailable")
		return
	}

	state := "idle"
	if active != nil || status.ScanRunning {
		state = "running"
	} else if latest != nil && (latest.Status == "completed" || latest.Status == "failed") {
		state = latest.Status
	}
	writeJSON(w, http.StatusOK, model.ChkrootkitOverview{
		Runtime: status, ScanState: state, Active: active, Latest: latest,
	})
}

func (h *ChkrootkitHandler) History(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "chkrootkit history is unavailable")
		return
	}
	limit := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			writeError(w, http.StatusBadRequest, "invalid chkrootkit history limit")
			return
		}
		limit = value
	}
	runs, err := h.store.ListChkrootkitRuns(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chkrootkit history unavailable")
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (h *ChkrootkitHandler) Run(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "chkrootkit history is unavailable")
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusBadRequest, "invalid chkrootkit run id")
		return
	}
	run, err := h.store.GetChkrootkitRun(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "chkrootkit run not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chkrootkit run unavailable")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

// Scan creates a durable running attempt and returns immediately. The bounded
// privileged scan continues in the Manager worker even if the browser closes;
// clients observe progress through overview/run polling.
func (h *ChkrootkitHandler) Scan(w http.ResponseWriter, r *http.Request) {
	if h.daemon == nil || h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "chkrootkit controller is unavailable")
		return
	}
	if !h.scanMu.TryLock() {
		writeError(w, http.StatusConflict, "chkrootkit scan is already running")
		return
	}

	runtime, err := h.daemon.GetChkrootkitStatus(r.Context())
	if err != nil {
		h.scanMu.Unlock()
		writeError(w, http.StatusBadGateway, "chkrootkit runtime status unavailable")
		return
	}
	if status, message := chkrootkitPreflightError(runtime); message != "" {
		h.scanMu.Unlock()
		writeError(w, status, message)
		return
	}
	if active, err := h.store.ActiveChkrootkitRun(); err != nil {
		h.scanMu.Unlock()
		writeError(w, http.StatusInternalServerError, "chkrootkit active scan state unavailable")
		return
	} else if active != nil {
		h.scanMu.Unlock()
		writeError(w, http.StatusConflict, "chkrootkit scan is already running")
		return
	}

	run, err := h.store.StartChkrootkitRun(runtime, time.Now().UTC())
	if err != nil {
		h.scanMu.Unlock()
		writeError(w, http.StatusInternalServerError, "chkrootkit scan could not be initialized")
		return
	}
	recordSecurityAudit(h.audit, r, "security.chkrootkit.scan", "chkrootkit_run", strconv.FormatInt(run.Summary.ID, 10), map[string]any{
		"operating_mode": runtime.OperatingMode,
		"version":        runtime.Version,
	})

	go h.executeScan(run.Summary.ID)
	writeJSON(w, http.StatusAccepted, run)
}

func (h *ChkrootkitHandler) executeScan(runID int64) {
	defer h.scanMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	result, err := h.daemon.RunChkrootkitScan(ctx)
	if err != nil {
		code, message := chkrootkitPublicFailure(err)
		slog.Warn("chkrootkit scan failed", "run_id", runID, "code", code, "error", err)
		if _, storeErr := h.store.FailChkrootkitRun(runID, time.Now().UTC(), code, message); storeErr != nil {
			slog.Error("persist chkrootkit scan failure", "run_id", runID, "error", storeErr)
		}
		return
	}
	if _, err := h.store.CompleteChkrootkitRun(runID, result); err != nil {
		slog.Error("persist chkrootkit scan result", "run_id", runID, "error", err)
		_, _ = h.store.FailChkrootkitRun(
			runID, time.Now().UTC(), "persistence_failed",
			"A varredura terminou, mas o SECENTRAL não conseguiu armazenar o resultado normalizado.",
		)
	}
}

func chkrootkitPreflightError(runtime model.ChkrootkitRuntimeStatus) (int, string) {
	switch {
	case !runtime.Installed:
		return http.StatusConflict, "chkrootkit não está instalado neste host"
	case runtime.IssueCode == "runtime_dependency":
		return http.StatusConflict, "faltam utilitários locais necessários para executar o chkrootkit"
	case runtime.IssueCode == "runtime_integrity":
		return http.StatusConflict, "a instalação local do chkrootkit não passou pela verificação de integridade"
	case runtime.ScanRunning:
		return http.StatusConflict, "uma varredura chkrootkit já está em execução"
	case !runtime.ScheduleSafe:
		return http.StatusConflict, "o agendamento externo do chkrootkit precisa estar desativado antes da varredura"
	case !runtime.Ready:
		return http.StatusConflict, "a instalação local do chkrootkit não está pronta para varredura"
	default:
		return 0, ""
	}
}

// chkrootkitPublicFailure converts privileged/internal errors into a stable,
// operator-safe failure contract. Raw command output and filesystem paths never
// cross this boundary into SQLite or the browser.
func chkrootkitPublicFailure(err error) (string, string) {
	message := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(message, "deadline exceeded"):
		return "timeout", "A varredura excedeu o limite de 10 minutos e foi encerrada."
	case strings.Contains(message, "not installed"):
		return "not_installed", "chkrootkit não está instalado neste host."
	case strings.Contains(message, "already running"), strings.Contains(message, "service scan is already active"):
		return "scan_running", "Outra varredura chkrootkit já está em execução."
	case strings.Contains(message, "requires it to be masked"), strings.Contains(message, "daily scheduling to be disabled"):
		return "external_schedule_active", "O agendamento externo do chkrootkit precisa permanecer desativado para executar a varredura pelo SECENTRAL."
	case strings.Contains(message, "runtime dependency"):
		return "runtime_dependency", "Faltam utilitários locais necessários para executar o chkrootkit com o PATH restrito do SECENTRAL."
	case strings.Contains(message, "nfs exclusion option is incompatible"):
		return "runtime_compatibility", "A versão instalada do chkrootkit não consegue aplicar a exclusão segura de NFS neste estado do host."
	case strings.Contains(message, "output exceeded"), strings.Contains(message, "parser safety bounds"):
		return "output_limit", "A saída do chkrootkit excedeu o limite de segurança e o resultado foi descartado."
	case strings.Contains(message, "exited with status"):
		return "scanner_exit", "O processo chkrootkit encerrou com falha antes de produzir um resultado válido."
	case strings.Contains(message, "output is empty"), strings.Contains(message, "did not contain recognized test records"), strings.Contains(message, "parse chkrootkit output"):
		return "parse_failed", "O chkrootkit terminou, mas a saída não pôde ser normalizada com segurança."
	case strings.Contains(message, "trusted"), strings.Contains(message, "unsafe chkrootkit"), strings.Contains(message, "runtime directory"):
		return "runtime_integrity", "A instalação local do chkrootkit não passou pela verificação de integridade do SECENTRAL."
	default:
		return "scan_failed", "A varredura chkrootkit falhou antes de produzir um resultado normalizado."
	}
}
