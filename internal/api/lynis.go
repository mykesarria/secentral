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

type lynisPrivilegedClient interface {
	GetLynisStatus(context.Context) (model.LynisRuntimeStatus, error)
	RunLynisAudit(context.Context) (model.LynisScanResult, error)
}

type lynisStore interface {
	ActiveLynisRun() (*model.LynisScanSummary, error)
	LatestLynisRun() (*model.LynisScanSummary, error)
	ListLynisRuns(limit int) ([]model.LynisScanSummary, error)
	GetLynisRun(id int64) (model.LynisRun, error)
	StartLynisRun(runtime model.LynisRuntimeStatus, startedAt time.Time) (model.LynisRun, error)
	CompleteLynisRun(id int64, result model.LynisScanResult) (model.LynisRun, error)
	FailLynisRun(id int64, completedAt time.Time, errorCode, errorMessage string) (model.LynisRun, error)
}

type LynisHandler struct {
	daemon  lynisPrivilegedClient
	store   lynisStore
	audit   SettingsAuditStore
	auditMu sync.Mutex
}

func NewLynisHandler(daemon lynisPrivilegedClient, store lynisStore, audit ...SettingsAuditStore) *LynisHandler {
	handler := &LynisHandler{daemon: daemon, store: store}
	if len(audit) > 0 {
		handler.audit = audit[0]
	}
	return handler
}

func (h *LynisHandler) Overview(w http.ResponseWriter, r *http.Request) {
	if h.daemon == nil || h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "Lynis controller is unavailable")
		return
	}
	status, err := h.daemon.GetLynisStatus(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "Lynis runtime status unavailable")
		return
	}
	active, err := h.store.ActiveLynisRun()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Lynis active audit state unavailable")
		return
	}
	latest, err := h.store.LatestLynisRun()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Lynis history unavailable")
		return
	}
	state := "idle"
	if active != nil || status.ScanRunning {
		state = "running"
	} else if latest != nil && (latest.Status == "completed" || latest.Status == "failed") {
		state = latest.Status
	}
	writeJSON(w, http.StatusOK, model.LynisOverview{
		Runtime: status, ScanState: state, Active: active, Latest: latest,
	})
}

func (h *LynisHandler) History(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "Lynis history is unavailable")
		return
	}
	limit := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			writeError(w, http.StatusBadRequest, "invalid Lynis history limit")
			return
		}
		limit = value
	}
	runs, err := h.store.ListLynisRuns(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Lynis history unavailable")
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (h *LynisHandler) Run(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "Lynis history is unavailable")
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusBadRequest, "invalid Lynis run id")
		return
	}
	run, err := h.store.GetLynisRun(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Lynis run not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Lynis run unavailable")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

// Audit persists a running attempt before starting the privileged work and
// returns immediately. Closing the browser does not cancel the bounded audit;
// clients observe it through overview and run polling.
func (h *LynisHandler) Audit(w http.ResponseWriter, r *http.Request) {
	if h.daemon == nil || h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "Lynis controller is unavailable")
		return
	}
	if !h.auditMu.TryLock() {
		writeError(w, http.StatusConflict, "Lynis audit is already running")
		return
	}

	runtime, err := h.daemon.GetLynisStatus(r.Context())
	if err != nil {
		h.auditMu.Unlock()
		writeError(w, http.StatusBadGateway, "Lynis runtime status unavailable")
		return
	}
	if status, message := lynisPreflightError(runtime); message != "" {
		h.auditMu.Unlock()
		writeError(w, status, message)
		return
	}
	if active, err := h.store.ActiveLynisRun(); err != nil {
		h.auditMu.Unlock()
		writeError(w, http.StatusInternalServerError, "Lynis active audit state unavailable")
		return
	} else if active != nil {
		h.auditMu.Unlock()
		writeError(w, http.StatusConflict, "Lynis audit is already running")
		return
	}

	run, err := h.store.StartLynisRun(runtime, time.Now().UTC())
	if err != nil {
		h.auditMu.Unlock()
		writeError(w, http.StatusInternalServerError, "Lynis audit could not be initialized")
		return
	}
	recordSecurityAudit(h.audit, r, "security.lynis.audit", "lynis_run", strconv.FormatInt(run.Summary.ID, 10), map[string]any{
		"operating_mode": runtime.OperatingMode,
		"version":        runtime.Version,
	})
	go h.executeAudit(run.Summary.ID)
	writeJSON(w, http.StatusAccepted, run)
}

func (h *LynisHandler) executeAudit(runID int64) {
	defer h.auditMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	result, err := h.daemon.RunLynisAudit(ctx)
	if err != nil {
		code, message := lynisPublicFailure(err)
		slog.Warn("Lynis audit failed", "run_id", runID, "code", code, "error", err)
		if _, storeErr := h.store.FailLynisRun(runID, time.Now().UTC(), code, message); storeErr != nil {
			slog.Error("persist Lynis audit failure", "run_id", runID, "error", storeErr)
		}
		return
	}
	if _, err := h.store.CompleteLynisRun(runID, result); err != nil {
		slog.Error("persist Lynis audit result", "run_id", runID, "error", err)
		_, _ = h.store.FailLynisRun(
			runID, time.Now().UTC(), "persistence_failed",
			"A auditoria terminou, mas o SECENTRAL não conseguiu armazenar o resultado normalizado.",
		)
	}
}

func lynisPreflightError(runtime model.LynisRuntimeStatus) (int, string) {
	switch {
	case !runtime.Installed:
		return http.StatusConflict, "Lynis não está instalado neste host"
	case runtime.IssueCode == "runtime_integrity":
		return http.StatusConflict, "a instalação local do Lynis não passou pela verificação de integridade"
	case runtime.ScanRunning:
		return http.StatusConflict, "uma auditoria Lynis já está em execução"
	case !runtime.ScheduleSafe:
		return http.StatusConflict, "o agendamento externo do Lynis precisa estar desativado antes da auditoria"
	case !runtime.Ready:
		return http.StatusConflict, "a instalação local do Lynis não está pronta para auditoria"
	default:
		return 0, ""
	}
}

func lynisPublicFailure(err error) (string, string) {
	message := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(message, "deadline exceeded"):
		return "timeout", "A auditoria excedeu o limite de 8 minutos e foi encerrada."
	case strings.Contains(message, "not installed"):
		return "not_installed", "Lynis não está instalado neste host."
	case strings.Contains(message, "already running"), strings.Contains(message, "service audit is already active"):
		return "audit_running", "Outra auditoria Lynis já está em execução."
	case strings.Contains(message, "disable scheduled"), strings.Contains(message, "timer is"):
		return "external_schedule_active", "O agendamento externo do Lynis precisa permanecer desativado para auditorias pelo SECENTRAL."
	case strings.Contains(message, "report size"), strings.Contains(message, "outside the allowed bounds"):
		return "output_limit", "O relatório Lynis excedeu os limites de segurança e foi descartado."
	case strings.Contains(message, "unrecognized"), strings.Contains(message, "parse lynis"):
		return "parse_failed", "O Lynis terminou, mas o relatório não pôde ser normalizado com segurança."
	case strings.Contains(message, "exited with status"):
		return "auditor_exit", "O processo Lynis encerrou com falha antes de produzir um resultado válido."
	case strings.Contains(message, "unsafe lynis"), strings.Contains(message, "must be owned by root"), strings.Contains(message, "runtime layout"), strings.Contains(message, "profile"):
		return "runtime_integrity", "A instalação local do Lynis não passou pela verificação de integridade do SECENTRAL."
	default:
		return "audit_failed", "A auditoria Lynis falhou antes de produzir um resultado normalizado."
	}
}
