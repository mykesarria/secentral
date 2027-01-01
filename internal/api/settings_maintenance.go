// Diagnostics, maintenance and connectivity endpoints.
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
)

func (h *SettingsHandler) RunDiagnostic(w http.ResponseWriter, r *http.Request) {
	tool := r.PathValue("tool")
	var input struct {
		Target string `json:"target"`
	}
	if err := decodeBody(r, &input); err != nil || strings.TrimSpace(input.Target) == "" {
		writeError(w, http.StatusBadRequest, "target required")
		return
	}
	result, err := h.daemon.RunDiagnostic(r.Context(), tool, input.Target)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tool": result.Tool, "target": result.Target, "output": result.Output,
		"status": result.Status, "duration": fmt.Sprintf("%.1fs", float64(result.DurationMS)/1000),
	})
}

// ── POST /api/settings/maintenance/{action} ───────────────────

func (h *SettingsHandler) RunMaintenance(w http.ResponseWriter, r *http.Request) {
	release, ok := h.beginExclusiveOperation(w)
	if !ok {
		return
	}
	defer release()
	action := r.PathValue("action")
	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)

	var result string
	var deferred bool
	var err error

	switch action {
	case "db-optimize":
		if h.sqlDB != nil {
			var quickCheck string
			err = h.sqlDB.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&quickCheck)
			if err == nil && !strings.EqualFold(strings.TrimSpace(quickCheck), "ok") {
				err = fmt.Errorf("SQLite quick_check reported corruption: %s", strings.TrimSpace(quickCheck))
			}
			if err == nil {
				_, err = h.sqlDB.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
			}
			if err == nil {
				_, err = h.sqlDB.ExecContext(ctx, "ANALYZE")
			}
			if err == nil {
				_, err = h.sqlDB.ExecContext(ctx, "VACUUM")
			}
			if err == nil {
				result = "Banco de dados íntegro, analisado e compactado"
			}
		} else {
			err = fmt.Errorf("database not available")
		}

	case "logs-purge":
		retention := 90
		var configuredRetention string
		if getErr := h.configDB.GetConfig(configRetentionDays, &configuredRetention); getErr == nil {
			if days, parseErr := strconv.Atoi(strings.TrimSpace(configuredRetention)); parseErr == nil {
				retention = days
			}
		}
		if retention < 1 || retention > 3650 {
			retention = 90
		}
		if h.sqlDB != nil {
			cutoff := time.Now().UTC().AddDate(0, 0, -retention)
			cutoffRFC3339 := cutoff.Format(time.RFC3339)
			cutoffMillis := cutoff.UnixMilli()
			tx, txErr := h.sqlDB.BeginTx(ctx, nil)
			if txErr != nil {
				err = txErr
				break
			}
			connectionResult, connectionErr := tx.ExecContext(ctx,
				`DELETE FROM connection_logs WHERE COALESCE(NULLIF(last_seen, ''), ts) < ?`, cutoffRFC3339)
			firewallResult, firewallErr := tx.ExecContext(ctx,
				`DELETE FROM firewall_events WHERE last_seen < ?`, cutoffRFC3339)
			auditResult, auditErr := tx.ExecContext(ctx,
				`DELETE FROM settings_audit WHERE ts < ?`, cutoffRFC3339)
			metricResult, metricErr := tx.ExecContext(ctx,
				`DELETE FROM dashboard_metric_samples WHERE ts < ?`, cutoffMillis)
			if connectionErr != nil || firewallErr != nil || auditErr != nil || metricErr != nil {
				_ = tx.Rollback()
				err = errors.Join(connectionErr, firewallErr, auditErr, metricErr)
				break
			}
			if err = tx.Commit(); err == nil {
				if invalidator, ok := h.configDB.(interface{ InvalidateSettingsAuditIntegrityCache() }); ok {
					invalidator.InvalidateSettingsAuditIntegrityCache()
				}
				connections, _ := connectionResult.RowsAffected()
				firewallEvents, _ := firewallResult.RowsAffected()
				audits, _ := auditResult.RowsAffected()
				metrics, _ := metricResult.RowsAffected()
				result = fmt.Sprintf("Expurgo concluído: %d conexões, %d eventos de firewall, %d eventos de auditoria e %d amostras de métricas removidos", connections, firewallEvents, audits, metrics)
			}
		} else {
			err = fmt.Errorf("database not available")
		}

	case "nft-reload":
		if h.firewall == nil {
			err = errors.New("canonical firewall controller not available")
			break
		}
		err = h.firewall.ReapplyPersistedPolicy(ctx)
		result = "Política persistida do firewall reconciliada pelo controlador canônico"

	case "dns-cache", "conntrack-flush":
		maintenanceResult, maintenanceErr := h.daemon.RunMaintenance(ctx, action)
		err = maintenanceErr
		result = maintenanceResult.Result
		deferred = maintenanceResult.Deferred

	case "restart-all":
		maintenanceResult, maintenanceErr := h.restartAllServices(ctx)
		err = maintenanceErr
		result = maintenanceResult.Result
		deferred = maintenanceResult.Deferred

	default:
		writeError(w, http.StatusBadRequest, "unknown action: "+action)
		return
	}

	if err != nil {
		slog.Error("maintenance action failed", "action", action, "err", err)
		writeError(w, http.StatusInternalServerError, "action failed: "+err.Error())
		return
	}

	actor := ""
	if claims != nil {
		actor = claims.Username
	}
	slog.Info("maintenance action", "action", action, "by", actor)
	h.recordAudit(r, "maintenance.run", "maintenance", action, map[string]any{"result": result, "deferred": deferred})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"result":   result,
		"deferred": deferred,
	})
}

func (h *SettingsHandler) restartAllServices(ctx context.Context) (model.MaintenanceResult, error) {
	statuses, err := h.daemon.GetManagedServiceStatuses(ctx)
	if err != nil {
		return model.MaintenanceResult{}, fmt.Errorf("inspect managed services: %w", err)
	}
	active := make(map[string]bool, len(statuses))
	for _, status := range statuses {
		active[status.ID] = status.Status == "active"
	}

	// Dependent services are restarted through their canonical controllers.
	// An inactive optional service stays inactive; restart-all must never enable
	// DHCP or Suricata behind the administrator's back.
	for _, id := range []string{"unbound", "dhcp", "suricata"} {
		if !active[id] {
			continue
		}
		if err := h.controlManagedService(ctx, id, "restart"); err != nil {
			return model.MaintenanceResult{}, fmt.Errorf("restart %s through its managed controller: %w", id, err)
		}
	}
	if err := h.daemon.RestartCoreServices(ctx); err != nil {
		return model.MaintenanceResult{}, fmt.Errorf("schedule core service restart: %w", err)
	}
	return model.MaintenanceResult{
		Result:   "Serviços dependentes reconciliados; reinício do Manager e Net-Daemon agendado",
		Deferred: true,
	}, nil
}

// ── POST /api/settings/connectivity — Real connectivity test ──

type connectivityResult struct {
	Label   string  `json:"label"`
	Target  string  `json:"target"`
	Status  string  `json:"status"`
	Latency *string `json:"latency"`
}

func (h *SettingsHandler) ConnectivityTest(w http.ResponseWriter, r *http.Request) {
	checks, err := h.daemon.RunConnectivityTest(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	results := make([]connectivityResult, 0, len(checks))
	for _, check := range checks {
		result := connectivityResult{Label: check.Label, Target: check.Target, Status: check.Status}
		if check.LatencyMS > 0 {
			latency := fmt.Sprintf("%d ms", check.LatencyMS)
			result.Latency = &latency
		}
		results = append(results, result)
	}
	writeJSON(w, http.StatusOK, map[string]any{"checks": results})
}

// ── Settings-specific helpers ─────────────────────────────────
// Prefixed to avoid collisions with other helpers in the package.
