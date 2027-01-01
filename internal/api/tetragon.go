package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/secentral/secentral/internal/model"
)

// tetragonPrivilegedClient keeps the HTTP layer read-only with respect to the
// kernel. Every probe and log read is delegated through the authenticated UDS
// boundary to the Net-Daemon.
type tetragonPrivilegedClient interface {
	GetTetragonOverview(context.Context) (model.TetragonOverview, error)
	GetTetragonEvents(context.Context, model.TetragonEventQuery) (model.TetragonEventPage, error)
	RunTetragonProbe(context.Context, model.TetragonProbeRequest) (model.TetragonProbeResult, error)
	UpdateTetragonPolicy(context.Context, model.TetragonPolicyUpdateRequest) (model.TetragonPolicyUpdateResult, error)
}

type TetragonHandler struct {
	daemon tetragonPrivilegedClient
	audit  SettingsAuditStore
}

func NewTetragonHandler(daemon tetragonPrivilegedClient, audit ...SettingsAuditStore) *TetragonHandler {
	handler := &TetragonHandler{daemon: daemon}
	if len(audit) > 0 {
		handler.audit = audit[0]
	}
	return handler
}

// Overview reports the actual host prerequisites and service state. It remains
// useful before Tetragon is installed and never starts a service as a side
// effect.
func (h *TetragonHandler) Overview(w http.ResponseWriter, r *http.Request) {
	if h.daemon == nil {
		writeError(w, http.StatusServiceUnavailable, "Tetragon controller is unavailable")
		return
	}
	overview, err := h.daemon.GetTetragonOverview(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "read Tetragon status: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, overview)
}

// Events returns only normalized and redacted JSON log records. The Tetragon
// gRPC socket stays private to the host and is never reachable from the web UI.
func (h *TetragonHandler) Events(w http.ResponseWriter, r *http.Request) {
	if h.daemon == nil {
		writeError(w, http.StatusServiceUnavailable, "Tetragon controller is unavailable")
		return
	}
	query, err := parseTetragonEventQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	events, err := h.daemon.GetTetragonEvents(r.Context(), query)
	if err != nil {
		writeError(w, http.StatusBadGateway, "read Tetragon events: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, events)
}

// Probe performs an operator-requested diagnostic. runtime=true asks tetra to
// load its temporary runtime probes; it never enables Tetragon or applies a
// tracing/enforcement policy.
func (h *TetragonHandler) Probe(w http.ResponseWriter, r *http.Request) {
	if h.daemon == nil {
		writeError(w, http.StatusServiceUnavailable, "Tetragon controller is unavailable")
		return
	}
	var request model.TetragonProbeRequest
	if err := decodeBody(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Tetragon diagnostic request")
		return
	}
	result, err := h.daemon.RunTetragonProbe(r.Context(), request)
	if err != nil {
		writeError(w, http.StatusBadGateway, "run Tetragon diagnostic: "+err.Error())
		return
	}
	recordSecurityAudit(h.audit, r, "security.tetragon.probe", "tetragon", "runtime", map[string]any{
		"runtime_probe": request.Runtime,
	})
	writeJSON(w, http.StatusOK, result)
}

// UpdatePolicy toggles one fixed SECENTRAL observability policy. The policy ID
// comes from the URL allowlist and policy YAML never crosses the HTTP boundary.
// Enforcement policies are not exposed here and remain reserved for S8.
func (h *TetragonHandler) UpdatePolicy(w http.ResponseWriter, r *http.Request) {
	if h.daemon == nil {
		writeError(w, http.StatusServiceUnavailable, "Tetragon controller is unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !tetragonManagedPolicyIDAllowed(id) {
		writeError(w, http.StatusBadRequest, "Tetragon observability policy is not managed by SECENTRAL")
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Tetragon policy request")
		return
	}
	result, err := h.daemon.UpdateTetragonPolicy(r.Context(), model.TetragonPolicyUpdateRequest{ID: id, Enabled: body.Enabled})
	if err != nil {
		writeError(w, http.StatusBadGateway, "update Tetragon policy: "+err.Error())
		return
	}
	recordSecurityAudit(h.audit, r, "security.tetragon.policy.update", "tetragon_policy", id, map[string]any{
		"enabled":   body.Enabled,
		"restarted": result.Restarted,
	})
	writeJSON(w, http.StatusOK, result)
}

func tetragonManagedPolicyIDAllowed(id string) bool {
	switch id {
	case "observe-sensitive-paths", "observe-privilege-change":
		return true
	default:
		return false
	}
}

func parseTetragonEventQuery(r *http.Request) (model.TetragonEventQuery, error) {
	query := model.TetragonEventQuery{SinceMinutes: 60, Limit: 100}
	if raw := strings.TrimSpace(r.URL.Query().Get("minutes")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 1_440 {
			return query, fmt.Errorf("período de eventos Tetragon inválido")
		}
		query.SinceMinutes = value
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 200 {
			return query, fmt.Errorf("limite de eventos Tetragon inválido")
		}
		query.Limit = value
	}
	query.Category = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	if query.Category == "" {
		query.Category = "all"
	}
	if !tetragonCategoryAllowed(query.Category) {
		return query, fmt.Errorf("categoria de evento Tetragon inválida")
	}
	return query, nil
}

func tetragonCategoryAllowed(category string) bool {
	switch category {
	case "all", "process", "file", "privilege", "ebpf", "network", "other":
		return true
	default:
		return false
	}
}
