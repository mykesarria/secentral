package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
)

const securityFindingCandidateLimit = 500

type securityFindingStore interface {
	ListSecurityFindings(model.SecurityFindingQuery) ([]model.SecurityFinding, bool, error)
}

type securityFindingSuricataClient interface {
	GetSuricataAlerts(context.Context, model.SuricataAlertQuery) (model.SuricataAlertPage, error)
}

type SecurityFindingsHandler struct {
	store  securityFindingStore
	daemon securityFindingSuricataClient
}

func NewSecurityFindingsHandler(store securityFindingStore, daemon securityFindingSuricataClient) *SecurityFindingsHandler {
	return &SecurityFindingsHandler{store: store, daemon: daemon}
}

func securityFindingRange(r *http.Request) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	since := now.Add(-7 * 24 * time.Hour)
	until := now
	if raw := strings.TrimSpace(r.URL.Query().Get("from")); raw != "" {
		parsed, err := parseHistoryTime(raw)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		since = parsed
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("to")); raw != "" {
		parsed, err := parseHistoryTime(raw)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		until = parsed
	}
	if !since.Before(until) {
		return time.Time{}, time.Time{}, fmt.Errorf("from must be earlier than to")
	}
	if until.Sub(since) > 90*24*time.Hour {
		return time.Time{}, time.Time{}, fmt.Errorf("security finding range cannot exceed 90 days")
	}
	return since, until, nil
}

func normalizeSecurityFindingFilter(raw, fallback string, allowed map[string]struct{}) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		value = fallback
	}
	if _, ok := allowed[value]; !ok {
		return "", fmt.Errorf("unsupported filter %q", value)
	}
	return value, nil
}

func suricataFinding(alert model.SuricataAlert) model.SecurityFinding {
	severity := "low"
	if alert.Severity <= 1 {
		severity = "high"
	} else if alert.Severity == 2 {
		severity = "medium"
	}
	status := "detected"
	if strings.EqualFold(alert.Action, "blocked") {
		status = "blocked"
	}
	resource := strings.TrimSpace(fmt.Sprintf("%s:%d → %s:%d", alert.SourceIP, alert.SourcePort, alert.DestIP, alert.DestPort))
	if alert.SourcePort == 0 && alert.DestPort == 0 {
		resource = strings.TrimSpace(alert.SourceIP + " → " + alert.DestIP)
	}
	observed := alert.Timestamp.UTC().Format(time.RFC3339Nano)
	return model.SecurityFinding{
		ID:             fmt.Sprintf("suricata:%d:%s:%s:%s", alert.SignatureID, observed, alert.SourceIP, alert.DestIP),
		Source:         "suricata",
		Class:          "network_alert",
		Severity:       severity,
		Status:         status,
		Category:       alert.Category,
		Title:          alert.Signature,
		Description:    strings.TrimSpace(strings.Join([]string{alert.Protocol, alert.AppProtocol}, " ")),
		Resource:       resource,
		Recommendation: "Revisar o alerta no contexto do fluxo e da assinatura; S6 não correlaciona nem aplica resposta automática.",
		ObservedAt:     observed,
		Scope:          "network",
		SourceRef:      fmt.Sprintf("suricata:sid:%d@%s", alert.SignatureID, observed),
	}
}

func findingMatchesFilters(finding model.SecurityFinding, query model.SecurityFindingQuery) bool {
	if query.Source != "all" && query.Source != "" && finding.Source != query.Source {
		return false
	}
	if query.Class != "all" && query.Class != "" && finding.Class != query.Class {
		return false
	}
	if query.Severity != "all" && query.Severity != "" && finding.Severity != query.Severity {
		return false
	}
	if query.Status != "all" && query.Status != "" && finding.Status != query.Status {
		return false
	}
	if search := strings.ToLower(strings.TrimSpace(query.Search)); search != "" {
		haystack := strings.ToLower(strings.Join([]string{
			finding.Title, finding.Description, finding.Resource, finding.Category, finding.SourceRef,
		}, " "))
		if !strings.Contains(haystack, search) {
			return false
		}
	}
	return true
}

func (h *SecurityFindingsHandler) List(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "security findings are unavailable")
		return
	}
	since, until, err := securityFindingRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	source, err := normalizeSecurityFindingFilter(r.URL.Query().Get("source"), "all", map[string]struct{}{"all": {}, "lynis": {}, "chkrootkit": {}, "suricata": {}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid security finding source")
		return
	}
	class, err := normalizeSecurityFindingFilter(r.URL.Query().Get("class"), "all", map[string]struct{}{"all": {}, "posture": {}, "compromise_indicator": {}, "network_alert": {}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid security finding class")
		return
	}
	severity, err := normalizeSecurityFindingFilter(r.URL.Query().Get("severity"), "all", map[string]struct{}{"all": {}, "high": {}, "medium": {}, "low": {}, "info": {}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid security finding severity")
		return
	}
	status, err := normalizeSecurityFindingFilter(r.URL.Query().Get("status"), "all", map[string]struct{}{"all": {}, "review_required": {}, "advisory": {}, "incomplete": {}, "detected": {}, "blocked": {}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid security finding status")
		return
	}
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if len(search) > 160 {
		writeError(w, http.StatusBadRequest, "security finding search cannot exceed 160 characters")
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil || parsed < 1 || parsed > 500 {
			writeError(w, http.StatusBadRequest, "security finding limit must be between 1 and 500")
			return
		}
		limit = parsed
	}

	query := model.SecurityFindingQuery{
		Since: since, Until: until, Source: source, Class: class,
		Severity: severity, Status: status, Search: search, Limit: securityFindingCandidateLimit,
	}
	findings := make([]model.SecurityFinding, 0, limit)
	truncated := false
	sourceErrors := map[string]string{}

	wantScanner := source != "suricata" && class != "network_alert" && status != "detected" && status != "blocked"
	if wantScanner {
		scannerFindings, more, storeErr := h.store.ListSecurityFindings(query)
		if storeErr != nil {
			if source == "lynis" || source == "chkrootkit" || class == "posture" || class == "compromise_indicator" {
				writeError(w, http.StatusInternalServerError, "normalized scanner findings unavailable")
				return
			}
			sourceErrors["scanners"] = "Achados locais indisponíveis"
		} else {
			findings = append(findings, scannerFindings...)
			truncated = truncated || more
		}
	}

	wantSuricata := source != "lynis" && source != "chkrootkit" && class != "posture" && class != "compromise_indicator" && severity != "info" && status != "review_required" && status != "advisory" && status != "incomplete"
	if wantSuricata && h.daemon == nil {
		if source == "suricata" || class == "network_alert" || status == "detected" || status == "blocked" {
			writeError(w, http.StatusServiceUnavailable, "Suricata findings unavailable")
			return
		}
		sourceErrors["suricata"] = "Alertas Suricata indisponíveis"
	}
	if wantSuricata && h.daemon != nil {
		action := ""
		if status == "blocked" {
			action = "blocked"
		} else if status == "detected" {
			action = "allowed"
		}
		page, suricataErr := h.daemon.GetSuricataAlerts(r.Context(), model.SuricataAlertQuery{
			Since: since, Until: until, Limit: securityFindingCandidateLimit, Offset: 0,
			Severity: severity, Action: action, Search: search,
		})
		if suricataErr != nil {
			if source == "suricata" {
				writeError(w, http.StatusBadGateway, "Suricata findings unavailable")
				return
			}
			sourceErrors["suricata"] = "Suricata findings unavailable"
		} else {
			truncated = truncated || page.Total > len(page.Alerts)
			for _, alert := range page.Alerts {
				finding := suricataFinding(alert)
				if findingMatchesFilters(finding, query) {
					findings = append(findings, finding)
				}
			}
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		left, leftErr := time.Parse(time.RFC3339Nano, findings[i].ObservedAt)
		right, rightErr := time.Parse(time.RFC3339Nano, findings[j].ObservedAt)
		if leftErr == nil && rightErr == nil && !left.Equal(right) {
			return left.After(right)
		}
		return findings[i].ID > findings[j].ID
	})
	if len(findings) > limit {
		findings = findings[:limit]
		truncated = true
	}
	if len(sourceErrors) == 0 {
		sourceErrors = nil
	}
	writeJSON(w, http.StatusOK, model.SecurityFindingPage{
		Since: since, Until: until, Limit: limit, Findings: findings,
		Truncated: truncated, SourceErrors: sourceErrors, GeneratedAt: time.Now().UTC(),
	})
}
