package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
)

const (
	securityCorrelationCandidateLimit = 500
	securityCorrelationTelemetryLimit = 10000
	securityCorrelationNetworkWindow  = 5 * time.Minute
	securityCorrelationRuntimeWindow  = 2 * time.Minute
	securityCorrelationHostWindow     = 24 * time.Hour
)

type securityCorrelationStore interface {
	ListSecurityFindings(model.SecurityFindingQuery) ([]model.SecurityFinding, bool, error)
	ListConnectionLogs(ConnectionLogFilter) ([]ConnectionLog, error)
	ListFirewallEvents(ConnectionLogFilter) ([]model.FirewallEvent, error)
}

type securityCorrelationDaemonClient interface {
	GetSuricataAlerts(context.Context, model.SuricataAlertQuery) (model.SuricataAlertPage, error)
	GetTetragonEvents(context.Context, model.TetragonEventQuery) (model.TetragonEventPage, error)
}

type SecurityCorrelationsHandler struct {
	store  securityCorrelationStore
	daemon securityCorrelationDaemonClient
}

func NewSecurityCorrelationsHandler(store securityCorrelationStore, daemon securityCorrelationDaemonClient) *SecurityCorrelationsHandler {
	return &SecurityCorrelationsHandler{store: store, daemon: daemon}
}

func normalizedProcessName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	return strings.ToLower(filepath.Base(value))
}

func nearestTetragonProcessEvent(connection *ConnectionLog, alertAt time.Time, events []model.TetragonEvent) *model.TetragonEvent {
	if connection == nil {
		return nil
	}
	process := normalizedProcessName(connection.ProcessName)
	if process == "" {
		return nil
	}
	anchor := parseCorrelationTime(connection.LastSeen, connection.TS, connection.FirstSeen)
	if anchor.IsZero() {
		anchor = alertAt.UTC()
	}
	var best *model.TetragonEvent
	bestDistance := securityCorrelationRuntimeWindow + time.Nanosecond
	for i := range events {
		event := &events[i]
		if normalizedProcessName(event.Process) != process {
			continue
		}
		// Prefer exact PID identity when both telemetry sources have it. A PID
		// mismatch means this is another instance of the same executable and must
		// not be used as independent runtime evidence.
		if connection.ProcessPID > 0 && event.PID > 0 && connection.ProcessPID != event.PID {
			continue
		}
		observed := parseCorrelationTime(event.Timestamp)
		distance := timeDistance(anchor, observed)
		if distance <= securityCorrelationRuntimeWindow && distance < bestDistance {
			best = event
			bestDistance = distance
		}
	}
	return best
}

func enrichNetworkCorrelationWithTetragon(c model.SecurityCorrelation, event *model.TetragonEvent) model.SecurityCorrelation {
	if event == nil {
		return c
	}
	observed := parseCorrelationTime(event.Timestamp)
	ref := fmt.Sprintf("tetragon:%s:%s:%d", event.Timestamp, event.EventType, event.PID)
	c.Evidence = append(c.Evidence, model.SecurityCorrelationEvidence{
		Source: "tetragon", Type: "runtime_event", ObservedAt: event.Timestamp,
		Title: "Processo observado pelo Tetragon", Resource: strings.TrimSpace(event.Process + " · " + event.EventType), SourceRef: ref,
	})
	c.Entities = appendUniqueEntity(c.Entities, "process", event.Process)
	c.Rationale = append(c.Rationale, "O Tetragon observou o mesmo processo associado ao fluxo em uma janela de até 2 minutos, adicionando evidência independente de runtime.")
	if !observed.IsZero() {
		first := parseCorrelationTime(c.FirstSeen)
		last := parseCorrelationTime(c.LastSeen)
		if first.IsZero() || observed.Before(first) {
			c.FirstSeen = observed.Format(time.RFC3339Nano)
		}
		if last.IsZero() || observed.After(last) {
			c.LastSeen = observed.Format(time.RFC3339Nano)
		}
	}
	if c.Confidence == "medium" {
		c.Confidence = "high"
	}
	refs := make([]string, 0, len(c.Evidence))
	for _, evidence := range c.Evidence {
		refs = append(refs, evidence.SourceRef)
	}
	c.ID = correlationID(c.Kind, refs...)
	return c
}

func tetragonCorrelationQuery(since, until time.Time, now time.Time) (model.TetragonEventQuery, bool) {
	windowStart := now.Add(-24 * time.Hour)
	if until.Before(windowStart) {
		return model.TetragonEventQuery{}, false
	}
	if since.Before(windowStart) {
		since = windowStart
	}
	minutes := int(now.Sub(since).Minutes()) + 1
	if minutes < 1 {
		minutes = 1
	}
	if minutes > 1_440 {
		minutes = 1_440
	}
	return model.TetragonEventQuery{SinceMinutes: minutes, Limit: 200, Category: "all"}, true
}

func parseCorrelationTime(values ...string) time.Time {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return parsed.UTC()
		}
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

func correlationID(kind string, refs ...string) string {
	clean := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref = strings.TrimSpace(ref); ref != "" {
			clean = append(clean, ref)
		}
	}
	sort.Strings(clean)
	sum := sha256.Sum256([]byte(kind + "\x00" + strings.Join(clean, "\x00")))
	return "corr:" + hex.EncodeToString(sum[:8])
}

func correlationSeverityRank(value string) int {
	switch value {
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func correlationMatches(c model.SecurityCorrelation, q model.SecurityCorrelationQuery) bool {
	if q.Kind != "" && q.Kind != "all" && c.Kind != q.Kind {
		return false
	}
	if q.Severity != "" && q.Severity != "all" && c.Severity != q.Severity {
		return false
	}
	if q.Confidence != "" && q.Confidence != "all" && c.Confidence != q.Confidence {
		return false
	}
	if q.Status != "" && q.Status != "all" && c.Status != q.Status {
		return false
	}
	search := strings.ToLower(strings.TrimSpace(q.Search))
	if search == "" {
		return true
	}
	parts := []string{c.Title, c.Summary, c.Kind, c.Scope}
	for _, entity := range c.Entities {
		parts = append(parts, entity.Type, entity.Value)
	}
	for _, evidence := range c.Evidence {
		parts = append(parts, evidence.Source, evidence.Title, evidence.Resource, evidence.SourceRef)
	}
	return strings.Contains(strings.ToLower(strings.Join(parts, " ")), search)
}

func timeDistance(left, right time.Time) time.Duration {
	if left.IsZero() || right.IsZero() {
		return time.Duration(1<<63 - 1)
	}
	if left.Before(right) {
		return right.Sub(left)
	}
	return left.Sub(right)
}

func normalizedIP(value string) string {
	if ip := net.ParseIP(strings.TrimSpace(value)); ip != nil {
		return ip.String()
	}
	return ""
}

func normalizedPort(value string) int {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

// alertEndpointMatch makes the entity relationship explicit. Remote IP is
// mandatory; when port/protocol/client identity are known on both sides they
// must agree. This avoids correlating unrelated flows that merely share a CDN
// or NAT endpoint during the same five-minute window.
func alertEndpointMatch(alert model.SuricataAlert, remoteIP, remotePort, clientIP, protocol string) (int, bool) {
	remoteIP = normalizedIP(remoteIP)
	if remoteIP == "" {
		return 0, false
	}
	var alertRemotePort int
	var alertClientIP string
	switch remoteIP {
	case normalizedIP(alert.DestIP):
		alertRemotePort = alert.DestPort
		alertClientIP = normalizedIP(alert.SourceIP)
	case normalizedIP(alert.SourceIP):
		alertRemotePort = alert.SourcePort
		alertClientIP = normalizedIP(alert.DestIP)
	default:
		return 0, false
	}

	score := 1 // exact remote IP
	candidatePort := normalizedPort(remotePort)
	if candidatePort > 0 && alertRemotePort > 0 {
		if candidatePort != alertRemotePort {
			return 0, false
		}
		score += 2
	}
	candidateProtocol := strings.TrimSpace(protocol)
	if candidateProtocol != "" && strings.TrimSpace(alert.Protocol) != "" {
		if !strings.EqualFold(candidateProtocol, alert.Protocol) {
			return 0, false
		}
		score++
	}
	candidateClient := normalizedIP(clientIP)
	if candidateClient != "" && alertClientIP != "" {
		if candidateClient != alertClientIP {
			return 0, false
		}
		score += 3
	}
	return score, true
}

func nearestConnection(alert model.SuricataAlert, logs []ConnectionLog) *ConnectionLog {
	var best *ConnectionLog
	bestScore := -1
	bestDistance := securityCorrelationNetworkWindow + time.Nanosecond
	for i := range logs {
		log := &logs[i]
		score, ok := alertEndpointMatch(alert, log.RemoteIP, log.RemotePort, log.ClientIP, log.Protocol)
		if !ok {
			continue
		}
		observed := parseCorrelationTime(log.LastSeen, log.TS, log.FirstSeen)
		distance := timeDistance(alert.Timestamp.UTC(), observed)
		if distance > securityCorrelationNetworkWindow {
			continue
		}
		if score > bestScore || (score == bestScore && distance < bestDistance) {
			best = log
			bestScore = score
			bestDistance = distance
		}
	}
	return best
}

func nearestFirewallEvent(alert model.SuricataAlert, events []model.FirewallEvent) *model.FirewallEvent {
	var best *model.FirewallEvent
	bestScore := -1
	bestDistance := securityCorrelationNetworkWindow + time.Nanosecond
	for i := range events {
		event := &events[i]
		score, ok := alertEndpointMatch(alert, event.RemoteIP, event.RemotePort, event.ClientIP, event.Protocol)
		if !ok {
			continue
		}
		distance := timeDistance(alert.Timestamp.UTC(), event.LastSeen.UTC())
		if distance > securityCorrelationNetworkWindow {
			continue
		}
		if score > bestScore || (score == bestScore && distance < bestDistance) {
			best = event
			bestScore = score
			bestDistance = distance
		}
	}
	return best
}

func appendUniqueEntity(entities []model.SecurityCorrelationEntity, entityType, value string) []model.SecurityCorrelationEntity {
	value = strings.TrimSpace(value)
	if value == "" {
		return entities
	}
	for _, entity := range entities {
		if entity.Type == entityType && strings.EqualFold(entity.Value, value) {
			return entities
		}
	}
	return append(entities, model.SecurityCorrelationEntity{Type: entityType, Value: value})
}

func networkCorrelation(alert model.SuricataAlert, connection *ConnectionLog, firewall *model.FirewallEvent) (model.SecurityCorrelation, bool) {
	if connection == nil && firewall == nil {
		return model.SecurityCorrelation{}, false
	}
	alertAt := alert.Timestamp.UTC()
	evidence := []model.SecurityCorrelationEvidence{{
		Source: "suricata", Type: "network_alert", ObservedAt: alertAt.Format(time.RFC3339Nano),
		Title: alert.Signature, Resource: fmt.Sprintf("%s:%d → %s:%d", alert.SourceIP, alert.SourcePort, alert.DestIP, alert.DestPort),
		SourceRef: fmt.Sprintf("suricata:sid:%d@%s", alert.SignatureID, alertAt.Format(time.RFC3339Nano)),
	}}
	refs := []string{fmt.Sprintf("suricata:%d:%s", alert.SignatureID, alertAt.Format(time.RFC3339Nano))}
	entities := make([]model.SecurityCorrelationEntity, 0, 5)
	remoteIP := ""
	clientIP := ""
	domain := ""
	process := ""
	first, last := alertAt, alertAt
	rationale := make([]string, 0, 3)
	confidence := "medium"
	contained := strings.EqualFold(alert.Action, "blocked")

	if connection != nil {
		observed := parseCorrelationTime(connection.LastSeen, connection.TS, connection.FirstSeen)
		if !observed.IsZero() {
			if observed.Before(first) {
				first = observed
			}
			if observed.After(last) {
				last = observed
			}
		}
		remoteIP = normalizedIP(connection.RemoteIP)
		clientIP = normalizedIP(connection.ClientIP)
		domain = strings.TrimSpace(connection.Domain)
		process = strings.TrimSpace(connection.ProcessName)
		resource := strings.TrimSpace(strings.Join([]string{clientIP, "→", remoteIP}, " "))
		if domain != "" {
			resource += " · " + domain
		}
		evidence = append(evidence, model.SecurityCorrelationEvidence{
			Source: "connections", Type: "flow", ObservedAt: observed.Format(time.RFC3339Nano),
			Title: "Fluxo de rede observado", Resource: resource, SourceRef: fmt.Sprintf("connection:%d", connection.ID),
		})
		refs = append(refs, fmt.Sprintf("connection:%d", connection.ID))
		rationale = append(rationale, "O alerta Suricata coincide no mesmo IP remoto e em uma janela de até 5 minutos com um fluxo registrado pelo SECENTRAL.")
		if domain != "" && connection.DNSSource != "" {
			dnsAt := parseCorrelationTime(connection.DNSObservedAt)
			if dnsAt.IsZero() {
				dnsAt = observed
			}
			evidence = append(evidence, model.SecurityCorrelationEvidence{
				Source: "dns", Type: "identity", ObservedAt: dnsAt.Format(time.RFC3339Nano),
				Title: "Identidade DNS associada ao fluxo", Resource: domain,
				SourceRef: fmt.Sprintf("connection:%d:dns:%s", connection.ID, connection.DNSSource),
			})
			refs = append(refs, fmt.Sprintf("connection:%d:dns:%s", connection.ID, connection.DNSSource))
			rationale = append(rationale, "O histórico do fluxo preserva a identidade DNS usada na resolução, sem inferir domínio por PTR.")
			if strings.EqualFold(connection.DNSConfidence, "high") {
				confidence = "high"
			}
		}
	}

	if firewall != nil {
		observed := firewall.LastSeen.UTC()
		if observed.Before(first) {
			first = observed
		}
		if observed.After(last) {
			last = observed
		}
		if remoteIP == "" {
			remoteIP = normalizedIP(firewall.RemoteIP)
		}
		if clientIP == "" {
			clientIP = normalizedIP(firewall.ClientIP)
		}
		evidence = append(evidence, model.SecurityCorrelationEvidence{
			Source: "nftables", Type: "firewall_decision", ObservedAt: observed.Format(time.RFC3339Nano),
			Title: firewall.Label, Resource: strings.TrimSpace(firewall.RemoteIP + ":" + firewall.RemotePort),
			SourceRef: "firewall:" + firewall.ID,
		})
		refs = append(refs, "firewall:"+firewall.ID)
		rationale = append(rationale, "Uma decisão nftables para o mesmo IP remoto ocorreu na mesma janela temporal do alerta.")
		if strings.EqualFold(firewall.Action, "drop") || strings.EqualFold(firewall.Action, "reject") {
			contained = true
			confidence = "high"
		}
	}

	if remoteIP == "" {
		if normalizedIP(alert.DestIP) != "" {
			remoteIP = normalizedIP(alert.DestIP)
		} else {
			remoteIP = normalizedIP(alert.SourceIP)
		}
	}
	entities = appendUniqueEntity(entities, "ip", remoteIP)
	entities = appendUniqueEntity(entities, "client_ip", clientIP)
	entities = appendUniqueEntity(entities, "domain", domain)
	entities = appendUniqueEntity(entities, "process", process)

	if len(evidence) < 2 {
		return model.SecurityCorrelation{}, false
	}
	status := "review_required"
	if contained {
		status = "contained"
	}
	return model.SecurityCorrelation{
		ID: correlationID("network_activity", refs...), Kind: "network_activity",
		Severity: suricataFinding(alert).Severity, Confidence: confidence, Status: status,
		Title:   "Atividade de rede confirmada por múltiplas fontes",
		Summary: "Um alerta Suricata foi associado a telemetria independente do mesmo endpoint e janela temporal.",
		Scope:   "network", FirstSeen: first.Format(time.RFC3339Nano), LastSeen: last.Format(time.RFC3339Nano),
		Entities: entities, Evidence: evidence, Rationale: rationale,
		Recommendation: "Revisar as evidências em conjunto. S7 correlaciona contexto, mas não executa bloqueios nem altera políticas automaticamente.",
	}, true
}

func hostCorrelations(findings []model.SecurityFinding) []model.SecurityCorrelation {
	lynis := make([]model.SecurityFinding, 0)
	chk := make([]model.SecurityFinding, 0)
	for _, finding := range findings {
		if finding.Scope != "local_host" || finding.Status != "review_required" {
			continue
		}
		switch finding.Source {
		case "lynis":
			if finding.Severity == "medium" || finding.Severity == "high" {
				lynis = append(lynis, finding)
			}
		case "chkrootkit":
			if finding.Severity == "medium" || finding.Severity == "high" {
				chk = append(chk, finding)
			}
		}
	}
	result := make([]model.SecurityCorrelation, 0)
	usedLynis := make(map[string]bool)
	for _, signal := range chk {
		signalAt := parseCorrelationTime(signal.ObservedAt)
		best := -1
		bestDistance := securityCorrelationHostWindow + time.Nanosecond
		for i, posture := range lynis {
			if usedLynis[posture.ID] {
				continue
			}
			distance := timeDistance(signalAt, parseCorrelationTime(posture.ObservedAt))
			if distance <= securityCorrelationHostWindow && distance < bestDistance {
				best, bestDistance = i, distance
			}
		}
		if best < 0 {
			continue
		}
		posture := lynis[best]
		usedLynis[posture.ID] = true
		postureAt := parseCorrelationTime(posture.ObservedAt)
		first, last := postureAt, signalAt
		if signalAt.Before(postureAt) {
			first, last = signalAt, postureAt
		}
		severity := signal.Severity
		if correlationSeverityRank(posture.Severity) > correlationSeverityRank(severity) {
			severity = posture.Severity
		}
		result = append(result, model.SecurityCorrelation{
			ID: correlationID("host_risk_context", posture.ID, signal.ID), Kind: "host_risk_context",
			Severity: severity, Confidence: "medium", Status: "review_required",
			Title:   "Indício local coincide com fragilidade de postura",
			Summary: "Lynis e chkrootkit registraram observações que exigem revisão no mesmo appliance em uma janela de 24 horas. Isso aumenta o contexto de investigação, mas não demonstra causalidade.",
			Scope:   "local_host", FirstSeen: first.Format(time.RFC3339Nano), LastSeen: last.Format(time.RFC3339Nano),
			Entities: []model.SecurityCorrelationEntity{{Type: "host", Value: "SECENTRAL appliance"}},
			Evidence: []model.SecurityCorrelationEvidence{
				{Source: "lynis", Type: "posture", ObservedAt: posture.ObservedAt, Title: posture.Title, Resource: posture.Resource, SourceRef: posture.SourceRef},
				{Source: "chkrootkit", Type: "compromise_indicator", ObservedAt: signal.ObservedAt, Title: signal.Title, Resource: signal.Resource, SourceRef: signal.SourceRef},
			},
			Rationale:      []string{"As duas observações pertencem ao mesmo host local e ocorreram em até 24 horas.", "A correlação combina contexto de postura e integridade, sem converter um indício isolado em confirmação de comprometimento."},
			Recommendation: "Investigar primeiro o indício do chkrootkit e usar o achado Lynis como contexto de hardening. Não aplicar resposta automática com base apenas nesta correlação.",
		})
	}
	return result
}

func (h *SecurityCorrelationsHandler) List(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, http.StatusServiceUnavailable, "security correlations are unavailable")
		return
	}
	since, until, err := securityFindingRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kind, err := normalizeSecurityFindingFilter(r.URL.Query().Get("kind"), "all", map[string]struct{}{"all": {}, "network_activity": {}, "host_risk_context": {}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid security correlation kind")
		return
	}
	severity, err := normalizeSecurityFindingFilter(r.URL.Query().Get("severity"), "all", map[string]struct{}{"all": {}, "high": {}, "medium": {}, "low": {}, "info": {}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid security correlation severity")
		return
	}
	confidence, err := normalizeSecurityFindingFilter(r.URL.Query().Get("confidence"), "all", map[string]struct{}{"all": {}, "high": {}, "medium": {}, "low": {}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid security correlation confidence")
		return
	}
	status, err := normalizeSecurityFindingFilter(r.URL.Query().Get("status"), "all", map[string]struct{}{"all": {}, "review_required": {}, "contained": {}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid security correlation status")
		return
	}
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if len(search) > 160 {
		writeError(w, http.StatusBadRequest, "security correlation search cannot exceed 160 characters")
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil || parsed < 1 || parsed > 200 {
			writeError(w, http.StatusBadRequest, "security correlation limit must be between 1 and 200")
			return
		}
		limit = parsed
	}
	query := model.SecurityCorrelationQuery{Since: since, Until: until, Kind: kind, Severity: severity, Confidence: confidence, Status: status, Search: search, Limit: limit}
	sourceErrors := map[string]string{}
	all := make([]model.SecurityCorrelation, 0, limit)

	scanner, scannerTruncated, storeErr := h.store.ListSecurityFindings(model.SecurityFindingQuery{Since: since, Until: until, Source: "all", Class: "all", Severity: "all", Status: "all", Limit: securityCorrelationCandidateLimit})
	if storeErr != nil {
		sourceErrors["scanners"] = "Achados locais indisponíveis"
	} else {
		all = append(all, hostCorrelations(scanner)...)
	}

	connections, connErr := h.store.ListConnectionLogs(ConnectionLogFilter{Since: since, Until: until, Limit: securityCorrelationTelemetryLimit, Order: "newest"})
	if connErr != nil {
		sourceErrors["connections"] = "Histórico de conexões indisponível"
	}
	firewall, firewallErr := h.store.ListFirewallEvents(ConnectionLogFilter{Since: since, Until: until, Limit: securityCorrelationTelemetryLimit, Order: "newest"})
	if firewallErr != nil {
		sourceErrors["nftables"] = "Eventos de firewall indisponíveis"
	}
	truncated := scannerTruncated || len(connections) >= securityCorrelationTelemetryLimit || len(firewall) >= securityCorrelationTelemetryLimit
	tetragonEvents := []model.TetragonEvent(nil)

	if h.daemon == nil {
		sourceErrors["suricata"] = "Alertas Suricata indisponíveis: cliente do Net-Daemon não configurado"
		sourceErrors["tetragon"] = "Eventos Tetragon indisponíveis: cliente do Net-Daemon não configurado"
	} else {
		if runtimeQuery, ok := tetragonCorrelationQuery(since, until, time.Now().UTC()); ok {
			runtimePage, runtimeErr := h.daemon.GetTetragonEvents(r.Context(), runtimeQuery)
			if runtimeErr != nil {
				sourceErrors["tetragon"] = "Eventos Tetragon indisponíveis"
			} else {
				tetragonEvents = make([]model.TetragonEvent, 0, len(runtimePage.Events))
				for _, event := range runtimePage.Events {
					observed := parseCorrelationTime(event.Timestamp)
					if observed.IsZero() || observed.Before(since) || observed.After(until) {
						continue
					}
					tetragonEvents = append(tetragonEvents, event)
				}
				if runtimePage.Warning != "" {
					sourceErrors["tetragon"] = "Eventos Tetragon parcialmente disponíveis"
				}
				truncated = truncated || len(runtimePage.Events) >= runtimeQuery.Limit || runtimePage.Warning != ""
			}
		}
		page, alertErr := h.daemon.GetSuricataAlerts(r.Context(), model.SuricataAlertQuery{Since: since, Until: until, Limit: securityCorrelationCandidateLimit, Offset: 0})
		if alertErr != nil {
			sourceErrors["suricata"] = "Alertas Suricata indisponíveis"
		} else {
			truncated = truncated || page.Total > len(page.Alerts)
			for _, alert := range page.Alerts {
				connection := nearestConnection(alert, connections)
				correlation, ok := networkCorrelation(alert, connection, nearestFirewallEvent(alert, firewall))
				if ok {
					correlation = enrichNetworkCorrelationWithTetragon(correlation, nearestTetragonProcessEvent(connection, alert.Timestamp, tetragonEvents))
					all = append(all, correlation)
				}
			}
		}
	}

	filtered := make([]model.SecurityCorrelation, 0, len(all))
	seen := make(map[string]struct{}, len(all))
	for _, correlation := range all {
		if _, exists := seen[correlation.ID]; exists {
			continue
		}
		seen[correlation.ID] = struct{}{}
		if correlationMatches(correlation, query) {
			filtered = append(filtered, correlation)
		}
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		left, right := parseCorrelationTime(filtered[i].LastSeen), parseCorrelationTime(filtered[j].LastSeen)
		if !left.Equal(right) {
			return left.After(right)
		}
		if correlationSeverityRank(filtered[i].Severity) != correlationSeverityRank(filtered[j].Severity) {
			return correlationSeverityRank(filtered[i].Severity) > correlationSeverityRank(filtered[j].Severity)
		}
		return filtered[i].ID > filtered[j].ID
	})
	if len(filtered) > limit {
		filtered = filtered[:limit]
		truncated = true
	}
	if len(sourceErrors) == 0 {
		sourceErrors = nil
	}
	writeJSON(w, http.StatusOK, model.SecurityCorrelationPage{Since: since, Until: until, Limit: limit, Correlations: filtered, Truncated: truncated, SourceErrors: sourceErrors, GeneratedAt: time.Now().UTC()})
}
