package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/requestaudit"
)

func (h *SettingsHandler) recordAudit(r *http.Request, action, targetType, targetID string, details map[string]any) {
	if h.auditStore == nil {
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	event := SettingsAuditEvent{
		Timestamp:  time.Now().UTC(),
		RequestID:  requestaudit.RequestID(r.Context()),
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		ClientIP:   requestClientIP(r),
		Outcome:    "success",
		Details:    details,
	}
	if claims != nil {
		event.ActorID = claims.Subject
		event.ActorUsername = claims.Username
	}
	if event.Details == nil {
		event.Details = map[string]any{}
	}
	if err := h.auditStore.RecordSettingsAudit(event); err != nil {
		slog.Warn("record settings audit", "action", action, "err", err)
	}
}

type auditEventResponse struct {
	ID         string         `json:"id"`
	Timestamp  string         `json:"timestamp"`
	RequestID  string         `json:"requestId,omitempty"`
	Source     string         `json:"source"`
	Level      string         `json:"level"`
	Service    string         `json:"service"`
	Unit       string         `json:"unit,omitempty"`
	Category   string         `json:"category"`
	Action     string         `json:"action,omitempty"`
	TargetType string         `json:"targetType,omitempty"`
	TargetID   string         `json:"targetId,omitempty"`
	Actor      string         `json:"actor,omitempty"`
	ClientIP   string         `json:"clientIp,omitempty"`
	Outcome    string         `json:"outcome,omitempty"`
	Integrity  string         `json:"integrity,omitempty"`
	Message    string         `json:"message"`
	PID        int            `json:"pid,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
}

type auditSourceResponse struct {
	Available bool   `json:"available"`
	Warning   string `json:"warning,omitempty"`
}

type auditSummaryResponse struct {
	TotalEvents    int `json:"totalEvents"`
	Errors         int `json:"errors"`
	Warnings       int `json:"warnings"`
	PanelActions   int `json:"panelActions"`
	ServicesActive int `json:"servicesActive"`
	ServicesTotal  int `json:"servicesTotal"`
}

type auditOverviewResponse struct {
	GeneratedAt string                         `json:"generatedAt"`
	Events      []auditEventResponse           `json:"events"`
	Services    []serviceInfoResponse          `json:"services"`
	Summary     auditSummaryResponse           `json:"summary"`
	Integrity   SettingsAuditIntegrity         `json:"integrity"`
	Sources     map[string]auditSourceResponse `json:"sources"`
}

type auditQuery struct {
	Source       string
	Service      string
	Level        string
	Search       string
	SinceMinutes int
	Limit        int
}

// AuditOverview combines the persisted control-plane trail, a bounded view of
// managed service journals and their current operational state. Each source is
// independently degradable so an unavailable journal never hides panel audit
// records, and vice versa.
func (h *SettingsHandler) AuditOverview(w http.ResponseWriter, r *http.Request) {
	query, err := parseAuditQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	since := time.Now().UTC().Add(-time.Duration(query.SinceMinutes) * time.Minute)

	var panelEvents []SettingsAuditEvent
	var panelErr error
	var integrity SettingsAuditIntegrity
	var integrityErr error
	var journalEvents []model.AuditJournalEntry
	var journalErr error
	var services []serviceInfoResponse
	var servicesErr error
	var wait sync.WaitGroup

	wait.Add(1)
	go func() {
		defer wait.Done()
		if h.auditStore == nil {
			panelErr = fmt.Errorf("armazenamento de auditoria indisponível")
			integrityErr = panelErr
			return
		}
		panelEvents, panelErr = h.auditStore.ListSettingsAudit(since, query.Limit)
		if panelErr == nil {
			integrity, integrityErr = h.auditStore.VerifySettingsAudit()
		} else {
			integrityErr = panelErr
		}
	}()

	wait.Add(1)
	go func() {
		defer wait.Done()
		serviceIDs := []string(nil)
		if query.Service != "all" {
			serviceIDs = []string{query.Service}
		}
		journalEvents, journalErr = h.daemon.GetAuditJournal(r.Context(), model.AuditJournalRequest{
			ServiceIDs: serviceIDs, SinceMinutes: query.SinceMinutes, Limit: query.Limit,
		})
	}()

	wait.Add(1)
	go func() {
		defer wait.Done()
		services, servicesErr = h.managedServices(r.Context())
	}()
	wait.Wait()

	events := make([]auditEventResponse, 0, len(panelEvents)+len(journalEvents))
	if query.Source == "all" || query.Source == "panel" {
		for _, event := range panelEvents {
			normalized := normalizePanelAuditEvent(event)
			if auditEventMatches(normalized, query) {
				events = append(events, normalized)
			}
		}
	}
	if query.Source == "all" || query.Source == "journal" {
		for _, event := range journalEvents {
			normalized := normalizeJournalAuditEvent(event)
			if auditEventMatches(normalized, query) {
				events = append(events, normalized)
			}
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Timestamp > events[j].Timestamp })
	if len(events) > query.Limit {
		events = events[:query.Limit]
	}

	summary := auditSummaryResponse{TotalEvents: len(events), ServicesTotal: len(services)}
	for _, event := range events {
		switch event.Level {
		case "error":
			summary.Errors++
		case "warning":
			summary.Warnings++
		}
		if event.Source == "panel" {
			summary.PanelActions++
		}
	}
	for _, service := range services {
		if service.Status == "active" {
			summary.ServicesActive++
		}
	}

	response := auditOverviewResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Events:      events,
		Services:    services,
		Summary:     summary,
		Integrity:   integrity,
		Sources: map[string]auditSourceResponse{
			"panel":     auditSourceState(panelErr),
			"journal":   auditSourceState(journalErr),
			"services":  auditSourceState(servicesErr),
			"integrity": auditSourceState(integrityErr),
		},
	}
	writeJSON(w, http.StatusOK, response)
}

func parseAuditQuery(r *http.Request) (auditQuery, error) {
	query := auditQuery{
		Source:       strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source"))),
		Service:      strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service"))),
		Level:        strings.ToLower(strings.TrimSpace(r.URL.Query().Get("level"))),
		Search:       strings.TrimSpace(r.URL.Query().Get("q")),
		SinceMinutes: 1_440,
		Limit:        200,
	}
	if query.Source == "" {
		query.Source = "all"
	}
	if query.Service == "" {
		query.Service = "all"
	}
	if query.Level == "" {
		query.Level = "all"
	}
	if !stringIn(query.Source, "all", "panel", "journal") {
		return query, fmt.Errorf("fonte de auditoria inválida")
	}
	if query.Service != "all" && findUnitByID(query.Service) == "" {
		return query, fmt.Errorf("serviço de auditoria inválido")
	}
	if !stringIn(query.Level, "all", "error", "warning", "info", "debug") {
		return query, fmt.Errorf("nível de auditoria inválido")
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("minutes")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 10_080 {
			return query, fmt.Errorf("período de auditoria inválido")
		}
		query.SinceMinutes = value
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 50_000 {
			return query, fmt.Errorf("limite de auditoria inválido")
		}
		query.Limit = value
	}
	if len(query.Search) > 160 {
		return query, fmt.Errorf("busca de auditoria excede 160 caracteres")
	}
	return query, nil
}

func normalizePanelAuditEvent(event SettingsAuditEvent) auditEventResponse {
	actor := strings.TrimSpace(event.ActorUsername)
	if actor == "" {
		actor = "sistema"
	}
	level := "info"
	if status, ok := numericDetail(event.Details, "status"); ok {
		if status >= 500 {
			level = "error"
		} else if status >= 400 {
			level = "warning"
		}
	}
	return auditEventResponse{
		ID: fmt.Sprintf("panel-%d", event.ID), Timestamp: event.Timestamp.UTC().Format(time.RFC3339Nano),
		RequestID: event.RequestID,
		Source:    "panel", Level: level, Service: panelAuditService(event), Category: "command",
		Action: event.Action, TargetType: event.TargetType, TargetID: event.TargetID,
		Actor: actor, ClientIP: event.ClientIP,
		Outcome: event.Outcome, Integrity: event.EventHash,
		Message: panelAuditMessage(event), Details: event.Details,
	}
}

func normalizeJournalAuditEvent(event model.AuditJournalEntry) auditEventResponse {
	return auditEventResponse{
		ID: "journal-" + event.ID, Timestamp: event.Timestamp, Source: "journal",
		Level: event.Level, Service: event.Service, Unit: event.Unit, Category: "service",
		Message: event.Message, PID: event.PID,
	}
}

func panelAuditService(event SettingsAuditEvent) string {
	if event.TargetType == "service" && findUnitByID(event.TargetID) != "" {
		return event.TargetID
	}
	switch event.TargetType {
	case "firewall", "nat":
		return "nftables"
	case "dns":
		return "unbound"
	case "ids":
		return "suricata"
	case "network":
		return "netdaemon"
	}
	return "manager"
}

func panelAuditMessage(event SettingsAuditEvent) string {
	target := panelAuditTargetLabel(event)
	if target == "" {
		target = strings.TrimSpace(event.TargetType)
	}
	labels := map[string]string{
		"user.create": "Usuário criado", "user.update": "Usuário atualizado",
		"user.status": "Estado do usuário alterado", "user.delete": "Usuário removido",
		"user.password.reset": "Senha de usuário redefinida", "session.password.change": "Senha da sessão alterada",
		"service.start": "Serviço iniciado", "service.stop": "Serviço interrompido", "service.restart": "Serviço reiniciado",
		"backup.export": "Backup exportado", "backup.import": "Backup restaurado",
		"maintenance.run": "Manutenção executada", "settings.general.update": "Configurações gerais atualizadas",
		"panel.request":      "Comando executado pelo painel",
		"auth.login.success": "Sessão autenticada", "auth.login.rejected": "Tentativa de login rejeitada",
		"auth.session.refresh": "Sessão renovada", "auth.session.refresh.rejected": "Renovação de sessão rejeitada",
		"auth.logout":          "Sessão encerrada",
		"firewall.rule.create": "Regra de firewall criada", "firewall.rule.update": "Regra de firewall atualizada",
		"firewall.rule.state": "Estado da regra de firewall alterado", "firewall.rule.delete": "Regra de firewall removida",
		"firewall.policy.apply": "Política de firewall reaplicada",
		"nat.rule.create":       "Port forward criado", "nat.rule.state": "Estado do port forward alterado", "nat.rule.delete": "Port forward removido",
		"dns.upstream.update": "Resolvedor DNS upstream alterado", "dns.override.create": "Exceção DNS criada",
		"dns.override.delete": "Exceção DNS removida", "dns.blocklist.create": "Lista DNS criada",
		"dns.blocklist.state": "Estado da lista DNS alterado", "dns.blocklist.delete": "Lista DNS removida",
		"dns.blocklists.update": "Listas DNS atualizadas", "dns.blocklist.update": "Lista DNS atualizada",
		"ids.config.update": "Configuração do IDS/IPS alterada", "ids.sources.update": "Fontes de regras do IDS/IPS alteradas",
		"ids.rules.update":         "Assinaturas do IDS/IPS atualizadas",
		"network.interface.create": "Interface virtual criada", "network.interface.update": "Interface de rede atualizada",
		"network.interface.delete": "Interface gerenciada removida", "network.vlan.create": "VLAN criada", "network.vlan.delete": "VLAN removida",
		"network.route.create": "Rota criada", "network.route.update": "Rota atualizada", "network.route.delete": "Rota removida",
		"network.gateway.create": "Gateway criado", "network.gateway.update": "Gateway atualizado", "network.gateway.delete": "Gateway removido",
		"network.dhcp.update": "Configuração DHCP alterada", "network.reservation.create": "Reserva DHCP criada",
		"network.reservation.delete": "Reserva DHCP removida", "network.device.update": "Dispositivo de rede atualizado",
		"network.device.forget": "Dispositivo de rede esquecido", "system.updates.check": "Atualizações do sistema consultadas",
		"config.update": "Configuração interna atualizada",
	}
	message := labels[event.Action]
	switch event.Action {
	case "firewall.rule.state":
		if enabled, ok := nestedBoolDetail(event.Details, "after", "enabled"); ok {
			if enabled {
				message = "Regra de firewall ativada"
			} else {
				message = "Regra de firewall desativada"
			}
		}
	case "nat.rule.state":
		if enabled, ok := nestedBoolDetail(event.Details, "after", "enabled"); ok {
			if enabled {
				message = "Port forward ativado"
			} else {
				message = "Port forward desativado"
			}
		}
	case "dns.blocklist.state":
		if enabled, ok := nestedBoolDetail(event.Details, "after", "enabled"); ok {
			if enabled {
				message = "Lista DNS ativada"
			} else {
				message = "Lista DNS desativada"
			}
		}
	case "dns.override.create":
		if overrideType, _ := event.Details["type"].(string); overrideType == "black" {
			message = "Domínio bloqueado"
		} else if overrideType == "white" {
			message = "Domínio permitido"
		}
	}
	if message == "" {
		message = event.Action
	}
	switch strings.ToLower(strings.TrimSpace(event.Outcome)) {
	case "failure":
		failureLabels := map[string]string{
			"service.start":   "Falha ao iniciar serviço",
			"service.stop":    "Falha ao interromper serviço",
			"service.restart": "Falha ao reiniciar serviço",
		}
		if failureMessage := failureLabels[event.Action]; failureMessage != "" {
			message = failureMessage
		} else {
			message = "Falha ao executar " + event.Action
		}
	case "denied":
		message = "Ação negada: " + event.Action
	}
	if target != "" {
		message += ": " + target
	}
	return message
}

func nestedBoolDetail(details map[string]any, group, key string) (bool, bool) {
	nested, ok := details[group].(map[string]any)
	if !ok {
		return false, false
	}
	value, ok := nested[key].(bool)
	return value, ok
}

func panelAuditTargetLabel(event SettingsAuditEvent) string {
	for _, key := range []string{"rule_name", "domain", "name", "list_name", "hostname"} {
		if value, ok := event.Details[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	if after, ok := event.Details["after"].(map[string]any); ok {
		for _, key := range []string{"name", "domain", "hostname"} {
			if value, ok := after[key].(string); ok && strings.TrimSpace(value) != "" {
				return strings.TrimSpace(value)
			}
		}
	}
	return strings.TrimSpace(event.TargetID)
}

func numericDetail(details map[string]any, key string) (int, bool) {
	if details == nil {
		return 0, false
	}
	switch value := details[key].(type) {
	case float64:
		return int(value), true
	case int:
		return value, true
	case json.Number:
		parsed, err := value.Int64()
		return int(parsed), err == nil
	default:
		return 0, false
	}
}

func auditEventMatches(event auditEventResponse, query auditQuery) bool {
	if query.Service != "all" && event.Service != query.Service {
		return false
	}
	if query.Level != "all" && event.Level != query.Level {
		return false
	}
	search := strings.ToLower(query.Search)
	if search == "" {
		return true
	}
	details, _ := json.Marshal(event.Details)
	haystack := strings.ToLower(strings.Join([]string{
		event.Service, event.Unit, event.Action, event.TargetType, event.TargetID,
		event.Actor, event.ClientIP, event.Outcome,
		event.RequestID, event.Integrity, event.Message, string(details),
	}, " "))
	return strings.Contains(haystack, search)
}

func auditSourceState(err error) auditSourceResponse {
	if err == nil {
		return auditSourceResponse{Available: true}
	}
	return auditSourceResponse{Available: false, Warning: err.Error()}
}

func stringIn(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}
