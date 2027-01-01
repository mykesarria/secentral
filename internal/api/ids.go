package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/ipc"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/requestaudit"
	"github.com/secentral/secentral/internal/suricata"
)

const (
	suricataConfigKey  = "suricata_config"
	suricataSourcesKey = "suricata_sources"
)

type SuricataStore interface {
	GetConfig(string, any) error
	SetConfig(string, any) error
	List() ([]FirewallRule, error)
}

type SuricataHandler struct {
	store  SuricataStore
	daemon *ipc.Client
}

func suricataConfigAuditSummary(config model.SuricataConfig) map[string]any {
	return map[string]any{
		"mode": config.Mode, "profile": config.Profile, "interface": config.Interface,
		"home_networks": config.HomeNetworks, "max_pending": config.MaxPending, "autostart": config.Autostart,
	}
}

func NewSuricataHandler(store SuricataStore, daemon *ipc.Client) *SuricataHandler {
	return &SuricataHandler{store: store, daemon: daemon}
}

func (h *SuricataHandler) Overview(w http.ResponseWriter, r *http.Request) {
	config, err := h.loadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load Suricata configuration: "+err.Error())
		return
	}
	states, err := h.loadSourceStates(config.Profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load Suricata rule sources: "+err.Error())
		return
	}
	runtime, runtimeErr := h.daemon.GetSuricataRuntime(r.Context())
	if config.Interface == "" && len(runtime.Interfaces) > 0 {
		config.Interface = runtime.Interfaces[0]
	}
	if len(config.HomeNetworks) == 0 && len(runtime.SuggestedHomeNetworks) > 0 {
		config.HomeNetworks = append([]string(nil), runtime.SuggestedHomeNetworks...)
	}
	// Overview exposes only current health conditions. Warnings produced by a
	// completed rule update are returned by that mutating request and shown by
	// the transient notice center; persisting them here made old informational
	// messages accumulate forever on the IDS/IPS screen. Source-specific update
	// failures remain available on each source card through LastError.
	warnings := suricataWarnings(config, runtime, runtimeErr, states)
	writeJSON(w, http.StatusOK, map[string]any{
		"config": config, "runtime": runtime,
		"sources": mergeSuricataSources(states), "warnings": warnings,
		"runtime_available": runtimeErr == nil,
	})
}

// Alerts returns a stable, server-side page from Suricata EVE and its rotated
// files. The selected period is shared by the IDS/IPS module and Dashboard so
// totals and rows cannot disagree because of different client-side windows.
func (h *SuricataHandler) Alerts(w http.ResponseWriter, r *http.Request) {
	since, until, err := connectionHistoryRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	page := 1
	if parsed, parseErr := strconv.Atoi(r.URL.Query().Get("page")); parseErr == nil && parsed > 0 {
		page = parsed
	}
	limit := 10
	if parsed, parseErr := strconv.Atoi(r.URL.Query().Get("limit")); parseErr == nil && parsed > 0 {
		limit = parsed
	}
	if limit > 50 {
		limit = 50
	}
	if page > 100000 {
		writeError(w, http.StatusBadRequest, "alert page is outside the supported range")
		return
	}
	severity := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("severity")))
	if severity != "" && severity != "all" && severity != "high" && severity != "medium" && severity != "low" {
		writeError(w, http.StatusBadRequest, "invalid alert severity filter")
		return
	}
	action := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action")))
	if action != "" && action != "all" && action != "blocked" && action != "allowed" {
		writeError(w, http.StatusBadRequest, "invalid alert action filter")
		return
	}
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if len(search) > 160 {
		writeError(w, http.StatusBadRequest, "alert search cannot exceed 160 characters")
		return
	}
	result, err := h.daemon.GetSuricataAlerts(r.Context(), model.SuricataAlertQuery{
		Since: since, Until: until, Limit: limit, Offset: (page - 1) * limit,
		Severity: severity, Action: action, Search: search,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *SuricataHandler) SaveConfig(w http.ResponseWriter, r *http.Request) {
	var config model.SuricataConfig
	if err := decodeBody(r, &config); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	previous, err := h.loadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load previous Suricata configuration: "+err.Error())
		return
	}
	previousStates, err := h.loadSourceStates(previous.Profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load previous Suricata rule sources: "+err.Error())
		return
	}
	normalizeSuricataConfig(&config)
	requestaudit.Enrich(r.Context(), "suricata", map[string]any{
		"before": suricataConfigAuditSummary(previous), "after": suricataConfigAuditSummary(config),
	})
	if err := h.validateConfig(r, config); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	rules, err := h.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load firewall rules: "+err.Error())
		return
	}
	if err := h.daemon.ApplySuricata(r.Context(), config, rules); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	rollbackRuntime := func(cause string) string {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if rollbackErr := h.daemon.ApplySuricata(rollbackCtx, previous, rules); rollbackErr != nil {
			return cause + "; previous Suricata runtime could not be restored: " + rollbackErr.Error()
		}
		return cause
	}
	if err := h.store.SetConfig(suricataConfigKey, config); err != nil {
		writeError(w, http.StatusInternalServerError, rollbackRuntime("persist Suricata configuration: "+err.Error()))
		return
	}
	if config.Profile != "custom" {
		states := sourceStatesForProfile(config.Profile)
		if err := h.store.SetConfig(suricataSourcesKey, states); err != nil {
			restoreErrors := []string{"persist Suricata profile: " + err.Error()}
			if restoreErr := h.store.SetConfig(suricataConfigKey, previous); restoreErr != nil {
				restoreErrors = append(restoreErrors, "restore previous configuration in database: "+restoreErr.Error())
			}
			if restoreErr := h.store.SetConfig(suricataSourcesKey, previousStates); restoreErr != nil {
				restoreErrors = append(restoreErrors, "restore previous source profile in database: "+restoreErr.Error())
			}
			writeError(w, http.StatusInternalServerError, rollbackRuntime(strings.Join(restoreErrors, "; ")))
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"saved": true})
}

// ControlService is the single Manager-side entry point for Suricata runtime
// changes. Both the dedicated IDS/IPS page and Settings > Services call this
// method so validation, managed configuration and NFQUEUE rollback can never
// be bypassed by a generic systemctl action.
func (h *SuricataHandler) ControlService(ctx context.Context, action string) error {
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "start" && action != "stop" && action != "restart" && action != "toggle" {
		return fmt.Errorf("unsupported Suricata action %q", action)
	}

	var runtime model.SuricataRuntime
	if action == "toggle" {
		var err error
		runtime, err = h.daemon.GetSuricataRuntime(ctx)
		if err != nil {
			return fmt.Errorf("inspect Suricata runtime: %w", err)
		}
		if runtime.ServiceStatus == "active" {
			action = "stop"
		} else {
			action = "start"
		}
	}
	if action == "stop" {
		rules, err := h.store.List()
		if err != nil {
			return fmt.Errorf("load firewall rules: %w", err)
		}
		if err := h.daemon.StopSuricata(ctx, rules); err != nil {
			return fmt.Errorf("stop Suricata safely: %w", err)
		}
		return nil
	}

	config, err := h.loadConfig()
	if err != nil {
		return fmt.Errorf("load Suricata configuration: %w", err)
	}
	if config.Interface == "" {
		if len(runtime.Interfaces) == 0 {
			var err error
			runtime, err = h.daemon.GetSuricataRuntime(ctx)
			if err != nil {
				return fmt.Errorf("inspect Suricata interfaces: %w", err)
			}
		}
		if len(runtime.Interfaces) == 0 {
			return errors.New("no usable interface was detected for Suricata")
		}
		config.Interface = runtime.Interfaces[0]
	}
	if len(config.HomeNetworks) == 0 {
		if len(runtime.SuggestedHomeNetworks) == 0 {
			var runtimeErr error
			runtime, runtimeErr = h.daemon.GetSuricataRuntime(ctx)
			if runtimeErr != nil {
				return fmt.Errorf("derive Suricata HOME_NET: %w", runtimeErr)
			}
		}
		config.HomeNetworks = append([]string(nil), runtime.SuggestedHomeNetworks...)
	}
	if err := h.validateConfigContext(ctx, config); err != nil {
		return err
	}
	rules, err := h.store.List()
	if err != nil {
		return fmt.Errorf("load firewall rules: %w", err)
	}
	// StartSuricata is intentionally used for both start and restart. The
	// Net-Daemon detects an active unit and performs the same validated restart
	// sequence while NFQUEUE is detached and later restored atomically.
	if err := h.daemon.StartSuricata(ctx, config, rules); err != nil {
		return fmt.Errorf("apply Suricata desired state: %w", err)
	}
	if err := h.store.SetConfig(suricataConfigKey, config); err != nil {
		return fmt.Errorf("persist Suricata configuration: %w", err)
	}
	return nil
}

func (h *SuricataHandler) ToggleSource(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	input.ID = strings.TrimSpace(input.ID)
	if _, ok := suricataSourceCatalog()[input.ID]; !ok {
		writeError(w, http.StatusNotFound, "unknown Suricata rule source")
		return
	}
	config, err := h.loadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	states, err := h.loadSourceStates(config.Profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := states[input.ID]
	previousEnabled := state.Enabled
	state.Enabled = input.Enabled
	state.LastError = ""
	states[input.ID] = state
	requestaudit.Enrich(r.Context(), input.ID, map[string]any{
		"before": map[string]any{"enabled": previousEnabled}, "after": map[string]any{"enabled": input.Enabled},
	})
	if enabledSourceCount(states) == 0 {
		writeError(w, http.StatusUnprocessableEntity, "at least one rule source must remain enabled")
		return
	}
	config.Profile = "custom"
	if err := h.store.SetConfig(suricataSourcesKey, states); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.store.SetConfig(suricataConfigKey, config); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true, "profile": "custom"})
}

func (h *SuricataHandler) UpdateRules(w http.ResponseWriter, r *http.Request) {
	config, err := h.loadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	states, err := h.loadSourceStates(config.Profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	enabled := make([]string, 0, len(states))
	for id, state := range states {
		if state.Enabled {
			enabled = append(enabled, id)
		}
	}
	sort.Strings(enabled)
	rules, err := h.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load firewall rules: "+err.Error())
		return
	}
	result, err := h.daemon.UpdateSuricataRules(r.Context(), enabled, config, rules)
	if err != nil {
		errorMessage := err.Error()
		for _, id := range enabled {
			state := states[id]
			state.LastError = ""
			if strings.Contains(strings.ToLower(errorMessage), strings.ToLower(id)) {
				state.LastError = errorMessage
			}
			states[id] = state
		}
		_ = h.store.SetConfig(suricataSourcesKey, states)
		writeError(w, http.StatusBadGateway, errorMessage)
		return
	}
	for _, id := range enabled {
		state := states[id]
		if warning := warningForSuricataSource(result.Warnings, id); warning != "" {
			state.LastError = warning
		} else {
			updated := result.UpdatedAt
			state.LastUpdated = &updated
			state.LastError = ""
		}
		states[id] = state
	}
	if err := h.store.SetConfig(suricataSourcesKey, states); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	requestaudit.Enrich(r.Context(), "suricata", map[string]any{
		"enabled_sources": enabled, "rule_count": result.RuleCount,
		"blocking_rule_count": result.BlockingRuleCount, "warnings": result.Warnings,
		"degraded": result.Degraded,
	})
	writeJSON(w, http.StatusOK, result)
}

func (h *SuricataHandler) loadConfig() (model.SuricataConfig, error) {
	var config model.SuricataConfig
	if err := h.store.GetConfig(suricataConfigKey, &config); err != nil {
		return model.SuricataConfig{}, err
	}
	if config.Mode == "" {
		config = model.SuricataConfig{
			Mode: "ids", Profile: "essential",
			MaxPending: 1024, Autostart: false,
		}
	}
	normalizeSuricataConfig(&config)
	return config, nil
}

func (h *SuricataHandler) loadSourceStates(profile string) (map[string]model.SuricataSourceState, error) {
	states := make(map[string]model.SuricataSourceState)
	if err := h.store.GetConfig(suricataSourcesKey, &states); err != nil {
		return nil, err
	}
	if len(states) == 0 {
		states = sourceStatesForProfile(profile)
	}
	for id := range suricataSourceCatalog() {
		if _, ok := states[id]; !ok {
			states[id] = model.SuricataSourceState{}
		}
	}
	return states, nil
}

func (h *SuricataHandler) validateConfig(r *http.Request, config model.SuricataConfig) error {
	return h.validateConfigContext(r.Context(), config)
}

func (h *SuricataHandler) validateConfigContext(ctx context.Context, config model.SuricataConfig) error {
	if err := suricata.ValidateConfig(config); err != nil {
		return err
	}
	runtime, err := h.daemon.GetSuricataRuntime(ctx)
	if err != nil {
		return fmt.Errorf("verify Suricata interface: %w", err)
	}
	if config.Mode == "ips" && !runtime.NFQSupported {
		return errors.New("this Suricata build does not provide NFQUEUE support required by IPS mode")
	}
	for _, name := range runtime.Interfaces {
		if name == config.Interface {
			return nil
		}
	}
	return fmt.Errorf("interface %q is not present on this system", config.Interface)
}

func normalizeSuricataConfig(config *model.SuricataConfig) {
	config.Mode = strings.ToLower(strings.TrimSpace(config.Mode))
	config.Profile = strings.ToLower(strings.TrimSpace(config.Profile))
	config.Interface = strings.TrimSpace(config.Interface)
	if config.MaxPending == 0 {
		config.MaxPending = 1024
	}
	networks := make([]string, 0, len(config.HomeNetworks))
	seen := make(map[string]struct{}, len(config.HomeNetworks))
	for _, raw := range config.HomeNetworks {
		value := strings.TrimSpace(raw)
		if _, _, err := net.ParseCIDR(value); err != nil {
			// Preserve invalid entries so the validator can return a precise error.
			value = raw
		}
		if _, ok := seen[value]; value != "" && !ok {
			seen[value] = struct{}{}
			networks = append(networks, value)
		}
	}
	config.HomeNetworks = networks
}

func suricataSourceCatalog() map[string]model.SuricataRuleSource {
	return map[string]model.SuricataRuleSource{
		"et/open": {
			ID: "et/open", Name: "Emerging Threats Open",
			Description: "Assinaturas abertas de ameaças, exploração, malware e atividade suspeita.",
			License:     "Open",
		},
		"abuse.ch/feodotracker": {
			ID: "abuse.ch/feodotracker", Name: "abuse.ch Feodo Tracker",
			Description: "Indicadores de comando e controle associados a botnets rastreadas pelo abuse.ch.",
			License:     "CC0",
		},
		"abuse.ch/sslbl-blacklist": {
			ID: "abuse.ch/sslbl-blacklist", Name: "abuse.ch SSL Blacklist",
			Description: "Certificados e infraestrutura TLS observados em campanhas maliciosas.",
			License:     "CC0",
		},
		"abuse.ch/urlhaus": {
			ID: "abuse.ch/urlhaus", Name: "abuse.ch URLhaus",
			Description: "Indicadores de distribuição de malware publicados pelo projeto URLhaus.",
			License:     "CC0",
		},
		"ptrules/open": {
			ID: "ptrules/open", Name: "Positive Technologies Open",
			Description: "Regras comunitárias adicionais para ataques e vulnerabilidades de rede.",
			License:     "Open",
		},
		"oisf/trafficid": {
			ID: "oisf/trafficid", Name: "OISF Traffic ID",
			Description: "Identificação de aplicações para enriquecer a visibilidade do tráfego.",
			License:     "Open",
		},
	}
}

func mergeSuricataSources(states map[string]model.SuricataSourceState) []model.SuricataRuleSource {
	catalog := suricataSourceCatalog()
	sources := make([]model.SuricataRuleSource, 0, len(catalog))
	for id, source := range catalog {
		state := states[id]
		source.Enabled = state.Enabled
		source.LastUpdated = state.LastUpdated
		source.LastError = state.LastError
		sources = append(sources, source)
	}
	sort.Slice(sources, func(left, right int) bool { return sources[left].Name < sources[right].Name })
	return sources
}

func sourceStatesForProfile(profile string) map[string]model.SuricataSourceState {
	enabled := map[string]bool{"et/open": true}
	if profile == "balanced" || profile == "strict" {
		enabled["abuse.ch/feodotracker"] = true
		enabled["abuse.ch/sslbl-blacklist"] = true
		enabled["abuse.ch/urlhaus"] = true
	}
	if profile == "strict" {
		enabled["ptrules/open"] = true
		enabled["oisf/trafficid"] = true
	}
	states := make(map[string]model.SuricataSourceState)
	for id := range suricataSourceCatalog() {
		states[id] = model.SuricataSourceState{Enabled: enabled[id]}
	}
	return states
}

func enabledSourceCount(states map[string]model.SuricataSourceState) int {
	count := 0
	for _, state := range states {
		if state.Enabled {
			count++
		}
	}
	return count
}

func warningForSuricataSource(warnings []string, sourceID string) string {
	sourceID = strings.ToLower(strings.TrimSpace(sourceID))
	if sourceID == "" {
		return ""
	}
	for _, warning := range warnings {
		if strings.Contains(strings.ToLower(warning), sourceID) {
			return strings.TrimSpace(warning)
		}
	}
	return ""
}

func globalSuricataUpdateWarnings(warnings []string) []string {
	global := make([]string, 0, len(warnings))
	catalog := suricataSourceCatalog()
	for _, warning := range warnings {
		lower := strings.ToLower(warning)
		sourceSpecific := false
		for sourceID := range catalog {
			if strings.Contains(lower, strings.ToLower(sourceID)) {
				sourceSpecific = true
				break
			}
		}
		if !sourceSpecific {
			global = appendUniqueWarning(global, warning)
		}
	}
	return global
}

func appendUniqueWarning(warnings []string, warning string) []string {
	warning = strings.TrimSpace(warning)
	if warning == "" {
		return warnings
	}
	for _, current := range warnings {
		if current == warning {
			return warnings
		}
	}
	return append(warnings, warning)
}

func suricataWarnings(config model.SuricataConfig, runtime model.SuricataRuntime, runtimeErr error, states map[string]model.SuricataSourceState) []string {
	warnings := make([]string, 0, 12)
	if runtimeErr != nil {
		return []string{"O Net-Daemon não respondeu; o estado real do Suricata não pôde ser confirmado."}
	}
	if !runtime.Installed {
		warnings = append(warnings, "Suricata não está instalado neste sistema.")
	}
	if runtime.Installed && runtime.RuleCount == 0 {
		warnings = append(warnings, "Nenhuma regra ativa foi encontrada. Atualize as fontes antes de iniciar a proteção.")
	}
	if runtime.Installed && !runtime.NFQSupported {
		warnings = append(warnings, "Esta compilação do Suricata não possui suporte NFQUEUE. O modo IDS continua disponível, mas o IPS não pode ser ativado.")
	}
	if config.Mode == "ips" && runtime.RuleCount > 0 && runtime.BlockingRuleCount == 0 {
		warnings = append(warnings, "O conjunto atual não contém regras drop/reject. O IPS está inline, mas as assinaturas apenas alertam; atualize as regras para aplicar a política de bloqueio do perfil.")
	}
	if runtime.ConfigError != "" {
		warnings = append(warnings, runtime.ConfigError)
	}
	if runtime.ServiceStatus == "failed" {
		warnings = append(warnings, "O Suricata está em estado de falha. Revise o último erro, corrija a configuração e use Iniciar serviço para tentar novamente.")
	}
	if config.Mode == "ips" && runtime.ServiceStatus != "active" {
		warnings = append(warnings, "O perfil está em IPS, mas nenhuma fila será anexada enquanto o serviço estiver parado.")
	}
	if runtime.ServiceStatus == "active" {
		capture := runtime.Capture
		switch {
		case !capture.Available:
			warnings = append(warnings, "O serviço Suricata está ativo, mas ainda não há estatísticas EVE de captura. Aguarde alguns segundos; se persistir, a interface pode não estar sendo inspecionada.")
		case !capture.Fresh:
			warnings = append(warnings, "O serviço Suricata está ativo, porém as estatísticas EVE pararam de avançar. A captura precisa ser verificada.")
		case capture.DecoderPackets == 0 && capture.KernelPackets == 0:
			warnings = append(warnings, "O Suricata está ativo e publica EVE, mas não contabilizou pacotes na interface selecionada.")
		}
		seen := capture.KernelPackets + capture.KernelDrops
		if capture.Fresh && seen >= 1000 && capture.KernelDrops*100 > seen {
			warnings = append(warnings, fmt.Sprintf("A captura do Suricata apresenta perda acima de 1%% (%d descartes em %d pacotes entregues/descartados).", capture.KernelDrops, seen))
		}
	}
	// Feed/update errors are deliberately not repeated as global health
	// banners. The rules update response carries them as transient notices and
	// each source card keeps its own LastError for diagnosis.
	return warnings
}
