// General operating-mode, hostname, timezone and interface settings endpoints.
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
)

const (
	configSystemMode    = "system_mode"
	configHostname      = "system_hostname"
	configDomain        = "system_domain"
	configLanguage      = "system_language"
	configTimezone      = "system_timezone"
	configRetentionDays = "conn_retention_days"
)

type generalSettingsResponse struct {
	Mode                      model.OperatingMode `json:"mode"`
	Hostname                  string              `json:"hostname"`
	Domain                    string              `json:"domain"`
	Language                  string              `json:"language"`
	Timezone                  string              `json:"timezone"`
	RetentionDays             int                 `json:"retentionDays"`
	HostInterface             string              `json:"hostInterface,omitempty"`
	WANInterface              string              `json:"wanInterface,omitempty"`
	LANInterface              string              `json:"lanInterface,omitempty"`
	RuntimeHostInterface      string              `json:"runtimeHostInterface,omitempty"`
	RuntimeWANInterface       string              `json:"runtimeWanInterface,omitempty"`
	RuntimeLANInterface       string              `json:"runtimeLanInterface,omitempty"`
	InterfaceAssignmentSource string              `json:"interfaceAssignmentSource,omitempty"`
	NetworkReady              bool                `json:"networkReady"`
	NetworkSynchronized       bool                `json:"networkSynchronized"`
	NetworkWarning            string              `json:"networkWarning,omitempty"`
	RestartRequired           bool                `json:"restartRequired,omitempty"`
	Applied                   []string            `json:"applied,omitempty"`
}

func defaultGeneralSettings() generalSettingsResponse {
	hostname, _ := os.Hostname()
	return generalSettingsResponse{
		Mode:          model.ModeHost,
		Hostname:      hostname,
		Domain:        "local",
		Language:      "pt-BR",
		Timezone:      currentTimezone(),
		RetentionDays: 90,
	}
}

func (h *SettingsHandler) GeneralSettings(w http.ResponseWriter, r *http.Request) {
	settings := h.loadGeneralSettings(r.Context())
	writeJSON(w, http.StatusOK, settings)
}

func (h *SettingsHandler) SaveGeneralSettings(w http.ResponseWriter, r *http.Request) {
	var input generalSettingsResponse
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	input.Hostname = strings.ToLower(strings.TrimSpace(input.Hostname))
	input.Domain = strings.ToLower(strings.Trim(strings.TrimSpace(input.Domain), "."))
	input.Language = strings.TrimSpace(input.Language)
	input.Timezone = strings.TrimSpace(input.Timezone)
	if err := validateGeneralSettings(input); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	release, ok := h.beginExclusiveOperation(w)
	if !ok {
		return
	}
	defer release()

	previous, err := h.loadPersistedGeneralSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load persisted settings")
		return
	}
	if err := h.resolveGeneralInterfaces(r.Context(), &input); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}

	configs := map[string]string{
		configSystemMode:    string(input.Mode),
		configHostname:      input.Hostname,
		configDomain:        input.Domain,
		configLanguage:      input.Language,
		configTimezone:      input.Timezone,
		configRetentionDays: strconv.Itoa(input.RetentionDays),
	}
	if err := h.configDB.SetConfigs(configs); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to persist settings")
		return
	}
	result, err := h.applyGeneralSettings(r.Context(), input)
	if err != nil {
		rollbackErr := h.configDB.SetConfigs(map[string]string{
			configSystemMode:    string(previous.Mode),
			configHostname:      previous.Hostname,
			configDomain:        previous.Domain,
			configLanguage:      previous.Language,
			configTimezone:      previous.Timezone,
			configRetentionDays: strconv.Itoa(previous.RetentionDays),
		})
		if rollbackErr != nil {
			slog.Error("general settings rollback failed", "apply_error", err, "rollback_error", rollbackErr)
			writeError(w, http.StatusInternalServerError, "system apply failed and persisted settings rollback also failed")
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	slog.Info("general settings updated", "by", claims.Username, "mode", input.Mode,
		"hostname", input.Hostname, "timezone", input.Timezone)
	input.RestartRequired = result.RestartRequired
	input.Applied = result.Applied
	input.NetworkSynchronized = !result.RestartRequired
	h.recordAudit(r, "settings.general.update", "settings", "general", map[string]any{
		"mode": input.Mode, "hostname": input.Hostname, "domain": input.Domain,
		"language": input.Language, "timezone": input.Timezone,
		"retentionDays": input.RetentionDays, "restartRequired": input.RestartRequired,
	})
	writeJSON(w, http.StatusOK, input)
}

func (h *SettingsHandler) applyGeneralSettings(ctx context.Context, settings generalSettingsResponse) (model.GeneralSystemSettingsResult, error) {
	return h.daemon.ApplyGeneralSystemSettings(ctx, model.GeneralSystemSettings{
		Mode:          settings.Mode,
		Hostname:      settings.Hostname,
		Timezone:      settings.Timezone,
		HostInterface: settings.HostInterface,
		WANInterface:  settings.WANInterface,
		LANInterface:  settings.LANInterface,
	})
}

// ReconcilePersistedGeneralSettings reapplies the persisted Settings desired
// state through the same privileged controller used by an explicit save. It is
// invoked during Manager boot so a restored backup or reboot cannot leave the
// database claiming one operating mode/hostname/timezone while the OS and
// Net-Daemon continue with another.
func (h *SettingsHandler) ReconcilePersistedGeneralSettings(ctx context.Context) (model.GeneralSystemSettingsResult, error) {
	configs, err := h.configDB.GetAllConfigs()
	if err != nil {
		return model.GeneralSystemSettingsResult{}, err
	}
	if strings.TrimSpace(configs[configSystemMode]) == "" {
		// Installations created before Settings became authoritative do not have
		// a persisted mode yet. Never guess Host during boot and accidentally
		// reconfigure a working Gateway; the first explicit save will establish
		// the complete desired state.
		return model.GeneralSystemSettingsResult{}, nil
	}
	settings, err := h.loadPersistedGeneralSettings()
	if err != nil {
		return model.GeneralSystemSettingsResult{}, err
	}
	if err := validateGeneralSettings(settings); err != nil {
		return model.GeneralSystemSettingsResult{}, fmt.Errorf("persisted general settings are invalid: %w", err)
	}
	if err := h.resolveGeneralInterfaces(ctx, &settings); err != nil {
		return model.GeneralSystemSettingsResult{}, err
	}
	return h.applyGeneralSettings(ctx, settings)
}

func (h *SettingsHandler) loadPersistedGeneralSettings() (generalSettingsResponse, error) {
	settings := defaultGeneralSettings()
	configs, err := h.configDB.GetAllConfigs()
	if err != nil {
		return settings, err
	}
	if mode, parseErr := model.ParseOperatingMode(configs[configSystemMode]); parseErr == nil {
		settings.Mode = mode
	}
	if value := strings.TrimSpace(configs[configHostname]); value != "" {
		settings.Hostname = value
	}
	if value := strings.TrimSpace(configs[configDomain]); value != "" {
		settings.Domain = value
	}
	if value := strings.TrimSpace(configs[configLanguage]); value != "" {
		settings.Language = value
	}
	if value := strings.TrimSpace(configs[configTimezone]); value != "" {
		settings.Timezone = value
	}
	if value, parseErr := strconv.Atoi(strings.TrimSpace(configs[configRetentionDays])); parseErr == nil && value >= 1 && value <= 3650 {
		settings.RetentionDays = value
	}
	profiles, err := h.networkStore.ListInterfaceProfiles()
	if err != nil {
		return settings, err
	}
	settings.HostInterface, settings.WANInterface, settings.LANInterface = assignedInterfaces(profiles)
	if settings.HostInterface != "" || settings.WANInterface != "" || settings.LANInterface != "" {
		settings.InterfaceAssignmentSource = "profile"
	}
	updateGeneralNetworkReadiness(&settings)
	return settings, nil
}

func (h *SettingsHandler) loadGeneralSettings(ctx context.Context) generalSettingsResponse {
	settings, err := h.loadPersistedGeneralSettings()
	persistedWarning := ""
	if err != nil {
		settings = defaultGeneralSettings()
		persistedWarning = "Não foi possível ler as atribuições persistidas de interface."
	}

	// The GET endpoint reports current runtime truth for settings that affect the
	// operating system. Persisted values remain the desired state used by boot
	// reconciliation and rollback, but an out-of-band OS change must never be
	// presented as if it were already applied.
	if hostname, hostErr := os.Hostname(); hostErr == nil && strings.TrimSpace(hostname) != "" {
		settings.Hostname = strings.TrimSpace(hostname)
	}
	settings.Timezone = currentTimezone()
	if snapshot, snapshotErr := h.daemon.GetNetworkState(ctx); snapshotErr == nil {
		settings.Mode = snapshot.Mode
		settings.RuntimeHostInterface = snapshot.ConfiguredHostInterface
		settings.RuntimeWANInterface = snapshot.ConfiguredWANInterface
		settings.RuntimeLANInterface = snapshot.ConfiguredLANInterface
		if settings.Mode.IsHost() && settings.HostInterface == "" {
			if detected := preferredHostInterface(snapshot); detected != "" {
				settings.HostInterface = detected
				settings.InterfaceAssignmentSource = "detected"
			}
		}
	}
	updateGeneralNetworkReadiness(&settings)
	settings.NetworkSynchronized = generalInterfacesSynchronized(settings)
	if settings.NetworkReady && !settings.NetworkSynchronized {
		message := "As funções de interface salvas em Rede ainda não coincidem com a configuração ativa do Net-Daemon; salve Geral para reconciliar."
		if settings.NetworkWarning != "" {
			settings.NetworkWarning += " " + message
		} else {
			settings.NetworkWarning = message
		}
	}
	if persistedWarning != "" {
		if settings.NetworkWarning != "" {
			settings.NetworkWarning = persistedWarning + " " + settings.NetworkWarning
		} else {
			settings.NetworkWarning = persistedWarning
		}
	}
	return settings
}

func generalInterfacesSynchronized(settings generalSettingsResponse) bool {
	if settings.Mode.IsHost() {
		// Older daemons do not report configured_* fields. Empty runtime
		// evidence is therefore unknown rather than synchronized.
		return settings.HostInterface != "" && settings.RuntimeHostInterface != "" && settings.HostInterface == settings.RuntimeHostInterface
	}
	return settings.WANInterface != "" && settings.LANInterface != "" &&
		settings.RuntimeWANInterface != "" && settings.RuntimeLANInterface != "" &&
		settings.WANInterface == settings.RuntimeWANInterface && settings.LANInterface == settings.RuntimeLANInterface
}

func (h *SettingsHandler) resolveGeneralInterfaces(ctx context.Context, settings *generalSettingsResponse) error {
	profiles, err := h.networkStore.ListInterfaceProfiles()
	if err != nil {
		return fmt.Errorf("load interface assignments: %w", err)
	}
	if err := validatePrimaryInterfaceAssignments(settings.Mode, profiles); err != nil {
		return err
	}
	settings.HostInterface, settings.WANInterface, settings.LANInterface = assignedInterfaces(profiles)
	settings.InterfaceAssignmentSource = "profile"
	if settings.Mode.IsHost() && settings.HostInterface == "" {
		snapshot, snapshotErr := h.daemon.GetNetworkState(ctx)
		if snapshotErr == nil {
			settings.HostInterface = preferredHostInterface(snapshot)
		}
		if settings.HostInterface == "" {
			return errors.New("configure an interface with the Host role in Rede before enabling Host mode")
		}
		settings.InterfaceAssignmentSource = "detected"
	}
	if settings.Mode.IsGateway() && (settings.WANInterface == "" || settings.LANInterface == "") {
		return errors.New("configure exactly one WAN interface and one LAN interface in Rede before enabling Gateway mode")
	}
	updateGeneralNetworkReadiness(settings)
	return nil
}

func updateGeneralNetworkReadiness(settings *generalSettingsResponse) {
	settings.NetworkReady = false
	settings.NetworkWarning = ""
	if settings.Mode.IsHost() {
		settings.NetworkReady = settings.HostInterface != ""
		if !settings.NetworkReady {
			settings.NetworkWarning = "Nenhuma interface Host está atribuída. Configure a interface na tela Rede."
		} else if settings.InterfaceAssignmentSource == "detected" {
			settings.NetworkWarning = "Interface Host detectada automaticamente. Para fixar a atribuição, defina a função Host na tela Rede."
		}
		return
	}
	settings.NetworkReady = settings.WANInterface != "" && settings.LANInterface != "" && settings.WANInterface != settings.LANInterface
	if !settings.NetworkReady {
		settings.NetworkWarning = "O modo Gateway exige uma WAN e uma LAN distintas atribuídas na tela Rede."
	}
}

func validateGeneralSettings(settings generalSettingsResponse) error {
	if settings.Mode != model.ModeHost && settings.Mode != model.ModeGateway {
		return errors.New("invalid operating mode")
	}
	if err := validateDNSName(settings.Hostname, true); err != nil {
		return fmt.Errorf("hostname: %w", err)
	}
	if err := validateDNSName(settings.Domain, false); err != nil {
		return fmt.Errorf("domain: %w", err)
	}
	switch settings.Language {
	case "pt-BR", "en-US", "es":
	default:
		return errors.New("unsupported interface language")
	}
	if settings.Timezone == "" || strings.Contains(settings.Timezone, "..") || strings.HasPrefix(settings.Timezone, "/") {
		return errors.New("invalid timezone")
	}
	if info, err := os.Stat(filepath.Join("/usr/share/zoneinfo", settings.Timezone)); err != nil || info.IsDir() {
		return fmt.Errorf("timezone %q is not installed", settings.Timezone)
	}
	if settings.RetentionDays < 1 || settings.RetentionDays > 3650 {
		return errors.New("retention must be between 1 and 3650 days")
	}
	return nil
}

func validateDNSName(value string, allowSingleLabel bool) error {
	if value == "" || len(value) > 253 {
		return errors.New("must contain between 1 and 253 characters")
	}
	labels := strings.Split(value, ".")
	if !allowSingleLabel && len(labels) < 1 {
		return errors.New("invalid DNS name")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("invalid DNS label")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return errors.New("only lowercase letters, numbers, dots and hyphens are allowed")
			}
		}
	}
	return nil
}

func interfaceNamesByRole(profiles map[string]model.InterfaceProfile, role string) []string {
	names := make([]string, 0)
	for name, profile := range profiles {
		if strings.EqualFold(strings.TrimSpace(profile.Role), role) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func assignedInterfaces(profiles map[string]model.InterfaceProfile) (host, wan, lan string) {
	if names := interfaceNamesByRole(profiles, "host"); len(names) > 0 {
		host = names[0]
	}
	if names := interfaceNamesByRole(profiles, "wan"); len(names) > 0 {
		wan = names[0]
	}
	if names := interfaceNamesByRole(profiles, "lan"); len(names) > 0 {
		lan = names[0]
	}
	return host, wan, lan
}

func validatePrimaryInterfaceAssignments(mode model.OperatingMode, profiles map[string]model.InterfaceProfile) error {
	roles := []string{"host"}
	if mode.IsGateway() {
		roles = []string{"wan", "lan"}
	}
	for _, role := range roles {
		names := interfaceNamesByRole(profiles, role)
		if len(names) > 1 {
			return fmt.Errorf("multiple %s interfaces are assigned (%s); select exactly one primary %s interface", strings.ToUpper(role), strings.Join(names, ", "), strings.ToUpper(role))
		}
	}
	return nil
}

func preferredHostInterface(snapshot model.NetworkSnapshot) string {
	for _, item := range snapshot.Interfaces {
		if item.Name != "lo" && item.DefaultIPv4 {
			return item.Name
		}
	}
	for _, item := range snapshot.Interfaces {
		if item.Name != "lo" && item.AdminUp {
			return item.Name
		}
	}
	return ""
}

func currentTimezone() string {
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		if value := strings.TrimSpace(string(data)); value != "" {
			return value
		}
	}
	if link, err := os.Readlink("/etc/localtime"); err == nil {
		if index := strings.Index(link, "/zoneinfo/"); index >= 0 {
			return link[index+len("/zoneinfo/"):]
		}
	}
	return "UTC"
}

// ── GET /api/settings/system — Real OS info ───────────────────
