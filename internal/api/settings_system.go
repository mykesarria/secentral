// System information and canonical managed-service endpoints.
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
)

type systemInfoResponse struct {
	Hostname      string `json:"hostname"`
	OsName        string `json:"osName"`
	KernelVersion string `json:"kernelVersion"`
	Arch          string `json:"arch"`
	Uptime        string `json:"uptime"`
	CPUModel      string `json:"cpuModel"`
	GoVersion     string `json:"goVersion"`
	Version       string `json:"version"`
	BuildTime     string `json:"buildTime,omitempty"`
	Commit        string `json:"commit,omitempty"`
}

func (h *SettingsHandler) SystemInfo(w http.ResponseWriter, r *http.Request) {
	hostname, _ := os.Hostname()

	osName := readFileField("/etc/os-release", "PRETTY_NAME=")
	if osName == "" {
		osName = runtime.GOOS
	}

	kernelVer := ""
	if out, err := exec.CommandContext(r.Context(), "uname", "-r").Output(); err == nil {
		kernelVer = strings.TrimSpace(string(out))
	}

	cpuModel := readFileField("/proc/cpuinfo", "model name")
	uptime := readUptime()

	writeJSON(w, http.StatusOK, systemInfoResponse{
		Hostname:      hostname,
		OsName:        osName,
		KernelVersion: kernelVer,
		Arch:          runtime.GOARCH,
		Uptime:        uptime,
		CPUModel:      cpuModel,
		GoVersion:     runtime.Version(),
		Version:       h.buildInfo.Version,
		BuildTime:     h.buildInfo.BuildTime,
		Commit:        h.buildInfo.Commit,
	})
}

// ── GET /api/system/services — Real managed-service status ───

type serviceInfoResponse struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Unit        string `json:"unit"`
	Status      string `json:"status"`
	UnitType    string `json:"unitType,omitempty"`
	SubState    string `json:"subState,omitempty"`
	Detail      string `json:"detail,omitempty"`
	PID         int    `json:"pid"`
	CPU         string `json:"cpu"`
	Memory      string `json:"memory"`
	Uptime      string `json:"uptime"`
	CanRestart  bool   `json:"canRestart"`
	CanStop     bool   `json:"canStop"`
}

var managedUnits = []struct {
	id, name, description, unit string
	canRestart, canStop         bool
}{
	{"nftables", "nftables", "Tabela e regras ativas gerenciadas diretamente pelo Net-Daemon", "inet secentral", false, false},
	{"unbound", "Unbound DNS", "Resolver DNS local com RPZ e dnstap", "unbound.service", true, true},
	{"suricata", "Suricata IDS", "Detecção e prevenção de intrusão", "suricata.service", true, true},
	{"tetragon", "Tetragon eBPF", "Observabilidade de runtime opcional", "tetragon.service", true, true},
	{"manager", "SECENTRAL Manager", "API, autenticação e interface web", "secentral-manager.service", true, false},
	{"netdaemon", "Net-Daemon", "Processo privilegiado — nftables, Netlink, conntrack", "secentral-netdaemon.service", true, false},
	{"dhcp", "DHCP Server", "dnsmasq isolado — DHCPv4, DHCPv6 e RA", "secentral-dhcp.service", true, true},
}

func (h *SettingsHandler) Services(w http.ResponseWriter, r *http.Request) {
	services, err := h.managedServices(r.Context())
	response := map[string]any{"services": services}
	if err != nil {
		response["warning"] = "Net-Daemon indisponível: " + err.Error()
	}
	writeJSON(w, http.StatusOK, response)
}

func (h *SettingsHandler) managedServices(ctx context.Context) ([]serviceInfoResponse, error) {
	statuses, err := h.daemon.GetManagedServiceStatuses(ctx)
	statusByID := make(map[string]model.ManagedServiceStatus, len(statuses))
	if err == nil {
		for _, status := range statuses {
			statusByID[status.ID] = status
		}
	}

	services := make([]serviceInfoResponse, 0, len(managedUnits))
	for _, unit := range managedUnits {
		status := statusByID[unit.id]
		service := serviceInfoResponse{
			ID: unit.id, Name: unit.name, Description: unit.description,
			Unit: unit.unit, CanRestart: unit.canRestart, CanStop: unit.canStop,
			Status: status.Status, UnitType: status.UnitType, SubState: status.SubState,
			PID: status.PID, CPU: settingsFormatCPU(status.CPUUsageNSec), Memory: "—", Uptime: "—",
		}
		if service.Status == "" {
			service.Status = "unknown"
		}
		if status.Memory > 0 {
			service.Memory = fmt.Sprintf("%.0f MB", float64(status.Memory)/(1024*1024))
		} else if status.UnitType == "oneshot" || status.SubState == "exited" {
			service.Memory = "não residente"
		}
		if status.UptimeSeconds > 0 {
			service.Uptime = settingsFormatDuration(time.Duration(status.UptimeSeconds) * time.Second)
		}
		if unit.id == "nftables" && service.Status == "active" {
			service.Detail = "Serviço oneshot concluído; a tabela inet secentral permanece ativa no kernel."
		}
		services = append(services, service)
	}
	return services, err
}

func settingsFormatCPU(nanoseconds int64) string {
	if nanoseconds <= 0 {
		return "—"
	}
	duration := time.Duration(nanoseconds)
	if duration < time.Second {
		return duration.Round(time.Millisecond).String()
	}
	return duration.Round(10 * time.Millisecond).String()
}

// POST /api/system/services/{id}/{action}
//
// This is the only HTTP entry point for managed runtime actions. The DNS,
// IDS/IPS and Settings pages all call this same route; the handler then
// delegates to the domain controller that owns validation, persistence and
// rollback for the requested service.
func (h *SettingsHandler) ControlManagedService(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	unit := findUnitByID(id)
	if unit == "" {
		writeError(w, http.StatusNotFound, "service not found")
		return
	}
	if action != "start" && action != "stop" && action != "restart" {
		writeError(w, http.StatusBadRequest, "unsupported service action")
		return
	}
	if id == "nftables" {
		writeError(w, http.StatusConflict, "nftables is managed from the persisted firewall policy")
		return
	}
	if (id == "manager" || id == "netdaemon") && action != "restart" {
		writeError(w, http.StatusConflict, "core services can only be restarted from the web interface")
		return
	}
	release, ok := h.beginServiceOperation(w, id)
	if !ok {
		return
	}
	defer release()

	if err := h.controlManagedService(r.Context(), id, action); err != nil {
		slog.Error("managed service action failed", "service", id, "unit", unit, "action", action, "err", err)
		status := http.StatusBadGateway
		if errors.Is(err, errManagedServiceDependency) {
			status = http.StatusConflict
		}
		writeError(w, status, fmt.Sprintf("%s %s failed: %v", action, id, err))
		return
	}

	claims, _ := auth.ClaimsFromContext(r.Context())
	deferred := action == "restart" && (id == "manager" || id == "netdaemon")
	slog.Info("managed service action completed", "service", id, "unit", unit, "action", action, "by", claims.Username, "deferred", deferred)
	h.recordAudit(r, "service."+action, "service", id, map[string]any{
		"unit": unit, "action": action, "deferred": deferred,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"service":  id,
		"unit":     unit,
		"action":   action,
		"deferred": deferred,
	})
}

var errManagedServiceDependency = errors.New("managed service dependency is active")

func (h *SettingsHandler) controlManagedService(ctx context.Context, id, action string) error {
	switch id {
	case "unbound":
		if h.unbound == nil {
			return errors.New("Unbound controller is unavailable")
		}
		if action == "stop" && h.dhcp != nil {
			required, err := h.dhcp.LocalResolverRequired(ctx)
			if err != nil {
				return fmt.Errorf("check DHCP DNS dependency: %w", err)
			}
			if required {
				return fmt.Errorf("%w: o DHCP ainda anuncia o gateway como DNS; configure DNS IPv4 externo nas redes DHCP antes de parar o Unbound", errManagedServiceDependency)
			}
		}
		return h.unbound.ControlService(ctx, action)
	case "suricata":
		if h.suricata == nil {
			return errors.New("Suricata controller is unavailable")
		}
		return h.suricata.ControlService(ctx, action)
	case "dhcp":
		if h.dhcp == nil {
			return errors.New("DHCP controller is unavailable")
		}
		return h.dhcp.ControlDHCP(ctx, action)
	default:
		return h.daemon.ControlService(ctx, id, action)
	}
}

// ── GET /api/settings/users — List all users ──────────────────
