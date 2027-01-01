// Package api contains the authenticated Manager HTTP API.
//
// This file owns the Settings handler contracts and construction. Individual
// endpoint groups are split into settings_*.go files in the same package.
package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
)

// ── Settings Store interface ──────────────────────────────────

// SettingsUserStore is the persistence interface for user management.
type SettingsUserStore interface {
	FindByUsername(username string) (*User, error)
	FindUserByID(id string) (*User, error)
	CreateSettingsUser(id, username, hash string, role auth.Role, email string) error
	ListUsers() ([]SettingsUser, error)
	UpdateUser(id string, username string, role auth.Role, email string) error
	SetUserStatus(id string, status string) error
	UpdateUserPassword(id, hash string) error
	ResetUserPassword(id, hash string) error
	CountActiveAdmins(excludeID string) (int, error)
	DeleteUser(id string) error
}

type SettingsNetworkStore interface {
	ListInterfaceProfiles() (map[string]model.InterfaceProfile, error)
}

type SettingsAuditEvent struct {
	ID            int64          `json:"id"`
	Timestamp     time.Time      `json:"timestamp"`
	RequestID     string         `json:"requestId"`
	ActorID       string         `json:"actorId"`
	ActorUsername string         `json:"actorUsername"`
	Action        string         `json:"action"`
	TargetType    string         `json:"targetType"`
	TargetID      string         `json:"targetId"`
	ClientIP      string         `json:"clientIp"`
	Outcome       string         `json:"outcome"`
	PreviousHash  string         `json:"previousHash,omitempty"`
	EventHash     string         `json:"eventHash,omitempty"`
	Details       map[string]any `json:"details"`
}

type SettingsAuditIntegrity struct {
	Verified bool  `json:"verified"`
	Checked  int   `json:"checked"`
	BrokenAt int64 `json:"brokenAt,omitempty"`
}

type SettingsAuditStore interface {
	RecordSettingsAudit(event SettingsAuditEvent) error
	ListSettingsAudit(since time.Time, limit int) ([]SettingsAuditEvent, error)
	VerifySettingsAudit() (SettingsAuditIntegrity, error)
}

type SettingsPrivilegedClient interface {
	GetNetworkState(ctx context.Context) (model.NetworkSnapshot, error)
	ApplyGeneralSystemSettings(ctx context.Context, settings model.GeneralSystemSettings) (model.GeneralSystemSettingsResult, error)
	ControlService(ctx context.Context, serviceID, action string) error
	RestartCoreServices(ctx context.Context) error
	GetManagedServiceStatuses(ctx context.Context) ([]model.ManagedServiceStatus, error)
	GetAuditJournal(ctx context.Context, request model.AuditJournalRequest) ([]model.AuditJournalEntry, error)
	RunMaintenance(ctx context.Context, action string) (model.MaintenanceResult, error)
	RunDiagnostic(ctx context.Context, tool, target string) (model.DiagnosticResult, error)
	RunConnectivityTest(ctx context.Context) ([]model.ConnectivityCheck, error)
	RestoreDatabase(ctx context.Context, request model.DatabaseRestoreRequest) (model.MaintenanceResult, error)
}

type settingsSuricataController interface {
	ControlService(ctx context.Context, action string) error
}

type settingsUnboundController interface {
	ControlService(ctx context.Context, action string) error
}

type settingsDHCPController interface {
	ControlDHCP(ctx context.Context, action string) error
	LocalResolverRequired(ctx context.Context) (bool, error)
}

type settingsFirewallController interface {
	ReapplyPersistedPolicy(ctx context.Context) error
}

// SettingsUser is the API-layer user representation (richer than auth User).
type SettingsUser struct {
	ID         string    `json:"id"`
	Username   string    `json:"username"`
	Role       auth.Role `json:"role"`
	Email      string    `json:"email"`
	Status     string    `json:"status"`
	LastAccess string    `json:"lastAccess"`
	LastIP     string    `json:"lastIP"`
	CreatedAt  string    `json:"createdAt"`
}

// ── Settings Handler ──────────────────────────────────────────

type BuildInfo struct {
	Version   string
	BuildTime string
	Commit    string
}

type SettingsHandler struct {
	userStore    SettingsUserStore
	networkStore SettingsNetworkStore
	auditStore   SettingsAuditStore
	daemon       SettingsPrivilegedClient
	dbPath       string
	buildInfo    BuildInfo
	operationSem chan struct{}
	serviceOpsMu sync.Mutex
	serviceOps   map[string]struct{}
	unbound      settingsUnboundController
	suricata     settingsSuricataController
	dhcp         settingsDHCPController
	firewall     settingsFirewallController
	configDB     interface {
		GetConfig(key string, dst any) error
		SetConfig(key string, value any) error
		GetAllConfigs() (map[string]string, error)
		SetConfigs(configs map[string]string) error
	}
	sqlDB *sql.DB // for VACUUM
}

// SetSpecializedServiceControllers wires Settings > Services to the same
// application-level controllers used by the dedicated IDS/IPS and Network
// pages. The fallback generic IPC route remains available only for core
// services; Unbound, Suricata and DHCP must use their managed flows.
func (h *SettingsHandler) SetSpecializedServiceControllers(
	unbound settingsUnboundController,
	suricata settingsSuricataController,
	dhcp settingsDHCPController,
) {
	h.unbound = unbound
	h.suricata = suricata
	h.dhcp = dhcp
}

// SetFirewallController keeps Settings > Maintenance on the same serialized
// reconciliation path used by the Firewall page. Settings must never rebuild a
// partial nftables policy on its own.
func (h *SettingsHandler) SetFirewallController(controller settingsFirewallController) {
	h.firewall = controller
}

func NewSettingsHandler(
	userStore SettingsUserStore,
	networkStore SettingsNetworkStore,
	auditStore SettingsAuditStore,
	configDB interface {
		GetConfig(key string, dst any) error
		SetConfig(key string, value any) error
		GetAllConfigs() (map[string]string, error)
		SetConfigs(configs map[string]string) error
	},
	sqlDB *sql.DB,
	dbPath string,
	daemon SettingsPrivilegedClient,
	buildInfo BuildInfo,
) *SettingsHandler {
	return &SettingsHandler{
		userStore:    userStore,
		networkStore: networkStore,
		auditStore:   auditStore,
		configDB:     configDB,
		sqlDB:        sqlDB,
		dbPath:       dbPath,
		daemon:       daemon,
		buildInfo:    normalizeBuildInfo(buildInfo),
		operationSem: make(chan struct{}, 1),
		serviceOps:   make(map[string]struct{}),
	}
}

func (h *SettingsHandler) beginExclusiveOperation(w http.ResponseWriter) (func(), bool) {
	select {
	case h.operationSem <- struct{}{}:
		return func() { <-h.operationSem }, true
	default:
		writeError(w, http.StatusConflict, "another Settings operation is already running")
		return nil, false
	}
}

// beginServiceOperation serializes only mutations of the same managed
// service. A slow or failed Suricata transition must not prevent an operator
// from stopping Unbound or controlling DHCP at the same time.
func (h *SettingsHandler) beginServiceOperation(w http.ResponseWriter, serviceID string) (func(), bool) {
	serviceID = strings.ToLower(strings.TrimSpace(serviceID))
	h.serviceOpsMu.Lock()
	if h.serviceOps == nil {
		h.serviceOps = make(map[string]struct{})
	}
	if _, running := h.serviceOps[serviceID]; running {
		h.serviceOpsMu.Unlock()
		writeError(w, http.StatusConflict, fmt.Sprintf("já existe uma operação em andamento para o serviço %s", serviceID))
		return nil, false
	}
	h.serviceOps[serviceID] = struct{}{}
	h.serviceOpsMu.Unlock()

	return func() {
		h.serviceOpsMu.Lock()
		delete(h.serviceOps, serviceID)
		h.serviceOpsMu.Unlock()
	}, true
}

func normalizeBuildInfo(info BuildInfo) BuildInfo {
	info.Version = strings.TrimSpace(info.Version)
	info.BuildTime = strings.TrimSpace(info.BuildTime)
	info.Commit = strings.TrimSpace(info.Commit)

	if build, ok := debug.ReadBuildInfo(); ok {
		if (info.Version == "" || info.Version == "development") && build.Main.Version != "" && build.Main.Version != "(devel)" {
			info.Version = build.Main.Version
		}
		for _, setting := range build.Settings {
			switch setting.Key {
			case "vcs.revision":
				if info.Commit == "" || info.Commit == "unknown" {
					info.Commit = setting.Value
				}
			case "vcs.time":
				if info.BuildTime == "" {
					info.BuildTime = setting.Value
				}
			}
		}
	}
	if info.Version == "" {
		info.Version = "development"
	}
	if info.Commit == "" {
		info.Commit = "unknown"
	}
	return info
}
