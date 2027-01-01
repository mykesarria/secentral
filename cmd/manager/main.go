// cmd/manager/main.go — Manager API entrypoint.
//
// Responsibilities:
//   - Parse configuration (env vars + optional config file)
//   - Set up structured logging
//   - Build the auth service, IPC client and HTTP server
//   - Register all routes with proper middleware
//   - Serve embedded web UI at GET /
//   - Seed database with default blocklists
//   - Run automatic blocklist update scheduler
//   - Graceful shutdown on SIGTERM/SIGINT
//
// This process runs WITHOUT CAP_NET_ADMIN.
// It never touches nftables, interfaces or kernel config directly.
// All privileged operations go through the IPC client → Net-Daemon.
package main

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/secentral/secentral/internal/api"
	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/blocklist"
	"github.com/secentral/secentral/internal/dnsobserver"
	"github.com/secentral/secentral/internal/ipc"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/requestaudit"
	"github.com/secentral/secentral/internal/requestmeta"
	"github.com/secentral/secentral/internal/store"
)

// web/ holds the build-prepared login and Vue production assets.
// Editable frontend sources live under webui/; run make frontend before
// building the Manager so the embedded output is synchronized and validated.
//
// all: is required because Vite emits a shared helper whose basename starts
// with an underscore; the default embed traversal intentionally skips it.
//
//go:embed all:web
var webFS embed.FS

var (
	version   = "development"
	buildTime = ""
	commit    = "unknown"
)

// ── Config ────────────────────────────────────────────────────

type Config struct {
	// HTTP listen address for the Manager API.
	// Installer default: 0.0.0.0:1699; source fallback: 127.0.0.1:1699.
	ListenAddr string

	// Unix Domain Socket path created by the Net-Daemon.
	DaemonSocket string

	// JWT secret — must be set via SECENTRAL_JWT_SECRET env var.
	JWTSecret string

	// TLS cert/key paths. If both are set, the server listens on HTTPS.
	TLSCert string
	TLSKey  string

	// SQLite database path.
	DBPath string

	// Blocklist update interval in hours. Default: 6.
	BlocklistUpdateHours int

	// Dnstap receives client-specific DNS responses from Unbound.
	DnstapEnabled bool
	DnstapSocket  string
	DnstapGID     int

	// First-install values supplied by the installer. They are used only when
	// the corresponding database records do not exist yet.
	InitialAdminPassword string
	InitialDNSProfile    string
	InitialDNSCustom     string
	InitialSSHPorts      string
	InitialMode          string
	InitialHostInterface string
	InitialWANInterface  string
	InitialLANInterface  string

	// Optional first-install network provisioning. These values are consumed
	// only while system_mode is being seeded into an empty database.
	InitialNetworkProvisioning bool
	InitialWANAddressMode      string
	InitialWANIPv4             string
	InitialWANGateway          string
	InitialLANIPv4             string
	InitialLANDHCPEnabled      bool
	InitialLANDHCPStart        string
	InitialLANDHCPEnd          string
	InitialLANDHCPDNS          string
	InitialUnboundAutostart    bool
	InitialManagementAccess    string
}

func loadConfig() Config {
	updateHours := 6
	if v := os.Getenv("SECENTRAL_BL_UPDATE_HOURS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			updateHours = n
		}
	}

	dnstapGID := -1
	if value := os.Getenv("SECENTRAL_DNSTAP_GID"); value != "" {
		if parsed, err := strconv.Atoi(value); err == nil {
			dnstapGID = parsed
		}
	}
	cfg := Config{
		ListenAddr:                 getenv("SECENTRAL_LISTEN", "127.0.0.1:1699"),
		DaemonSocket:               getenv("SECENTRAL_DAEMON_SOCKET", "/run/secentral/fw-daemon.sock"),
		JWTSecret:                  os.Getenv("SECENTRAL_JWT_SECRET"),
		TLSCert:                    os.Getenv("SECENTRAL_TLS_CERT"),
		TLSKey:                     os.Getenv("SECENTRAL_TLS_KEY"),
		DBPath:                     getenv("SECENTRAL_DB_PATH", "/var/lib/secentral/secentral.db"),
		BlocklistUpdateHours:       updateHours,
		DnstapEnabled:              getenvBool("SECENTRAL_DNSTAP_ENABLED", true),
		DnstapSocket:               getenv("SECENTRAL_DNSTAP_SOCKET", "/run/secentral-dnstap/dnstap.sock"),
		DnstapGID:                  dnstapGID,
		InitialAdminPassword:       os.Getenv("SECENTRAL_INITIAL_ADMIN_PASSWORD"),
		InitialDNSProfile:          getenv("SECENTRAL_INITIAL_DNS_PROFILE", "quad9-cf"),
		InitialDNSCustom:           os.Getenv("SECENTRAL_INITIAL_DNS_CUSTOM"),
		InitialSSHPorts:            getenv("SECENTRAL_INITIAL_SSH_PORTS", "22"),
		InitialMode:                strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_MODE")),
		InitialHostInterface:       strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_HOST_IFACE")),
		InitialWANInterface:        strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_WAN_IFACE")),
		InitialLANInterface:        strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_LAN_IFACE")),
		InitialNetworkProvisioning: getenvBool("SECENTRAL_INITIAL_NETWORK_PROVISIONING", false),
		InitialWANAddressMode:      strings.ToLower(strings.TrimSpace(getenv("SECENTRAL_INITIAL_WAN_ADDRESS_MODE", "system"))),
		InitialWANIPv4:             strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_WAN_IPV4")),
		InitialWANGateway:          strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_WAN_GATEWAY")),
		InitialLANIPv4:             strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_LAN_IPV4")),
		InitialLANDHCPEnabled:      getenvBool("SECENTRAL_INITIAL_LAN_DHCP_ENABLED", false),
		InitialLANDHCPStart:        strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_LAN_DHCP_START")),
		InitialLANDHCPEnd:          strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_LAN_DHCP_END")),
		InitialLANDHCPDNS:          strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_LAN_DHCP_DNS")),
		InitialUnboundAutostart:    getenvBool("SECENTRAL_INITIAL_UNBOUND_AUTOSTART", false),
		InitialManagementAccess:    strings.ToLower(strings.TrimSpace(os.Getenv("SECENTRAL_INITIAL_MANAGEMENT_ACCESS"))),
	}
	if cfg.InitialManagementAccess == "" {
		cfg.InitialManagementAccess = "lan"
	}
	if cfg.JWTSecret == "" {
		slog.Error("SECENTRAL_JWT_SECRET is not set — refusing to start")
		os.Exit(1)
	}
	if len(cfg.JWTSecret) < 32 {
		slog.Error("SECENTRAL_JWT_SECRET must be at least 32 characters")
		os.Exit(1)
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		slog.Error("SECENTRAL_TLS_CERT and SECENTRAL_TLS_KEY must be configured together")
		os.Exit(1)
	}
	if cfg.TLSCert == "" && !loopbackListenAddress(cfg.ListenAddr) && !getenvBool("SECENTRAL_ALLOW_INSECURE_HTTP", false) {
		slog.Error("refusing non-loopback HTTP management interface; configure TLS or set SECENTRAL_ALLOW_INSECURE_HTTP=true only for an isolated development environment", "addr", cfg.ListenAddr)
		os.Exit(1)
	}
	return cfg
}

func loopbackListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getenvBool(key string, fallback bool) bool {
	value := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if value == "" {
		return fallback
	}
	switch value {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

type browserSessionStore interface {
	FindUserByID(id string) (*api.User, error)
}

// browserSession validates both the signed access cookie and the current
// database-backed account state before the Manager serves an authenticated UI.
// API middleware already performs this validation for every request, but the
// HTML entry points must not remain accessible to suspended, deleted or
// session-revoked accounts while an older access token is still unexpired.
func browserSession(r *http.Request, authSvc *auth.Service, users browserSessionStore) (*api.User, bool) {
	cookie, err := r.Cookie("secentral_session")
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return nil, false
	}
	claims, err := authSvc.ValidateAccess(cookie.Value)
	if err != nil {
		return nil, false
	}
	user, err := users.FindUserByID(claims.UserID)
	if err != nil || user == nil || user.Status != "active" || user.AuthVersion != claims.AuthVersion || user.Role != claims.Role {
		return nil, false
	}
	return user, true
}

// ── Main ──────────────────────────────────────────────────────

func main() {
	// Structured JSON logs — easy to ingest into Loki or journald.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	cfg := loadConfig()
	appCtx, appCancel := context.WithCancel(context.Background())
	defer appCancel()

	// ── Database ──────────────────────────────────────────────
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		slog.Error("open database", "err", err, "path", cfg.DBPath)
		os.Exit(1)
	}
	defer db.Close()
	slog.Info("database opened", "path", cfg.DBPath)
	if recovered, recoverErr := db.RecoverInterruptedLynisRuns(time.Now().UTC()); recoverErr != nil {
		slog.Error("recover interrupted Lynis audits", "err", recoverErr)
		os.Exit(1)
	} else if recovered > 0 {
		slog.Warn("recovered interrupted Lynis audits", "count", recovered)
	}
	if recovered, recoverErr := db.RecoverInterruptedChkrootkitRuns(time.Now().UTC()); recoverErr != nil {
		slog.Error("recover interrupted chkrootkit scans", "err", recoverErr)
		os.Exit(1)
	} else if recovered > 0 {
		slog.Warn("recovered interrupted chkrootkit scans", "count", recovered)
	}

	// Seed the first administrator and installer-selected DNS profile only
	// when the database does not already contain those values.
	if err := seedAdminUser(db, cfg.InitialAdminPassword); err != nil {
		slog.Error("seed admin user", "err", err)
		os.Exit(1)
	}

	// Seed predefined blocklists (INSERT OR IGNORE — won't overwrite user changes)
	if err := seedBlocklists(db); err != nil {
		slog.Error("seed blocklists", "err", err)
		os.Exit(1)
	}
	if err := seedInitialConfig(db, cfg); err != nil {
		slog.Error("seed initial configuration", "err", err)
		os.Exit(1)
	}

	// Seed default firewall rules (runs only on first boot)
	if err := db.SeedDefaultFirewallRules(cfg.InitialSSHPorts, strings.EqualFold(cfg.InitialMode, string(model.ModeGateway))); err != nil {
		slog.Error("seed default firewall rules", "err", err)
		os.Exit(1)
	}
	if err := seedInitialNetworkProvisioning(db, cfg); err != nil {
		slog.Error("seed initial network provisioning", "err", err)
		os.Exit(1)
	}

	// Auth service
	authSvc := auth.NewService(auth.Config{
		Secret:     []byte(cfg.JWTSecret),
		AccessTTL:  15 * time.Minute,
		RefreshTTL: 7 * 24 * time.Hour,
		IdleTTL:    auth.DefaultIdleTTL,
		AccountValidator: func(ctx context.Context, userID string) (auth.AccountState, error) {
			user, err := db.FindUserByID(userID)
			if err != nil || user == nil {
				return auth.AccountState{}, err
			}
			return auth.AccountState{
				UserID:             user.ID,
				Username:           user.Username,
				Role:               user.Role,
				Status:             user.Status,
				AuthVersion:        user.AuthVersion,
				MustChangePassword: user.MustChangePassword,
			}, nil
		},
		MutationObserver: func(r *http.Request, claims *auth.Claims, status int) {
			if r.URL.Path == "/api/auth/activity" {
				return
			}
			// Settings and managed-service handlers already emit richer semantic
			// events. The observer fills the remaining authenticated mutation
			// surface without duplicating those records.
			if status < http.StatusBadRequest &&
				(strings.HasPrefix(r.URL.Path, "/api/settings/") ||
					strings.HasPrefix(r.URL.Path, "/api/system/services/")) {
				return
			}
			description := requestaudit.Current(r.Context())
			if description.Action == "" {
				description.Action = "panel.request"
			}
			if description.TargetType == "" {
				description.TargetType = strings.TrimPrefix(r.URL.Path, "/api/")
				if separator := strings.IndexByte(description.TargetType, '/'); separator >= 0 {
					description.TargetType = description.TargetType[:separator]
				}
			}
			if description.TargetID == "" {
				description.TargetID = r.URL.Path
			}
			outcome := "success"
			if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusPreconditionRequired {
				outcome = "denied"
			} else if status >= http.StatusBadRequest {
				outcome = "failure"
			}
			details := description.Details
			if details == nil {
				details = map[string]any{}
			}
			details["method"] = r.Method
			details["path"] = r.URL.Path
			details["status"] = status
			details["role"] = string(claims.Role)
			event := api.SettingsAuditEvent{
				Timestamp: time.Now().UTC(), ActorID: claims.UserID, ActorUsername: claims.Username,
				RequestID: description.RequestID, Outcome: outcome,
				Action: description.Action, TargetType: description.TargetType, TargetID: description.TargetID,
				ClientIP: requestmeta.ClientIP(r),
				Details:  details,
			}
			if err := db.RecordSettingsAudit(event); err != nil {
				slog.Warn("record panel mutation audit", "method", r.Method, "path", r.URL.Path, "err", err)
			}
		},
	})

	// IPC client — connects to Net-Daemon per request (no persistent conn)
	daemonClient := ipc.NewClient(cfg.DaemonSocket)

	// Settings participates in boot reconciliation. Construct it before the
	// desired-state sync so restored/general configuration is applied through
	// the same controller used by the Settings API before firewall/NAT depend on
	// the selected Host/Gateway topology. Specialized service controllers are
	// wired below after their handlers exist.
	settingsHandler := api.NewSettingsHandler(db, db, db, db, db.RawDB(), cfg.DBPath, daemonClient, api.BuildInfo{Version: version, BuildTime: buildTime, Commit: commit})

	// Push the SQLite desired state to the kernel in the background. The
	// persistent nftables recovery bootstrap is fail-closed; successful
	// synchronization here activates the operator's persisted firewall policy.
	networkTopologyReady := make(chan struct{})
	go func() {
		logicalLinks := make(map[string]model.InterfaceLinkConfig)
		// Restore topology before policies, routes and DHCP reference it.
		vlans, err := db.ListVLANConfigs()
		if err != nil {
			slog.Error("boot sync: failed to list managed VLANs", "err", err)
		} else {
			for _, vlan := range vlans {
				config := vlan
				logicalLinks[config.Name] = model.InterfaceLinkConfig{Name: config.Name,
					AdminUp: config.AdminUp, MTU: config.MTU, ManageAddresses: true,
					IPv4: append([]string(nil), config.IPv4...), IPv6: append([]string(nil), config.IPv6...)}
				if err := retryBootApply("VLAN "+config.Name, func(ctx context.Context) error {
					return daemonClient.CreateVLAN(ctx, config)
				}); err != nil {
					slog.Error("boot sync: failed to restore VLAN", "name", config.Name, "err", err)
				}
			}
		}
		virtualInterfaces, virtualErr := db.ListVirtualInterfaceConfigs()
		if virtualErr != nil {
			slog.Error("boot sync: failed to list managed virtual interfaces", "err", virtualErr)
		} else {
			// Restore standalone links before bridges so every configured member
			// already exists when it is attached to its master.
			for _, kind := range []string{"dummy", "bridge"} {
				for _, virtual := range virtualInterfaces {
					if virtual.Kind != kind {
						continue
					}
					config := virtual
					logicalLinks[config.Name] = model.InterfaceLinkConfig{Name: config.Name,
						AdminUp: config.AdminUp, MTU: config.MTU, ManageAddresses: true,
						IPv4: append([]string(nil), config.IPv4...), IPv6: append([]string(nil), config.IPv6...)}
					if err := retryBootApply("virtual interface "+config.Name, func(ctx context.Context) error {
						return daemonClient.ApplyVirtualInterface(ctx, config)
					}); err != nil {
						slog.Error("boot sync: failed to restore virtual interface",
							"name", config.Name, "kind", config.Kind, "err", err)
					}
				}
			}
		}

		profiles, err := db.ListInterfaceProfiles()
		if err != nil {
			slog.Error("boot sync: failed to list interface profiles", "err", err)
		} else {
			for _, profile := range profiles {
				config, logical := logicalLinks[profile.Name]
				if !profile.LinkManaged && !logical {
					continue
				}
				if !logical {
					config = model.InterfaceLinkConfig{Name: profile.Name,
						AdminUp: profile.AdminUp, MTU: profile.MTU,
						ManageAddresses: profile.AddressMode == "static" || profile.AddressMode == "none",
						IPv4:            append([]string(nil), profile.IPv4...),
						IPv6:            append([]string(nil), profile.IPv6...)}
				}
				if err := retryBootApply("interface "+profile.Name, func(ctx context.Context) error {
					return daemonClient.SetInterface(ctx, config)
				}); err != nil {
					slog.Error("boot sync: failed to restore interface state",
						"name", profile.Name, "err", err)
				}
			}
		}
		// Unbound may contain listeners for managed LAN/VLAN addresses. Release
		// resolver reconciliation only after every persisted logical link and
		// address has had its bounded restore attempt.
		close(networkTopologyReady)

		// Reconcile general Settings after link topology/profile state exists and
		// before firewall, NAT, routes and DHCP consume the operating mode. A
		// legacy database without system_mode is deliberately left untouched.
		if err := retryBootApply("general Settings", func(ctx context.Context) error {
			result, applyErr := settingsHandler.ReconcilePersistedGeneralSettings(ctx)
			if applyErr == nil && (len(result.Applied) > 0 || result.RestartRequired) {
				slog.Info("boot sync: persisted general Settings reconciled",
					"applied", result.Applied, "restart_required", result.RestartRequired)
			}
			return applyErr
		}); err != nil {
			slog.Error("boot sync: failed to reconcile persisted general Settings", "err", err)
		}

		// Prepare NAT before opening forwarding. The persistent recovery policy
		// keeps FORWARD at DROP, so boot must install masquerade/DNAT first and
		// only then release traffic through the desired firewall rules.
		natRules, err := db.ListNATRules()
		if err != nil {
			slog.Error("boot sync: failed to list NAT rules", "err", err)
		} else {
			if err := retryBootApply("NAT rules", func(ctx context.Context) error {
				return daemonClient.ApplyNAT(ctx, natRules)
			}); err != nil {
				slog.Error("boot sync: failed to apply NAT rules", "err", err)
			} else {
				slog.Info("boot sync: NAT rules applied successfully", "count", len(natRules))
			}
		}

		// Sync firewall rules only after NAT is ready.
		rules, err := db.ListRules()
		if err != nil {
			slog.Error("boot sync: failed to list rules", "err", err)
		} else {
			if err := retryBootApply("firewall rules", func(ctx context.Context) error {
				return daemonClient.ApplyRules(ctx, rules)
			}); err != nil {
				slog.Error("boot sync: failed to apply firewall rules", "err", err)
			} else {
				slog.Info("boot sync: firewall rules applied successfully", "count", len(rules))
			}
		}
		// Rebuild the WireGuard interface and its independent nftables helper
		// chains only after the fail-closed base firewall is ready.
		var vpnConfig model.WireGuardConfig
		if err := db.GetConfig("vpn.wireguard.config.v1", &vpnConfig); err != nil {
			slog.Debug("boot sync: no persisted VPN configuration", "err", err)
		} else if len(vpnConfig.Addresses) > 0 {
			if err := retryBootApply("VPN and remote-access policy", func(ctx context.Context) error {
				_, applyErr := daemonClient.ApplyVPNConfig(ctx, vpnConfig)
				return applyErr
			}); err != nil {
				slog.Error("boot sync: failed to restore VPN and firewall policy", "err", err)
			} else {
				slog.Info("boot sync: VPN and remote-access policy reconciled", "enabled", vpnConfig.Enabled,
					"peers", len(vpnConfig.Peers))
			}
		}
		var suricataConfig model.SuricataConfig
		if err := db.GetConfig("suricata_config", &suricataConfig); err != nil {
			slog.Error("boot sync: failed to load Suricata configuration", "err", err)
		} else if suricataConfig.Autostart && suricataConfig.Mode != "" && len(rules) > 0 {
			if err := retryBootApply("Suricata", func(ctx context.Context) error {
				return daemonClient.StartSuricata(ctx, suricataConfig, rules)
			}); err != nil {
				slog.Error("boot sync: failed to start Suricata", "err", err)
			}
		}

		managedRoutes, err := db.ListStoredRoutes()
		if err != nil {
			slog.Error("boot sync: failed to list managed routes", "err", err)
		} else {
			gateways, gatewayErr := db.ListManagedGateways()
			if gatewayErr != nil {
				slog.Error("boot sync: failed to list managed gateways", "err", gatewayErr)
			} else {
				routes := desiredBootRoutes(managedRoutes, gateways)
				if err := retryBootApply("managed routes and gateways", func(ctx context.Context) error {
					return daemonClient.ReplaceRoutes(ctx, routes)
				}); err != nil {
					slog.Error("boot sync: failed to apply managed routes and gateways", "err", err)
				} else {
					slog.Info("boot sync: managed routes and gateways applied", "count", len(routes))
				}
			}
		}

		dhcpConfig, err := db.LoadDHCPConfig()
		if err != nil {
			slog.Error("boot sync: failed to load DHCP configuration", "err", err)
		} else {
			dependencyReady := true
			if cfg.InitialUnboundAutostart && dhcpNeedsLocalResolver(dhcpConfig) {
				unboundConfig := map[string]string{
					"dns_upstream_profile": cfg.InitialDNSProfile,
					"dns_upstream_custom":  cfg.InitialDNSCustom,
				}
				if err := retryBootApply("Unbound resolver dependency", func(ctx context.Context) error {
					return daemonClient.StartUnbound(ctx, unboundConfig)
				}); err != nil {
					dependencyReady = false
					slog.Error("boot sync: initial DHCP resolver dependency failed; keeping DHCP stopped", "err", err)
				} else {
					slog.Info("boot sync: Unbound resolver dependency ready before DHCP")
				}
			}
			// Reconcile both enabled and disabled states. If the local resolver is an
			// explicit DHCP dependency and failed to start, apply only a runtime
			// disabled state; the persisted config remains enabled for the next retry.
			applyConfig := dhcpConfig
			if !dependencyReady {
				applyConfig.Enabled = false
			}
			if err := retryBootApply("DHCP configuration", func(ctx context.Context) error {
				return daemonClient.ApplyDHCP(ctx, applyConfig)
			}); err != nil {
				slog.Error("boot sync: failed to apply DHCP configuration", "enabled", applyConfig.Enabled, "err", err)
			} else {
				slog.Info("boot sync: DHCP configuration reconciled", "enabled", applyConfig.Enabled)
			}
		}
	}()

	// Store adapters — SQLite DB implements both RuleStore and UserStore interfaces
	blStore := &blocklistStoreAdapter{db: db}

	// Handlers
	authHandler := api.NewAuthHandler(db, authSvc, db)
	firewallHandler := api.NewFirewallHandler(db, daemonClient)
	natHandler := api.NewNATHandler(db, daemonClient)
	metricsHandler := api.NewMetricsHandler(daemonClient)
	dashboardHandler := api.NewDashboardHandler(db)
	blocklistHandler := api.NewBlocklistHandler(blStore, daemonClient, db)
	connHandler := api.NewConnectionsHandler(daemonClient, db)
	connHandler.StartHostIdentityWorker(appCtx) // DHCP/device/PTR endpoint identity without active probing
	connHandler.StartUnboundCacheWorker(appCtx) // medium-confidence fallback from the global Unbound cache
	var dnsTelemetry *dnsobserver.Observer
	if cfg.DnstapEnabled {
		dnsIndex := dnsobserver.NewIndex()
		dnsObserver := dnsobserver.New(dnsobserver.Config{
			SocketPath: cfg.DnstapSocket,
			SocketGID:  cfg.DnstapGID,
			SocketMode: 0660,
		}, dnsIndex)
		if err := dnsObserver.Start(appCtx); err != nil {
			slog.Error("dnstap observer unavailable; using DNS fallbacks", "err", err, "socket", cfg.DnstapSocket)
		}
		dnsTelemetry = dnsObserver
		connHandler.SetDNSObserver(dnsIndex, dnsObserver, true)
	} else {
		connHandler.SetDNSObserver(nil, nil, false)
		slog.Info("dnstap observer disabled; using DNS fallbacks")
	}

	// The Manager owns the dnstap listener. When it is upgraded or restarted,
	// an enabled Unbound can either still be active with a stale Frame Streams
	// connection or still be starting after the Manager. Reconcile the persisted
	// service state, repair system DNS ownership, reload Unbound so it reconnects
	// to the new listener, and repopulate the medium-confidence cache.
	go func() {
		select {
		case <-networkTopologyReady:
		case <-appCtx.Done():
			return
		}
		dnsConfig, configErr := db.GetAllConfigs()
		if configErr != nil {
			slog.Warn("Unbound runtime reconciliation could not load persisted DNS desired state", "err", configErr)
			return
		}
		status, err := retryUnboundRuntimeReconcile(appCtx, daemonClient, dnsConfig)
		if err != nil {
			slog.Warn("Unbound runtime reconciliation failed", "err", err)
			return
		}
		if !status.Active {
			slog.Debug("Unbound runtime reconciliation skipped; service is inactive")
			return
		}
		if !status.DNSOwned {
			slog.Warn("Unbound is active but system DNS ownership was not confirmed")
			return
		}
		refreshCtx, refreshCancel := context.WithTimeout(appCtx, 6*time.Second)
		defer refreshCancel()
		if err := connHandler.RefreshUnboundCache(refreshCtx); err != nil {
			slog.Warn("initial Unbound connection cache refresh failed", "err", err)
			return
		}
		if cfg.DnstapEnabled && dnsTelemetry != nil {
			deadline := time.Now().Add(6 * time.Second)
			for time.Now().Before(deadline) {
				if dnsTelemetry.Status().Streams > 0 {
					break
				}
				select {
				case <-appCtx.Done():
					return
				case <-time.After(200 * time.Millisecond):
				}
			}
			if telemetryStatus := dnsTelemetry.Status(); telemetryStatus.Streams == 0 {
				slog.Warn("Unbound is active but no dnstap stream connected after reconciliation", "last_error", telemetryStatus.LastErr)
			}
		}
		slog.Info("Unbound resolver and DNS correlation runtime reconciled", "dnstap_reloaded", status.Reloaded)
	}()

	// A WAN DHCP renewal, Wi-Fi reassociation or NetworkManager profile switch
	// can replace systemd-resolved's per-link route without restarting any
	// SECENTRAL service. Continuously converge the lightweight resolver and DNS
	// firewall state from SQLite; the Net-Daemon serializes this with explicit
	// operator actions and only mutates the system when drift is detected.
	go func() {
		select {
		case <-networkTopologyReady:
		case <-appCtx.Done():
			return
		}
		monitorUnboundRuntime(appCtx, daemonClient, db, connHandler)
	}()

	configHandler := api.NewConfigHandler(db)
	dnsHandler := api.NewDNSHandler(daemonClient, blStore, db, db)
	networkHandler := api.NewNetworkHandler(db, daemonClient)
	suricataHandler := api.NewSuricataHandler(db, daemonClient)
	tetragonHandler := api.NewTetragonHandler(daemonClient, db)
	lynisHandler := api.NewLynisHandler(daemonClient, db, db)
	chkrootkitHandler := api.NewChkrootkitHandler(daemonClient, db, db)
	securityFindingsHandler := api.NewSecurityFindingsHandler(db, daemonClient)
	securityCorrelationsHandler := api.NewSecurityCorrelationsHandler(db, daemonClient)
	vpnHandler := api.NewVPNHandler(db, daemonClient, db)
	settingsHandler.SetSpecializedServiceControllers(dnsHandler, suricataHandler, networkHandler)
	settingsHandler.SetFirewallController(firewallHandler)
	if dnsTelemetry != nil {
		metricsHandler.SetDNSTelemetry(dnsTelemetry)
		dnsHandler.SetDNSTelemetry(dnsTelemetry)
	}

	// Flow Logger (auditing closed connections)
	flowLogger := NewFlowLogger(daemonClient, db, connHandler)
	// Match the live Connections cadence so short LAN/Gateway flows have a much
	// better chance of reaching history without turning the logger into a busy loop.
	flowLogger.Start(3 * time.Second)

	// SSE Hub for live metrics push to the browser
	hub := api.NewHub(daemonClient, db)
	if dnsTelemetry != nil {
		hub.SetDNSTelemetry(dnsTelemetry)
	}

	// ── Router ────────────────────────────────────────────────
	mux := http.NewServeMux()

	// ── Web UI ────────────────────────────────────────────────
	// Login is deliberately separate from the authenticated Vue application.
	// Only explicitly registered public assets are served before authentication;
	// historical dashboard HTML is not embedded as an alternate control surface.
	webContent, err := fs.Sub(webFS, "web")
	if err != nil {
		slog.Error("failed to create web sub-fs", "err", err)
		os.Exit(1)
	}
	fileServer := http.FileServer(http.FS(webContent))
	vueApp := embeddedSPA(webContent, fileServer, "/app", "app/index.html")
	loginPage, err := fs.ReadFile(webContent, "login.html")
	if err != nil {
		slog.Error("failed to read embedded login page", "err", err)
		os.Exit(1)
	}
	loginPage = []byte(strings.ReplaceAll(
		string(loginPage),
		"__SECENTRAL_VERSION__",
		html.EscapeString(version),
	))

	// The multi-resolution icon is derived from the same transparent winged
	// emblem used by the Login and authenticated application.
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		fileServer.ServeHTTP(w, r)
	})

	// Public login resources are whitelisted explicitly. The catch-all GET /
	// below returns 404 for every other path, so embedded HTML or future files
	// cannot accidentally become unauthenticated alternate entry points.
	mux.Handle("GET /vendor/", fileServer)
	mux.Handle("GET /secentral-logo.png", fileServer)
	mux.Handle("GET /login.css", fileServer)
	mux.Handle("GET /login-theme.js", fileServer)
	mux.Handle("GET /login.js", fileServer)

	// GET / → login.html or redirect.
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		// If already logged in and the database-backed account is still active,
		// skip the login page. Revoked sessions are never trusted from JWT
		// signature/expiry alone.
		if _, valid := browserSession(r, authSvc, db); valid {
			http.Redirect(w, r, "/app/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(loginPage)
	})

	// The Vue interface is the only authenticated management UI at /app.
	serveVueApp := func(w http.ResponseWriter, r *http.Request) {
		if _, valid := browserSession(r, authSvc, db); valid {
			vueApp.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, "/?reason=session", http.StatusFound)
	}
	mux.HandleFunc("GET /app", serveVueApp)
	mux.HandleFunc("GET /app/", serveVueApp)

	// Public routes (no JWT required)
	mux.HandleFunc("POST /api/auth/login", authHandler.Login)
	mux.HandleFunc("POST /api/auth/refresh", authHandler.Refresh)
	mux.HandleFunc("POST /api/auth/logout", authHandler.Logout)
	mux.Handle("POST /api/auth/activity",
		authSvc.Middleware(http.HandlerFunc(authHandler.Activity)))

	// Protected routes — all require valid JWT
	mux.Handle("GET /api/firewall/rules",
		authSvc.Middleware(http.HandlerFunc(firewallHandler.List)))
	mux.Handle("GET /api/firewall/status",
		authSvc.Middleware(http.HandlerFunc(firewallHandler.Status)))
	mux.Handle("POST /api/firewall/rules",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(firewallHandler.Create))))
	mux.Handle("PUT /api/firewall/rules/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(firewallHandler.Update))))
	mux.Handle("PATCH /api/firewall/rules/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(firewallHandler.SetEnabled))))
	mux.Handle("DELETE /api/firewall/rules/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(firewallHandler.Delete))))
	mux.Handle("POST /api/firewall/apply",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(firewallHandler.Apply))))
	mux.Handle("GET /api/firewall/pending",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(firewallHandler.PendingChange))))
	mux.Handle("POST /api/firewall/pending/{id}/confirm",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(firewallHandler.ConfirmPendingChange))))
	mux.Handle("DELETE /api/firewall/pending/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(firewallHandler.CancelPendingChange))))
	mux.Handle("GET /api/metrics",
		authSvc.Middleware(http.HandlerFunc(metricsHandler.Get)))
	mux.Handle("GET /api/dashboard/timeline",
		authSvc.Middleware(http.HandlerFunc(dashboardHandler.GetTimeline)))
	mux.Handle("GET /api/connections",
		authSvc.Middleware(http.HandlerFunc(connHandler.Get)))
	mux.Handle("GET /api/connections/history",
		authSvc.Middleware(http.HandlerFunc(connHandler.GetHistory)))
	mux.Handle("GET /api/connections/timeline",
		authSvc.Middleware(http.HandlerFunc(connHandler.GetTimeline)))
	mux.Handle("GET /api/config",
		authSvc.Middleware(http.HandlerFunc(configHandler.Get)))
	mux.Handle("POST /api/config",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin, http.HandlerFunc(configHandler.Set))))
	mux.Handle("GET /api/system/updates",
		authSvc.Middleware(systemUpdatesHandler(daemonClient, false)))
	mux.Handle("POST /api/system/updates/check",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			systemUpdatesHandler(daemonClient, true))))
	mux.Handle("GET /api/system/services",
		authSvc.Middleware(http.HandlerFunc(settingsHandler.Services)))
	mux.Handle("POST /api/system/services/{id}/{action}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.ControlManagedService))))

	// Blocklist routes
	mux.Handle("GET /api/blocklists",
		authSvc.Middleware(http.HandlerFunc(blocklistHandler.List)))
	mux.Handle("POST /api/blocklists",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(blocklistHandler.Create))))
	mux.Handle("PUT /api/blocklists/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(blocklistHandler.Toggle))))
	mux.Handle("DELETE /api/blocklists/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(blocklistHandler.Delete))))
	mux.Handle("POST /api/blocklists/update",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(blocklistHandler.UpdateAll))))
	mux.Handle("POST /api/blocklists/{id}/update",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(blocklistHandler.UpdateOne))))

	// ── DNS / Unbound routes ────────────────────────────────────
	mux.Handle("GET /api/dns/status",
		authSvc.Middleware(http.HandlerFunc(dnsHandler.Status)))
	mux.Handle("GET /api/dns/stats",
		authSvc.Middleware(http.HandlerFunc(dnsHandler.Stats)))
	mux.Handle("GET /api/dns/events",
		authSvc.Middleware(http.HandlerFunc(dnsHandler.Events)))
	mux.Handle("GET /api/dns/overrides",
		authSvc.Middleware(http.HandlerFunc(dnsHandler.ListOverrides)))
	mux.Handle("POST /api/dns/overrides",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(dnsHandler.AddOverride))))
	mux.Handle("DELETE /api/dns/overrides/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(dnsHandler.DeleteOverride))))
	mux.Handle("GET /api/dns/cache",
		authSvc.Middleware(http.HandlerFunc(dnsHandler.Cache)))
	mux.Handle("GET /api/dns/upstream",
		authSvc.Middleware(http.HandlerFunc(dnsHandler.GetUpstream)))
	mux.Handle("POST /api/dns/upstream",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(dnsHandler.SetUpstream))))
	mux.Handle("GET /api/dns/config",
		authSvc.Middleware(http.HandlerFunc(dnsHandler.GetConfig)))
	mux.Handle("POST /api/dns/config",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(dnsHandler.SetConfig))))

	// NAT routes
	mux.Handle("GET /api/nat/rules",
		authSvc.Middleware(http.HandlerFunc(natHandler.List)))
	mux.Handle("POST /api/nat/rules",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(natHandler.Create))))
	mux.Handle("PUT /api/nat/rules/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(natHandler.Toggle))))
	mux.Handle("DELETE /api/nat/rules/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(natHandler.Delete))))

	// Network center: interfaces, kernel routes and DHCP/device inventory.
	mux.Handle("GET /api/network/overview",
		authSvc.Middleware(http.HandlerFunc(networkHandler.Overview)))
	mux.Handle("GET /api/network/management-access",
		authSvc.Middleware(http.HandlerFunc(firewallHandler.GetManagementAccess)))
	mux.Handle("PUT /api/network/management-access",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(firewallHandler.SetManagementAccess))))
	mux.Handle("PUT /api/network/interfaces/{name}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.UpdateInterface))))
	mux.Handle("POST /api/network/vlans",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.CreateVLAN))))
	mux.Handle("DELETE /api/network/vlans/{name}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.DeleteVLAN))))
	mux.Handle("POST /api/network/interfaces",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.SaveManagedInterface))))
	mux.Handle("PUT /api/network/interfaces/managed/{name}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.SaveManagedInterface))))
	mux.Handle("DELETE /api/network/interfaces/managed/{name}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.DeleteManagedInterface))))
	mux.Handle("POST /api/network/routes",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(networkHandler.SaveRoute))))
	mux.Handle("PUT /api/network/routes/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(networkHandler.SaveRoute))))
	mux.Handle("DELETE /api/network/routes/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.DeleteRoute))))
	mux.Handle("POST /api/network/gateways",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(networkHandler.SaveGateway))))
	mux.Handle("PUT /api/network/gateways/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(networkHandler.SaveGateway))))
	mux.Handle("DELETE /api/network/gateways/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.DeleteGateway))))
	mux.Handle("PUT /api/network/dhcp",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.SaveDHCP))))
	mux.Handle("POST /api/network/dhcp/reservations",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(networkHandler.SaveReservation))))
	mux.Handle("DELETE /api/network/dhcp/reservations/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(networkHandler.DeleteReservation))))
	mux.Handle("PUT /api/network/devices/{mac}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(networkHandler.UpdateDevice))))
	mux.Handle("DELETE /api/network/devices/{mac}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(networkHandler.ForgetDevice))))

	// Suricata IDS/IPS: desired configuration, curated rule sources and EVE alerts.
	mux.Handle("GET /api/ids/overview",
		authSvc.Middleware(http.HandlerFunc(suricataHandler.Overview)))
	mux.Handle("GET /api/ids/alerts",
		authSvc.Middleware(http.HandlerFunc(suricataHandler.Alerts)))
	mux.Handle("PUT /api/ids/config",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(suricataHandler.SaveConfig))))
	mux.Handle("PUT /api/ids/sources",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(suricataHandler.ToggleSource))))
	mux.Handle("POST /api/ids/sources/update",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(suricataHandler.UpdateRules))))

	// Tetragon eBPF: optional runtime observability. The browser receives a
	// bounded, redacted projection of JSON events; it never talks to gRPC.
	mux.Handle("GET /api/tetragon/overview",
		authSvc.Middleware(http.HandlerFunc(tetragonHandler.Overview)))
	mux.Handle("GET /api/tetragon/events",
		authSvc.Middleware(http.HandlerFunc(tetragonHandler.Events)))
	mux.Handle("POST /api/tetragon/probe",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(tetragonHandler.Probe))))
	mux.Handle("PUT /api/tetragon/policies/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(tetragonHandler.UpdatePolicy))))

	// Lynis: local posture audit of the SECENTRAL appliance. Scans are
	// explicitly operator-triggered; raw privileged report/log data stays in
	// the Net-Daemon and only normalized findings are persisted.
	mux.Handle("GET /api/security/lynis/overview",
		authSvc.Middleware(http.HandlerFunc(lynisHandler.Overview)))
	mux.Handle("GET /api/security/lynis/history",
		authSvc.Middleware(http.HandlerFunc(lynisHandler.History)))
	mux.Handle("GET /api/security/lynis/runs/{id}",
		authSvc.Middleware(http.HandlerFunc(lynisHandler.Run)))
	mux.Handle("POST /api/security/lynis/audit",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(lynisHandler.Audit))))

	// chkrootkit: local rootkit indicator scan of the SECENTRAL appliance.
	// Results are indicators for operator review, not automatic proof of
	// compromise; raw command output stays inside the Net-Daemon boundary.
	mux.Handle("GET /api/security/chkrootkit/overview",
		authSvc.Middleware(http.HandlerFunc(chkrootkitHandler.Overview)))
	mux.Handle("GET /api/security/chkrootkit/history",
		authSvc.Middleware(http.HandlerFunc(chkrootkitHandler.History)))
	mux.Handle("GET /api/security/chkrootkit/runs/{id}",
		authSvc.Middleware(http.HandlerFunc(chkrootkitHandler.Run)))
	mux.Handle("POST /api/security/chkrootkit/scan",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(chkrootkitHandler.Scan))))

	// S6 normalized findings: a read-only cross-source projection of Lynis,
	// chkrootkit and recent Suricata alerts. It preserves provenance.
	mux.Handle("GET /api/security/findings",
		authSvc.Middleware(http.HandlerFunc(securityFindingsHandler.List)))

	// S7 correlations: read-only relationships backed by explicit temporal and
	// entity matches. Correlation never changes firewall/DNS/IDS policy; S8 owns
	// any future automated response.
	mux.Handle("GET /api/security/correlations",
		authSvc.Middleware(http.HandlerFunc(securityCorrelationsHandler.List)))

	// VPN: WireGuard-first managed tunnel. Desired public configuration stays
	// in SQLite; private identity and lifecycle operations remain root-owned.
	mux.Handle("GET /api/vpn/overview",
		authSvc.Middleware(http.HandlerFunc(vpnHandler.Overview)))
	mux.Handle("PUT /api/vpn/config",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(vpnHandler.SaveConfig))))
	mux.Handle("POST /api/vpn/peers/provision",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(vpnHandler.ProvisionPeer))))
	mux.Handle("POST /api/vpn/control/{action}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(vpnHandler.Control))))

	// ── Settings module routes ─────────────────────────────────
	mux.Handle("GET /api/settings/general",
		authSvc.Middleware(http.HandlerFunc(settingsHandler.GeneralSettings)))
	mux.Handle("PUT /api/settings/general",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.SaveGeneralSettings))))
	mux.Handle("GET /api/settings/system",
		authSvc.Middleware(http.HandlerFunc(settingsHandler.SystemInfo)))
	mux.Handle("GET /api/settings/users",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.ListUsers))))
	mux.Handle("POST /api/settings/users",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.CreateUser))))
	mux.Handle("PUT /api/settings/users/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.UpdateUser))))
	mux.Handle("PATCH /api/settings/users/{id}/status",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.ToggleUserStatus))))
	mux.Handle("POST /api/settings/users/{id}/password",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.ResetUserPassword))))
	mux.Handle("DELETE /api/settings/users/{id}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.DeleteUserEndpoint))))
	mux.Handle("GET /api/settings/session",
		authSvc.Middleware(http.HandlerFunc(settingsHandler.Session)))
	mux.Handle("POST /api/settings/session/password",
		authSvc.Middleware(http.HandlerFunc(settingsHandler.ChangeCurrentPassword)))
	mux.Handle("GET /api/settings/kernel",
		authSvc.Middleware(http.HandlerFunc(settingsHandler.KernelParams)))
	mux.Handle("GET /api/settings/components",
		authSvc.Middleware(http.HandlerFunc(settingsHandler.Components)))
	mux.Handle("POST /api/settings/diagnostic/{tool}",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(settingsHandler.RunDiagnostic))))
	mux.Handle("POST /api/settings/maintenance/{action}",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.RunMaintenance))))
	mux.Handle("POST /api/settings/connectivity",
		authSvc.Middleware(auth.RequireRole(auth.RoleOperator,
			http.HandlerFunc(settingsHandler.ConnectivityTest))))
	mux.Handle("GET /api/settings/backup",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.BackupStatus))))
	mux.Handle("POST /api/settings/backup/export",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.ExportBackup))))
	mux.Handle("POST /api/settings/backup/import",
		authSvc.Middleware(auth.RequireRole(auth.RoleAdmin,
			http.HandlerFunc(settingsHandler.ImportBackup))))
	mux.Handle("GET /api/audit/overview",
		authSvc.Middleware(http.HandlerFunc(settingsHandler.AuditOverview)))

	// SSE endpoint for live metrics streaming
	api.RegisterSSERoute(mux, hub, authSvc)

	// ── HTTP server ───────────────────────────────────────────
	srv := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: withCommonMiddleware(mux),
		// Pin the protocol floor explicitly so a process-wide GODEBUG cannot
		// re-enable the legacy server-side TLS 1.0 compatibility path. Leave
		// cipher suites and curves unset so Go keeps its evolving safe defaults.
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// ── Context + graceful shutdown ───────────────────────────
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	// Start the SSE hub in background
	go hub.Run(ctx)

	// Start the blocklist update scheduler
	go runBlocklistScheduler(ctx, cfg, blStore, daemonClient, db)

	go func() {
		slog.Info("manager API starting", "addr", cfg.ListenAddr)
		var err error
		if cfg.TLSCert != "" && cfg.TLSKey != "" {
			err = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server error", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	flushedFlows := flowLogger.StopAndFlush()
	if flushedFlows > 0 {
		slog.Info("flowlogger: active connections flushed before shutdown", "count", flushedFlows)
	}
	appCancel()
	slog.Info("shutting down manager API")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		slog.Error("shutdown error", "err", err)
	}
	slog.Info("manager API stopped")
}

// ── Common middleware ─────────────────────────────────────────

// statusWriter wraps ResponseWriter to capture the status code for logging.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Flush implements http.Flusher to support SSE connections through the middleware
func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func withCommonMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", strings.Join([]string{
			"default-src 'self'",
			"base-uri 'none'",
			"connect-src 'self'",
			"font-src 'self'",
			"form-action 'self'",
			"frame-ancestors 'none'",
			"frame-src 'none'",
			"img-src 'self' data:",
			"manifest-src 'self'",
			"media-src 'self'",
			"object-src 'none'",
			"script-src 'self'",
			"script-src-attr 'none'",
			// Vue still uses a small number of dynamic style attributes. Scripts
			// are kept strict even while those presentation styles remain inline.
			"style-src 'self' 'unsafe-inline'",
			"worker-src 'self'",
		}, "; "))
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if managerSecureRequest(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/login") || strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			w.Header().Set("Pragma", "no-cache")
		}

		// The administrative API is same-origin only. This replaces the former
		// reflected CORS policy, which allowed any website to submit authenticated
		// requests through the administrator's browser.
		if fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); fetchSite == "cross-site" {
			http.Error(w, `{"error":"cross-origin request rejected"}`, http.StatusForbidden)
			return
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !managerSameOrigin(r, origin) {
			http.Error(w, `{"error":"cross-origin request rejected"}`, http.StatusForbidden)
			return
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		sw := &statusWriter{ResponseWriter: w, status: 200}
		start := time.Now()
		next.ServeHTTP(sw, r)
		slog.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", sw.status,
			"remote", r.RemoteAddr,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func managerSecureRequest(r *http.Request) bool {
	return requestmeta.Secure(r)
}

func managerSameOrigin(r *http.Request, origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return false
	}
	expectedScheme := "http"
	if managerSecureRequest(r) {
		expectedScheme = "https"
	}
	return strings.EqualFold(parsed.Scheme, expectedScheme) && strings.EqualFold(parsed.Host, r.Host)
}

func desiredBootRoutes(routes []model.StoredRoute, gateways []model.ManagedGateway) []model.ManagedRoute {
	result := make([]model.ManagedRoute, 0, len(routes)+len(gateways))
	seen := map[string]bool{}
	appendRoute := func(route model.ManagedRoute) {
		key := strings.Join([]string{route.Family, route.Destination, route.Gateway,
			route.Interface, strconv.Itoa(route.Metric), strconv.FormatBool(route.Enabled)}, "|")
		if seen[key] {
			return
		}
		seen[key] = true
		result = append(result, route)
	}
	for _, route := range routes {
		appendRoute(route.ManagedRoute)
	}
	for _, gateway := range gateways {
		destination := "0.0.0.0/0"
		if gateway.Family == "ipv6" {
			destination = "::/0"
		}
		appendRoute(model.ManagedRoute{ID: "gateway:" + gateway.ID, Family: gateway.Family,
			Destination: destination, Gateway: gateway.Address, Interface: gateway.Interface,
			Metric: gateway.Metric, Enabled: gateway.Enabled})
	}
	return result
}

// retryUnboundRuntimeReconcile covers both boot races relevant to DNS: the
// Net-Daemon socket may not yet accept IPC when the Manager starts, and an
// enabled Unbound can still be transitioning to active after that. The daemon
// handles the latter; this bounded retry handles the former without turning
// runtime reconciliation into a permanent background loop.
func retryUnboundRuntimeReconcile(parent context.Context, client *ipc.Client, config map[string]string) (model.UnboundRuntimeStatus, error) {
	var lastErr error
	for attempt := 1; attempt <= 8; attempt++ {
		if err := parent.Err(); err != nil {
			return model.UnboundRuntimeStatus{}, err
		}
		ctx, cancel := context.WithTimeout(parent, 45*time.Second)
		status, err := client.ReconcileUnboundRuntime(ctx, config)
		cancel()
		if err == nil {
			return status, nil
		}
		lastErr = err
		slog.Warn("boot sync: transient Unbound runtime reconciliation failure", "attempt", attempt, "err", err)
		delay := time.Duration(attempt) * 500 * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-parent.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return model.UnboundRuntimeStatus{}, parent.Err()
		case <-timer.C:
		}
	}
	return model.UnboundRuntimeStatus{}, lastErr
}

type unboundRuntimeConfigStore interface {
	GetAllConfigs() (map[string]string, error)
}

func monitorUnboundRuntime(
	parent context.Context,
	client *ipc.Client,
	configStore unboundRuntimeConfigStore,
	connections *api.ConnectionsHandler,
) {
	const interval = 10 * time.Second
	timer := time.NewTimer(interval)
	defer timer.Stop()
	lastError := ""
	lastErrorAt := time.Time{}
	for {
		select {
		case <-parent.Done():
			return
		case <-timer.C:
		}

		config, err := configStore.GetAllConfigs()
		if err == nil {
			ctx, cancel := context.WithTimeout(parent, 45*time.Second)
			var status model.UnboundRuntimeStatus
			status, err = client.EnsureUnboundRuntime(ctx, config)
			cancel()
			if err == nil && status.Repaired {
				slog.Warn("Unbound desired state drift repaired after network/runtime change",
					"dns_owned", status.DNSOwned, "dns_policy_ready", status.DNSPolicyReady)
				refreshCtx, refreshCancel := context.WithTimeout(parent, 6*time.Second)
				if refreshErr := connections.RefreshUnboundCache(refreshCtx); refreshErr != nil {
					slog.Debug("Unbound cache refresh after runtime repair deferred", "err", refreshErr)
				}
				refreshCancel()
			}
		}
		if err != nil {
			message := err.Error()
			if message != lastError || time.Since(lastErrorAt) >= 5*time.Minute {
				slog.Warn("Unbound desired-state monitor could not converge runtime", "err", err)
				lastErrorAt = time.Now()
			}
			lastError = message
		} else if lastError != "" {
			slog.Info("Unbound desired-state monitor recovered")
			lastError = ""
			lastErrorAt = time.Time{}
		}
		timer.Reset(interval)
	}
}

// retryBootApply tolerates the short startup window in which systemd has
// launched the netdaemon but its Unix socket is not accepting requests yet.
// Safe-mode responses are never retried because they indicate the desired
// rules themselves failed the connectivity guard rather than a transient IPC
// problem.
func retryBootApply(label string, apply func(context.Context) error) error {
	var lastErr error
	for attempt := 1; attempt <= 8; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		err := apply(ctx)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if strings.Contains(err.Error(), "Safe Mode Activated") {
			return err
		}
		// Permission/EPERM failures are structural at this point (for example a
		// rfkill-blocked Wi-Fi link or a sandbox write boundary). Retrying them
		// eight times only delays independent NAT/firewall/DHCP reconciliation.
		lowerErr := strings.ToLower(err.Error())
		if strings.Contains(lowerErr, "operation not permitted") || strings.Contains(lowerErr, "permission denied") {
			slog.Warn("boot sync: non-transient apply failure", "state", label, "attempt", attempt, "err", err)
			return err
		}
		slog.Warn("boot sync: transient apply failure", "state", label, "attempt", attempt, "err", err)
		time.Sleep(time.Duration(attempt) * 500 * time.Millisecond)
	}
	return lastErr
}

// ── Database seeding ─────────────────────────────────────────

func seedAdminUser(db *store.DB, initialPassword string) error {
	existing, err := db.FindUserByUsername("admin")
	if err != nil {
		return err
	}
	if existing != nil {
		return nil // already seeded
	}

	password := strings.TrimSpace(initialPassword)
	if password == "" {
		return errors.New("SECENTRAL_INITIAL_ADMIN_PASSWORD is required for first startup")
	}
	hash, err := bcryptHash(password)
	if err != nil {
		return fmt.Errorf("bcrypt: %w", err)
	}
	if err := db.CreateUser("usr-001", "admin", hash, auth.RoleAdmin); err != nil {
		return err
	}
	slog.Info("initial admin user created", "username", "admin", "password_source", "installer-or-explicit-environment")
	return nil
}

func seedInitialConfig(db *store.DB, cfg Config) error {
	current, err := db.GetAllConfigs()
	if err != nil {
		return err
	}
	seed := make(map[string]string)
	if _, exists := current["dns_upstream_profile"]; !exists && cfg.InitialDNSProfile != "" {
		seed["dns_upstream_profile"] = cfg.InitialDNSProfile
	}
	if _, exists := current["dns_upstream_custom"]; !exists && cfg.InitialDNSCustom != "" {
		seed["dns_upstream_custom"] = cfg.InitialDNSCustom
	}

	// First installs now persist the same Host/Gateway intent that the installer
	// writes to daemon.env. This gives Settings, backups and boot reconciliation
	// one canonical desired state from the first Manager start instead of making
	// Config infer a parallel state from live interfaces. Existing databases are
	// never overwritten by installer defaults.
	_, hasMode := current["system_mode"]
	if !hasMode && cfg.InitialMode != "" {
		mode, parseErr := model.ParseOperatingMode(cfg.InitialMode)
		if parseErr != nil {
			return fmt.Errorf("invalid installer operating mode: %w", parseErr)
		}
		hostname, _ := os.Hostname()
		seed["system_mode"] = string(mode)
		seed["system_hostname"] = strings.ToLower(strings.TrimSpace(hostname))
		seed["system_domain"] = "local"
		seed["system_language"] = "pt-BR"
		seed["system_timezone"] = managerCurrentTimezone()
		seed["conn_retention_days"] = "90"
		if mode.IsGateway() {
			// This marker is also used to persist the initial management reachability
			// choice even when address ownership remains with the host OS.
			seed["installer_network_provisioning_pending"] = "1"
		}

		profiles := []model.InterfaceProfile{}
		if mode.IsHost() && cfg.InitialHostInterface != "" {
			profiles = append(profiles, model.InterfaceProfile{Name: cfg.InitialHostInterface, Role: "host", DisplayName: "Host"})
		}
		if mode.IsGateway() {
			if cfg.InitialWANInterface == "" || cfg.InitialLANInterface == "" || cfg.InitialWANInterface == cfg.InitialLANInterface {
				return errors.New("installer Gateway mode requires distinct WAN and LAN interfaces")
			}
			profiles = append(profiles,
				model.InterfaceProfile{Name: cfg.InitialWANInterface, Role: "wan", DisplayName: "WAN"},
				model.InterfaceProfile{Name: cfg.InitialLANInterface, Role: "lan", DisplayName: "LAN"},
			)
		}
		for _, profile := range profiles {
			if err := db.SaveInterfaceProfile(profile); err != nil {
				return fmt.Errorf("seed installer interface role %s=%s: %w", profile.Role, profile.Name, err)
			}
		}
	}
	if len(seed) == 0 {
		return nil
	}
	return db.SetConfigs(seed)
}

func validateInitialIPv4InterfacePrefix(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil || !prefix.Addr().Is4() || prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() {
		return netip.Prefix{}, errors.New("must be an IPv4 unicast interface prefix")
	}
	if prefix.Bits() <= 30 {
		network := prefix.Masked().Addr()
		broadcast := ipv4BroadcastAddress(prefix)
		if prefix.Addr() == network || prefix.Addr() == broadcast {
			return netip.Prefix{}, errors.New("interface address cannot be the subnet network or broadcast address")
		}
	}
	return prefix, nil
}

func parseInitialDHCPDNS(raw, fallback string) ([]string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		value = strings.TrimSpace(fallback)
	}
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(parts) == 0 {
		return nil, errors.New("initial DHCP DNS list is empty")
	}
	seen := make(map[netip.Addr]struct{}, len(parts))
	result := make([]string, 0, len(parts))
	for _, item := range parts {
		addr, err := netip.ParseAddr(strings.TrimSpace(item))
		if err != nil || !addr.Is4() || addr.IsUnspecified() {
			return nil, fmt.Errorf("invalid initial DHCP DNS address %q", item)
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		result = append(result, addr.String())
	}
	return result, nil
}

func dhcpNeedsLocalResolver(config model.DHCPConfig) bool {
	if !config.Enabled {
		return false
	}
	for _, scope := range config.Scopes {
		if !scope.Enabled || strings.TrimSpace(scope.Gateway) == "" {
			continue
		}
		if len(scope.DNS) == 0 {
			return true
		}
		for _, dns := range scope.DNS {
			if strings.TrimSpace(dns) == strings.TrimSpace(scope.Gateway) {
				return true
			}
		}
	}
	return false
}

func validInitialIPv4Gateway(prefix netip.Prefix, gateway netip.Addr) bool {
	if !prefix.IsValid() || !prefix.Addr().Is4() || !gateway.Is4() || !prefix.Contains(gateway) || gateway == prefix.Addr() {
		return false
	}
	if prefix.Bits() <= 30 {
		return gateway != prefix.Masked().Addr() && gateway != ipv4BroadcastAddress(prefix)
	}
	// RFC 3021 /31 links use the peer address directly. /32 requires an
	// explicit on-link next-hop model that the first-install wizard does not expose.
	return prefix.Bits() == 31
}

func prefixesOverlapIPv4(left, right netip.Prefix) bool {
	if !left.IsValid() || !right.IsValid() || !left.Addr().Is4() || !right.Addr().Is4() {
		return false
	}
	return left.Contains(right.Masked().Addr()) || right.Contains(left.Masked().Addr())
}

func ipv4BroadcastAddress(prefix netip.Prefix) netip.Addr {
	base := prefix.Masked().Addr().As4()
	for bit := prefix.Bits(); bit < 32; bit++ {
		byteIndex := bit / 8
		bitIndex := 7 - (bit % 8)
		base[byteIndex] |= 1 << bitIndex
	}
	return netip.AddrFrom4(base)
}

func seedInitialNetworkProvisioning(db *store.DB, cfg Config) error {
	configs, err := db.GetAllConfigs()
	if err != nil {
		return err
	}
	if configs["installer_network_provisioning_pending"] != "1" {
		return nil
	}
	if configs["system_mode"] != string(model.ModeGateway) {
		return errors.New("initial network provisioning is only valid in Gateway mode")
	}
	if cfg.InitialWANInterface == "" || cfg.InitialLANInterface == "" || cfg.InitialWANInterface == cfg.InitialLANInterface {
		return errors.New("initial network provisioning requires distinct WAN and LAN interfaces")
	}

	if cfg.InitialNetworkProvisioning {
		wanMode := strings.ToLower(strings.TrimSpace(cfg.InitialWANAddressMode))
		if wanMode == "" {
			wanMode = "system"
		}
		if wanMode != "system" && wanMode != "static" {
			return fmt.Errorf("invalid initial WAN address mode %q", wanMode)
		}
		wanProfile := model.InterfaceProfile{Name: cfg.InitialWANInterface, Role: "wan", DisplayName: "WAN",
			LinkManaged: true, AdminUp: true, AddressMode: wanMode}
		var wanPrefix netip.Prefix
		if wanMode == "static" {
			prefix, prefixErr := validateInitialIPv4InterfacePrefix(cfg.InitialWANIPv4)
			if prefixErr != nil {
				return fmt.Errorf("invalid initial WAN IPv4 CIDR %q: %w", cfg.InitialWANIPv4, prefixErr)
			}
			gateway, gatewayErr := netip.ParseAddr(strings.TrimSpace(cfg.InitialWANGateway))
			if gatewayErr != nil || !gateway.Is4() || !validInitialIPv4Gateway(prefix, gateway) {
				return fmt.Errorf("invalid initial WAN gateway %q for %s", cfg.InitialWANGateway, prefix)
			}
			wanPrefix = prefix
			wanProfile.IPv4 = []string{prefix.String()}
			if err := db.SaveManagedGateway(model.ManagedGateway{ID: "installer-wan", Name: "Gateway WAN inicial",
				Family: "ipv4", Address: gateway.String(), Interface: cfg.InitialWANInterface, Metric: 10, Enabled: true,
				Description: "Gateway IPv4 configurado pelo provisionamento inicial"}); err != nil {
				return fmt.Errorf("seed WAN gateway: %w", err)
			}
		}
		if err := db.SaveInterfaceProfile(wanProfile); err != nil {
			return fmt.Errorf("seed WAN interface profile: %w", err)
		}

		lanPrefix, lanErr := validateInitialIPv4InterfacePrefix(cfg.InitialLANIPv4)
		if lanErr != nil {
			return fmt.Errorf("invalid initial LAN IPv4 CIDR %q: %w", cfg.InitialLANIPv4, lanErr)
		}
		if wanPrefix.IsValid() && prefixesOverlapIPv4(wanPrefix, lanPrefix) {
			return fmt.Errorf("initial LAN %s overlaps static WAN %s", lanPrefix, wanPrefix)
		}
		lanProfile := model.InterfaceProfile{Name: cfg.InitialLANInterface, Role: "lan", DisplayName: "LAN",
			LinkManaged: true, AdminUp: true, AddressMode: "static", IPv4: []string{lanPrefix.String()}}
		if err := db.SaveInterfaceProfile(lanProfile); err != nil {
			return fmt.Errorf("seed LAN interface profile: %w", err)
		}

		if cfg.InitialLANDHCPEnabled {
			start, startErr := netip.ParseAddr(strings.TrimSpace(cfg.InitialLANDHCPStart))
			end, endErr := netip.ParseAddr(strings.TrimSpace(cfg.InitialLANDHCPEnd))
			network, broadcast := lanPrefix.Masked().Addr(), ipv4BroadcastAddress(lanPrefix)
			lanAddr := lanPrefix.Addr()
			if startErr != nil || endErr != nil || !start.Is4() || !end.Is4() || lanPrefix.Bits() > 30 ||
				!lanPrefix.Contains(start) || !lanPrefix.Contains(end) || start.Compare(end) > 0 ||
				start == network || end == network || start == broadcast || end == broadcast ||
				(start.Compare(lanAddr) <= 0 && end.Compare(lanAddr) >= 0) {
				return fmt.Errorf("invalid initial LAN DHCP range %q-%q for %s", cfg.InitialLANDHCPStart, cfg.InitialLANDHCPEnd, lanPrefix)
			}
			lanIP := lanAddr.String()
			dnsServers, dnsErr := parseInitialDHCPDNS(cfg.InitialLANDHCPDNS, lanIP)
			if dnsErr != nil {
				return fmt.Errorf("invalid initial LAN DHCP DNS: %w", dnsErr)
			}
			mask := net.IP(net.CIDRMask(lanPrefix.Bits(), 32)).String()
			dhcp := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{{
				ID: "initial-lan", Name: "LAN principal", Enabled: true, Interface: cfg.InitialLANInterface,
				RangeStart: start.String(), RangeEnd: end.String(), Netmask: mask, Gateway: lanIP, DNS: dnsServers,
				Domain: "lan", LeaseTimeMinutes: 720, Authoritative: true, IPv6Mode: "off", IPv6PrefixLength: 64, IPv6DNS: []string{},
			}}, Interface: cfg.InitialLANInterface, RangeStart: start.String(), RangeEnd: end.String(), Netmask: mask,
				Gateway: lanIP, DNS: dnsServers, Domain: "lan", LeaseTimeMinutes: 720, Authoritative: true}
			if err := db.SaveDHCPConfig(dhcp); err != nil {
				return fmt.Errorf("seed LAN DHCP: %w", err)
			}
		}
	}

	managementAccess := strings.ToLower(strings.TrimSpace(cfg.InitialManagementAccess))
	if managementAccess == "" {
		managementAccess = "lan"
	}
	if managementAccess != "lan" && managementAccess != "wan-lan" {
		return fmt.Errorf("invalid initial management access %q", managementAccess)
	}
	managementRules := []struct {
		id          string
		serviceName string
	}{
		{id: "def-web", serviceName: "Manager/API"},
		{id: "def-ssh", serviceName: "SSH"},
	}
	for _, target := range managementRules {
		rule, ruleErr := db.GetRule(target.id)
		if ruleErr != nil {
			return fmt.Errorf("load initial %s management rule: %w", target.serviceName, ruleErr)
		}
		if rule == nil {
			return fmt.Errorf("initial %s management rule is missing", target.serviceName)
		}
		if managementAccess == "wan-lan" {
			rule.SystemMatch = "management_wan_lan"
			rule.Description = fmt.Sprintf("Acesso administrativo %s liberado explicitamente nas interfaces WAN e LAN pelo provisionamento inicial.", target.serviceName)
		} else {
			rule.SystemMatch = "management_interface"
			rule.Description = fmt.Sprintf("Acesso administrativo %s limitado à interface LAN/de gerenciamento pelo provisionamento inicial.", target.serviceName)
		}
		if err := db.UpdateRule(*rule); err != nil {
			return fmt.Errorf("persist initial %s management access: %w", target.serviceName, err)
		}
	}

	return db.SetConfigs(map[string]string{
		"installer_network_provisioning_pending": "0",
		"management_access":                      managementAccess,
	})
}

func managerCurrentTimezone() string {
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

func seedBlocklists(db *store.DB) error {
	// Convert blocklist.DNSLists + IPLists to store.Blocklist
	formatName := func(f blocklist.Format) string {
		switch f {
		case blocklist.FormatUBlock:
			return "ublock"
		case blocklist.FormatAdGuard:
			return "adguard"
		case blocklist.FormatHosts:
			return "hosts"
		case blocklist.FormatDomains:
			return "domains"
		case blocklist.FormatDomainsWildcard:
			return "domains_wildcard"
		case blocklist.FormatRegex:
			return "regex"
		case blocklist.FormatUnbound:
			return "unbound"
		case blocklist.FormatCIDR:
			return "cidr"
		case blocklist.FormatRPZ:
			return "rpz"
		case blocklist.FormatAuto:
			return "auto"
		default:
			return "auto"
		}
	}

	var lists []store.Blocklist
	for _, l := range blocklist.DNSLists {
		lists = append(lists, store.Blocklist{
			ID:          l.ID,
			Name:        l.Name,
			URL:         l.URL,
			Category:    l.Category,
			Description: l.Desc,
			Format:      formatName(l.Format),
			Enabled:     l.Enabled,
		})
	}
	for _, l := range blocklist.IPLists {
		lists = append(lists, store.Blocklist{
			ID:          l.ID,
			Name:        l.Name,
			URL:         l.URL,
			Category:    l.Category,
			Description: l.Desc,
			Format:      formatName(l.Format),
			Enabled:     l.Enabled,
		})
	}

	if err := db.SeedBlocklists(lists); err != nil {
		return err
	}
	slog.Info("blocklists seeded", "count", len(lists))
	return nil
}

// ── Blocklist store adapter ──────────────────────────────────
// Converts between store.Blocklist and api.BlocklistEntry types
// to avoid circular imports between store and api packages.

type blocklistStoreAdapter struct {
	db *store.DB
}

func (a *blocklistStoreAdapter) ListBlocklists() ([]api.BlocklistEntry, error) {
	lists, err := a.db.ListBlocklists()
	if err != nil {
		return nil, err
	}
	return convertBlocklists(lists), nil
}

func (a *blocklistStoreAdapter) GetBlocklist(id string) (*api.BlocklistEntry, error) {
	bl, err := a.db.GetBlocklist(id)
	if err != nil || bl == nil {
		return nil, err
	}
	entry := convertBlocklist(*bl)
	return &entry, nil
}

func (a *blocklistStoreAdapter) AddBlocklist(bl api.BlocklistEntry) error {
	return a.db.AddBlocklist(store.Blocklist{
		ID:          bl.ID,
		Name:        bl.Name,
		URL:         bl.URL,
		Category:    bl.Category,
		Description: bl.Description,
		Format:      bl.Format,
		Enabled:     bl.Enabled,
	})
}

func (a *blocklistStoreAdapter) ToggleBlocklist(id string, enabled bool) error {
	return a.db.ToggleBlocklist(id, enabled)
}

func (a *blocklistStoreAdapter) DeleteBlocklist(id string) error {
	return a.db.DeleteBlocklist(id)
}

func (a *blocklistStoreAdapter) UpdateBlocklistStats(id string, count int) error {
	return a.db.UpdateBlocklistStats(id, count)
}

func (a *blocklistStoreAdapter) ListEnabledBlocklists() ([]api.BlocklistEntry, error) {
	lists, err := a.db.ListEnabledBlocklists()
	if err != nil {
		return nil, err
	}
	return convertBlocklists(lists), nil
}

func convertBlocklists(in []store.Blocklist) []api.BlocklistEntry {
	out := make([]api.BlocklistEntry, len(in))
	for i, bl := range in {
		out[i] = convertBlocklist(bl)
	}
	return out
}

func convertBlocklist(bl store.Blocklist) api.BlocklistEntry {
	return api.BlocklistEntry{
		ID:          bl.ID,
		Name:        bl.Name,
		URL:         bl.URL,
		Category:    bl.Category,
		Description: bl.Description,
		Format:      bl.Format,
		Enabled:     bl.Enabled,
		LastFetched: bl.LastFetched,
		EntryCount:  bl.EntryCount,
	}
}

// ── Blocklist update scheduler ───────────────────────────────

func runBlocklistScheduler(ctx context.Context, cfg Config, blStore *blocklistStoreAdapter, daemon *ipc.Client, overrides api.DNSOverrideStore) {
	interval := time.Duration(cfg.BlocklistUpdateHours) * time.Hour
	slog.Info("blocklist scheduler started", "interval_hours", cfg.BlocklistUpdateHours)

	// Initial update after a short delay (let services start)
	select {
	case <-ctx.Done():
		return
	case <-time.After(30 * time.Second):
	}

	triggerUpdate(ctx, blStore, daemon, overrides)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("blocklist scheduler stopped")
			return
		case <-ticker.C:
			triggerUpdate(ctx, blStore, daemon, overrides)
		}
	}
}

func triggerUpdate(ctx context.Context, blStore *blocklistStoreAdapter, daemon *ipc.Client, overridesStore api.DNSOverrideStore) {
	lists, err := blStore.ListEnabledBlocklists()
	if err != nil {
		slog.Error("scheduler: list blocklists", "err", err)
		return
	}
	overrides, _ := overridesStore.ListDNSOverrides("")

	payload := api.BuildBlocklistUpdatePayload(lists, overrides, false)

	if len(lists) == 0 {
		slog.Info("scheduler: clearing aggregate policies because no blocklists are enabled")
	} else {
		slog.Info("scheduler: triggering blocklist update", "lists", len(lists))
	}
	result, err := daemon.UpdateBlocklists(ctx, payload)
	if err != nil {
		slog.Warn("scheduler: blocklist update failed", "err", err)
	} else {
		slog.Info("scheduler: blocklist update completed",
			"updated_lists", len(result.Results),
			"cached_lists", len(result.CachedResults),
			"warnings", len(result.Warnings),
			"dns_domains", result.DNSDomains,
			"dns_records", result.DNSRecords,
			"ip_cidrs", result.IPCIDRs,
			"ip_cidrs_ipv4", result.IPCIDRsIPv4,
			"ip_cidrs_ipv6", result.IPCIDRsIPv6)
		// Save stats to database
		for listID, count := range result.Results {
			if err := blStore.db.UpdateBlocklistStats(listID, count); err != nil {
				slog.Warn("failed to save blocklist stats", "list", listID, "err", err)
			}
		}
	}
}

func bcryptHash(pw string) (string, error) {
	return auth.HashPassword(pw)
}
