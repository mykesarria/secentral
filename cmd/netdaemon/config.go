// Configuration loading and validation for the privileged Net-Daemon.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	vnl "github.com/vishvananda/netlink"

	"github.com/secentral/secentral/internal/blocklist"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/suricata"
)

// ── Config ────────────────────────────────────────────────────

type Config struct {
	SocketPath             string // default: /run/secentral/fw-daemon.sock
	SocketGID              int    // GID of the "secentral" group
	ManagerUID             int    // UID allowed to issue privileged IPC requests
	DaemonEnvPath          string
	ModeSysctlPath         string
	PrivilegedStateDir     string
	DBPath                 string
	Mode                   model.OperatingMode
	Iface                  string // host mode: primary network interface
	WANIface               string // gateway mode: WAN interface
	LANIface               string // gateway mode: LAN interface
	DHCPConfigPath         string
	DHCPLeasePath          string
	SuricataPaths          suricata.Paths
	RecoveryNftablesPath   string
	RecoverySSHPorts       string
	RecoveryLANDHCPEnabled bool
	ManagerPort            int
}

const blocklistCanaryStateVersion = 1

type blocklistCanaryState struct {
	Version         int    `json:"version"`
	DomainCount     int    `json:"domain_count"`
	PolicySignature string `json:"policy_signature"`
}

func blocklistPolicySignature(
	lists []blocklist.ListDef,
	manualWhitelist map[string]struct{},
	manualBlacklist map[string]struct{},
) string {
	entries := make([]string, 0, len(lists)+len(manualWhitelist)+len(manualBlacklist))
	for _, list := range lists {
		if list.Category == "ip" {
			continue
		}
		entries = append(entries, strings.Join([]string{
			"list", list.ID, list.URL, list.Category, list.Format.String(),
		}, "\x00"))
	}
	for domain := range manualWhitelist {
		entries = append(entries, "white\x00"+domain)
	}
	for domain := range manualBlacklist {
		entries = append(entries, "black\x00"+domain)
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return fmt.Sprintf("%x", sum)
}

func readBlocklistCanaryState(path string) (blocklistCanaryState, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return blocklistCanaryState{}, false, nil
	}
	if err != nil {
		return blocklistCanaryState{}, false, err
	}

	var state blocklistCanaryState
	if err := json.Unmarshal(data, &state); err == nil {
		comparable := state.Version == blocklistCanaryStateVersion &&
			state.DomainCount >= 0 &&
			state.PolicySignature != ""
		return state, comparable, nil
	}

	// Migrate the count-only snapshot written by earlier releases. Without a
	// source signature it is unsafe to compare ratios, so the first successful
	// update recalibrates the canary using the current policy inputs.
	var legacyCount int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &legacyCount); err == nil {
		return blocklistCanaryState{DomainCount: legacyCount}, false, nil
	}
	return blocklistCanaryState{}, false, errors.New("invalid blocklist canary snapshot")
}

func writeBlocklistCanaryState(
	path string,
	domainCount int,
	policySignature string,
) error {
	state := blocklistCanaryState{
		Version:         blocklistCanaryStateVersion,
		DomainCount:     domainCount,
		PolicySignature: policySignature,
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}

func blocklistCanaryCountError(
	previous blocklistCanaryState,
	comparable bool,
	currentCount int,
	currentSignature string,
	intentionalFeedClear bool,
) error {
	if previous.DomainCount <= 10000 || intentionalFeedClear || !comparable ||
		previous.PolicySignature != currentSignature {
		return nil
	}
	if currentCount < previous.DomainCount/2 {
		return fmt.Errorf(
			"Canary Check Failed: suspicious drop from %d to %d domains (>-50%%) with the same sources",
			previous.DomainCount,
			currentCount,
		)
	}
	if currentCount > previous.DomainCount*3 {
		return fmt.Errorf(
			"Canary Check Failed: suspicious growth from %d to %d domains (>300%%) with the same sources",
			previous.DomainCount,
			currentCount,
		)
	}
	return nil
}

func loadConfig() Config {
	modeValue := getenv("SECENTRAL_MODE", "host")
	mode, err := model.ParseOperatingMode(modeValue)
	if err != nil {
		slog.Error("invalid SECENTRAL_MODE", "value", modeValue, "err", err)
		os.Exit(1)
	}
	cfg := Config{
		SocketPath:             getenv("SECENTRAL_SOCKET", "/run/secentral/fw-daemon.sock"),
		DaemonEnvPath:          getenv("SECENTRAL_DAEMON_ENV", "/etc/secentral/daemon.env"),
		ModeSysctlPath:         getenv("SECENTRAL_MODE_SYSCTL", "/etc/sysctl.d/99-secentral.conf"),
		PrivilegedStateDir:     getenv("SECENTRAL_PRIVILEGED_STATE_DIR", "/var/lib/secentral-privileged"),
		DBPath:                 getenv("SECENTRAL_DB_PATH", "/var/lib/secentral/secentral.db"),
		Mode:                   mode,
		DHCPConfigPath:         getenv("SECENTRAL_DHCP_CONFIG", "/etc/secentral/dnsmasq-dhcp.conf"),
		DHCPLeasePath:          getenv("SECENTRAL_DHCP_LEASES", "/var/lib/secentral/dhcp/dnsmasq.leases"),
		RecoveryNftablesPath:   getenv("SECENTRAL_RECOVERY_NFTABLES", "/var/lib/secentral-privileged/nftables-recovery.conf"),
		RecoverySSHPorts:       getenv("SECENTRAL_RECOVERY_SSH_PORTS", "22"),
		RecoveryLANDHCPEnabled: configuredBoolEnv("SECENTRAL_RECOVERY_LAN_DHCP", false),
		SuricataPaths: suricata.Paths{
			ConfigFile:    getenv("SECENTRAL_SURICATA_CONFIG", "/etc/suricata/suricata-secentral.yaml"),
			RulesDir:      getenv("SECENTRAL_SURICATA_RULES", "/var/lib/suricata/rules"),
			LogDir:        getenv("SECENTRAL_SURICATA_LOG_DIR", "/var/log/secentral"),
			EVEFile:       getenv("SECENTRAL_SURICATA_EVE", "/var/log/secentral/suricata-eve.json"),
			Environment:   getenv("SECENTRAL_SURICATA_ENV", "/etc/secentral/suricata.env"),
			ServiceDropIn: getenv("SECENTRAL_SURICATA_DROPIN", "/etc/systemd/system/suricata.service.d/secentral.conf"),
		},
	}
	if mode.IsHost() {
		// Host mode: single interface — auto-detect if not set
		cfg.Iface = getenv("SECENTRAL_IFACE", "")
		if cfg.Iface == "" {
			cfg.Iface = detectDefaultIface()
		}
		slog.Info("host mode", "interface", cfg.Iface)
	} else {
		// Gateway mode: WAN + LAN
		cfg.WANIface = getenv("SECENTRAL_WAN_IFACE", "eth0")
		cfg.LANIface = getenv("SECENTRAL_LAN_IFACE", "eth1")
		slog.Info("gateway mode", "wan", cfg.WANIface, "lan", cfg.LANIface)
	}

	gidStr := getenv("SECENTRAL_SOCKET_GID", "0")
	if _, err := fmt.Sscan(gidStr, &cfg.SocketGID); err != nil || cfg.SocketGID < 0 {
		slog.Error("invalid SECENTRAL_SOCKET_GID", "value", gidStr)
		os.Exit(1)
	}
	managerPort, err := strconv.Atoi(getenv("SECENTRAL_MANAGER_PORT", "1699"))
	if err != nil || managerPort < 1 || managerPort > 65535 {
		slog.Error("invalid SECENTRAL_MANAGER_PORT", "value", getenv("SECENTRAL_MANAGER_PORT", "1699"))
		os.Exit(1)
	}
	cfg.ManagerPort = managerPort
	if _, err := normalizedRecoveryPorts(cfg.RecoverySSHPorts); err != nil {
		slog.Error("invalid SECENTRAL_RECOVERY_SSH_PORTS", "value", cfg.RecoverySSHPorts, "err", err)
		os.Exit(1)
	}

	managerUID, err := configuredManagerUID()
	if err != nil {
		slog.Error("invalid SECENTRAL_MANAGER_UID", "err", err)
		os.Exit(1)
	}
	cfg.ManagerUID = managerUID

	if err := cfg.Validate(); err != nil {
		slog.Error("invalid network configuration", "err", err)
		os.Exit(1)
	}
	return cfg
}

func (cfg Config) Validate() error {
	if cfg.Mode != model.ModeHost && cfg.Mode != model.ModeGateway {
		return fmt.Errorf("invalid operating mode %q", cfg.Mode)
	}
	if strings.TrimSpace(cfg.SocketPath) == "" {
		return errors.New("SECENTRAL_SOCKET cannot be empty")
	}
	if cfg.ManagerUID < 0 {
		return errors.New("SECENTRAL_MANAGER_UID must be a non-negative integer")
	}
	if strings.TrimSpace(cfg.ModeSysctlPath) == "" || !filepath.IsAbs(cfg.ModeSysctlPath) {
		return errors.New("SECENTRAL_MODE_SYSCTL must be an absolute path")
	}
	if strings.TrimSpace(cfg.PrivilegedStateDir) == "" || !filepath.IsAbs(cfg.PrivilegedStateDir) || filepath.Clean(cfg.PrivilegedStateDir) == "/" {
		return errors.New("SECENTRAL_PRIVILEGED_STATE_DIR must be a non-root absolute path")
	}
	if strings.TrimSpace(cfg.RecoveryNftablesPath) != "" && !filepath.IsAbs(cfg.RecoveryNftablesPath) {
		return errors.New("SECENTRAL_RECOVERY_NFTABLES must be an absolute path")
	}
	if cfg.ManagerPort != 0 && (cfg.ManagerPort < 1 || cfg.ManagerPort > 65535) {
		return errors.New("SECENTRAL_MANAGER_PORT must be between 1 and 65535")
	}
	if cfg.Mode.IsHost() {
		if strings.TrimSpace(cfg.Iface) == "" {
			return errors.New("host mode requires SECENTRAL_IFACE or a detectable default interface")
		}
		return nil
	}
	if strings.TrimSpace(cfg.WANIface) == "" || strings.TrimSpace(cfg.LANIface) == "" {
		return errors.New("gateway mode requires SECENTRAL_WAN_IFACE and SECENTRAL_LAN_IFACE")
	}
	if cfg.WANIface == cfg.LANIface {
		return errors.New("gateway WAN and LAN interfaces must be different")
	}
	return nil
}

func configuredManagerUID() (int, error) {
	if raw := strings.TrimSpace(os.Getenv("SECENTRAL_MANAGER_UID")); raw != "" {
		uid, err := strconv.Atoi(raw)
		if err != nil || uid < 0 {
			return -1, fmt.Errorf("value %q is not a valid UID", raw)
		}
		return uid, nil
	}
	account, err := user.Lookup("secentral")
	if err != nil {
		return -1, errors.New("SECENTRAL_MANAGER_UID is unset and user secentral could not be resolved")
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid < 0 {
		return -1, fmt.Errorf("parse secentral UID %q", account.Uid)
	}
	return uid, nil
}

func configuredBoolEnv(key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return fallback
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		slog.Error("invalid boolean environment value", "key", key, "value", raw)
		os.Exit(1)
		return fallback
	}
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getenvInt(key string, fallback, minimum, maximum int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < minimum || value > maximum {
		slog.Warn("ignoring invalid integer environment value", "key", key, "value", raw, "fallback", fallback)
		return fallback
	}
	return value
}

// detectDefaultIface finds the host's primary network interface
// by looking at the default route (same as `ip route show default`).
func detectDefaultIface() string {
	routes, err := vnl.RouteList(nil, vnl.FAMILY_V4)
	if err != nil {
		slog.Warn("could not list routes to detect default iface", "err", err)
		return "eth0" // safe fallback
	}
	for _, r := range routes {
		if r.Dst == nil { // default route (0.0.0.0/0)
			link, err := vnl.LinkByIndex(r.LinkIndex)
			if err == nil {
				name := link.Attrs().Name
				slog.Info("auto-detected default interface", "iface", name)
				return name
			}
		}
	}
	// Fallback: find first non-loopback interface that is UP
	links, err := vnl.LinkList()
	if err == nil {
		for _, l := range links {
			if l.Attrs().Name != "lo" && l.Attrs().Flags&net.FlagUp != 0 {
				slog.Info("fallback: using first UP interface", "iface", l.Attrs().Name)
				return l.Attrs().Name
			}
		}
	}
	return "eth0"
}

// ── IPC message types ─────────────────────────────────────────
