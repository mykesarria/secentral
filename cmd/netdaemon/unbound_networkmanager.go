package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)


const networkManagerResolverMode = "networkmanager"

type networkManagerDNSState struct {
	Interface         string `json:"interface"`
	ConnectionUUID    string `json:"connection_uuid"`
	IPv4DNS           string `json:"ipv4_dns"`
	IPv4IgnoreAutoDNS string `json:"ipv4_ignore_auto_dns"`
}

func networkManagerStatePath(stateDir string) string {
	return filepath.Join(stateDir, "networkmanager-dns.json")
}

func runNmcli(ctx context.Context, args ...string) (string, error) {
	path, err := exec.LookPath("nmcli")
	if err != nil {
		return "", err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	output, err := exec.CommandContext(cmdCtx, path, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nmcli %s: %w — %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return strings.TrimSpace(string(output)), nil
}

func networkManagerRunning(ctx context.Context) (bool, error) {
	if !systemdUnitLoaded(ctx, "NetworkManager.service") {
		return false, nil
	}
	statusCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output, _ := exec.CommandContext(statusCtx, "systemctl", "is-active", "NetworkManager.service").CombinedOutput()
	if strings.TrimSpace(string(output)) != "active" {
		return false, nil
	}
	if _, err := exec.LookPath("nmcli"); err != nil {
		return false, fmt.Errorf("NetworkManager is active but nmcli is unavailable: %w", err)
	}
	return true, nil
}

func activeNetworkManagerConnectionForInterface(ctx context.Context, iface string) (string, bool, error) {
	running, err := networkManagerRunning(ctx)
	if err != nil || !running {
		return "", false, err
	}
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return "", false, errors.New("cannot configure NetworkManager DNS: primary resolver interface is empty")
	}
	uuid, err := runNmcli(ctx, "--escape", "no", "-g", "GENERAL.CON-UUID", "device", "show", iface)
	if err != nil {
		return "", false, err
	}
	uuid = strings.TrimSpace(uuid)
	if uuid == "" || uuid == "--" {
		return "", false, nil
	}
	return uuid, true, nil
}

func activeNetworkManagerConnection(ctx context.Context, d *Dispatcher) (string, bool, error) {
	return activeNetworkManagerConnectionForInterface(ctx, resolverInterface(d))
}

func networkManagerConnectionProperty(ctx context.Context, uuid, property string) (string, error) {
	value, err := runNmcli(ctx, "--escape", "no", "-g", property, "connection", "show", "uuid", uuid)
	if err != nil {
		return "", err
	}
	if value == "--" {
		value = ""
	}
	return strings.TrimSpace(value), nil
}

func snapshotNetworkManagerDNS(ctx context.Context, d *Dispatcher, uuid string) (networkManagerDNSState, error) {
	state := networkManagerDNSState{Interface: resolverInterface(d), ConnectionUUID: uuid}
	properties := []struct {
		name string
		dest *string
	}{
		{"ipv4.dns", &state.IPv4DNS},
		{"ipv4.ignore-auto-dns", &state.IPv4IgnoreAutoDNS},
	}
	for _, property := range properties {
		value, err := networkManagerConnectionProperty(ctx, uuid, property.name)
		if err != nil {
			return networkManagerDNSState{}, err
		}
		*property.dest = value
	}
	return state, nil
}

func writeNetworkManagerDNSState(stateDir string, state networkManagerDNSState) error {
	if err := ensurePrivilegedStateDir(stateDir); err != nil {
		return err
	}
	payload, err := json.Marshal(state)
	if err != nil {
		return err
	}
	path := networkManagerStatePath(stateDir)
	tmp, err := os.CreateTemp(stateDir, ".networkmanager-dns-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Chmod(path, 0600)
}

func loadNetworkManagerDNSState(stateDir string) (networkManagerDNSState, error) {
	data, err := os.ReadFile(networkManagerStatePath(stateDir))
	if err != nil {
		return networkManagerDNSState{}, err
	}
	var state networkManagerDNSState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return networkManagerDNSState{}, fmt.Errorf("decode NetworkManager resolver state: %w", err)
	}
	if strings.TrimSpace(state.Interface) == "" || strings.TrimSpace(state.ConnectionUUID) == "" {
		return networkManagerDNSState{}, errors.New("NetworkManager resolver state is incomplete")
	}
	return state, nil
}

func applyNetworkManagerLocalDNS(ctx context.Context, state networkManagerDNSState) error {
	// Change only IPv4 here. If IPv6 is active, the installer configures Unbound
	// on ::1 as well, but preserving the pre-existing IPv6 profile avoids
	// disabling DNS on systems whose IPv6 topology changes after installation.
	if _, err := runNmcli(ctx,
		"connection", "modify", "uuid", state.ConnectionUUID,
		"ipv4.dns", "127.0.0.1",
		"ipv4.ignore-auto-dns", "yes",
	); err != nil {
		return err
	}
	_, err := runNmcli(ctx, "device", "reapply", state.Interface)
	return err
}

func restoreNetworkManagerDNSState(ctx context.Context, stateDir string, removeState bool) error {
	state, err := loadNetworkManagerDNSState(stateDir)
	if err != nil {
		return err
	}
	if _, err := runNmcli(ctx,
		"connection", "modify", "uuid", state.ConnectionUUID,
		"ipv4.dns", state.IPv4DNS,
		"ipv4.ignore-auto-dns", state.IPv4IgnoreAutoDNS,
	); err != nil {
		return err
	}
	currentUUID, managed, currentErr := activeNetworkManagerConnectionForInterface(ctx, state.Interface)
	if currentErr == nil && managed && currentUUID == state.ConnectionUUID {
		if _, err := runNmcli(ctx, "device", "reapply", state.Interface); err != nil {
			return err
		}
	}
	if removeState {
		return os.Remove(networkManagerStatePath(stateDir))
	}
	return nil
}

// networkManagerStaticResolverMode is the marker written when SECentral takes
// full resolv.conf ownership on a NetworkManager host by installing dns=none.
// Unlike the legacy "networkmanager" mode (which modified a specific connection
// profile), this mode is immune to network switches and DHCP renewals because
// NM is told to leave /etc/resolv.conf entirely alone.
const networkManagerStaticResolverMode = "networkmanager-static"

func takeoverNetworkManagerDNS(ctx context.Context, d *Dispatcher, uuid string) error {
	// ── Comprehensive approach: dns=none + static resolv.conf ─────────────
	// Install a NetworkManager conf.d drop-in that tells NM to stop managing
	// /etc/resolv.conf (dns=none). This is the most reliable fix for Ubuntu,
	// Debian, and Linux Mint: it survives network switches, DHCP renewals,
	// interface reconnects, and reboots regardless of which connection profile
	// NM activates. The previous per-profile approach only modified a specific
	// UUID and broke the moment a different network connection became active.
	if confErr := installNMGlobalDNSNone(); confErr != nil {
		slog.Warn("could not install NetworkManager dns=none conf — falling back to profile-based approach",
			"err", confErr)
		return takeoverNetworkManagerDNSLegacy(ctx, d, uuid)
	}

	// Reload NM to pick up dns=none (SIGHUP — no interface disconnection).
	if reloadErr := d.sysd.ReloadService(ctx, "NetworkManager"); reloadErr != nil {
		// Non-fatal: NM may not support reload, or the unit may not be running.
		// dns=none will take effect on the next NM restart anyway.
		slog.Warn("could not reload NetworkManager after dns=none install",
			"err", reloadErr)
	}

	// Take ownership of /etc/resolv.conf directly. useStaticLocalResolver
	// backs up the current file and atomically replaces it.
	if err := useStaticLocalResolver(d.cfg.PrivilegedStateDir); err != nil {
		// Roll back conf.d install so NM resumes normal DNS management.
		removeNMGlobalDNSNone()
		_ = d.sysd.ReloadService(ctx, "NetworkManager")
		return fmt.Errorf("write static resolv.conf for NM host: %w", err)
	}

	// Install the NM dispatcher hook. This adds belt-and-suspenders coverage:
	// - On systemd-resolved hosts: clears per-link DNS pushed by NM so the
	//   global resolved.conf.d routing domain always reaches Unbound.
	// - On static hosts: re-writes resolv.conf if any DHCP client hook
	//   replaced it between polling cycles.
	if hookErr := installNMDispatcherHook(); hookErr != nil {
		slog.Warn("could not install NM dispatcher hook", "err", hookErr)
	}

	_, marker := resolverStatePaths(d.cfg.PrivilegedStateDir)
	if err := os.WriteFile(marker, []byte(networkManagerStaticResolverMode+"\n"), 0600); err != nil {
		return err
	}
	return nil
}

// takeoverNetworkManagerDNSLegacy is the original per-profile approach kept as
// a fallback for environments where the conf.d directory is unavailable (e.g.
// heavily restricted containers or read-only /etc mounts).
func takeoverNetworkManagerDNSLegacy(ctx context.Context, d *Dispatcher, uuid string) error {
	state, err := loadNetworkManagerDNSState(d.cfg.PrivilegedStateDir)
	if err == nil && state.ConnectionUUID != uuid {
		if restoreErr := restoreNetworkManagerDNSState(ctx, d.cfg.PrivilegedStateDir, true); restoreErr != nil {
			return fmt.Errorf("restore previous NetworkManager DNS profile: %w", restoreErr)
		}
		err = os.ErrNotExist
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		state, err = snapshotNetworkManagerDNS(ctx, d, uuid)
		if err != nil {
			return err
		}
		if err := writeNetworkManagerDNSState(d.cfg.PrivilegedStateDir, state); err != nil {
			return err
		}
	}
	if state.Interface == "" {
		state.Interface = resolverInterface(d)
	}
	_, marker := resolverStatePaths(d.cfg.PrivilegedStateDir)
	if err := os.WriteFile(marker, []byte(networkManagerResolverMode+"\n"), 0600); err != nil {
		return err
	}
	if err := applyNetworkManagerLocalDNS(ctx, state); err != nil {
		return err
	}
	backup, _ := resolverStatePaths(d.cfg.PrivilegedStateDir)
	_ = os.Remove(backup)
	return nil
}


func networkManagerProfileUsesLocalUnbound(ctx context.Context, d *Dispatcher) (bool, string) {
	uuid, managed, err := activeNetworkManagerConnection(ctx, d)
	if err != nil || !managed {
		if err != nil {
			return false, err.Error()
		}
		return false, "NetworkManager does not manage the resolver interface"
	}
	dns, err := networkManagerConnectionProperty(ctx, uuid, "ipv4.dns")
	if err != nil {
		return false, err.Error()
	}
	ignore, err := networkManagerConnectionProperty(ctx, uuid, "ipv4.ignore-auto-dns")
	if err != nil {
		return false, err.Error()
	}
	local := false
	for _, value := range strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(dns)) {
		if strings.TrimSpace(value) == "127.0.0.1" {
			local = true
			break
		}
	}
	ignoreAuto := strings.EqualFold(ignore, "yes") || strings.EqualFold(ignore, "true") || ignore == "1"
	return local && ignoreAuto, fmt.Sprintf("NetworkManager profile %s: ipv4.dns=%s ignore-auto-dns=%s", uuid, dns, ignore)
}
