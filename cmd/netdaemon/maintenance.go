// Maintenance operations and general system-settings application.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func (d *Dispatcher) runMaintenance(ctx context.Context, action string) (model.MaintenanceResult, error) {
	switch strings.TrimSpace(action) {
	case "dns-cache":
		out, err := exec.CommandContext(ctx, "unbound-control", "flush_zone", ".").CombinedOutput()
		if err != nil {
			return model.MaintenanceResult{}, fmt.Errorf("flush Unbound cache: %w — %s", err, strings.TrimSpace(string(out)))
		}
		return model.MaintenanceResult{Result: "Cache DNS limpo"}, nil
	case "nft-reload":
		return model.MaintenanceResult{}, errors.New("firewall rules must be reapplied from the persisted SECENTRAL policy")
	case "conntrack-flush":
		out, err := exec.CommandContext(ctx, "conntrack", "-F").CombinedOutput()
		if err != nil {
			return model.MaintenanceResult{}, fmt.Errorf("flush conntrack: %w — %s", err, strings.TrimSpace(string(out)))
		}
		return model.MaintenanceResult{Result: "Tabela conntrack limpa"}, nil
	case "restart-all":
		return model.MaintenanceResult{}, errors.New("restart-all must be coordinated by the Manager through specialized service controllers")
	default:
		return model.MaintenanceResult{}, fmt.Errorf("unknown action %q", action)
	}
}

func (d *Dispatcher) restartCoreServices() error {
	go func() {
		time.Sleep(900 * time.Millisecond)
		restartCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if err := d.sysd.RestartService(restartCtx, "secentral-manager"); err != nil {
			slog.Error("restart Manager failed", "err", err)
		}
		// Restart this daemon last. The IPC response has already been encoded by
		// the time systemd terminates the process.
		if err := d.sysd.RestartService(context.Background(), "secentral-netdaemon"); err != nil {
			slog.Error("restart Net-Daemon failed", "err", err)
		}
	}()
	return nil
}

func (d *Dispatcher) applyGeneralSystemSettings(
	ctx context.Context,
	settings model.GeneralSystemSettings,
) (model.GeneralSystemSettingsResult, error) {
	settings.Hostname = strings.TrimSpace(settings.Hostname)
	settings.Timezone = strings.TrimSpace(settings.Timezone)
	if err := validateSystemHostname(settings.Hostname); err != nil {
		return model.GeneralSystemSettingsResult{}, err
	}
	if err := validateTimezone(settings.Timezone); err != nil {
		return model.GeneralSystemSettingsResult{}, err
	}
	if settings.Mode != model.ModeHost && settings.Mode != model.ModeGateway {
		return model.GeneralSystemSettingsResult{}, fmt.Errorf("invalid operating mode %q", settings.Mode)
	}
	if settings.Mode.IsHost() {
		if err := validateInterfaceName(settings.HostInterface); err != nil {
			return model.GeneralSystemSettingsResult{}, fmt.Errorf("host interface: %w", err)
		}
	} else {
		if err := validateInterfaceName(settings.WANInterface); err != nil {
			return model.GeneralSystemSettingsResult{}, fmt.Errorf("WAN interface: %w", err)
		}
		if err := validateInterfaceName(settings.LANInterface); err != nil {
			return model.GeneralSystemSettingsResult{}, fmt.Errorf("LAN interface: %w", err)
		}
		if settings.WANInterface == settings.LANInterface {
			return model.GeneralSystemSettingsResult{}, errors.New("WAN and LAN interfaces must be different")
		}
	}
	interfaces := []string{settings.HostInterface}
	if settings.Mode.IsGateway() {
		interfaces = []string{settings.WANInterface, settings.LANInterface}
	}
	for _, interfaceName := range interfaces {
		if _, err := net.InterfaceByName(interfaceName); err != nil {
			return model.GeneralSystemSettingsResult{}, fmt.Errorf("interface %q is not present in the running system", interfaceName)
		}
	}

	result := model.GeneralSystemSettingsResult{Applied: []string{}}
	oldHostname, _ := os.Hostname()
	oldTimezone := currentSystemTimezone()
	oldEnv, envReadErr := os.ReadFile(d.cfg.DaemonEnvPath)
	if envReadErr != nil {
		return result, fmt.Errorf("read daemon environment: %w", envReadErr)
	}
	oldEnvInfo, err := os.Stat(d.cfg.DaemonEnvPath)
	if err != nil {
		return result, fmt.Errorf("stat daemon environment: %w", err)
	}
	oldModeSysctl, err := captureFileSnapshot(d.cfg.ModeSysctlPath)
	if err != nil {
		return result, fmt.Errorf("read mode sysctl configuration: %w", err)
	}
	dhcpStatus, _ := d.sysd.ServiceStatus(ctx, "secentral-dhcp")
	dhcpWasActive := dhcpStatus == "active"
	dhcpWasEnabled, enabledErr := d.sysd.ServiceEnabled(ctx, "secentral-dhcp")
	if enabledErr != nil {
		// An active service is necessarily relevant to rollback even when the
		// enablement query is unavailable in a constrained test environment.
		dhcpWasEnabled = dhcpWasActive
		slog.Warn("could not inspect DHCP enablement before mode change", "err", enabledErr)
	}
	hostnameChanged := false
	timezoneChanged := false
	modeSysctlChanged := false
	forwardingApplied := false
	dhcpStopped := false
	dhcpDisabled := false
	rollback := func(cause error) (model.GeneralSystemSettingsResult, error) {
		if hostnameChanged && oldHostname != "" {
			_, _ = exec.CommandContext(context.Background(), "hostnamectl", "set-hostname", oldHostname).CombinedOutput()
		}
		if timezoneChanged && oldTimezone != "" {
			_, _ = exec.CommandContext(context.Background(), "timedatectl", "set-timezone", oldTimezone).CombinedOutput()
		}
		if restoreErr := writeFileAtomic(d.cfg.DaemonEnvPath, oldEnv, oldEnvInfo.Mode().Perm()); restoreErr != nil {
			return result, fmt.Errorf("%w; environment rollback failed: %v", cause, restoreErr)
		}
		if modeSysctlChanged {
			if restoreErr := restoreFileSnapshot(d.cfg.ModeSysctlPath, oldModeSysctl); restoreErr != nil {
				return result, fmt.Errorf("%w; sysctl rollback failed: %v", cause, restoreErr)
			}
		}
		if forwardingApplied {
			if restoreErr := d.fw.SetIPForward(d.cfg.Mode.IsGateway()); restoreErr != nil {
				return result, fmt.Errorf("%w; runtime forwarding rollback failed: %v", cause, restoreErr)
			}
		}
		if d.cfg.Mode.IsGateway() {
			if dhcpDisabled && dhcpWasEnabled {
				if restoreErr := d.sysd.EnableService(context.Background(), "secentral-dhcp"); restoreErr != nil {
					return result, fmt.Errorf("%w; DHCP enablement rollback failed: %v", cause, restoreErr)
				}
			}
			if dhcpStopped && dhcpWasActive {
				if restoreErr := d.sysd.StartService(context.Background(), "secentral-dhcp"); restoreErr != nil {
					return result, fmt.Errorf("%w; DHCP runtime rollback failed: %v", cause, restoreErr)
				}
			}
		}
		return result, cause
	}

	if oldHostname != settings.Hostname {
		out, err := exec.CommandContext(ctx, "hostnamectl", "set-hostname", settings.Hostname).CombinedOutput()
		if err != nil {
			return result, fmt.Errorf("set hostname: %w — %s", err, strings.TrimSpace(string(out)))
		}
		hostnameChanged = true
		result.Applied = append(result.Applied, "hostname")
	}
	if settings.Timezone != "" && oldTimezone != settings.Timezone {
		out, err := exec.CommandContext(ctx, "timedatectl", "set-timezone", settings.Timezone).CombinedOutput()
		if err != nil {
			return rollback(fmt.Errorf("set timezone: %w — %s", err, strings.TrimSpace(string(out))))
		}
		timezoneChanged = true
		result.Applied = append(result.Applied, "timezone")
	}

	expectedModeSysctl := renderModeSysctl(settings.Mode)
	if !oldModeSysctl.Exists || !bytes.Equal(oldModeSysctl.Data, expectedModeSysctl) {
		if err := writeFileAtomic(d.cfg.ModeSysctlPath, expectedModeSysctl, 0644); err != nil {
			return rollback(fmt.Errorf("persist operating-mode sysctls: %w", err))
		}
		modeSysctlChanged = true
		result.Applied = append(result.Applied, "forwarding-policy")
	}
	// Mark before the call because SetIPForward updates IPv4 and IPv6 in
	// sequence; a failure on the second write still requires restoring both.
	forwardingApplied = true
	if err := d.fw.SetIPForward(settings.Mode.IsGateway()); err != nil {
		return rollback(fmt.Errorf("apply runtime IP forwarding: %w", err))
	}

	// Host mode must never leave a DHCP server running on an interface. This
	// also repairs installations created by older releases where changing from
	// Gateway to Host disabled forwarding but left secentral-dhcp active.
	if settings.Mode.IsHost() {
		if dhcpWasActive {
			if err := d.sysd.StopService(ctx, "secentral-dhcp"); err != nil {
				return rollback(fmt.Errorf("stop DHCP while entering Host mode: %w", err))
			}
			dhcpStopped = true
		}
		if dhcpWasEnabled {
			if err := d.sysd.DisableService(ctx, "secentral-dhcp"); err != nil {
				return rollback(fmt.Errorf("disable DHCP while entering Host mode: %w", err))
			}
			dhcpDisabled = true
		}
		if dhcpWasActive || dhcpWasEnabled {
			result.Applied = append(result.Applied, "dhcp-disabled")
		}
	}

	envUpdates := map[string]string{"SECENTRAL_MODE": string(settings.Mode)}
	if settings.Mode.IsHost() {
		envUpdates["SECENTRAL_IFACE"] = settings.HostInterface
		envUpdates["SECENTRAL_WAN_IFACE"] = ""
		envUpdates["SECENTRAL_LAN_IFACE"] = ""
	} else {
		envUpdates["SECENTRAL_IFACE"] = ""
		envUpdates["SECENTRAL_WAN_IFACE"] = settings.WANInterface
		envUpdates["SECENTRAL_LAN_IFACE"] = settings.LANInterface
	}
	modeChanged := settings.Mode != d.cfg.Mode ||
		(settings.Mode.IsHost() && settings.HostInterface != d.cfg.Iface) ||
		(settings.Mode.IsGateway() && (settings.WANInterface != d.cfg.WANIface || settings.LANInterface != d.cfg.LANIface))
	if modeChanged {
		if err := updateEnvironmentFile(d.cfg.DaemonEnvPath, envUpdates); err != nil {
			return rollback(fmt.Errorf("update daemon environment: %w", err))
		}
		result.Applied = append(result.Applied, "runtime-mode")
		result.ModeChanged = true
		result.RestartRequired = true
		go func() {
			time.Sleep(900 * time.Millisecond)
			if err := d.sysd.RestartService(context.Background(), "secentral-netdaemon"); err != nil {
				slog.Error("restart netdaemon after mode update", "err", err)
			}
		}()
	}
	return result, nil
}

type fileSnapshot struct {
	Data   []byte
	Mode   os.FileMode
	Exists bool
}

func captureFileSnapshot(path string) (fileSnapshot, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fileSnapshot{}, nil
	}
	if err != nil {
		return fileSnapshot{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return fileSnapshot{}, err
	}
	return fileSnapshot{Data: data, Mode: info.Mode().Perm(), Exists: true}, nil
}

func restoreFileSnapshot(path string, snapshot fileSnapshot) error {
	if !snapshot.Exists {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeFileAtomic(path, snapshot.Data, snapshot.Mode)
}

func renderModeSysctl(mode model.OperatingMode) []byte {
	forwarding := 0
	if mode.IsGateway() {
		forwarding = 1
	}
	return []byte(fmt.Sprintf(`# SECENTRAL — operating mode and network hardening
# Managed by secentral-netdaemon. Manual changes are overwritten.
net.ipv4.ip_forward = %d
# Gateway IPv6 forwarding remains disabled until the IPv6 dataplane is provisioned end-to-end.
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0

# Baseline hardening
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
`, forwarding))
}

func currentSystemTimezone() string {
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

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".restore-file-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func validateSystemHostname(value string) error {
	if value == "" || len(value) > 253 {
		return errors.New("hostname must contain between 1 and 253 characters")
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname %q", value)
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return fmt.Errorf("invalid hostname %q", value)
			}
		}
	}
	return nil
}

func validateTimezone(value string) error {
	if value == "" || strings.Contains(value, "..") || strings.HasPrefix(value, "/") || strings.ContainsRune(value, '\x00') {
		return errors.New("invalid timezone")
	}
	path := filepath.Join("/usr/share/zoneinfo", value)
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return fmt.Errorf("timezone %q is not installed", value)
	}
	return nil
}

func validateInterfaceName(value string) error {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 15 {
		return errors.New("interface name is required and must be at most 15 characters")
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == ':') {
			return fmt.Errorf("invalid interface name %q", value)
		}
	}
	return nil
}

func updateEnvironmentFile(path string, updates map[string]string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	seen := make(map[string]bool, len(updates))
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, _, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		value, exists := updates[key]
		if !exists {
			continue
		}
		seen[key] = true
		if value == "" {
			lines[index] = ""
		} else {
			lines[index] = key + "=" + value
		}
	}
	for key, value := range updates {
		if !seen[key] && value != "" {
			lines = append(lines, key+"="+value)
		}
	}
	filtered := lines[:0]
	for _, line := range lines {
		if line != "" {
			filtered = append(filtered, line)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".daemon.env-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(strings.Join(filtered, "\n") + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = tmp.Chown(int(stat.Uid), int(stat.Gid))
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
