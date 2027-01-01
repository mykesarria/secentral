// Package systemd provides a minimal client for managing systemd services
// from the Net-Daemon without shell execution.
//
// In production this should use the D-Bus API directly via
// github.com/godbus/dbus/v5 to call org.freedesktop.systemd1.Manager.
// The implementation below uses systemctl via exec.Command as a
// pragmatic starting point — the key point is that only the Net-Daemon
// (with CAP_NET_ADMIN) ever calls this, and the service names are
// hardcoded/validated, never interpolated from user input.
//
// TODO: Replace exec.Command with D-Bus for full security compliance.
package systemd

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// allowedServices is the explicit allowlist of services this daemon may manage.
// User input NEVER reaches exec.Command — only these constants do.
var allowedServices = map[string]bool{
	"nftables":               true,
	"suricata":               true,
	"tetragon":               true,
	"unbound":                true,
	"isc-dhcp-server":        true,
	"systemd-resolved":       true,
	"NetworkManager":         true,
	"secentral-dhcp":         true,
	"secentral-manager":      true,
	"secentral-netdaemon":    true,
	"dnscrypt-proxy":         true,
	"dnscrypt-proxy.socket":  true,
	"wg-quick@secentral-wg0": true,
}

// Client manages systemd services.
type Client struct{}

func NewClient() *Client { return &Client{} }

// DaemonReload makes newly written, fixed-path unit drop-ins visible to
// systemd. No service or user-controlled argument is involved.
func (c *Client) DaemonReload(ctx context.Context) error {
	slog.Info("systemd: reloading unit definitions")
	cmd := exec.CommandContext(ctx, "systemctl", "daemon-reload")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w — %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ServiceInfo is a bounded snapshot of the properties used by the Settings UI.
// The query is performed by the privileged daemon so the Manager does not need
// access to the system bus.
type ServiceInfo struct {
	Status        string
	Type          string
	SubState      string
	PID           int
	Memory        int64
	CPUUsageNSec  int64
	UptimeSeconds int64
}

// InspectService reads a fixed set of systemd properties for an allowlisted
// service. Property names and the service unit are not user controlled.
func (c *Client) InspectService(ctx context.Context, name string) (ServiceInfo, error) {
	if err := validateService(name); err != nil {
		return ServiceInfo{}, err
	}
	cmd := exec.CommandContext(ctx, "systemctl", "show", name+".service",
		"--property=Type,ActiveState,SubState,MainPID,ExecMainPID,MemoryCurrent,CPUUsageNSec,ActiveEnterTimestampMonotonic",
		"--no-pager")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ServiceInfo{}, fmt.Errorf("systemctl show %s: %w — %s", name, err, strings.TrimSpace(string(out)))
	}
	var uptimeSeconds float64
	if data, readErr := os.ReadFile("/proc/uptime"); readErr == nil {
		_, _ = fmt.Sscanf(string(data), "%f", &uptimeSeconds)
	}
	return parseServiceInfo(string(out), uptimeSeconds), nil
}

func parseServiceInfo(output string, hostUptimeSeconds float64) ServiceInfo {
	info := ServiceInfo{Status: "unknown"}
	mainPID := 0
	execMainPID := 0
	var enteredUsec int64
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "Type":
			info.Type = value
		case "ActiveState":
			if value != "" {
				info.Status = value
			}
		case "SubState":
			info.SubState = value
		case "MainPID":
			mainPID, _ = strconv.Atoi(value)
		case "ExecMainPID":
			execMainPID, _ = strconv.Atoi(value)
		case "MemoryCurrent":
			if parsed, parseErr := strconv.ParseUint(value, 10, 64); parseErr == nil && parsed <= math.MaxInt64 {
				info.Memory = int64(parsed)
			}
		case "CPUUsageNSec":
			if parsed, parseErr := strconv.ParseUint(value, 10, 64); parseErr == nil && parsed <= math.MaxInt64 {
				info.CPUUsageNSec = int64(parsed)
			}
		case "ActiveEnterTimestampMonotonic":
			enteredUsec, _ = strconv.ParseInt(value, 10, 64)
		}
	}
	if mainPID > 0 {
		info.PID = mainPID
	} else if execMainPID > 0 {
		// oneshot units have no resident MainPID after successful completion, but
		// ExecMainPID preserves the process that applied the persistent state.
		info.PID = execMainPID
	}
	if enteredUsec > 0 && hostUptimeSeconds > 0 {
		nowUsec := int64(hostUptimeSeconds * 1_000_000)
		if nowUsec > enteredUsec {
			info.UptimeSeconds = (nowUsec - enteredUsec) / 1_000_000
		}
	}
	return info
}

// StartService starts a systemd service.
func (c *Client) StartService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	slog.Info("systemd: starting service", "service", name)
	return runSystemctl(ctx, "start", name)
}

// MaskService masks a service or socket, completely preventing activation.
func (c *Client) MaskService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	slog.Info("systemd: masking service", "service", name)
	return runSystemctl(ctx, "mask", name)
}

// UnmaskService removes the mask from a service, allowing it to be started.
// Must be called before EnableService on services installed in masked state.
func (c *Client) UnmaskService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	slog.Info("systemd: unmasking service", "service", name)
	return runSystemctl(ctx, "unmask", name)
}

// EnableService enables a service to start on boot.
func (c *Client) EnableService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	slog.Info("systemd: enabling service", "service", name)
	if name == "suricata" || name == "unbound" {
		return c.setNativeServiceEnabled(ctx, name, true)
	}
	// --now is intentionally omitted; we prefer explicit StartService
	return runSystemctl(ctx, "enable", name)
}

func (c *Client) DisableService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	slog.Info("systemd: disabling service", "service", name)
	if name == "suricata" || name == "unbound" {
		return c.setNativeServiceEnabled(ctx, name, false)
	}
	return runSystemctl(ctx, "disable", name)
}

func (c *Client) setNativeServiceEnabled(ctx context.Context, name string, enabled bool) error {
	unit := name + ".service"
	cmd := exec.CommandContext(ctx, "systemctl", "show", unit,
		"--property=FragmentPath", "--value", "--no-pager")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl show fragment %s: %w — %s", name, err, strings.TrimSpace(string(out)))
	}
	fragment := filepath.Clean(strings.TrimSpace(string(out)))
	if !filepath.IsAbs(fragment) || filepath.Base(fragment) != unit || !isAllowedUnitFragment(fragment) {
		return fmt.Errorf("unsafe or unavailable native unit fragment for %s: %q", name, fragment)
	}
	wantsDir := "/etc/systemd/system/multi-user.target.wants"
	if err := setUnitSymlink(wantsDir, fragment, unit, enabled); err != nil {
		return fmt.Errorf("set native enablement for %s: %w", name, err)
	}
	return c.DaemonReload(ctx)
}

func isAllowedUnitFragment(path string) bool {
	for _, root := range []string{
		"/usr/lib/systemd/system",
		"/lib/systemd/system",
		"/etc/systemd/system",
	} {
		root = filepath.Clean(root)
		if path == root || strings.HasPrefix(path, root+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func setUnitSymlink(wantsDir, fragment, unit string, enabled bool) error {
	if filepath.Base(unit) != unit || unit == "." || unit == "" {
		return fmt.Errorf("invalid unit name %q", unit)
	}
	linkPath := filepath.Join(wantsDir, unit)
	if !enabled {
		info, err := os.Lstat(linkPath)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("refusing to remove non-symlink %s", linkPath)
		}
		return os.Remove(linkPath)
	}

	if err := os.MkdirAll(wantsDir, 0755); err != nil {
		return err
	}
	if info, err := os.Lstat(linkPath); err == nil {
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("refusing to replace non-symlink %s", linkPath)
		}
		target, readErr := os.Readlink(linkPath)
		if readErr != nil {
			return readErr
		}
		if filepath.Clean(target) == filepath.Clean(fragment) {
			return nil
		}
		if err := os.Remove(linkPath); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Symlink(fragment, linkPath)
}

// ResetFailedService clears a stale failed state without starting the unit.
// systemd garbage-collects inactive units from memory; reset-failed on one of
// those valid, installed units returns "Unit ... not loaded". Treat reset as a
// state transition, not as a mandatory precondition for StartService: only a
// unit that is currently failed needs it. A genuinely missing unit is still
// rejected by the subsequent start operation with systemd's real diagnostic.
func (c *Client) ResetFailedService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	status, err := c.ServiceStatus(ctx, name)
	if err != nil {
		return fmt.Errorf("read %s state before reset-failed: %w", name, err)
	}
	if !serviceStateNeedsFailedReset(status) {
		slog.Debug("systemd: failed-state reset not required", "service", name, "state", status)
		return nil
	}
	slog.Info("systemd: resetting failed state", "service", name)
	return runSystemctl(ctx, "reset-failed", name)
}

func serviceStateNeedsFailedReset(status string) bool {
	return strings.EqualFold(strings.TrimSpace(status), "failed")
}

// StopService stops a systemd service.
func (c *Client) StopService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	slog.Info("systemd: stopping service", "service", name)
	return runSystemctl(ctx, "stop", name)
}

// ReloadService sends SIGHUP to a service (reload config without restart).
func (c *Client) ReloadService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	slog.Info("systemd: reloading service", "service", name)
	return runSystemctl(ctx, "reload-or-restart", name)
}

// RestartService restarts an allowlisted service. This is used for resolver
// integration because resolved.conf changes are not guaranteed to take effect
// through a reload on all supported Debian/Ubuntu releases.
func (c *Client) RestartService(ctx context.Context, name string) error {
	if err := validateService(name); err != nil {
		return err
	}
	slog.Info("systemd: restarting service", "service", name)
	return runSystemctl(ctx, "restart", name)
}

// ServiceStatus returns "active", "inactive", "failed", or "unknown".
func (c *Client) ServiceStatus(ctx context.Context, name string) (string, error) {
	if err := validateService(name); err != nil {
		return "unknown", err
	}
	// systemctl is-active returns exit 0 if active, non-zero otherwise
	cmd := exec.CommandContext(ctx, "systemctl", "is-active", name+".service")
	out, err := cmd.Output()
	status := strings.TrimSpace(string(out))
	if status == "" {
		status = "unknown"
	}
	// err is non-nil when the service is inactive — that's not an error for us
	_ = err
	return status, nil
}

// ServiceEnabled reports whether an allowlisted unit is configured to start at
// boot. systemctl returns a non-zero exit status for disabled units, so the
// textual state is the source of truth rather than the command exit code.
func (c *Client) ServiceEnabled(ctx context.Context, name string) (bool, error) {
	if err := validateService(name); err != nil {
		return false, err
	}
	cmd := exec.CommandContext(ctx, "systemctl", "is-enabled", name+".service")
	out, err := cmd.CombinedOutput()
	state := strings.TrimSpace(string(out))
	switch state {
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "alias":
		return true, nil
	case "disabled", "masked", "masked-runtime", "static", "indirect", "generated", "transient":
		return false, nil
	case "":
		if err != nil {
			return false, fmt.Errorf("systemctl is-enabled %s: %w", name, err)
		}
	}
	if err != nil {
		return false, fmt.Errorf("systemctl is-enabled %s: %w — %s", name, err, state)
	}
	return false, fmt.Errorf("unexpected enablement state %q for %s", state, name)
}

// ── Internal ──────────────────────────────────────────────────

// validateService ensures only allowlisted service names reach exec.Command.
// This prevents command injection even if somehow bad data enters the daemon.
func validateService(name string) error {
	if !allowedServices[name] {
		return fmt.Errorf("service %q is not in the allowed list", name)
	}
	return nil
}

// runSystemctl executes systemctl with fixed arguments.
// The service name is validated against the allowlist before this is called.
// No user-controlled data ever reaches this function.
func runSystemctl(ctx context.Context, action, service string) error {
	// Note: in production replace this with D-Bus via:
	// conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1").
	//   Call("org.freedesktop.systemd1.Manager.StartUnit", 0, service+".service", "replace")
	cmd := exec.CommandContext(ctx,
		"systemctl", action, service+".service",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w — %s", action, service, err, strings.TrimSpace(string(out)))
	}
	return nil
}
