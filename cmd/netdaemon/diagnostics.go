// Bounded command execution, diagnostics, connectivity and database restore helpers.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/systemd"
)

const settingsCommandOutputLimit = 64 * 1024

type boundedCommandBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (w *boundedCommandBuffer) Write(data []byte) (int, error) {
	original := len(data)
	remaining := w.limit - w.buffer.Len()
	if remaining > 0 {
		if len(data) > remaining {
			data = data[:remaining]
		}
		_, _ = w.buffer.Write(data)
	}
	return original, nil
}

func (w *boundedCommandBuffer) String() string {
	text := w.buffer.String()
	if w.buffer.Len() >= w.limit {
		text += "\n[saída truncada pelo limite de segurança]"
	}
	return text
}

func (d *Dispatcher) managedServiceStatuses(ctx context.Context) ([]model.ManagedServiceStatus, error) {
	ids := []string{"nftables", "unbound", "suricata", "tetragon", "manager", "netdaemon", "dhcp"}
	statuses := make([]model.ManagedServiceStatus, 0, len(ids))
	for _, id := range ids {
		if id == "nftables" {
			status, err := d.fw.Status()
			info, inspectErr := d.sysd.InspectService(ctx, "nftables")
			if err != nil {
				statuses = append(statuses, model.ManagedServiceStatus{
					ID: id, Status: "unknown", UnitType: info.Type, SubState: info.SubState,
					PID: info.PID, Memory: info.Memory, CPUUsageNSec: info.CPUUsageNSec,
					UptimeSeconds: info.UptimeSeconds,
				})
			} else {
				if inspectErr != nil {
					info = systemd.ServiceInfo{}
				}
				statuses = append(statuses, model.ManagedServiceStatus{
					ID: id, Status: status, UnitType: info.Type, SubState: info.SubState,
					PID: info.PID, Memory: info.Memory, CPUUsageNSec: info.CPUUsageNSec,
					UptimeSeconds: info.UptimeSeconds,
				})
			}
			continue
		}
		service := settingsServiceNames[id]
		info, err := d.sysd.InspectService(ctx, service)
		if err != nil {
			statuses = append(statuses, model.ManagedServiceStatus{ID: id, Status: "unknown"})
			continue
		}
		statuses = append(statuses, model.ManagedServiceStatus{
			ID: id, Status: info.Status, UnitType: info.Type, SubState: info.SubState,
			PID: info.PID, Memory: info.Memory, CPUUsageNSec: info.CPUUsageNSec,
			UptimeSeconds: info.UptimeSeconds,
		})
	}
	return statuses, nil
}

func validateDiagnosticTarget(value string) (string, error) {
	value = strings.TrimSpace(strings.TrimSuffix(value, "."))
	if value == "" || len(value) > 253 {
		return "", errors.New("target must contain between 1 and 253 characters")
	}
	if net.ParseIP(value) != nil {
		return value, nil
	}
	if err := validateSystemHostname(value); err != nil {
		return "", errors.New("target must be a valid IP address or DNS name")
	}
	return strings.ToLower(value), nil
}

func commandLines(output string) []string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(output, "\x00", ""))
	if trimmed == "" {
		return []string{}
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) > 400 {
		lines = append(lines[:400], "[linhas adicionais omitidas]")
	}
	return lines
}

func runBoundedCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	output := &boundedCommandBuffer{limit: settingsCommandOutputLimit}
	cmd.Stdout = output
	cmd.Stderr = output
	err := cmd.Run()
	return output.String(), err
}

var aptCommandPaths = map[string]string{
	"apt":     "/usr/bin/apt",
	"apt-get": "/usr/bin/apt-get",
}

const (
	systemdRunPath    = "/usr/bin/systemd-run"
	aptRefreshUnit    = "secentral-apt-refresh"
	aptRefreshMaxTime = 130 * time.Second
)

func aptRefreshSystemdArgs(aptPath string, aptArgs ...string) []string {
	args := []string{
		"--quiet",
		"--wait",
		"--pipe",
		"--collect",
		"--unit=" + aptRefreshUnit,
		"--service-type=exec",
		"--property=NoNewPrivileges=no",
		"--property=PrivateTmp=yes",
		"--property=ProtectHome=yes",
		"--property=ProtectSystem=full",
		fmt.Sprintf("--property=RuntimeMaxSec=%ds", int(aptRefreshMaxTime/time.Second)),
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		"--setenv=APT_LISTCHANGES_FRONTEND=none",
		"--setenv=LC_ALL=C",
		"--setenv=LANG=C",
		"--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		// End systemd-run option parsing explicitly before the fixed APT path.
		// No shell is involved and callers cannot supply the executable.
		"--",
		aptPath,
	}
	return append(args, aptArgs...)
}

// runAPTRefreshCommand executes the network-facing APT index refresh in a
// fresh transient systemd service instead of as a direct descendant of the
// long-running Net-Daemon. Debian 13 VM testing demonstrated that the direct
// execution context rejects credential transitions used by APT's _apt sandbox.
// NoNewPrivileges alone does not prohibit UID changes, so do not attribute the
// failure to that flag in isolation. The transient unit gives APT a clean,
// bounded execution context while the daemon keeps its hardening and APT keeps
// its normal privilege-drop sandbox.
func runAPTRefreshCommand(ctx context.Context, args ...string) (string, error) {
	aptPath := aptCommandPaths["apt-get"]
	for label, path := range map[string]string{"apt-get": aptPath, "systemd-run": systemdRunPath} {
		info, err := os.Stat(path)
		if err != nil {
			return "", fmt.Errorf("locate %s at %s: %w", label, path, err)
		}
		if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("required command is not executable: %s", path)
		}
	}

	commandArgs := aptRefreshSystemdArgs(aptPath, args...)
	cmd := exec.CommandContext(ctx, systemdRunPath, commandArgs...)
	cmd.Env = append(os.Environ(),
		"LC_ALL=C",
		"LANG=C",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	)
	output := &boundedCommandBuffer{limit: settingsCommandOutputLimit}
	cmd.Stdout = output
	cmd.Stderr = output
	err := cmd.Run()
	if ctx.Err() != nil {
		// systemd-run itself is a client of PID 1. If the caller disappears,
		// explicitly stop the transient service so the privileged APT refresh
		// cannot continue after the Manager has abandoned the request.
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(stopCtx, "systemctl", "stop", aptRefreshUnit+".service").Run()
	}
	return output.String(), err
}

func runAPTCommand(ctx context.Context, name string, args ...string) (string, error) {
	path := aptCommandPaths[name]
	if path == "" {
		return "", fmt.Errorf("unsupported APT command %q", name)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("locate %s at %s: %w", name, path, err)
	}
	if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("APT command is not executable: %s", path)
	}

	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(),
		"DEBIAN_FRONTEND=noninteractive",
		"APT_LISTCHANGES_FRONTEND=none",
		"LC_ALL=C",
		"LANG=C",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	)
	output := &boundedCommandBuffer{limit: settingsCommandOutputLimit}
	cmd.Stdout = output
	cmd.Stderr = output
	err = cmd.Run()
	return output.String(), err
}

func appendUpdateWarning(current, warning string) string {
	warning = strings.TrimSpace(warning)
	if warning == "" {
		return current
	}
	if current == "" {
		return warning
	}
	return current + "; " + warning
}

func boundedUpdateError(stage string, err error, output string) string {
	detail := strings.TrimSpace(strings.ReplaceAll(output, "\x00", ""))
	if detail == "" && err != nil {
		detail = err.Error()
	}
	if len(detail) > 600 {
		detail = detail[:600] + "…"
	}
	if detail == "" {
		return stage
	}
	return stage + ": " + detail
}

func (d *Dispatcher) runDiagnostic(ctx context.Context, request model.DiagnosticRequest) (model.DiagnosticResult, error) {
	target, err := validateDiagnosticTarget(request.Target)
	if err != nil {
		return model.DiagnosticResult{}, err
	}
	tool := strings.ToLower(strings.TrimSpace(request.Tool))
	result := model.DiagnosticResult{Tool: tool, Target: target, Status: "error", Output: []string{}}
	started := time.Now()

	switch tool {
	case "dns":
		lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		addresses, lookupErr := net.DefaultResolver.LookupHost(lookupCtx, target)
		result.DurationMS = time.Since(started).Milliseconds()
		if lookupErr != nil {
			result.Output = []string{lookupErr.Error()}
			return result, nil
		}
		sort.Strings(addresses)
		result.Output = addresses
		result.Status = "success"
		return result, nil
	case "ping":
		commandCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		output, commandErr := runBoundedCommand(commandCtx, "ping", "-c", "4", "-W", "3", "--", target)
		result.DurationMS = time.Since(started).Milliseconds()
		result.Output = commandLines(output)
		if commandErr == nil {
			result.Status = "success"
		} else if len(result.Output) == 0 {
			result.Output = []string{commandErr.Error()}
		}
		return result, nil
	case "traceroute":
		commandCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		output, commandErr := runBoundedCommand(commandCtx, "traceroute", "-m", "15", "-w", "2", "--", target)
		result.DurationMS = time.Since(started).Milliseconds()
		result.Output = commandLines(output)
		if commandErr == nil {
			result.Status = "success"
		} else if len(result.Output) == 0 {
			result.Output = []string{commandErr.Error()}
		}
		return result, nil
	default:
		return model.DiagnosticResult{}, fmt.Errorf("unknown diagnostic tool %q", request.Tool)
	}
}

func defaultGateway(ctx context.Context) string {
	output, err := exec.CommandContext(ctx, "ip", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(output))
	for index, field := range fields {
		if field == "via" && index+1 < len(fields) && net.ParseIP(fields[index+1]) != nil {
			return fields[index+1]
		}
	}
	return ""
}

func pingConnectivity(ctx context.Context, label, target string) model.ConnectivityCheck {
	check := model.ConnectivityCheck{Label: label, Target: target, Status: "fail"}
	if target == "" {
		check.Detail = "destino indisponível"
		return check
	}
	started := time.Now()
	_, err := runBoundedCommand(ctx, "ping", "-c", "1", "-W", "3", "--", target)
	check.LatencyMS = time.Since(started).Milliseconds()
	if err == nil {
		check.Status = "ok"
	} else {
		check.Detail = err.Error()
	}
	return check
}

func (d *Dispatcher) connectivityTest(ctx context.Context) []model.ConnectivityCheck {
	checks := make([]model.ConnectivityCheck, 0, 4)

	gatewayCtx, cancelGateway := context.WithTimeout(ctx, 5*time.Second)
	gateway := defaultGateway(gatewayCtx)
	checks = append(checks, pingConnectivity(gatewayCtx, "Gateway padrão", gateway))
	cancelGateway()

	internetCtx, cancelInternet := context.WithTimeout(ctx, 5*time.Second)
	checks = append(checks, pingConnectivity(internetCtx, "Internet (ICMP)", "1.1.1.1"))
	cancelInternet()

	dnsCheck := model.ConnectivityCheck{Label: "Resolução DNS", Target: "dns.quad9.net", Status: "fail"}
	dnsCtx, cancelDNS := context.WithTimeout(ctx, 7*time.Second)
	dnsStarted := time.Now()
	if addresses, err := net.DefaultResolver.LookupHost(dnsCtx, dnsCheck.Target); err == nil && len(addresses) > 0 {
		dnsCheck.Status = "ok"
		dnsCheck.LatencyMS = time.Since(dnsStarted).Milliseconds()
	} else if err != nil {
		dnsCheck.Detail = err.Error()
	}
	cancelDNS()
	checks = append(checks, dnsCheck)

	httpsCheck := model.ConnectivityCheck{Label: "HTTPS externo", Target: "cloudflare.com", Status: "fail"}
	httpsCtx, cancelHTTPS := context.WithTimeout(ctx, 10*time.Second)
	httpsStarted := time.Now()
	request, _ := http.NewRequestWithContext(httpsCtx, http.MethodHead, "https://cloudflare.com/", nil)
	client := &http.Client{Timeout: 10 * time.Second}
	if response, err := client.Do(request); err == nil {
		_ = response.Body.Close()
		httpsCheck.Status = "ok"
		httpsCheck.LatencyMS = time.Since(httpsStarted).Milliseconds()
		httpsCheck.Detail = response.Status
	} else {
		httpsCheck.Detail = err.Error()
	}
	cancelHTTPS()
	checks = append(checks, httpsCheck)
	return checks
}

func sha256File(path string, maxSize int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSize {
		return "", errors.New("invalid staged database file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maxSize+1)); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func (d *Dispatcher) scheduleDatabaseRestore(request model.DatabaseRestoreRequest) (model.MaintenanceResult, error) {
	expectedPath := d.cfg.DBPath + ".restore.pending"
	if filepath.Clean(request.StagedPath) != filepath.Clean(expectedPath) {
		return model.MaintenanceResult{}, errors.New("invalid restore staging path")
	}
	actualHash, err := sha256File(expectedPath, maxConfigurationRestoreSize)
	if err != nil {
		return model.MaintenanceResult{}, err
	}
	if request.ExpectedSHA256 == "" || !strings.EqualFold(actualHash, request.ExpectedSHA256) {
		return model.MaintenanceResult{}, errors.New("staged database checksum mismatch")
	}
	header := make([]byte, 16)
	file, err := os.Open(expectedPath)
	if err != nil {
		return model.MaintenanceResult{}, err
	}
	_, readErr := io.ReadFull(file, header)
	_ = file.Close()
	if readErr != nil || string(header) != "SQLite format 3\x00" {
		return model.MaintenanceResult{}, errors.New("staged file is not a valid SQLite database")
	}

	go func() {
		time.Sleep(1200 * time.Millisecond)
		if err := d.performDatabaseRestore(expectedPath, actualHash); err != nil {
			slog.Error("database restore failed", "err", err)
		}
	}()
	return model.MaintenanceResult{Result: "Restauração validada e agendada", Deferred: true}, nil
}

func (d *Dispatcher) performDatabaseRestore(stagedPath, expectedHash string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	actualHash, err := sha256File(stagedPath, maxConfigurationRestoreSize)
	if err != nil || !strings.EqualFold(actualHash, expectedHash) {
		return errors.New("restore staging file changed after validation")
	}
	if err := d.sysd.StopService(ctx, "secentral-manager"); err != nil {
		return fmt.Errorf("stop Manager for restore: %w", err)
	}

	currentInfo, err := os.Stat(d.cfg.DBPath)
	if err != nil {
		_ = d.sysd.StartService(context.Background(), "secentral-manager")
		return fmt.Errorf("stat current database: %w", err)
	}
	backupPath := fmt.Sprintf("%s.pre-restore-%s", d.cfg.DBPath, time.Now().UTC().Format("20060102T150405Z"))
	if err := os.Rename(d.cfg.DBPath, backupPath); err != nil {
		_ = d.sysd.StartService(context.Background(), "secentral-manager")
		return fmt.Errorf("backup current database: %w", err)
	}
	_ = os.Remove(d.cfg.DBPath + "-wal")
	_ = os.Remove(d.cfg.DBPath + "-shm")

	rollback := func(cause error) error {
		_ = os.Remove(d.cfg.DBPath)
		if restoreErr := os.Rename(backupPath, d.cfg.DBPath); restoreErr != nil {
			return fmt.Errorf("%w; rollback failed: %v", cause, restoreErr)
		}
		_ = d.sysd.StartService(context.Background(), "secentral-manager")
		return cause
	}
	if err := os.Rename(stagedPath, d.cfg.DBPath); err != nil {
		return rollback(fmt.Errorf("install restored database: %w", err))
	}
	if err := os.Chmod(d.cfg.DBPath, currentInfo.Mode().Perm()); err != nil {
		return rollback(fmt.Errorf("restore database permissions: %w", err))
	}
	if stat, ok := currentInfo.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(d.cfg.DBPath, int(stat.Uid), int(stat.Gid)); err != nil {
			return rollback(fmt.Errorf("restore database ownership: %w", err))
		}
	}
	if directory, err := os.Open(filepath.Dir(d.cfg.DBPath)); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	if err := d.sysd.StartService(ctx, "secentral-manager"); err != nil {
		return rollback(fmt.Errorf("restart Manager after restore: %w", err))
	}
	slog.Info("database restore completed", "backup", backupPath, "sha256", expectedHash)
	return nil
}
