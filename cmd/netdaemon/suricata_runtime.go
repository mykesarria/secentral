// Suricata transitions and DNS policy runtime metrics.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/netlink"
	"github.com/secentral/secentral/internal/suricata"
)

func (d *Dispatcher) applySuricata(
	ctx context.Context,
	request model.SuricataApplyRequest,
	start bool,
) error {
	if len(request.FirewallRules) == 0 {
		return errors.New("firewall rules are required to synchronize NFQUEUE safely")
	}
	if request.Config.Mode == "ips" {
		_, _, nfqSupported := suricata.Capabilities()
		if !nfqSupported {
			return errors.New("installed Suricata does not provide NFQUEUE support required by IPS mode")
		}
	}

	status, _ := d.sysd.ServiceStatus(ctx, "suricata")
	wasRunning := status == "active"
	wasEnabled, _ := d.sysd.ServiceEnabled(ctx, "suricata")
	previousIPS := suricataEnvironmentUsesNFQ(d.cfg.SuricataPaths.Environment)

	restoreFiles, err := suricata.PrepareConfigWithRollback(ctx, request.Config, d.cfg.SuricataPaths)
	if err != nil {
		return err
	}
	shouldRun := start || wasRunning
	baseline := captureConnectivityBaseline()

	rollback := func(cause error) error {
		return d.rollbackSuricataTransition(
			request.FirewallRules, restoreFiles, wasRunning, wasEnabled, previousIPS, cause,
		)
	}

	// If IPS is already attached, deliberately leave the live NFQUEUE rules in
	// place while restarting/reconfiguring the engine. Queue 0 is fail-closed,
	// so inspected traffic may pause but never silently bypass inspection. The
	// LAN management recovery queue remains the only queue with bypass enabled.
	if err := d.sysd.DaemonReload(ctx); err != nil {
		return rollback(err)
	}
	if shouldRun || request.Config.Autostart {
		if err := d.sysd.UnmaskService(ctx, "suricata"); err != nil {
			return rollback(err)
		}
	}
	if shouldRun {
		_ = os.MkdirAll("/run/suricata", 0755)
		startupStarted := time.Now()
		_ = d.sysd.ResetFailedService(ctx, "suricata")
		if wasRunning {
			if err := d.sysd.RestartService(ctx, "suricata"); err != nil {
				return rollback(err)
			}
		} else if err := d.sysd.StartService(ctx, "suricata"); err != nil {
			return rollback(err)
		}
		if err := d.waitForSuricataReady(ctx, request.Config, startupStarted); err != nil {
			if detail := recentSuricataFailure(d.cfg.SuricataPaths.LogDir, startupStarted); detail != "" {
				err = fmt.Errorf("%w; log: %s", err, detail)
			}
			return rollback(err)
		}
	} else {
		_ = d.sysd.ResetFailedService(ctx, "suricata")
	}
	if request.Config.Autostart {
		if err := d.sysd.EnableService(ctx, "suricata"); err != nil {
			return rollback(err)
		}
	} else if err := d.sysd.DisableService(ctx, "suricata"); err != nil {
		return rollback(err)
	}

	d.mu.Lock()
	d.fw.SetSuricataEnabled(shouldRun && request.Config.Mode == "ips")
	err = d.fw.ApplyRules(ctx, request.FirewallRules)
	d.mu.Unlock()
	if err == nil && shouldRun && request.Config.Mode == "ips" {
		if healthErr := verifyConnectivityBaseline(baseline); healthErr != nil {
			err = fmt.Errorf("IPS health check failed: %w", healthErr)
		}
	}
	if err == nil {
		slog.Info("Suricata desired state applied",
			"mode", request.Config.Mode, "running", shouldRun,
			"nfqueue", shouldRun && request.Config.Mode == "ips")
		return nil
	}
	return rollback(fmt.Errorf("apply IPS queue: %w", err))
}

func (d *Dispatcher) waitForSuricataReady(ctx context.Context, config model.SuricataConfig, startupStarted time.Time) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	// 60 s: Suricata with a full ET Open ruleset can take 20–40 s to parse
	// rules and create the unix-command socket. The 'failed'/'inactive' guard
	// below still terminates the wait immediately on a real crash.
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	var lastReadinessErr error
	for {
		select {
		case <-ctx.Done():
			if lastReadinessErr != nil {
				return fmt.Errorf("wait for Suricata readiness: %w; last readiness check: %v", ctx.Err(), lastReadinessErr)
			}
			return fmt.Errorf("wait for Suricata readiness: %w", ctx.Err())
		case <-deadline.C:
			if lastReadinessErr != nil {
				return fmt.Errorf("Suricata did not become ready within 60s: %v", lastReadinessErr)
			}
			return errors.New("Suricata did not become active within 60s")
		case <-ticker.C:
			status, err := d.sysd.ServiceStatus(ctx, "suricata")
			if err != nil {
				continue
			}
			switch status {
			case "failed", "inactive":
				detail := suricataStartupFailureDetail(ctx, startupStarted)
				if detail != "" {
					return fmt.Errorf("Suricata entered state %s during startup: %s", status, detail)
				}
				return fmt.Errorf("Suricata entered state %s during startup", status)
			case "active":
				expectedInterfaces := []string(nil)
				if config.Mode == "ids" && strings.TrimSpace(config.Interface) != "" {
					expectedInterfaces = []string{config.Interface}
				}
				if readinessErr := suricata.CheckReadiness(ctx, config.Mode, expectedInterfaces); readinessErr == nil {
					return nil
				} else {
					lastReadinessErr = readinessErr
				}
			}
		}
	}
}

func suricataStartupFailureDetail(ctx context.Context, since time.Time) string {
	showCtx, cancelShow := context.WithTimeout(ctx, 3*time.Second)
	defer cancelShow()
	showOutput, _ := exec.CommandContext(
		showCtx, "systemctl", "show", "suricata.service", "--no-pager",
		"--property=Result", "--property=ExecMainCode", "--property=ExecMainStatus", "--property=ExecStart",
	).CombinedOutput()
	showText := compactSuricataDiagnostic(string(showOutput), 900)

	journalCtx, cancelJournal := context.WithTimeout(ctx, 3*time.Second)
	defer cancelJournal()
	sinceArg := since.Add(-time.Second).Format("2006-01-02 15:04:05")
	journalOutput, _ := exec.CommandContext(
		journalCtx, "journalctl", "-u", "suricata.service", "--since", sinceArg,
		"--no-pager", "-o", "cat", "-n", "80",
	).CombinedOutput()
	journalText := strings.ReplaceAll(string(journalOutput), "\x00", "")
	lowerJournal := strings.ToLower(journalText)
	if strings.Contains(lowerJournal, "usage: ") {
		detail := "Suricata printed CLI usage and exited; the effective service command did not select a valid capture mode (--af-packet for IDS or -q 0 for IPS)"
		if showText != "" {
			detail += "; systemd: " + showText
		}
		return compactSuricataDiagnostic(detail, 1200)
	}

	lines := strings.Split(journalText, "\n")
	for index := len(lines) - 1; index >= 0; index-- {
		line := strings.TrimSpace(lines[index])
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if isSuricataStartupDiagnostic(line) || strings.Contains(lower, "failed with result") ||
			strings.Contains(lower, "main process exited") || strings.Contains(lower, "unknown option") ||
			strings.Contains(lower, "invalid option") {
			if showText != "" {
				return compactSuricataDiagnostic(line+"; systemd: "+showText, 1200)
			}
			return compactSuricataDiagnostic(line, 1200)
		}
	}
	return showText
}

func compactSuricataDiagnostic(value string, limit int) string {
	fields := strings.Fields(strings.TrimSpace(value))
	if len(fields) == 0 {
		return ""
	}
	text := strings.Join(fields, " ")
	if limit > 0 && len(text) > limit {
		return text[:limit] + "…"
	}
	return text
}

func recentSuricataFailure(logDir string, since time.Time) string {
	path := strings.TrimRight(strings.TrimSpace(logDir), "/") + "/suricata.log"
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.ModTime().Before(since.Add(-time.Second)) {
		return ""
	}
	const tailBytes int64 = 64 * 1024
	start := info.Size() - tailBytes
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(file, tailBytes))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\x00", ""), "\n")
	for index := len(lines) - 1; index >= 0; index-- {
		line := strings.TrimSpace(lines[index])
		if line == "" || !isSuricataStartupDiagnostic(line) {
			continue
		}
		if len(line) > 700 {
			line = line[:700] + "…"
		}
		return line
	}
	return ""
}

func isSuricataStartupDiagnostic(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	if lower == "" {
		return false
	}
	// Suricata NFQ shutdown statistics contain fields such as "Errors 0".
	// Matching the bare substring "error" turns that healthy counter into a
	// misleading startup failure. Only structured diagnostic markers belong in
	// the operator-facing error detail.
	return strings.Contains(lower, "error:") || strings.Contains(lower, "<error>") ||
		strings.Contains(lower, "warning:") || strings.Contains(lower, "<warning>") ||
		strings.Contains(lower, "fatal:") || strings.Contains(lower, "<fatal>") ||
		strings.Contains(lower, "critical:") || strings.Contains(lower, "<critical>") ||
		strings.Contains(lower, "[errcode:")
}

func suricataEnvironmentUsesNFQ(path string) bool {
	contents, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.Contains(string(contents), "-q 0")
}

func (d *Dispatcher) rollbackSuricataTransition(
	firewallRules json.RawMessage,
	restoreFiles func() error,
	wasRunning bool,
	wasEnabled bool,
	previousIPS bool,
	cause error,
) error {
	var rollbackErrors []error
	if restoreFiles != nil {
		if err := restoreFiles(); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore previous Suricata files: %w", err))
		}
	}

	recoveryCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := d.sysd.DaemonReload(recoveryCtx); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("reload restored Suricata unit: %w", err))
	}
	if wasEnabled {
		if err := d.sysd.EnableService(recoveryCtx, "suricata"); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore Suricata boot enablement: %w", err))
		}
	} else if err := d.sysd.DisableService(recoveryCtx, "suricata"); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("restore Suricata boot disablement: %w", err))
	}

	if wasRunning {
		_ = d.sysd.UnmaskService(recoveryCtx, "suricata")
		_ = d.sysd.ResetFailedService(recoveryCtx, "suricata")
		status, _ := d.sysd.ServiceStatus(recoveryCtx, "suricata")
		var serviceErr error
		if status == "active" {
			serviceErr = d.sysd.RestartService(recoveryCtx, "suricata")
		} else {
			serviceErr = d.sysd.StartService(recoveryCtx, "suricata")
		}
		if serviceErr != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore previous Suricata runtime: %w", serviceErr))
		} else {
			previousMode := "ids"
			if previousIPS {
				previousMode = "ips"
			}
			if readyErr := suricata.CheckReadiness(recoveryCtx, previousMode, nil); readyErr != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("verify restored Suricata runtime: %w", readyErr))
			}
		}
	} else {
		status, _ := d.sysd.ServiceStatus(recoveryCtx, "suricata")
		if status == "active" {
			if err := d.sysd.StopService(recoveryCtx, "suricata"); err != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("restore stopped Suricata runtime: %w", err))
			}
		}
	}

	// Restore the previous queue posture last. If the previous IPS cannot be
	// restarted, queue 0 remains strict and therefore fails closed; queue 1
	// still preserves LAN management recovery.
	d.mu.Lock()
	d.fw.SetSuricataEnabled(wasRunning && previousIPS)
	firewallErr := d.fw.ApplyRules(recoveryCtx, firewallRules)
	d.mu.Unlock()
	if firewallErr != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("restore previous NFQUEUE posture: %w", firewallErr))
	}

	if len(rollbackErrors) > 0 {
		return fmt.Errorf("%w; Suricata rollback errors: %v", cause, errors.Join(rollbackErrors...))
	}
	return cause
}

func (d *Dispatcher) stopSuricata(ctx context.Context, firewallRules json.RawMessage) error {
	// An explicit operator disable is different from a crash/restart: remove
	// NFQUEUE first so intentionally disabling IPS restores normal firewall
	// forwarding, then stop the userspace engine.
	d.mu.Lock()
	d.fw.SetSuricataEnabled(false)
	err := d.fw.ApplyRules(ctx, firewallRules)
	d.mu.Unlock()
	if err != nil {
		return fmt.Errorf("remove IPS queue: %w", err)
	}
	status, _ := d.sysd.ServiceStatus(ctx, "suricata")
	if status == "active" {
		if err := d.sysd.StopService(ctx, "suricata"); err != nil {
			return err
		}
	}
	_ = d.sysd.ResetFailedService(ctx, "suricata")
	slog.Info("Suricata stopped and NFQUEUE removed")
	return nil
}

func (d *Dispatcher) getSuricataRuntime(ctx context.Context, requestID string) Response {
	status, err := d.sysd.ServiceStatus(ctx, "suricata")
	if err != nil {
		status = "unknown"
	}
	installed, version, nfqSupported, valid, configError, ruleCount, blockingRuleCount, alerts :=
		suricata.Inspect(d.cfg.SuricataPaths, 500)
	interfaces := make([]string, 0)
	if snapshot, snapshotErr := netlink.GetNetworkSnapshot(d.cfg.Mode, d.cfg.DHCPLeasePath); snapshotErr == nil {
		for _, networkInterface := range snapshot.Interfaces {
			if networkInterface.Name != "lo" {
				interfaces = append(interfaces, networkInterface.Name)
			}
		}
	}
	sort.Strings(interfaces)
	preferredInterface := d.cfg.Iface
	if d.cfg.Mode.IsGateway() {
		preferredInterface = d.cfg.LANIface
	}
	for index, name := range interfaces {
		if name == preferredInterface && index > 0 {
			interfaces[0], interfaces[index] = interfaces[index], interfaces[0]
			break
		}
	}
	suggestedHomeNetworks := suggestedSuricataHomeNetworks(d.cfg, interfaces)
	if snapshot, snapshotErr := netlink.GetNetworkSnapshot(d.cfg.Mode, d.cfg.DHCPLeasePath); snapshotErr == nil {
		suggestedHomeNetworks = suggestedSuricataHomeNetworksFromSnapshot(d.cfg, snapshot)
	}
	now := time.Now().UTC()
	capture, captureErr := suricata.ReadCaptureStats(d.cfg.SuricataPaths.EVEFile, now)
	if captureErr != nil && configError == "" {
		configError = "Telemetria EVE do Suricata indisponível: " + captureErr.Error()
	}
	alertsToday := 0
	blocked := 0
	for _, alert := range alerts {
		if alert.Action == "blocked" {
			blocked++
		}
		if !alert.Timestamp.IsZero() && alert.Timestamp.In(time.Local).YearDay() == now.In(time.Local).YearDay() &&
			alert.Timestamp.In(time.Local).Year() == now.In(time.Local).Year() {
			alertsToday++
		}
	}
	return okResp(requestID, model.SuricataRuntime{
		Installed: installed, Version: version, NFQSupported: nfqSupported,
		ServiceStatus: status, ConfigValid: valid, ConfigError: configError,
		RuleCount: ruleCount, BlockingRuleCount: blockingRuleCount,
		AlertCount: len(alerts), BlockedCount: blocked, AlertsToday: alertsToday,
		Alerts: alerts, OperatingMode: d.cfg.Mode, Interfaces: interfaces,
		SuggestedHomeNetworks: suggestedHomeNetworks, ObservedAt: now, Capture: capture,
	})
}

func suggestedSuricataHomeNetworks(cfg Config, interfaces []string) []string {
	if cfg.Mode.IsHost() {
		return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}
	}
	return nil
}

func suggestedSuricataHomeNetworksFromSnapshot(cfg Config, snapshot model.NetworkSnapshot) []string {
	if cfg.Mode.IsHost() {
		return suggestedSuricataHomeNetworks(cfg, nil)
	}
	values := make([]string, 0, 8)
	seen := make(map[string]struct{})
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	for _, iface := range snapshot.Interfaces {
		if iface.Name == "lo" {
			continue
		}
		addresses := append(append([]string{}, iface.IPv4...), iface.IPv6...)
		for _, raw := range addresses {
			ip, network, err := net.ParseCIDR(strings.TrimSpace(raw))
			if err != nil || ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
				continue
			}
			if iface.Name == cfg.LANIface && network != nil {
				add(network.String())
			}
			if ip.To4() != nil {
				add(ip.String() + "/32")
			} else {
				add(ip.String() + "/128")
			}
		}
	}
	sort.Strings(values)
	return values
}

func countCIDRFamilies(cidrs []string) (ipv4, ipv6 int) {
	for _, raw := range cidrs {
		ip, _, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil {
			ip = net.ParseIP(strings.TrimSpace(raw))
		}
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			ipv4++
		} else {
			ipv6++
		}
	}
	return ipv4, ipv6
}

const dnsPolicyPollInterval = 2 * time.Second

// runDNSPolicyCollector refreshes the comparatively expensive Unbound
// statistics outside the get_metrics request path. Dashboard telemetry is
// emitted every two seconds; keeping the resolver cache on the same cadence
// makes the DNS statistics card current without making traffic/CPU telemetry
// wait for an unbound-control subprocess.
func (d *Dispatcher) runDNSPolicyCollector(ctx context.Context) {
	refresh := func() {
		stats, err := collectDNSStats(ctx)
		if err != nil {
			return
		}
		now := time.Now()
		available, _ := stats["available"].(bool)
		total := uint64(metricInt(stats["queries_total"]))
		blocked := uint64(metricInt(stats["blocked"]))
		allowed := uint64(metricInt(stats["allowed"]))
		cacheHits := uint64(metricInt(stats["cache_hits"]))
		recursive := uint64(metricInt(stats["recursive"]))
		nxdomain := uint64(metricInt(stats["nxdomain"]))
		categoryCache := uint64(metricInt(stats["category_cache"]))
		categoryRecursive := uint64(metricInt(stats["category_recursive"]))
		categoryBlocked := uint64(metricInt(stats["category_blocked"]))
		categoryNXDomain := uint64(metricInt(stats["category_nxdomain"]))
		var hitRate float64
		if v, ok := stats["hit_rate_pct"].(float64); ok {
			hitRate = v
		}

		d.metricsMu.Lock()
		defer d.metricsMu.Unlock()
		next := netlink.DNSPolicyMetrics{
			Available:         available,
			Source:            "unbound-rpz",
			QueriesTotal:      total,
			BlockedTotal:      blocked,
			AllowedTotal:      allowed,
			CacheHits:         cacheHits,
			Recursive:         recursive,
			NXDomain:          nxdomain,
			CategoryCache:     categoryCache,
			CategoryRecursive: categoryRecursive,
			CategoryBlocked:   categoryBlocked,
			CategoryNXDomain:  categoryNXDomain,
			HitRatePct:        hitRate,
		}
		if available && !d.dnsPolicyCache.LastCounterAt.IsZero() {
			elapsed := now.Sub(d.dnsPolicyCache.LastCounterAt).Seconds()
			if elapsed > 0 {
				next.BlockedRate = counterRate(
					d.dnsPolicyCache.Metrics.BlockedTotal, blocked, elapsed,
				)
				next.AllowedRate = counterRate(
					d.dnsPolicyCache.Metrics.AllowedTotal, allowed, elapsed,
				)
			}
		}
		d.dnsPolicyCache.Metrics = next
		d.dnsPolicyCache.LastPoll = now
		if available {
			d.dnsPolicyCache.LastCounterAt = now
		} else {
			d.dnsPolicyCache.LastCounterAt = time.Time{}
		}
	}

	refresh()
	ticker := time.NewTicker(dnsPolicyPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

// attachDNSPolicyMetrics is deliberately cache-only. The background collector
// above owns unbound-control polling so a slow resolver stats call can never
// stall the main 2-second metrics response used by the realtime charts.
func (d *Dispatcher) attachDNSPolicyMetrics(
	_ context.Context,
	metrics *netlink.SystemMetrics,
) {
	d.metricsMu.Lock()
	metrics.DNSPolicy = d.dnsPolicyCache.Metrics
	d.metricsMu.Unlock()
}

func metricInt(value any) int {
	switch typed := value.(type) {
	case int:
		return max(0, typed)
	case int64:
		return max(0, int(typed))
	case float64:
		return max(0, int(typed))
	default:
		return 0
	}
}

func counterRate(previous, current uint64, elapsed float64) float64 {
	if current < previous || elapsed <= 0 {
		return 0
	}
	return float64(current-previous) / elapsed
}

func mapKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	return result
}

func okResp(id string, payload any) Response { return Response{ID: id, OK: true, Payload: payload} }
func errResp(id, msg string) Response        { return Response{ID: id, OK: false, Error: msg} }

func (d *Dispatcher) updateSuricataRules(
	ctx context.Context,
	request model.SuricataRulesUpdateRequest,
) (model.SuricataRulesUpdateResult, error) {
	result, rollbackRules, err := suricata.UpdateRules(
		ctx, request.EnabledSources, request.Config, d.cfg.SuricataPaths,
	)
	if err != nil {
		return model.SuricataRulesUpdateResult{}, err
	}
	status, _ := d.sysd.ServiceStatus(ctx, "suricata")
	if status != "active" {
		return result, nil
	}
	if err := suricata.ReloadRules(ctx); err == nil {
		return result, nil
	} else {
		message := "hot reload updated rules: " + err.Error()
		if rollbackErr := rollbackRules(); rollbackErr != nil {
			return model.SuricataRulesUpdateResult{}, fmt.Errorf("%s; rollback rules: %w", message, rollbackErr)
		}
		recoveryCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if recoveryErr := suricata.ReloadRules(recoveryCtx); recoveryErr != nil {
			message += "; reload last-known-good rules: " + recoveryErr.Error()
		}
		return model.SuricataRulesUpdateResult{}, errors.New(message)
	}
}
