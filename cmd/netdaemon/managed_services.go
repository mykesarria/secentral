// Canonical managed-service control and Unbound lifecycle coordination.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
)

var settingsServiceNames = map[string]string{
	"nftables":  "nftables",
	"unbound":   "unbound",
	"suricata":  "suricata",
	"tetragon":  "tetragon",
	"manager":   "secentral-manager",
	"netdaemon": "secentral-netdaemon",
	"dhcp":      "secentral-dhcp",
}

func (d *Dispatcher) desiredDNSFirewallPolicy(config map[string]string) model.DNSFirewallPolicy {
	return model.DNSFirewallPolicy{
		AntiBypass: d.cfg.Mode.IsGateway() && strings.EqualFold(strings.TrimSpace(config["block_dns_bypass"]), "true"),
		DoTLAN:     d.cfg.Mode.IsGateway() && strings.EqualFold(strings.TrimSpace(config["dot_lan_enabled"]), "true"),
	}
}

func (d *Dispatcher) setDNSFirewallPolicy(policy model.DNSFirewallPolicy) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.fw.ApplyDNSPolicy(policy)
}

func (d *Dispatcher) dnsFirewallPolicyStatus() (model.DNSFirewallPolicy, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	antiBypass, err := d.fw.DNSPolicyStatus()
	if err != nil {
		return model.DNSFirewallPolicy{}, err
	}
	dotLAN, err := d.fw.DNSDoTLANPolicyStatus()
	if err != nil {
		return model.DNSFirewallPolicy{}, err
	}
	return model.DNSFirewallPolicy{AntiBypass: antiBypass, DoTLAN: dotLAN}, nil
}

func (d *Dispatcher) prepareUnbound(ctx context.Context, config map[string]string, regenerate bool) (func() error, error) {
	if err := ensureUnboundManagedFiles(); err != nil {
		return nil, fmt.Errorf("managed files: %w", err)
	}
	if err := ensureUnboundRootAnchor(); err != nil {
		return nil, fmt.Errorf("root anchor: %w", err)
	}
	if err := ensureUnboundControlFiles(ctx); err != nil {
		return nil, fmt.Errorf("remote control: %w", err)
	}
	if !regenerate {
		if err := validateUnboundConfig(ctx); err != nil {
			return nil, err
		}
		return func() error { return nil }, nil
	}

	fwdCandidate, err := renderUnboundForwardConfig(config)
	if err != nil {
		return nil, fmt.Errorf("render forward config: %w", err)
	}
	featCandidate, err := renderUnboundFeaturesConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("render features config: %w", err)
	}
	if err := validateUnboundCandidates(ctx, fwdCandidate, featCandidate); err != nil {
		return nil, err
	}
	fwdSnapshot, err := snapshotUnboundConfigPath(unboundForwardConfigPath)
	if err != nil {
		return nil, err
	}
	featSnapshot, err := snapshotUnboundConfigPath(unboundFeaturesConfigPath)
	if err != nil {
		return nil, err
	}
	if err := installUnboundForwardConfig(fwdCandidate); err != nil {
		return nil, err
	}
	if err := installUnboundFeaturesConfig(featCandidate); err != nil {
		_ = restoreUnboundConfigFile(unboundForwardConfigPath, fwdSnapshot, installUnboundForwardConfig)
		return nil, err
	}
	rollback := func() error {
		err1 := restoreUnboundConfigFile(unboundForwardConfigPath, fwdSnapshot, installUnboundForwardConfig)
		err2 := restoreUnboundConfigFile(unboundFeaturesConfigPath, featSnapshot, installUnboundFeaturesConfig)
		if err1 != nil || err2 != nil {
			return fmt.Errorf("rollback errors: fwd=%v, feat=%v", err1, err2)
		}
		return nil
	}
	if err := validateUnboundConfig(ctx); err != nil {
		if rollbackErr := rollback(); rollbackErr != nil {
			return nil, fmt.Errorf("%v; restore previous Unbound config: %w", err, rollbackErr)
		}
		return nil, err
	}
	return rollback, nil
}

func (d *Dispatcher) startUnbound(ctx context.Context, config map[string]string, regenerate bool) error {
	rollbackFiles, err := d.prepareUnbound(ctx, config, regenerate)
	if err != nil {
		return err
	}
	fail := func(cause error) error {
		if regenerate && rollbackFiles != nil {
			if rollbackErr := rollbackFiles(); rollbackErr != nil {
				return fmt.Errorf("%v; restore previous Unbound config: %w", cause, rollbackErr)
			}
		}
		return cause
	}

	// Start and verify Unbound before changing the operating system's DNS.
	// This avoids leaving the host without name resolution when the service has
	// an invalid configuration or cannot bind its listener.
	_ = d.reconcileDNSCryptProxy(ctx, config["dns_upstream_profile"])
	if err := d.sysd.UnmaskService(ctx, "unbound"); err != nil {
		return fail(fmt.Errorf("unmask Unbound service: %w", err))
	}
	if err := d.sysd.ResetFailedService(ctx, "unbound"); err != nil {
		return fail(fmt.Errorf("clear stale Unbound failed state: %w", err))
	}
	if err := d.sysd.StartService(ctx, "unbound"); err != nil {
		return fail(err)
	}
	if err := waitForUnbound(ctx); err != nil {
		_ = d.sysd.StopService(context.Background(), "unbound")
		return fail(err)
	}
	if err := takeoverDNS(ctx, d); err != nil {
		_ = restoreDNS(context.Background(), d)
		_ = d.sysd.StopService(context.Background(), "unbound")
		return fail(fmt.Errorf("configure system resolver: %w", err))
	}
	if err := verifySystemDNSUsesUnbound(ctx, d); err != nil {
		_ = restoreDNS(context.Background(), d)
		_ = d.sysd.StopService(context.Background(), "unbound")
		return fail(fmt.Errorf("verify system resolver path: %w", err))
	}
	desiredPolicy := d.desiredDNSFirewallPolicy(config)
	if err := d.setDNSFirewallPolicy(desiredPolicy); err != nil {
		_ = restoreDNS(context.Background(), d)
		_ = d.sysd.StopService(context.Background(), "unbound")
		return fail(fmt.Errorf("apply DNS firewall policy: %w", err))
	}
	if err := d.sysd.EnableService(ctx, "unbound"); err != nil {
		_ = d.setDNSFirewallPolicy(model.DNSFirewallPolicy{})
		_ = restoreDNS(context.Background(), d)
		_ = d.sysd.StopService(context.Background(), "unbound")
		return fail(fmt.Errorf("persist service enablement: %w", err))
	}
	slog.Info("unbound started, enabled and DNS takeover complete")
	return nil
}

func (d *Dispatcher) reloadUnbound(ctx context.Context, config map[string]string) error {
	_ = d.reconcileDNSCryptProxy(ctx, config["dns_upstream_profile"])
	previousPolicy, _ := d.dnsFirewallPolicyStatus()
	rollbackFiles, err := d.prepareUnbound(ctx, config, true)
	if err != nil {
		return err
	}
	status, err := d.sysd.ServiceStatus(ctx, "unbound")
	if err != nil {
		_ = rollbackFiles()
		return fmt.Errorf("service status: %w", err)
	}
	if status != "active" {
		// Saving DNS settings while protection is disabled must not start the
		// resolver behind the dashboard's back. The validated fragment will be
		// used on the next explicit Start request.
		return nil
	}
	rollbackRuntime := func(cause error) error {
		errs := []string{cause.Error()}
		if rollbackErr := rollbackFiles(); rollbackErr != nil {
			errs = append(errs, "restore previous Unbound config: "+rollbackErr.Error())
			return errors.New(strings.Join(errs, "; "))
		}
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if reloadErr := reloadUnboundConfig(rollbackCtx); reloadErr != nil {
			errs = append(errs, "reload previous Unbound config: "+reloadErr.Error())
		}
		if policyErr := d.setDNSFirewallPolicy(previousPolicy); policyErr != nil {
			errs = append(errs, "restore previous DNS firewall policy: "+policyErr.Error())
		}
		return errors.New(strings.Join(errs, "; "))
	}
	if err := reloadUnboundConfig(ctx); err != nil {
		return rollbackRuntime(err)
	}
	if err := waitForUnbound(ctx); err != nil {
		return rollbackRuntime(err)
	}
	if err := takeoverDNS(ctx, d); err != nil {
		return rollbackRuntime(fmt.Errorf("refresh system resolver ownership: %w", err))
	}
	if err := verifySystemDNSUsesUnbound(ctx, d); err != nil {
		return rollbackRuntime(fmt.Errorf("verify system resolver path after reload: %w", err))
	}
	if err := d.setDNSFirewallPolicy(d.desiredDNSFirewallPolicy(config)); err != nil {
		return rollbackRuntime(fmt.Errorf("apply DNS firewall policy after reload: %w", err))
	}
	return nil
}

func (d *Dispatcher) stopUnbound(ctx context.Context) error {
	previousPolicy, _ := d.dnsFirewallPolicyStatus()
	// Restore the OS resolver first. If that fails, keep Unbound alive rather
	// than pointing the machine at a resolver that has just been stopped.
	if err := restoreDNS(ctx, d); err != nil {
		return fmt.Errorf("restore system DNS: %w", err)
	}
	if err := d.setDNSFirewallPolicy(model.DNSFirewallPolicy{}); err != nil {
		_ = takeoverDNS(context.Background(), d)
		return fmt.Errorf("clear DNS firewall policy: %w", err)
	}
	if err := d.sysd.StopService(ctx, "unbound"); err != nil {
		_ = takeoverDNS(context.Background(), d)
		_ = d.setDNSFirewallPolicy(previousPolicy)
		return err
	}
	if err := d.sysd.DisableService(ctx, "unbound"); err != nil {
		_ = d.sysd.StartService(context.Background(), "unbound")
		_ = waitForUnbound(context.Background())
		_ = takeoverDNS(context.Background(), d)
		_ = d.setDNSFirewallPolicy(previousPolicy)
		return fmt.Errorf("disable on boot: %w", err)
	}
	slog.Info("unbound stopped, disabled and DNS handed back to systemd")
	return nil
}

// reconcileUnboundRuntime repairs the state that can be lost when the Manager
// is upgraded or restarted while Unbound keeps running. The dnstap listener is
// owned by the Manager, so reloading Unbound after the listener is recreated
// forces a fresh Frame Streams connection. Resolver ownership is verified with
// a real NSS query observed in Unbound's cumulative query counter.
func (d *Dispatcher) reconcileUnboundRuntime(ctx context.Context, config map[string]string) (model.UnboundRuntimeStatus, error) {
	status, err := d.sysd.ServiceStatus(ctx, "unbound")
	if err != nil {
		return model.UnboundRuntimeStatus{}, fmt.Errorf("service status: %w", err)
	}
	enabled, err := d.sysd.ServiceEnabled(ctx, "unbound")
	if err != nil {
		return model.UnboundRuntimeStatus{}, fmt.Errorf("service enablement: %w", err)
	}

	prepared := false
	// An enabled resolver may have exhausted systemd's start limit while a
	// managed LAN/VLAN address was being restored. Rebuild the desired
	// configuration, clear that stale failed state and recover it here instead
	// of requiring an administrator to run systemctl manually.
	if enabled && status != "active" {
		rollbackFiles, prepareErr := d.prepareUnbound(ctx, config, true)
		if prepareErr != nil {
			return model.UnboundRuntimeStatus{}, fmt.Errorf("prepare enabled Unbound recovery: %w", prepareErr)
		}
		prepared = true
		failRecovery := func(cause error) (model.UnboundRuntimeStatus, error) {
			if rollbackFiles != nil {
				if rollbackErr := rollbackFiles(); rollbackErr != nil {
					return model.UnboundRuntimeStatus{}, fmt.Errorf("%v; restore previous Unbound config: %w", cause, rollbackErr)
				}
			}
			return model.UnboundRuntimeStatus{}, cause
		}
		if err := d.sysd.UnmaskService(ctx, "unbound"); err != nil {
			return failRecovery(fmt.Errorf("unmask enabled Unbound service: %w", err))
		}
		if err := d.sysd.ResetFailedService(ctx, "unbound"); err != nil {
			return failRecovery(fmt.Errorf("clear stale Unbound failed state: %w", err))
		}
		if err := d.sysd.StartService(ctx, "unbound"); err != nil {
			return failRecovery(fmt.Errorf("restart enabled Unbound: %w", err))
		}
		if err := waitForUnbound(ctx); err != nil {
			_ = d.sysd.StopService(context.Background(), "unbound")
			return failRecovery(fmt.Errorf("wait for recovered Unbound: %w", err))
		}
		status, err = d.sysd.ServiceStatus(ctx, "unbound")
		if err != nil {
			return model.UnboundRuntimeStatus{}, fmt.Errorf("service status after boot recovery: %w", err)
		}
	}

	result := model.UnboundRuntimeStatus{Active: status == "active"}
	if !result.Active {
		// A persisted resolver takeover must never survive without a local
		// resolver. This also repairs an interrupted Start operation after reboot.
		if resolverOwnershipMode(d.cfg.PrivilegedStateDir) != "" {
			if restoreErr := restoreDNS(ctx, d); restoreErr != nil {
				return result, fmt.Errorf("unbound %s; restore system DNS after unavailable resolver: %w", status, restoreErr)
			}
		}
		if clearErr := d.setDNSFirewallPolicy(model.DNSFirewallPolicy{}); clearErr != nil {
			return result, fmt.Errorf("unbound %s; clear stale DNS firewall policy: %w", status, clearErr)
		}
		result.DNSPolicyReady = true
		result.DoTLANReady = false
		if enabled {
			return result, fmt.Errorf("unbound is enabled but did not become active (status %s)", status)
		}
		return result, nil
	}
	// SQLite is the desired-state source. Re-render the generated fragments on
	// every boot reconciliation instead of merely validating whatever files
	// happened to survive the previous shutdown or package upgrade.
	if !prepared {
		if _, err := d.prepareUnbound(ctx, config, true); err != nil {
			return result, err
		}
	}
	if err := takeoverDNS(ctx, d); err != nil {
		return result, fmt.Errorf("restore system resolver ownership: %w", err)
	}
	if err := reloadUnboundConfig(ctx); err != nil {
		_ = restoreDNS(context.Background(), d)
		return result, fmt.Errorf("reopen Unbound runtime: %w", err)
	}
	result.Reloaded = true
	if err := waitForUnbound(ctx); err != nil {
		_ = restoreDNS(context.Background(), d)
		return result, err
	}
	if err := verifySystemDNSUsesUnbound(ctx, d); err != nil {
		_ = restoreDNS(context.Background(), d)
		return result, fmt.Errorf("verify reconciled resolver path: %w", err)
	}
	desiredPolicy := d.desiredDNSFirewallPolicy(config)
	if err := d.setDNSFirewallPolicy(desiredPolicy); err != nil {
		return result, fmt.Errorf("reconcile DNS firewall policy: %w", err)
	}
	if err := d.sysd.EnableService(ctx, "unbound"); err != nil {
		return result, fmt.Errorf("persist service enablement: %w", err)
	}
	result.DNSOwned = true
	result.DNSPolicyReady = true
	result.DoTLANReady = desiredPolicy.DoTLAN
	slog.Info("unbound runtime reconciled", "dnstap_reloaded", result.Reloaded)
	return result, nil
}

// ensureUnboundRuntime is the lightweight convergence path used after boot.
// NetworkManager and systemd-resolved may discard per-link DNS routing when a
// WAN reconnects even though Unbound itself remains active. This check repairs
// only drifted resolver/firewall state and never reloads a healthy resolver or
// starts a service that the operator left disabled.
func (d *Dispatcher) ensureUnboundRuntime(ctx context.Context, config map[string]string) (model.UnboundRuntimeStatus, error) {
	status, err := d.sysd.ServiceStatus(ctx, "unbound")
	if err != nil {
		return model.UnboundRuntimeStatus{}, fmt.Errorf("service status: %w", err)
	}
	enabled, err := d.sysd.ServiceEnabled(ctx, "unbound")
	if err != nil {
		return model.UnboundRuntimeStatus{}, fmt.Errorf("service enablement: %w", err)
	}
	result := model.UnboundRuntimeStatus{Active: status == "active"}
	if !result.Active {
		if enabled {
			return d.reconcileUnboundRuntime(ctx, config)
		}
		if resolverOwnershipMode(d.cfg.PrivilegedStateDir) != "" {
			if restoreErr := restoreDNS(ctx, d); restoreErr != nil {
				return result, fmt.Errorf("restore resolver ownership while Unbound is %s: %w", status, restoreErr)
			}
			result.Repaired = true
		}
		currentPolicy, policyErr := d.dnsFirewallPolicyStatus()
		if policyErr != nil {
			return result, policyErr
		}
		if currentPolicy != (model.DNSFirewallPolicy{}) {
			if clearErr := d.setDNSFirewallPolicy(model.DNSFirewallPolicy{}); clearErr != nil {
				return result, fmt.Errorf("clear DNS firewall policy while Unbound is %s: %w", status, clearErr)
			}
			result.Repaired = true
		}
		result.DNSPolicyReady = true
		result.DoTLANReady = false
		if enabled {
			return result, fmt.Errorf("Unbound is enabled but runtime status is %s", status)
		}
		return result, nil
	}

	configured, detail := resolverConfiguredForLocalUnbound(ctx, d)
	if !configured {
		if err := takeoverDNS(ctx, d); err != nil {
			return result, fmt.Errorf("repair system resolver ownership (%s): %w", detail, err)
		}
		if err := verifySystemDNSUsesUnbound(ctx, d); err != nil {
			return result, fmt.Errorf("verify repaired system resolver path: %w", err)
		}
		result.Repaired = true
	}
	result.DNSOwned = true

	desiredPolicy := d.desiredDNSFirewallPolicy(config)
	currentPolicy, policyErr := d.dnsFirewallPolicyStatus()
	if policyErr != nil {
		return result, fmt.Errorf("inspect DNS firewall policy: %w", policyErr)
	}
	if currentPolicy != desiredPolicy {
		if err := d.setDNSFirewallPolicy(desiredPolicy); err != nil {
			return result, fmt.Errorf("repair DNS firewall policy: %w", err)
		}
		result.Repaired = true
	}
	result.DNSPolicyReady = true
	result.DoTLANReady = desiredPolicy.DoTLAN
	if !enabled {
		if err := d.sysd.EnableService(ctx, "unbound"); err != nil {
			return result, fmt.Errorf("persist Unbound boot enablement: %w", err)
		}
		result.Repaired = true
	}
	return result, nil
}

func (d *Dispatcher) controlService(ctx context.Context, request model.ServiceControlRequest) error {
	service := settingsServiceNames[strings.TrimSpace(request.ServiceID)]
	if service == "" {
		return fmt.Errorf("unknown service %q", request.ServiceID)
	}
	if service == "nftables" {
		return errors.New("nftables is managed from the persisted firewall policy; use the reapply-rules maintenance action")
	}
	action := strings.ToLower(strings.TrimSpace(request.Action))
	if action != "start" && action != "stop" && action != "restart" && action != "toggle" {
		return fmt.Errorf("unsupported service action %q", request.Action)
	}
	if action == "toggle" {
		status, err := d.sysd.ServiceStatus(ctx, service)
		if err != nil {
			return err
		}
		if status == "active" {
			action = "stop"
		} else {
			action = "start"
		}
	}
	if (service == "secentral-manager" || service == "secentral-netdaemon" || service == "nftables") && action == "stop" {
		return fmt.Errorf("service %q cannot be stopped from the web interface", request.ServiceID)
	}
	if action == "restart" && (service == "secentral-manager" || service == "secentral-netdaemon") {
		go func() {
			time.Sleep(750 * time.Millisecond)
			if err := d.sysd.RestartService(context.Background(), service); err != nil {
				slog.Error("deferred service restart failed", "service", service, "err", err)
			}
		}()
		return nil
	}
	if service == "unbound" || service == "suricata" || service == "secentral-dhcp" {
		return fmt.Errorf("service %q requires its specialized managed controller", request.ServiceID)
	}
	switch action {
	case "start":
		wasActive, _ := d.sysd.ServiceStatus(ctx, service)
		wasEnabled, enabledErr := d.sysd.ServiceEnabled(ctx, service)
		if enabledErr != nil {
			return fmt.Errorf("inspect service boot state: %w", enabledErr)
		}
		if err := d.sysd.UnmaskService(ctx, service); err != nil {
			return err
		}
		if err := d.sysd.StartService(ctx, service); err != nil {
			return err
		}
		if err := d.sysd.EnableService(ctx, service); err != nil {
			if wasActive != "active" {
				_ = d.sysd.StopService(context.Background(), service)
			}
			if !wasEnabled {
				_ = d.sysd.DisableService(context.Background(), service)
			}
			return fmt.Errorf("persist service boot enablement: %w", err)
		}
		return nil
	case "stop":
		wasActive, _ := d.sysd.ServiceStatus(ctx, service)
		wasEnabled, enabledErr := d.sysd.ServiceEnabled(ctx, service)
		if enabledErr != nil {
			return fmt.Errorf("inspect service boot state: %w", enabledErr)
		}
		if err := d.sysd.StopService(ctx, service); err != nil {
			return err
		}
		if err := d.sysd.DisableService(ctx, service); err != nil {
			if wasActive == "active" {
				_ = d.sysd.StartService(context.Background(), service)
			}
			if wasEnabled {
				_ = d.sysd.EnableService(context.Background(), service)
			}
			return fmt.Errorf("persist service boot disablement: %w", err)
		}
		return nil
	default:
		wasEnabled, enabledErr := d.sysd.ServiceEnabled(ctx, service)
		if enabledErr != nil {
			return fmt.Errorf("inspect service boot state: %w", enabledErr)
		}
		if err := d.sysd.UnmaskService(ctx, service); err != nil {
			return err
		}
		if err := d.sysd.EnableService(ctx, service); err != nil {
			return fmt.Errorf("persist service boot enablement: %w", err)
		}
		if err := d.sysd.RestartService(ctx, service); err != nil {
			if !wasEnabled {
				_ = d.sysd.DisableService(context.Background(), service)
			}
			return err
		}
		return nil
	}
}
