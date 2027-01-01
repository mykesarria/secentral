// Dispatcher action routing. Action names and payload contracts are unchanged.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/blocklist"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/netlink"
	"github.com/secentral/secentral/internal/networking"
	"github.com/secentral/secentral/internal/suricata"
)

func (d *Dispatcher) Handle(ctx context.Context, req Request) Response {
	switch req.Action {

	case "preview_rules":
		return d.handleFirewallPreview(ctx, req)

	case "confirm_rules":
		return d.handleFirewallConfirm(req)

	case "cancel_rules":
		return d.handleFirewallCancel(req)

	case "apply_rules":
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.pendingFirewall != nil {
			return errResp(req.ID, "apply_rules: a temporary firewall change is awaiting confirmation")
		}
		var appliedRules []model.FirewallRule
		if err := decodePayload(req.Payload, &appliedRules); err != nil {
			return errResp(req.ID, "apply_rules: invalid payload")
		}
		canonicalPayload, err := json.Marshal(appliedRules)
		if err != nil {
			return errResp(req.ID, "apply_rules: encode validated payload")
		}
		policySignature, err := model.StateSignature(appliedRules)
		if err != nil {
			return errResp(req.ID, "apply_rules: sign desired state")
		}

		// Retain the last policy that passed the connectivity canary. If a new
		// policy breaks every pre-change canary, restore this policy before
		// falling all the way back to fail-closed recovery.
		d.firewallStatusMu.RLock()
		previousPayload := append(json.RawMessage(nil), d.lastFirewallPayload...)
		d.firewallStatusMu.RUnlock()

		baseline := captureConnectivityBaseline()
		if err := d.fw.ApplyRules(ctx, canonicalPayload); err != nil {
			return errResp(req.ID, "apply_rules: "+err.Error())
		}

		slog.Info("rules applied, running health check...")
		time.Sleep(500 * time.Millisecond) // Let new rules propagate.
		if healthErr := verifyConnectivityBaseline(baseline); healthErr != nil {
			slog.Error("firewall health check failed", "err", healthErr)
			if len(previousPayload) > 0 {
				if rollbackErr := d.fw.ApplyRules(context.Background(), previousPayload); rollbackErr == nil {
					time.Sleep(250 * time.Millisecond)
					if verifyErr := verifyConnectivityBaseline(baseline); verifyErr == nil {
						slog.Warn("firewall change rolled back to last-known-good policy")
						return errResp(req.ID, "firewall change rolled back to the last-known-good policy: "+healthErr.Error())
					} else {
						slog.Error("last-known-good firewall policy did not restore connectivity", "err", verifyErr)
					}
				} else {
					slog.Error("failed to restore last-known-good firewall policy", "err", rollbackErr)
				}
			}

			slog.Error("activating fail-closed firewall recovery after rollback failure")
			safeModeErr := d.applyFailClosedRecovery()
			d.firewallStatusMu.Lock()
			d.firewallSafeMode = safeModeErr == nil
			if safeModeErr == nil {
				d.lastFirewallApply = time.Now().UTC()
				d.lastFirewallRules = 0
				d.lastFirewallSignature = ""
				d.lastFirewallPayload = nil
			}
			d.firewallStatusMu.Unlock()
			if safeModeErr != nil {
				slog.Error("failed to activate nftables fail-closed recovery", "err", safeModeErr)
				return errResp(req.ID, "firewall apply failed and fail-closed recovery activation also failed: "+safeModeErr.Error())
			}
			return errResp(req.ID, "fail-closed recovery activated because the connectivity check failed: "+healthErr.Error())
		}

		if err := persistRecoveryFirewall(d.cfg.RecoveryNftablesPath, d.cfg, appliedRules); err != nil {
			slog.Error("failed to synchronize recovery nftables policy", "err", err)
			if len(previousPayload) > 0 {
				if rollbackErr := d.fw.ApplyRules(context.Background(), previousPayload); rollbackErr == nil {
					slog.Warn("firewall change rolled back because recovery policy could not be persisted")
					return errResp(req.ID, "firewall change rolled back because recovery policy persistence failed: "+err.Error())
				} else {
					slog.Error("failed to roll back firewall after recovery policy persistence error", "err", rollbackErr)
				}
			}
			return errResp(req.ID, "firewall recovery policy persistence failed: "+err.Error())
		}

		effective := 0
		for _, rule := range appliedRules {
			if !rule.Enabled {
				continue
			}
			if d.cfg.Mode.IsHost() && rule.Chain == model.ChainForward {
				continue
			}
			effective++
		}
		d.firewallStatusMu.Lock()
		d.lastFirewallApply = time.Now().UTC()
		d.lastFirewallRules = effective
		d.lastFirewallSignature = policySignature
		d.lastFirewallPayload = append(d.lastFirewallPayload[:0], canonicalPayload...)
		d.firewallSafeMode = false
		d.firewallStatusMu.Unlock()

		slog.Info("rules committed, health check passed", "req", req.ID, "signature", policySignature)
		return okResp(req.ID, nil)

	case "get_firewall_status":
		status, err := d.fw.Status()
		if err != nil {
			return errResp(req.ID, "get_firewall_status: "+err.Error())
		}
		version := ""
		if output, versionErr := runBoundedCommand(ctx, "nft", "--version"); versionErr == nil {
			version = strings.TrimSpace(strings.Split(output, "\n")[0])
		}
		d.firewallStatusMu.RLock()
		lastApplied := d.lastFirewallApply
		appliedCount := d.lastFirewallRules
		appliedSignature := d.lastFirewallSignature
		lastNATApplied := d.lastNATApply
		natAppliedCount := d.lastNATRules
		natAppliedSignature := d.lastNATSignature
		safeMode := d.firewallSafeMode
		d.firewallStatusMu.RUnlock()
		if status == "active" && safeMode {
			status = "safe_mode"
		}
		lastAppliedText := ""
		if !lastApplied.IsZero() {
			lastAppliedText = lastApplied.Format(time.RFC3339Nano)
		}
		lastNATAppliedText := ""
		if !lastNATApplied.IsZero() {
			lastNATAppliedText = lastNATApplied.Format(time.RFC3339Nano)
		}
		return okResp(req.ID, model.FirewallRuntimeStatus{
			Status: status, Version: version, Table: "inet secentral",
			Backend: "Netlink", Mode: d.cfg.Mode, AppliedPolicies: appliedCount,
			AppliedSignature: appliedSignature, LastAppliedAt: lastAppliedText,
			NATAppliedRules: natAppliedCount, NATAppliedSignature: natAppliedSignature,
			NATLastAppliedAt: lastNATAppliedText,
		})

	case "apply_nat":
		d.mu.Lock()
		defer d.mu.Unlock()
		var rules []model.NATRule
		if err := decodePayload(req.Payload, &rules); err != nil {
			return errResp(req.ID, "apply_nat: invalid payload")
		}
		canonicalPayload, err := json.Marshal(rules)
		if err != nil {
			return errResp(req.ID, "apply_nat: encode validated payload")
		}
		natSignature, err := model.StateSignature(rules)
		if err != nil {
			return errResp(req.ID, "apply_nat: sign desired state")
		}
		if err := d.fw.ApplyNAT(ctx, canonicalPayload); err != nil {
			return errResp(req.ID, "apply_nat: "+err.Error())
		}
		effective := 0
		if d.cfg.Mode.IsGateway() {
			for _, rule := range rules {
				if rule.Enabled {
					effective++
				}
			}
		}
		d.firewallStatusMu.Lock()
		d.lastNATApply = time.Now().UTC()
		d.lastNATRules = effective
		d.lastNATSignature = natSignature
		d.firewallStatusMu.Unlock()
		slog.Info("NAT applied", "req", req.ID, "rules", effective, "signature", natSignature)
		return okResp(req.ID, nil)

	case "set_ip_forward":
		d.mu.Lock()
		defer d.mu.Unlock()
		var body struct {
			Enable bool `json:"enable"`
		}
		if err := decodePayload(req.Payload, &body); err != nil {
			return errResp(req.ID, "invalid payload")
		}
		if err := d.fw.SetIPForward(body.Enable); err != nil {
			return errResp(req.ID, "set_ip_forward: "+err.Error())
		}
		return okResp(req.ID, nil)

	case "apply_general_settings":
		d.mu.Lock()
		defer d.mu.Unlock()
		var settings model.GeneralSystemSettings
		if err := decodePayload(req.Payload, &settings); err != nil {
			return errResp(req.ID, "apply_general_settings: invalid payload")
		}
		result, err := d.applyGeneralSystemSettings(ctx, settings)
		if err != nil {
			return errResp(req.ID, "apply_general_settings: "+err.Error())
		}
		return okResp(req.ID, result)

	case "control_service":
		var request model.ServiceControlRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "control_service: invalid payload")
		}
		if err := d.controlService(ctx, request); err != nil {
			return errResp(req.ID, "control_service: "+err.Error())
		}
		return okResp(req.ID, nil)

	case "restart_core_services":
		if err := d.restartCoreServices(); err != nil {
			return errResp(req.ID, "restart_core_services: "+err.Error())
		}
		return okResp(req.ID, nil)

	case "get_managed_services":
		statuses, err := d.managedServiceStatuses(ctx)
		if err != nil {
			return errResp(req.ID, "get_managed_services: "+err.Error())
		}
		return okResp(req.ID, statuses)

	case "get_tetragon_overview", "get_tetragon_events", "run_tetragon_probe", "update_tetragon_policy",
		"get_lynis_status", "run_lynis_audit",
		"get_chkrootkit_status", "run_chkrootkit_scan":
		return d.handleLocalSecurityRequest(ctx, req)

	case "get_vpn_overview", "apply_vpn_config", "control_vpn", "generate_vpn_peer_identity":
		return d.handleVPNRequest(ctx, req)

	case "get_audit_journal":
		var request model.AuditJournalRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "get_audit_journal: invalid payload")
		}
		entries, err := readManagedJournal(ctx, request)
		if err != nil {
			return errResp(req.ID, "get_audit_journal: "+err.Error())
		}
		return okResp(req.ID, entries)

	case "reconcile_unbound":
		d.unboundMu.Lock()
		defer d.unboundMu.Unlock()
		var config map[string]string
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "reconcile_unbound: invalid config payload")
		}
		status, err := d.reconcileUnboundRuntime(ctx, config)
		if err != nil {
			return errResp(req.ID, "reconcile_unbound: "+err.Error())
		}
		return okResp(req.ID, status)

	case "ensure_unbound":
		d.unboundMu.Lock()
		defer d.unboundMu.Unlock()
		var config map[string]string
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "ensure_unbound: invalid config payload")
		}
		status, err := d.ensureUnboundRuntime(ctx, config)
		if err != nil {
			return errResp(req.ID, "ensure_unbound: "+err.Error())
		}
		return okResp(req.ID, status)

	case "run_diagnostic":
		var request model.DiagnosticRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "run_diagnostic: invalid payload")
		}
		result, err := d.runDiagnostic(ctx, request)
		if err != nil {
			return errResp(req.ID, "run_diagnostic: "+err.Error())
		}
		return okResp(req.ID, result)

	case "connectivity_test":
		checks := d.connectivityTest(ctx)
		return okResp(req.ID, checks)

	case "restore_database":
		var request model.DatabaseRestoreRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "restore_database: invalid payload")
		}
		result, err := d.scheduleDatabaseRestore(request)
		if err != nil {
			return errResp(req.ID, "restore_database: "+err.Error())
		}
		return okResp(req.ID, result)

	case "run_maintenance":
		var request model.MaintenanceRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "run_maintenance: invalid payload")
		}
		result, err := d.runMaintenance(ctx, request.Action)
		if err != nil {
			return errResp(req.ID, "run_maintenance: "+err.Error())
		}
		return okResp(req.ID, result)

	case "get_system_updates":
		var request model.SystemUpdatesRequest
		if len(req.Payload) > 0 {
			if err := decodeOptionalPayload(req.Payload, &request); err != nil {
				return errResp(req.ID, "get_system_updates: invalid payload")
			}
		}
		result, err := d.getSystemUpdates(ctx, request.Force)
		if err != nil {
			return errResp(req.ID, "get_system_updates: "+err.Error())
		}
		return okResp(req.ID, result)

	case "get_metrics":
		m, err := d.metrics.Collect()
		if err != nil {
			return errResp(req.ID, "metrics: "+err.Error())
		}
		d.mu.Lock()
		internalIfaces := d.connectionInternalInterfaces()
		internalCIDRs := d.connectionInternalCIDRs()
		d.mu.Unlock()
		d.decorateMetricInterfaces(m, internalIfaces)
		d.attachNetworkMetrics(m, internalIfaces, internalCIDRs)
		d.attachDNSPolicyMetrics(ctx, m)
		return okResp(req.ID, m)

	case "get_connections":
		d.mu.Lock()
		internalIfaces := d.connectionInternalInterfaces()
		internalCIDRs := d.connectionInternalCIDRs()
		d.syncFirewallInternalInterfaces()
		d.mu.Unlock()
		snapshot, err := netlink.GetConnections(netlink.ConnectionOptions{
			Mode:           d.cfg.Mode,
			HostIface:      d.cfg.Iface,
			WANIface:       d.cfg.WANIface,
			LANIface:       d.cfg.LANIface,
			InternalIfaces: internalIfaces,
			InternalCIDRs:  internalCIDRs,
		})
		if err != nil {
			return errResp(req.ID, "get_connections: "+err.Error())
		}
		if d.cfg.Mode.IsGateway() {
			ready, policyErr := d.fw.DNSPolicyStatus()
			snapshot.DNSAntiBypassReady = ready
			if policyErr != nil {
				snapshot.DNSAntiBypassError = policyErr.Error()
			}
		}
		snapshot.FirewallEvents = d.firewallEvents.Snapshot(time.Now().UTC().Add(-5*time.Minute), 1000)
		return okResp(req.ID, snapshot)

	case "get_network_state":
		snapshot, err := netlink.GetNetworkSnapshot(d.cfg.Mode, d.cfg.DHCPLeasePath)
		if err != nil {
			return errResp(req.ID, "get_network_state: "+err.Error())
		}
		snapshot.ConfiguredHostInterface = d.cfg.Iface
		snapshot.ConfiguredWANInterface = d.cfg.WANIface
		snapshot.ConfiguredLANInterface = d.cfg.LANIface
		status, statusErr := d.sysd.ServiceStatus(ctx, "secentral-dhcp")
		if statusErr == nil {
			snapshot.DHCPServiceStatus = status
		} else {
			snapshot.DHCPServiceStatus = "unknown"
		}
		return okResp(req.ID, snapshot)

	case "create_vlan":
		d.mu.Lock()
		defer d.mu.Unlock()
		var config model.VLANConfig
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "create_vlan: invalid payload")
		}
		if err := netlink.CreateVLAN(config); err != nil {
			return errResp(req.ID, "create_vlan: "+err.Error())
		}
		d.rememberManagedInterface(model.InterfaceLinkConfig{Name: config.Name,
			AdminUp: config.AdminUp, MTU: config.MTU, ManageAddresses: true,
			IPv4: config.IPv4, IPv6: config.IPv6})
		d.syncFirewallInternalInterfaces()
		return okResp(req.ID, nil)

	case "delete_vlan":
		d.mu.Lock()
		defer d.mu.Unlock()
		var body struct {
			Name string `json:"name"`
		}
		if err := decodePayload(req.Payload, &body); err != nil {
			return errResp(req.ID, "delete_vlan: invalid payload")
		}
		if err := netlink.DeleteVLAN(body.Name); err != nil {
			return errResp(req.ID, "delete_vlan: "+err.Error())
		}
		d.forgetManagedInterface(body.Name)
		d.syncFirewallInternalInterfaces()
		return okResp(req.ID, nil)

	case "apply_virtual_interface":
		d.mu.Lock()
		defer d.mu.Unlock()
		var config model.VirtualInterfaceConfig
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "apply_virtual_interface: invalid payload")
		}
		if err := netlink.ApplyVirtualInterface(config); err != nil {
			return errResp(req.ID, "apply_virtual_interface: "+err.Error())
		}
		d.rememberManagedInterface(model.InterfaceLinkConfig{Name: config.Name,
			AdminUp: config.AdminUp, MTU: config.MTU, ManageAddresses: true,
			IPv4: config.IPv4, IPv6: config.IPv6})
		d.syncFirewallInternalInterfaces()
		return okResp(req.ID, nil)

	case "delete_virtual_interface":
		d.mu.Lock()
		defer d.mu.Unlock()
		var body struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		}
		if err := decodePayload(req.Payload, &body); err != nil {
			return errResp(req.ID, "delete_virtual_interface: invalid payload")
		}
		if err := netlink.DeleteVirtualInterface(body.Name, body.Kind); err != nil {
			return errResp(req.ID, "delete_virtual_interface: "+err.Error())
		}
		d.forgetManagedInterface(body.Name)
		d.syncFirewallInternalInterfaces()
		return okResp(req.ID, nil)

	case "set_interface":
		d.mu.Lock()
		defer d.mu.Unlock()
		var config model.InterfaceLinkConfig
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "set_interface: invalid payload")
		}
		if err := netlink.SetInterface(config); err != nil {
			return errResp(req.ID, "set_interface: "+err.Error())
		}
		d.rememberManagedInterface(config)
		d.syncFirewallInternalInterfaces()
		return okResp(req.ID, nil)

	case "replace_routes":
		d.mu.Lock()
		defer d.mu.Unlock()
		var routes []model.ManagedRoute
		if err := decodePayload(req.Payload, &routes); err != nil {
			return errResp(req.ID, "replace_routes: invalid payload")
		}
		if err := netlink.ReplaceManagedRoutes(routes); err != nil {
			return errResp(req.ID, "replace_routes: "+err.Error())
		}
		return okResp(req.ID, nil)

	case "apply_dhcp":
		d.unboundMu.Lock()
		defer d.unboundMu.Unlock()
		d.mu.Lock()
		defer d.mu.Unlock()
		var config model.DHCPConfig
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "apply_dhcp: invalid payload")
		}
		if config.Enabled && !d.cfg.Mode.IsGateway() {
			return errResp(req.ID, "apply_dhcp: DHCP server is available only in Gateway mode")
		}

		snapshot, err := d.snapshotDHCPRuntime(ctx)
		if err != nil {
			return errResp(req.ID, "apply_dhcp: snapshot current state: "+err.Error())
		}
		previousNetworkPolicy := model.InternalNetworkFirewallPolicy{
			Enabled:    d.internalNetworkPolicy.Enabled,
			Interfaces: append([]string(nil), d.internalNetworkPolicy.Interfaces...),
		}
		candidateNetworkPolicy := internalNetworkPolicyFromDHCP(config)
		rollback := func(cause error) Response {
			rollbackCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			rollbackErr := errors.Join(
				d.restoreDHCPRuntime(rollbackCtx, snapshot),
				d.fw.ApplyInternalNetworkPolicy(previousNetworkPolicy),
			)
			if rollbackErr != nil {
				slog.Error("DHCP rollback failed", "cause", cause, "rollback_err", rollbackErr)
				return errResp(req.ID, "apply_dhcp: "+cause.Error()+"; rollback failed: "+rollbackErr.Error())
			}
			slog.Warn("DHCP change rolled back to last-known-good runtime", "cause", cause)
			return errResp(req.ID, "apply_dhcp: "+cause.Error()+"; previous DHCP state restored")
		}

		if !config.Enabled {
			if snapshot.serviceActive {
				if err := d.sysd.StopService(ctx, "secentral-dhcp"); err != nil {
					return rollback(fmt.Errorf("stop DHCP service: %w", err))
				}
			}
			if err := d.sysd.DisableService(ctx, "secentral-dhcp"); err != nil {
				return rollback(fmt.Errorf("disable DHCP boot activation: %w", err))
			}
			if d.cfg.Mode.IsGateway() && d.cfg.RecoveryLANDHCPEnabled {
				if err := d.syncRecoveryDHCP(false); err != nil {
					return rollback(fmt.Errorf("synchronize recovery policy: %w", err))
				}
			}
			if err := d.applyDHCPUnboundNetworks(ctx, config, snapshot); err != nil {
				return rollback(fmt.Errorf("remove inactive VLAN DNS listeners: %w", err))
			}
			if err := d.fw.ApplyInternalNetworkPolicy(candidateNetworkPolicy); err != nil {
				return rollback(fmt.Errorf("apply internal network firewall policy: %w", err))
			}
			if err := d.verifyDHCPRuntime(ctx, false, false); err != nil {
				return rollback(err)
			}
			d.internalNetworkPolicy = candidateNetworkPolicy
			d.syncFirewallInternalInterfaces()
			return okResp(req.ID, nil)
		}

		if err := ensureDHCPLeaseFile(d.cfg.DHCPLeasePath); err != nil {
			return errResp(req.ID, "apply_dhcp: prepare leases: "+err.Error())
		}
		if err := networking.WriteDNSMasqConfig(ctx, config, d.cfg.DHCPConfigPath); err != nil {
			return errResp(req.ID, "apply_dhcp: "+err.Error())
		}
		if err := d.applyDHCPUnboundNetworks(ctx, config, snapshot); err != nil {
			return rollback(fmt.Errorf("synchronize VLAN DNS listeners: %w", err))
		}
		if err := d.fw.ApplyInternalNetworkPolicy(candidateNetworkPolicy); err != nil {
			return rollback(fmt.Errorf("apply internal network firewall policy: %w", err))
		}
		if d.cfg.Mode.IsGateway() && !d.cfg.RecoveryLANDHCPEnabled {
			if err := d.syncRecoveryDHCP(true); err != nil {
				return rollback(fmt.Errorf("synchronize recovery policy: %w", err))
			}
		}
		if err := d.sysd.EnableService(ctx, "secentral-dhcp"); err != nil {
			return rollback(fmt.Errorf("enable DHCP boot activation: %w", err))
		}
		// An earlier address flap or invalid runtime may have exhausted the
		// unit's start limit. An explicit, already validated operator change is
		// the recovery boundary: clear the stale counter before starting the new
		// last-known-good candidate instead of requiring a manual systemctl call.
		if err := d.sysd.ResetFailedService(ctx, "secentral-dhcp"); err != nil {
			return rollback(fmt.Errorf("clear DHCP failed state: %w", err))
		}
		if snapshot.serviceActive {
			if err := d.sysd.RestartService(ctx, "secentral-dhcp"); err != nil {
				return rollback(fmt.Errorf("restart DHCP service: %w", err))
			}
		} else if err := d.sysd.StartService(ctx, "secentral-dhcp"); err != nil {
			return rollback(fmt.Errorf("start DHCP service: %w", err))
		}
		if err := d.verifyDHCPRuntime(ctx, true, true); err != nil {
			return rollback(err)
		}
		d.internalNetworkPolicy = candidateNetworkPolicy
		d.syncFirewallInternalInterfaces()
		return okResp(req.ID, nil)

	case "get_suricata_runtime":
		return d.getSuricataRuntime(ctx, req.ID)

	case "get_suricata_alerts":
		var query model.SuricataAlertQuery
		if err := decodePayload(req.Payload, &query); err != nil {
			return errResp(req.ID, "get_suricata_alerts: invalid payload")
		}
		page, err := suricata.QueryAlerts(d.cfg.SuricataPaths.EVEFile, query)
		if err != nil {
			return errResp(req.ID, "get_suricata_alerts: "+err.Error())
		}
		return okResp(req.ID, page)

	case "apply_suricata", "start_suricata":
		d.suricataMu.Lock()
		defer d.suricataMu.Unlock()
		var request model.SuricataApplyRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, req.Action+": invalid payload")
		}
		start := req.Action == "start_suricata"
		if err := d.applySuricata(ctx, request, start); err != nil {
			return errResp(req.ID, req.Action+": "+err.Error())
		}
		return okResp(req.ID, nil)

	case "stop_suricata":
		d.suricataMu.Lock()
		defer d.suricataMu.Unlock()
		var request struct {
			FirewallRules json.RawMessage `json:"firewall_rules"`
		}
		if err := decodePayload(req.Payload, &request); err != nil || len(request.FirewallRules) == 0 {
			return errResp(req.ID, "stop_suricata: invalid firewall rules payload")
		}
		if err := d.stopSuricata(ctx, request.FirewallRules); err != nil {
			return errResp(req.ID, "stop_suricata: "+err.Error())
		}
		return okResp(req.ID, nil)

	case "update_suricata_rules":
		d.suricataMu.Lock()
		defer d.suricataMu.Unlock()
		var request model.SuricataRulesUpdateRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "update_suricata_rules: invalid payload")
		}
		result, err := d.updateSuricataRules(ctx, request)
		if err != nil {
			return errResp(req.ID, "update_suricata_rules: "+err.Error())
		}
		return okResp(req.ID, result)

	case "start_unbound":
		d.unboundMu.Lock()
		defer d.unboundMu.Unlock()
		var config map[string]string
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "start_unbound: invalid config payload")
		}
		if err := d.startUnbound(ctx, config, true); err != nil {
			return errResp(req.ID, "start_unbound: "+err.Error())
		}
		return okResp(req.ID, nil)

	case "reload_unbound":
		d.unboundMu.Lock()
		defer d.unboundMu.Unlock()
		var config map[string]string
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "reload_unbound: invalid config payload")
		}
		if err := d.reloadUnbound(ctx, config); err != nil {
			return errResp(req.ID, "reload_unbound: "+err.Error())
		}
		return okResp(req.ID, nil)

	case "stop_unbound":
		d.unboundMu.Lock()
		defer d.unboundMu.Unlock()
		if err := d.stopUnbound(ctx); err != nil {
			return errResp(req.ID, "stop_unbound: "+err.Error())
		}
		return okResp(req.ID, nil)

	case "get_dns_stats":
		stats, err := collectDNSStats(ctx)
		if err != nil {
			return errResp(req.ID, "get_dns_stats: "+err.Error())
		}
		return okResp(req.ID, stats)

	case "get_dns_cache":
		status, err := d.sysd.ServiceStatus(ctx, "unbound")
		if err == nil && status != "active" {
			return okResp(req.ID, emptyDNSCacheSnapshot(time.Now().UTC()))
		}
		cache, err := collectDNSCache(ctx)
		if err != nil {
			return errResp(req.ID, "get_dns_cache: "+err.Error())
		}
		return okResp(req.ID, cache)

	case "service_status":
		var body struct {
			Name string `json:"name"`
		}
		if err := decodePayload(req.Payload, &body); err != nil {
			return errResp(req.ID, "invalid payload")
		}
		status, err := d.sysd.ServiceStatus(ctx, body.Name)
		if err != nil {
			return errResp(req.ID, err.Error())
		}
		return okResp(req.ID, map[string]string{"status": status})

	case "update_blocklists":
		// Feed downloads and parsing can legitimately take over a minute. Keep
		// them out of the global Netlink write lock so metrics, Connections and
		// boot reconciliation remain responsive while remote sources are slow.
		d.blocklistMu.Lock()
		defer d.blocklistMu.Unlock()

		// Parse the incoming lists and overrides
		var payload blocklistUpdatePayload
		if err := decodePayload(req.Payload, &payload); err != nil {
			return errResp(req.ID, "invalid blocklist payload: "+err.Error())
		}

		// Convert to blocklist.ListDef for the fetcher
		var dnsLists, ipLists []blocklist.ListDef
		for _, l := range payload.Lists {
			def := blocklist.ListDef{
				ID:       l.ID,
				Name:     l.Name,
				URL:      l.URL,
				Category: l.Category,
				Format:   parseFormat(l.Format),
			}
			if l.Category == "ip" {
				ipLists = append(ipLists, def)
			} else {
				dnsLists = append(dnsLists, def)
			}
		}

		// Refreshing a manual DNS override must not depend on Internet access.
		// cache_only rebuilds the aggregate from the last-known-good source files;
		// explicit list updates still fetch fresh copies concurrently.
		allLists := append(dnsLists, ipLists...)
		var results []blocklist.FetchResult
		if payload.CacheOnly {
			results = blocklist.FetchAllCached(allLists)
		} else {
			results = blocklist.FetchAll(ctx, allLists, 4)
		}

		// 1. Merge DNS policies with explicit precedence while preserving exact
		// versus subtree semantics from each source format.
		protectedExact := map[string]struct{}{
			"archive.ubuntu.com": {}, "security.ubuntu.com": {},
			"deb.debian.org": {}, "github.com": {},
			"raw.githubusercontent.com": {}, "letsencrypt.org": {}, "lencr.org": {},
			// Protect only shared namespace apexes. Specific malicious tenants such
			// as bad.github.io remain blockable by a more specific RPZ record.
			"amazonaws.com": {}, "cloudfront.net": {}, "azureedge.net": {},
			"googleusercontent.com": {}, "akamai.net": {}, "akamaized.net": {},
			"cloudflare.com": {}, "fastly.net": {}, "appspot.com": {},
			"github.io": {}, "netlify.app": {}, "vercel.app": {},
			"pages.dev": {}, "storage.googleapis.com": {},
		}
		protectedSubtrees := map[string]struct{}{
			"pool.ntp.org": {},
		}
		manualWhitelist := make(map[string]struct{})
		manualBlacklist := make(map[string]struct{})
		for _, override := range payload.Overrides {
			var (
				domain string
				err    error
			)
			switch override.Type {
			case "white":
				domain, err = blocklist.NormalizeDomainForPassthru(override.Domain)
				if err == nil {
					manualWhitelist[domain] = struct{}{}
				}
			case "black":
				domain, err = blocklist.NormalizeDomain(override.Domain)
				if err == nil {
					manualBlacklist[domain] = struct{}{}
				}
			default:
				err = fmt.Errorf("unsupported override type %q", override.Type)
			}
			if err != nil {
				return errResp(req.ID, fmt.Sprintf("invalid DNS override %q (%s): %v", override.Domain, override.Type, err))
			}
		}

		var allCIDRs []string
		var nativeBlocks, nativeExceptions, browserBlocks, browserImportant, browserExceptions blocklist.DomainRules
		maxAggregateDNSRules := getenvInt("SECENTRAL_BLOCKLIST_MAX_AGGREGATE_RULES", 3_000_000, 10_000, 20_000_000)
		totalAcceptedDNSRules := 0
		updateResults := make(map[string]int)
		cachedResults := make(map[string]int)
		parserResults := make(map[string]blocklist.ParseStats)
		var fetchErrors []string
		var fetchWarnings []string

		appendRules := func(dst *blocklist.DomainRules, src blocklist.DomainRules) {
			dst.Exact = append(dst.Exact, src.Exact...)
			dst.Descendants = append(dst.Descendants, src.Descendants...)
			dst.Subtrees = append(dst.Subtrees, src.Subtrees...)
		}
		protectOCSP := func(rules blocklist.DomainRules) {
			for _, domain := range rules.Exact {
				if strings.HasPrefix(domain, "ocsp.") {
					protectedExact[domain] = struct{}{}
				}
			}
			for _, domain := range rules.Descendants {
				if strings.HasPrefix(domain, "ocsp.") {
					protectedExact[domain] = struct{}{}
				}
			}
			for _, domain := range rules.Subtrees {
				if strings.HasPrefix(domain, "ocsp.") {
					protectedExact[domain] = struct{}{}
				}
			}
		}

		for _, result := range results {
			if result.Error != nil {
				fetchErrors = append(fetchErrors, result.ListID+": "+result.Error.Error())
				slog.Warn("blocklist fetch error", "list", result.ListID, "err", result.Error)
				continue
			}
			if result.FromCache {
				cachedResults[result.ListID] = result.Count
			} else {
				updateResults[result.ListID] = result.Count
			}
			if result.Warning != "" {
				fetchWarnings = append(fetchWarnings, result.Warning)
				slog.Warn("blocklist source fallback", "list", result.ListID, "warning", result.Warning)
			}
			parserResults[result.ListID] = result.Stats
			totalAcceptedDNSRules += result.Blocks.Count() + result.ImportantBlocks.Count() + result.Exceptions.Count()
			if totalAcceptedDNSRules > maxAggregateDNSRules {
				return errResp(req.ID, fmt.Sprintf(
					"aggregate DNS policy exceeds the safety limit of %d accepted rules; disable one or more very large feeds",
					maxAggregateDNSRules,
				))
			}
			allCIDRs = append(allCIDRs, result.CIDRs...)
			protectOCSP(result.Blocks)
			protectOCSP(result.ImportantBlocks)
			if result.Format.IsBrowserFilter() {
				appendRules(&browserBlocks, result.Blocks)
				appendRules(&browserImportant, result.ImportantBlocks)
				appendRules(&browserExceptions, result.Exceptions)
				continue
			}
			appendRules(&nativeBlocks, result.Blocks)
			appendRules(&nativeExceptions, result.Exceptions)
		}

		if len(fetchErrors) > 0 {
			// The RPZ is an aggregate of every enabled source. Replacing it after a
			// partial download would silently remove protection from failed feeds, so
			// preserve the previous zone and fail the whole transaction.
			return errResp(req.ID, "blocklist update aborted; previous RPZ preserved: "+strings.Join(fetchErrors, "; "))
		}

		sanitizedCIDRs, ipSanitizeStats, err := blocklist.SanitizeIPBlocklistCIDRs(allCIDRs)
		if err != nil {
			return errResp(req.ID, "validate aggregate IP blocklist: "+err.Error())
		}
		allCIDRs = sanitizedCIDRs
		if ipSanitizeStats.SkippedProtected > 0 {
			warning := fmt.Sprintf(
				"%d local, reserved or multicast IP prefixes were ignored because IP blocklists are applied globally; use an explicit firewall rule to block them deliberately",
				ipSanitizeStats.SkippedProtected,
			)
			fetchWarnings = append(fetchWarnings, warning)
			slog.Warn("protected IP prefixes excluded from global blocklist",
				"skipped", ipSanitizeStats.SkippedProtected,
				"accepted", ipSanitizeStats.Accepted)
		}

		policy := blocklist.MergeDNSPolicy(blocklist.DNSPolicyInput{
			NativeBlocks:      nativeBlocks,
			BrowserBlocks:     browserBlocks,
			BrowserImportant:  browserImportant,
			BrowserExceptions: browserExceptions,
			NativeExceptions:  nativeExceptions,
			ManualWhitelist:   mapKeys(manualWhitelist),
			ManualBlacklist:   mapKeys(manualBlacklist),
			ProtectedExact:    mapKeys(protectedExact),
			ProtectedSubtrees: mapKeys(protectedSubtrees),
		})
		policy = blocklist.CompactRPZPolicy(policy)
		maxGeneratedRPZRecords := getenvInt("SECENTRAL_BLOCKLIST_MAX_RPZ_RECORDS", 6_000_000, 10_000, 40_000_000)
		if policy.RecordCount() > maxGeneratedRPZRecords {
			return errResp(req.ID, fmt.Sprintf(
				"aggregate RPZ exceeds the safety limit of %d generated records after compaction; disable one or more very large feeds",
				maxGeneratedRPZRecords,
			))
		}

		slog.Info("blocklists fetched and merged",
			"dns_block_exact", len(policy.BlockExact),
			"dns_block_descendants", len(policy.BlockDescendants),
			"dns_block_subtrees", len(policy.BlockSubtrees),
			"dns_passthru_exact", len(policy.PassthruExact),
			"dns_passthru_subtrees", len(policy.PassthruSubtrees),
			"dns_passthru_descendants", len(policy.PassthruDescendants),
			"ip_cidrs", len(allCIDRs),
			"errors", len(fetchErrors),
			"warnings", len(fetchWarnings))
		ipv4CIDRs, ipv6CIDRs := countCIDRFamilies(allCIDRs)

		// 2. Canary checks protect against parser/source failures.
		rpzPath := getenv("SECENTRAL_UNBOUND_RPZ_ZONE", "/var/lib/unbound/secentral/rpz/secentral.rpz")
		rpzName := getenv("SECENTRAL_UNBOUND_RPZ_NAME", "secentral.rpz")
		snapshotPath := getenv("SECENTRAL_BLOCKLIST_SNAPSHOT", "/var/lib/secentral/blocklist-domain-count")
		policySignature := blocklistPolicySignature(
			allLists,
			manualWhitelist,
			manualBlacklist,
		)
		oldCanary, comparableCanary, canaryReadErr := readBlocklistCanaryState(snapshotPath)
		if canaryReadErr != nil {
			slog.Warn("read blocklist canary state", "path", snapshotPath, "err", canaryReadErr)
		}

		newCount := policy.BlockDomainCount()
		// An empty source set is an explicit request to clear stale downloaded
		// policy. Do not let the normal feed-regression canary prevent that
		// administrative operation; manual overrides remain in the policy.
		intentionalFeedClear := len(dnsLists) == 0
		samePolicyInputs := comparableCanary &&
			oldCanary.PolicySignature == policySignature
		if canaryErr := blocklistCanaryCountError(
			oldCanary,
			comparableCanary,
			newCount,
			policySignature,
			intentionalFeedClear,
		); canaryErr != nil {
			slog.Error(canaryErr.Error())
			return errResp(req.ID, canaryErr.Error())
		}
		if oldCanary.DomainCount > 0 && !intentionalFeedClear && !samePolicyInputs {
			slog.Info("recalibrating blocklist canary after policy input change",
				"previous_domains", oldCanary.DomainCount,
				"current_domains", newCount,
				"legacy_snapshot", !comparableCanary)
		}

		for _, domain := range append(append([]string(nil), policy.BlockExact...), policy.BlockSubtrees...) {
			if _, protected := protectedExact[domain]; protected || blocklist.CoveredBySubtree(domain, protectedSubtrees) ||
				blocklist.CoveredBySubtree(domain, manualWhitelist) {
				errMsg := fmt.Sprintf("Canary Check Failed: domínio protegido %q encontrado no conjunto final", domain)
				slog.Error(errMsg)
				return errResp(req.ID, errMsg)
			}
		}
		for _, domain := range policy.BlockDescendants {
			// Descendants-only does not touch a protected exact apex. It is unsafe
			// only when a protected/whitelisted subtree would itself be covered.
			if blocklist.CoveredBySubtree(domain, protectedSubtrees) ||
				blocklist.CoveredBySubtree(domain, manualWhitelist) {
				errMsg := fmt.Sprintf("Canary Check Failed: descendentes protegidos de %q encontrados no conjunto final", domain)
				slog.Error(errMsg)
				return errResp(req.ID, errMsg)
			}
		}

		return d.commitBlocklistPolicy(ctx, blocklistCommitRequest{
			requestID:       req.ID,
			policy:          policy,
			rpzPath:         rpzPath,
			rpzName:         rpzName,
			snapshotPath:    snapshotPath,
			policySignature: policySignature,
			allCIDRs:        allCIDRs,
			newCount:        newCount,
			ipv4CIDRs:       ipv4CIDRs,
			ipv6CIDRs:       ipv6CIDRs,
			ipSanitizeStats: ipSanitizeStats,
			updateResults:   updateResults,
			cachedResults:   cachedResults,
			fetchErrors:     fetchErrors,
			fetchWarnings:   fetchWarnings,
			parserResults:   parserResults,
		})

	default:
		return errResp(req.ID, "unknown action: "+req.Action)
	}
}
