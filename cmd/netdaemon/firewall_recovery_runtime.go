// Runtime recovery helpers shared by firewall and DHCP reconciliation.
package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/secentral/secentral/internal/model"
)

func (d *Dispatcher) applyFailClosedRecovery() error {
	if path := strings.TrimSpace(d.cfg.RecoveryNftablesPath); path != "" {
		if err := applyRecoveryFirewallFile(path); err == nil {
			slog.Error("persisted fail-closed recovery firewall activated", "path", path)
			return nil
		} else {
			slog.Error("persisted recovery firewall could not be applied; using minimal kernel fallback", "path", path, "err", err)
		}
	}
	return d.fw.ApplySafeMode()
}

func (d *Dispatcher) syncRecoveryDHCP(enabled bool) error {
	d.firewallStatusMu.RLock()
	payload := append(json.RawMessage(nil), d.lastFirewallPayload...)
	d.firewallStatusMu.RUnlock()
	if len(payload) == 0 {
		return fmt.Errorf("no confirmed firewall policy is available to synchronize recovery DHCP")
	}
	var rules []model.FirewallRule
	if err := json.Unmarshal(payload, &rules); err != nil {
		return fmt.Errorf("decode confirmed firewall policy: %w", err)
	}
	previous := d.cfg.RecoveryLANDHCPEnabled
	d.cfg.RecoveryLANDHCPEnabled = enabled
	if err := persistRecoveryFirewall(d.cfg.RecoveryNftablesPath, d.cfg, rules); err != nil {
		d.cfg.RecoveryLANDHCPEnabled = previous
		return err
	}
	if err := persistRecoveryLANDHCPState(d.cfg.PrivilegedStateDir, enabled); err != nil {
		d.cfg.RecoveryLANDHCPEnabled = previous
		if rollbackErr := persistRecoveryFirewall(d.cfg.RecoveryNftablesPath, d.cfg, rules); rollbackErr != nil {
			return fmt.Errorf("persist recovery DHCP state: %v; rollback recovery firewall: %w", err, rollbackErr)
		}
		return fmt.Errorf("persist recovery DHCP state: %w", err)
	}
	return nil
}
