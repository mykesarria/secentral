package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func internalNetworkPolicyFromDHCP(config model.DHCPConfig) model.InternalNetworkFirewallPolicy {
	if !config.Enabled {
		return model.InternalNetworkFirewallPolicy{Interfaces: []string{}}
	}
	seen := make(map[string]struct{}, len(config.Scopes)+1)
	interfaces := make([]string, 0, len(config.Scopes)+1)
	for _, scope := range config.Scopes {
		if !scope.Enabled {
			continue
		}
		name := strings.TrimSpace(scope.Interface)
		if name == "" {
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		interfaces = append(interfaces, name)
	}
	if len(config.Scopes) == 0 {
		name := strings.TrimSpace(config.Interface)
		if name != "" {
			interfaces = append(interfaces, name)
		}
	}
	sort.Strings(interfaces)
	return model.InternalNetworkFirewallPolicy{Enabled: len(interfaces) > 0, Interfaces: interfaces}
}

type dhcpRuntimeSnapshot struct {
	configExists    bool
	configData      []byte
	configMode      os.FileMode
	serviceActive   bool
	serviceEnabled  bool
	recoveryEnabled bool
	unboundNetworks unboundFileSnapshot
	unboundActive   bool
}

func dhcpLeaseOwnerIDs() (int, int, error) {
	account, err := user.Lookup("dnsmasq")
	if err != nil {
		return 0, 0, fmt.Errorf("lookup dnsmasq account: %w", err)
	}
	group, err := user.LookupGroup("secentral")
	if err != nil {
		return 0, 0, fmt.Errorf("lookup secentral group: %w", err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse dnsmasq uid %q: %w", account.Uid, err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse secentral gid %q: %w", group.Gid, err)
	}
	return uid, gid, nil
}

func ensureDHCPLeaseFileOwned(path string, uid, gid int) error {
	path = filepath.Clean(path)
	if path == "." || !filepath.IsAbs(path) {
		return fmt.Errorf("DHCP lease path must be absolute")
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect DHCP lease directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fmt.Errorf("DHCP lease directory %q must be a real directory", dir)
	}
	stat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inspect DHCP lease directory ownership")
	}
	// The installer dedicates this directory to dnsmasq. Refuse to silently
	// chown an arbitrary custom directory; an ownership mismatch is drift that
	// should be repaired explicitly by installation/maintenance.
	if int(stat.Uid) != uid {
		return fmt.Errorf("DHCP lease directory %q owner uid is %d, expected %d", dir, stat.Uid, uid)
	}
	if dirInfo.Mode().Perm()&0300 != 0300 {
		return fmt.Errorf("DHCP lease directory %q is not owner-writable/traversable", dir)
	}

	leaseInfo, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		f, createErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
		if createErr != nil {
			return fmt.Errorf("create DHCP lease file: %w", createErr)
		}
		if closeErr := f.Close(); closeErr != nil {
			return fmt.Errorf("close DHCP lease file: %w", closeErr)
		}
	case err != nil:
		return fmt.Errorf("inspect DHCP lease file: %w", err)
	case leaseInfo.Mode()&os.ModeSymlink != 0 || !leaseInfo.Mode().IsRegular():
		return fmt.Errorf("DHCP lease path %q must be a regular file and not a symlink", path)
	}

	// Development reinstalls can leave an otherwise valid lease database owned
	// by root or the Manager account. Preserve its contents while repairing only
	// ownership and mode so dnsmasq can reopen it after dropping privileges.
	leaseInfo, err = os.Lstat(path)
	if err != nil {
		return fmt.Errorf("reinspect DHCP lease file: %w", err)
	}
	leaseStat, ok := leaseInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inspect DHCP lease ownership")
	}
	if int(leaseStat.Uid) != uid || int(leaseStat.Gid) != gid {
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("set DHCP lease ownership: %w", err)
		}
	}
	if err := os.Chmod(path, 0640); err != nil {
		return fmt.Errorf("set DHCP lease mode: %w", err)
	}
	return nil
}

func ensureDHCPLeaseFile(path string) error {
	uid, gid, err := dhcpLeaseOwnerIDs()
	if err != nil {
		return err
	}
	return ensureDHCPLeaseFileOwned(path, uid, gid)
}

func (d *Dispatcher) snapshotDHCPRuntime(ctx context.Context) (dhcpRuntimeSnapshot, error) {
	snapshot := dhcpRuntimeSnapshot{recoveryEnabled: d.cfg.RecoveryLANDHCPEnabled}

	info, err := os.Stat(d.cfg.DHCPConfigPath)
	switch {
	case err == nil:
		data, readErr := os.ReadFile(d.cfg.DHCPConfigPath)
		if readErr != nil {
			return snapshot, fmt.Errorf("read current DHCP configuration: %w", readErr)
		}
		snapshot.configExists = true
		snapshot.configData = data
		snapshot.configMode = info.Mode().Perm()
	case errors.Is(err, os.ErrNotExist):
		// A first-time enable has no on-disk LKG yet.
	default:
		return snapshot, fmt.Errorf("inspect current DHCP configuration: %w", err)
	}

	status, err := d.sysd.ServiceStatus(ctx, "secentral-dhcp")
	if err != nil {
		return snapshot, fmt.Errorf("read DHCP service state: %w", err)
	}
	snapshot.serviceActive = status == "active"

	enabled, err := d.sysd.ServiceEnabled(ctx, "secentral-dhcp")
	if err != nil {
		return snapshot, fmt.Errorf("read DHCP boot enablement: %w", err)
	}
	snapshot.serviceEnabled = enabled
	snapshot.unboundNetworks, err = snapshotUnboundConfigPath(unboundNetworksConfigPath)
	if err != nil {
		return snapshot, fmt.Errorf("snapshot Unbound network listeners: %w", err)
	}
	unboundStatus, unboundStatusErr := d.sysd.ServiceStatus(ctx, "unbound")
	snapshot.unboundActive = unboundStatusErr == nil && unboundStatus == "active"
	return snapshot, nil
}

func dhcpLocalResolverGateways(config model.DHCPConfig) []string {
	if !config.Enabled {
		return nil
	}
	seen := make(map[string]struct{})
	result := make([]string, 0, len(config.Scopes))
	for _, scope := range config.Scopes {
		if !scope.Enabled {
			continue
		}
		gateway := strings.TrimSpace(scope.Gateway)
		usesLocal := len(scope.DNS) == 0
		for _, server := range scope.DNS {
			usesLocal = usesLocal || strings.TrimSpace(server) == gateway
		}
		if !usesLocal || net.ParseIP(gateway).To4() == nil {
			continue
		}
		if _, exists := seen[gateway]; exists {
			continue
		}
		seen[gateway] = struct{}{}
		result = append(result, gateway)
	}
	sort.Strings(result)
	return result
}

// dhcpNetworkGateways returns the appliance address on every enabled DHCP
// network, whichever DNS server that network advertises.
func dhcpNetworkGateways(config model.DHCPConfig) []string {
	if !config.Enabled {
		return nil
	}
	var result []string
	for _, scope := range config.Scopes {
		gateway := strings.TrimSpace(scope.Gateway)
		if scope.Enabled && net.ParseIP(gateway).To4() != nil {
			result = append(result, gateway)
		}
	}
	sort.Strings(result)
	return slices.Compact(result)
}

func existingUnboundListenerAddresses() map[string]struct{} {
	result := make(map[string]struct{})
	fragments, _ := filepath.Glob(filepath.Join(unboundIncludeDirectory, "*.conf"))
	for _, path := range fragments {
		if filepath.Clean(path) == filepath.Clean(unboundNetworksConfigPath) {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			fields := strings.Fields(strings.SplitN(scanner.Text(), "#", 2)[0])
			if len(fields) == 2 && fields[0] == "interface:" {
				address := strings.SplitN(fields[1], "@", 2)[0]
				if net.ParseIP(address) != nil {
					result[address] = struct{}{}
				}
			}
		}
		_ = file.Close()
	}
	return result
}

// renderDHCPUnboundNetworks also covers networks that advertise an external
// DNS server: DNS Anti-Bypass redirects their queries to this address.
func renderDHCPUnboundNetworks(config model.DHCPConfig) []byte {
	existing := existingUnboundListenerAddresses()
	var output bytes.Buffer
	for _, gateway := range dhcpNetworkGateways(config) {
		if _, duplicate := existing[gateway]; duplicate {
			continue
		}
		if output.Len() == 0 {
			output.WriteString("# Managed by SECENTRAL from enabled DHCP networks.\nserver:\n    ip-freebind: yes\n")
		}
		fmt.Fprintf(&output, "    interface: %s\n", gateway)
	}
	return output.Bytes()
}

func installDHCPUnboundNetworks(content []byte) error {
	if len(content) == 0 {
		if err := os.Remove(unboundNetworksConfigPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove obsolete Unbound network listeners: %w", err)
		}
		return nil
	}
	if err := replaceDHCPConfigAtomically(unboundNetworksConfigPath, content, 0640); err != nil {
		return fmt.Errorf("install Unbound network listeners: %w", err)
	}
	if gid, err := unboundGroupGID(); err == nil {
		if err := os.Chown(unboundNetworksConfigPath, 0, gid); err != nil {
			return fmt.Errorf("set Unbound network listener ownership: %w", err)
		}
	}
	return nil
}

func (d *Dispatcher) applyDHCPUnboundNetworks(ctx context.Context, config model.DHCPConfig, snapshot dhcpRuntimeSnapshot) error {
	gateways := dhcpLocalResolverGateways(config)
	if len(gateways) > 0 && !snapshot.unboundActive {
		return errors.New("the local Unbound resolver must be active before DHCP can advertise a VLAN gateway as DNS")
	}
	candidate := renderDHCPUnboundNetworks(config)
	unchanged := (!snapshot.unboundNetworks.exists && len(candidate) == 0) ||
		(snapshot.unboundNetworks.exists && bytes.Equal(snapshot.unboundNetworks.data, candidate))
	if unchanged {
		return nil
	}
	if err := installDHCPUnboundNetworks(candidate); err != nil {
		return err
	}
	if !snapshot.unboundActive {
		return nil
	}
	if err := validateUnboundConfig(ctx); err != nil {
		return fmt.Errorf("validate VLAN DNS listeners: %w", err)
	}
	if err := d.sysd.RestartService(ctx, "unbound"); err != nil {
		return fmt.Errorf("restart Unbound for VLAN listeners: %w", err)
	}
	return nil
}

func replaceDHCPConfigAtomically(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return fmt.Errorf("create DHCP configuration directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dnsmasq-dhcp-rollback-*.conf")
	if err != nil {
		return fmt.Errorf("create DHCP rollback file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if mode == 0 {
		mode = 0640
	}
	if err := tmp.Chmod(mode.Perm()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set DHCP rollback mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write DHCP rollback file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync DHCP rollback file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close DHCP rollback file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("restore DHCP configuration: %w", err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open DHCP configuration directory: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync DHCP configuration directory: %w", err)
	}
	return nil
}

func (d *Dispatcher) restoreDHCPRuntime(ctx context.Context, snapshot dhcpRuntimeSnapshot) error {
	var rollbackErrors []error

	if snapshot.configExists {
		if err := replaceDHCPConfigAtomically(d.cfg.DHCPConfigPath, snapshot.configData, snapshot.configMode); err != nil {
			rollbackErrors = append(rollbackErrors, err)
		}
	} else if err := os.Remove(d.cfg.DHCPConfigPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("remove newly-created DHCP configuration: %w", err))
	}
	if err := restoreUnboundConfigFile(unboundNetworksConfigPath, snapshot.unboundNetworks, installDHCPUnboundNetworks); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("restore Unbound network listeners: %w", err))
	} else if snapshot.unboundActive {
		if err := d.sysd.RestartService(ctx, "unbound"); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restart restored Unbound resolver: %w", err))
		}
	}

	if d.cfg.Mode.IsGateway() && d.cfg.RecoveryLANDHCPEnabled != snapshot.recoveryEnabled {
		if err := d.syncRecoveryDHCP(snapshot.recoveryEnabled); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore recovery DHCP policy: %w", err))
		}
	}

	if snapshot.serviceEnabled {
		if err := d.sysd.EnableService(ctx, "secentral-dhcp"); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore DHCP boot enablement: %w", err))
		}
	} else if err := d.sysd.DisableService(ctx, "secentral-dhcp"); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("restore DHCP boot disablement: %w", err))
	}

	status, _ := d.sysd.ServiceStatus(ctx, "secentral-dhcp")
	if snapshot.serviceActive {
		if err := d.sysd.ResetFailedService(ctx, "secentral-dhcp"); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("clear DHCP failed state for rollback: %w", err))
		}
		var err error
		if status == "active" {
			err = d.sysd.RestartService(ctx, "secentral-dhcp")
		} else {
			err = d.sysd.StartService(ctx, "secentral-dhcp")
		}
		if err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore active DHCP runtime: %w", err))
		}
	} else if status != "inactive" {
		// A failed/activating service with Restart=on-failure is not equivalent to
		// the previously inactive runtime. Stop it explicitly so rollback cannot
		// leave a restart storm behind.
		if err := d.sysd.StopService(ctx, "secentral-dhcp"); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore inactive DHCP runtime: %w", err))
		}
	}

	return errors.Join(rollbackErrors...)
}

func (d *Dispatcher) verifyDHCPRuntime(ctx context.Context, wantActive, wantEnabled bool) error {
	enabled, err := d.sysd.ServiceEnabled(ctx, "secentral-dhcp")
	if err != nil {
		return fmt.Errorf("read DHCP boot state: %w", err)
	}
	if enabled != wantEnabled {
		return fmt.Errorf("DHCP boot enablement is %t, expected %t", enabled, wantEnabled)
	}

	checkStatus := func() error {
		status, statusErr := d.sysd.ServiceStatus(ctx, "secentral-dhcp")
		if statusErr != nil {
			return fmt.Errorf("read DHCP runtime state: %w", statusErr)
		}
		if (status == "active") != wantActive {
			return fmt.Errorf("DHCP runtime state is %q, expected active=%t", status, wantActive)
		}
		return nil
	}
	if err := checkStatus(); err != nil {
		return err
	}
	if !wantActive {
		return nil
	}

	// systemd can report Type=simple active before dnsmasq has dropped
	// privileges and opened its lease database/listeners. The physical Gateway
	// test exposed exactly that race: IPC returned success and dnsmasq exited
	// milliseconds later. Require the unit to remain active across a bounded
	// startup window before committing the DHCP transaction.
	timer := time.NewTimer(1500 * time.Millisecond)
	defer timer.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := checkStatus(); err != nil {
				return err
			}
		case <-timer.C:
			return checkStatus()
		}
	}
}
