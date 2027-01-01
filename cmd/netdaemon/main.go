// cmd/netdaemon/main.go — Net-Daemon entrypoint.
//
// The binary remains the only process allowed to mutate kernel and protected
// system state. Domain-specific implementation is split into files in this
// package without changing the executable, contracts or runtime order.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/google/nftables"
	"github.com/secentral/secentral/internal/blocklist"
	"github.com/secentral/secentral/internal/netlink"
)

func parseFormat(s string) blocklist.Format {
	switch s {
	case "ublock":
		return blocklist.FormatUBlock
	case "adguard":
		return blocklist.FormatAdGuard
	case "hosts":
		return blocklist.FormatHosts
	case "domains":
		return blocklist.FormatDomains
	case "domains_wildcard", "domainswild", "wildcard":
		return blocklist.FormatDomainsWildcard
	case "regex":
		return blocklist.FormatRegex
	case "unbound":
		return blocklist.FormatUnbound
	case "cidr":
		return blocklist.FormatCIDR
	case "rpz":
		return blocklist.FormatRPZ
	case "auto":
		return blocklist.FormatAuto
	default:
		return blocklist.FormatAuto
	}
}

// ── UDS server ────────────────────────────────────────────────

func runServer(ctx context.Context, cfg Config, disp *Dispatcher) error {
	// Remove stale socket from a previous crash
	if err := os.Remove(cfg.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		return err
	}

	// Only the dedicated secentral group may access the privileged IPC socket.
	if err := os.Chmod(cfg.SocketPath, 0660); err != nil {
		ln.Close()
		return err
	}
	if cfg.SocketGID > 0 {
		if err := os.Chown(cfg.SocketPath, -1, cfg.SocketGID); err != nil {
			ln.Close()
			return err
		}
	}
	slog.Info("socket permissions set", "path", cfg.SocketPath, "mode", "0660", "gid", cfg.SocketGID)

	slog.Info("net-daemon listening", "socket", cfg.SocketPath, "mode", cfg.Mode, "manager_uid", cfg.ManagerUID)

	// Keep Unbound statistics warm independently of get_metrics so Dashboard
	// DNS cards stay current without delaying the realtime telemetry path.
	go disp.runDNSPolicyCollector(ctx)

	// Context-aware accept loop
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break // graceful shutdown
			}
			slog.Error("accept error", "err", err)
			continue
		}
		if err := authorizeIPCPeer(conn, cfg.ManagerUID); err != nil {
			slog.Warn("rejected IPC peer", "err", err)
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			handleConn(ctx, c, disp)
		}(conn)
	}

	wg.Wait()
	return nil
}

// authorizeIPCPeer verifies Linux SO_PEERCRED in addition to the socket file's
// group permissions. Group membership alone is not sufficient for a privileged
// control plane: only the configured Manager UID (and root, which can already
// control the machine) may issue Net-Daemon actions.
func authorizeIPCPeer(conn net.Conn, managerUID int) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("unexpected IPC connection type %T", conn)
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("read IPC peer credentials: %w", err)
	}
	var credentials *syscall.Ucred
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		credentials, controlErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("access IPC socket descriptor: %w", err)
	}
	if controlErr != nil {
		return fmt.Errorf("read IPC peer credentials: %w", controlErr)
	}
	if credentials == nil {
		return errors.New("IPC peer credentials are unavailable")
	}
	peerUID := int(credentials.Uid)
	if !isAuthorizedIPCUID(peerUID, managerUID) {
		return fmt.Errorf("unauthorized IPC UID %d (expected %d)", peerUID, managerUID)
	}
	return nil
}

func isAuthorizedIPCUID(peerUID, managerUID int) bool {
	return peerUID == 0 || peerUID == managerUID
}

const maxIPCRequestBytes = 4 << 20

// readIPCRequestFrame consumes the complete write side of a one-request UDS
// connection. The Manager half-closes after Encode, allowing the daemon to
// prove that there is exactly one bounded JSON document before dispatching a
// root-owned action.
func readIPCRequestFrame(r io.Reader) (Request, error) {
	frame, err := io.ReadAll(io.LimitReader(r, maxIPCRequestBytes+1))
	if err != nil {
		return Request{}, err
	}
	if len(frame) > maxIPCRequestBytes {
		return Request{}, fmt.Errorf("IPC request exceeds %d bytes", maxIPCRequestBytes)
	}

	trimmed := bytes.TrimSpace(frame)
	if len(trimmed) == 0 {
		return Request{}, errors.New("empty IPC request")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return Request{}, errors.New("request must contain exactly one JSON document")
		}
		return Request{}, fmt.Errorf("trailing IPC request data: %w", err)
	}
	return req, nil
}

func ipcOperationTimeout(action string) time.Duration {
	// Server deadlines deliberately expire before the corresponding Manager
	// client deadlines. That way a normal timeout returns a definitive daemon
	// result instead of leaving a privileged operation running after the HTTP
	// side has already declared failure.
	switch action {
	case "apply_rules":
		return 40 * time.Second
	case "apply_vpn_config":
		return 40 * time.Second
	case "control_vpn":
		return 20 * time.Second
	case "apply_nat", "set_ip_forward", "create_vlan", "delete_vlan",
		"apply_virtual_interface", "delete_virtual_interface", "set_interface",
		"apply_dhcp", "restart_core_services", "get_managed_services", "get_tetragon_overview", "get_lynis_status", "get_chkrootkit_status", "get_audit_journal",
		"get_vpn_overview", "generate_vpn_peer_identity", "stop_unbound":
		return 12 * time.Second
	case "start_unbound", "ensure_unbound", "reconcile_unbound":
		return 35 * time.Second
	case "replace_routes":
		return 8 * time.Second
	case "apply_general_settings", "control_service", "run_diagnostic", "run_tetragon_probe",
		"restore_database", "reload_unbound":
		return 17 * time.Second
	case "get_tetragon_events":
		return 14 * time.Second
	case "connectivity_test", "run_maintenance":
		return 27 * time.Second
	case "get_suricata_runtime":
		return 15 * time.Second
	case "get_suricata_alerts":
		return 25 * time.Second
	case "apply_suricata", "start_suricata":
		return 130 * time.Second
	case "stop_suricata":
		return 70 * time.Second
	case "update_blocklists":
		return 110 * time.Second
	case "update_suricata_rules":
		return 9*time.Minute + 30*time.Second
	case "get_system_updates":
		return 5 * time.Minute
	case "run_lynis_audit":
		return 8 * time.Minute
	case "run_chkrootkit_scan":
		return 10 * time.Minute
	default:
		// High-frequency/read-only actions use the Manager's five-second
		// default; leave one second for the response to cross the socket.
		return 4 * time.Second
	}
}

func shouldAuditIPCAction(action string) bool {
	switch action {
	case "get_metrics", "get_connections", "get_network_state",
		"get_firewall_status", "get_managed_services",
		"get_tetragon_overview", "get_tetragon_events", "get_lynis_status", "get_chkrootkit_status", "get_audit_journal",
		"get_suricata_runtime", "get_suricata_alerts", "get_vpn_overview",
		"get_dns_stats", "get_dns_cache", "service_status", "ensure_unbound":
		return false
	default:
		return true
	}
}

// handleConn reads one Request, dispatches it, writes one Response, closes.
// One connection = one request. No multiplexing needed for IPC. Mutating and
// otherwise security-relevant actions are audit-logged without their payload.
func handleConn(ctx context.Context, conn net.Conn, disp *Dispatcher) {
	defer conn.Close()

	// Reading a local UDS request should be fast. Long actions receive a
	// separate, explicit deadline after the action has been decoded.
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))

	req, err := readIPCRequestFrame(conn)
	if err != nil {
		slog.Warn("decode request", "err", err)
		json.NewEncoder(conn).Encode(errResp("", "decode error: "+err.Error()))
		return
	}
	if req.ID == "" || req.Action == "" {
		json.NewEncoder(conn).Encode(errResp(req.ID, "missing id or action"))
		return
	}

	operationTimeout := ipcOperationTimeout(req.Action)
	_ = conn.SetDeadline(time.Now().Add(operationTimeout + 10*time.Second))
	operationCtx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	started := time.Now()
	resp := disp.Handle(operationCtx, req)
	if shouldAuditIPCAction(req.Action) {
		attrs := []any{
			"req_id", req.ID,
			"action", req.Action,
			"ok", resp.OK,
			"duration_ms", time.Since(started).Milliseconds(),
		}
		if !resp.OK && resp.Error != "" {
			attrs = append(attrs, "error", resp.Error)
		}
		slog.Info("privileged IPC action", attrs...)
	}
	if err := json.NewEncoder(conn).Encode(resp); err != nil {
		slog.Warn("encode response", "err", err, "req_id", req.ID)
	}
}

// ── Capability check ──────────────────────────────────────────

// checkCapabilities verifies we have CAP_NET_ADMIN before doing anything.
// This gives a clear error instead of a cryptic "permission denied" from Netlink.
// NOTE: This is a heuristic — a proper check uses golang.org/x/sys/unix.
func checkCapabilities() {
	if runtime.GOOS != "linux" {
		slog.Warn("not running on Linux — capability checks skipped")
		return
	}

	// CHECK 1: Netlink (nftables) needs CAP_NET_ADMIN.
	// We try to open a dummy nftables connection.
	c, err := nftables.New()
	if err != nil {
		slog.Error("CRITICAL: Missing CAP_NET_ADMIN. Net-Daemon cannot control nftables.", "err", err)
		slog.Error("The supported deployment runs secentral-netdaemon as root under its hardened systemd unit; do not add file capabilities")
		os.Exit(1)
	}
	_ = c

	// CHECK 2: Syctl writes need CAP_NET_ADMIN.
	f, err := os.OpenFile("/proc/sys/net/ipv4/ip_forward", os.O_WRONLY, 0)
	if err != nil {
		slog.Error("CRITICAL: Cannot write to /proc/sys/net/ipv4/ip_forward. Missing CAP_NET_ADMIN?", "err", err)
		os.Exit(1)
	}
	f.Close()
}

// ── Bootstrap ─────────────────────────────────────────────────

func bootstrap(cfg Config, disp *Dispatcher) error {
	if err := ensurePrivilegedStateDir(cfg.PrivilegedStateDir); err != nil {
		return fmt.Errorf("prepare privileged state directory: %w", err)
	}
	if enabled, found, err := loadRecoveryLANDHCPState(cfg.PrivilegedStateDir); err != nil {
		return fmt.Errorf("load recovery LAN DHCP state: %w", err)
	} else if found {
		disp.cfg.RecoveryLANDHCPEnabled = enabled
		slog.Info("restored persisted recovery LAN DHCP state", "enabled", enabled)
	}
	// Ensure nf_conntrack kernel module is loaded so /proc/net/nf_conntrack exists.
	// This is required for the live connections tab to work. Failure is non-fatal.
	netlink.EnsureConntrack()

	slog.Info("applying IP forwarding state for operating mode", "mode", cfg.Mode, "enabled", cfg.Mode.IsGateway())
	if err := disp.fw.SetIPForward(cfg.Mode.IsGateway()); err != nil {
		return err
	}
	if cfg.Mode.IsHost() {
		// Enforce the Host-mode invariant at every boot, including upgrades from
		// releases that could leave the DHCP unit enabled after a mode change.
		if status, _ := disp.sysd.ServiceStatus(context.Background(), "secentral-dhcp"); status == "active" {
			if err := disp.sysd.StopService(context.Background(), "secentral-dhcp"); err != nil {
				return fmt.Errorf("disable DHCP runtime in Host mode: %w", err)
			}
		}
		if err := disp.sysd.DisableService(context.Background(), "secentral-dhcp"); err != nil {
			return fmt.Errorf("disable DHCP boot activation in Host mode: %w", err)
		}
	}
	// Preserve a healthy live dataplane across a Net-Daemon restart. If the
	// essential table/chains/policies are absent or unsafe, immediately restore
	// the persisted fail-closed bootstrap instead of creating an empty table.
	status, statusErr := disp.fw.Status()
	if statusErr != nil {
		slog.Error("could not inspect nftables dataplane; applying fail-closed recovery", "err", statusErr)
		status = "unknown"
	}
	if status != "active" {
		slog.Warn("nftables dataplane is not structurally healthy; applying fail-closed recovery", "status", status)
		if err := disp.applyFailClosedRecovery(); err != nil {
			return fmt.Errorf("restore fail-closed nftables recovery: %w", err)
		}
		disp.firewallStatusMu.Lock()
		disp.firewallSafeMode = true
		disp.firewallStatusMu.Unlock()
	} else {
		slog.Info("nftables dataplane is structurally healthy; preserving live rules across Net-Daemon restart")
	}
	ipStatePath := getenv("SECENTRAL_IP_BLOCKLIST_STATE", "/var/lib/secentral/blocklist/ip-cidrs.txt")
	if cidrs, err := blocklist.ReadIPBlocklistSnapshot(ipStatePath); err != nil {
		slog.Warn("could not read persisted IP blocklist", "path", ipStatePath, "err", err)
	} else {
		sanitized, stats, sanitizeErr := blocklist.SanitizeIPBlocklistCIDRs(cidrs)
		if sanitizeErr != nil {
			slog.Warn("persisted IP blocklist failed safety validation", "path", ipStatePath, "err", sanitizeErr)
		} else if err := disp.fw.ApplyIPBlocklist(sanitized); err != nil {
			slog.Warn("could not restore persisted IP blocklist", "path", ipStatePath, "cidrs", len(sanitized), "err", err)
		} else {
			slog.Info("persisted IP blocklist restored",
				"path", ipStatePath,
				"cidrs", len(sanitized),
				"skipped_protected", stats.SkippedProtected)
		}
	}

	// Fail-closed recovery requires a trustworthy before/after comparison. Startup has no
	// pre-change baseline, so an isolated host must never be classified as a
	// firewall failure merely because public canaries are unreachable.
	baseline := captureConnectivityBaseline()
	if len(baseline.Targets) == 0 {
		slog.Warn("no connectivity canary is reachable; automatic rollback will remain passive until a pre-change baseline is available")
	} else {
		slog.Info("connectivity canary baseline available", "targets", baseline.Targets)
	}

	return nil
}

// ── Main ──────────────────────────────────────────────────────

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	checkCapabilities()
	cfg := loadConfig()

	disp, err := newDispatcher(cfg)
	if err != nil {
		slog.Error("init dispatcher", "err", err)
		os.Exit(1)
	}

	if err := bootstrap(cfg, disp); err != nil {
		slog.Error("bootstrap failed", "err", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	disp.firewallEvents.Start(ctx)
	disp.startInterfaceWatchdog(ctx)

	if err := runServer(ctx, cfg, disp); err != nil && ctx.Err() == nil {
		slog.Error("server error", "err", err)
		os.Exit(1)
	}
	disp.firewallEvents.Wait()

	slog.Info("net-daemon stopped cleanly")
}

// ── Health Check ──────────────────────────────────────────────
