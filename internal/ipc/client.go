// Package ipc provides the Manager-side client for talking to the
// Net-Daemon over a Unix Domain Socket.
//
// Security guarantees:
//   - The UDS file is created by Net-Daemon with mode 0660, owned by
//     group "secentral". Only the Manager process (same group) can connect.
//   - Messages are JSON-encoded structs — no shell strings.
//   - Each request carries a UUID for correlation and audit logging.
//   - Requests time out after a configurable deadline (default 5s).
package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/secentral/secentral/internal/model"
)

const (
	defaultTimeout      = 5 * time.Second
	maxIPCResponseBytes = 32 << 20
)

// DaemonAction mirrors model.DaemonAction to avoid circular imports.
type DaemonAction = string

// Request is sent Manager → Net-Daemon.
type Request struct {
	ID      string          `json:"id"`
	Action  DaemonAction    `json:"action"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Response is received Net-Daemon → Manager.
type Response struct {
	ID      string          `json:"id"`
	OK      bool            `json:"ok"`
	Error   string          `json:"error,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Client is the Manager's handle to the Net-Daemon socket.
type Client struct {
	socketPath string
	timeout    time.Duration
}

func NewClient(socketPath string) *Client {
	return &Client{socketPath: socketPath, timeout: defaultTimeout}
}

func (c *Client) WithTimeout(d time.Duration) *Client {
	// Return an immutable copy. The same client is shared by HTTP handlers,
	// schedulers and background workers; mutating its timeout caused data races
	// and allowed a long blocklist timeout to leak into unrelated requests.
	return &Client{socketPath: c.socketPath, timeout: d}
}

// Send dispatches an action with an optional payload and returns the daemon's response.
// It opens a fresh connection per call — the daemon is not a long-lived session.
func (c *Client) Send(ctx context.Context, action DaemonAction, payload any) (*Response, error) {
	var rawPayload json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("ipc: marshal payload: %w", err)
		}
		rawPayload = b
	}

	req := Request{
		ID:      uuid.NewString(),
		Action:  action,
		Payload: rawPayload,
	}

	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return nil, fmt.Errorf("ipc: dial %s: %w", c.socketPath, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(c.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("ipc: set deadline: %w", err)
	}

	// DialContext only covers connection establishment. Once connected, make
	// cancellation of the caller interrupt any blocked UDS read/write too.
	cancelWatchDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-cancelWatchDone:
		}
	}()
	defer close(cancelWatchDone)

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("ipc: encode request: %w", ctxErr)
		}
		return nil, fmt.Errorf("ipc: encode request: %w", err)
	}

	// Signal the end of the one-request IPC frame without closing the read
	// side of the Unix socket. The Net-Daemon validates that no second JSON
	// document follows the request before dispatching it; without a half-close,
	// both peers wait for each other until their deadlines expire.
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, fmt.Errorf("ipc: unexpected unix connection type %T", conn)
	}
	if err := unixConn.CloseWrite(); err != nil {
		return nil, fmt.Errorf("ipc: close request stream: %w", err)
	}

	resp, err := decodeResponse(conn)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("ipc: decode response: %w", ctxErr)
		}
		return nil, fmt.Errorf("ipc: decode response: %w", err)
	}

	if resp.ID != req.ID {
		return nil, fmt.Errorf("ipc: response ID mismatch (got %s, want %s)", resp.ID, req.ID)
	}

	return &resp, nil
}

func decodeResponse(r io.Reader) (Response, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxIPCResponseBytes+1))
	if err != nil {
		return Response{}, err
	}
	if len(data) > maxIPCResponseBytes {
		return Response{}, fmt.Errorf("response exceeds %d bytes", maxIPCResponseBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return Response{}, errors.New("empty response")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var resp Response
	if err := dec.Decode(&resp); err != nil {
		return Response{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return Response{}, errors.New("response must contain exactly one JSON document")
		}
		return Response{}, fmt.Errorf("trailing response data: %w", err)
	}
	return resp, nil
}

// ApplyRules sends a desired firewall state to the daemon.
// The daemon performs an atomic nftables flush + reload via Netlink.
func (c *Client) ApplyRules(ctx context.Context, rules any) error {
	resp, err := c.WithTimeout(45*time.Second).Send(ctx, "apply_rules", rules)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

// PreviewRules applies a candidate firewall policy without committing it as the
// recovery/last-known-good policy. Net-Daemon rolls it back automatically when
// the confirmation deadline expires.
func (c *Client) PreviewRules(ctx context.Context, changeID string, timeout time.Duration, rules any) error {
	seconds := int(timeout.Round(time.Second) / time.Second)
	resp, err := c.WithTimeout(45*time.Second).Send(ctx, "preview_rules", map[string]any{
		"change_id":       changeID,
		"timeout_seconds": seconds,
		"rules":           rules,
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

func (c *Client) ConfirmRules(ctx context.Context, changeID string) error {
	resp, err := c.WithTimeout(15*time.Second).Send(ctx, "confirm_rules", map[string]string{"change_id": changeID})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

func (c *Client) CancelRules(ctx context.Context, changeID string) error {
	resp, err := c.WithTimeout(15*time.Second).Send(ctx, "cancel_rules", map[string]string{"change_id": changeID})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

// ApplyNAT sends a desired NAT/port-forward state.
func (c *Client) ApplyNAT(ctx context.Context, natRules any) error {
	resp, err := c.WithTimeout(15*time.Second).Send(ctx, "apply_nat", natRules)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

// GetMetrics fetches live system and network metrics from the daemon.
func (c *Client) GetFirewallRuntimeStatus(ctx context.Context) (model.FirewallRuntimeStatus, error) {
	resp, err := c.Send(ctx, "get_firewall_status", nil)
	if err != nil {
		return model.FirewallRuntimeStatus{}, err
	}
	if !resp.OK {
		return model.FirewallRuntimeStatus{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var status model.FirewallRuntimeStatus
	if err := json.Unmarshal(resp.Payload, &status); err != nil {
		return model.FirewallRuntimeStatus{}, fmt.Errorf("decode firewall runtime status: %w", err)
	}
	return status, nil
}

func (c *Client) GetMetrics(ctx context.Context) (json.RawMessage, error) {
	resp, err := c.Send(ctx, "get_metrics", nil)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("daemon error: %s", resp.Error)
	}
	return resp.Payload, nil
}

// GetConnections fetches live network flow tracking data from nf_conntrack.
func (c *Client) GetConnections(ctx context.Context) (json.RawMessage, error) {
	resp, err := c.Send(ctx, "get_connections", nil)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("daemon error: %s", resp.Error)
	}
	return resp.Payload, nil
}

func (c *Client) GetNetworkState(ctx context.Context) (model.NetworkSnapshot, error) {
	resp, err := c.WithTimeout(10*time.Second).Send(ctx, "get_network_state", nil)
	if err != nil {
		return model.NetworkSnapshot{}, err
	}
	if !resp.OK {
		return model.NetworkSnapshot{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var snapshot model.NetworkSnapshot
	if err := json.Unmarshal(resp.Payload, &snapshot); err != nil {
		return model.NetworkSnapshot{}, fmt.Errorf("decode network state: %w", err)
	}
	return snapshot, nil
}

func (c *Client) CreateVLAN(ctx context.Context, config model.VLANConfig) error {
	return c.WithTimeout(15*time.Second).sendOK(ctx, "create_vlan", config)
}

func (c *Client) DeleteVLAN(ctx context.Context, name string) error {
	return c.WithTimeout(15*time.Second).sendOK(ctx, "delete_vlan", map[string]string{"name": name})
}

func (c *Client) ApplyVirtualInterface(ctx context.Context, config model.VirtualInterfaceConfig) error {
	return c.WithTimeout(15*time.Second).sendOK(ctx, "apply_virtual_interface", config)
}

func (c *Client) DeleteVirtualInterface(ctx context.Context, name, kind string) error {
	return c.WithTimeout(15*time.Second).sendOK(ctx, "delete_virtual_interface", map[string]string{"name": name, "kind": kind})
}

func (c *Client) SetInterface(ctx context.Context, config model.InterfaceLinkConfig) error {
	return c.WithTimeout(15*time.Second).sendOK(ctx, "set_interface", config)
}

func (c *Client) ReplaceRoutes(ctx context.Context, routes []model.ManagedRoute) error {
	return c.WithTimeout(10*time.Second).sendOK(ctx, "replace_routes", routes)
}

func (c *Client) ApplyDHCP(ctx context.Context, config model.DHCPConfig) error {
	return c.WithTimeout(15*time.Second).sendOK(ctx, "apply_dhcp", config)
}

func (c *Client) GetSuricataRuntime(ctx context.Context) (model.SuricataRuntime, error) {
	resp, err := c.WithTimeout(20*time.Second).Send(ctx, "get_suricata_runtime", nil)
	if err != nil {
		return model.SuricataRuntime{}, err
	}
	if !resp.OK {
		return model.SuricataRuntime{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var runtime model.SuricataRuntime
	if err := json.Unmarshal(resp.Payload, &runtime); err != nil {
		return model.SuricataRuntime{}, fmt.Errorf("decode Suricata runtime: %w", err)
	}
	return runtime, nil
}

func (c *Client) GetSuricataAlerts(ctx context.Context, query model.SuricataAlertQuery) (model.SuricataAlertPage, error) {
	resp, err := c.WithTimeout(30*time.Second).Send(ctx, "get_suricata_alerts", query)
	if err != nil {
		return model.SuricataAlertPage{}, err
	}
	if !resp.OK {
		return model.SuricataAlertPage{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var page model.SuricataAlertPage
	if err := json.Unmarshal(resp.Payload, &page); err != nil {
		return model.SuricataAlertPage{}, fmt.Errorf("decode Suricata alerts: %w", err)
	}
	return page, nil
}

func (c *Client) ApplySuricata(ctx context.Context, config model.SuricataConfig, rules any) error {
	payload, err := suricataApplyPayload(config, rules)
	if err != nil {
		return err
	}
	return c.WithTimeout(150*time.Second).sendOK(ctx, "apply_suricata", payload)
}

func (c *Client) StartSuricata(ctx context.Context, config model.SuricataConfig, rules any) error {
	payload, err := suricataApplyPayload(config, rules)
	if err != nil {
		return err
	}
	return c.WithTimeout(150*time.Second).sendOK(ctx, "start_suricata", payload)
}

func (c *Client) StopSuricata(ctx context.Context, rules any) error {
	rawRules, err := json.Marshal(rules)
	if err != nil {
		return fmt.Errorf("encode firewall rules for Suricata stop: %w", err)
	}
	return c.WithTimeout(90*time.Second).sendOK(ctx, "stop_suricata", map[string]json.RawMessage{
		"firewall_rules": rawRules,
	})
}

func (c *Client) UpdateSuricataRules(
	ctx context.Context,
	sources []string,
	config model.SuricataConfig,
	rules any,
) (model.SuricataRulesUpdateResult, error) {
	rawRules, err := json.Marshal(rules)
	if err != nil {
		return model.SuricataRulesUpdateResult{}, fmt.Errorf("encode firewall rules for Suricata update: %w", err)
	}
	resp, err := c.WithTimeout(10*time.Minute).Send(ctx, "update_suricata_rules", model.SuricataRulesUpdateRequest{
		EnabledSources: sources,
		Config:         config,
		FirewallRules:  rawRules,
	})
	if err != nil {
		return model.SuricataRulesUpdateResult{}, err
	}
	if !resp.OK {
		return model.SuricataRulesUpdateResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.SuricataRulesUpdateResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return model.SuricataRulesUpdateResult{}, fmt.Errorf("decode Suricata update result: %w", err)
	}
	return result, nil
}

func suricataApplyPayload(config model.SuricataConfig, rules any) (model.SuricataApplyRequest, error) {
	rawRules, err := json.Marshal(rules)
	if err != nil {
		return model.SuricataApplyRequest{}, fmt.Errorf("encode firewall rules for Suricata: %w", err)
	}
	return model.SuricataApplyRequest{Config: config, FirewallRules: rawRules}, nil
}

func (c *Client) sendOK(ctx context.Context, action string, payload any) error {
	resp, err := c.Send(ctx, action, payload)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

// ApplyGeneralSystemSettings applies privileged identity, timezone and runtime
// mode settings through the Net-Daemon. The daemon validates the interface
// assignments and writes its environment file atomically before restarting.
func (c *Client) ApplyGeneralSystemSettings(
	ctx context.Context,
	settings model.GeneralSystemSettings,
) (model.GeneralSystemSettingsResult, error) {
	resp, err := c.WithTimeout(20*time.Second).Send(ctx, "apply_general_settings", settings)
	if err != nil {
		return model.GeneralSystemSettingsResult{}, err
	}
	if !resp.OK {
		return model.GeneralSystemSettingsResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.GeneralSystemSettingsResult
	if len(resp.Payload) > 0 {
		if err := json.Unmarshal(resp.Payload, &result); err != nil {
			return model.GeneralSystemSettingsResult{}, fmt.Errorf("decode settings result: %w", err)
		}
	}
	return result, nil
}

func (c *Client) ControlService(ctx context.Context, serviceID, action string) error {
	return c.WithTimeout(20*time.Second).sendOK(ctx, "control_service", model.ServiceControlRequest{
		ServiceID: serviceID,
		Action:    action,
	})
}

// RestartCoreServices schedules the Manager and Net-Daemon restart after all
// dependent services have already been reconciled by their canonical
// Manager-side controllers.
func (c *Client) RestartCoreServices(ctx context.Context) error {
	return c.WithTimeout(15*time.Second).sendOK(ctx, "restart_core_services", nil)
}

// ReconcileUnboundRuntime repairs resolver ownership and reopens the dnstap
// stream when the Manager is restarted while Unbound remains active. It is
// deliberately a no-op when Unbound is inactive.
func (c *Client) ReconcileUnboundRuntime(ctx context.Context, config map[string]string) (model.UnboundRuntimeStatus, error) {
	resp, err := c.WithTimeout(40*time.Second).Send(ctx, "reconcile_unbound", config)
	if err != nil {
		return model.UnboundRuntimeStatus{}, err
	}
	if !resp.OK {
		return model.UnboundRuntimeStatus{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var status model.UnboundRuntimeStatus
	if len(resp.Payload) > 0 {
		if err := json.Unmarshal(resp.Payload, &status); err != nil {
			return model.UnboundRuntimeStatus{}, fmt.Errorf("decode Unbound runtime status: %w", err)
		}
	}
	return status, nil
}

// EnsureUnboundRuntime performs a lightweight desired-state check suitable for
// WAN reconnection monitoring. Unlike boot reconciliation it does not reload a
// healthy Unbound instance or reopen dnstap unnecessarily.
func (c *Client) EnsureUnboundRuntime(ctx context.Context, config map[string]string) (model.UnboundRuntimeStatus, error) {
	resp, err := c.WithTimeout(40*time.Second).Send(ctx, "ensure_unbound", config)
	if err != nil {
		return model.UnboundRuntimeStatus{}, err
	}
	if !resp.OK {
		return model.UnboundRuntimeStatus{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var status model.UnboundRuntimeStatus
	if len(resp.Payload) > 0 {
		if err := json.Unmarshal(resp.Payload, &status); err != nil {
			return model.UnboundRuntimeStatus{}, fmt.Errorf("decode Unbound convergence status: %w", err)
		}
	}
	return status, nil
}

func (c *Client) GetManagedServiceStatuses(ctx context.Context) ([]model.ManagedServiceStatus, error) {
	resp, err := c.WithTimeout(15*time.Second).Send(ctx, "get_managed_services", nil)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var statuses []model.ManagedServiceStatus
	if err := json.Unmarshal(resp.Payload, &statuses); err != nil {
		return nil, fmt.Errorf("decode managed services: %w", err)
	}
	return statuses, nil
}

// GetTetragonOverview retrieves the optional eBPF module readiness view. The
// daemon performs all filesystem and systemd inspection; the Manager never
// touches the Tetragon socket or its root-owned files directly.
func (c *Client) GetTetragonOverview(ctx context.Context) (model.TetragonOverview, error) {
	resp, err := c.WithTimeout(12*time.Second).Send(ctx, "get_tetragon_overview", nil)
	if err != nil {
		return model.TetragonOverview{}, err
	}
	if !resp.OK {
		return model.TetragonOverview{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var overview model.TetragonOverview
	if err := json.Unmarshal(resp.Payload, &overview); err != nil {
		return model.TetragonOverview{}, fmt.Errorf("decode Tetragon overview: %w", err)
	}
	return overview, nil
}

// GetTetragonEvents reads a bounded, normalized view of the Tetragon JSON log
// through the privileged daemon. Raw event JSON never crosses this boundary.
func (c *Client) GetTetragonEvents(ctx context.Context, query model.TetragonEventQuery) (model.TetragonEventPage, error) {
	resp, err := c.WithTimeout(15*time.Second).Send(ctx, "get_tetragon_events", query)
	if err != nil {
		return model.TetragonEventPage{}, err
	}
	if !resp.OK {
		return model.TetragonEventPage{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var events model.TetragonEventPage
	if err := json.Unmarshal(resp.Payload, &events); err != nil {
		return model.TetragonEventPage{}, fmt.Errorf("decode Tetragon events: %w", err)
	}
	return events, nil
}

// RunTetragonProbe executes an explicit diagnostic request. Runtime probes
// are opt-in through the request body and are audited by the Manager.
func (c *Client) RunTetragonProbe(ctx context.Context, request model.TetragonProbeRequest) (model.TetragonProbeResult, error) {
	resp, err := c.WithTimeout(22*time.Second).Send(ctx, "run_tetragon_probe", request)
	if err != nil {
		return model.TetragonProbeResult{}, err
	}
	if !resp.OK {
		return model.TetragonProbeResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.TetragonProbeResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return model.TetragonProbeResult{}, fmt.Errorf("decode Tetragon probe: %w", err)
	}
	return result, nil
}

// UpdateTetragonPolicy applies one fixed, observability-only TracingPolicy via
// the privileged daemon. The daemon owns filesystem validation and rollback.
func (c *Client) UpdateTetragonPolicy(ctx context.Context, request model.TetragonPolicyUpdateRequest) (model.TetragonPolicyUpdateResult, error) {
	resp, err := c.WithTimeout(45*time.Second).Send(ctx, "update_tetragon_policy", request)
	if err != nil {
		return model.TetragonPolicyUpdateResult{}, err
	}
	if !resp.OK {
		return model.TetragonPolicyUpdateResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.TetragonPolicyUpdateResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return model.TetragonPolicyUpdateResult{}, fmt.Errorf("decode Tetragon policy update: %w", err)
	}
	return result, nil
}

// GetLynisStatus reports whether the local auditor is installed and whether its
// distro timer remains disabled. The Manager never inspects root-owned Lynis
// paths directly.
func (c *Client) GetLynisStatus(ctx context.Context) (model.LynisRuntimeStatus, error) {
	resp, err := c.WithTimeout(13*time.Second).Send(ctx, "get_lynis_status", nil)
	if err != nil {
		return model.LynisRuntimeStatus{}, err
	}
	if !resp.OK {
		return model.LynisRuntimeStatus{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var status model.LynisRuntimeStatus
	if err := json.Unmarshal(resp.Payload, &status); err != nil {
		return model.LynisRuntimeStatus{}, fmt.Errorf("decode Lynis status: %w", err)
	}
	return status, nil
}

// RunLynisAudit asks the privileged daemon to execute one bounded on-demand
// audit and returns only its normalized report projection.
func (c *Client) RunLynisAudit(ctx context.Context) (model.LynisScanResult, error) {
	resp, err := c.WithTimeout(8*time.Minute+15*time.Second).Send(ctx, "run_lynis_audit", nil)
	if err != nil {
		return model.LynisScanResult{}, err
	}
	if !resp.OK {
		return model.LynisScanResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.LynisScanResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return model.LynisScanResult{}, fmt.Errorf("decode Lynis audit: %w", err)
	}
	return result, nil
}

// GetChkrootkitStatus reports whether the local scanner is installed and whether
// all distro scheduling paths remain disabled.
func (c *Client) GetChkrootkitStatus(ctx context.Context) (model.ChkrootkitRuntimeStatus, error) {
	resp, err := c.WithTimeout(13*time.Second).Send(ctx, "get_chkrootkit_status", nil)
	if err != nil {
		return model.ChkrootkitRuntimeStatus{}, err
	}
	if !resp.OK {
		return model.ChkrootkitRuntimeStatus{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var status model.ChkrootkitRuntimeStatus
	if err := json.Unmarshal(resp.Payload, &status); err != nil {
		return model.ChkrootkitRuntimeStatus{}, fmt.Errorf("decode chkrootkit status: %w", err)
	}
	return status, nil
}

// RunChkrootkitScan executes one bounded, local scan and returns only its
// normalized projection. Raw command output remains inside the Net-Daemon.
func (c *Client) RunChkrootkitScan(ctx context.Context) (model.ChkrootkitScanResult, error) {
	resp, err := c.WithTimeout(10*time.Minute+15*time.Second).Send(ctx, "run_chkrootkit_scan", nil)
	if err != nil {
		return model.ChkrootkitScanResult{}, err
	}
	if !resp.OK {
		return model.ChkrootkitScanResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.ChkrootkitScanResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return model.ChkrootkitScanResult{}, fmt.Errorf("decode chkrootkit scan: %w", err)
	}
	return result, nil
}

// GetAuditJournal returns a bounded view of the managed services' journal.
// Unit selection is resolved and validated by the Net-Daemon.
func (c *Client) GetAuditJournal(ctx context.Context, request model.AuditJournalRequest) ([]model.AuditJournalEntry, error) {
	resp, err := c.WithTimeout(12*time.Second).Send(ctx, "get_audit_journal", request)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var entries []model.AuditJournalEntry
	if err := json.Unmarshal(resp.Payload, &entries); err != nil {
		return nil, fmt.Errorf("decode audit journal: %w", err)
	}
	return entries, nil
}

// GetVPNOverview returns a sanitized WireGuard snapshot. The desired public
// configuration is supplied so runtime peer counters can be correlated with
// stable SECENTRAL peer IDs without exposing the root-owned private key.
func (c *Client) GetVPNOverview(ctx context.Context, config model.WireGuardConfig) (model.VPNOverview, error) {
	resp, err := c.WithTimeout(13*time.Second).Send(ctx, "get_vpn_overview", config)
	if err != nil {
		return model.VPNOverview{}, err
	}
	if !resp.OK {
		return model.VPNOverview{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var overview model.VPNOverview
	if err := json.Unmarshal(resp.Payload, &overview); err != nil {
		return model.VPNOverview{}, fmt.Errorf("decode VPN overview: %w", err)
	}
	return overview, nil
}

func (c *Client) ApplyVPNConfig(ctx context.Context, config model.WireGuardConfig) (model.VPNOverview, error) {
	resp, err := c.WithTimeout(45*time.Second).Send(ctx, "apply_vpn_config", config)
	if err != nil {
		return model.VPNOverview{}, err
	}
	if !resp.OK {
		return model.VPNOverview{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var overview model.VPNOverview
	if err := json.Unmarshal(resp.Payload, &overview); err != nil {
		return model.VPNOverview{}, fmt.Errorf("decode VPN apply result: %w", err)
	}
	return overview, nil
}

func (c *Client) GenerateVPNPeerIdentity(ctx context.Context) (model.VPNPeerKeyPair, error) {
	resp, err := c.WithTimeout(13*time.Second).Send(ctx, "generate_vpn_peer_identity", nil)
	if err != nil {
		return model.VPNPeerKeyPair{}, err
	}
	if !resp.OK {
		return model.VPNPeerKeyPair{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var identity model.VPNPeerKeyPair
	if err := json.Unmarshal(resp.Payload, &identity); err != nil {
		return model.VPNPeerKeyPair{}, fmt.Errorf("decode generated VPN peer identity: %w", err)
	}
	return identity, nil
}

func (c *Client) ControlVPN(ctx context.Context, action string, config model.WireGuardConfig) error {
	resp, err := c.WithTimeout(20*time.Second).Send(ctx, "control_vpn", model.VPNControlRequest{Action: action, Config: config})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

func (c *Client) RunDiagnostic(ctx context.Context, tool, target string) (model.DiagnosticResult, error) {
	resp, err := c.WithTimeout(20*time.Second).Send(ctx, "run_diagnostic", model.DiagnosticRequest{Tool: tool, Target: target})
	if err != nil {
		return model.DiagnosticResult{}, err
	}
	if !resp.OK {
		return model.DiagnosticResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.DiagnosticResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return model.DiagnosticResult{}, fmt.Errorf("decode diagnostic result: %w", err)
	}
	return result, nil
}

func (c *Client) RunConnectivityTest(ctx context.Context) ([]model.ConnectivityCheck, error) {
	resp, err := c.WithTimeout(30*time.Second).Send(ctx, "connectivity_test", nil)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var checks []model.ConnectivityCheck
	if err := json.Unmarshal(resp.Payload, &checks); err != nil {
		return nil, fmt.Errorf("decode connectivity checks: %w", err)
	}
	return checks, nil
}

func (c *Client) RestoreDatabase(ctx context.Context, request model.DatabaseRestoreRequest) (model.MaintenanceResult, error) {
	resp, err := c.WithTimeout(20*time.Second).Send(ctx, "restore_database", request)
	if err != nil {
		return model.MaintenanceResult{}, err
	}
	if !resp.OK {
		return model.MaintenanceResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.MaintenanceResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return model.MaintenanceResult{}, fmt.Errorf("decode restore result: %w", err)
	}
	return result, nil
}

func (c *Client) GetSystemUpdates(
	ctx context.Context,
	force bool,
) (model.SystemUpdatesResponse, error) {
	// The daemon owns an upper bound of five minutes for APT metadata checks.
	// Keep the client deadline slightly larger so the Manager receives the
	// daemon's definitive timeout/error instead of abandoning a live operation.
	resp, err := c.WithTimeout(5*time.Minute+15*time.Second).Send(ctx, "get_system_updates", model.SystemUpdatesRequest{Force: force})
	if err != nil {
		return model.SystemUpdatesResponse{}, err
	}
	if !resp.OK {
		return model.SystemUpdatesResponse{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.SystemUpdatesResponse
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return model.SystemUpdatesResponse{}, fmt.Errorf("decode system updates: %w", err)
	}
	return result, nil
}

func (c *Client) RunMaintenance(
	ctx context.Context,
	action string,
) (model.MaintenanceResult, error) {
	resp, err := c.WithTimeout(30*time.Second).Send(ctx, "run_maintenance", model.MaintenanceRequest{Action: action})
	if err != nil {
		return model.MaintenanceResult{}, err
	}
	if !resp.OK {
		return model.MaintenanceResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}
	var result model.MaintenanceResult
	if len(resp.Payload) > 0 {
		if err := json.Unmarshal(resp.Payload, &result); err != nil {
			return model.MaintenanceResult{}, fmt.Errorf("decode maintenance result: %w", err)
		}
	}
	return result, nil
}

// GetDNSCache returns structured A, AAAA and CNAME records from Unbound.
// The privileged command is executed by the net-daemon, never by the Manager.
func (c *Client) GetDNSCache(ctx context.Context) (json.RawMessage, error) {
	resp, err := c.Send(ctx, "get_dns_cache", nil)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("daemon error: %s", resp.Error)
	}
	return resp.Payload, nil
}

// ReloadUnbound asks the daemon to regenerate the Unbound config
// from templates and send SIGHUP to the unbound process.
func (c *Client) ReloadUnbound(ctx context.Context, config map[string]string) error {
	resp, err := c.WithTimeout(20*time.Second).Send(ctx, "reload_unbound", config)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

type UpdateBlocklistsPayload struct {
	Lists     any  `json:"lists"`
	Overrides any  `json:"overrides"`
	CacheOnly bool `json:"cache_only,omitempty"`
}

type BlocklistParserStats struct {
	DetectedFormat      string `json:"detected_format,omitempty"`
	Lines               int    `json:"lines"`
	Blocks              int    `json:"blocks"`
	ImportantBlocks     int    `json:"important_blocks"`
	Exceptions          int    `json:"exceptions"`
	DisabledByBadfilter int    `json:"disabled_by_badfilter"`
	SkippedComments     int    `json:"skipped_comments"`
	SkippedCosmetic     int    `json:"skipped_cosmetic"`
	SkippedContextual   int    `json:"skipped_contextual"`
	SkippedMalformed    int    `json:"skipped_malformed"`
	SkippedPublicSuffix int    `json:"skipped_public_suffix"`
}

// BlocklistUpdateResult preserves the complete daemon response. The previous
// client returned only the per-list counters, hiding parser diagnostics and
// the size of the installed aggregate RPZ from the API and dashboard.
type BlocklistUpdateResult struct {
	DNSDomains              int                             `json:"dns_domains"`
	DNSRecords              int                             `json:"dns_records"`
	DNSBlockExact           int                             `json:"dns_block_exact"`
	DNSBlockDescendants     int                             `json:"dns_block_descendants"`
	DNSBlockSubtrees        int                             `json:"dns_block_subtrees"`
	DNSPassthruExact        int                             `json:"dns_passthru_exact"`
	DNSPassthruSubtrees     int                             `json:"dns_passthru_subtrees"`
	DNSPassthruDescendants  int                             `json:"dns_passthru_descendants"`
	IPCIDRs                 int                             `json:"ip_cidrs"`
	IPCIDRsIPv4             int                             `json:"ip_cidrs_ipv4"`
	IPCIDRsIPv6             int                             `json:"ip_cidrs_ipv6"`
	IPCIDRsSkippedProtected int                             `json:"ip_cidrs_skipped_protected"`
	Results                 map[string]int                  `json:"results"`
	CachedResults           map[string]int                  `json:"cached_results"`
	Errors                  []string                        `json:"errors"`
	Warnings                []string                        `json:"warnings"`
	Parser                  map[string]BlocklistParserStats `json:"parser"`
}

// UpdateBlocklists asks the daemon to download the given blocklists,
// write the Unbound RPZ, replace the nftables interval set, and reload affected services.
func (c *Client) UpdateBlocklists(ctx context.Context, payload UpdateBlocklistsPayload) (BlocklistUpdateResult, error) {
	resp, err := c.WithTimeout(120*time.Second).Send(ctx, "update_blocklists", payload)
	if err != nil {
		return BlocklistUpdateResult{}, err
	}
	if !resp.OK {
		return BlocklistUpdateResult{}, fmt.Errorf("daemon error: %s", resp.Error)
	}

	result := BlocklistUpdateResult{
		Results:       make(map[string]int),
		CachedResults: make(map[string]int),
		Parser:        make(map[string]BlocklistParserStats),
	}
	if len(resp.Payload) == 0 {
		return result, nil
	}
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return BlocklistUpdateResult{}, fmt.Errorf("ipc: decode blocklist update result: %w", err)
	}
	if result.Results == nil {
		result.Results = make(map[string]int)
	}
	if result.CachedResults == nil {
		result.CachedResults = make(map[string]int)
	}
	if result.Parser == nil {
		result.Parser = make(map[string]BlocklistParserStats)
	}
	return result, nil
}

// StartUnbound unmaskes, enables, and starts Unbound via the daemon.
// This is the correct sequence for services installed in masked state.
func (c *Client) StartUnbound(ctx context.Context, config map[string]string) error {
	resp, err := c.WithTimeout(40*time.Second).Send(ctx, "start_unbound", config)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

// StopUnbound stops the Unbound DNS service via the daemon.
func (c *Client) StopUnbound(ctx context.Context) error {
	resp, err := c.WithTimeout(15*time.Second).Send(ctx, "stop_unbound", nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return nil
}

// GetDNSStats returns parsed Unbound stats (queries, cache hit rate, blocked).
// Returns zeroed stats (not an error) when Unbound is inactive.
func (c *Client) GetDNSStats(ctx context.Context) (json.RawMessage, error) {
	resp, err := c.Send(ctx, "get_dns_stats", nil)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("daemon error: %s", resp.Error)
	}
	return resp.Payload, nil
}
