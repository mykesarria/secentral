// IPC request, response and dispatcher construction types.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/netlink"
	"github.com/secentral/secentral/internal/systemd"
)

type Request struct {
	ID      string          `json:"id"`
	Action  string          `json:"action"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

type Response struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Payload any    `json:"payload,omitempty"`
}

// decodePayload enforces the IPC payload schema at the privileged trust
// boundary. The Manager already validates HTTP input, but the Net-Daemon must
// independently reject unknown fields, null values and trailing JSON so a
// compromised or outdated client cannot smuggle ambiguous instructions into
// root-owned operations.
func decodePayload(payload json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return errors.New("payload is required")
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return errors.New("payload must not be null")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return errors.New("payload must contain exactly one JSON value")
		}
		return fmt.Errorf("trailing payload data: %w", err)
	}
	return nil
}

func decodeOptionalPayload(payload json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(payload)) == 0 {
		return nil
	}
	return decodePayload(payload, dst)
}

// ── Dispatcher ────────────────────────────────────────────────

// Dispatcher routes incoming IPC requests to the correct kernel operation.
// Adding a new action: add a case here + implement in internal/netlink.
type Dispatcher struct {
	cfg                    Config
	fw                     *netlink.FirewallManager
	metrics                *netlink.MetricsCollector
	sysd                   *systemd.Client
	mu                     sync.Mutex // serialises kernel writes — Netlink is not thread-safe for writes
	unboundMu              sync.Mutex // serialises resolver, service and DNS firewall convergence
	blocklistMu            sync.Mutex // serialises feed downloads without blocking unrelated kernel reads/writes
	suricataMu             sync.Mutex // serialises long-running IDS/IPS transitions and rule updates
	tetragonMu             sync.Mutex // serialises managed TracingPolicy changes
	lynisMu                sync.Mutex // serialises local Lynis audits; overlapping scans are rejected
	chkrootkitMu           sync.Mutex // serialises local chkrootkit scans; overlapping scans are rejected
	vpnMu                  sync.Mutex // serialises WireGuard config and lifecycle transactions
	metricsMu              sync.Mutex
	networkMetricsMu       sync.Mutex
	networkMetricsRunning  bool
	networkMetricsCachedAt time.Time
	cachedLANClients       int
	cachedLANLANMbps       float64
	lateralPrevious        map[string]uint64
	lateralPreviousAt      time.Time
	updatesMu              sync.Mutex
	updatesCache           model.SystemUpdatesResponse
	updatesCachedAt        time.Time
	firewallStatusMu       sync.RWMutex
	lastFirewallApply      time.Time
	lastFirewallRules      int
	lastFirewallSignature  string
	lastFirewallPayload    json.RawMessage
	pendingFirewall        *pendingFirewallChange
	lastNATApply           time.Time
	lastNATRules           int
	lastNATSignature       string
	firewallSafeMode       bool
	dnsPolicyCache         dnsPolicyCache
	firewallEvents         *FirewallEventCollector
	managedInterfacesMu    sync.RWMutex
	managedInterfaces      map[string]model.InterfaceLinkConfig
	internalNetworkPolicy  model.InternalNetworkFirewallPolicy
	vpnFirewallPolicy      model.VPNFirewallPolicy
}

type blocklistUpdatePayload struct {
	Lists []struct {
		ID          string     `json:"id"`
		Name        string     `json:"name"`
		URL         string     `json:"url"`
		Category    string     `json:"category"`
		Description string     `json:"description"`
		Format      string     `json:"format"`
		Enabled     bool       `json:"enabled"`
		LastFetched *time.Time `json:"last_fetched,omitempty"`
		EntryCount  int        `json:"entry_count"`
	} `json:"lists"`
	Overrides []struct {
		Domain string `json:"domain"`
		Type   string `json:"type"`
	} `json:"overrides"`
	CacheOnly bool `json:"cache_only,omitempty"`
}

const maxConfigurationRestoreSize = int64(32 * 1024 * 1024)

type dnsPolicyCache struct {
	Metrics       netlink.DNSPolicyMetrics
	LastPoll      time.Time
	LastCounterAt time.Time
}

func newDispatcher(cfg Config) (*Dispatcher, error) {
	var fw *netlink.FirewallManager
	var err error
	if cfg.Mode.IsGateway() {
		fw, err = netlink.NewFirewallManager(cfg.WANIface, cfg.LANIface, cfg.Mode)
	} else {
		// Host mode: use Iface for both (no forwarding/NAT)
		fw, err = netlink.NewFirewallManager(cfg.Iface, "", cfg.Mode)
	}
	if err != nil {
		return nil, err
	}
	mc := netlink.NewMetricsCollector()
	sysd := systemd.NewClient()
	return &Dispatcher{
		cfg: cfg, fw: fw, metrics: mc, sysd: sysd,
		firewallEvents:  NewFirewallEventCollector(cfg),
		lateralPrevious: make(map[string]uint64),
	}, nil
}

// Handle processes one IPC request and returns a response.
