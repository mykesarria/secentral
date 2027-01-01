package main

import (
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/netlink"
)

const dashboardNetworkMetricsInterval = 5 * time.Second

// attachNetworkMetrics keeps the hot metrics request non-blocking. Neighbor
// discovery and conntrack enumeration run in a bounded background refresh and
// the API receives the last complete sample meanwhile.
func (d *Dispatcher) attachNetworkMetrics(
	metrics *netlink.SystemMetrics,
	internalIfaces []string,
	internalCIDRs []string,
) {
	if metrics == nil || !d.cfg.Mode.IsGateway() {
		return
	}

	now := time.Now()
	d.networkMetricsMu.Lock()
	metrics.LANClients = d.cachedLANClients
	metrics.LANLANMbps = d.cachedLANLANMbps
	stale := d.networkMetricsCachedAt.IsZero() ||
		now.Sub(d.networkMetricsCachedAt) >= dashboardNetworkMetricsInterval
	if stale && !d.networkMetricsRunning {
		d.networkMetricsRunning = true
		interfaces := append([]string(nil), internalIfaces...)
		cidrs := append([]string(nil), internalCIDRs...)
		go d.refreshNetworkMetrics(interfaces, cidrs)
	}
	d.networkMetricsMu.Unlock()
}

func (d *Dispatcher) refreshNetworkMetrics(internalIfaces, internalCIDRs []string) {
	now := time.Now()
	clients := -1
	if snapshot, err := netlink.GetNetworkSnapshot(d.cfg.Mode, d.cfg.DHCPLeasePath); err == nil {
		clients = countActiveLANClients(snapshot, internalIfaces, now)
	}

	var lateral map[string]uint64
	if snapshot, err := netlink.GetConnections(netlink.ConnectionOptions{
		Mode:           d.cfg.Mode,
		HostIface:      d.cfg.Iface,
		WANIface:       d.cfg.WANIface,
		LANIface:       d.cfg.LANIface,
		InternalIfaces: internalIfaces,
		InternalCIDRs:  internalCIDRs,
	}); err == nil {
		lateral = make(map[string]uint64)
		for _, connection := range snapshot.Connections {
			if connection.Direction != "lateral" {
				continue
			}
			bytes := uint64(max(int64(0), connection.BytesUp)) +
				uint64(max(int64(0), connection.BytesDn))
			lateral[connection.ID] = bytes
		}
	}

	d.networkMetricsMu.Lock()
	defer d.networkMetricsMu.Unlock()
	if clients >= 0 {
		d.cachedLANClients = clients
	}
	if lateral != nil {
		d.cachedLANLANMbps = lateralMbps(
			d.lateralPrevious,
			lateral,
			now.Sub(d.lateralPreviousAt),
		)
		d.lateralPrevious = lateral
		d.lateralPreviousAt = now
	}
	d.networkMetricsCachedAt = now
	d.networkMetricsRunning = false
}

func countActiveLANClients(
	snapshot model.NetworkSnapshot,
	internalIfaces []string,
	now time.Time,
) int {
	interfaces := make(map[string]struct{}, len(internalIfaces))
	for _, name := range internalIfaces {
		name = strings.TrimSpace(name)
		if name != "" {
			interfaces[name] = struct{}{}
		}
	}
	clients := make(map[string]struct{})
	for _, neighbor := range snapshot.Neighbors {
		if _, ok := interfaces[neighbor.Interface]; !ok || neighbor.IP == "" {
			continue
		}
		clients[neighbor.IP] = struct{}{}
	}
	for _, lease := range snapshot.DHCPLeases {
		if lease.IP == "" || (lease.ExpiresAt != nil && !lease.ExpiresAt.After(now)) {
			continue
		}
		clients[lease.IP] = struct{}{}
	}
	return len(clients)
}

func lateralMbps(previous, current map[string]uint64, elapsed time.Duration) float64 {
	if elapsed <= 0 || len(previous) == 0 {
		return 0
	}
	var delta uint64
	for id, value := range current {
		old, ok := previous[id]
		if ok && value >= old {
			delta += value - old
		}
	}
	return float64(delta) * 8 / elapsed.Seconds() / 1e6
}
