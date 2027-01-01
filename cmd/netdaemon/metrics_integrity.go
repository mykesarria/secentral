package main

import (
	"sort"
	"strings"

	"github.com/secentral/secentral/internal/netlink"
)

// decorateMetricInterfaces attaches the configured network role to each live
// interface and emits a stable semantic order. Besides making the payload
// self-describing, the ordering keeps older dashboard bundles honest during a
// rolling update: Gateway mode receives WAN then LAN instead of relying on NIC
// names such as eth0/eth1.
func (d *Dispatcher) decorateMetricInterfaces(
	metrics *netlink.SystemMetrics,
	additionalInternal ...[]string,
) {
	if metrics == nil {
		return
	}
	// Operating mode is an explicit SECENTRAL configuration contract. Kernel
	// forwarding is a health signal, not a safe proxy for Host vs Gateway.
	metrics.Mode = d.cfg.Mode.String()
	if len(metrics.Interfaces) == 0 {
		return
	}
	internal := map[string]struct{}{}
	if d.cfg.LANIface != "" {
		internal[d.cfg.LANIface] = struct{}{}
	}
	if len(additionalInternal) > 0 {
		for _, name := range additionalInternal[0] {
			internal[strings.TrimSpace(name)] = struct{}{}
		}
	}
	for index := range metrics.Interfaces {
		iface := &metrics.Interfaces[index]
		_, isInternal := internal[iface.Name]
		switch {
		case iface.Name == "lo":
			iface.Role = "loopback"
		case d.cfg.Mode.IsGateway() && iface.Name == d.cfg.WANIface:
			iface.Role = "wan"
		case d.cfg.Mode.IsGateway() && isInternal:
			iface.Role = "lan"
		case d.cfg.Mode.IsHost() && iface.Name == d.cfg.Iface:
			iface.Role = "host"
		default:
			iface.Role = "unassigned"
		}
	}

	priority := func(role string) int {
		switch strings.ToLower(role) {
		case "wan", "host":
			return 0
		case "lan":
			return 1
		case "unassigned":
			return 2
		case "loopback":
			return 3
		default:
			return 4
		}
	}
	sort.SliceStable(metrics.Interfaces, func(i, j int) bool {
		left := priority(metrics.Interfaces[i].Role)
		right := priority(metrics.Interfaces[j].Role)
		if left != right {
			return left < right
		}
		return metrics.Interfaces[i].Name < metrics.Interfaces[j].Name
	})
}
