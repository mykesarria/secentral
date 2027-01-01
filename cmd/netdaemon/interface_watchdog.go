package main

import (
	"context"
	"log/slog"
	"net"
	"sort"
	"strings"
	"time"

	vnl "github.com/vishvananda/netlink"

	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/netlink"
)

func (d *Dispatcher) rememberManagedInterface(config model.InterfaceLinkConfig) {
	d.managedInterfacesMu.Lock()
	defer d.managedInterfacesMu.Unlock()
	// Switching a physical interface back to system-managed addressing must
	// also release the old desired state held by the watchdog. Keeping the
	// previous entry here makes NetworkManager/Netplan and SECENTRAL fight over
	// the address forever, which in turn used to restart DHCP until systemd's
	// start limit was reached.
	if !config.ManageAddresses && config.AdminUp {
		delete(d.managedInterfaces, config.Name)
		return
	}
	if d.managedInterfaces == nil {
		d.managedInterfaces = make(map[string]model.InterfaceLinkConfig)
	}
	config.IPv4 = append([]string(nil), config.IPv4...)
	config.IPv6 = append([]string(nil), config.IPv6...)
	d.managedInterfaces[config.Name] = config
}

func (d *Dispatcher) syncFirewallInternalInterfaces() {
	if d.firewallEvents != nil {
		d.firewallEvents.SetInternalInterfaces(d.connectionInternalInterfaces())
	}
}

func (d *Dispatcher) forgetManagedInterface(name string) {
	d.managedInterfacesMu.Lock()
	delete(d.managedInterfaces, strings.TrimSpace(name))
	d.managedInterfacesMu.Unlock()
}

// connectionInternalInterfaces returns every SECENTRAL-owned protected link.
// The primary LAN remains present for compatibility, while logical interfaces
// and DHCP scopes extend the classification to all managed VLANs and bridges.
func (d *Dispatcher) connectionInternalInterfaces() []string {
	seen := map[string]struct{}{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || name == "lo" || name == d.cfg.WANIface || name == d.cfg.Iface {
			return
		}
		seen[name] = struct{}{}
	}
	add(d.cfg.LANIface)
	for _, name := range d.internalNetworkPolicy.Interfaces {
		add(name)
	}
	if d.vpnFirewallPolicy.Enabled {
		for _, peer := range d.vpnFirewallPolicy.Peers {
			if len(peer.Destinations) > 0 || peer.InternetAccess || peer.Mode == "site_to_site" {
				add(d.vpnFirewallPolicy.InterfaceName)
				break
			}
		}
	}
	d.managedInterfacesMu.RLock()
	for name := range d.managedInterfaces {
		add(name)
	}
	d.managedInterfacesMu.RUnlock()
	result := make([]string, 0, len(seen))
	for name := range seen {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func (d *Dispatcher) connectionInternalCIDRs() []string {
	if !d.vpnFirewallPolicy.Enabled {
		return nil
	}
	seen := make(map[string]struct{})
	for _, peer := range d.vpnFirewallPolicy.Peers {
		if len(peer.Destinations) == 0 && !peer.InternetAccess && peer.Mode != "site_to_site" {
			continue
		}
		for _, network := range peer.SourceNetworks {
			network = strings.TrimSpace(network)
			if network != "" {
				seen[network] = struct{}{}
			}
		}
	}
	result := make([]string, 0, len(seen))
	for network := range seen {
		result = append(result, network)
	}
	sort.Strings(result)
	return result
}

func (d *Dispatcher) startInterfaceWatchdog(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				d.reconcileLostAddresses(ctx)
			}
		}
	}()
}

func (d *Dispatcher) reconcileLostAddresses(ctx context.Context) {
	d.managedInterfacesMu.RLock()
	configs := make([]model.InterfaceLinkConfig, 0, len(d.managedInterfaces))
	for _, cfg := range d.managedInterfaces {
		configs = append(configs, cfg)
	}
	d.managedInterfacesMu.RUnlock()

	if len(configs) == 0 {
		return
	}

	for _, config := range configs {
		link, err := vnl.LinkByName(config.Name)
		if err != nil {
			continue
		}
		actualUp := link.Attrs().Flags&net.FlagUp != 0
		if !config.AdminUp {
			if actualUp {
				slog.Warn("re-applying disabled administrative state to managed interface",
					"interface", config.Name)
				d.mu.Lock()
				applyErr := netlink.SetInterface(config)
				d.mu.Unlock()
				if applyErr != nil {
					slog.Error("failed to restore disabled interface state", "interface", config.Name, "err", applyErr)
				}
			}
			continue
		}
		if !actualUp {
			d.mu.Lock()
			applyErr := netlink.SetInterface(config)
			d.mu.Unlock()
			if applyErr != nil {
				slog.Error("failed to restore active interface state", "interface", config.Name, "err", applyErr)
			}
			continue
		}

		addrs, err := vnl.AddrList(link, vnl.FAMILY_V4)
		if err != nil {
			continue
		}
		addrsV6, errV6 := vnl.AddrList(link, vnl.FAMILY_V6)
		if errV6 != nil {
			addrsV6 = nil
		}

		hasExpectedIPv4 := managedIPv4Matches(addrs, config.IPv4)
		hasExpectedIPv6 := len(config.IPv6) == 0 || managedIPv6Present(addrsV6, config.IPv6)

		// If interface lost its static IP (e.g. after sleep/hibernation or link state bounce), re-apply it immediately
		if !hasExpectedIPv4 || !hasExpectedIPv6 {
			slog.Warn("re-applying lost static IP addresses to managed interface",
				"interface", config.Name, "desired_ipv4", config.IPv4, "desired_ipv6", config.IPv6)
			d.mu.Lock()
			applyErr := netlink.SetInterface(config)
			d.mu.Unlock()
			if applyErr == nil {
				slog.Info("static IP restored successfully on interface", "interface", config.Name)
				// The isolated dnsmasq uses bind-dynamic and observes addresses
				// appearing through Netlink. Restarting it here is both unnecessary
				// and unsafe: repeated link churn can exhaust systemd's start limit.
			} else {
				slog.Error("failed to restore static IP on interface", "interface", config.Name, "err", applyErr)
			}
		}
	}
}

func managedIPv4Matches(current []vnl.Addr, expected []string) bool {
	globalCurrent := make([]vnl.Addr, 0, len(current))
	for _, address := range current {
		if address.IP != nil && address.IP.To4() != nil && !address.IP.IsLinkLocalUnicast() {
			globalCurrent = append(globalCurrent, address)
		}
	}
	return len(globalCurrent) == len(expected) && hasAllExpectedIPv4(globalCurrent, expected)
}

func hasAllExpectedIPv4(current []vnl.Addr, expected []string) bool {
	if len(expected) == 0 {
		return true
	}
	for _, value := range expected {
		wanted, err := vnl.ParseAddr(strings.TrimSpace(value))
		if err != nil {
			return false
		}
		found := false
		for _, observed := range current {
			if observed.IPNet != nil && observed.Equal(*wanted) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// managedIPv6Present checks that all desired IPv6 addresses are present on the interface.
func managedIPv6Present(current []vnl.Addr, expected []string) bool {
	if len(expected) == 0 {
		return true
	}
	for _, value := range expected {
		wanted, err := vnl.ParseAddr(strings.TrimSpace(value))
		if err != nil {
			return false
		}
		found := false
		for _, observed := range current {
			if observed.IPNet != nil && observed.Equal(*wanted) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
