package main

import (
	"testing"

	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/netlink"
)

func TestDecorateMetricInterfacesUsesConfiguredGatewayMode(t *testing.T) {
	d := &Dispatcher{cfg: Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0"}}
	metrics := &netlink.SystemMetrics{Mode: "host", Interfaces: []netlink.IfaceMetrics{
		{Name: "lan0"}, {Name: "lo"}, {Name: "wan0"},
	}}

	d.decorateMetricInterfaces(metrics)

	if metrics.Mode != "gateway" {
		t.Fatalf("mode = %q, want gateway", metrics.Mode)
	}
	if len(metrics.Interfaces) != 3 || metrics.Interfaces[0].Name != "wan0" || metrics.Interfaces[0].Role != "wan" ||
		metrics.Interfaces[1].Name != "lan0" || metrics.Interfaces[1].Role != "lan" {
		t.Fatalf("unexpected gateway interface roles/order: %+v", metrics.Interfaces)
	}
}

func TestDecorateMetricInterfacesPreservesConfiguredHostMode(t *testing.T) {
	d := &Dispatcher{cfg: Config{Mode: model.ModeHost, Iface: "eth0"}}
	metrics := &netlink.SystemMetrics{Mode: "gateway", Interfaces: []netlink.IfaceMetrics{
		{Name: "eth0"}, {Name: "lo"},
	}}

	d.decorateMetricInterfaces(metrics)

	if metrics.Mode != "host" {
		t.Fatalf("mode = %q, want host", metrics.Mode)
	}
	if metrics.Interfaces[0].Name != "eth0" || metrics.Interfaces[0].Role != "host" {
		t.Fatalf("unexpected host interface role/order: %+v", metrics.Interfaces)
	}
}
