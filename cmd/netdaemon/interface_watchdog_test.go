package main

import (
	"testing"

	vnl "github.com/vishvananda/netlink"

	"github.com/secentral/secentral/internal/model"
)

func TestRememberManagedInterfaceReleasesStaleStaticOwnership(t *testing.T) {
	dispatcher := &Dispatcher{}
	dispatcher.rememberManagedInterface(model.InterfaceLinkConfig{
		Name: "enp43s0", AdminUp: true, ManageAddresses: true, IPv4: []string{"192.168.10.1/24"},
	})
	if _, exists := dispatcher.managedInterfaces["enp43s0"]; !exists {
		t.Fatal("static interface was not remembered")
	}

	dispatcher.rememberManagedInterface(model.InterfaceLinkConfig{
		Name: "enp43s0", AdminUp: true, ManageAddresses: false,
	})
	if _, exists := dispatcher.managedInterfaces["enp43s0"]; exists {
		t.Fatal("old static ownership remained after returning the interface to system mode")
	}
}

func TestRememberManagedInterfaceKeepsL2OnlyAndDisabledState(t *testing.T) {
	dispatcher := &Dispatcher{}
	dispatcher.rememberManagedInterface(model.InterfaceLinkConfig{
		Name: "enp43s0", AdminUp: true, ManageAddresses: true,
	})
	if _, exists := dispatcher.managedInterfaces["enp43s0"]; !exists {
		t.Fatal("L2-only address ownership was not remembered")
	}
	dispatcher.rememberManagedInterface(model.InterfaceLinkConfig{
		Name: "enp44s0", AdminUp: false, ManageAddresses: false,
	})
	if _, exists := dispatcher.managedInterfaces["enp44s0"]; !exists {
		t.Fatal("disabled administrative state was not remembered")
	}
}

func TestRememberManagedInterfaceCopiesDesiredAddresses(t *testing.T) {
	dispatcher := &Dispatcher{}
	ipv4 := []string{"192.168.10.1/24"}
	dispatcher.rememberManagedInterface(model.InterfaceLinkConfig{
		Name: "enp43s0", ManageAddresses: true, IPv4: ipv4,
	})
	ipv4[0] = "192.168.99.1/24"
	if got := dispatcher.managedInterfaces["enp43s0"].IPv4[0]; got != "192.168.10.1/24" {
		t.Fatalf("remembered address changed through caller slice: %q", got)
	}
}

func TestHasAllExpectedIPv4RequiresEveryPrefix(t *testing.T) {
	first, err := vnl.ParseAddr("192.168.10.1/24")
	if err != nil {
		t.Fatal(err)
	}
	second, err := vnl.ParseAddr("192.168.20.1/24")
	if err != nil {
		t.Fatal(err)
	}
	current := []vnl.Addr{*first, *second}
	if !hasAllExpectedIPv4(current, []string{"192.168.10.1/24", "192.168.20.1/24"}) {
		t.Fatal("complete desired IPv4 set was not recognized")
	}
	if hasAllExpectedIPv4(current[:1], []string{"192.168.10.1/24", "192.168.20.1/24"}) {
		t.Fatal("partial desired IPv4 set was accepted")
	}
}

func TestManagedIPv4MatchesRejectsUnexpectedNativeAddress(t *testing.T) {
	address, err := vnl.ParseAddr("192.168.10.1/24")
	if err != nil {
		t.Fatal(err)
	}
	if managedIPv4Matches([]vnl.Addr{*address}, nil) {
		t.Fatal("L2-only profile accepted an unexpected native IPv4 address")
	}
	if !managedIPv4Matches([]vnl.Addr{*address}, []string{"192.168.10.1/24"}) {
		t.Fatal("exact managed IPv4 state was rejected")
	}
}
