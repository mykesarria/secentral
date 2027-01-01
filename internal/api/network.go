package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/secentral/secentral/internal/ipc"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/networking"
	"github.com/secentral/secentral/internal/requestaudit"
)

type NetworkStore interface {
	List() ([]FirewallRule, error)
	ListInterfaceProfiles() (map[string]model.InterfaceProfile, error)
	SaveInterfaceProfile(model.InterfaceProfile) error
	DeleteInterfaceProfile(string) error
	ListVLANConfigs() ([]model.VLANConfig, error)
	SaveVLANConfig(model.VLANConfig) error
	DeleteVLANConfig(string) error
	ListVirtualInterfaceConfigs() ([]model.VirtualInterfaceConfig, error)
	SaveVirtualInterfaceConfig(model.VirtualInterfaceConfig) error
	DeleteVirtualInterfaceConfig(string) error
	ListStoredRoutes() ([]model.StoredRoute, error)
	SaveStoredRoute(model.StoredRoute) error
	DeleteStoredRoute(string) error
	ListManagedGateways() ([]model.ManagedGateway, error)
	SaveManagedGateway(model.ManagedGateway) error
	DeleteManagedGateway(string) error
	LoadDHCPConfig() (model.DHCPConfig, error)
	SaveDHCPConfig(model.DHCPConfig) error
	SaveDHCPReservation(model.DHCPReservation) error
	DeleteDHCPReservation(string) error
	UpsertNetworkDevice(model.NetworkDevice) error
	ListNetworkDevices() ([]model.NetworkDevice, error)
	UpdateNetworkDeviceIdentity(string, string, string) error
	ForgetNetworkDevice(string) error
}

type NetworkHandler struct {
	store  NetworkStore
	daemon *ipc.Client
}

func NewNetworkHandler(store NetworkStore, daemon *ipc.Client) *NetworkHandler {
	return &NetworkHandler{store: store, daemon: daemon}
}

func (h *NetworkHandler) Overview(w http.ResponseWriter, r *http.Request) {
	snapshot, err := h.daemon.GetNetworkState(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	profiles, err := h.store.ListInterfaceProfiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list interface profiles: "+err.Error())
		return
	}
	routes, err := h.store.ListStoredRoutes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list managed routes: "+err.Error())
		return
	}
	gateways, err := h.store.ListManagedGateways()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list managed gateways: "+err.Error())
		return
	}
	dhcpConfig, err := h.store.LoadDHCPConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load DHCP configuration: "+err.Error())
		return
	}
	vlans, err := h.store.ListVLANConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list managed VLANs: "+err.Error())
		return
	}
	virtualInterfaces, err := h.store.ListVirtualInterfaceConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list managed virtual interfaces: "+err.Error())
		return
	}
	devices := h.mergeAndPersistDevices(snapshot, dhcpConfig)
	for index := range snapshot.Interfaces {
		if _, ok := profiles[snapshot.Interfaces[index].Name]; !ok {
			profiles[snapshot.Interfaces[index].Name] = inferredInterfaceProfile(snapshot, snapshot.Interfaces[index])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": snapshot.Mode, "observed_at": snapshot.ObservedAt,
		"interfaces": snapshot.Interfaces, "interface_profiles": profiles,
		"kernel_routes": snapshot.Routes, "managed_routes": routes,
		"managed_gateways": gateways, "gateway_status": gatewayStatuses(gateways, snapshot),
		"configured_vlans": vlans,
		"configured_links": configuredLinks(vlans, virtualInterfaces, profiles),
		"dhcp":             map[string]any{"service_status": snapshot.DHCPServiceStatus, "config": dhcpConfig},
		"devices":          devices, "device_stats": deviceStats(devices),
	})
}

func (h *NetworkHandler) UpdateInterface(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if !safeInterfaceName(name) {
		writeError(w, http.StatusUnprocessableEntity, "invalid interface name")
		return
	}
	if name == "lo" {
		writeError(w, http.StatusConflict, "the system loopback interface is protected and read-only")
		return
	}
	var input struct {
		Role        string   `json:"role"`
		DisplayName string   `json:"display_name"`
		AdminUp     *bool    `json:"admin_up"`
		MTU         int      `json:"mtu"`
		AddressMode *string  `json:"address_mode"`
		IPv4        []string `json:"ipv4"`
		IPv6        []string `json:"ipv6"`
	}
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	input.Role = strings.ToLower(strings.TrimSpace(input.Role))
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	if input.AdminUp == nil {
		writeError(w, http.StatusUnprocessableEntity, "interface administrative state is required")
		return
	}
	if !validInterfaceRole(input.Role) || len([]rune(input.DisplayName)) > 80 {
		writeError(w, http.StatusUnprocessableEntity, "invalid interface role or display name")
		return
	}
	if input.MTU < 576 || input.MTU > 65535 {
		writeError(w, http.StatusUnprocessableEntity, "interface MTU must be between 576 and 65535")
		return
	}
	dhcpConfig, err := h.store.LoadDHCPConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load DHCP configuration: "+err.Error())
		return
	}
	interfaceServesDHCP := dhcpConfig.Enabled && dhcpInterfaceEnabled(dhcpConfig, name)
	if interfaceServesDHCP && !dhcpEligibleRole(input.Role) {
		writeError(w, http.StatusConflict, "disable DHCP before changing this interface to a non-internal role")
		return
	}
	if !*input.AdminUp {
		vlans, listErr := h.store.ListVLANConfigs()
		if listErr != nil {
			writeError(w, http.StatusInternalServerError, "load child VLANs: "+listErr.Error())
			return
		}
		for _, vlan := range vlans {
			if vlan.Parent == name && vlan.AdminUp {
				writeError(w, http.StatusConflict,
					"a physical parent must remain active while VLAN "+vlan.Name+" is active; use L2-only addressing to disable the untagged network")
				return
			}
		}
	}
	profiles, err := h.store.ListInterfaceProfiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load interface profiles: "+err.Error())
		return
	}
	if err := validateUniquePrimaryInterfaceRole(profiles, name, input.Role); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}

	previous := profiles[name]
	if previous.Name == "" {
		previous = model.InterfaceProfile{Name: name, AddressMode: "system"}
	}
	addressMode := strings.ToLower(strings.TrimSpace(previous.AddressMode))
	if addressMode == "" {
		addressMode = "system"
	}
	ipv4 := append([]string(nil), previous.IPv4...)
	ipv6 := append([]string(nil), previous.IPv6...)
	manageAddresses := false
	if input.AddressMode != nil {
		requested := strings.ToLower(strings.TrimSpace(*input.AddressMode))
		switch requested {
		case "system":
			// Releasing a previously static link removes the addresses that
			// SECENTRAL owned. The external network manager may then acquire or
			// restore its own addressing according to the host configuration.
			manageAddresses = addressMode == "static"
			addressMode = "system"
			ipv4, ipv6 = nil, nil
		case "none":
			// Keep the physical carrier available to VLAN children while removing
			// the untagged/native L3 network from the parent. This is distinct
			// from AdminUp=false, which would also take every child VLAN down.
			if interfaceServesDHCP {
				writeError(w, http.StatusConflict, "disable or move this interface DHCP pool before removing its native addresses")
				return
			}
			addressMode = "none"
			ipv4, ipv6 = nil, nil
			manageAddresses = true
		case "static":
			ipv4, err = normalizeAddressPrefixes(input.IPv4, true)
			if err != nil {
				writeError(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			ipv6, err = normalizeAddressPrefixes(input.IPv6, false)
			if err != nil {
				writeError(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			if len(ipv4) == 0 && len(ipv6) == 0 {
				writeError(w, http.StatusUnprocessableEntity, "static addressing requires at least one IPv4 or IPv6 prefix")
				return
			}
			addressMode = "static"
			manageAddresses = true
		default:
			writeError(w, http.StatusUnprocessableEntity, "address mode must be system, none or static")
			return
		}
	}

	if err := h.daemon.SetInterface(r.Context(), model.InterfaceLinkConfig{
		Name: name, AdminUp: *input.AdminUp, MTU: input.MTU,
		ManageAddresses: manageAddresses, IPv4: ipv4, IPv6: ipv6,
	}); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	profile := model.InterfaceProfile{Name: name, Role: input.Role, DisplayName: input.DisplayName,
		LinkManaged: true, AdminUp: *input.AdminUp, MTU: input.MTU,
		AddressMode: addressMode, IPv4: ipv4, IPv6: ipv6}
	requestaudit.Enrich(r.Context(), name, map[string]any{"before": previous, "after": profile})
	if err := h.store.SaveInterfaceProfile(profile); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (h *NetworkHandler) CreateVLAN(w http.ResponseWriter, r *http.Request) {
	var config model.VLANConfig
	if err := decodeBody(r, &config); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !safeInterfaceName(config.Name) || !safeInterfaceName(config.Parent) || config.Name == config.Parent ||
		config.VLANID < 1 || config.VLANID > 4094 || config.MTU < 576 || config.MTU > 65535 {
		writeError(w, http.StatusUnprocessableEntity, "invalid VLAN name, parent or ID")
		return
	}
	// The compatibility endpoint predates explicit administrative state.
	config.AdminUp = true
	requestaudit.Enrich(r.Context(), config.Name, map[string]any{"after": config})
	if err := h.daemon.CreateVLAN(r.Context(), config); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := h.store.SaveVLANConfig(config); err != nil {
		_ = h.daemon.DeleteVLAN(context.Background(), config.Name)
		writeError(w, http.StatusInternalServerError, "persist VLAN: "+err.Error())
		return
	}
	addressMode := "none"
	if len(config.IPv4) > 0 || len(config.IPv6) > 0 {
		addressMode = "static"
	}
	if err := h.store.SaveInterfaceProfile(model.InterfaceProfile{
		Name: config.Name, Role: "unassigned", LinkManaged: true,
		AdminUp: config.AdminUp, MTU: config.MTU, AddressMode: addressMode,
		IPv4: append([]string(nil), config.IPv4...), IPv6: append([]string(nil), config.IPv6...),
	}); err != nil {
		_ = h.store.DeleteVLANConfig(config.Name)
		_ = h.daemon.DeleteVLAN(context.Background(), config.Name)
		writeError(w, http.StatusInternalServerError, "persist VLAN profile: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"created": true})
}

func (h *NetworkHandler) SaveManagedInterface(w http.ResponseWriter, r *http.Request) {
	var input model.ManagedInterfaceConfig
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	pathName := strings.TrimSpace(r.PathValue("name"))
	editing := pathName != ""
	if editing {
		input.Name = pathName
	}
	input.Name = strings.TrimSpace(input.Name)
	input.Kind = strings.ToLower(strings.TrimSpace(input.Kind))
	input.Parent = strings.TrimSpace(input.Parent)
	input.Role = strings.ToLower(strings.TrimSpace(input.Role))
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	input.Members = cleanInterfaceNames(input.Members)
	if err := validateManagedInterfaceConfig(&input); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	vlans, err := h.store.ListVLANConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load managed VLANs: "+err.Error())
		return
	}
	virtuals, err := h.store.ListVirtualInterfaceConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load virtual interfaces: "+err.Error())
		return
	}
	profiles, err := h.store.ListInterfaceProfiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load interface profiles: "+err.Error())
		return
	}
	if err := validateUniquePrimaryInterfaceRole(profiles, input.Name, input.Role); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	previous, exists := findConfiguredLink(input.Name, vlans, virtuals, profiles)
	requestaudit.Enrich(r.Context(), input.Name, map[string]any{
		"editing": editing, "existed": exists, "before": previous, "after": input,
	})
	if editing && !exists {
		writeError(w, http.StatusNotFound, "managed interface not found")
		return
	}
	if !editing && exists {
		writeError(w, http.StatusConflict, "an interface with this name is already managed")
		return
	}
	if !editing {
		snapshot, snapshotErr := h.daemon.GetNetworkState(r.Context())
		if snapshotErr != nil {
			writeError(w, http.StatusBadGateway, "verify interface name: "+snapshotErr.Error())
			return
		}
		for _, existingInterface := range snapshot.Interfaces {
			if existingInterface.Name == input.Name {
				writeError(w, http.StatusConflict,
					"an interface with this name already exists and is managed by the operating system")
				return
			}
		}
	}
	if editing && previous.Kind != input.Kind {
		writeError(w, http.StatusConflict, "the interface type cannot be changed; create a new interface")
		return
	}
	if editing && input.Kind == "vlan" &&
		(previous.Parent != input.Parent || previous.VLANID != input.VLANID) {
		writeError(w, http.StatusConflict, "VLAN parent and ID cannot be changed after creation")
		return
	}
	if input.Kind == "vlan" {
		for _, vlan := range vlans {
			if vlan.Name != input.Name && vlan.Parent == input.Parent && vlan.VLANID == input.VLANID {
				writeError(w, http.StatusConflict,
					fmt.Sprintf("VLAN %d on %s is already managed as %s", input.VLANID, input.Parent, vlan.Name))
				return
			}
		}
	}

	if err := h.applyConfiguredLink(r.Context(), input); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := h.persistConfiguredLink(input); err != nil {
		h.rollbackConfiguredLink(previous, exists, input)
		writeError(w, http.StatusInternalServerError, "persist managed interface: "+err.Error())
		return
	}
	addressMode := "none"
	if len(input.IPv4) > 0 || len(input.IPv6) > 0 {
		addressMode = "static"
	}
	profile := model.InterfaceProfile{Name: input.Name, Role: input.Role,
		DisplayName: input.DisplayName, LinkManaged: true, AdminUp: input.AdminUp, MTU: input.MTU,
		AddressMode: addressMode, IPv4: append([]string(nil), input.IPv4...),
		IPv6: append([]string(nil), input.IPv6...)}
	if err := h.store.SaveInterfaceProfile(profile); err != nil {
		h.rollbackConfiguredLink(previous, exists, input)
		writeError(w, http.StatusInternalServerError, "persist interface profile: "+err.Error())
		return
	}
	status := http.StatusCreated
	if editing {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"interface": input})
}

func (h *NetworkHandler) DeleteManagedInterface(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if !safeInterfaceName(name) || name == "lo" {
		writeError(w, http.StatusUnprocessableEntity, "invalid managed interface name")
		return
	}
	vlans, err := h.store.ListVLANConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	virtuals, err := h.store.ListVirtualInterfaceConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	profiles, err := h.store.ListInterfaceProfiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	previous, exists := findConfiguredLink(name, vlans, virtuals, profiles)
	if !exists {
		writeError(w, http.StatusNotFound, "managed interface not found")
		return
	}
	requestaudit.Enrich(r.Context(), name, map[string]any{"before": previous})
	if err := h.ensureInterfaceUnused(name); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err := h.deleteConfiguredLink(r.Context(), previous); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if previous.Kind == "vlan" {
		err = h.store.DeleteVLANConfig(name)
	} else {
		err = h.store.DeleteVirtualInterfaceConfig(name)
	}
	if err != nil {
		_ = h.applyConfiguredLink(context.Background(), previous)
		writeError(w, http.StatusInternalServerError, "remove managed interface: "+err.Error())
		return
	}
	_ = h.store.DeleteInterfaceProfile(name)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (h *NetworkHandler) DeleteVLAN(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if !safeInterfaceName(name) {
		writeError(w, http.StatusUnprocessableEntity, "invalid VLAN name")
		return
	}
	configuredVLANs, err := h.store.ListVLANConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load managed VLANs: "+err.Error())
		return
	}
	var previousVLAN *model.VLANConfig
	for index := range configuredVLANs {
		if configuredVLANs[index].Name == name {
			copy := configuredVLANs[index]
			previousVLAN = &copy
			break
		}
	}
	if previousVLAN != nil {
		requestaudit.Enrich(r.Context(), name, map[string]any{"before": *previousVLAN})
	}
	if err := h.ensureInterfaceUnused(name); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err := h.daemon.DeleteVLAN(r.Context(), name); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := h.store.DeleteVLANConfig(name); err != nil {
		if previousVLAN != nil {
			_ = h.daemon.CreateVLAN(context.Background(), *previousVLAN)
		}
		writeError(w, http.StatusInternalServerError, "remove managed VLAN: "+err.Error())
		return
	}
	_ = h.store.DeleteInterfaceProfile(name)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func configuredLinks(vlans []model.VLANConfig, virtuals []model.VirtualInterfaceConfig,
	profiles map[string]model.InterfaceProfile) []model.ManagedInterfaceConfig {
	result := make([]model.ManagedInterfaceConfig, 0, len(vlans)+len(virtuals))
	for _, vlan := range vlans {
		profile := profiles[vlan.Name]
		result = append(result, model.ManagedInterfaceConfig{Name: vlan.Name, Kind: "vlan",
			Parent: vlan.Parent, VLANID: vlan.VLANID, MTU: vlan.MTU, IPv4: vlan.IPv4,
			IPv6: vlan.IPv6, AdminUp: vlan.AdminUp, Role: profile.Role,
			DisplayName: profile.DisplayName})
	}
	for _, virtual := range virtuals {
		profile := profiles[virtual.Name]
		result = append(result, model.ManagedInterfaceConfig{Name: virtual.Name, Kind: virtual.Kind,
			Members: virtual.Members, MTU: virtual.MTU, IPv4: virtual.IPv4,
			IPv6: virtual.IPv6, AdminUp: virtual.AdminUp, Role: profile.Role,
			DisplayName: profile.DisplayName})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Kind != result[j].Kind {
			return result[i].Kind < result[j].Kind
		}
		return result[i].Name < result[j].Name
	})
	return result
}

func findConfiguredLink(name string, vlans []model.VLANConfig,
	virtuals []model.VirtualInterfaceConfig, profiles map[string]model.InterfaceProfile) (
	model.ManagedInterfaceConfig, bool) {
	for _, link := range configuredLinks(vlans, virtuals, profiles) {
		if link.Name == name {
			return link, true
		}
	}
	return model.ManagedInterfaceConfig{}, false
}

func cleanInterfaceNames(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func normalizeAddressPrefixes(values []string, ipv4 bool) ([]string, error) {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Is4() != ipv4 || prefix.Addr().IsUnspecified() ||
			prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() {
			family := "IPv6"
			if ipv4 {
				family = "IPv4"
			}
			return nil, fmt.Errorf("invalid %s unicast prefix %q", family, value)
		}
		if ipv4 && prefix.Bits() <= 30 && prefix.Addr() == prefix.Masked().Addr() {
			return nil, fmt.Errorf("IPv4 %q é o endereço da rede; informe um endereço utilizável, como .1 com o mesmo prefixo", value)
		}
		canonical := prefix.String()
		if !seen[canonical] {
			seen[canonical] = true
			result = append(result, canonical)
		}
	}
	sort.Strings(result)
	return result, nil
}

func validateUniquePrimaryInterfaceRole(profiles map[string]model.InterfaceProfile, name, role string) error {
	role = strings.ToLower(strings.TrimSpace(role))
	switch role {
	case "host", "wan":
	default:
		return nil
	}
	for existingName, profile := range profiles {
		if existingName == name {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(profile.Role), role) {
			return fmt.Errorf("interface %s already owns the primary %s role; change that assignment first", existingName, strings.ToUpper(role))
		}
	}
	return nil
}

func validateManagedInterfaceConfig(input *model.ManagedInterfaceConfig) error {
	if !safeInterfaceName(input.Name) || input.Name == "lo" {
		return fmt.Errorf("invalid or protected interface name")
	}
	if input.Kind != "vlan" && input.Kind != "bridge" && input.Kind != "dummy" {
		return fmt.Errorf("interface type must be vlan, bridge or dummy")
	}
	if !validInterfaceRole(input.Role) || len([]rune(input.DisplayName)) > 80 {
		return fmt.Errorf("invalid interface role or display name")
	}
	if input.MTU < 576 || input.MTU > 65535 {
		return fmt.Errorf("interface MTU must be between 576 and 65535")
	}
	var err error
	input.IPv4, err = normalizeAddressPrefixes(input.IPv4, true)
	if err != nil {
		return err
	}
	input.IPv6, err = normalizeAddressPrefixes(input.IPv6, false)
	if err != nil {
		return err
	}
	switch input.Kind {
	case "vlan":
		if !safeInterfaceName(input.Parent) || input.Parent == "lo" {
			return fmt.Errorf("a VLAN precisa de uma interface pai física válida")
		}
		if input.Parent == input.Name {
			return fmt.Errorf("o nome da VLAN deve ser diferente da interface pai; use %s.%d", input.Parent, input.VLANID)
		}
		if input.VLANID < 1 || input.VLANID > 4094 {
			return fmt.Errorf("o ID da VLAN deve ficar entre 1 e 4094")
		}
		if len(input.Members) > 0 {
			return fmt.Errorf("VLAN interfaces cannot contain bridge members")
		}
	case "bridge":
		for _, member := range input.Members {
			if !safeInterfaceName(member) || member == input.Name || member == "lo" {
				return fmt.Errorf("invalid bridge member %q", member)
			}
		}
		input.Parent = ""
		input.VLANID = 0
	case "dummy":
		if len(input.Members) > 0 {
			return fmt.Errorf("virtual loopback interfaces cannot contain members")
		}
		input.Parent = ""
		input.VLANID = 0
	}
	return nil
}

func (h *NetworkHandler) applyConfiguredLink(ctx context.Context,
	input model.ManagedInterfaceConfig) error {
	if input.Kind == "vlan" {
		return h.daemon.CreateVLAN(ctx, model.VLANConfig{Name: input.Name, Parent: input.Parent,
			VLANID: input.VLANID, MTU: input.MTU, IPv4: input.IPv4, IPv6: input.IPv6,
			AdminUp: input.AdminUp})
	}
	return h.daemon.ApplyVirtualInterface(ctx, model.VirtualInterfaceConfig{Name: input.Name,
		Kind: input.Kind, Members: input.Members, MTU: input.MTU, IPv4: input.IPv4,
		IPv6: input.IPv6, AdminUp: input.AdminUp})
}

func (h *NetworkHandler) persistConfiguredLink(input model.ManagedInterfaceConfig) error {
	if input.Kind == "vlan" {
		return h.store.SaveVLANConfig(model.VLANConfig{Name: input.Name, Parent: input.Parent,
			VLANID: input.VLANID, MTU: input.MTU, IPv4: input.IPv4, IPv6: input.IPv6,
			AdminUp: input.AdminUp})
	}
	return h.store.SaveVirtualInterfaceConfig(model.VirtualInterfaceConfig{Name: input.Name,
		Kind: input.Kind, Members: input.Members, MTU: input.MTU, IPv4: input.IPv4,
		IPv6: input.IPv6, AdminUp: input.AdminUp})
}

func (h *NetworkHandler) deleteConfiguredLink(ctx context.Context,
	input model.ManagedInterfaceConfig) error {
	if input.Kind == "vlan" {
		return h.daemon.DeleteVLAN(ctx, input.Name)
	}
	return h.daemon.DeleteVirtualInterface(ctx, input.Name, input.Kind)
}

func (h *NetworkHandler) rollbackConfiguredLink(previous model.ManagedInterfaceConfig,
	existed bool, attempted model.ManagedInterfaceConfig) {
	if existed {
		_ = h.applyConfiguredLink(context.Background(), previous)
		_ = h.persistConfiguredLink(previous)
		return
	}
	_ = h.deleteConfiguredLink(context.Background(), attempted)
	if attempted.Kind == "vlan" {
		_ = h.store.DeleteVLANConfig(attempted.Name)
	} else {
		_ = h.store.DeleteVirtualInterfaceConfig(attempted.Name)
	}
}

func (h *NetworkHandler) ensureInterfaceUnused(name string) error {
	dhcpConfig, err := h.store.LoadDHCPConfig()
	if err != nil {
		return fmt.Errorf("load DHCP configuration: %w", err)
	}
	if dhcpConfig.Enabled {
		for _, scope := range dhcpConfig.Scopes {
			if scope.Enabled && scope.Interface == name {
				return fmt.Errorf("disable DHCP network %s before removing this interface", scope.Name)
			}
		}
	}
	routes, err := h.store.ListStoredRoutes()
	if err != nil {
		return fmt.Errorf("load managed routes: %w", err)
	}
	for _, route := range routes {
		if route.Enabled && route.Interface == name {
			return fmt.Errorf("remove or disable managed routes that use this interface")
		}
	}
	gateways, err := h.store.ListManagedGateways()
	if err != nil {
		return fmt.Errorf("load managed gateways: %w", err)
	}
	for _, gateway := range gateways {
		if gateway.Enabled && gateway.Interface == name {
			return fmt.Errorf("disable or remove gateway %s before removing this interface", gateway.Name)
		}
	}
	vlans, err := h.store.ListVLANConfigs()
	if err != nil {
		return err
	}
	for _, vlan := range vlans {
		if vlan.Parent == name {
			return fmt.Errorf("remove child VLAN %s before removing this interface", vlan.Name)
		}
	}
	virtuals, err := h.store.ListVirtualInterfaceConfigs()
	if err != nil {
		return err
	}
	for _, virtual := range virtuals {
		if containsString(virtual.Members, name) {
			return fmt.Errorf("remove %s from bridge %s before deleting it", name, virtual.Name)
		}
	}
	return nil
}

func (h *NetworkHandler) SaveRoute(w http.ResponseWriter, r *http.Request) {
	var input model.StoredRoute
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if id := strings.TrimSpace(r.PathValue("id")); id != "" {
		input.ID = id
	}
	if input.ID == "" {
		input.ID = uuid.NewString()
	}
	if err := validateManagedRoute(input.ManagedRoute); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if len([]rune(input.Description)) > 160 {
		writeError(w, http.StatusUnprocessableEntity, "route description is too long")
		return
	}
	destination, _ := netip.ParsePrefix(input.Destination)
	input.Destination = destination.Masked().String()
	input.Gateway = strings.TrimSpace(input.Gateway)
	if input.Gateway != "" {
		gateway, _ := netip.ParseAddr(input.Gateway)
		input.Gateway = gateway.Unmap().String()
	}
	input.Interface = strings.TrimSpace(input.Interface)
	input.Description = strings.TrimSpace(input.Description)
	snapshot, err := h.daemon.GetNetworkState(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "validate route against live network: "+err.Error())
		return
	}
	if err := validateRouteAgainstSnapshot(input.ManagedRoute, snapshot); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	previous, err := h.store.ListStoredRoutes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var previousRoute any
	for _, route := range previous {
		if route.ID == input.ID {
			previousRoute = route
			break
		}
	}
	requestaudit.Enrich(r.Context(), input.ID, map[string]any{"before": previousRoute, "after": input})
	if r.Method == http.MethodPut && !storedRouteExists(previous, input.ID) {
		writeError(w, http.StatusNotFound, "managed route not found")
		return
	}
	if duplicate := duplicateStoredRoute(previous, input); duplicate != nil {
		label := duplicate.Description
		if label == "" {
			label = duplicate.Destination + " via " + duplicate.Interface
		}
		writeError(w, http.StatusConflict, "an equivalent route already exists: "+label)
		return
	}
	gateways, err := h.store.ListManagedGateways()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load gateways: "+err.Error())
		return
	}
	for _, gateway := range gateways {
		if managedRouteKey(gatewayManagedRoute(gateway)) == managedRouteKey(input.ManagedRoute) {
			writeError(w, http.StatusConflict, "an equivalent default route is already managed as gateway "+gateway.Name)
			return
		}
	}
	if err := h.store.SaveStoredRoute(input); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated, _ := h.store.ListStoredRoutes()
	if err := h.daemon.ReplaceRoutes(r.Context(), desiredManagedRoutes(updated, gateways)); err != nil {
		restoreStoredRoutes(h.store, previous, updated)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"route": input})
}

func (h *NetworkHandler) DeleteRoute(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	previous, err := h.store.ListStoredRoutes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, route := range previous {
		if route.ID == id {
			requestaudit.Enrich(r.Context(), id, map[string]any{"before": route})
			break
		}
	}
	if err := h.store.DeleteStoredRoute(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	gateways, err := h.store.ListManagedGateways()
	if err != nil {
		restoreStoredRoutes(h.store, previous, nil)
		writeError(w, http.StatusInternalServerError, "load gateways: "+err.Error())
		return
	}
	updated, _ := h.store.ListStoredRoutes()
	if err := h.daemon.ReplaceRoutes(r.Context(), desiredManagedRoutes(updated, gateways)); err != nil {
		restoreStoredRoutes(h.store, previous, updated)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (h *NetworkHandler) SaveGateway(w http.ResponseWriter, r *http.Request) {
	var input model.ManagedGateway
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	pathID := strings.TrimSpace(r.PathValue("id"))
	editing := pathID != ""
	if editing {
		input.ID = pathID
	}
	if input.ID == "" {
		input.ID = uuid.NewString()
	}
	input.Name = strings.TrimSpace(input.Name)
	input.Family = strings.ToLower(strings.TrimSpace(input.Family))
	input.Address = strings.TrimSpace(input.Address)
	input.Interface = strings.TrimSpace(input.Interface)
	input.Description = strings.TrimSpace(input.Description)
	if err := validateManagedGateway(input); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	address, _ := netip.ParseAddr(input.Address)
	input.Address = address.Unmap().String()
	snapshot, err := h.daemon.GetNetworkState(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "validate gateway against live network: "+err.Error())
		return
	}
	if err := validateGatewayAgainstSnapshot(input, snapshot); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	previous, err := h.store.ListManagedGateways()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load gateways: "+err.Error())
		return
	}
	var previousGateway any
	for _, gateway := range previous {
		if gateway.ID == input.ID {
			previousGateway = gateway
			break
		}
	}
	requestaudit.Enrich(r.Context(), input.ID, map[string]any{"before": previousGateway, "after": input})
	if editing && !managedGatewayExists(previous, input.ID) {
		writeError(w, http.StatusNotFound, "managed gateway not found")
		return
	}
	for _, gateway := range previous {
		if gateway.ID != input.ID && strings.EqualFold(gateway.Name, input.Name) {
			writeError(w, http.StatusConflict, "another gateway already uses this name")
			return
		}
		if gateway.ID != input.ID && gateway.Family == input.Family &&
			gateway.Address == input.Address && gateway.Interface == input.Interface &&
			gateway.Metric == input.Metric {
			writeError(w, http.StatusConflict, "an equivalent gateway already exists")
			return
		}
	}
	routes, err := h.store.ListStoredRoutes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load managed routes: "+err.Error())
		return
	}
	inputRoute := gatewayManagedRoute(input)
	for _, route := range routes {
		if managedRouteKey(route.ManagedRoute) == managedRouteKey(inputRoute) {
			writeError(w, http.StatusConflict, "an equivalent default route already exists in static routes")
			return
		}
	}
	if err := h.store.SaveManagedGateway(input); err != nil {
		writeError(w, http.StatusInternalServerError, "persist gateway: "+err.Error())
		return
	}
	updated, _ := h.store.ListManagedGateways()
	if err := h.daemon.ReplaceRoutes(r.Context(), desiredManagedRoutes(routes, updated)); err != nil {
		restoreManagedGateways(h.store, previous, updated)
		_ = h.daemon.ReplaceRoutes(context.Background(), desiredManagedRoutes(routes, previous))
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status := http.StatusCreated
	if editing {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"gateway": input})
}

func (h *NetworkHandler) DeleteGateway(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	previous, err := h.store.ListManagedGateways()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load gateways: "+err.Error())
		return
	}
	if !managedGatewayExists(previous, id) {
		writeError(w, http.StatusNotFound, "managed gateway not found")
		return
	}
	for _, gateway := range previous {
		if gateway.ID == id {
			requestaudit.Enrich(r.Context(), id, map[string]any{"before": gateway})
			break
		}
	}
	routes, err := h.store.ListStoredRoutes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load managed routes: "+err.Error())
		return
	}
	if err := h.store.DeleteManagedGateway(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated, _ := h.store.ListManagedGateways()
	if err := h.daemon.ReplaceRoutes(r.Context(), desiredManagedRoutes(routes, updated)); err != nil {
		restoreManagedGateways(h.store, previous, updated)
		_ = h.daemon.ReplaceRoutes(context.Background(), desiredManagedRoutes(routes, previous))
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (h *NetworkHandler) SaveDHCP(w http.ResponseWriter, r *http.Request) {
	var config model.DHCPConfig
	if err := decodeBody(r, &config); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	previous, err := h.store.LoadDHCPConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	normalizeDHCPConfig(&config, previous)
	requestaudit.Enrich(r.Context(), "dhcp", map[string]any{
		"before": map[string]any{"enabled": previous.Enabled, "scopes": len(previous.Scopes), "reservations": len(previous.Reservations)},
		"after":  map[string]any{"enabled": config.Enabled, "scopes": len(config.Scopes), "reservations": len(config.Reservations)},
	})
	if err := h.validateDHCPConfig(config); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := h.applyAndPersistDHCP(r.Context(), config, previous); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": config})
}

// ControlDHCP is the single Manager-side entry point for DHCP service changes.
// Settings > Services therefore reuses the same persisted desired state and
// validation path as the Network page instead of bypassing it with systemctl.
func (h *NetworkHandler) ControlDHCP(ctx context.Context, action string) error {
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "start" && action != "stop" && action != "restart" && action != "toggle" {
		return fmt.Errorf("unsupported DHCP action %q", action)
	}

	previous, err := h.store.LoadDHCPConfig()
	if err != nil {
		return fmt.Errorf("load DHCP configuration: %w", err)
	}
	if action == "toggle" {
		snapshot, err := h.daemon.GetNetworkState(ctx)
		if err != nil {
			return fmt.Errorf("inspect DHCP runtime: %w", err)
		}
		if snapshot.DHCPServiceStatus == "active" {
			action = "stop"
		} else {
			action = "start"
		}
	}

	config := cloneDHCPConfig(previous)
	switch action {
	case "stop":
		config.Enabled = false
	case "start":
		config.Enabled = true
	case "restart":
		if !previous.Enabled {
			return errors.New("DHCP is disabled in the persisted network configuration; enable it before restarting")
		}
		config.Enabled = true
	}
	normalizeDHCPConfig(&config, previous)
	if err := h.validateDHCPConfig(config); err != nil {
		return err
	}
	if err := h.applyAndPersistDHCP(ctx, config, previous); err != nil {
		return err
	}
	return nil
}

// LocalResolverRequired reports whether an enabled DHCP scope currently
// advertises its own gateway as DNS. Stopping Unbound in that state would hand
// clients a resolver address with no listener, so managed service control uses
// this as a safety precondition.
func (h *NetworkHandler) LocalResolverRequired(_ context.Context) (bool, error) {
	config, err := h.store.LoadDHCPConfig()
	if err != nil {
		return false, err
	}
	return dhcpLocalResolverRequired(config), nil
}

func dhcpLocalResolverRequired(config model.DHCPConfig) bool {
	if !config.Enabled {
		return false
	}
	for _, scope := range config.Scopes {
		if !scope.Enabled {
			continue
		}
		gateway := strings.TrimSpace(scope.Gateway)
		if gateway != "" && len(scope.DNS) == 0 {
			return true
		}
		for _, dns := range scope.DNS {
			if gateway != "" && strings.TrimSpace(dns) == gateway {
				return true
			}
		}
	}
	return false
}

func cloneDHCPConfig(config model.DHCPConfig) model.DHCPConfig {
	cloned := config
	cloned.Scopes = append([]model.DHCPScope(nil), config.Scopes...)
	for index := range cloned.Scopes {
		cloned.Scopes[index].DNS = append([]string(nil), config.Scopes[index].DNS...)
		cloned.Scopes[index].IPv6DNS = append([]string(nil), config.Scopes[index].IPv6DNS...)
	}
	cloned.DNS = append([]string(nil), config.DNS...)
	cloned.Reservations = append([]model.DHCPReservation(nil), config.Reservations...)
	return cloned
}

func normalizeDHCPConfig(config *model.DHCPConfig, previous model.DHCPConfig) {
	for index := range config.Scopes {
		config.Scopes[index].ID = strings.TrimSpace(config.Scopes[index].ID)
		if config.Scopes[index].ID == "" {
			config.Scopes[index].ID = uuid.NewString()
		}
		config.Scopes[index].Name = strings.TrimSpace(config.Scopes[index].Name)
		config.Scopes[index].Interface = strings.TrimSpace(config.Scopes[index].Interface)
		config.Scopes[index].RangeStart = strings.TrimSpace(config.Scopes[index].RangeStart)
		config.Scopes[index].RangeEnd = strings.TrimSpace(config.Scopes[index].RangeEnd)
		config.Scopes[index].Netmask = strings.TrimSpace(config.Scopes[index].Netmask)
		config.Scopes[index].Gateway = strings.TrimSpace(config.Scopes[index].Gateway)
		config.Scopes[index].Domain = strings.ToLower(strings.TrimSpace(config.Scopes[index].Domain))
		config.Scopes[index].IPv6Mode = strings.ToLower(strings.TrimSpace(config.Scopes[index].IPv6Mode))
		if config.Scopes[index].IPv6Mode == "" {
			config.Scopes[index].IPv6Mode = "off"
		}
		if config.Scopes[index].IPv6PrefixLength == 0 {
			config.Scopes[index].IPv6PrefixLength = 64
		}
	}
	config.Reservations = append([]model.DHCPReservation(nil), previous.Reservations...)
	if len(config.Scopes) == 1 {
		for index := range config.Reservations {
			if config.Reservations[index].ScopeID == "" || config.Reservations[index].ScopeID == "legacy-main" {
				config.Reservations[index].ScopeID = config.Scopes[0].ID
			}
		}
	}
}

func (h *NetworkHandler) validateDHCPConfig(config model.DHCPConfig) error {
	if !config.Enabled {
		return nil
	}
	profiles, err := h.store.ListInterfaceProfiles()
	if err != nil {
		return fmt.Errorf("load interface profiles: %w", err)
	}
	vlans, err := h.store.ListVLANConfigs()
	if err != nil {
		return fmt.Errorf("load VLAN configuration: %w", err)
	}
	virtuals, err := h.store.ListVirtualInterfaceConfigs()
	if err != nil {
		return fmt.Errorf("load virtual interface configuration: %w", err)
	}
	managed := make(map[string]bool, len(vlans)+len(virtuals))
	for _, vlan := range vlans {
		managed[vlan.Name] = true
	}
	for _, virtual := range virtuals {
		managed[virtual.Name] = true
	}
	for _, scope := range config.Scopes {
		if !scope.Enabled {
			continue
		}
		role := profiles[scope.Interface].Role
		if !dhcpEligibleRole(role) && !(role == "unassigned" && managed[scope.Interface]) {
			return fmt.Errorf("DHCP network %s requires an internal interface or a SECENTRAL-managed logical interface", scope.Name)
		}
	}
	return nil
}

func (h *NetworkHandler) applyDHCPRuntime(ctx context.Context, config model.DHCPConfig) error {
	err := h.daemon.ApplyDHCP(ctx, config)
	needsFirewallBaseline := err != nil && (strings.Contains(err.Error(), "no confirmed firewall policy is available to synchronize recovery DHCP") ||
		strings.Contains(err.Error(), "SECENTRAL firewall must be active before applying internal network policy"))
	if err == nil || !needsFirewallBaseline {
		return err
	}

	// Commit-confirm baseline is intentionally volatile inside the privileged
	// daemon. Rehydrate it from the already-persisted Manager policy after a
	// daemon restart, then retry this exact DHCP desired state once.
	rules, listErr := h.store.List()
	if listErr != nil {
		return fmt.Errorf("DHCP recovery needs the confirmed firewall baseline: %w; load firewall policy: %v", err, listErr)
	}
	if baselineErr := h.daemon.ApplyRules(ctx, sortedFirewallRules(rules)); baselineErr != nil {
		return fmt.Errorf("DHCP recovery needs the confirmed firewall baseline: %w; restore firewall baseline: %v", err, baselineErr)
	}
	if retryErr := h.daemon.ApplyDHCP(ctx, config); retryErr != nil {
		return fmt.Errorf("retry DHCP after restoring firewall baseline: %w", retryErr)
	}
	return nil
}

func (h *NetworkHandler) applyAndPersistDHCP(ctx context.Context, config, previous model.DHCPConfig) error {
	if err := h.applyDHCPRuntime(ctx, config); err != nil {
		return fmt.Errorf("apply DHCP desired state: %w", err)
	}
	if err := h.store.SaveDHCPConfig(config); err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		rollbackErr := h.daemon.ApplyDHCP(rollbackCtx, previous)
		if rollbackErr != nil {
			return fmt.Errorf("persist DHCP configuration: %w; runtime rollback failed: %v", err, rollbackErr)
		}
		return fmt.Errorf("persist DHCP configuration: %w", err)
	}
	return nil
}

func (h *NetworkHandler) SaveReservation(w http.ResponseWriter, r *http.Request) {
	var reservation model.DHCPReservation
	if err := decodeBody(r, &reservation); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if reservation.ID == "" {
		reservation.ID = uuid.NewString()
	}
	reservation.MAC = strings.ToLower(strings.TrimSpace(reservation.MAC))
	reservation.ScopeID = strings.TrimSpace(reservation.ScopeID)
	reservation.ClientID = strings.TrimSpace(reservation.ClientID)
	reservation.IPv4 = strings.TrimSpace(reservation.IPv4)
	reservation.DUID = strings.ToLower(strings.TrimSpace(reservation.DUID))
	reservation.IPv6 = strings.TrimSpace(reservation.IPv6)
	reservation.Hostname = strings.TrimSpace(reservation.Hostname)
	reservation.DeviceType = strings.TrimSpace(reservation.DeviceType)
	if reservation.DeviceType == "" {
		reservation.DeviceType = "generic"
	}
	reservation.Comment = strings.TrimSpace(reservation.Comment)
	requestaudit.Enrich(r.Context(), reservation.ID, map[string]any{
		"hostname": reservation.Hostname, "mac": reservation.MAC, "ipv4": reservation.IPv4,
		"ipv6": reservation.IPv6, "scope_id": reservation.ScopeID, "device_type": reservation.DeviceType,
	})
	if !validUnicastMAC(reservation.MAC) {
		writeError(w, http.StatusUnprocessableEntity, "reservation requires a unicast MAC address")
		return
	}
	if address, err := netip.ParseAddr(reservation.IPv4); err != nil || !address.Is4() {
		writeError(w, http.StatusUnprocessableEntity, "reservation requires a valid IPv4 address")
		return
	}
	previous, err := h.store.LoadDHCPConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load DHCP configuration: "+err.Error())
		return
	}
	if reservation.ScopeID == "" {
		reservation.ScopeID = inferReservationScope(previous.Scopes, reservation.IPv4)
	}
	if reservation.ScopeID == "" {
		writeError(w, http.StatusUnprocessableEntity, "select the DHCP network for this reservation")
		return
	}
	validation := previous
	validation.Enabled = true
	validation.Reservations = append(append([]model.DHCPReservation(nil), previous.Reservations...), reservation)
	if err := networking.ValidateDHCPConfig(validation); err != nil {
		writeError(w, http.StatusUnprocessableEntity,
			"configure a valid DHCP subnet before adding the reservation: "+err.Error())
		return
	}
	if err := h.store.SaveDHCPReservation(reservation); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	updated, _ := h.store.LoadDHCPConfig()
	if updated.Enabled {
		if err := h.applyDHCPRuntime(r.Context(), updated); err != nil {
			_ = h.store.DeleteDHCPReservation(reservation.ID)
			_ = h.daemon.ApplyDHCP(context.Background(), previous)
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"reservation": reservation})
}

func (h *NetworkHandler) DeleteReservation(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	previous, _ := h.store.LoadDHCPConfig()
	var removed *model.DHCPReservation
	for index := range previous.Reservations {
		if previous.Reservations[index].ID == id {
			copy := previous.Reservations[index]
			removed = &copy
			break
		}
	}
	if removed == nil {
		writeError(w, http.StatusNotFound, "reservation not found")
		return
	}
	requestaudit.Enrich(r.Context(), id, map[string]any{
		"hostname": removed.Hostname, "mac": removed.MAC, "ipv4": removed.IPv4, "ipv6": removed.IPv6,
	})
	if err := h.store.DeleteDHCPReservation(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated, _ := h.store.LoadDHCPConfig()
	if updated.Enabled {
		if err := h.applyDHCPRuntime(r.Context(), updated); err != nil {
			_ = h.store.SaveDHCPReservation(*removed)
			_ = h.daemon.ApplyDHCP(context.Background(), previous)
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (h *NetworkHandler) UpdateDevice(w http.ResponseWriter, r *http.Request) {
	mac := strings.ToLower(strings.TrimSpace(r.PathValue("mac")))
	if !validUnicastMAC(mac) {
		writeError(w, http.StatusUnprocessableEntity, "invalid device MAC")
		return
	}
	var input struct {
		Name       string `json:"name"`
		DeviceType string `json:"device_type"`
	}
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	input.DeviceType = strings.TrimSpace(input.DeviceType)
	if len([]rune(input.Name)) > 80 || !validDeviceType(input.DeviceType) {
		writeError(w, http.StatusUnprocessableEntity, "invalid device name or type")
		return
	}
	if err := h.store.UpdateNetworkDeviceIdentity(mac, input.Name, input.DeviceType); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (h *NetworkHandler) ForgetDevice(w http.ResponseWriter, r *http.Request) {
	mac := strings.ToLower(strings.TrimSpace(r.PathValue("mac")))
	if !validUnicastMAC(mac) {
		writeError(w, http.StatusUnprocessableEntity, "invalid device MAC")
		return
	}
	if err := h.store.ForgetNetworkDevice(mac); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (h *NetworkHandler) mergeAndPersistDevices(snapshot model.NetworkSnapshot, config model.DHCPConfig) []model.NetworkDevice {
	now := snapshot.ObservedAt
	current := map[string]*model.NetworkDevice{}
	ensure := func(mac string) *model.NetworkDevice {
		mac = strings.ToLower(mac)
		if device := current[mac]; device != nil {
			return device
		}
		device := &model.NetworkDevice{MAC: mac, DeviceType: "generic", Vendor: vendorForMAC(mac),
			Source: "neighbor", Confidence: "low", FirstSeen: now, LastSeen: now, IPv6: []string{}}
		current[mac] = device
		return device
	}
	for _, neighbor := range snapshot.Neighbors {
		if !validObservedDevice(neighbor.IP, neighbor.MAC) {
			continue
		}
		device := ensure(neighbor.MAC)
		device.Online = true
		device.Interface = neighbor.Interface
		address, _ := netip.ParseAddr(neighbor.IP)
		if address.Is4() {
			device.IPv4 = address.String()
		} else if !containsString(device.IPv6, address.String()) {
			device.IPv6 = append(device.IPv6, address.String())
		}
	}
	for _, lease := range snapshot.DHCPLeases {
		if !validObservedDevice(lease.IP, lease.MAC) {
			continue
		}
		device := ensure(lease.MAC)
		device.Online = true
		device.IPv4, device.Hostname, device.Source, device.Confidence = lease.IP, lease.Hostname, "dhcp", "high"
		device.ExpiresAt = lease.ExpiresAt
		device.DeviceType = classifyDevice(lease.Hostname, device.Vendor)
	}
	for _, reservation := range config.Reservations {
		if !validUnicastMAC(reservation.MAC) {
			continue
		}
		device := current[strings.ToLower(reservation.MAC)]
		if device == nil {
			continue
		}
		if device.Hostname == "" {
			device.Hostname = reservation.Hostname
		}
		if device.IPv4 == "" {
			device.IPv4 = reservation.IPv4
		}
		device.Source, device.Confidence = "reservation", "high"
		if validDeviceType(reservation.DeviceType) && reservation.DeviceType != "generic" {
			device.DeviceType = reservation.DeviceType
		} else {
			device.DeviceType = classifyDevice(device.Hostname, device.Vendor)
		}
	}
	for _, device := range current {
		sort.Strings(device.IPv6)
		_ = h.store.UpsertNetworkDevice(*device)
	}
	stored, err := h.store.ListNetworkDevices()
	if err != nil {
		stored = []model.NetworkDevice{}
	}
	clean := stored[:0]
	for index := range stored {
		if !validStoredDevice(stored[index]) {
			_ = h.store.ForgetNetworkDevice(stored[index].MAC)
			continue
		}
		live := current[strings.ToLower(stored[index].MAC)]
		stored[index].Online = live != nil && live.Online
		if live != nil {
			stored[index].ExpiresAt = live.ExpiresAt
			if live.Online {
				stored[index].LastSeen = now
			}
		}
		enrichDeviceNetwork(&stored[index], snapshot, config)
		clean = append(clean, stored[index])
	}
	return clean
}

func inferReservationScope(scopes []model.DHCPScope, ipv4 string) string {
	address, err := netip.ParseAddr(strings.TrimSpace(ipv4))
	if err != nil || !address.Is4() {
		return ""
	}
	for _, scope := range scopes {
		gateway, gatewayErr := netip.ParseAddr(scope.Gateway)
		mask, maskErr := netip.ParseAddr(scope.Netmask)
		if gatewayErr != nil || maskErr != nil || !gateway.Is4() || !mask.Is4() {
			continue
		}
		bytes := mask.As4()
		ones, bits := net.IPMask(bytes[:]).Size()
		if bits == 32 && netip.PrefixFrom(gateway, ones).Masked().Contains(address) {
			return scope.ID
		}
	}
	return ""
}

func enrichDeviceNetwork(device *model.NetworkDevice, snapshot model.NetworkSnapshot, config model.DHCPConfig) {
	device.AddressMode = "dynamic"
	for _, scope := range config.Scopes {
		if scope.Interface == device.Interface || scope.ID == inferReservationScope(config.Scopes, device.IPv4) {
			device.ScopeID, device.NetworkName = scope.ID, scope.Name
			break
		}
	}
	for _, networkInterface := range snapshot.Interfaces {
		if networkInterface.Name == device.Interface {
			device.VLANID = networkInterface.VLANID
			break
		}
	}
	for _, reservation := range config.Reservations {
		if strings.EqualFold(reservation.MAC, device.MAC) {
			device.ScopeID = reservation.ScopeID
			for _, scope := range config.Scopes {
				if scope.ID == reservation.ScopeID {
					device.NetworkName = scope.Name
					break
				}
			}
			device.AddressMode = "reserved"
			return
		}
	}
}

func inferredInterfaceProfile(snapshot model.NetworkSnapshot, networkInterface model.NetworkInterface) model.InterfaceProfile {
	role := "unassigned"
	if snapshot.Mode.IsHost() && networkInterface.Name != "lo" && networkInterface.DefaultIPv4 {
		role = "host"
	}
	return model.InterfaceProfile{Name: networkInterface.Name, Role: role}
}

func desiredManagedRoutes(routes []model.StoredRoute, gateways []model.ManagedGateway) []model.ManagedRoute {
	result := make([]model.ManagedRoute, 0, len(routes)+len(gateways))
	seen := map[string]bool{}
	for _, route := range routes {
		key := managedRouteKey(route.ManagedRoute)
		if !seen[key] {
			seen[key] = true
			result = append(result, route.ManagedRoute)
		}
	}
	for _, gateway := range gateways {
		route := gatewayManagedRoute(gateway)
		key := managedRouteKey(route)
		if !seen[key] {
			seen[key] = true
			result = append(result, route)
		}
	}
	return result
}

func gatewayManagedRoute(gateway model.ManagedGateway) model.ManagedRoute {
	destination := "0.0.0.0/0"
	if gateway.Family == "ipv6" {
		destination = "::/0"
	}
	return model.ManagedRoute{ID: "gateway:" + gateway.ID, Family: gateway.Family,
		Destination: destination, Gateway: gateway.Address, Interface: gateway.Interface,
		Metric: gateway.Metric, Enabled: gateway.Enabled}
}

func managedRouteKey(route model.ManagedRoute) string {
	return strings.Join([]string{route.Family, route.Destination, route.Gateway,
		route.Interface, fmt.Sprint(route.Metric), fmt.Sprint(route.Enabled)}, "|")
}

func storedRouteExists(routes []model.StoredRoute, id string) bool {
	for _, route := range routes {
		if route.ID == id {
			return true
		}
	}
	return false
}

func duplicateStoredRoute(routes []model.StoredRoute, candidate model.StoredRoute) *model.StoredRoute {
	for index := range routes {
		route := &routes[index]
		if route.ID != candidate.ID && managedRouteKey(route.ManagedRoute) == managedRouteKey(candidate.ManagedRoute) {
			return route
		}
	}
	return nil
}

func managedGatewayExists(gateways []model.ManagedGateway, id string) bool {
	for _, gateway := range gateways {
		if gateway.ID == id {
			return true
		}
	}
	return false
}

func restoreStoredRoutes(store NetworkStore, before, after []model.StoredRoute) {
	beforeIDs := map[string]bool{}
	for _, route := range before {
		beforeIDs[route.ID] = true
		_ = store.SaveStoredRoute(route)
	}
	for _, route := range after {
		if !beforeIDs[route.ID] {
			_ = store.DeleteStoredRoute(route.ID)
		}
	}
}

func restoreManagedGateways(store NetworkStore, before, after []model.ManagedGateway) {
	beforeIDs := map[string]bool{}
	for _, gateway := range before {
		beforeIDs[gateway.ID] = true
		_ = store.SaveManagedGateway(gateway)
	}
	for _, gateway := range after {
		if !beforeIDs[gateway.ID] {
			_ = store.DeleteManagedGateway(gateway.ID)
		}
	}
}

func validateManagedRoute(route model.ManagedRoute) error {
	if route.Family != "ipv4" && route.Family != "ipv6" {
		return fmt.Errorf("route family must be ipv4 or ipv6")
	}
	prefix, err := netip.ParsePrefix(route.Destination)
	if err != nil {
		return fmt.Errorf("invalid route destination")
	}
	if (route.Family == "ipv4") != prefix.Addr().Is4() {
		return fmt.Errorf("route family does not match destination")
	}
	if route.Gateway != "" {
		gateway, err := netip.ParseAddr(route.Gateway)
		if err != nil || gateway.Is4() != prefix.Addr().Is4() || gateway.IsMulticast() || gateway.IsUnspecified() {
			return fmt.Errorf("invalid route gateway")
		}
	}
	if !safeInterfaceName(route.Interface) {
		return fmt.Errorf("invalid route interface")
	}
	if route.Metric < 0 || route.Metric > 65535 {
		return fmt.Errorf("route metric must be between 0 and 65535")
	}
	return nil
}

func validateManagedGateway(gateway model.ManagedGateway) error {
	if len([]rune(gateway.Name)) < 2 || len([]rune(gateway.Name)) > 64 {
		return fmt.Errorf("gateway name must contain between 2 and 64 characters")
	}
	if gateway.Family != "ipv4" && gateway.Family != "ipv6" {
		return fmt.Errorf("gateway family must be ipv4 or ipv6")
	}
	address, err := netip.ParseAddr(gateway.Address)
	if err != nil || address.Is4() != (gateway.Family == "ipv4") || address.IsUnspecified() ||
		address.IsLoopback() || address.IsMulticast() {
		return fmt.Errorf("gateway requires a valid unicast address matching its family")
	}
	if !safeInterfaceName(gateway.Interface) || gateway.Interface == "lo" {
		return fmt.Errorf("gateway requires a valid non-loopback interface")
	}
	if gateway.Metric < 1 || gateway.Metric > 65535 {
		return fmt.Errorf("gateway metric must be between 1 and 65535")
	}
	if len([]rune(gateway.Description)) > 160 {
		return fmt.Errorf("gateway description is too long")
	}
	return nil
}

func validateRouteAgainstSnapshot(route model.ManagedRoute, snapshot model.NetworkSnapshot) error {
	var networkInterface *model.NetworkInterface
	for index := range snapshot.Interfaces {
		if snapshot.Interfaces[index].Name == route.Interface {
			networkInterface = &snapshot.Interfaces[index]
			break
		}
	}
	if networkInterface == nil {
		return fmt.Errorf("selected route interface does not exist")
	}
	if route.Interface == "lo" {
		return fmt.Errorf("system loopback cannot be used as a managed route interface")
	}
	if route.Gateway != "" {
		gateway, _ := netip.ParseAddr(route.Gateway)
		if err := validateNextHopOnInterface(gateway.Unmap(), *networkInterface); err != nil {
			return err
		}
	}
	if route.Enabled {
		for _, kernelRoute := range snapshot.Routes {
			if !kernelRoute.Managed && kernelRoute.Family == route.Family &&
				kernelRoute.Destination == route.Destination && kernelRoute.Gateway == route.Gateway &&
				kernelRoute.Interface == route.Interface && kernelRoute.Metric == route.Metric {
				return fmt.Errorf("an equivalent route is already supplied by %s", kernelRoute.ProtocolName)
			}
		}
	}
	return nil
}

func validateGatewayAgainstSnapshot(gateway model.ManagedGateway, snapshot model.NetworkSnapshot) error {
	var networkInterface *model.NetworkInterface
	for index := range snapshot.Interfaces {
		if snapshot.Interfaces[index].Name == gateway.Interface {
			networkInterface = &snapshot.Interfaces[index]
			break
		}
	}
	if networkInterface == nil {
		return fmt.Errorf("selected gateway interface does not exist")
	}
	address, _ := netip.ParseAddr(gateway.Address)
	if err := validateNextHopOnInterface(address.Unmap(), *networkInterface); err != nil {
		return err
	}
	if gateway.Enabled {
		destination := "0.0.0.0/0"
		if gateway.Family == "ipv6" {
			destination = "::/0"
		}
		for _, route := range snapshot.Routes {
			if !route.Managed && route.Family == gateway.Family && route.Destination == destination &&
				route.Gateway == gateway.Address && route.Interface == gateway.Interface &&
				route.Metric == gateway.Metric {
				return fmt.Errorf("this default route is already supplied by %s; use another metric or keep it system-managed", route.ProtocolName)
			}
		}
	}
	return nil
}

func validateNextHopOnInterface(gateway netip.Addr, networkInterface model.NetworkInterface) error {
	addresses := networkInterface.IPv6
	family := "IPv6"
	if gateway.Is4() {
		addresses = networkInterface.IPv4
		family = "IPv4"
	}
	matchingFamily := false
	for _, value := range addresses {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Is4() != gateway.Is4() {
			continue
		}
		matchingFamily = true
		if prefix.Addr().Unmap() == gateway.Unmap() {
			return fmt.Errorf("gateway cannot be the interface's own address")
		}
		if prefix.Contains(gateway) {
			return nil
		}
	}
	if !matchingFamily {
		return fmt.Errorf("interface %s has no %s address", networkInterface.Name, family)
	}
	return fmt.Errorf("gateway is outside the networks directly connected to interface %s", networkInterface.Name)
}

func gatewayStatuses(gateways []model.ManagedGateway, snapshot model.NetworkSnapshot) []model.GatewayStatus {
	result := make([]model.GatewayStatus, 0, len(gateways))
	for _, gateway := range gateways {
		status := model.GatewayStatus{ManagedGateway: gateway, State: "pending", Issues: []string{}}
		if !gateway.Enabled {
			status.State = "disabled"
			result = append(result, status)
			continue
		}
		var networkInterface *model.NetworkInterface
		for index := range snapshot.Interfaces {
			if snapshot.Interfaces[index].Name == gateway.Interface {
				networkInterface = &snapshot.Interfaces[index]
				break
			}
		}
		if networkInterface == nil {
			status.State = "down"
			status.Issues = append(status.Issues, "interface não encontrada")
			result = append(result, status)
			continue
		}
		status.InterfaceUp = networkInterface.AdminUp &&
			(networkInterface.Status == "up" || networkInterface.Carrier ||
				networkInterface.Kind == "bridge" || networkInterface.Kind == "dummy")
		if !networkInterface.AdminUp {
			status.Issues = append(status.Issues, "interface desativada")
		} else if !status.InterfaceUp {
			status.Issues = append(status.Issues, "interface sem link")
		}
		destination := "0.0.0.0/0"
		if gateway.Family == "ipv6" {
			destination = "::/0"
		}
		for _, route := range snapshot.Routes {
			if route.Managed && route.Destination == destination && route.Gateway == gateway.Address &&
				route.Interface == gateway.Interface && route.Metric == gateway.Metric {
				status.Installed = true
				break
			}
		}
		if !status.Installed {
			status.Issues = append(status.Issues, "rota padrão não instalada")
		}
		for _, neighbor := range snapshot.Neighbors {
			if neighbor.Interface == gateway.Interface && neighbor.IP == gateway.Address {
				status.NeighborState = neighbor.State
				break
			}
		}
		if status.InterfaceUp && status.Installed {
			status.State = "ready"
		} else if !status.InterfaceUp {
			status.State = "down"
		}
		result = append(result, status)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Metric != result[j].Metric {
			return result[i].Metric < result[j].Metric
		}
		return result[i].Name < result[j].Name
	})
	return result
}

var interfaceNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

func safeInterfaceName(value string) bool { return interfaceNamePattern.MatchString(value) }

func validUnicastMAC(value string) bool {
	mac, err := net.ParseMAC(strings.TrimSpace(value))
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 {
		return false
	}
	for _, part := range mac {
		if part != 0 {
			return true
		}
	}
	return false
}

func validObservedDevice(ipValue, macValue string) bool {
	if !validUnicastMAC(macValue) {
		return false
	}
	address, err := netip.ParseAddr(ipValue)
	return err == nil && !address.IsUnspecified() && !address.IsLoopback() && !address.IsMulticast()
}

func validStoredDevice(device model.NetworkDevice) bool {
	if !validUnicastMAC(device.MAC) {
		return false
	}
	values := append([]string{device.IPv4}, device.IPv6...)
	for _, value := range values {
		if value == "" {
			continue
		}
		address, err := netip.ParseAddr(value)
		if err != nil || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
			return false
		}
	}
	return true
}

func vendorForMAC(mac string) string {
	prefix := strings.ToUpper(strings.ReplaceAll(mac, ":", ""))
	if len(prefix) < 6 {
		return "Fabricante desconhecido"
	}
	known := map[string]string{
		"525400": "Red Hat / QEMU", "080027": "Oracle VirtualBox",
		"000C29": "VMware", "001C42": "Parallels", "B827EB": "Raspberry Pi",
		"D850E6": "ASUS", "F4F5D8": "Google", "3CD92B": "HP",
	}
	if vendor := known[prefix[:6]]; vendor != "" {
		return vendor
	}
	return "Fabricante desconhecido"
}

func classifyDevice(hostname, vendor string) string {
	value := strings.ToLower(hostname + " " + vendor)
	switch {
	case strings.Contains(value, "iphone") || strings.Contains(value, "ipad") || strings.Contains(value, "apple"):
		return "apple"
	case strings.Contains(value, "android") || strings.Contains(value, "samsung") || strings.Contains(value, "xiaomi"):
		return "android"
	case strings.Contains(value, "windows") || strings.Contains(value, "desktop") || strings.Contains(value, "workstation"):
		return "windows"
	case strings.Contains(value, "linux") || strings.Contains(value, "raspberry"):
		return "linux"
	case strings.Contains(value, "camera") || strings.Contains(value, "dvr") || strings.Contains(value, "nvr"):
		return "camera"
	case strings.Contains(value, "printer") || strings.Contains(value, "impressora") || strings.Contains(value, "hp"):
		return "printer"
	case strings.Contains(value, "qemu") || strings.Contains(value, "virtualbox") || strings.Contains(value, "vmware"):
		return "virtual"
	case strings.Contains(value, "router") || strings.Contains(value, "gateway"):
		return "network"
	default:
		return "generic"
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func dhcpEligibleRole(role string) bool {
	switch role {
	case "internal", "lan", "dmz", "guest", "iot":
		return true
	default:
		return false
	}
}

func dhcpInterfaceEnabled(config model.DHCPConfig, name string) bool {
	if len(config.Scopes) == 0 {
		return config.Interface == name
	}
	for _, scope := range config.Scopes {
		if scope.Enabled && scope.Interface == name {
			return true
		}
	}
	return false
}

func validInterfaceRole(role string) bool {
	switch role {
	case "host", "wan", "internal", "lan", "dmz", "guest", "iot", "unassigned":
		return true
	default:
		return false
	}
}

func validDeviceType(value string) bool {
	switch value {
	case "generic", "network", "windows", "linux", "android", "apple", "camera", "printer", "virtual":
		return true
	default:
		return false
	}
}

func deviceStats(devices []model.NetworkDevice) map[string]int {
	stats := map[string]int{"total": len(devices)}
	for _, device := range devices {
		if device.Online {
			stats["online"]++
		}
		if device.IPv4 != "" {
			stats["ipv4"]++
		}
		if len(device.IPv6) > 0 {
			stats["ipv6"]++
		}
		if device.Source == "dhcp" || device.Source == "reservation" {
			stats["identified"]++
		}
		if device.Confidence == "low" {
			stats["low_confidence"]++
		}
	}
	return stats
}
