package model

import "time"

const ManagedRouteProtocol = 196

type NetworkInterface struct {
	Name        string   `json:"name"`
	Index       int      `json:"index"`
	Kind        string   `json:"kind"`
	Status      string   `json:"status"`
	AdminUp     bool     `json:"admin_up"`
	Carrier     bool     `json:"carrier"`
	MTU         int      `json:"mtu"`
	MAC         string   `json:"mac"`
	IPv4        []string `json:"ipv4"`
	IPv6        []string `json:"ipv6"`
	SpeedMbps   int      `json:"speed_mbps"`
	Driver      string   `json:"driver,omitempty"`
	Duplex      string   `json:"duplex,omitempty"`
	Wireless    bool     `json:"wireless"`
	Parent      string   `json:"parent,omitempty"`
	VLANID      int      `json:"vlan_id,omitempty"`
	Master      string   `json:"master,omitempty"`
	RXBytes     uint64   `json:"rx_bytes"`
	TXBytes     uint64   `json:"tx_bytes"`
	RXPackets   uint64   `json:"rx_packets"`
	TXPackets   uint64   `json:"tx_packets"`
	RXErrors    uint64   `json:"rx_errors"`
	TXErrors    uint64   `json:"tx_errors"`
	RouteCount  int      `json:"route_count"`
	DefaultIPv4 bool     `json:"default_ipv4"`
	DefaultIPv6 bool     `json:"default_ipv6"`
}

type KernelRoute struct {
	ID           string   `json:"id"`
	Family       string   `json:"family"`
	Destination  string   `json:"destination"`
	Gateway      string   `json:"gateway,omitempty"`
	Source       string   `json:"source,omitempty"`
	Interface    string   `json:"interface"`
	Metric       int      `json:"metric"`
	Table        int      `json:"table"`
	Protocol     int      `json:"protocol"`
	ProtocolName string   `json:"protocol_name"`
	Scope        int      `json:"scope"`
	Type         int      `json:"type"`
	Managed      bool     `json:"managed"`
	Active       bool     `json:"active"`
	Issues       []string `json:"issues"`
}

type NetworkNeighbor struct {
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	Interface string    `json:"interface"`
	State     string    `json:"state"`
	LastSeen  time.Time `json:"last_seen"`
}

type DHCPLease struct {
	MAC       string     `json:"mac"`
	IP        string     `json:"ip"`
	Hostname  string     `json:"hostname,omitempty"`
	ClientID  string     `json:"client_id,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type NetworkSnapshot struct {
	Mode                    OperatingMode      `json:"mode"`
	ConfiguredHostInterface string             `json:"configured_host_interface,omitempty"`
	ConfiguredWANInterface  string             `json:"configured_wan_interface,omitempty"`
	ConfiguredLANInterface  string             `json:"configured_lan_interface,omitempty"`
	Interfaces              []NetworkInterface `json:"interfaces"`
	Routes                  []KernelRoute      `json:"routes"`
	Neighbors               []NetworkNeighbor  `json:"neighbors"`
	DHCPLeases              []DHCPLease        `json:"dhcp_leases"`
	DHCPServiceStatus       string             `json:"dhcp_service_status"`
	ObservedAt              time.Time          `json:"observed_at"`
}

type VLANConfig struct {
	Name    string   `json:"name"`
	Parent  string   `json:"parent"`
	VLANID  int      `json:"vlan_id"`
	MTU     int      `json:"mtu,omitempty"`
	IPv4    []string `json:"ipv4,omitempty"`
	IPv6    []string `json:"ipv6,omitempty"`
	AdminUp bool     `json:"admin_up"`
}

// VirtualInterfaceConfig is the desired state for SECENTRAL-owned logical
// links. VLAN topology remains in VLANConfig for backwards compatibility;
// bridges and dummy links use this representation directly.
type VirtualInterfaceConfig struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Members []string `json:"members,omitempty"`
	MTU     int      `json:"mtu,omitempty"`
	IPv4    []string `json:"ipv4,omitempty"`
	IPv6    []string `json:"ipv6,omitempty"`
	AdminUp bool     `json:"admin_up"`
}

// ManagedInterfaceConfig is the backend-neutral API model used by the
// interface center. Role and display name are policy metadata; the remaining
// fields describe the Linux link owned by SECENTRAL.
type ManagedInterfaceConfig struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Parent      string   `json:"parent,omitempty"`
	VLANID      int      `json:"vlan_id,omitempty"`
	Members     []string `json:"members,omitempty"`
	MTU         int      `json:"mtu,omitempty"`
	IPv4        []string `json:"ipv4,omitempty"`
	IPv6        []string `json:"ipv6,omitempty"`
	AdminUp     bool     `json:"admin_up"`
	Role        string   `json:"role"`
	DisplayName string   `json:"display_name,omitempty"`
}

type InterfaceLinkConfig struct {
	Name            string   `json:"name"`
	AdminUp         bool     `json:"admin_up"`
	MTU             int      `json:"mtu"`
	ManageAddresses bool     `json:"manage_addresses,omitempty"`
	IPv4            []string `json:"ipv4,omitempty"`
	IPv6            []string `json:"ipv6,omitempty"`
}

type ManagedRoute struct {
	ID          string `json:"id"`
	Family      string `json:"family"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Interface   string `json:"interface"`
	Metric      int    `json:"metric"`
	Enabled     bool   `json:"enabled"`
}

// ManagedGateway represents an upstream next hop owned by SECENTRAL. It is
// translated into a default route while keeping DHCP/NetworkManager routes
// untouched because SECENTRAL uses a dedicated kernel route protocol.
type ManagedGateway struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Family      string    `json:"family"`
	Address     string    `json:"address"`
	Interface   string    `json:"interface"`
	Metric      int       `json:"metric"`
	Enabled     bool      `json:"enabled"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// GatewayStatus combines the desired gateway with lightweight live evidence.
// "ready" means that the link is operational and the corresponding default
// route is installed; it is deliberately not presented as an Internet probe.
type GatewayStatus struct {
	ManagedGateway
	State         string   `json:"state"`
	Installed     bool     `json:"installed"`
	InterfaceUp   bool     `json:"interface_up"`
	NeighborState string   `json:"neighbor_state,omitempty"`
	Issues        []string `json:"issues"`
}

type DHCPReservation struct {
	ID         string `json:"id"`
	ScopeID    string `json:"scope_id"`
	Hostname   string `json:"hostname"`
	MAC        string `json:"mac"`
	ClientID   string `json:"client_id,omitempty"`
	IPv4       string `json:"ipv4"`
	DUID       string `json:"duid,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
	DeviceType string `json:"device_type,omitempty"`
	Comment    string `json:"comment,omitempty"`
}

// DHCPScope is one directly connected LAN/VLAN served by the isolated
// dnsmasq instance. IPv6 uses the interface prefix as its constructor so
// delegated or renumbered prefixes do not have to be copied into SECENTRAL.
type DHCPScope struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Enabled          bool     `json:"enabled"`
	Interface        string   `json:"interface"`
	RangeStart       string   `json:"range_start"`
	RangeEnd         string   `json:"range_end"`
	Netmask          string   `json:"netmask"`
	Gateway          string   `json:"gateway"`
	DNS              []string `json:"dns"`
	Domain           string   `json:"domain"`
	LeaseTimeMinutes int      `json:"lease_time_minutes"`
	Authoritative    bool     `json:"authoritative"`
	IPv6Mode         string   `json:"ipv6_mode"`
	IPv6RangeStart   string   `json:"ipv6_range_start,omitempty"`
	IPv6RangeEnd     string   `json:"ipv6_range_end,omitempty"`
	IPv6PrefixLength int      `json:"ipv6_prefix_length"`
	IPv6DNS          []string `json:"ipv6_dns"`
}

type DHCPConfig struct {
	Enabled bool        `json:"enabled"`
	Scopes  []DHCPScope `json:"scopes"`
	// The fields below keep API and database compatibility with installations
	// created before multi-network DHCP. They mirror the first scope.
	Interface        string            `json:"interface"`
	RangeStart       string            `json:"range_start"`
	RangeEnd         string            `json:"range_end"`
	Netmask          string            `json:"netmask"`
	Gateway          string            `json:"gateway"`
	DNS              []string          `json:"dns"`
	Domain           string            `json:"domain"`
	LeaseTimeMinutes int               `json:"lease_time_minutes"`
	Authoritative    bool              `json:"authoritative"`
	Reservations     []DHCPReservation `json:"reservations"`
}

// InternalNetworkFirewallPolicy is derived from enabled DHCP scopes at the
// privileged boundary. It grants only the services those networks require on
// the appliance and routed IPv4 egress to the configured WAN. Inter-network
// traffic remains fail-closed unless an explicit firewall or VPN policy opens
// it, so repeating LAN/Guest/IoT roles does not merge their security zones.
type InternalNetworkFirewallPolicy struct {
	Enabled    bool     `json:"enabled"`
	Interfaces []string `json:"interfaces"`
}

type InterfaceProfile struct {
	Name        string    `json:"name"`
	Role        string    `json:"role"`
	DisplayName string    `json:"display_name"`
	LinkManaged bool      `json:"link_managed"`
	AdminUp     bool      `json:"admin_up"`
	MTU         int       `json:"mtu"`
	AddressMode string    `json:"address_mode"`
	IPv4        []string  `json:"ipv4,omitempty"`
	IPv6        []string  `json:"ipv6,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type StoredRoute struct {
	ManagedRoute
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type NetworkDevice struct {
	MAC         string     `json:"mac"`
	Hostname    string     `json:"hostname"`
	CustomName  string     `json:"custom_name"`
	Vendor      string     `json:"vendor"`
	DeviceType  string     `json:"device_type"`
	Interface   string     `json:"interface"`
	IPv4        string     `json:"ipv4"`
	IPv6        []string   `json:"ipv6"`
	Source      string     `json:"source"`
	Confidence  string     `json:"confidence"`
	FirstSeen   time.Time  `json:"first_seen"`
	LastSeen    time.Time  `json:"last_seen"`
	Online      bool       `json:"online"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	ScopeID     string     `json:"scope_id,omitempty"`
	NetworkName string     `json:"network_name,omitempty"`
	VLANID      int        `json:"vlan_id,omitempty"`
	AddressMode string     `json:"address_mode,omitempty"`
}
