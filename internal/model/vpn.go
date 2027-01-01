package model

// WireGuardConfig is the non-secret desired state persisted by the Manager.
// The appliance private key never crosses the privileged IPC boundary: the
// Net-Daemon creates and retains it in the root-only wg-quick configuration.
// One-time remote-client provisioning uses the separate ephemeral envelope
// below and never places a private key in this persisted structure.
type WireGuardConfig struct {
	Backend        string          `json:"backend"`
	InterfaceName  string          `json:"interface_name"`
	Addresses      []string        `json:"addresses"`
	PublicEndpoint string          `json:"public_endpoint,omitempty"`
	ListenPort     int             `json:"listen_port,omitempty"`
	MTU            int             `json:"mtu,omitempty"`
	DNS            []string        `json:"dns,omitempty"`
	Enabled        bool            `json:"enabled"`
	Peers          []WireGuardPeer `json:"peers"`
}

// WireGuardPeer contains only peer-public material and routing intent. A peer
// private key or preshared key is intentionally not part of the SECENTRAL API.
type WireGuardPeer struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Mode                string   `json:"mode,omitempty"`
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowed_ips"`
	AccessNetworks      []string `json:"access_networks"`
	InternetAccess      bool     `json:"internet_access"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`
}

type WireGuardPeerRuntime struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Mode                string   `json:"mode"`
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowed_ips"`
	AccessNetworks      []string `json:"access_networks"`
	InternetAccess      bool     `json:"internet_access"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`
	Connected           bool     `json:"connected"`
	LatestHandshake     string   `json:"latest_handshake,omitempty"`
	ReceiveBytes        uint64   `json:"receive_bytes"`
	TransmitBytes       uint64   `json:"transmit_bytes"`
}

// VPNOverview is the sanitized operational projection returned to the browser.
// It never contains the interface private key or the private-key field emitted
// by `wg show ... dump`.
type VPNOverview struct {
	Backend           string                 `json:"backend"`
	OperatingMode     OperatingMode          `json:"operating_mode"`
	Installed         bool                   `json:"installed"`
	Version           string                 `json:"version,omitempty"`
	Configured        bool                   `json:"configured"`
	Enabled           bool                   `json:"enabled"`
	Active            bool                   `json:"active"`
	ServiceStatus     string                 `json:"service_status"`
	InterfaceName     string                 `json:"interface_name"`
	PublicKey         string                 `json:"public_key,omitempty"`
	PublicEndpoint    string                 `json:"public_endpoint,omitempty"`
	IngressInterface  string                 `json:"ingress_interface,omitempty"`
	Addresses         []string               `json:"addresses"`
	ListenPort        int                    `json:"listen_port,omitempty"`
	MTU               int                    `json:"mtu,omitempty"`
	DNS               []string               `json:"dns"`
	Peers             []WireGuardPeerRuntime `json:"peers"`
	Routes            []string               `json:"routes"`
	ReceiveErrors     uint64                 `json:"receive_errors"`
	TransmitErrors    uint64                 `json:"transmit_errors"`
	DefaultRouteGuard bool                   `json:"default_route_guard"`
	FirewallReady     bool                   `json:"firewall_ready"`
	ForwardingReady   bool                   `json:"forwarding_ready"`
	RemoteAccessReady bool                   `json:"remote_access_ready"`
	ObservedAt        string                 `json:"observed_at"`
	Issues            []string               `json:"issues"`
}

type VPNControlRequest struct {
	Action string          `json:"action"`
	Config WireGuardConfig `json:"config"`
}

// VPNPeerKeyPair is an ephemeral privileged response used only by the
// one-time client provisioning flow. The private key is never persisted,
// audited or returned by the VPN overview/configuration endpoints.
type VPNPeerKeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

type VPNPeerProvisionRequest struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Mode                string   `json:"mode,omitempty"`
	Address             string   `json:"address"`
	RemoteNetworks      []string `json:"remote_networks,omitempty"`
	AccessNetworks      []string `json:"access_networks"`
	InternetAccess      bool     `json:"internet_access"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`
}

type VPNPeerProvisionResponse struct {
	Overview     VPNOverview `json:"overview"`
	ClientConfig string      `json:"client_config"`
	FileName     string      `json:"file_name"`
	OneTime      bool        `json:"one_time"`
}

// VPNFirewallPolicy is persisted only in the root-owned privileged state so
// a WireGuard apply and its nftables permissions can be rolled back together.
type VPNFirewallPolicy struct {
	Enabled          bool                    `json:"enabled"`
	InterfaceName    string                  `json:"interface_name"`
	IngressInterface string                  `json:"ingress_interface"`
	ListenPort       int                     `json:"listen_port"`
	Peers            []VPNFirewallPeerPolicy `json:"peers"`
}

type VPNFirewallPeerPolicy struct {
	ID             string   `json:"id"`
	Mode           string   `json:"mode"`
	SourceNetworks []string `json:"source_networks"`
	Destinations   []string `json:"destinations"`
	InternetAccess bool     `json:"internet_access"`
}
