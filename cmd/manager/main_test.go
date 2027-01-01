package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/api"
	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/store"
)

type browserSessionStoreStub struct {
	user *api.User
	err  error
}

func (s browserSessionStoreStub) FindUserByID(string) (*api.User, error) {
	return s.user, s.err
}

func TestCommonMiddlewareEnforcesLocalOnlyBrowserPolicy(t *testing.T) {
	handler := withCommonMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://192.0.2.10/app/", nil)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	policy := response.Header().Get("Content-Security-Policy")
	for _, directive := range []string{
		"default-src 'self'",
		"connect-src 'self'",
		"font-src 'self'",
		"img-src 'self' data:",
		"object-src 'none'",
		"script-src 'self'",
		"script-src-attr 'none'",
	} {
		if !strings.Contains(policy, directive) {
			t.Fatalf("content security policy %q is missing %q", policy, directive)
		}
	}
	if strings.Contains(policy, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("content security policy still permits inline scripts: %q", policy)
	}
	if strings.Contains(policy, "https:") || strings.Contains(policy, "http:") {
		t.Fatalf("content security policy unexpectedly permits an external scheme: %q", policy)
	}
	if got := response.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("referrer policy = %q, want no-referrer", got)
	}
	if got := response.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("cross-origin resource policy = %q, want same-origin", got)
	}
}

func TestCommonMiddlewareRejectsCrossOriginRequests(t *testing.T) {
	handler := withCommonMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "https://firewall.example/api/settings/general", strings.NewReader(`{}`))
	request.Host = "firewall.example"
	request.Header.Set("Origin", "https://attacker.example")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestCommonMiddlewareAcceptsSameOriginRequests(t *testing.T) {
	handler := withCommonMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "https://firewall.example/api/settings/general", strings.NewReader(`{}`))
	request.Host = "firewall.example"
	request.Header.Set("Origin", "https://firewall.example")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body=%s", response.Code, http.StatusNoContent, response.Body.String())
	}
}

func TestBrowserSessionRevalidatesAccountState(t *testing.T) {
	service := auth.NewService(auth.Config{
		Secret:     []byte("0123456789abcdef0123456789abcdef"),
		AccessTTL:  time.Minute,
		RefreshTTL: time.Hour,
	})
	token, err := service.IssueAccess("user-1", "admin", auth.RoleAdmin, 3)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://firewall.example/app/", nil)
	request.AddCookie(&http.Cookie{Name: "secentral_session", Value: token})

	tests := []struct {
		name string
		user *api.User
		want bool
	}{
		{
			name: "active current account",
			user: &api.User{ID: "user-1", Username: "admin", Role: auth.RoleAdmin, Status: "active", AuthVersion: 3},
			want: true,
		},
		{
			name: "suspended account",
			user: &api.User{ID: "user-1", Username: "admin", Role: auth.RoleAdmin, Status: "suspended", AuthVersion: 3},
		},
		{
			name: "revoked token family",
			user: &api.User{ID: "user-1", Username: "admin", Role: auth.RoleAdmin, Status: "active", AuthVersion: 4},
		},
		{
			name: "changed role",
			user: &api.User{ID: "user-1", Username: "admin", Role: auth.RoleOperator, Status: "active", AuthVersion: 3},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, got := browserSession(request, service, browserSessionStoreStub{user: test.user})
			if got != test.want {
				t.Fatalf("browserSession() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestSeedInitialConfigPersistsInstallerTopologyWithoutOverwritingExistingState(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "seed.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	first := Config{
		InitialDNSProfile:   "quad9-cf",
		InitialMode:         "gateway",
		InitialWANInterface: "enp1s0",
		InitialLANInterface: "enp2s0",
	}
	if err := seedInitialConfig(db, first); err != nil {
		t.Fatal(err)
	}
	configs, err := db.GetAllConfigs()
	if err != nil {
		t.Fatal(err)
	}
	if got := configs["system_mode"]; got != "gateway" {
		t.Fatalf("system_mode = %q, want gateway", got)
	}
	if got := configs["dns_upstream_profile"]; got != "quad9-cf" {
		t.Fatalf("dns_upstream_profile = %q, want quad9-cf", got)
	}
	profiles, err := db.ListInterfaceProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if got := profiles["enp1s0"].Role; got != "wan" {
		t.Fatalf("enp1s0 role = %q, want wan", got)
	}
	if got := profiles["enp2s0"].Role; got != "lan" {
		t.Fatalf("enp2s0 role = %q, want lan", got)
	}

	// Installer values are bootstrap-only. Re-running the Manager with a
	// different environment must not rewrite an established database topology.
	second := Config{
		InitialDNSProfile:    "cloudflare",
		InitialMode:          "host",
		InitialHostInterface: "enp9s0",
	}
	if err := seedInitialConfig(db, second); err != nil {
		t.Fatal(err)
	}
	configs, err = db.GetAllConfigs()
	if err != nil {
		t.Fatal(err)
	}
	if got := configs["system_mode"]; got != "gateway" {
		t.Fatalf("second seed changed system_mode to %q", got)
	}
	if got := configs["dns_upstream_profile"]; got != "quad9-cf" {
		t.Fatalf("second seed changed DNS profile to %q", got)
	}
	profiles, err = db.ListInterfaceProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := profiles["enp9s0"]; exists {
		t.Fatal("second seed unexpectedly created a Host profile")
	}
}

func TestSeedInitialNetworkProvisioningPersistsGatewayLANAndManagementPolicy(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "provision.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	cfg := Config{
		InitialMode:                "gateway",
		InitialWANInterface:        "enp1s0",
		InitialLANInterface:        "enp2s0",
		InitialNetworkProvisioning: true,
		InitialWANAddressMode:      "static",
		InitialWANIPv4:             "203.0.113.10/24",
		InitialWANGateway:          "203.0.113.1",
		InitialLANIPv4:             "192.168.50.1/24",
		InitialLANDHCPEnabled:      true,
		InitialLANDHCPStart:        "192.168.50.100",
		InitialLANDHCPEnd:          "192.168.50.200",
		InitialLANDHCPDNS:          "192.168.50.1",
		InitialUnboundAutostart:    true,
		InitialManagementAccess:    "wan-lan",
	}
	if err := seedInitialConfig(db, cfg); err != nil {
		t.Fatal(err)
	}
	if err := db.SeedDefaultFirewallRules("22", true); err != nil {
		t.Fatal(err)
	}
	if err := seedInitialNetworkProvisioning(db, cfg); err != nil {
		t.Fatal(err)
	}

	profiles, err := db.ListInterfaceProfiles()
	if err != nil {
		t.Fatal(err)
	}
	wan := profiles["enp1s0"]
	if !wan.LinkManaged || !wan.AdminUp || wan.AddressMode != "static" || len(wan.IPv4) != 1 || wan.IPv4[0] != "203.0.113.10/24" {
		t.Fatalf("unexpected WAN profile: %#v", wan)
	}
	lan := profiles["enp2s0"]
	if !lan.LinkManaged || !lan.AdminUp || lan.AddressMode != "static" || len(lan.IPv4) != 1 || lan.IPv4[0] != "192.168.50.1/24" {
		t.Fatalf("unexpected LAN profile: %#v", lan)
	}

	gateways, err := db.ListManagedGateways()
	if err != nil {
		t.Fatal(err)
	}
	if len(gateways) != 1 || gateways[0].Address != "203.0.113.1" || gateways[0].Interface != "enp1s0" {
		t.Fatalf("unexpected gateways: %#v", gateways)
	}
	dhcp, err := db.LoadDHCPConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !dhcp.Enabled || len(dhcp.Scopes) != 1 || dhcp.Scopes[0].Gateway != "192.168.50.1" ||
		dhcp.Scopes[0].RangeStart != "192.168.50.100" || dhcp.Scopes[0].RangeEnd != "192.168.50.200" ||
		len(dhcp.Scopes[0].DNS) != 1 || dhcp.Scopes[0].DNS[0] != "192.168.50.1" || !dhcpNeedsLocalResolver(dhcp) {
		t.Fatalf("unexpected DHCP seed: %#v", dhcp)
	}
	for _, id := range []string{"def-web", "def-ssh"} {
		rule, err := db.GetRule(id)
		if err != nil {
			t.Fatal(err)
		}
		if rule == nil || rule.SystemMatch != "management_wan_lan" {
			t.Fatalf("unexpected management rule %s: %#v", id, rule)
		}
	}
	configs, err := db.GetAllConfigs()
	if err != nil {
		t.Fatal(err)
	}
	if configs["installer_network_provisioning_pending"] != "0" || configs["management_access"] != "wan-lan" {
		t.Fatalf("unexpected provisioning markers: %#v", configs)
	}
}

func TestSeedInitialGatewayCanChooseWANManagementWithoutTakingAddressOwnership(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "management-only.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := Config{InitialMode: "gateway", InitialWANInterface: "wan0", InitialLANInterface: "lan0", InitialManagementAccess: "wan-lan"}
	if err := seedInitialConfig(db, cfg); err != nil {
		t.Fatal(err)
	}
	if err := db.SeedDefaultFirewallRules("22", true); err != nil {
		t.Fatal(err)
	}
	if err := seedInitialNetworkProvisioning(db, cfg); err != nil {
		t.Fatal(err)
	}
	profiles, err := db.ListInterfaceProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if profiles["wan0"].LinkManaged || profiles["lan0"].LinkManaged {
		t.Fatalf("management-only bootstrap unexpectedly took link ownership: %#v", profiles)
	}
	web, err := db.GetRule("def-web")
	if err != nil {
		t.Fatal(err)
	}
	if web == nil || web.SystemMatch != "management_wan_lan" {
		t.Fatalf("unexpected management rule: %#v", web)
	}
}

func TestParseInitialDHCPDNSCanonicalizesAndRejectsInvalid(t *testing.T) {
	dns, err := parseInitialDHCPDNS("9.9.9.9, 1.1.1.1 9.9.9.9", "192.168.10.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(dns) != 2 || dns[0] != "9.9.9.9" || dns[1] != "1.1.1.1" {
		t.Fatalf("unexpected canonical DNS list: %#v", dns)
	}
	fallback, err := parseInitialDHCPDNS("", "192.168.10.1")
	if err != nil || len(fallback) != 1 || fallback[0] != "192.168.10.1" {
		t.Fatalf("unexpected fallback DNS: %#v err=%v", fallback, err)
	}
	if _, err := parseInitialDHCPDNS("not-an-ip", "192.168.10.1"); err == nil {
		t.Fatal("invalid initial DHCP DNS was accepted")
	}
}

func TestDHCPNeedsLocalResolverOnlyWhenGatewayIsAdvertised(t *testing.T) {
	config := model.DHCPConfig{Enabled: true, Scopes: []model.DHCPScope{{Enabled: true, Gateway: "192.168.10.1", DNS: []string{"192.168.10.1"}}}}
	if !dhcpNeedsLocalResolver(config) {
		t.Fatal("gateway DNS dependency not detected")
	}
	config.Scopes[0].DNS = []string{"9.9.9.9"}
	if dhcpNeedsLocalResolver(config) {
		t.Fatal("external DNS incorrectly treated as local resolver dependency")
	}
}

func TestInitialProvisioningIPv4Validation(t *testing.T) {
	valid := []string{"192.168.50.1/24", "203.0.113.10/29", "192.0.2.0/31"}
	for _, value := range valid {
		if _, err := validateInitialIPv4InterfacePrefix(value); err != nil {
			t.Fatalf("valid prefix %s rejected: %v", value, err)
		}
	}
	for _, value := range []string{"192.168.50.0/24", "192.168.50.255/24", "127.0.0.1/8", "224.0.0.1/24"} {
		if _, err := validateInitialIPv4InterfacePrefix(value); err == nil {
			t.Fatalf("invalid prefix %s accepted", value)
		}
	}

	prefix, _ := validateInitialIPv4InterfacePrefix("203.0.113.10/29")
	if !validInitialIPv4Gateway(prefix, netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("valid in-subnet WAN gateway rejected")
	}
	for _, value := range []string{"203.0.113.8", "203.0.113.10", "203.0.113.15", "203.0.114.1"} {
		if validInitialIPv4Gateway(prefix, netip.MustParseAddr(value)) {
			t.Fatalf("invalid gateway %s accepted", value)
		}
	}

	left := netip.MustParsePrefix("192.168.10.1/24")
	if !prefixesOverlapIPv4(left, netip.MustParsePrefix("192.168.10.129/25")) {
		t.Fatal("overlapping WAN/LAN prefixes not detected")
	}
	if prefixesOverlapIPv4(left, netip.MustParsePrefix("192.168.11.1/24")) {
		t.Fatal("disjoint WAN/LAN prefixes reported as overlapping")
	}
}
