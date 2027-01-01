package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/secentral/secentral/internal/model"
)

type vpnTestStore struct {
	config model.WireGuardConfig
	setErr error
}

func (s *vpnTestStore) GetConfig(_ string, dst any) error {
	encoded, _ := json.Marshal(s.config)
	return json.Unmarshal(encoded, dst)
}

func (s *vpnTestStore) SetConfig(_ string, value any) error {
	if s.setErr != nil {
		return s.setErr
	}
	encoded, _ := json.Marshal(value)
	return json.Unmarshal(encoded, &s.config)
}

type vpnTestDaemon struct {
	applyErr   error
	controlErr error
	lastConfig model.WireGuardConfig
	lastAction string
	identity   model.VPNPeerKeyPair
}

func (d *vpnTestDaemon) GetVPNOverview(_ context.Context, config model.WireGuardConfig) (model.VPNOverview, error) {
	d.lastConfig = config
	return model.VPNOverview{Backend: "wireguard", OperatingMode: model.ModeGateway,
		Configured: true, PublicKey: strings.Repeat("S", 43) + "=", InterfaceName: "secentral-wg0",
		Enabled: config.Enabled, Peers: []model.WireGuardPeerRuntime{}, Routes: []string{}, Issues: []string{}}, nil
}

func (d *vpnTestDaemon) ApplyVPNConfig(_ context.Context, config model.WireGuardConfig) (model.VPNOverview, error) {
	d.lastConfig = config
	if d.applyErr != nil {
		return model.VPNOverview{}, d.applyErr
	}
	return model.VPNOverview{Backend: "wireguard", Configured: true, InterfaceName: "secentral-wg0", Peers: []model.WireGuardPeerRuntime{}, Routes: []string{}, Issues: []string{}}, nil
}

func (d *vpnTestDaemon) GenerateVPNPeerIdentity(_ context.Context) (model.VPNPeerKeyPair, error) {
	if d.identity.PrivateKey == "" {
		d.identity = model.VPNPeerKeyPair{PrivateKey: strings.Repeat("P", 43) + "=", PublicKey: strings.Repeat("C", 43) + "="}
	}
	return d.identity, nil
}

func (d *vpnTestDaemon) ControlVPN(_ context.Context, action string, config model.WireGuardConfig) error {
	d.lastAction = action
	d.lastConfig = config
	return d.controlErr
}

func vpnAPITestConfig(enabled bool) model.WireGuardConfig {
	return model.WireGuardConfig{
		Backend: "wireguard", InterfaceName: "secentral-wg0", Addresses: []string{"10.44.0.1/24"}, Enabled: enabled,
		Peers: []model.WireGuardPeer{{ID: "branch-1", Name: "Branch", PublicKey: strings.Repeat("A", 43) + "=", AllowedIPs: []string{"10.80.0.0/24"}}},
	}
}

func TestVPNSaveRollsBackDesiredStateAndAuditsFailure(t *testing.T) {
	previous := vpnAPITestConfig(false)
	previous.Peers = []model.WireGuardPeer{}
	store := &vpnTestStore{config: previous}
	daemon := &vpnTestDaemon{applyErr: errors.New("runtime verification failed")}
	audit := &recordingSecurityAuditStore{}
	handler := NewVPNHandler(store, daemon, audit)
	candidate := vpnAPITestConfig(true)
	body, _ := json.Marshal(candidate)
	request := httptest.NewRequest(http.MethodPut, "/api/vpn/config", strings.NewReader(string(body)))
	recorder := httptest.NewRecorder()

	handler.SaveConfig(recorder, request)
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if store.config.Enabled || len(store.config.Peers) != 0 {
		t.Fatalf("desired state was not rolled back: %+v", store.config)
	}
	events := audit.snapshot()
	if len(events) != 1 || events[0].Outcome != "failure" || events[0].Details["stage"] != "apply" {
		t.Fatalf("unexpected VPN failure audit: %+v", events)
	}
	auditJSON, _ := json.Marshal(events[0])
	if strings.Contains(string(auditJSON), candidate.Peers[0].PublicKey) {
		t.Fatal("peer key must not be copied into the administrative audit details")
	}
}

func TestVPNSaveCanonicalizesPeerAccessNetworksBeforePersistAndApply(t *testing.T) {
	store := &vpnTestStore{}
	daemon := &vpnTestDaemon{}
	handler := NewVPNHandler(store, daemon, nil)
	candidate := vpnAPITestConfig(true)
	candidate.Peers[0].AccessNetworks = []string{"192.168.10.1/24", "192.168.10.0/24"}
	body, _ := json.Marshal(candidate)
	request := httptest.NewRequest(http.MethodPut, "/api/vpn/config", strings.NewReader(string(body)))
	recorder := httptest.NewRecorder()

	handler.SaveConfig(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	want := []string{"192.168.10.0/24"}
	if !slices.Equal(store.config.Peers[0].AccessNetworks, want) ||
		!slices.Equal(daemon.lastConfig.Peers[0].AccessNetworks, want) {
		t.Fatalf("access networks were not canonicalized: store=%v daemon=%v", store.config.Peers[0].AccessNetworks, daemon.lastConfig.Peers[0].AccessNetworks)
	}
}

func TestVPNControlPersistsBootIntentAndReturnsVerifiedState(t *testing.T) {
	store := &vpnTestStore{config: vpnAPITestConfig(false)}
	daemon := &vpnTestDaemon{}
	audit := &recordingSecurityAuditStore{}
	handler := NewVPNHandler(store, daemon, audit)
	request := httptest.NewRequest(http.MethodPost, "/api/vpn/control/enable", nil)
	request.SetPathValue("action", "enable")
	recorder := httptest.NewRecorder()

	handler.Control(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !store.config.Enabled || daemon.lastAction != "enable" || !daemon.lastConfig.Enabled {
		t.Fatalf("boot intent/runtime verification mismatch: store=%+v action=%q overview=%+v", store.config, daemon.lastAction, daemon.lastConfig)
	}
	events := audit.snapshot()
	if len(events) != 1 || events[0].Action != "vpn.wireguard.enable" || events[0].Outcome != "success" {
		t.Fatalf("unexpected VPN control audit: %+v", events)
	}
}

func TestVPNOverviewSerializesEmptyCollectionsAsArrays(t *testing.T) {
	store := &vpnTestStore{}
	handler := NewVPNHandler(store, &vpnTestDaemon{}, nil)
	request := httptest.NewRequest(http.MethodGet, "/api/vpn/overview", nil)
	recorder := httptest.NewRecorder()

	handler.Overview(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"addresses", "dns", "peers", "routes", "issues"} {
		values, ok := response[field].([]any)
		if !ok || len(values) != 0 {
			t.Fatalf("%s must be encoded as [], got %#v", field, response[field])
		}
	}

	normalized := normalizeVPNOverviewCollections(model.VPNOverview{
		Peers: []model.WireGuardPeerRuntime{{ID: "peer-without-routes"}},
	})
	if normalized.Peers[0].AllowedIPs == nil {
		t.Fatal("peer allowed_ips must never be encoded as null")
	}
	if normalized.Peers[0].AccessNetworks == nil {
		t.Fatal("peer access_networks must never be encoded as null")
	}
}

func TestVPNProvisionPeerReturnsPrivateConfigOnceAndPersistsOnlyPublicKey(t *testing.T) {
	store := &vpnTestStore{config: model.WireGuardConfig{
		Backend: "wireguard", InterfaceName: "secentral-wg0", Addresses: []string{"10.44.0.1/24"},
		PublicEndpoint: "vpn.example.test:51820", ListenPort: 51820, Enabled: true, Peers: []model.WireGuardPeer{},
	}}
	daemon := &vpnTestDaemon{}
	audit := &recordingSecurityAuditStore{}
	handler := NewVPNHandler(store, daemon, audit)
	body := `{"id":"notebook-remoto","name":"Notebook Remoto","address":"10.44.0.2/32","access_networks":["10.77.20.0/24"],"persistent_keepalive":25}`
	request := httptest.NewRequest(http.MethodPost, "/api/vpn/peers/provision", strings.NewReader(body))
	recorder := httptest.NewRecorder()

	handler.ProvisionPeer(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("one-time client response can be cached: %q", recorder.Header().Get("Cache-Control"))
	}
	if len(store.config.Peers) != 1 || store.config.Peers[0].PublicKey != daemon.identity.PublicKey {
		t.Fatalf("generated public peer was not persisted: %+v", store.config.Peers)
	}
	storedJSON, _ := json.Marshal(store.config)
	if strings.Contains(string(storedJSON), daemon.identity.PrivateKey) {
		t.Fatal("generated client private key was persisted")
	}
	var response model.VPNPeerProvisionResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.OneTime || !strings.Contains(response.ClientConfig, "PrivateKey = "+daemon.identity.PrivateKey) ||
		!strings.Contains(response.ClientConfig, "AllowedIPs = 10.44.0.1/32, 10.77.20.0/24") {
		t.Fatalf("unexpected one-time client profile: %+v", response)
	}
	auditJSON, _ := json.Marshal(audit.snapshot())
	if strings.Contains(string(auditJSON), daemon.identity.PrivateKey) || strings.Contains(string(auditJSON), daemon.identity.PublicKey) {
		t.Fatal("generated key material leaked into administrative audit")
	}
}

func TestVPNProvisionPeerCanonicalizesSelectedLANAddress(t *testing.T) {
	store := &vpnTestStore{config: model.WireGuardConfig{
		Backend: "wireguard", InterfaceName: "secentral-wg0", Addresses: []string{"10.44.0.1/24"},
		PublicEndpoint: "vpn.example.test:51820", ListenPort: 51820, Enabled: true, Peers: []model.WireGuardPeer{},
	}}
	daemon := &vpnTestDaemon{}
	handler := NewVPNHandler(store, daemon, nil)
	body := `{"id":"notebook-lan","name":"Notebook LAN","address":"10.44.0.2/32","access_networks":["192.168.10.1/24"],"persistent_keepalive":25}`
	request := httptest.NewRequest(http.MethodPost, "/api/vpn/peers/provision", strings.NewReader(body))
	recorder := httptest.NewRecorder()

	handler.ProvisionPeer(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if len(store.config.Peers) != 1 || !slices.Equal(store.config.Peers[0].AccessNetworks, []string{"192.168.10.0/24"}) {
		t.Fatalf("selected LAN was not canonicalized: %+v", store.config.Peers)
	}
	var response model.VPNPeerProvisionResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(response.ClientConfig, "AllowedIPs = 10.44.0.1/32, 192.168.10.0/24") {
		t.Fatalf("generated profile contains a non-canonical LAN route: %s", response.ClientConfig)
	}
}

func TestVPNProvisionSiteToSiteOwnsRemoteRoutesAndGeneratesBranchProfile(t *testing.T) {
	store := &vpnTestStore{config: model.WireGuardConfig{
		Backend: "wireguard", InterfaceName: "secentral-wg0", Addresses: []string{"10.44.0.1/24"},
		PublicEndpoint: "vpn.example.test:51820", ListenPort: 51820, Enabled: true, Peers: []model.WireGuardPeer{},
	}}
	daemon := &vpnTestDaemon{}
	handler := NewVPNHandler(store, daemon, nil)
	body := `{"id":"filial-jaru","name":"Filial Jaru","mode":"site_to_site","address":"10.44.0.2/32","remote_networks":["192.168.80.1/24"],"access_networks":["192.168.10.1/24","192.168.20.0/24"],"persistent_keepalive":25}`
	request := httptest.NewRequest(http.MethodPost, "/api/vpn/peers/provision", strings.NewReader(body))
	recorder := httptest.NewRecorder()

	handler.ProvisionPeer(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	peer := store.config.Peers[0]
	if peer.Mode != "site_to_site" || !slices.Equal(peer.AllowedIPs, []string{"10.44.0.2/32", "192.168.80.0/24"}) ||
		!slices.Equal(peer.AccessNetworks, []string{"192.168.10.0/24", "192.168.20.0/24"}) {
		t.Fatalf("unexpected stored site-to-site peer: %+v", peer)
	}
	var response model.VPNPeerProvisionResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(response.ClientConfig, "Perfil de filial roteada") ||
		!strings.Contains(response.ClientConfig, "Redes pertencentes a esta filial: 192.168.80.0/24") ||
		!strings.Contains(response.ClientConfig, "AllowedIPs = 10.44.0.1/32, 192.168.10.0/24, 192.168.20.0/24") {
		t.Fatalf("unexpected branch profile: %s", response.ClientConfig)
	}
}

func TestRenderVPNClientConfigUsesExplicitIPv4FullTunnel(t *testing.T) {
	config := model.WireGuardConfig{
		Addresses: []string{"10.44.0.1/24", "fd44::1/64"}, DNS: []string{"10.44.0.1", "fd44::1"},
		PublicEndpoint: "vpn.example.test:51820",
	}
	profile := renderVPNClientConfig("private", "public", config, model.VPNPeerProvisionRequest{
		Address: "10.44.0.2/32", InternetAccess: true, PersistentKeepalive: 25,
	})
	if !strings.Contains(profile, "AllowedIPs = 0.0.0.0/0") || strings.Contains(profile, "::/0") {
		t.Fatalf("unexpected full-tunnel routes: %s", profile)
	}
	if !strings.Contains(profile, "DNS = 10.44.0.1") || strings.Contains(profile, "fd44::1") {
		t.Fatalf("IPv4 client profile received unreachable IPv6 DNS: %s", profile)
	}
}
