package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/ipc"
)

type emptyDNSOverrideStore struct{}

func (emptyDNSOverrideStore) ListDNSOverrides(string) ([]DNSOverride, error) {
	return nil, nil
}

func (emptyDNSOverrideStore) AddDNSOverride(DNSOverride) error {
	return nil
}

func (emptyDNSOverrideStore) DeleteDNSOverride(string) error {
	return nil
}

func TestListDNSOverridesEncodesEmptyArray(t *testing.T) {
	handler := NewDNSHandler(nil, nil, emptyDNSOverrideStore{}, nil)
	request := httptest.NewRequest(http.MethodGet, "/api/dns/overrides", nil)
	response := httptest.NewRecorder()

	handler.ListOverrides(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if got, want := response.Body.String(), "[]\n"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

type firewallRuleMemoryStore struct {
	rule FirewallRule
}

func (store *firewallRuleMemoryStore) List() ([]FirewallRule, error) {
	return []FirewallRule{store.rule}, nil
}

func (store *firewallRuleMemoryStore) Get(id string) (*FirewallRule, error) {
	if store.rule.ID != id {
		return nil, nil
	}
	rule := store.rule
	return &rule, nil
}

func (store *firewallRuleMemoryStore) Create(FirewallRule) error { return nil }
func (store *firewallRuleMemoryStore) Delete(string) error       { return nil }
func (store *firewallRuleMemoryStore) Update(rule FirewallRule) error {
	store.rule = rule
	return nil
}

func newFirewallApplyTestClient(t *testing.T) *ipc.Client {
	t.Helper()
	socketPath := t.TempDir() + "/netdaemon.sock"
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen test daemon: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()

		var request ipc.Request
		if err := json.NewDecoder(conn).Decode(&request); err != nil {
			done <- err
			return
		}
		if request.Action != "preview_rules" {
			done <- fmt.Errorf("action = %q, want preview_rules", request.Action)
			return
		}
		done <- json.NewEncoder(conn).Encode(ipc.Response{ID: request.ID, OK: true})
	}()

	t.Cleanup(func() {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("test daemon: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("test daemon did not receive firewall preview")
		}
	})

	return ipc.NewClient(socketPath)
}

func newFirewallMissingBaselineTestClient(t *testing.T) *ipc.Client {
	t.Helper()
	socketPath := t.TempDir() + "/netdaemon.sock"
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen test daemon: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	done := make(chan error, 1)
	go func() {
		for step := 0; step < 3; step++ {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			var request ipc.Request
			if err := json.NewDecoder(conn).Decode(&request); err != nil {
				_ = conn.Close()
				done <- err
				return
			}

			switch step {
			case 0:
				if request.Action != "preview_rules" {
					_ = conn.Close()
					done <- fmt.Errorf("step 0 action = %q, want preview_rules", request.Action)
					return
				}
				err = json.NewEncoder(conn).Encode(ipc.Response{
					ID: request.ID, OK: false,
					Error: "preview_rules: no confirmed firewall baseline is available",
				})
			case 1:
				if request.Action != "apply_rules" {
					_ = conn.Close()
					done <- fmt.Errorf("step 1 action = %q, want apply_rules", request.Action)
					return
				}
				var rules []FirewallRule
				if decodeErr := json.Unmarshal(request.Payload, &rules); decodeErr != nil {
					_ = conn.Close()
					done <- decodeErr
					return
				}
				if len(rules) != 1 || !rules[0].Enabled {
					_ = conn.Close()
					done <- fmt.Errorf("baseline payload = %s, want current enabled rule", request.Payload)
					return
				}
				err = json.NewEncoder(conn).Encode(ipc.Response{ID: request.ID, OK: true})
			case 2:
				if request.Action != "preview_rules" {
					_ = conn.Close()
					done <- fmt.Errorf("step 2 action = %q, want preview_rules", request.Action)
					return
				}
				var preview struct {
					Rules []FirewallRule `json:"rules"`
				}
				if decodeErr := json.Unmarshal(request.Payload, &preview); decodeErr != nil {
					_ = conn.Close()
					done <- decodeErr
					return
				}
				if len(preview.Rules) != 1 || preview.Rules[0].Enabled {
					_ = conn.Close()
					done <- fmt.Errorf("candidate payload = %s, want disabled rule", request.Payload)
					return
				}
				err = json.NewEncoder(conn).Encode(ipc.Response{ID: request.ID, OK: true})
			}
			_ = conn.Close()
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	t.Cleanup(func() {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("test daemon: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("test daemon did not complete baseline recovery sequence")
		}
	})

	return ipc.NewClient(socketPath)
}

func TestFirewallSetEnabledUsesTemporaryPreviewWithoutPersistingBeforeConfirmation(t *testing.T) {
	store := &firewallRuleMemoryStore{rule: FirewallRule{
		ID: "rule-1", Name: "Anti-Lockout: Diagnóstico (IPv4/IPv6)",
		Chain: "input", Family: "any", Protocol: "tcp/udp",
		SrcAddr: "any", DstAddr: "any", DstPort: "80, 8080",
		Action: "pass", Enabled: true, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}}
	handler := NewFirewallHandler(store, newFirewallApplyTestClient(t))
	request := httptest.NewRequest(http.MethodPatch, "/api/firewall/rules/rule-1", bytes.NewBufferString(`{"enabled":false}`))
	request.SetPathValue("id", "rule-1")
	response := httptest.NewRecorder()

	handler.SetEnabled(response, request)

	if response.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if !store.rule.Enabled {
		t.Fatal("firewall rule was persisted before operator confirmation")
	}
	if !strings.Contains(response.Body.String(), `"pending"`) {
		t.Fatalf("response does not expose pending confirmation: %s", response.Body.String())
	}
}

func TestFirewallSetEnabledRecoversMissingConfirmedDaemonBaseline(t *testing.T) {
	store := &firewallRuleMemoryStore{rule: FirewallRule{
		ID: "def-web", Name: "Acesso ao painel web",
		Chain: "input", Family: "any", Protocol: "tcp",
		SrcAddr: "any", DstAddr: "any", DstPort: "1699",
		Action: "pass", Enabled: true, CreatedAt: time.Now(), UpdatedAt: time.Now(),
		CreatedBy: "system", SystemMatch: "management_interface",
	}}
	handler := NewFirewallHandler(store, newFirewallMissingBaselineTestClient(t))
	request := httptest.NewRequest(http.MethodPatch, "/api/firewall/rules/def-web", bytes.NewBufferString(`{"enabled":false}`))
	request.SetPathValue("id", "def-web")
	response := httptest.NewRecorder()

	handler.SetEnabled(response, request)

	if response.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if !store.rule.Enabled {
		t.Fatal("management rule was persisted before operator confirmation")
	}
	if !strings.Contains(response.Body.String(), `"pending"`) {
		t.Fatalf("response does not expose pending confirmation: %s", response.Body.String())
	}
}

func TestAllowRawTokenResponseRejectsBrowserRequests(t *testing.T) {
	raw := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	raw.Header.Set("X-SECENTRAL-Token-Response", "1")
	if !allowRawTokenResponse(raw) {
		t.Fatal("explicit non-browser client was rejected")
	}
	browser := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	browser.Header.Set("X-SECENTRAL-Token-Response", "1")
	browser.Header.Set("Origin", "https://firewall.example")
	browser.Header.Set("Sec-Fetch-Site", "same-origin")
	if allowRawTokenResponse(browser) {
		t.Fatal("browser request was allowed to export bearer tokens")
	}
}

type logoutTestStore struct {
	user        User
	revoked     bool
	touchResult RefreshSessionResult
}

func (s *logoutTestStore) FindByUsername(string) (*User, error)            { return &s.user, nil }
func (s *logoutTestStore) FindUserByID(string) (*User, error)              { return &s.user, nil }
func (s *logoutTestStore) RecordUserLogin(string, string, time.Time) error { return nil }
func (s *logoutTestStore) RecordLoginFailure(string, time.Time) (time.Time, int, error) {
	return time.Time{}, 0, nil
}
func (s *logoutTestStore) ClearLoginFailures(string) error                           { return nil }
func (s *logoutTestStore) CreateRefreshSession(string, int, string, time.Time) error { return nil }
func (s *logoutTestStore) TouchRefreshSession(string, int, string, time.Duration) (RefreshSessionResult, error) {
	if s.touchResult != "" {
		return s.touchResult, nil
	}
	return RefreshSessionActive, nil
}
func (s *logoutTestStore) RotateRefreshSession(string, int, string, string, time.Time, time.Duration) (RefreshSessionResult, error) {
	return RefreshSessionActive, nil
}

func TestActivityRequiresMatchingTokensAndReportsIdleExpiry(t *testing.T) {
	service := auth.NewService(auth.Config{
		Secret:  []byte("0123456789abcdef0123456789abcdef"),
		IdleTTL: 15 * time.Minute,
	})
	store := &logoutTestStore{user: User{
		ID: "user-activity", Username: "operator", Role: auth.RoleOperator,
		Status: "active", AuthVersion: 2,
	}}
	access, err := service.IssueAccess(store.user.ID, store.user.Username, store.user.Role, store.user.AuthVersion)
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := service.IssueRefresh(store.user.ID, store.user.Username, store.user.Role, store.user.AuthVersion)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAuthHandler(store, service)
	serve := service.Middleware(http.HandlerFunc(handler.Activity))

	request := httptest.NewRequest(http.MethodPost, "/api/auth/activity", nil)
	request.AddCookie(&http.Cookie{Name: "secentral_session", Value: access})
	request.AddCookie(&http.Cookie{Name: "secentral_refresh", Value: refresh})
	response := httptest.NewRecorder()
	serve.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"active":true`) {
		t.Fatalf("active heartbeat status=%d body=%s", response.Code, response.Body.String())
	}

	store.touchResult = RefreshSessionIdleExpired
	request = httptest.NewRequest(http.MethodPost, "/api/auth/activity", nil)
	request.AddCookie(&http.Cookie{Name: "secentral_session", Value: access})
	request.AddCookie(&http.Cookie{Name: "secentral_refresh", Value: refresh})
	response = httptest.NewRecorder()
	serve.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), `"code":"session_idle_timeout"`) {
		t.Fatalf("idle heartbeat status=%d body=%s", response.Code, response.Body.String())
	}
}
func (s *logoutTestStore) RevokeUserSessions(id string, expected int) (bool, error) {
	if id != s.user.ID || expected != s.user.AuthVersion {
		return false, nil
	}
	s.revoked = true
	s.user.AuthVersion++
	return true, nil
}

func TestLogoutRevokesCurrentTokenFamily(t *testing.T) {
	store := &logoutTestStore{user: User{
		ID: "user-1", Username: "admin", Role: auth.RoleAdmin,
		Status: "active", AuthVersion: 4,
	}}
	service := auth.NewService(auth.Config{Secret: []byte("0123456789abcdef0123456789abcdef")})
	token, err := service.IssueAccess(store.user.ID, store.user.Username, store.user.Role, store.user.AuthVersion)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAuthHandler(store, service)
	request := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	request.AddCookie(&http.Cookie{Name: "secentral_session", Value: token})
	response := httptest.NewRecorder()

	handler.Logout(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", response.Code, response.Body.String())
	}
	if !store.revoked {
		t.Fatal("logout did not revoke the current token family")
	}
	if !strings.Contains(response.Body.String(), `"sessions_revoked":true`) {
		t.Fatalf("response does not report revocation: %s", response.Body.String())
	}
}

func TestLogoutRevokesUsingRefreshCookieWhenAccessIsAbsent(t *testing.T) {
	store := &logoutTestStore{user: User{
		ID: "user-2", Username: "operator", Role: auth.RoleOperator,
		Status: "active", AuthVersion: 7,
	}}
	service := auth.NewService(auth.Config{Secret: []byte("0123456789abcdef0123456789abcdef")})
	refresh, err := service.IssueRefresh(store.user.ID, store.user.Username, store.user.Role, store.user.AuthVersion)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAuthHandler(store, service)
	request := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	request.AddCookie(&http.Cookie{Name: "secentral_refresh", Value: refresh})
	response := httptest.NewRecorder()

	handler.Logout(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", response.Code, response.Body.String())
	}
	if !store.revoked {
		t.Fatal("logout did not revoke the refresh token family")
	}
}

func TestBuildBlocklistUpdatePayloadStripsDNSOverrideDatabaseMetadata(t *testing.T) {
	payload := BuildBlocklistUpdatePayload(
		[]BlocklistEntry{{ID: "feed", Name: "Feed", URL: "https://example.test/feed", Category: "dns", Format: "domains", Enabled: true}},
		[]DNSOverride{{ID: "override-id", Domain: "blocked.example", Type: "black", CreatedAt: time.Now(), CreatedBy: "admin"}},
		true,
	)
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Overrides []map[string]any `json:"overrides"`
		CacheOnly bool             `json:"cache_only"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.CacheOnly || len(decoded.Overrides) != 1 {
		t.Fatalf("unexpected payload: %s", encoded)
	}
	if len(decoded.Overrides[0]) != 2 || decoded.Overrides[0]["domain"] != "blocked.example" || decoded.Overrides[0]["type"] != "black" {
		t.Fatalf("override leaked metadata or lost fields: %s", encoded)
	}
	for _, forbidden := range []string{"id", "created_at", "created_by"} {
		if _, ok := decoded.Overrides[0][forbidden]; ok {
			t.Fatalf("override contains forbidden IPC field %q: %s", forbidden, encoded)
		}
	}
}

func TestFirewallRuleImmutabilityUsesStructuralSemanticsOnly(t *testing.T) {
	for _, id := range []string{"def-ssh", "def-web", "custom"} {
		if isImmutableFirewallRule(&FirewallRule{ID: id}) {
			t.Fatalf("ordinary firewall rule %q was treated as immutable", id)
		}
	}
	if isImmutableFirewallRule(&FirewallRule{ID: "def-web", SystemMatch: "management_interface"}) {
		t.Fatal("management-interface rule must remain operator-controlled")
	}
	if !isImmutableFirewallRule(&FirewallRule{ID: "def-lo", SystemMatch: "loopback"}) {
		t.Fatal("loopback structural rule must remain immutable")
	}
	if !isImmutableFirewallRule(&FirewallRule{ID: "def-est", SystemMatch: "established_related"}) {
		t.Fatal("stateful structural rule must remain immutable")
	}
	for _, systemMatch := range []string{"host_ipv6_errors", "host_ipv6_ndp"} {
		if !isImmutableFirewallRule(&FirewallRule{SystemMatch: systemMatch}) {
			t.Fatalf("Host IPv6 structural rule %q must remain immutable", systemMatch)
		}
	}
}
