package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestTokenTypesAreNotInterchangeable(t *testing.T) {
	service := NewService(Config{
		Secret:     []byte("0123456789abcdef0123456789abcdef"),
		AccessTTL:  time.Minute,
		RefreshTTL: time.Hour,
	})

	access, err := service.IssueAccess("user-1", "admin", RoleAdmin, 1)
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := service.IssueRefresh("user-1", "admin", RoleAdmin, 1)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := service.ValidateAccess(access); err != nil {
		t.Fatalf("valid access token rejected: %v", err)
	}
	if _, err := service.ValidateRefresh(refresh); err != nil {
		t.Fatalf("valid refresh token rejected: %v", err)
	}
	if _, err := service.ValidateAccess(refresh); err == nil {
		t.Fatal("refresh token was accepted as access token")
	}
	if _, err := service.ValidateRefresh(access); err == nil {
		t.Fatal("access token was accepted as refresh token")
	}
}

func TestMiddlewareRejectsQueryStringTokens(t *testing.T) {
	service := NewService(Config{Secret: []byte("0123456789abcdef0123456789abcdef")})
	token, err := service.IssueAccess("user-1", "admin", RoleAdmin, 1)
	if err != nil {
		t.Fatal(err)
	}
	handler := service.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/metrics?token="+url.QueryEscape(token), nil)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}

func TestMiddlewareObservesAuthenticatedMutations(t *testing.T) {
	var observedMethod string
	var observedUser string
	var observedStatus int
	service := NewService(Config{
		Secret: []byte("0123456789abcdef0123456789abcdef"),
		MutationObserver: func(r *http.Request, claims *Claims, status int) {
			observedMethod = r.Method
			observedUser = claims.Username
			observedStatus = status
		},
	})
	token, err := service.IssueAccess("user-1", "operator", RoleOperator, 1)
	if err != nil {
		t.Fatal(err)
	}
	handler := service.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeAuthError(w, http.StatusConflict, `{"error":"conflict"}`)
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/firewall/rules", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if observedMethod != http.MethodPost || observedUser != "operator" || observedStatus != http.StatusConflict {
		t.Fatalf("mutation observation = %s/%s/%d", observedMethod, observedUser, observedStatus)
	}
}

func TestMiddlewareRevalidatesAccountState(t *testing.T) {
	tests := []struct {
		name   string
		state  AccountState
		status int
	}{
		{name: "active", state: AccountState{UserID: "user-1", Username: "admin", Role: RoleAdmin, Status: "active", AuthVersion: 2}, status: http.StatusNoContent},
		{name: "suspended", state: AccountState{UserID: "user-1", Username: "admin", Role: RoleAdmin, Status: "suspended", AuthVersion: 2}, status: http.StatusUnauthorized},
		{name: "revoked version", state: AccountState{UserID: "user-1", Username: "admin", Role: RoleAdmin, Status: "active", AuthVersion: 3}, status: http.StatusUnauthorized},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := NewService(Config{
				Secret: []byte("0123456789abcdef0123456789abcdef"),
				AccountValidator: func(context.Context, string) (AccountState, error) {
					return test.state, nil
				},
			})
			token, err := service.IssueAccess("user-1", "admin", RoleAdmin, 2)
			if err != nil {
				t.Fatal(err)
			}
			handler := service.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()

			handler.ServeHTTP(response, request)

			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
		})
	}
}

func TestMiddlewareRestrictsInitialPasswordSession(t *testing.T) {
	service := NewService(Config{
		Secret: []byte("0123456789abcdef0123456789abcdef"),
		AccountValidator: func(context.Context, string) (AccountState, error) {
			return AccountState{
				UserID: "user-1", Username: "admin", Role: RoleAdmin,
				Status: "active", AuthVersion: 1, MustChangePassword: true,
			}, nil
		},
	})
	token, err := service.IssueAccess("user-1", "admin", RoleAdmin, 1)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	tests := []struct {
		method string
		path   string
		status int
	}{
		{method: http.MethodGet, path: "/api/settings/session", status: http.StatusNoContent},
		{method: http.MethodPost, path: "/api/settings/session/password", status: http.StatusNoContent},
		{method: http.MethodGet, path: "/api/settings/system", status: http.StatusPreconditionRequired},
		{method: http.MethodPost, path: "/api/firewall/apply", status: http.StatusPreconditionRequired},
	}
	for _, test := range tests {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, nil)
			request.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			service.Middleware(next).ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestRefreshTokensUseRandomSessionIdentifiers(t *testing.T) {
	service := NewService(Config{
		Secret:     []byte("0123456789abcdef0123456789abcdef"),
		RefreshTTL: time.Hour,
	})

	first, firstID, _, err := service.IssueRefreshSession("user-1", "admin", RoleAdmin, 1)
	if err != nil {
		t.Fatal(err)
	}
	second, secondID, _, err := service.IssueRefreshSession("user-1", "admin", RoleAdmin, 1)
	if err != nil {
		t.Fatal(err)
	}
	if firstID == "" || secondID == "" || firstID == secondID {
		t.Fatalf("refresh JTIs must be non-empty and unique: first=%q second=%q", firstID, secondID)
	}
	if first == second {
		t.Fatal("independently issued refresh tokens are identical")
	}
	claims, err := service.ValidateRefresh(first)
	if err != nil {
		t.Fatal(err)
	}
	if claims.ID != firstID || claims.TokenType != "refresh" {
		t.Fatalf("refresh claims do not preserve session identity/type: id=%q type=%q", claims.ID, claims.TokenType)
	}
}
