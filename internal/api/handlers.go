// Package api contains all HTTP handlers for the Manager API.
//
// Handler contract:
//   - Every handler reads JSON input → validates with validate package → sends
//     to Net-Daemon via IPC client. No direct kernel calls here.
//   - Responses are always JSON. Errors follow {"error": "message"} shape.
//   - Authentication is enforced by auth.Middleware at the router level,
//     not inside individual handlers (separation of concerns).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/dnsobserver"
	"github.com/secentral/secentral/internal/ipc"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/requestaudit"
	"github.com/secentral/secentral/internal/requestmeta"
	"github.com/secentral/secentral/internal/validate"
)

// ── Helper writers ────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("writeJSON encode", "err", err)
	}
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decodeBody(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20) // 1 MB limit
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	requestaudit.CaptureInput(r, dst)
	// Exactly one JSON document is accepted. Without this check a valid object
	// followed by a second payload would be silently ignored by handlers.
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return errors.New("request body must contain a single JSON value")
		}
		return err
	}
	return nil
}

// ── Auth handler ──────────────────────────────────────────────

// UserStore is a minimal interface over whatever storage you use
// (SQLite, in-memory, etc.). Swap implementations without touching handlers.
type UserStore interface {
	FindByUsername(username string) (*User, error)
	FindUserByID(id string) (*User, error)
	RecordUserLogin(id, ip string, at time.Time) error
	RecordLoginFailure(id string, at time.Time) (time.Time, int, error)
	ClearLoginFailures(id string) error
	CreateRefreshSession(userID string, authVersion int, tokenID string, expiresAt time.Time) error
	TouchRefreshSession(userID string, authVersion int, tokenID string, idleTTL time.Duration) (RefreshSessionResult, error)
	RotateRefreshSession(userID string, authVersion int, oldTokenID, newTokenID string, newExpiresAt time.Time, idleTTL time.Duration) (RefreshSessionResult, error)
	RevokeUserSessions(id string, expectedAuthVersion int) (bool, error)
}

type RefreshSessionResult string

const (
	RefreshSessionActive      RefreshSessionResult = "active"
	RefreshSessionIdleExpired RefreshSessionResult = "idle_expired"
	RefreshSessionNotActive   RefreshSessionResult = "not_active"
)

type User struct {
	ID                  string
	Username            string
	PasswordHash        string // bcrypt hash
	Role                auth.Role
	Status              string
	AuthVersion         int
	FailedLoginAttempts int
	LockedUntil         string
	MustChangePassword  bool
}

type loginThrottleEntry struct {
	Failures     int
	WindowStart  time.Time
	BlockedUntil time.Time
}

type AuthHandler struct {
	store    UserStore
	authSvc  *auth.Service
	audit    SettingsAuditStore
	mu       sync.Mutex
	throttle map[string]loginThrottleEntry
}

func NewAuthHandler(store UserStore, svc *auth.Service, audit ...SettingsAuditStore) *AuthHandler {
	handler := &AuthHandler{store: store, authSvc: svc, throttle: make(map[string]loginThrottleEntry)}
	if len(audit) > 0 {
		handler.audit = audit[0]
	}
	return handler
}

func (h *AuthHandler) recordAuthAudit(r *http.Request, actorID, username, action, outcome, reason string, status int) {
	if h.audit == nil {
		return
	}
	requestID := requestaudit.NewRequestID()
	details := map[string]any{"status": status}
	if reason != "" {
		details["reason"] = reason
	}
	event := SettingsAuditEvent{
		Timestamp: time.Now().UTC(), RequestID: requestID, ActorID: actorID,
		ActorUsername: strings.TrimSpace(username), Action: action, TargetType: "session",
		TargetID: strings.TrimSpace(username), ClientIP: requestClientIP(r), Outcome: outcome, Details: details,
	}
	if err := h.audit.RecordSettingsAudit(event); err != nil {
		slog.Warn("record authentication audit", "action", action, "err", err)
	}
}

// POST /api/auth/login
// Body: {"username":"admin","password":"secret"}
// Returns: {"access_token":"...","refresh_token":"...","expires_in":900}
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var in validate.LoginInput
	if err := decodeBody(r, &in); err != nil {
		h.recordAuthAudit(r, "", "", "auth.login.rejected", "denied", "invalid_request", http.StatusBadRequest)
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Username = strings.ToLower(strings.TrimSpace(in.Username))
	if err := validate.Login(in); err != nil {
		var ve *validate.ValidationError
		if errors.As(err, &ve) {
			h.recordAuthAudit(r, "", in.Username, "auth.login.rejected", "denied", "validation_failed", http.StatusUnprocessableEntity)
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation failed", "fields": ve.Fields})
			return
		}
		h.recordAuthAudit(r, "", in.Username, "auth.login.rejected", "denied", "invalid_request", http.StatusBadRequest)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	clientIP := requestClientIP(r)
	throttleKeys := []string{"ip:" + clientIP, "account:" + in.Username}
	if retryAfter := h.loginRetryAfterAny(throttleKeys, time.Now().UTC()); retryAfter > 0 {
		h.recordAuthAudit(r, "", in.Username, "auth.login.rejected", "denied", "origin_throttled", http.StatusTooManyRequests)
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}

	user, err := h.store.FindByUsername(in.Username)
	// Valid bcrypt hash used for nonexistent accounts to reduce username timing leaks.
	const dummyHash = "$2y$12$ziEXC32WceIbhr/enUYEb./6uzi2j317W1RtNFfiKCqb/08dt/OBa"
	if err != nil || user == nil {
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(in.Password))
		h.recordThrottleFailures(throttleKeys, time.Now().UTC())
		h.recordAuthAudit(r, "", in.Username, "auth.login.rejected", "denied", "invalid_credentials", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if lockedUntil, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(user.LockedUntil)); parseErr == nil && lockedUntil.After(time.Now().UTC()) {
		retry := time.Until(lockedUntil)
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		h.recordAuthAudit(r, user.ID, user.Username, "auth.login.rejected", "denied", "account_locked", http.StatusTooManyRequests)
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	passwordErr := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(in.Password))
	if passwordErr != nil || user.Status != "active" {
		// Keep a generic response to avoid account-state disclosure. Only a bad
		// password advances the persistent account lock; suspended/locked users
		// still advance the per-origin throttle to limit abusive retries.
		var lockedUntil time.Time
		if passwordErr != nil && user.Status == "active" {
			var recordErr error
			lockedUntil, _, recordErr = h.store.RecordLoginFailure(user.ID, time.Now().UTC())
			if recordErr != nil {
				slog.Warn("record login failure", "user", user.Username, "err", recordErr)
			}
		}
		h.recordThrottleFailures(throttleKeys, time.Now().UTC())
		if !lockedUntil.IsZero() {
			w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(lockedUntil).Seconds())+1))
		}
		reason := "invalid_credentials"
		if user.Status != "active" {
			reason = "account_unavailable"
		}
		h.recordAuthAudit(r, user.ID, user.Username, "auth.login.rejected", "denied", reason, http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err := h.store.ClearLoginFailures(user.ID); err != nil {
		slog.Warn("clear login failures", "user", user.Username, "err", err)
	}
	h.clearThrottle("account:" + in.Username)

	access, err := h.authSvc.IssueAccess(user.ID, user.Username, user.Role, user.AuthVersion)
	if err != nil {
		slog.Error("issue access token", "err", err)
		h.recordAuthAudit(r, user.ID, user.Username, "auth.login.rejected", "failure", "token_generation_failed", http.StatusInternalServerError)
		writeError(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	refresh, refreshID, refreshExpiresAt, err := h.authSvc.IssueRefreshSession(user.ID, user.Username, user.Role, user.AuthVersion)
	if err != nil {
		slog.Error("issue refresh token", "err", err)
		h.recordAuthAudit(r, user.ID, user.Username, "auth.login.rejected", "failure", "token_generation_failed", http.StatusInternalServerError)
		writeError(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	if err := h.store.CreateRefreshSession(user.ID, user.AuthVersion, refreshID, refreshExpiresAt); err != nil {
		slog.Error("persist refresh session", "user", user.Username, "err", err)
		h.recordAuthAudit(r, user.ID, user.Username, "auth.login.rejected", "failure", "session_persistence_failed", http.StatusInternalServerError)
		writeError(w, http.StatusInternalServerError, "session creation failed")
		return
	}
	if err := h.store.RecordUserLogin(user.ID, clientIP, time.Now().UTC()); err != nil {
		slog.Warn("record login metadata", "user", user.Username, "err", err)
	}
	slog.Info("login", "user", user.Username, "role", user.Role, "remote", clientIP)
	h.setAuthCookies(w, r, access, refresh)

	response := map[string]any{
		"expires_in":           int(h.authSvc.AccessTTL().Seconds()),
		"idle_timeout_seconds": int(h.authSvc.IdleTTL().Seconds()),
		"role":                 user.Role,
		"must_change_password": user.MustChangePassword,
	}
	// Raw API clients can explicitly request tokens. Browser sessions keep them
	// exclusively in HttpOnly cookies, avoiding accidental JavaScript exposure.
	if allowRawTokenResponse(r) {
		response["access_token"] = access
		response["refresh_token"] = refresh
	}
	h.recordAuthAudit(r, user.ID, user.Username, "auth.login.success", "success", "", http.StatusOK)
	writeJSON(w, http.StatusOK, response)
}

func (h *AuthHandler) loginRetryAfterAny(keys []string, now time.Time) time.Duration {
	var longest time.Duration
	for _, key := range keys {
		if retry := h.loginRetryAfter(key, now); retry > longest {
			longest = retry
		}
	}
	return longest
}

func (h *AuthHandler) loginRetryAfter(key string, now time.Time) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	entry := h.throttle[key]
	if entry.BlockedUntil.After(now) {
		return entry.BlockedUntil.Sub(now)
	}
	if !entry.WindowStart.IsZero() && now.Sub(entry.WindowStart) > 15*time.Minute {
		delete(h.throttle, key)
	}
	return 0
}

func (h *AuthHandler) recordThrottleFailures(keys []string, now time.Time) {
	for _, key := range keys {
		h.recordThrottleFailure(key, now)
	}
}

func (h *AuthHandler) recordThrottleFailure(key string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	entry := h.throttle[key]
	if entry.WindowStart.IsZero() || now.Sub(entry.WindowStart) > 15*time.Minute {
		entry = loginThrottleEntry{WindowStart: now}
	}
	entry.Failures++
	if entry.Failures >= 10 {
		entry.BlockedUntil = now.Add(15 * time.Minute)
	} else if entry.Failures >= 5 {
		entry.BlockedUntil = now.Add(time.Minute)
	}
	h.throttle[key] = entry
	if len(h.throttle) > 10000 {
		for itemKey, item := range h.throttle {
			if now.Sub(item.WindowStart) > time.Hour {
				delete(h.throttle, itemKey)
			}
		}
		// A distributed source can create only recent keys and defeat expiry-
		// based cleanup. Keep memory bounded even in that case; persistent account
		// lockout still protects known usernames.
		for itemKey := range h.throttle {
			if len(h.throttle) <= 8000 {
				break
			}
			delete(h.throttle, itemKey)
		}
	}
}

func (h *AuthHandler) clearThrottle(key string) {
	h.mu.Lock()
	delete(h.throttle, key)
	h.mu.Unlock()
}

func (h *AuthHandler) setAuthCookies(w http.ResponseWriter, r *http.Request, access, refresh string) {
	secure := isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{Name: "secentral_session", Value: access, Path: "/", Expires: time.Now().Add(h.authSvc.AccessTTL()), HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: "secentral_refresh", Value: refresh, Path: "/api/auth", Expires: time.Now().Add(h.authSvc.RefreshTTL()), HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode})
}

// POST /api/auth/activity
// Records a rate-limited, explicit user-presence heartbeat from the browser.
// Background API polling never calls this endpoint, so it cannot keep an idle
// administrative session alive. Both access and refresh identities must match.
func (h *AuthHandler) Activity(w http.ResponseWriter, r *http.Request) {
	accessClaims, ok := auth.ClaimsFromContext(r.Context())
	if !ok || accessClaims == nil {
		writeError(w, http.StatusUnauthorized, "no active session")
		return
	}
	refreshCookie, err := r.Cookie("secentral_refresh")
	if err != nil || strings.TrimSpace(refreshCookie.Value) == "" {
		clearAuthCookies(w, r)
		writeError(w, http.StatusUnauthorized, "refresh session required")
		return
	}
	refreshClaims, err := h.authSvc.ValidateRefresh(refreshCookie.Value)
	if err != nil || refreshClaims.UserID != accessClaims.UserID ||
		refreshClaims.AuthVersion != accessClaims.AuthVersion {
		clearAuthCookies(w, r)
		writeError(w, http.StatusUnauthorized, "session identity mismatch")
		return
	}
	result, err := h.store.TouchRefreshSession(
		accessClaims.UserID,
		accessClaims.AuthVersion,
		refreshClaims.ID,
		h.authSvc.IdleTTL(),
	)
	if err != nil {
		slog.Error("record session activity", "user", accessClaims.Username, "err", err)
		writeError(w, http.StatusInternalServerError, "session activity could not be recorded")
		return
	}
	if result != RefreshSessionActive {
		clearAuthCookies(w, r)
		code := "session_not_active"
		message := "session is no longer active"
		if result == RefreshSessionIdleExpired {
			code = "session_idle_timeout"
			message = "session expired after inactivity"
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": message, "code": code})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"active":               true,
		"idle_timeout_seconds": int(h.authSvc.IdleTTL().Seconds()),
	})
}

// POST /api/auth/refresh
// Reads refresh token from cookie or body.
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var refreshToken string

	// Prioritize cookie
	if cookie, err := r.Cookie("secentral_refresh"); err == nil && cookie.Value != "" {
		refreshToken = cookie.Value
	} else {
		// Fallback to query/json body for compatibility
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := decodeBody(r, &body); err == nil {
			refreshToken = body.RefreshToken
		}
	}

	if refreshToken == "" {
		h.recordAuthAudit(r, "", "", "auth.session.refresh.rejected", "denied", "missing_refresh_token", http.StatusBadRequest)
		writeError(w, http.StatusBadRequest, "refresh token required")
		return
	}

	claims, err := h.authSvc.ValidateRefresh(refreshToken)
	if err != nil {
		h.recordAuthAudit(r, "", "", "auth.session.refresh.rejected", "denied", "invalid_refresh_token", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	user, err := h.store.FindUserByID(claims.UserID)
	if err != nil || user == nil || user.Status != "active" || user.AuthVersion != claims.AuthVersion {
		h.recordAuthAudit(r, claims.UserID, claims.Username, "auth.session.refresh.rejected", "denied", "session_revoked", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "session was revoked")
		return
	}
	access, err := h.authSvc.IssueAccess(user.ID, user.Username, user.Role, user.AuthVersion)
	if err != nil {
		h.recordAuthAudit(r, user.ID, user.Username, "auth.session.refresh.rejected", "failure", "token_generation_failed", http.StatusInternalServerError)
		writeError(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	rotatedRefresh, rotatedID, rotatedExpiresAt, err := h.authSvc.IssueRefreshSession(user.ID, user.Username, user.Role, user.AuthVersion)
	if err != nil {
		h.recordAuthAudit(r, user.ID, user.Username, "auth.session.refresh.rejected", "failure", "token_generation_failed", http.StatusInternalServerError)
		writeError(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	rotation, rotateErr := h.store.RotateRefreshSession(user.ID, user.AuthVersion, claims.ID, rotatedID, rotatedExpiresAt, h.authSvc.IdleTTL())
	if rotateErr != nil {
		slog.Error("rotate refresh session", "user", user.Username, "err", rotateErr)
		h.recordAuthAudit(r, user.ID, user.Username, "auth.session.refresh.rejected", "failure", "session_rotation_failed", http.StatusInternalServerError)
		writeError(w, http.StatusInternalServerError, "session rotation failed")
		return
	}
	if rotation == RefreshSessionIdleExpired {
		clearAuthCookies(w, r)
		h.recordAuthAudit(r, user.ID, user.Username, "auth.session.refresh.rejected", "denied", "idle_timeout", http.StatusUnauthorized)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error": "session expired after inactivity",
			"code":  "session_idle_timeout",
		})
		return
	}
	if rotation != RefreshSessionActive {
		// A validly signed refresh token whose JTI is no longer active is a replay
		// (or an old pre-rotation token). Revoke the account token family so theft
		// cannot be converted into a persistent parallel session.
		_, _ = h.store.RevokeUserSessions(user.ID, user.AuthVersion)
		clearAuthCookies(w, r)
		h.recordAuthAudit(r, user.ID, user.Username, "auth.session.refresh.rejected", "denied", "refresh_reuse_detected", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "refresh token is no longer active")
		return
	}

	h.setAuthCookies(w, r, access, rotatedRefresh)
	response := map[string]any{
		"expires_in":           int(h.authSvc.AccessTTL().Seconds()),
		"idle_timeout_seconds": int(h.authSvc.IdleTTL().Seconds()),
		"must_change_password": user.MustChangePassword,
	}
	if allowRawTokenResponse(r) {
		response["access_token"] = access
		response["refresh_token"] = rotatedRefresh
	}
	h.recordAuthAudit(r, user.ID, user.Username, "auth.session.refresh", "success", "", http.StatusOK)
	writeJSON(w, http.StatusOK, response)

}

// allowRawTokenResponse is reserved for explicit non-browser API clients.
// Browser fetches carry Origin and/or Fetch Metadata headers, so an injected
// same-origin script cannot turn the HttpOnly refresh cookie into exportable
// bearer tokens.
func allowRawTokenResponse(r *http.Request) bool {
	if r.Header.Get("X-SECENTRAL-Token-Response") != "1" {
		return false
	}
	return strings.TrimSpace(r.Header.Get("Origin")) == "" &&
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")) == "" &&
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")) == ""
}

func isSecureRequest(r *http.Request) bool {
	return requestmeta.Secure(r)
}

func requestClientIP(r *http.Request) string {
	return requestmeta.ClientIP(r)
}

func clearAuthCookies(w http.ResponseWriter, r *http.Request) {
	secure := isSecureRequest(r)
	for _, cookie := range []*http.Cookie{
		{Name: "secentral_session", Path: "/"},
		{Name: "secentral_refresh", Path: "/api/auth"},
	} {
		cookie.Value = ""
		cookie.MaxAge = -1
		cookie.Expires = time.Unix(1, 0)
		cookie.HttpOnly = true
		cookie.Secure = secure
		cookie.SameSite = http.SameSiteStrictMode
		http.SetCookie(w, cookie)
	}
}

// POST /api/auth/logout
// Drops cookies to clear session state from browser.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	revoked := false
	actorID := ""
	username := ""
	raw := ""
	if cookie, err := r.Cookie("secentral_session"); err == nil {
		raw = cookie.Value
	}
	if raw == "" {
		if header := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(header, "Bearer ") {
			raw = strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		}
	}
	if raw != "" {
		if claims, err := h.authSvc.ValidateAccess(raw); err == nil {
			actorID, username = claims.UserID, claims.Username
			var revokeErr error
			revoked, revokeErr = h.store.RevokeUserSessions(claims.UserID, claims.AuthVersion)
			if revokeErr != nil {
				slog.Warn("revoke sessions during logout", "user_id", claims.UserID, "err", revokeErr)
			}
		}
	}
	// Access tokens expire quickly. If it is already expired or absent, use the
	// refresh cookie to revoke the same token family before clearing cookies.
	if !revoked {
		if cookie, err := r.Cookie("secentral_refresh"); err == nil && cookie.Value != "" {
			if claims, err := h.authSvc.ValidateRefresh(cookie.Value); err == nil {
				actorID, username = claims.UserID, claims.Username
				var revokeErr error
				revoked, revokeErr = h.store.RevokeUserSessions(claims.UserID, claims.AuthVersion)
				if revokeErr != nil {
					slog.Warn("revoke refresh sessions during logout", "user_id", claims.UserID, "err", revokeErr)
				}
			}
		}
	}

	clearAuthCookies(w, r)
	h.recordAuthAudit(r, actorID, username, "auth.logout", "success", "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"logout": true, "sessions_revoked": revoked})
}

// ── Firewall handler ──────────────────────────────────────────

// ruleStore is injected — could be SQLite, in-memory, YAML file.
type RuleStore interface {
	List() ([]FirewallRule, error)
	Get(id string) (*FirewallRule, error)
	Create(r FirewallRule) error
	Update(r FirewallRule) error
	Delete(id string) error
}

// FirewallRule is the API-layer representation (mirrors model.FirewallRule).
type FirewallRule struct {
	ID          string    `json:"id"`
	Priority    int       `json:"priority"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Chain       string    `json:"chain"`
	Family      string    `json:"family"`
	Protocol    string    `json:"protocol"`
	SrcAddr     string    `json:"src_addr"`
	DstAddr     string    `json:"dst_addr"`
	SrcPort     string    `json:"src_port,omitempty"`
	DstPort     string    `json:"dst_port,omitempty"`
	Action      string    `json:"action"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	CreatedBy   string    `json:"created_by"`
	SystemMatch string    `json:"system_match,omitempty"`
}

type FirewallHandler struct {
	store     RuleStore
	daemon    *ipc.Client
	writeMu   sync.Mutex
	pendingMu sync.RWMutex
	pending   *firewallPendingMutation
}

type firewallPendingMutation struct {
	ID          string
	Operation   string
	ExpiresAt   time.Time
	Rule        *FirewallRule
	Previous    *FirewallRule
	BeforeRules []FirewallRule
	Timer       *time.Timer
}

const firewallConfirmWindow = 60 * time.Second

func cloneFirewallRule(rule *FirewallRule) *FirewallRule {
	if rule == nil {
		return nil
	}
	copy := *rule
	return &copy
}

func sortedFirewallRules(rules []FirewallRule) []FirewallRule {
	result := append([]FirewallRule(nil), rules...)
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].Priority != result[j].Priority {
			return result[i].Priority < result[j].Priority
		}
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})
	return result
}

func (h *FirewallHandler) beginFirewallPreview(ctx context.Context, operation string, before, candidate []FirewallRule, rule, previous *FirewallRule) (*firewallPendingMutation, error) {
	h.pendingMu.Lock()
	if h.pending != nil {
		if time.Now().Before(h.pending.ExpiresAt) {
			pending := h.pending
			h.pendingMu.Unlock()
			return nil, fmt.Errorf("firewall change %s is still awaiting confirmation", pending.ID)
		}
		if h.pending.Timer != nil {
			h.pending.Timer.Stop()
		}
		h.pending = nil
	}
	h.pendingMu.Unlock()

	changeID := uuid.NewString()
	candidateRules := sortedFirewallRules(candidate)
	if err := h.daemon.PreviewRules(ctx, changeID, firewallConfirmWindow, candidateRules); err != nil {
		// The confirmed baseline is intentionally kept only in the privileged
		// daemon memory. A daemon restart can therefore leave the Manager with
		// a valid persisted policy but no rollback baseline for commit-confirm.
		// Re-establish exactly the already-confirmed SQLite state, then retry
		// the candidate once. The candidate is never persisted before confirm.
		if !strings.Contains(err.Error(), "no confirmed firewall baseline is available") {
			return nil, err
		}
		slog.Warn("firewall preview has no confirmed daemon baseline; restoring persisted baseline before retry")
		if baselineErr := h.daemon.ApplyRules(ctx, sortedFirewallRules(before)); baselineErr != nil {
			return nil, fmt.Errorf("restore confirmed firewall baseline: %w", baselineErr)
		}
		if retryErr := h.daemon.PreviewRules(ctx, changeID, firewallConfirmWindow, candidateRules); retryErr != nil {
			return nil, retryErr
		}
	}
	pending := &firewallPendingMutation{
		ID: changeID, Operation: operation, ExpiresAt: time.Now().UTC().Add(firewallConfirmWindow),
		Rule: cloneFirewallRule(rule), Previous: cloneFirewallRule(previous),
		BeforeRules: append([]FirewallRule(nil), before...),
	}
	pending.Timer = time.AfterFunc(firewallConfirmWindow+2*time.Second, func() {
		h.pendingMu.Lock()
		defer h.pendingMu.Unlock()
		if h.pending != nil && h.pending.ID == changeID {
			h.pending = nil
		}
	})
	h.pendingMu.Lock()
	h.pending = pending
	h.pendingMu.Unlock()
	return pending, nil
}

func firewallPendingPayload(pending *firewallPendingMutation) map[string]any {
	remaining := int(time.Until(pending.ExpiresAt).Seconds())
	if remaining < 0 {
		remaining = 0
	}
	return map[string]any{
		"id": pending.ID, "operation": pending.Operation,
		"expires_at":      pending.ExpiresAt.Format(time.RFC3339Nano),
		"timeout_seconds": remaining,
	}
}

func (h *FirewallHandler) currentPendingFirewall() *firewallPendingMutation {
	h.pendingMu.RLock()
	defer h.pendingMu.RUnlock()
	if h.pending == nil || time.Now().After(h.pending.ExpiresAt) {
		return nil
	}
	copy := *h.pending
	copy.Timer = nil
	copy.BeforeRules = append([]FirewallRule(nil), h.pending.BeforeRules...)
	copy.Rule = cloneFirewallRule(h.pending.Rule)
	copy.Previous = cloneFirewallRule(h.pending.Previous)
	return &copy
}

func (h *FirewallHandler) clearPendingFirewall(changeID string) {
	h.pendingMu.Lock()
	defer h.pendingMu.Unlock()
	if h.pending != nil && h.pending.ID == changeID {
		if h.pending.Timer != nil {
			h.pending.Timer.Stop()
		}
		h.pending = nil
	}
}

func firewallRuleAuditSummary(rule FirewallRule) map[string]any {
	return map[string]any{
		"name": rule.Name, "chain": rule.Chain, "family": rule.Family,
		"protocol": rule.Protocol, "action": rule.Action, "enabled": rule.Enabled,
		"source": rule.SrcAddr, "destination": rule.DstAddr,
		"source_port": rule.SrcPort, "destination_port": rule.DstPort,
	}
}

func NewFirewallHandler(store RuleStore, daemon *ipc.Client) *FirewallHandler {
	return &FirewallHandler{store: store, daemon: daemon}
}

const firewallRollbackTimeout = 8 * time.Second

func isImmutableFirewallRule(rule *FirewallRule) bool {
	if rule == nil {
		return false
	}
	// Only rules that encode structural firewall invariants are immutable.
	// The management-interface marker constrains where a seeded web rule may
	// match, but the rule itself remains operator-controlled: its source, port,
	// enabled state or existence can still be changed intentionally.
	return rule.SystemMatch == "loopback" || rule.SystemMatch == "established_related" ||
		rule.SystemMatch == "host_ipv6_errors" || rule.SystemMatch == "host_ipv6_ndp"
}

func (h *FirewallHandler) applyAllContext(ctx context.Context) error {
	rules, err := h.store.List()
	if err != nil {
		return err
	}
	return h.daemon.ApplyRules(ctx, rules)
}

// ReapplyPersistedPolicy serializes a manual reconciliation with the exact same
// desired-state path used by Firewall mutations. Settings > Maintenance calls
// this method instead of constructing or applying firewall payloads itself.
func (h *FirewallHandler) ReapplyPersistedPolicy(ctx context.Context) error {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	return h.applyAllContext(ctx)
}

func (h *FirewallHandler) GetManagementAccess(w http.ResponseWriter, r *http.Request) {
	rule, err := h.store.Get("def-web")
	if err != nil || rule == nil {
		writeError(w, http.StatusNotFound, "management web rule not found")
		return
	}
	access := "lan"
	if rule.SystemMatch == "management_wan_lan" {
		access = "wan-lan"
	}
	writeJSON(w, http.StatusOK, map[string]any{"access": access})
}

func (h *FirewallHandler) SetManagementAccess(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Access string `json:"access"`
	}
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	input.Access = strings.ToLower(strings.TrimSpace(input.Access))
	if input.Access != "lan" && input.Access != "wan-lan" {
		writeError(w, http.StatusUnprocessableEntity, "management access must be lan or wan-lan")
		return
	}

	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	rule, err := h.store.Get("def-web")
	if err != nil || rule == nil {
		writeError(w, http.StatusNotFound, "management web rule not found")
		return
	}
	previous := *rule
	if input.Access == "wan-lan" {
		rule.SystemMatch = "management_wan_lan"
		rule.Description = "Acesso ao Manager/API liberado explicitamente nas interfaces WAN e LAN pelo operador."
	} else {
		rule.SystemMatch = "management_interface"
		rule.Description = "Acesso ao Manager/API limitado à interface LAN/de gerenciamento pelo operador."
	}
	rule.UpdatedAt = time.Now()
	requestaudit.Enrich(r.Context(), rule.ID, map[string]any{
		"before": map[string]any{"management_access": managementAccessFromRule(previous)},
		"after":  map[string]any{"management_access": input.Access},
	})
	if err := h.store.Update(*rule); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to persist management access")
		return
	}
	if err := h.applyAllContext(r.Context()); err != nil {
		message := h.rollbackFirewallStore("failed to apply management access: "+err.Error(), func() error {
			return h.store.Update(previous)
		})
		writeError(w, http.StatusBadGateway, message)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access": input.Access})
}

func managementAccessFromRule(rule FirewallRule) string {
	if rule.SystemMatch == "management_wan_lan" {
		return "wan-lan"
	}
	return "lan"
}

func (h *FirewallHandler) rollbackFirewallStore(reason string, restore func() error) string {
	parts := []string{reason}
	if err := restore(); err != nil {
		slog.Error("firewall database rollback failed", "err", err)
		parts = append(parts, "database rollback failed: "+err.Error())
		return strings.Join(parts, "; ")
	}
	rollbackCtx, cancel := context.WithTimeout(context.Background(), firewallRollbackTimeout)
	defer cancel()
	if err := h.applyAllContext(rollbackCtx); err != nil {
		slog.Warn("firewall runtime restore after database rollback failed", "err", err)
		parts = append(parts, "previous desired state restored in database but runtime re-apply failed: "+err.Error())
	}
	return strings.Join(parts, "; ")
}

// GET /api/firewall/rules
func (h *FirewallHandler) List(w http.ResponseWriter, r *http.Request) {
	rules, err := h.store.List()
	if err != nil {
		slog.Error("rules list", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to list rules")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "count": len(rules)})
}

// GET /api/firewall/status
// Combines persisted policy counts with runtime data reported by the
// privileged Net-Daemon. A daemon outage returns an explicit unknown state
// instead of an optimistic status so the panel never fabricates health.
func (h *FirewallHandler) Status(w http.ResponseWriter, r *http.Request) {
	rules, err := h.store.List()
	if err != nil {
		slog.Error("firewall status rules list", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to read firewall policy")
		return
	}

	enabled := 0
	for _, rule := range rules {
		if rule.Enabled {
			enabled++
		}
	}

	desiredSignature, sigErr := model.StateSignature(rules)
	if sigErr != nil {
		slog.Error("firewall desired state signature", "err", sigErr)
		writeError(w, http.StatusInternalServerError, "failed to sign firewall policy")
		return
	}

	response := map[string]any{
		"status":            "unknown",
		"version":           "",
		"table":             "inet secentral",
		"backend":           "Netlink",
		"mode":              "",
		"configured_rules":  len(rules),
		"enabled_rules":     enabled,
		"disabled_rules":    len(rules) - enabled,
		"applied_policies":  0,
		"desired_signature": desiredSignature,
		"applied_signature": "",
		"synchronized":      false,
		"last_applied_at":   "",
	}

	runtimeStatus, runtimeErr := h.daemon.GetFirewallRuntimeStatus(r.Context())
	if runtimeErr != nil {
		response["warning"] = "Net-Daemon indisponível: " + runtimeErr.Error()
		writeJSON(w, http.StatusOK, response)
		return
	}
	response["status"] = runtimeStatus.Status
	response["version"] = runtimeStatus.Version
	response["table"] = runtimeStatus.Table
	response["backend"] = runtimeStatus.Backend
	response["mode"] = runtimeStatus.Mode
	response["applied_policies"] = runtimeStatus.AppliedPolicies
	response["applied_signature"] = runtimeStatus.AppliedSignature
	response["synchronized"] = runtimeStatus.AppliedSignature != "" && runtimeStatus.AppliedSignature == desiredSignature
	response["last_applied_at"] = runtimeStatus.LastAppliedAt
	if pending := h.currentPendingFirewall(); pending != nil {
		response["synchronized"] = false
		response["pending_change"] = firewallPendingPayload(pending)
	}
	writeJSON(w, http.StatusOK, response)
}

// PendingChange reports a temporary firewall policy that still requires an
// explicit operator commit. The persisted rule set remains unchanged until
// confirmation succeeds.
func (h *FirewallHandler) PendingChange(w http.ResponseWriter, r *http.Request) {
	pending := h.currentPendingFirewall()
	if pending == nil {
		writeJSON(w, http.StatusOK, map[string]any{"pending": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": firewallPendingPayload(pending)})
}

func (h *FirewallHandler) ConfirmPendingChange(w http.ResponseWriter, r *http.Request) {
	changeID := r.PathValue("id")
	if changeID == "" {
		writeError(w, http.StatusBadRequest, "firewall change id required")
		return
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	pending := h.currentPendingFirewall()
	if pending == nil || pending.ID != changeID {
		writeError(w, http.StatusGone, "firewall change is no longer awaiting confirmation")
		return
	}
	if err := h.daemon.ConfirmRules(r.Context(), changeID); err != nil {
		h.clearPendingFirewall(changeID)
		writeError(w, http.StatusConflict, "firewall confirmation failed or expired: "+err.Error())
		return
	}

	var err error
	switch pending.Operation {
	case "create":
		if pending.Rule == nil {
			err = errors.New("missing pending rule")
		} else {
			err = h.store.Create(*pending.Rule)
		}
	case "update", "toggle", "management_access":
		if pending.Rule == nil {
			err = errors.New("missing pending rule")
		} else {
			err = h.store.Update(*pending.Rule)
		}
	case "delete":
		if pending.Previous == nil {
			err = errors.New("missing pending rule")
		} else {
			err = h.store.Delete(pending.Previous.ID)
		}
	default:
		err = fmt.Errorf("unsupported pending firewall operation %q", pending.Operation)
	}
	if err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), firewallRollbackTimeout)
		rollbackErr := h.daemon.ApplyRules(rollbackCtx, pending.BeforeRules)
		cancel()
		h.clearPendingFirewall(changeID)
		message := "firewall runtime was confirmed but persistence failed: " + err.Error()
		if rollbackErr != nil {
			message += "; restoring previous confirmed runtime also failed: " + rollbackErr.Error()
		}
		writeError(w, http.StatusInternalServerError, message)
		return
	}
	h.clearPendingFirewall(changeID)
	requestaudit.Enrich(r.Context(), changeID, map[string]any{"operation": pending.Operation, "confirmed": true})
	writeJSON(w, http.StatusOK, map[string]any{"status": "confirmed", "change_id": changeID})
}

func (h *FirewallHandler) CancelPendingChange(w http.ResponseWriter, r *http.Request) {
	changeID := r.PathValue("id")
	if changeID == "" {
		writeError(w, http.StatusBadRequest, "firewall change id required")
		return
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	pending := h.currentPendingFirewall()
	if pending == nil || pending.ID != changeID {
		writeError(w, http.StatusGone, "firewall change is no longer awaiting confirmation")
		return
	}
	if err := h.daemon.CancelRules(r.Context(), changeID); err != nil {
		h.clearPendingFirewall(changeID)
		writeError(w, http.StatusBadGateway, "firewall rollback failed: "+err.Error())
		return
	}
	h.clearPendingFirewall(changeID)
	requestaudit.Enrich(r.Context(), changeID, map[string]any{"operation": pending.Operation, "confirmed": false})
	writeJSON(w, http.StatusOK, map[string]any{"status": "rolled_back", "change_id": changeID})
}

// POST /api/firewall/rules
func (h *FirewallHandler) Create(w http.ResponseWriter, r *http.Request) {
	var in validate.FirewallRuleInput
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validate.FirewallRule(in); err != nil {
		var ve *validate.ValidationError
		if errors.As(err, &ve) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation failed", "fields": ve.Fields})
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	claims, _ := auth.ClaimsFromContext(r.Context())
	enabled := in.Enabled == nil || *in.Enabled
	priority := 100
	if in.Priority != nil {
		priority = *in.Priority
	}
	rule := FirewallRule{ID: uuid.NewString(), Priority: priority, Name: in.Name, Description: in.Description,
		Chain: in.Chain, Family: validate.NormalizeFirewallFamily(in.Family, in.SrcAddr, in.DstAddr),
		Protocol: in.Protocol, SrcAddr: firstNonEmpty(in.SrcAddr, "any"), DstAddr: firstNonEmpty(in.DstAddr, "any"),
		SrcPort: in.SrcPort, DstPort: in.DstPort, Action: in.Action, Enabled: enabled,
		CreatedAt: time.Now(), UpdatedAt: time.Now(), CreatedBy: claims.Username}
	before, err := h.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read current firewall policy")
		return
	}
	candidate := append(append([]FirewallRule(nil), before...), rule)
	pending, err := h.beginFirewallPreview(r.Context(), "create", before, candidate, &rule, nil)
	if err != nil {
		writeError(w, http.StatusBadGateway, "temporary firewall apply failed: "+err.Error())
		return
	}
	requestaudit.Enrich(r.Context(), rule.ID, map[string]any{"after": firewallRuleAuditSummary(rule), "pending_change": pending.ID})
	writeJSON(w, http.StatusAccepted, map[string]any{"rule": rule, "pending": firewallPendingPayload(pending)})
}

// PUT /api/firewall/rules/{id}
func (h *FirewallHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "rule id required")
		return
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	existing, err := h.store.Get(id)
	if err != nil || existing == nil {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	if isImmutableFirewallRule(existing) {
		writeError(w, http.StatusForbidden, "protected system rules cannot be modified")
		return
	}
	var in validate.FirewallRuleInput
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validate.FirewallRule(in); err != nil {
		var ve *validate.ValidationError
		if errors.As(err, &ve) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation failed", "fields": ve.Fields})
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	previous := *existing
	if in.Priority != nil {
		existing.Priority = *in.Priority
	}
	existing.Name = in.Name
	existing.Description = in.Description
	existing.Chain = in.Chain
	existing.Family = validate.NormalizeFirewallFamily(in.Family, in.SrcAddr, in.DstAddr)
	existing.Protocol = in.Protocol
	existing.SrcAddr = firstNonEmpty(in.SrcAddr, "any")
	existing.DstAddr = firstNonEmpty(in.DstAddr, "any")
	existing.SrcPort = in.SrcPort
	existing.DstPort = in.DstPort
	existing.Action = in.Action
	if in.Enabled != nil {
		existing.Enabled = *in.Enabled
	}
	existing.UpdatedAt = time.Now()
	before, err := h.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read current firewall policy")
		return
	}
	candidate := append([]FirewallRule(nil), before...)
	for i := range candidate {
		if candidate[i].ID == id {
			candidate[i] = *existing
			break
		}
	}
	pending, err := h.beginFirewallPreview(r.Context(), "update", before, candidate, existing, &previous)
	if err != nil {
		writeError(w, http.StatusBadGateway, "temporary firewall apply failed: "+err.Error())
		return
	}
	requestaudit.Enrich(r.Context(), id, map[string]any{"before": firewallRuleAuditSummary(previous), "after": firewallRuleAuditSummary(*existing), "pending_change": pending.ID})
	writeJSON(w, http.StatusAccepted, map[string]any{"rule": existing, "pending": firewallPendingPayload(pending)})
}

// PATCH /api/firewall/rules/{id}
// Toggle only the operational state of an existing rule. Requiring clients to
// resend and revalidate the complete rule for this one-bit operation made
// seeded/localized names and legacy port formatting break a simple switch.
func (h *FirewallHandler) SetEnabled(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "rule id required")
		return
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	existing, err := h.store.Get(id)
	if err != nil || existing == nil {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	if isImmutableFirewallRule(existing) {
		writeError(w, http.StatusForbidden, "protected system rules cannot be modified")
		return
	}
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if input.Enabled == nil {
		writeError(w, http.StatusUnprocessableEntity, "enabled is required")
		return
	}
	previous := *existing
	existing.Enabled = *input.Enabled
	existing.UpdatedAt = time.Now()
	before, err := h.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read current firewall policy")
		return
	}
	candidate := append([]FirewallRule(nil), before...)
	for i := range candidate {
		if candidate[i].ID == id {
			candidate[i] = *existing
			break
		}
	}
	pending, err := h.beginFirewallPreview(r.Context(), "toggle", before, candidate, existing, &previous)
	if err != nil {
		writeError(w, http.StatusBadGateway, "temporary firewall apply failed: "+err.Error())
		return
	}
	requestaudit.Enrich(r.Context(), id, map[string]any{"rule_name": existing.Name, "before": map[string]any{"enabled": previous.Enabled}, "after": map[string]any{"enabled": existing.Enabled}, "pending_change": pending.ID})
	writeJSON(w, http.StatusAccepted, map[string]any{"rule": existing, "pending": firewallPendingPayload(pending)})
}

// DELETE /api/firewall/rules/{id}
func (h *FirewallHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "rule id required")
		return
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	existing, err := h.store.Get(id)
	if err != nil || existing == nil {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	if isImmutableFirewallRule(existing) {
		writeError(w, http.StatusForbidden, "protected system rules cannot be deleted")
		return
	}
	before, err := h.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read current firewall policy")
		return
	}
	candidate := make([]FirewallRule, 0, len(before)-1)
	for _, rule := range before {
		if rule.ID != id {
			candidate = append(candidate, rule)
		}
	}
	pending, err := h.beginFirewallPreview(r.Context(), "delete", before, candidate, nil, existing)
	if err != nil {
		writeError(w, http.StatusBadGateway, "temporary firewall apply failed: "+err.Error())
		return
	}
	requestaudit.Enrich(r.Context(), id, map[string]any{"before": firewallRuleAuditSummary(*existing), "pending_change": pending.ID})
	writeJSON(w, http.StatusAccepted, map[string]any{"pending": firewallPendingPayload(pending), "rule": existing})
}

// POST /api/firewall/apply
// Manually trigger a full rule apply on the daemon side.
func (h *FirewallHandler) Apply(w http.ResponseWriter, r *http.Request) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if err := h.applyAll(r); err != nil {
		writeError(w, http.StatusBadGateway, "daemon apply failed: "+err.Error())
		return
	}
	if rules, err := h.store.List(); err == nil {
		requestaudit.Enrich(r.Context(), "inet secentral", map[string]any{"rules": len(rules)})
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "applied"})
}

// applyAll fetches all enabled rules and sends them atomically to the daemon.
func (h *FirewallHandler) applyAll(r *http.Request) error {
	return h.applyAllContext(r.Context())
}

// ── NAT handler ───────────────────────────────────────────────

// NATStore is the persistence interface for NAT rules.
type NATStore interface {
	ListNATRules() ([]NATRule, error)
	GetNATRule(id string) (*NATRule, error)
	CreateNATRule(r NATRule) error
	ToggleNATRule(id string, enabled bool) error
	DeleteNATRule(id string) error
}

// NATRule mirrors store.NATRule to avoid circular imports.
type NATRule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Protocol  string    `json:"protocol"`
	Interface string    `json:"interface"`
	ExtPort   string    `json:"ext_port"`
	IntIP     string    `json:"int_ip"`
	IntPort   string    `json:"int_port"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

type NATHandler struct {
	store   NATStore
	daemon  *ipc.Client
	writeMu sync.Mutex
}

func natRuleAuditSummary(rule NATRule) map[string]any {
	return map[string]any{
		"name": rule.Name, "protocol": rule.Protocol, "interface": rule.Interface,
		"external_port": rule.ExtPort, "internal_ip": rule.IntIP,
		"internal_port": rule.IntPort, "enabled": rule.Enabled,
	}
}

func NewNATHandler(store NATStore, daemon *ipc.Client) *NATHandler {
	return &NATHandler{store: store, daemon: daemon}
}

func (h *NATHandler) applyAllNATContext(ctx context.Context) error {
	rules, err := h.store.ListNATRules()
	if err != nil {
		return err
	}
	return h.daemon.ApplyNAT(ctx, rules)
}

func (h *NATHandler) rollbackNATStore(reason string, restore func() error) string {
	parts := []string{reason}
	if err := restore(); err != nil {
		slog.Error("NAT database rollback failed", "err", err)
		parts = append(parts, "database rollback failed: "+err.Error())
		return strings.Join(parts, "; ")
	}
	rollbackCtx, cancel := context.WithTimeout(context.Background(), firewallRollbackTimeout)
	defer cancel()
	if err := h.applyAllNATContext(rollbackCtx); err != nil {
		slog.Warn("NAT runtime restore after database rollback failed", "err", err)
		parts = append(parts, "previous desired state restored in database but runtime re-apply failed: "+err.Error())
	}
	return strings.Join(parts, "; ")
}

// GET /api/nat/rules
func (h *NATHandler) List(w http.ResponseWriter, r *http.Request) {
	rules, err := h.store.ListNATRules()
	if err != nil {
		slog.Error("nat list", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to list NAT rules")
		return
	}
	desiredSignature, sigErr := model.StateSignature(rules)
	if sigErr != nil {
		writeError(w, http.StatusInternalServerError, "failed to sign NAT policy")
		return
	}
	enabled := 0
	for _, rule := range rules {
		if rule.Enabled {
			enabled++
		}
	}
	runtime := map[string]any{
		"mode":              "",
		"ipv4_only":         true,
		"enabled_rules":     enabled,
		"applied_rules":     0,
		"desired_signature": desiredSignature,
		"applied_signature": "",
		"synchronized":      false,
		"last_applied_at":   "",
	}
	if runtimeStatus, runtimeErr := h.daemon.GetFirewallRuntimeStatus(r.Context()); runtimeErr != nil {
		runtime["warning"] = "Net-Daemon indisponível: " + runtimeErr.Error()
	} else {
		runtime["mode"] = runtimeStatus.Mode
		runtime["applied_rules"] = runtimeStatus.NATAppliedRules
		runtime["applied_signature"] = runtimeStatus.NATAppliedSignature
		runtime["synchronized"] = runtimeStatus.NATAppliedSignature != "" && runtimeStatus.NATAppliedSignature == desiredSignature
		runtime["last_applied_at"] = runtimeStatus.NATLastAppliedAt
		if runtimeStatus.Mode.IsHost() {
			runtime["warning"] = "Port Forward é exclusivo do modo Gateway; regras legadas devem permanecer desativadas"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "count": len(rules), "runtime": runtime})
}

// POST /api/nat/rules
func (h *NATHandler) Create(w http.ResponseWriter, r *http.Request) {
	var in validate.NATRuleInput
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validate.NATRule(in); err != nil {
		var ve *validate.ValidationError
		if errors.As(err, &ve) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":  "validation failed",
				"fields": ve.Fields,
			})
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.writeMu.Lock()
	defer h.writeMu.Unlock()

	claims, _ := auth.ClaimsFromContext(r.Context())
	enabled := in.Enabled == nil || *in.Enabled

	rule := NATRule{
		ID:        uuid.NewString(),
		Name:      in.Name,
		Protocol:  in.Protocol,
		Interface: in.Interface,
		ExtPort:   in.ExtPort,
		IntIP:     in.IntIP,
		IntPort:   in.IntPort,
		Enabled:   enabled,
		CreatedAt: time.Now(),
		CreatedBy: claims.Username,
	}
	requestaudit.Enrich(r.Context(), rule.ID, map[string]any{"after": natRuleAuditSummary(rule)})

	if err := h.store.CreateNATRule(rule); err != nil {
		slog.Error("nat create", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to save NAT rule")
		return
	}

	// Desired NAT state and kernel state commit together. A rejected Port Forward
	// is removed again instead of remaining visibly enabled but ineffective.
	if err := h.applyAllNAT(r); err != nil {
		slog.Warn("NAT create apply failed; rolling back database", "err", err, "rule_id", rule.ID)
		message := h.rollbackNATStore("daemon apply failed: "+err.Error(), func() error {
			return h.store.DeleteNATRule(rule.ID)
		})
		writeError(w, http.StatusBadGateway, message)
		return
	}

	slog.Info("nat rule created", "id", rule.ID, "name", rule.Name, "by", claims.Username)
	writeJSON(w, http.StatusCreated, map[string]any{"rule": rule})
}

// PUT /api/nat/rules/{id}
// Body: {"enabled": true/false}
func (h *NATHandler) Toggle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "nat rule id required")
		return
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeBody(r, &in); err != nil || in.Enabled == nil {
		writeError(w, http.StatusBadRequest, "enabled field required")
		return
	}
	existing, err := h.store.GetNATRule(id)
	if err != nil || existing == nil {
		writeError(w, http.StatusNotFound, "nat rule not found")
		return
	}
	previousEnabled := existing.Enabled
	requestaudit.Enrich(r.Context(), id, map[string]any{
		"rule_name": existing.Name, "before": map[string]any{"enabled": previousEnabled},
		"after": map[string]any{"enabled": *in.Enabled},
	})
	if err := h.store.ToggleNATRule(id, *in.Enabled); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err := h.applyAllNAT(r); err != nil {
		slog.Warn("NAT toggle apply failed; rolling back database", "err", err, "id", id)
		message := h.rollbackNATStore("daemon apply failed: "+err.Error(), func() error {
			return h.store.ToggleNATRule(id, previousEnabled)
		})
		writeError(w, http.StatusBadGateway, message)
		return
	}
	slog.Info("nat rule toggled", "id", id, "enabled", *in.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": *in.Enabled})
}

// DELETE /api/nat/rules/{id}
func (h *NATHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "nat rule id required")
		return
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	existing, err := h.store.GetNATRule(id)
	if err != nil || existing == nil {
		writeError(w, http.StatusNotFound, "nat rule not found")
		return
	}
	requestaudit.Enrich(r.Context(), id, map[string]any{"before": natRuleAuditSummary(*existing)})
	if err := h.store.DeleteNATRule(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err := h.applyAllNAT(r); err != nil {
		slog.Warn("NAT delete apply failed; rolling back database", "err", err, "id", id)
		message := h.rollbackNATStore("daemon apply failed: "+err.Error(), func() error {
			return h.store.CreateNATRule(*existing)
		})
		writeError(w, http.StatusBadGateway, message)
		return
	}
	slog.Info("nat rule deleted", "id", id)
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// applyAllNAT fetches all NAT rules and pushes them atomically to the daemon.
func (h *NATHandler) applyAllNAT(r *http.Request) error {
	return h.applyAllNATContext(r.Context())
}

// ── Config handler ──────────────────────────────────────────────

type ConfigHandler struct {
	db interface {
		GetConfig(key string, dst any) error
		SetConfig(key string, value any) error
		GetAllConfigs() (map[string]string, error)
		SetConfigs(configs map[string]string) error
	}
}

func NewConfigHandler(db interface {
	GetConfig(key string, dst any) error
	SetConfig(key string, value any) error
	GetAllConfigs() (map[string]string, error)
	SetConfigs(configs map[string]string) error
}) *ConfigHandler {
	return &ConfigHandler{db: db}
}

// GET /api/config
func (h *ConfigHandler) Get(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" {
		all, err := h.db.GetAllConfigs()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, all)
		return
	}
	var val string
	if err := h.db.GetConfig(key, &val); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"key": key, "value": ""})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"key": key, "value": val})
}

// POST /api/config
// Can accept either {"key":"a", "value":"b"} OR a map of configs {"dns_upstream_profile":"quad9", "other":"value"}
func (h *ConfigHandler) Set(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if key, ok := in["key"].(string); ok && in["value"] != nil {
		// Single key-value mode
		if err := h.db.SetConfig(key, fmt.Sprintf("%v", in["value"])); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		// Bulk mode
		configs := make(map[string]string)
		for k, v := range in {
			if str, ok := v.(string); ok {
				configs[k] = str
			} else {
				b, _ := json.Marshal(v)
				configs[k] = string(b)
			}
		}
		if err := h.db.SetConfigs(configs); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ── Metrics handler ───────────────────────────────────────────

type MetricsHandler struct {
	daemon       *ipc.Client
	dnsTelemetry DNSTelemetrySource
}

func NewMetricsHandler(daemon *ipc.Client) *MetricsHandler {
	return &MetricsHandler{daemon: daemon}
}

func (h *MetricsHandler) SetDNSTelemetry(source DNSTelemetrySource) {
	h.dnsTelemetry = source
}

// GET /api/metrics
func (h *MetricsHandler) Get(w http.ResponseWriter, r *http.Request) {
	payload, err := h.daemon.GetMetrics(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to fetch metrics: "+err.Error())
		return
	}
	payload = applyDNSTelemetry(payload, h.dnsTelemetry)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(payload)
}

// Connections handling is implemented in connections.go.

// ── DNS / Unbound handler ──────────────────────────────────────

// BlocklistReader is the minimal interface DNSHandler needs — just the domain count.
type BlocklistReader interface {
	ListEnabledBlocklists() ([]BlocklistEntry, error)
}

type DNSOverrideStore interface {
	ListDNSOverrides(overrideType string) ([]DNSOverride, error)
	AddDNSOverride(o DNSOverride) error
	DeleteDNSOverride(id string) error
}

type DNSOverride struct {
	ID        string    `json:"id"`
	Domain    string    `json:"domain"`
	Type      string    `json:"type"` // "white" or "black"
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

type DNSConfigStore interface {
	GetAllConfigs() (map[string]string, error)
	SetConfigs(configs map[string]string) error
}

type DNSHandler struct {
	daemon       *ipc.Client
	db           BlocklistReader
	store        DNSOverrideStore
	config       DNSConfigStore
	dnsTelemetry DNSTelemetrySource
	operationMu  sync.Mutex
}

func NewDNSHandler(daemon *ipc.Client, db BlocklistReader, store DNSOverrideStore, config DNSConfigStore) *DNSHandler {
	return &DNSHandler{daemon: daemon, db: db, store: store, config: config}
}

func (h *DNSHandler) SetDNSTelemetry(source DNSTelemetrySource) {
	h.dnsTelemetry = source
}

// GET /api/dns/status
// Returns the current systemd status of Unbound: "active", "inactive", "masked", etc.
func (h *DNSHandler) Status(w http.ResponseWriter, r *http.Request) {
	resp, err := h.daemon.Send(r.Context(), "service_status", map[string]string{"name": "unbound"})
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to query unbound status: "+err.Error())
		return
	}
	if !resp.OK {
		writeError(w, http.StatusBadGateway, resp.Error)
		return
	}
	// resp.Payload is { "status": "active"|"inactive"|"masked"|... }
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(resp.Payload)
}

// ControlService is the canonical Manager-side controller for Unbound. The
// DNS page, Settings > Services and restart-all all regenerate the managed
// forward configuration from the persisted settings before starting it.
func (h *DNSHandler) ControlService(ctx context.Context, action string) error {
	h.operationMu.Lock()
	defer h.operationMu.Unlock()
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "start" && action != "stop" && action != "restart" && action != "toggle" {
		return fmt.Errorf("unsupported Unbound action %q", action)
	}
	if action == "toggle" {
		statuses, err := h.daemon.GetManagedServiceStatuses(ctx)
		if err != nil {
			return fmt.Errorf("inspect Unbound runtime: %w", err)
		}
		action = "start"
		for _, status := range statuses {
			if status.ID == "unbound" && status.Status == "active" {
				action = "stop"
				break
			}
		}
	}
	if action == "stop" {
		return h.daemon.StopUnbound(ctx)
	}
	if action == "restart" {
		if err := h.daemon.StopUnbound(ctx); err != nil {
			return fmt.Errorf("stop Unbound before restart: %w", err)
		}
	}
	config, err := h.config.GetAllConfigs()
	if err != nil {
		return fmt.Errorf("load DNS configuration: %w", err)
	}
	if err := h.daemon.StartUnbound(ctx, config); err != nil {
		return err
	}
	return nil
}

// GET /api/dns/stats
// Returns Unbound query stats plus the enabled policy size from the DB.
func (h *DNSHandler) Stats(w http.ResponseWriter, r *http.Request) {
	raw, err := h.daemon.GetDNSStats(r.Context())
	telemetry := dnsobserver.Telemetry{}
	if h.dnsTelemetry != nil {
		telemetry = h.dnsTelemetry.Telemetry()
	}
	if err != nil && !telemetry.Available {
		writeError(w, http.StatusBadGateway, "failed to get dns stats: "+err.Error())
		return
	}

	// Unmarshal daemon stats and augment with the DB blocklist policy size.
	var stats map[string]any
	if err := json.Unmarshal(raw, &stats); err != nil {
		stats = map[string]any{}
	}
	if telemetry.Available {
		stats["available"] = true
		stats["telemetry_source"] = telemetry.Source
		stats["queries_total"] = telemetry.QueriesTotal
		stats["blocked"] = telemetry.BlockedTotal
		stats["allowed"] = telemetry.AllowedTotal
		stats["blocked_rate"] = telemetry.BlockedRate
		stats["allowed_rate"] = telemetry.AllowedRate
		stats["dnstap_running"] = telemetry.Running
		stats["dnstap_streams"] = telemetry.Streams
	}

	// Keep policy size separate from actual RPZ blocking events.
	if h.db != nil {
		lists, listErr := h.db.ListEnabledBlocklists()
		if listErr == nil {
			total := 0
			for _, l := range lists {
				total += l.EntryCount
			}
			stats["policy_domains"] = total
		}
	}
	stats["domains_blocked"] = stats["blocked"]

	writeJSON(w, http.StatusOK, stats)
}

// GET /api/dns/events
// Returns the bounded, newest-first dnstap audit view. This is intentionally
// kept in memory; compact cumulative deltas are persisted by Dashboard history.
func (h *DNSHandler) Events(w http.ResponseWriter, r *http.Request) {
	if h.dnsTelemetry == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"source":    "dnstap-rpz-ra",
			"events":    []dnsobserver.Event{},
		})
		return
	}

	limit := 50
	if parsed, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
		if parsed > 0 && parsed <= 200 {
			limit = parsed
		}
	}
	blockedOnly := r.URL.Query().Get("blocked") == "true"
	telemetry := h.dnsTelemetry.Telemetry()
	events := make([]dnsobserver.Event, 0, min(limit, len(telemetry.Recent)))
	for _, event := range telemetry.Recent {
		if blockedOnly && !event.Blocked {
			continue
		}
		events = append(events, event)
		if len(events) >= limit {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": telemetry.Available,
		"running":   telemetry.Running,
		"streams":   telemetry.Streams,
		"source":    telemetry.Source,
		"events":    events,
	})
}

// GET /api/dns/overrides
func (h *DNSHandler) ListOverrides(w http.ResponseWriter, r *http.Request) {
	overrideType := r.URL.Query().Get("type")
	list, err := h.store.ListDNSOverrides(overrideType)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list overrides: "+err.Error())
		return
	}
	if list == nil {
		list = make([]DNSOverride, 0)
	}
	writeJSON(w, http.StatusOK, list)
}

// GET /api/dns/cache
func (h *DNSHandler) Cache(w http.ResponseWriter, r *http.Request) {
	raw, err := h.daemon.GetDNSCache(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "cache dump failed: "+err.Error())
		return
	}

	type cacheRecord struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	var snapshot struct {
		Records []cacheRecord `json:"records"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		writeError(w, http.StatusBadGateway, "invalid cache response")
		return
	}

	type CacheEntry struct {
		Domain string `json:"domain"`
		Type   string `json:"type"`
	}
	entries := make([]CacheEntry, 0, min(len(snapshot.Records), 100))
	seen := make(map[string]struct{})
	for _, record := range snapshot.Records {
		if record.Name == "" || record.Type == "" {
			continue
		}
		key := record.Type + "|" + record.Name
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, CacheEntry{Domain: record.Name, Type: record.Type})
		if len(entries) >= 100 {
			break
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"cache": entries})
}

// GET /api/dns/config
func (h *DNSHandler) GetConfig(w http.ResponseWriter, r *http.Request) {
	configs, err := h.config.GetAllConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read configs")
		return
	}
	minTTL, _ := strconv.Atoi(configs["cache_min_ttl"])
	if minTTL <= 0 {
		minTTL = 60
	}
	maxTTL, _ := strconv.Atoi(configs["cache_max_ttl"])
	if maxTTL <= 0 {
		maxTTL = 86400
	}
	resp := model.DNSOrchestrationConfig{
		UpstreamProfile:  configs["dns_upstream_profile"],
		UpstreamCustom:   configs["dns_upstream_custom"],
		LocalDomain:      configs["local_domain"],
		DomainForward:    configs["domain_forward"],
		DNSSECEnabled:    configs["dnssec_enabled"] == "true",
		DoTLANEnabled:    configs["dot_lan_enabled"] == "true",
		BlockDNSBypass:   configs["block_dns_bypass"] == "true",
		QNAMEProtections: configs["qname_protections"] != "false",
		PrefetchEnabled:  configs["prefetch_enabled"] != "false",
		ServeExpired:     configs["serve_expired"] == "true",
		CacheMinTTL:      minTTL,
		CacheMaxTTL:      maxTTL,
		HideIdentity:     configs["hide_identity"] != "false",
	}
	if resp.UpstreamProfile == "" {
		resp.UpstreamProfile = "quad9-cf"
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/dns/config
func (h *DNSHandler) SetConfig(w http.ResponseWriter, r *http.Request) {
	h.operationMu.Lock()
	defer h.operationMu.Unlock()
	var in model.DNSOrchestrationConfig
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if in.UpstreamProfile == "" {
		in.UpstreamProfile = "quad9-cf"
	}
	if in.CacheMinTTL <= 0 {
		in.CacheMinTTL = 60
	}
	if in.CacheMaxTTL <= 0 || in.CacheMaxTTL < in.CacheMinTTL {
		in.CacheMaxTTL = 86400
	}

	previous, err := h.config.GetAllConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read current dns config")
		return
	}
	next := make(map[string]string, len(previous)+14)
	for key, value := range previous {
		next[key] = value
	}
	next["dns_upstream_profile"] = in.UpstreamProfile
	next["dns_upstream_custom"] = in.UpstreamCustom
	next["local_domain"] = in.LocalDomain
	next["domain_forward"] = in.DomainForward
	next["dnssec_enabled"] = strconv.FormatBool(in.DNSSECEnabled)
	next["dot_lan_enabled"] = strconv.FormatBool(in.DoTLANEnabled)
	next["block_dns_bypass"] = strconv.FormatBool(in.BlockDNSBypass)
	next["qname_protections"] = strconv.FormatBool(in.QNAMEProtections)
	next["prefetch_enabled"] = strconv.FormatBool(in.PrefetchEnabled)
	next["serve_expired"] = strconv.FormatBool(in.ServeExpired)
	next["cache_min_ttl"] = strconv.Itoa(in.CacheMinTTL)
	next["cache_max_ttl"] = strconv.Itoa(in.CacheMaxTTL)
	next["hide_identity"] = strconv.FormatBool(in.HideIdentity)

	if err := h.daemon.ReloadUnbound(r.Context(), next); err != nil {
		writeError(w, http.StatusBadGateway, "failed to apply DNS configuration: "+err.Error())
		return
	}
	if err := h.config.SetConfigs(map[string]string{
		"dns_upstream_profile": in.UpstreamProfile,
		"dns_upstream_custom":  in.UpstreamCustom,
		"local_domain":         in.LocalDomain,
		"domain_forward":       in.DomainForward,
		"dnssec_enabled":       strconv.FormatBool(in.DNSSECEnabled),
		"dot_lan_enabled":      strconv.FormatBool(in.DoTLANEnabled),
		"block_dns_bypass":     strconv.FormatBool(in.BlockDNSBypass),
		"qname_protections":    strconv.FormatBool(in.QNAMEProtections),
		"prefetch_enabled":     strconv.FormatBool(in.PrefetchEnabled),
		"serve_expired":        strconv.FormatBool(in.ServeExpired),
		"cache_min_ttl":        strconv.Itoa(in.CacheMinTTL),
		"cache_max_ttl":        strconv.Itoa(in.CacheMaxTTL),
		"hide_identity":        strconv.FormatBool(in.HideIdentity),
	}); err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		rollbackErr := h.daemon.ReloadUnbound(rollbackCtx, previous)
		cancel()
		message := "failed to persist DNS config"
		if rollbackErr != nil {
			message += "; runtime rollback also failed: " + rollbackErr.Error()
		}
		writeError(w, http.StatusInternalServerError, message)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// GET /api/dns/upstream
func (h *DNSHandler) GetUpstream(w http.ResponseWriter, r *http.Request) {
	configs, err := h.config.GetAllConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read configs")
		return
	}
	resp := map[string]string{
		"dns_upstream_profile": configs["dns_upstream_profile"],
		"dns_upstream_custom":  configs["dns_upstream_custom"],
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/dns/upstream
func (h *DNSHandler) SetUpstream(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Profile string `json:"dns_upstream_profile"`
		Custom  string `json:"dns_upstream_custom"`
	}
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if in.Profile == "" {
		writeError(w, http.StatusBadRequest, "profile is required")
		return
	}

	previous, err := h.config.GetAllConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read current upstream config")
		return
	}
	next := make(map[string]string, len(previous)+2)
	for key, value := range previous {
		next[key] = value
	}
	next["dns_upstream_profile"] = in.Profile
	next["dns_upstream_custom"] = in.Custom

	// Validate and apply before committing desired state. reload_unbound also
	// validates the generated fragment while the resolver is intentionally off.
	if err := h.daemon.ReloadUnbound(r.Context(), next); err != nil {
		writeError(w, http.StatusBadGateway, "failed to apply upstream config: "+err.Error())
		return
	}
	if err := h.config.SetConfigs(map[string]string{
		"dns_upstream_profile": in.Profile,
		"dns_upstream_custom":  in.Custom,
	}); err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		rollbackErr := h.daemon.ReloadUnbound(rollbackCtx, previous)
		cancel()
		message := "failed to persist upstream config"
		if rollbackErr != nil {
			message += "; runtime rollback also failed: " + rollbackErr.Error()
		}
		writeError(w, http.StatusInternalServerError, message)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *DNSHandler) applyPersistedDNSPolicy(ctx context.Context) error {
	if h.db == nil || h.store == nil || h.daemon == nil {
		return errors.New("DNS policy controller is unavailable")
	}
	lists, err := h.db.ListEnabledBlocklists()
	if err != nil {
		return fmt.Errorf("list enabled blocklists: %w", err)
	}
	overrides, err := h.store.ListDNSOverrides("")
	if err != nil {
		return fmt.Errorf("list DNS overrides: %w", err)
	}
	if _, err := h.daemon.UpdateBlocklists(ctx, BuildBlocklistUpdatePayload(lists, overrides, true)); err != nil {
		return fmt.Errorf("apply aggregate DNS policy: %w", err)
	}
	return nil
}

// POST /api/dns/overrides
func (h *DNSHandler) AddOverride(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain string `json:"domain"`
		Type   string `json:"type"`
	}
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	in.Domain = normalizeDomain(in.Domain)
	if in.Domain == "" || (in.Type != "white" && in.Type != "black") {
		writeError(w, http.StatusBadRequest, "valid domain and type (white/black) required")
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	o := DNSOverride{
		ID:        "ov-" + uuid.NewString()[:8],
		Domain:    in.Domain,
		Type:      in.Type,
		CreatedAt: time.Now().UTC(),
		CreatedBy: claims.Username,
	}
	requestaudit.Enrich(r.Context(), o.ID, map[string]any{"object_id": o.ID, "domain": o.Domain, "type": o.Type})
	if err := h.store.AddDNSOverride(o); err != nil {
		writeError(w, http.StatusConflict, "failed to save override: "+err.Error())
		return
	}
	if err := h.applyPersistedDNSPolicy(r.Context()); err != nil {
		rollbackErr := h.store.DeleteDNSOverride(o.ID)
		message := "DNS override was not applied and has been rolled back: " + err.Error()
		if rollbackErr != nil {
			message += "; database rollback failed: " + rollbackErr.Error()
		}
		writeError(w, http.StatusBadGateway, message)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

// DELETE /api/dns/overrides/{id}
func (h *DNSHandler) DeleteOverride(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	overrides, err := h.store.ListDNSOverrides("")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read DNS overrides")
		return
	}
	var previous *DNSOverride
	for index := range overrides {
		if overrides[index].ID == id {
			copy := overrides[index]
			previous = &copy
			break
		}
	}
	if previous == nil {
		writeError(w, http.StatusNotFound, "override not found")
		return
	}
	requestaudit.Enrich(r.Context(), id, map[string]any{
		"domain": previous.Domain, "type": previous.Type, "object_id": previous.ID,
	})
	if err := h.store.DeleteDNSOverride(id); err != nil {
		writeError(w, http.StatusNotFound, "override not found")
		return
	}
	if err := h.applyPersistedDNSPolicy(r.Context()); err != nil {
		rollbackErr := h.store.AddDNSOverride(*previous)
		message := "DNS override removal was not applied and has been rolled back: " + err.Error()
		if rollbackErr != nil {
			message += "; database rollback failed: " + rollbackErr.Error()
		}
		writeError(w, http.StatusBadGateway, message)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ── Helpers ───────────────────────────────────────────────────

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ── Blocklist handler ─────────────────────────────────────────

// BlocklistStore is the minimal interface for blocklist persistence.
type BlocklistStore interface {
	ListBlocklists() ([]BlocklistEntry, error)
	GetBlocklist(id string) (*BlocklistEntry, error)
	AddBlocklist(bl BlocklistEntry) error
	ToggleBlocklist(id string, enabled bool) error
	DeleteBlocklist(id string) error
	UpdateBlocklistStats(id string, count int) error
	ListEnabledBlocklists() ([]BlocklistEntry, error)
}

// BlocklistEntry mirrors store.Blocklist to avoid circular imports.
type BlocklistEntry struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	URL         string     `json:"url"`
	Category    string     `json:"category"`
	Description string     `json:"description"`
	Format      string     `json:"format"`
	Enabled     bool       `json:"enabled"`
	LastFetched *time.Time `json:"last_fetched,omitempty"`
	EntryCount  int        `json:"entry_count"`
}

// BlocklistIPCEntry and DNSOverrideIPCEntry are the exact privileged IPC
// contract accepted by the Net-Daemon. Database-only metadata must never leak
// across this boundary: the daemon deliberately rejects unknown JSON fields.
type BlocklistIPCEntry struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	URL         string     `json:"url"`
	Category    string     `json:"category"`
	Description string     `json:"description"`
	Format      string     `json:"format"`
	Enabled     bool       `json:"enabled"`
	LastFetched *time.Time `json:"last_fetched,omitempty"`
	EntryCount  int        `json:"entry_count"`
}

type DNSOverrideIPCEntry struct {
	Domain string `json:"domain"`
	Type   string `json:"type"`
}

func BuildBlocklistUpdatePayload(lists []BlocklistEntry, overrides []DNSOverride, cacheOnly bool) ipc.UpdateBlocklistsPayload {
	ipcLists := make([]BlocklistIPCEntry, 0, len(lists))
	for _, list := range lists {
		ipcLists = append(ipcLists, BlocklistIPCEntry{
			ID: list.ID, Name: list.Name, URL: list.URL, Category: list.Category,
			Description: list.Description, Format: list.Format, Enabled: list.Enabled,
			LastFetched: list.LastFetched, EntryCount: list.EntryCount,
		})
	}
	ipcOverrides := make([]DNSOverrideIPCEntry, 0, len(overrides))
	for _, override := range overrides {
		ipcOverrides = append(ipcOverrides, DNSOverrideIPCEntry{
			Domain: override.Domain,
			Type:   override.Type,
		})
	}
	return ipc.UpdateBlocklistsPayload{
		Lists: ipcLists, Overrides: ipcOverrides, CacheOnly: cacheOnly,
	}
}

type BlocklistHandler struct {
	store     BlocklistStore
	daemon    *ipc.Client
	overrides DNSOverrideStore
}

func NewBlocklistHandler(store BlocklistStore, daemon *ipc.Client, overrides DNSOverrideStore) *BlocklistHandler {
	return &BlocklistHandler{store: store, daemon: daemon, overrides: overrides}
}

// GET /api/blocklists
func (h *BlocklistHandler) List(w http.ResponseWriter, r *http.Request) {
	// Optional category filter: ?category=dns or ?category=ip
	category := r.URL.Query().Get("category")

	lists, err := h.store.ListBlocklists()
	if err != nil {
		slog.Error("blocklists list", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to list blocklists")
		return
	}

	if category != "" {
		filtered := make([]BlocklistEntry, 0)
		for _, bl := range lists {
			if bl.Category == category {
				filtered = append(filtered, bl)
			}
		}
		lists = filtered
	}

	// Compute aggregates
	totalEntries := 0
	enabledCount := 0
	for _, bl := range lists {
		totalEntries += bl.EntryCount
		if bl.Enabled {
			enabledCount++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"blocklists":    lists,
		"count":         len(lists),
		"enabled_count": enabledCount,
		"total_entries": totalEntries,
	})
}

// POST /api/blocklists
// Body: {"name":"Custom","url":"https://...","category":"dns","format":"hosts"}
func (h *BlocklistHandler) Create(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Category string `json:"category"`
		Format   string `json:"format"`
	}
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.URL = strings.TrimSpace(in.URL)
	in.Category = strings.ToLower(strings.TrimSpace(in.Category))
	in.Format = strings.ToLower(strings.TrimSpace(in.Format))
	if in.Name == "" || in.URL == "" {
		writeError(w, http.StatusBadRequest, "name and url are required")
		return
	}
	parsedURL, err := url.Parse(in.URL)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Hostname() == "" || parsedURL.User != nil {
		writeError(w, http.StatusBadRequest, "blocklist URL must be an absolute HTTPS URL without credentials")
		return
	}
	if in.Category == "" {
		in.Category = "dns"
	}
	if in.Category != "dns" && in.Category != "ip" {
		writeError(w, http.StatusBadRequest, "category must be dns or ip")
		return
	}
	if in.Format == "" {
		if in.Category == "ip" {
			in.Format = "cidr"
		} else {
			in.Format = "auto"
		}
	}
	validFormats := map[string]bool{
		"ublock": true, "adguard": true, "hosts": true,
		"domains": true, "domains_wildcard": true, "regex": true,
		"unbound": true, "cidr": true, "rpz": true, "auto": true,
	}
	if !validFormats[in.Format] || (in.Category == "ip" && in.Format != "cidr") ||
		(in.Category == "dns" && in.Format == "cidr") {
		writeError(w, http.StatusBadRequest, "invalid format for selected category")
		return
	}

	id := "custom-" + uuid.NewString()[:8]
	bl := BlocklistEntry{
		ID:       id,
		Name:     in.Name,
		URL:      in.URL,
		Category: in.Category,
		Format:   in.Format,
		Enabled:  true,
	}
	requestaudit.Enrich(r.Context(), id, map[string]any{"name": bl.Name, "category": bl.Category, "format": bl.Format})

	if err := h.store.AddBlocklist(bl); err != nil {
		slog.Error("blocklist create", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to add blocklist")
		return
	}

	slog.Info("blocklist added", "id", id, "name", in.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"blocklist": bl})
}

// PUT /api/blocklists/{id}
// Body: {"enabled": true/false}
func (h *BlocklistHandler) Toggle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "blocklist id required")
		return
	}

	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeBody(r, &in); err != nil || in.Enabled == nil {
		writeError(w, http.StatusBadRequest, "enabled field required")
		return
	}

	previous, _ := h.store.GetBlocklist(id)
	if err := h.store.ToggleBlocklist(id, *in.Enabled); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	details := map[string]any{"after": map[string]any{"enabled": *in.Enabled}}
	if previous != nil {
		details["name"] = previous.Name
		details["before"] = map[string]any{"enabled": previous.Enabled}
	}
	requestaudit.Enrich(r.Context(), id, details)

	slog.Info("blocklist toggled", "id", id, "enabled", *in.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": *in.Enabled})
}

// DELETE /api/blocklists/{id}
func (h *BlocklistHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "blocklist id required")
		return
	}

	previous, _ := h.store.GetBlocklist(id)
	if err := h.store.DeleteBlocklist(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	details := map[string]any{"deleted": true}
	if previous != nil {
		details["name"] = previous.Name
		details["before"] = previous
	}
	requestaudit.Enrich(r.Context(), id, details)

	slog.Info("blocklist deleted", "id", id)
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// POST /api/blocklists/update
// Trigger a full download and apply of all enabled blocklists.
func (h *BlocklistHandler) UpdateAll(w http.ResponseWriter, r *http.Request) {
	lists, err := h.store.ListEnabledBlocklists()
	if err != nil {
		slog.Error("blocklist update list", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to list enabled blocklists")
		return
	}

	overrides, err := h.overrides.ListDNSOverrides("")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list DNS overrides")
		return
	}

	cacheOnly := r.URL.Query().Get("cache_only") == "1" || strings.EqualFold(r.URL.Query().Get("cache_only"), "true")
	payload := BuildBlocklistUpdatePayload(lists, overrides, cacheOnly)

	// Send to daemon for download + apply. cache_only is used by local/manual
	// policy changes so a quick DNS block does not depend on external feeds.
	result, err := h.daemon.UpdateBlocklists(r.Context(), payload)
	if err != nil {
		slog.Warn("blocklist aggregate update failed", "err", err, "lists", len(lists))
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	requestaudit.Enrich(r.Context(), "all", map[string]any{
		"lists": len(lists), "overrides": len(overrides), "cache_only": cacheOnly, "results": result.Results,
	})

	// Save stats to database
	for listID, count := range result.Results {
		if err := h.store.UpdateBlocklistStats(listID, count); err != nil {
			slog.Warn("failed to save blocklist stats", "list", listID, "err", err)
		}
	}

	slog.Info("blocklist update triggered", "lists", len(lists))
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "updated",
		"lists":   len(lists),
		"results": result.Results,
		"summary": result,
	})
}

// POST /api/blocklists/{id}/update
// Trigger download of a single blocklist.
func (h *BlocklistHandler) UpdateOne(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "blocklist id required")
		return
	}

	bl, err := h.store.GetBlocklist(id)
	if err != nil || bl == nil {
		writeError(w, http.StatusNotFound, "blocklist not found")
		return
	}

	if !bl.Enabled {
		writeError(w, http.StatusConflict, "enable the blocklist before applying it")
		return
	}

	// The runtime RPZ is one aggregate transaction. Rebuilding it from only
	// this source would erase every other enabled list, so a single-list
	// refresh still fetches and merges the complete enabled set.
	lists, err := h.store.ListEnabledBlocklists()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list enabled blocklists")
		return
	}
	overrides, err := h.overrides.ListDNSOverrides("")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list DNS overrides")
		return
	}

	payload := BuildBlocklistUpdatePayload(lists, overrides, false)

	result, err := h.daemon.UpdateBlocklists(r.Context(), payload)
	if err != nil {
		slog.Warn("single blocklist update failed", "id", id, "err", err, "aggregate_lists", len(lists))
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	requestaudit.Enrich(r.Context(), id, map[string]any{
		"list_name": bl.Name, "aggregate_lists": len(lists), "results": result.Results,
	})

	for listID, count := range result.Results {
		if err := h.store.UpdateBlocklistStats(listID, count); err != nil {
			slog.Warn("failed to save blocklist stats", "list", listID, "err", err)
		}
	}

	slog.Info("single blocklist update triggered", "id", id)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "updated",
		"id":      id,
		"results": result.Results,
		"summary": result,
	})
}
