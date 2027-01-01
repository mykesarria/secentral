// Package auth handles JWT creation, validation and the HTTP middleware
// that protects every Manager API route.
//
// Security properties:
//   - HS256 signed with a secret loaded from env / config (never hardcoded)
//   - Short-lived access tokens (15 min) + longer refresh tokens (7 days)
//   - Browser refresh sessions expire after 15 minutes without user activity
//   - Claims carry user ID, username and role for RBAC
//   - Middleware rejects expired, malformed or wrong-algorithm tokens
package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/secentral/secentral/internal/requestaudit"
)

// ── Config ────────────────────────────────────────────────────

// Config holds signing material injected at startup.
type Config struct {
	// Secret is the HMAC-SHA256 signing key. Must be ≥ 32 bytes.
	// Load from environment: os.Getenv("SECENTRAL_JWT_SECRET")
	Secret []byte

	AccessTTL  time.Duration // default: 15 minutes
	RefreshTTL time.Duration // default: 7 days
	IdleTTL    time.Duration // default: 15 minutes without user activity

	// AccountValidator re-checks the database-backed account state for every
	// authenticated request. This makes suspension, deletion and role changes
	// effective immediately instead of waiting for an access token to expire.
	AccountValidator AccountValidator

	// MutationObserver receives authenticated non-read requests after the
	// handler finishes. It enables a control-plane audit trail without exposing
	// request bodies or coupling the auth package to persistence.
	MutationObserver func(r *http.Request, claims *Claims, status int)
}

const DefaultIdleTTL = 15 * time.Minute

type AccountState struct {
	UserID             string
	Username           string
	Role               Role
	Status             string
	AuthVersion        int
	MustChangePassword bool
}

type AccountValidator func(ctx context.Context, userID string) (AccountState, error)

func (c *Config) defaults() {
	if c.AccessTTL == 0 {
		c.AccessTTL = 15 * time.Minute
	}
	if c.RefreshTTL == 0 {
		c.RefreshTTL = 7 * 24 * time.Hour
	}
	if c.IdleTTL == 0 {
		c.IdleTTL = DefaultIdleTTL
	}
}

// ── Claims ────────────────────────────────────────────────────

// Role defines what a user is allowed to do.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleReadOnly Role = "readonly"
)

// Claims is the JWT payload. Embedded in every access token.
type Claims struct {
	UserID      string `json:"uid"`
	Username    string `json:"usr"`
	Role        Role   `json:"role"`
	AuthVersion int    `json:"ver"`
	TokenType   string `json:"typ"`
	jwt.RegisteredClaims
}

// ── Service ───────────────────────────────────────────────────

// Service creates and validates tokens.
type Service struct {
	cfg Config
}

func NewService(cfg Config) *Service {
	cfg.defaults()
	return &Service{cfg: cfg}
}

func (s *Service) AccessTTL() time.Duration  { return s.cfg.AccessTTL }
func (s *Service) RefreshTTL() time.Duration { return s.cfg.RefreshTTL }
func (s *Service) IdleTTL() time.Duration    { return s.cfg.IdleTTL }

// IssueAccess creates a short-lived access token.
func (s *Service) IssueAccess(userID, username string, role Role, authVersion int) (string, error) {
	token, _, _, err := s.sign(userID, username, role, authVersion, s.cfg.AccessTTL, "access")
	return token, err
}

// IssueRefresh creates a long-lived refresh token. Callers that persist
// refresh state should use IssueRefreshSession so rotation can be single-use.
func (s *Service) IssueRefresh(userID, username string, role Role, authVersion int) (string, error) {
	token, _, _, err := s.IssueRefreshSession(userID, username, role, authVersion)
	return token, err
}

// IssueRefreshSession returns the signed token, its random JTI and expiry.
// Only a hash of the JTI needs to be persisted by the store.
func (s *Service) IssueRefreshSession(userID, username string, role Role, authVersion int) (string, string, time.Time, error) {
	return s.sign(userID, username, role, authVersion, s.cfg.RefreshTTL, "refresh")
}

func (s *Service) sign(userID, username string, role Role, authVersion int, ttl time.Duration, tokenType string) (string, string, time.Time, error) {
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)
	tokenID, err := randomTokenID()
	if err != nil {
		return "", "", time.Time{}, err
	}
	claims := Claims{
		UserID:      userID,
		Username:    username,
		Role:        role,
		AuthVersion: authVersion,
		TokenType:   tokenType,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			Issuer:    "secentral",
			ID:        tokenID,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	raw, err := token.SignedString(s.cfg.Secret)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return raw, tokenID, expiresAt, nil
}

func randomTokenID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(random[:]), nil
}

// ValidateAccess parses an access token and rejects refresh tokens even when
// their signature and expiry are otherwise valid.
func (s *Service) ValidateAccess(raw string) (*Claims, error) {
	return s.validate(raw, "access")
}

// ValidateRefresh parses a refresh token and rejects access tokens.
func (s *Service) ValidateRefresh(raw string) (*Claims, error) {
	return s.validate(raw, "refresh")
}

func (s *Service) validate(raw, expectedType string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(
		raw,
		&Claims{},
		func(t *jwt.Token) (any, error) {
			if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, errors.New("unexpected signing method")
			}
			return s.cfg.Secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer("secentral"),
	)
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token claims")
	}
	tokenType := strings.TrimSpace(claims.TokenType)
	// Compatibility for access tokens minted by older development builds. Old
	// refresh tokens are still rejected by the server-side refresh-session store.
	if tokenType == "" && (claims.ID == "access" || claims.ID == "refresh") {
		tokenType = claims.ID
	}
	if tokenType != expectedType {
		return nil, errors.New("invalid token type")
	}
	if strings.TrimSpace(claims.Subject) == "" || claims.UserID == "" || claims.Subject != claims.UserID ||
		strings.TrimSpace(claims.Username) == "" || strings.TrimSpace(claims.ID) == "" || claims.AuthVersion < 1 || !validRole(claims.Role) {
		return nil, errors.New("incomplete token claims")
	}
	return claims, nil
}

func validRole(role Role) bool {
	return role == RoleAdmin || role == RoleOperator || role == RoleReadOnly
}

func writeAuthError(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// ── Context helpers ───────────────────────────────────────────

type contextKey string

const claimsKey contextKey = "claims"

// ClaimsFromContext retrieves the claims injected by Middleware.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsKey).(*Claims)
	return c, ok
}

// ── HTTP Middleware ───────────────────────────────────────────

// Middleware extracts and validates the Bearer token from Authorization header.
// On success it injects the Claims into the request context.
// On failure it returns 401 and never calls next.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := bearerToken(r)
		if raw == "" {
			writeAuthError(w, http.StatusUnauthorized, `{"error":"missing authorization header"}`)
			return
		}
		claims, err := s.ValidateAccess(raw)
		if err != nil {
			writeAuthError(w, http.StatusUnauthorized, `{"error":"invalid or expired token"}`)
			return
		}
		if s.cfg.AccountValidator != nil {
			state, err := s.cfg.AccountValidator(r.Context(), claims.UserID)
			if err != nil || state.UserID == "" || state.UserID != claims.UserID || state.Status != "active" ||
				state.AuthVersion != claims.AuthVersion || !validRole(state.Role) {
				writeAuthError(w, http.StatusUnauthorized, `{"error":"account is unavailable or session was revoked"}`)
				return
			}
			claims.Username = state.Username
			claims.Role = state.Role
			if state.MustChangePassword && !passwordChangeRouteAllowed(r) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusPreconditionRequired)
				_, _ = w.Write([]byte(`{"error":"password change required","code":"password_change_required"}`))
				return
			}
		}
		ctx := context.WithValue(r.Context(), claimsKey, claims)
		authenticatedRequest := requestaudit.Begin(r.WithContext(ctx))
		w.Header().Set("X-SECENTRAL-Request-ID", requestaudit.RequestID(authenticatedRequest.Context()))
		if s.cfg.MutationObserver == nil || r.Method == http.MethodGet ||
			r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, authenticatedRequest)
			return
		}
		statusWriter := &mutationStatusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(statusWriter, authenticatedRequest)
		s.cfg.MutationObserver(authenticatedRequest, claims, statusWriter.status)
	})
}

type mutationStatusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *mutationStatusWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.status = status
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *mutationStatusWriter) Write(payload []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(payload)
}

// RequireRole wraps a handler and rejects requests from users without
// the required minimum role level.
func RequireRole(minRole Role, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok {
			writeAuthError(w, http.StatusUnauthorized, `{"error":"unauthenticated"}`)
			return
		}
		if !hasRole(claims.Role, minRole) {
			writeAuthError(w, http.StatusForbidden, `{"error":"insufficient permissions"}`)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hasRole returns true if userRole meets or exceeds the minimum required role.
// Role hierarchy: admin > operator > readonly
func hasRole(userRole, minRole Role) bool {
	rank := map[Role]int{
		RoleReadOnly: 1,
		RoleOperator: 2,
		RoleAdmin:    3,
	}
	return rank[userRole] >= rank[minRole]
}

func bearerToken(r *http.Request) string {
	// 1. Primary auth mechanism: HttpOnly Cookie
	if cookie, err := r.Cookie("secentral_session"); err == nil && cookie.Value != "" {
		return cookie.Value
	}

	// 2. Fallback for raw API clients: Authorization header
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}

	return ""
}

// passwordChangeRouteAllowed restricts first-login sessions to the minimum
// endpoints required to inspect the session, change the password and log out.
// All other protected APIs return HTTP 428 until the initial password is replaced.
func passwordChangeRouteAllowed(r *http.Request) bool {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/settings/session":
		return true
	case r.Method == http.MethodPost && r.URL.Path == "/api/settings/session/password":
		return true
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/activity":
		return true
	default:
		return false
	}
}
