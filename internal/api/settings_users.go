// Settings user, session and password-management endpoints.
package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
)

func (h *SettingsHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.userStore.ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

// POST /api/settings/users — Create user
func (h *SettingsHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
		Email    string `json:"email"`
	}
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Username = strings.ToLower(strings.TrimSpace(in.Username))
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if err := validateSettingsUsername(in.Username); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := validateSettingsPassword(in.Password); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := validateSettingsEmail(in.Email); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	role := auth.Role(in.Role)
	if role != auth.RoleAdmin && role != auth.RoleOperator && role != auth.RoleReadOnly {
		writeError(w, http.StatusUnprocessableEntity, "invalid role")
		return
	}
	existing, _ := h.userStore.FindByUsername(in.Username)
	if existing != nil {
		writeError(w, http.StatusConflict, "username already exists")
		return
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "password hashing failed")
		return
	}
	id := uuid.NewString()
	if err := h.userStore.CreateSettingsUser(id, in.Username, hash, role, in.Email); err != nil {
		if isUniqueConstraint(err) {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create user")
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	slog.Info("user created", "username", in.Username, "role", role, "by", claims.Username)
	h.recordAudit(r, "user.create", "user", id, map[string]any{"username": in.Username, "role": role, "email": in.Email})
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "username": in.Username})
}

// PUT /api/settings/users/{id}
func (h *SettingsHandler) UpdateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Username string `json:"username"`
		Role     string `json:"role"`
		Email    string `json:"email"`
	}
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Username = strings.ToLower(strings.TrimSpace(in.Username))
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if err := validateSettingsUsername(in.Username); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := validateSettingsEmail(in.Email); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	role := auth.Role(in.Role)
	if role != auth.RoleAdmin && role != auth.RoleOperator && role != auth.RoleReadOnly {
		writeError(w, http.StatusUnprocessableEntity, "invalid role")
		return
	}
	current, err := h.userStore.FindUserByID(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user")
		return
	}
	if current == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	if current.Role == auth.RoleAdmin && role != auth.RoleAdmin && current.Status == "active" {
		remaining, countErr := h.userStore.CountActiveAdmins(id)
		if countErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to validate administrators")
			return
		}
		if remaining == 0 {
			writeError(w, http.StatusConflict, "the last active administrator cannot be demoted")
			return
		}
	}
	reauthenticate := claims != nil && claims.Subject == id && (current.Username != in.Username || current.Role != role)
	if err := h.userStore.UpdateUser(id, in.Username, role, in.Email); err != nil {
		if errors.Is(err, model.ErrLastActiveAdministrator) {
			writeError(w, http.StatusConflict, "the last active administrator cannot be demoted")
			return
		}
		if isUniqueConstraint(err) {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "update failed")
		return
	}
	slog.Info("user updated", "id", id, "username", in.Username, "role", role, "by", claims.Username)
	h.recordAudit(r, "user.update", "user", id, map[string]any{"username": in.Username, "role": role, "email": in.Email})
	writeJSON(w, http.StatusOK, map[string]any{"status": "updated", "reauthenticate": reauthenticate})
}

// PATCH /api/settings/users/{id}/status
func (h *SettingsHandler) ToggleUserStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Status string `json:"status"`
	}
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if in.Status != "active" && in.Status != "suspended" && in.Status != "locked" {
		writeError(w, http.StatusUnprocessableEntity, "invalid status")
		return
	}
	current, err := h.userStore.FindUserByID(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user")
		return
	}
	if current == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	if claims != nil && claims.Subject == id && in.Status != "active" {
		writeError(w, http.StatusConflict, "you cannot suspend or lock your own account")
		return
	}
	if current.Role == auth.RoleAdmin && current.Status == "active" && in.Status != "active" {
		remaining, countErr := h.userStore.CountActiveAdmins(id)
		if countErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to validate administrators")
			return
		}
		if remaining == 0 {
			writeError(w, http.StatusConflict, "the last active administrator cannot be disabled")
			return
		}
	}
	if err := h.userStore.SetUserStatus(id, in.Status); err != nil {
		if errors.Is(err, model.ErrLastActiveAdministrator) {
			writeError(w, http.StatusConflict, "the last active administrator cannot be disabled")
			return
		}
		writeError(w, http.StatusInternalServerError, "status update failed")
		return
	}
	slog.Info("user status updated", "id", id, "status", in.Status, "by", claims.Username)
	h.recordAudit(r, "user.status", "user", id, map[string]any{"status": in.Status})
	writeJSON(w, http.StatusOK, map[string]string{"status": in.Status})
}

// DELETE /api/settings/users/{id}
func (h *SettingsHandler) DeleteUserEndpoint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	claims, _ := auth.ClaimsFromContext(r.Context())
	if claims != nil && claims.Subject == id {
		writeError(w, http.StatusConflict, "you cannot delete your own account")
		return
	}
	current, err := h.userStore.FindUserByID(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user")
		return
	}
	if current == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if current.Role == auth.RoleAdmin && current.Status == "active" {
		remaining, countErr := h.userStore.CountActiveAdmins(id)
		if countErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to validate administrators")
			return
		}
		if remaining == 0 {
			writeError(w, http.StatusConflict, "the last active administrator cannot be deleted")
			return
		}
	}
	if err := h.userStore.DeleteUser(id); err != nil {
		if errors.Is(err, model.ErrLastActiveAdministrator) {
			writeError(w, http.StatusConflict, "the last active administrator cannot be deleted")
			return
		}
		writeError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	slog.Info("user deleted", "id", id, "by", claims.Username)
	h.recordAudit(r, "user.delete", "user", id, map[string]any{"username": current.Username})
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// POST /api/settings/users/{id}/password — Administrator password reset.
func (h *SettingsHandler) ResetUserPassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	claims, _ := auth.ClaimsFromContext(r.Context())
	if claims != nil && claims.Subject == id {
		writeError(w, http.StatusConflict, "use the current-session password change to update your own password")
		return
	}
	var in struct {
		NewPassword string `json:"newPassword"`
	}
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validateSettingsPassword(in.NewPassword); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	user, err := h.userStore.FindUserByID(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user")
		return
	}
	if user == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(in.NewPassword)) == nil {
		writeError(w, http.StatusUnprocessableEntity, "the new password must be different")
		return
	}
	hash, err := auth.HashPassword(in.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "password hashing failed")
		return
	}
	if err := h.userStore.ResetUserPassword(id, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reset password")
		return
	}
	h.recordAudit(r, "user.password.reset", "user", id, map[string]any{"username": user.Username})
	writeJSON(w, http.StatusOK, map[string]any{
		"changed": true, "sessionsRevoked": true, "mustChangePassword": true,
	})
}

// ── GET /api/settings/session — Current session info ──────────

func (h *SettingsHandler) Session(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "no session")
		return
	}
	user, err := h.userStore.FindUserByID(claims.Subject)
	if err != nil || user == nil || user.Status != "active" {
		writeError(w, http.StatusUnauthorized, "account is not active")
		return
	}
	expiresIn := time.Until(claims.ExpiresAt.Time)
	writeJSON(w, http.StatusOK, map[string]any{
		"userId":             user.ID,
		"username":           claims.Username,
		"role":               claims.Role,
		"ip":                 requestClientIP(r),
		"browser":            r.UserAgent(),
		"expiresIn":          fmt.Sprintf("%.0f min", expiresIn.Minutes()),
		"idleTimeout":        fmt.Sprintf("%.0f min sem atividade", auth.DefaultIdleTTL.Minutes()),
		"idleTimeoutSeconds": int(auth.DefaultIdleTTL.Seconds()),
		"loginTime":          claims.IssuedAt.Time.Format("15:04"),
		"mustChangePassword": user.MustChangePassword,
	})
}

// POST /api/settings/session/password — Change the current user's password.
func (h *SettingsHandler) ChangeCurrentPassword(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "no session")
		return
	}
	var in struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validateSettingsPassword(in.NewPassword); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if in.CurrentPassword == in.NewPassword {
		writeError(w, http.StatusUnprocessableEntity, "the new password must be different")
		return
	}
	user, err := h.userStore.FindUserByID(claims.Subject)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load account")
		return
	}
	if user == nil || user.Status != "active" {
		writeError(w, http.StatusUnauthorized, "account is not active")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(in.CurrentPassword)); err != nil {
		writeError(w, http.StatusUnauthorized, "current password is invalid")
		return
	}
	hash, err := auth.HashPassword(in.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "password hashing failed")
		return
	}
	if err := h.userStore.UpdateUserPassword(user.ID, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update password")
		return
	}
	slog.Info("current user password changed", "user", user.Username, "ip", requestClientIP(r))
	h.recordAudit(r, "session.password.change", "user", user.ID, map[string]any{"username": user.Username})
	clearAuthCookies(w, r)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "changed",
		"reauthenticate": true,
	})
}

// ── GET /api/settings/kernel — Real kernel params ─────────────
