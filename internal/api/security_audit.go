package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/requestaudit"
)

// recordSecurityAudit writes successful, operator-requested Security actions
// into the same tamper-evident trail used by Settings. Scanner results remain
// in their dedicated histories; this event records who initiated the action.
func recordSecurityAudit(store SettingsAuditStore, r *http.Request, action, targetType, targetID string, details map[string]any) {
	if store == nil {
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	event := SettingsAuditEvent{
		Timestamp:  time.Now().UTC(),
		RequestID:  requestaudit.RequestID(r.Context()),
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		ClientIP:   requestClientIP(r),
		Outcome:    "success",
		Details:    details,
	}
	if claims != nil {
		event.ActorID = claims.Subject
		event.ActorUsername = claims.Username
	}
	if event.Details == nil {
		event.Details = map[string]any{}
	}
	if err := store.RecordSettingsAudit(event); err != nil {
		slog.Warn("record security audit", "action", action, "err", err)
	}
}
