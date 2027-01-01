package api

import (
	"sync"
	"time"
)

type recordingSecurityAuditStore struct {
	mu     sync.Mutex
	events []SettingsAuditEvent
}

func (s *recordingSecurityAuditStore) RecordSettingsAudit(event SettingsAuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
	return nil
}

func (s *recordingSecurityAuditStore) ListSettingsAudit(time.Time, int) ([]SettingsAuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SettingsAuditEvent(nil), s.events...), nil
}

func (s *recordingSecurityAuditStore) VerifySettingsAudit() (SettingsAuditIntegrity, error) {
	return SettingsAuditIntegrity{Verified: true}, nil
}

func (s *recordingSecurityAuditStore) snapshot() []SettingsAuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SettingsAuditEvent(nil), s.events...)
}
