package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/secentral/secentral/internal/model"
)

var managedJournalUnits = map[string]string{
	"manager":   "secentral-manager.service",
	"netdaemon": "secentral-netdaemon.service",
	"nftables":  "nftables.service",
	"unbound":   "unbound.service",
	"suricata":  "suricata.service",
	"tetragon":  "tetragon.service",
	"dhcp":      "secentral-dhcp.service",
}

type journalJSONRecord struct {
	Cursor            string `json:"__CURSOR"`
	RealtimeTimestamp string `json:"__REALTIME_TIMESTAMP"`
	Unit              string `json:"_SYSTEMD_UNIT"`
	Identifier        string `json:"SYSLOG_IDENTIFIER"`
	PID               string `json:"_PID"`
	Priority          string `json:"PRIORITY"`
	Message           any    `json:"MESSAGE"`
}

func readManagedJournal(ctx context.Context, request model.AuditJournalRequest) ([]model.AuditJournalEntry, error) {
	limit := request.Limit
	if limit < 1 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	sinceMinutes := request.SinceMinutes
	if sinceMinutes < 1 {
		sinceMinutes = 60
	}
	if sinceMinutes > 10_080 {
		sinceMinutes = 10_080
	}

	serviceIDs := request.ServiceIDs
	if len(serviceIDs) == 0 {
		serviceIDs = []string{"manager", "netdaemon", "nftables", "unbound", "suricata", "tetragon", "dhcp"}
	}
	args := []string{
		"--output=json", "--no-pager", "--utc", "--reverse",
		"--since", fmt.Sprintf("%d minutes ago", sinceMinutes),
		"--lines", strconv.Itoa(limit),
	}
	seen := make(map[string]bool, len(serviceIDs))
	for _, serviceID := range serviceIDs {
		serviceID = strings.ToLower(strings.TrimSpace(serviceID))
		unit, ok := managedJournalUnits[serviceID]
		if !ok {
			return nil, fmt.Errorf("unknown managed service %q", serviceID)
		}
		if seen[serviceID] {
			continue
		}
		seen[serviceID] = true
		args = append(args, "--unit", unit)
	}

	output, err := exec.CommandContext(ctx, "journalctl", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("journalctl: %w", err)
	}
	return parseManagedJournal(output, limit)
}

func parseManagedJournal(output []byte, limit int) ([]model.AuditJournalEntry, error) {
	entries := make([]model.AuditJournalEntry, 0, limit)
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		var record journalJSONRecord
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			continue
		}
		message := normalizeJournalMessage(record.Message)
		if message == "" {
			continue
		}
		priority, _ := strconv.Atoi(record.Priority)
		pid, _ := strconv.Atoi(record.PID)
		timestamp := journalTimestamp(record.RealtimeTimestamp)
		service := journalServiceID(record.Unit, record.Identifier)
		id := strings.TrimSpace(record.Cursor)
		if id == "" {
			digest := sha256.Sum256([]byte(timestamp + "\x00" + record.Unit + "\x00" + record.PID + "\x00" + message))
			id = hex.EncodeToString(digest[:8])
		}
		entries = append(entries, model.AuditJournalEntry{
			ID: id, Timestamp: timestamp, Service: service, Unit: record.Unit,
			Level: journalLevel(priority), Priority: priority, PID: pid, Message: message,
		})
		if len(entries) >= limit {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan journal output: %w", err)
	}
	return entries, nil
}

func normalizeJournalMessage(value any) string {
	var message string
	switch typed := value.(type) {
	case string:
		message = typed
	case []any:
		parts := make([]string, 0, len(typed))
		for _, part := range typed {
			if text, ok := part.(string); ok {
				parts = append(parts, text)
			}
		}
		message = strings.Join(parts, " ")
	default:
		return ""
	}
	message = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, message)
	message = strings.TrimSpace(message)
	if len(message) > 2000 {
		message = message[:2000] + "…"
	}
	return message
}

func journalTimestamp(microseconds string) string {
	value, err := strconv.ParseInt(strings.TrimSpace(microseconds), 10, 64)
	if err != nil || value <= 0 {
		return time.Now().UTC().Format(time.RFC3339Nano)
	}
	return time.UnixMicro(value).UTC().Format(time.RFC3339Nano)
}

func journalLevel(priority int) string {
	switch {
	case priority <= 3:
		return "error"
	case priority == 4:
		return "warning"
	case priority >= 7:
		return "debug"
	default:
		return "info"
	}
}

func journalServiceID(unit, identifier string) string {
	for serviceID, managedUnit := range managedJournalUnits {
		if unit == managedUnit {
			return serviceID
		}
	}
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	for serviceID, managedUnit := range managedJournalUnits {
		if identifier == strings.TrimSuffix(managedUnit, ".service") {
			return serviceID
		}
	}
	return "system"
}
