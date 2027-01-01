package main

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/api"
	"github.com/secentral/secentral/internal/ipc"
	"github.com/secentral/secentral/internal/store"
)

// FlowLogger keeps a short in-memory set of active flows and persists a final
// enriched record when a conntrack entry disappears. A graceful Manager
// shutdown flushes remaining active entries so a reboot cannot discard flows
// merely because they were still open when systemd stopped the service.
type FlowLogger struct {
	db          *store.DB
	connections *api.ConnectionsHandler
	active      map[string]api.ConnectionView
	mu          sync.Mutex
	lifecycleMu sync.Mutex
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

func NewFlowLogger(_ *ipc.Client, db *store.DB, connections *api.ConnectionsHandler) *FlowLogger {
	return &FlowLogger{
		db:          db,
		connections: connections,
		active:      make(map[string]api.ConnectionView),
	}
}

func (l *FlowLogger) Start(interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	l.lifecycleMu.Lock()
	if l.cancel != nil {
		l.lifecycleMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.lifecycleMu.Unlock()

	l.wg.Add(2)
	go func() {
		defer l.wg.Done()
		initial := time.NewTimer(5 * time.Second)
		defer initial.Stop()
		select {
		case <-ctx.Done():
			return
		case <-initial.C:
			l.poll()
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				l.poll()
			}
		}
	}()

	go func() {
		defer l.wg.Done()
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				l.prune()
			}
		}
	}()
}

func (l *FlowLogger) prune() {
	retentionDays := 90
	var retention string
	if err := l.db.GetConfig("conn_retention_days", &retention); err == nil && retention != "" {
		if days, err := strconv.Atoi(retention); err == nil && days >= 1 && days <= 3650 {
			retentionDays = days
		}
	}
	if err := l.db.DeleteOldConnectionLogs(retentionDays); err != nil {
		slog.Error("flowlogger: failed to prune old connection logs", "err", err)
	}
	if err := l.db.DeleteOldFirewallEvents(retentionDays); err != nil {
		slog.Error("flowlogger: failed to prune old firewall events", "err", err)
	}
	if err := l.db.DeleteOldSettingsAudit(retentionDays); err != nil {
		slog.Error("flowlogger: failed to prune old audit events", "err", err)
	}
	if err := l.db.DeleteOldDashboardMetricSamples(retentionDays); err != nil {
		slog.Error("flowlogger: failed to prune old dashboard metric samples", "err", err)
	}
}

func (l *FlowLogger) poll() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	snapshot, err := l.connections.FetchSnapshot(ctx)
	if err != nil {
		slog.Debug("flowlogger: failed to fetch connections", "err", err)
		return
	}

	current := make(map[string]struct{}, len(snapshot.Connections))
	closed := make([]api.ConnectionView, 0)
	l.mu.Lock()
	for _, connection := range snapshot.Connections {
		key := flowLoggerKey(connection)
		current[key] = struct{}{}
		l.active[key] = connection
	}
	for key, connection := range l.active {
		if _, stillActive := current[key]; stillActive {
			continue
		}
		closed = append(closed, connection)
		delete(l.active, key)
	}
	l.mu.Unlock()

	for _, connection := range closed {
		l.persist(connection)
	}
	for _, event := range snapshot.FirewallEvents.Events {
		if err := l.db.UpsertFirewallEvent(event); err != nil {
			slog.Warn("flowlogger: failed to persist firewall event", "event_id", event.ID, "err", err)
		}
	}
}

func flowLoggerKey(connection api.ConnectionView) string {
	if connection.ID != "" {
		return connection.ID
	}
	return connection.Protocol + "|" + connection.Src + ":" + connection.SrcPort + "|" + connection.Dst + ":" + connection.DstPort
}

func connectionLogFromView(connection api.ConnectionView, recordedAt time.Time) api.ConnectionLog {
	storedName := connection.Domain
	if storedName == "" {
		storedName = connection.RemoteHost
	}
	entry := api.ConnectionLog{
		TS:                   recordedAt.UTC().Format(time.RFC3339),
		FirstSeen:            connection.FirstSeen.UTC().Format(time.RFC3339),
		LastSeen:             connection.LastSeen.UTC().Format(time.RFC3339),
		Mode:                 connection.Mode,
		Direction:            connection.Direction,
		Protocol:             connection.Protocol,
		Src:                  connection.Src,
		SrcPort:              connection.SrcPort,
		Dst:                  connection.Dst,
		DstPort:              connection.DstPort,
		ClientIP:             connection.ClientIP,
		ClientPort:           connection.ClientPort,
		RemoteIP:             connection.RemoteIP,
		RemotePort:           connection.RemotePort,
		ServicePort:          connection.ServicePort,
		DstHost:              storedName,
		Domain:               connection.Domain,
		RemoteHost:           connection.RemoteHost,
		RemoteHostSource:     connection.RemoteHostSource,
		RemoteHostConfidence: connection.RemoteHostConfidence,
		LocalHost:            connection.LocalHost,
		DNSAliases:           append([]string(nil), connection.DNSAliases...),
		DNSQueryType:         connection.DNSQueryType,
		DNSSource:            connection.DNSSource,
		DNSConfidence:        connection.DNSConfidence,
		Service:              connection.Service,
		ProcessPID:           connection.ProcessPID,
		ProcessUID:           connection.ProcessUID,
		ProcessName:          connection.ProcessName,
		ProcessUser:          connection.ProcessUser,
		State:                connection.State,
		TTL:                  connection.TTL,
		BytesUp:              connection.BytesUp,
		BytesDn:              connection.BytesDn,
		NAT:                  connection.NAT,
	}
	if connection.DNSObservedAt != nil {
		entry.DNSObservedAt = connection.DNSObservedAt.UTC().Format(time.RFC3339)
	}
	if connection.RemoteHostObservedAt != nil {
		entry.RemoteHostObservedAt = connection.RemoteHostObservedAt.UTC().Format(time.RFC3339)
	}
	return entry
}

func (l *FlowLogger) persist(connection api.ConnectionView) {
	if err := l.db.InsertConnectionLog(connectionLogFromView(connection, time.Now())); err != nil {
		slog.Warn("flowlogger: failed to persist connection log", "err", err)
	}
}

// StopAndFlush prevents new polls, waits for any in-flight poll to finish, then
// synchronously persists every flow still in memory before the database closes.
func (l *FlowLogger) StopAndFlush() int {
	l.lifecycleMu.Lock()
	cancel := l.cancel
	l.cancel = nil
	l.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	l.wg.Wait()

	l.mu.Lock()
	remaining := make([]api.ConnectionView, 0, len(l.active))
	for key, connection := range l.active {
		remaining = append(remaining, connection)
		delete(l.active, key)
	}
	l.mu.Unlock()

	persisted := 0
	for _, connection := range remaining {
		if err := l.db.InsertConnectionLog(connectionLogFromView(connection, time.Now())); err != nil {
			slog.Warn("flowlogger: failed to flush active connection during shutdown", "err", err)
			continue
		}
		persisted++
	}
	return persisted
}
