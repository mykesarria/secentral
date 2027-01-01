// Package api - WebSocket hub for real-time metrics push.
//
// Architecture:
//
//	Browser ←─── WebSocket ──── Manager API ←─── UDS ──── Net-Daemon
//
// The Manager polls the Net-Daemon every 2s while a dashboard is connected and
// broadcasts to all connected clients. With no client, it takes one compact
// history sample every 30s. This is a server-push model — the browser never
// needs to poll the API for live metrics.
//
// The Manager also exposes a WebSocket endpoint for live log streaming
// from the daemon's slog output.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/secentral/secentral/internal/ipc"
)

const (
	dashboardMetricDefaultRetentionDays = 90
	// Counter totals are only meaningful as deltas while samples are
	// continuous. A longer interruption must be represented as a gap instead
	// of assigning the entire unobserved period to the next chart bucket.
	dashboardCounterContinuityLimit = 75 * time.Second
)

// ── Hub ───────────────────────────────────────────────────────

// Hub maintains the set of active WebSocket clients and broadcasts metrics.
// Pattern: one goroutine writes to all clients; clients register/unregister
// via channels. No mutex on the client map — the run loop is the single writer.
type Hub struct {
	// Inbound channel for metric payloads from the poller
	broadcast chan []byte

	// Client lifecycle
	register   chan *wsClient
	unregister chan *wsClient

	clients      map[*wsClient]bool
	daemon       *ipc.Client
	history      DashboardHistoryWriter
	dnsTelemetry DNSTelemetrySource

	clientCount            atomic.Int64
	lastHistoryWrite       time.Time
	lastHistoryPrune       time.Time
	dnsBaseline            bool
	lastDNSBlocked         uint64
	lastDNSAllowed         uint64
	lastDNSSampleAt        time.Time
	trafficBaseline        bool
	lastRXBytes            uint64
	lastTXBytes            uint64
	lastTrafficSampleAt    time.Time
	lanTrafficBaseline     bool
	lastLANRXBytes         uint64
	lastLANTXBytes         uint64
	lastLANTrafficSampleAt time.Time

	// Peak accumulators — updated on every 2-second poll, reset after each
	// 30-second history write. Capture the true maximum rate seen within the
	// window regardless of which instant the snapshot happens to fall on.
	peakRX          float64
	peakTX          float64
	peakLANRX       float64
	peakLANTX       float64
	peakDiskRead    float64
	peakDiskWrite   float64
}

func (h *Hub) SetDNSTelemetry(source DNSTelemetrySource) {
	h.dnsTelemetry = source
}

func NewHub(
	daemon *ipc.Client,
	history DashboardHistoryWriter,
) *Hub {
	return &Hub{
		broadcast:  make(chan []byte, 8),
		register:   make(chan *wsClient, 4),
		unregister: make(chan *wsClient, 4),
		clients:    make(map[*wsClient]bool),
		daemon:     daemon,
		history:    history,
	}
}

// Run is the Hub's main goroutine. Start it with go hub.Run(ctx).
func (h *Hub) Run(ctx context.Context) {
	// Metrics poller — 2s with clients, 30s for history with no clients.
	go h.pollMetrics(ctx)

	for {
		select {
		case <-ctx.Done():
			for c := range h.clients {
				close(c.send)
			}
			return

		case c := <-h.register:
			h.clients[c] = true
			h.clientCount.Store(int64(len(h.clients)))
			slog.Debug("ws client connected", "total", len(h.clients))

		case c := <-h.unregister:
			if _, ok := h.clients[c]; ok {
				delete(h.clients, c)
				close(c.send)
				h.clientCount.Store(int64(len(h.clients)))
			}

		case msg := <-h.broadcast:
			for c := range h.clients {
				select {
				case c.send <- msg:
				default:
					// Slow client — drop and disconnect
					delete(h.clients, c)
					close(c.send)
					h.clientCount.Store(int64(len(h.clients)))
				}
			}
		}
	}
}

// pollMetrics calls the daemon on a ticker and broadcasts to all WS clients.
func (h *Hub) pollMetrics(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			hasClients := h.clientCount.Load() > 0
			shouldPersist := h.history != nil &&
				(h.lastHistoryWrite.IsZero() ||
					now.Sub(h.lastHistoryWrite) >=
						dashboardMetricSampleInterval)
			if !hasClients && !shouldPersist {
				continue
			}
			payload, err := h.daemon.GetMetrics(ctx)
			if err != nil {
				slog.Warn("ws metrics poll", "err", err)
				continue
			}
			payload = applyDNSTelemetry(payload, h.dnsTelemetry)
			// Update peak accumulators on every tick so we never miss a spike
			// between 30-second history writes, regardless of whether there are
			// connected browser clients.
			h.updatePeaks(payload)
			if shouldPersist {
				h.persistMetrics(payload, now)
			}
			if !hasClients {
				continue
			}
			// Wrap in a typed envelope so the browser can route by type
			msg, _ := json.Marshal(map[string]any{
				"type":    "metrics",
				"payload": json.RawMessage(payload),
				"ts":      time.Now().UnixMilli(),
			})
			select {
			case h.broadcast <- msg:
			default:
				slog.Warn("ws broadcast channel full — dropping metrics frame")
			}
		}
	}
}

// updatePeaks decodes the raw payload and bumps the per-field peak accumulators.
// Called on every 2-second poll tick.
func (h *Hub) updatePeaks(payload json.RawMessage) {
	s, err := DecodeDashboardMetricSample(payload)
	if err != nil {
		return
	}
	if s.RXMbps > h.peakRX {
		h.peakRX = s.RXMbps
	}
	if s.TXMbps > h.peakTX {
		h.peakTX = s.TXMbps
	}
	if s.LANRXMbps > h.peakLANRX {
		h.peakLANRX = s.LANRXMbps
	}
	if s.LANTXMbps > h.peakLANTX {
		h.peakLANTX = s.LANTXMbps
	}
	if s.DiskReadMbps > h.peakDiskRead {
		h.peakDiskRead = s.DiskReadMbps
	}
	if s.DiskWriteMbps > h.peakDiskWrite {
		h.peakDiskWrite = s.DiskWriteMbps
	}
}

func (h *Hub) persistMetrics(
	payload json.RawMessage,
	now time.Time,
) {
	h.lastHistoryWrite = now
	sample, err := DecodeDashboardMetricSample(payload)
	if err != nil {
		slog.Warn("dashboard history decode", "err", err)
		return
	}
	if sample.DNSAvailable {
		if h.dnsBaseline &&
			counterSamplesAreContinuous(h.lastDNSSampleAt, now) &&
			sample.DNSBlockedTotal >= h.lastDNSBlocked &&
			sample.DNSAllowedTotal >= h.lastDNSAllowed {
			sample.DNSBlocked =
				sample.DNSBlockedTotal - h.lastDNSBlocked
			sample.DNSAllowed =
				sample.DNSAllowedTotal - h.lastDNSAllowed
		}
		h.lastDNSBlocked = sample.DNSBlockedTotal
		h.lastDNSAllowed = sample.DNSAllowedTotal
		h.lastDNSSampleAt = now
		h.dnsBaseline = true
	} else {
		h.dnsBaseline = false
		h.lastDNSSampleAt = time.Time{}
	}
	if h.trafficBaseline &&
		counterSamplesAreContinuous(h.lastTrafficSampleAt, now) &&
		sample.RXBytesTotal >= h.lastRXBytes &&
		sample.TXBytesTotal >= h.lastTXBytes {
		sample.TrafficAvailable = true
		sample.RXBytes = sample.RXBytesTotal - h.lastRXBytes
		sample.TXBytes = sample.TXBytesTotal - h.lastTXBytes
	}
	h.lastRXBytes = sample.RXBytesTotal
	h.lastTXBytes = sample.TXBytesTotal
	h.lastTrafficSampleAt = now
	h.trafficBaseline = true
	if sample.LANTrafficObserved {
		if h.lanTrafficBaseline &&
			counterSamplesAreContinuous(h.lastLANTrafficSampleAt, now) &&
			sample.LANRXBytesTotal >= h.lastLANRXBytes &&
			sample.LANTXBytesTotal >= h.lastLANTXBytes {
			sample.LANTrafficAvailable = true
			sample.LANRXBytes = sample.LANRXBytesTotal - h.lastLANRXBytes
			sample.LANTXBytes = sample.LANTXBytesTotal - h.lastLANTXBytes
		}
		h.lastLANRXBytes = sample.LANRXBytesTotal
		h.lastLANTXBytes = sample.LANTXBytesTotal
		h.lastLANTrafficSampleAt = now
		h.lanTrafficBaseline = true
	} else {
		// Host mode and older metrics have no configured LAN measurement. Do
		// not carry a gateway baseline into the next mode transition.
		h.lanTrafficBaseline = false
		h.lastLANRXBytes = 0
		h.lastLANTXBytes = 0
		h.lastLANTrafficSampleAt = time.Time{}
	}

	// Stamp the accumulated peak values onto the sample before persisting.
	// These reflect the highest instantaneous rate seen in any 2-second poll
	// during the past 30-second window — not just the snapshot instant.
	sample.RXMbpsPeak = h.peakRX
	sample.TXMbpsPeak = h.peakTX
	sample.LANRXMbpsPeak = h.peakLANRX
	sample.LANTXMbpsPeak = h.peakLANTX
	sample.DiskReadMbpsPeak = h.peakDiskRead
	sample.DiskWriteMbpsPeak = h.peakDiskWrite

	if err := h.history.InsertDashboardMetricSample(sample); err != nil {
		slog.Warn("dashboard history insert", "err", err)
	}
	// Reset peak accumulators for the next 30-second window.
	h.peakRX = 0
	h.peakTX = 0
	h.peakLANRX = 0
	h.peakLANTX = 0
	h.peakDiskRead = 0
	h.peakDiskWrite = 0
	if h.lastHistoryPrune.IsZero() ||
		now.Sub(h.lastHistoryPrune) >= time.Hour {
		h.lastHistoryPrune = now
		if err := h.history.DeleteOldDashboardMetricSamples(h.dashboardMetricRetentionDays()); err != nil {
			slog.Warn("dashboard history prune", "err", err)
		}
	}
}

type dashboardHistoryRetentionReader interface {
	GetConfig(key string, dst any) error
}

func (h *Hub) dashboardMetricRetentionDays() int {
	reader, ok := h.history.(dashboardHistoryRetentionReader)
	if !ok {
		return dashboardMetricDefaultRetentionDays
	}
	var raw string
	if err := reader.GetConfig(configRetentionDays, &raw); err != nil {
		return dashboardMetricDefaultRetentionDays
	}
	days, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || days < 1 || days > 3650 {
		return dashboardMetricDefaultRetentionDays
	}
	return days
}

func counterSamplesAreContinuous(previous, current time.Time) bool {
	return !previous.IsZero() &&
		!current.Before(previous) &&
		current.Sub(previous) <= dashboardCounterContinuityLimit
}

// ── WebSocket client ──────────────────────────────────────────

// wsClient represents one browser WebSocket connection.
// We use a simple framing approach: each message is a JSON object.
// In production, swap the manual framing for gorilla/websocket or nhooyr.io/websocket.
type wsClient struct {
	hub  *Hub
	conn http.ResponseWriter // upgraded connection
	send chan []byte
}

// ServeWebSocket upgrades an HTTP connection to WebSocket and handles it.
// Route: GET /api/ws/metrics
//
// NOTE: This implementation uses Server-Sent Events (SSE) instead of true
// WebSocket for simplicity — SSE is sufficient for server→client push
// and needs no external library. Swap for WebSocket if bidirectional
// control messages are needed.
//
// SSE wire format:
//
//	data: {"type":"metrics","payload":{...}}\n\n
func (h *Hub) ServeSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "SSE not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable nginx buffering

	// Register a virtual client backed by a channel
	msgCh := make(chan []byte, 8)
	client := &wsClient{hub: h, send: msgCh}
	h.register <- client
	defer func() { h.unregister <- client }()

	// Send a heartbeat comment every 15s to keep the connection alive
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			fmt.Fprintf(w, ": heartbeat\n\n")
			flusher.Flush()
		case msg, ok := <-msgCh:
			if !ok {
				return
			}
			fmt.Fprintf(w, "data: %s\n\n", msg)
			flusher.Flush()
		}
	}
}

// ── HTTP registration ─────────────────────────────────────────

// RegisterRoutes adds the SSE endpoint to an existing mux.
// Called from cmd/manager/main.go during server setup.
//
// Routes added:
//
//	GET /api/ws/metrics  — Server-Sent Events stream of live metrics
func RegisterSSERoute(mux *http.ServeMux, hub *Hub, authSvc interface {
	Middleware(http.Handler) http.Handler
}) {
	mux.Handle("GET /api/ws/metrics",
		authSvc.Middleware(http.HandlerFunc(hub.ServeSSE)))
}
