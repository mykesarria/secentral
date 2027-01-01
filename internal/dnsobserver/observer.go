package dnsobserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Config controls the local dnstap socket receiver.
type Config struct {
	SocketPath string
	SocketGID  int
	SocketMode os.FileMode
	MaxStreams int
}

// Observer receives Unbound dnstap frames and updates an in-memory index.
type Observer struct {
	config Config
	index  *Index

	mu       sync.RWMutex
	listener net.Listener
	running  bool
	streams  int
	lastErr  error
}

func New(config Config, index *Index) *Observer {
	if config.SocketPath == "" {
		config.SocketPath = "/run/secentral-dnstap/dnstap.sock"
	}
	if config.SocketMode == 0 {
		config.SocketMode = 0660
	}
	if config.MaxStreams <= 0 {
		config.MaxStreams = 8
	}
	if index == nil {
		index = NewIndex()
	}
	return &Observer{config: config, index: index}
}

func (o *Observer) Index() *Index {
	return o.index
}

func (o *Observer) startError(err error) error {
	o.setError(err)
	return err
}

func resolveDefaultDnstapGID() int {
	if g, err := user.LookupGroup("secentral-dnstap"); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			return gid
		}
	}
	if g, err := user.LookupGroup("unbound"); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			return gid
		}
	}
	return -1
}

// Start creates the Unix socket and accepts the Frame Streams connection from Unbound.
func (o *Observer) Start(ctx context.Context) error {
	directory := filepath.Dir(o.config.SocketPath)
	if err := os.MkdirAll(directory, 0750); err != nil {
		return o.startError(fmt.Errorf("create dnstap runtime directory: %w", err))
	}
	gid := o.config.SocketGID
	if gid < 0 {
		gid = resolveDefaultDnstapGID()
	}
	if gid >= 0 {
		if err := os.Chown(directory, -1, gid); err != nil {
			slog.Debug("could not chown dnstap directory to group", "gid", gid, "err", err)
		}
	}
	if err := os.Chmod(directory, 0750); err != nil {
		return o.startError(fmt.Errorf("chmod dnstap runtime directory: %w", err))
	}
	if err := os.Remove(o.config.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return o.startError(fmt.Errorf("remove stale dnstap socket: %w", err))
	}
	listener, err := net.Listen("unix", o.config.SocketPath)
	if err != nil {
		return o.startError(fmt.Errorf("listen dnstap socket: %w", err))
	}
	if err := os.Chmod(o.config.SocketPath, o.config.SocketMode); err != nil {
		listener.Close()
		return o.startError(fmt.Errorf("chmod dnstap socket: %w", err))
	}
	if gid >= 0 {
		if err := os.Chown(o.config.SocketPath, -1, gid); err != nil {
			slog.Debug("could not chown dnstap socket to group", "gid", gid, "err", err)
		}
	}

	o.mu.Lock()
	o.listener = listener
	o.running = true
	o.lastErr = nil
	o.mu.Unlock()

	go func() {
		<-ctx.Done()
		listener.Close()
		_ = os.Remove(o.config.SocketPath)
	}()
	go o.cleanupLoop(ctx)
	go o.acceptLoop(ctx, listener)
	return nil
}

func (o *Observer) acceptLoop(ctx context.Context, listener net.Listener) {
	defer func() {
		o.mu.Lock()
		o.running = false
		o.mu.Unlock()
	}()

	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			o.setError(err)
			time.Sleep(250 * time.Millisecond)
			continue
		}
		o.mu.Lock()
		if o.streams >= o.config.MaxStreams {
			o.mu.Unlock()
			connection.Close()
			o.setError(fmt.Errorf("dnstap stream limit reached (%d)", o.config.MaxStreams))
			continue
		}
		o.streams++
		o.mu.Unlock()
		go func() {
			defer func() {
				o.mu.Lock()
				o.streams--
				o.mu.Unlock()
			}()
			o.clearError()
			if err := serveFrameStream(connection, o.handleFrame); err != nil && ctx.Err() == nil {
				if isExpectedStreamClose(err) {
					slog.Debug("dnstap stream reloading", "err", err)
					return
				}
				o.setError(err)
				slog.Warn("dnstap stream closed", "err", err)
			}
		}()
	}
}

func (o *Observer) handleFrame(frame []byte) {
	observation, accepted, err := parseDnstapFrame(frame)
	if err != nil {
		o.setError(err)
		slog.Debug("discarding invalid dnstap frame", "err", err)
		return
	}
	if accepted {
		o.index.Add(observation)
	}
}

func (o *Observer) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			o.index.Cleanup(now)
		}
	}
}

func (o *Observer) setError(err error) {
	o.mu.Lock()
	o.lastErr = err
	o.mu.Unlock()
}

func (o *Observer) clearError() {
	o.mu.Lock()
	o.lastErr = nil
	o.mu.Unlock()
}

func isExpectedStreamClose(err error) bool {
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

// Status reports whether the receiver socket is active.
type Status struct {
	Running bool
	Streams int
	LastErr string
	Stats   Stats
}

func (o *Observer) Status() Status {
	o.mu.RLock()
	status := Status{Running: o.running, Streams: o.streams}
	if o.lastErr != nil {
		status.LastErr = o.lastErr.Error()
	}
	o.mu.RUnlock()
	status.Stats = o.index.Stats()
	return status
}

// Telemetry combines the event counters with receiver health. Counters are
// authoritative only while Unbound has an active Frame Streams connection.
func (o *Observer) Telemetry() Telemetry {
	if o == nil {
		return Telemetry{Source: "dnstap-rpz-ra"}
	}
	status := o.Status()
	telemetry := o.index.Telemetry(time.Now().UTC())
	telemetry.Running = status.Running
	telemetry.Streams = status.Streams
	telemetry.Available = status.Running && status.Streams > 0
	return telemetry
}
