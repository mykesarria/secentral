package api

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/model"
)

const (
	hostIdentityRefreshInterval = 15 * time.Second
	hostIdentityRefreshTimeout  = 5 * time.Second
	storedDeviceIdentityMaxAge  = 24 * time.Hour
)

// hostIdentity describes the best known name for a network endpoint. It is
// deliberately separate from dnsResolution: a device hostname identifies the
// peer, while a DNS name identifies the destination requested by an
// application. Treating both as the same field caused PTR aliases such as
// _gateway to appear as if they were real hostnames.
type hostIdentity struct {
	Name       string
	Source     string
	Confidence string
	ObservedAt time.Time
	ExpiresAt  time.Time
}

type hostIdentityCache struct {
	mu          sync.RWMutex
	entries     map[string]hostIdentity
	lastAttempt time.Time
	lastRefresh time.Time
	inFlight    bool
}

type connectionIdentityStore interface {
	ListNetworkDevices() ([]model.NetworkDevice, error)
	LoadDHCPConfig() (model.DHCPConfig, error)
}

func normalizeHostIdentity(value hostIdentity) hostIdentity {
	value.Name = strings.TrimSpace(value.Name)
	value.Source = strings.ToLower(strings.TrimSpace(value.Source))
	value.Confidence = strings.ToLower(strings.TrimSpace(value.Confidence))
	if !displayableRemoteHostName(value.Name) {
		return hostIdentity{}
	}
	if value.Source != "manual" {
		value.Name = normalizeDomain(value.Name)
	}
	if value.Confidence == "" {
		value.Confidence = defaultHostIdentityConfidence(value.Source)
	}
	return value
}

func displayableRemoteHostName(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len([]rune(value)) > 253 {
		return false
	}
	normalized := normalizeDomain(value)
	if normalized == "" || strings.HasPrefix(normalized, "_") || net.ParseIP(normalized) != nil {
		return false
	}
	return normalized != "localhost" && normalized != "localhost.localdomain" &&
		!strings.HasSuffix(normalized, ".localhost")
}

func defaultHostIdentityConfidence(source string) string {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "manual", "dhcp", "dhcp-reservation", "reservation":
		return "high"
	case "network-device", "mdns", "llmnr", "netbios", "hosts":
		return "medium"
	case "ptr":
		return "low"
	default:
		return "low"
	}
}

func hostIdentityRank(value hostIdentity) int {
	value = normalizeHostIdentity(value)
	if value.Name == "" {
		return 0
	}
	sourceRank := map[string]int{
		"manual":           60,
		"dhcp-reservation": 55,
		"reservation":      55,
		"dhcp":             50,
		"hosts":            45,
		"mdns":             40,
		"llmnr":            40,
		"netbios":          40,
		"network-device":   35,
		"ptr":              10,
	}[value.Source]
	return sourceRank + dnsConfidenceRank(value.Confidence)
}

// preferHostIdentity preserves a stronger endpoint identity. This prevents a
// late PTR result from replacing a manually assigned name or a DHCP hostname.
func preferHostIdentity(current, candidate hostIdentity) hostIdentity {
	current = normalizeHostIdentity(current)
	candidate = normalizeHostIdentity(candidate)
	if candidate.Name == "" {
		return current
	}
	if current.Name == "" {
		return candidate
	}
	currentRank := hostIdentityRank(current)
	candidateRank := hostIdentityRank(candidate)
	if candidateRank > currentRank {
		return candidate
	}
	if candidateRank < currentRank {
		return current
	}
	if candidate.ObservedAt.After(current.ObservedAt) {
		return candidate
	}
	return current
}

func identityFromDevice(device model.NetworkDevice, now time.Time) hostIdentity {
	if name := strings.TrimSpace(device.CustomName); displayableRemoteHostName(name) {
		return hostIdentity{
			Name:       name,
			Source:     "manual",
			Confidence: "high",
			ObservedAt: newestTime(device.LastSeen, now),
		}
	}
	if !displayableRemoteHostName(device.Hostname) {
		return hostIdentity{}
	}
	source := strings.ToLower(strings.TrimSpace(device.Source))
	switch source {
	case "reservation":
		source = "dhcp-reservation"
	case "dhcp", "manual", "hosts", "mdns", "llmnr", "netbios":
	default:
		source = "network-device"
	}
	return hostIdentity{
		Name:       device.Hostname,
		Source:     source,
		Confidence: firstNonEmpty(device.Confidence, defaultHostIdentityConfidence(source)),
		ObservedAt: newestTime(device.LastSeen, now),
	}
}

func identityFromReservation(reservation model.DHCPReservation, now time.Time) hostIdentity {
	if !displayableRemoteHostName(reservation.Hostname) {
		return hostIdentity{}
	}
	return hostIdentity{
		Name:       reservation.Hostname,
		Source:     "dhcp-reservation",
		Confidence: "high",
		ObservedAt: now,
	}
}

func identityFromLease(lease model.DHCPLease, now time.Time) hostIdentity {
	if !displayableRemoteHostName(lease.Hostname) {
		return hostIdentity{}
	}
	identity := hostIdentity{
		Name:       lease.Hostname,
		Source:     "dhcp",
		Confidence: "high",
		ObservedAt: now,
	}
	if lease.ExpiresAt != nil {
		identity.ExpiresAt = lease.ExpiresAt.UTC()
	}
	return identity
}

func buildHostIdentityIndex(
	snapshot model.NetworkSnapshot,
	config model.DHCPConfig,
	devices []model.NetworkDevice,
	now time.Time,
) map[string]hostIdentity {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	result := make(map[string]hostIdentity)
	deviceByMAC := make(map[string]model.NetworkDevice, len(devices))
	for _, device := range devices {
		mac := normalizeMAC(device.MAC)
		if mac != "" {
			deviceByMAC[mac] = device
		}
	}

	put := func(ip string, identity hostIdentity) {
		ip = normalizeIdentityIP(ip)
		identity = normalizeHostIdentity(identity)
		if ip == "" || identity.Name == "" {
			return
		}
		if !identity.ExpiresAt.IsZero() && now.After(identity.ExpiresAt) {
			return
		}
		result[ip] = preferHostIdentity(result[ip], identity)
	}

	// Reservations are authoritative even when the device is currently offline.
	for _, reservation := range config.Reservations {
		identity := identityFromReservation(reservation, now)
		if device, ok := deviceByMAC[normalizeMAC(reservation.MAC)]; ok {
			identity = preferHostIdentity(identity, identityFromDevice(device, now))
		}
		put(reservation.IPv4, identity)
		put(reservation.IPv6, identity)
	}

	// Active leases provide the most direct IP -> hostname relationship.
	for _, lease := range snapshot.DHCPLeases {
		identity := identityFromLease(lease, now)
		if device, ok := deviceByMAC[normalizeMAC(lease.MAC)]; ok {
			identity = preferHostIdentity(identity, identityFromDevice(device, now))
		}
		put(lease.IP, identity)
	}

	// Neighbour entries bind the current IP to a MAC. This lets a friendly name
	// saved on the Network screen be reused safely without trusting a stale IP.
	for _, neighbor := range snapshot.Neighbors {
		device, ok := deviceByMAC[normalizeMAC(neighbor.MAC)]
		if !ok {
			continue
		}
		put(neighbor.IP, identityFromDevice(device, now))
	}

	// Keep a short fallback window for recently observed devices. It improves
	// coverage when the neighbour entry ages out between snapshots, while the
	// 24-hour limit prevents indefinitely associating a reassigned IP.
	for _, device := range devices {
		if device.LastSeen.IsZero() || now.Sub(device.LastSeen) > storedDeviceIdentityMaxAge {
			continue
		}
		identity := identityFromDevice(device, now)
		put(device.IPv4, identity)
		for _, ip := range device.IPv6 {
			put(ip, identity)
		}
	}
	return result
}

func mergeHostIdentityFallback(
	fresh map[string]hostIdentity,
	previous map[string]hostIdentity,
	now time.Time,
) map[string]hostIdentity {
	if fresh == nil {
		fresh = make(map[string]hostIdentity)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for ip, identity := range previous {
		identity = normalizeHostIdentity(identity)
		if identity.Name == "" {
			continue
		}
		if !identity.ExpiresAt.IsZero() && now.After(identity.ExpiresAt) {
			continue
		}
		if identity.Source != "manual" && !identity.ObservedAt.IsZero() && now.Sub(identity.ObservedAt) > storedDeviceIdentityMaxAge {
			continue
		}
		fresh[ip] = preferHostIdentity(identity, fresh[ip])
	}
	return fresh
}

func normalizeMAC(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeIdentityIP(value string) string {
	parsed := net.ParseIP(strings.TrimSpace(value))
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func newestTime(candidate, fallback time.Time) time.Time {
	if candidate.IsZero() {
		return fallback
	}
	return candidate.UTC()
}

// StartHostIdentityWorker primes and refreshes the endpoint identity index.
// It reuses the existing network-state IPC contract and SQLite repositories;
// no background DNS scan or active probe is performed.
func (h *ConnectionsHandler) StartHostIdentityWorker(ctx context.Context) {
	go func() {
		for {
			refreshCtx, cancel := context.WithTimeout(ctx, hostIdentityRefreshTimeout)
			_ = h.refreshHostIdentities(refreshCtx)
			cancel()

			timer := time.NewTimer(hostIdentityRefreshInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
}

func (h *ConnectionsHandler) maybeRefreshHostIdentities() {
	now := time.Now().UTC()
	h.hostIdentities.mu.RLock()
	inFlight := h.hostIdentities.inFlight
	lastAttempt := h.hostIdentities.lastAttempt
	h.hostIdentities.mu.RUnlock()
	if inFlight || (!lastAttempt.IsZero() && now.Sub(lastAttempt) < hostIdentityRefreshInterval) {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), hostIdentityRefreshTimeout)
		defer cancel()
		_ = h.refreshHostIdentities(ctx)
	}()
}

func (h *ConnectionsHandler) refreshHostIdentities(ctx context.Context) error {
	now := time.Now().UTC()
	h.hostIdentities.mu.Lock()
	if h.hostIdentities.inFlight {
		h.hostIdentities.mu.Unlock()
		return nil
	}
	h.hostIdentities.inFlight = true
	h.hostIdentities.lastAttempt = now
	h.hostIdentities.mu.Unlock()

	var snapshot model.NetworkSnapshot
	var snapshotErr error
	snapshotAvailable := false
	if h.daemon != nil {
		snapshot, snapshotErr = h.daemon.GetNetworkState(ctx)
		snapshotAvailable = snapshotErr == nil
	}

	var config model.DHCPConfig
	var devices []model.NetworkDevice
	var configErr, devicesErr error
	storeAvailable := false
	if store, ok := h.db.(connectionIdentityStore); ok {
		config, configErr = store.LoadDHCPConfig()
		devices, devicesErr = store.ListNetworkDevices()
		storeAvailable = configErr == nil || devicesErr == nil
	}

	h.hostIdentities.mu.Lock()
	defer h.hostIdentities.mu.Unlock()
	h.hostIdentities.inFlight = false

	if !snapshotAvailable && !storeAvailable {
		// Preserve the last good identity index on transient IPC/SQLite errors.
		return errors.Join(snapshotErr, configErr, devicesErr)
	}

	entries := buildHostIdentityIndex(snapshot, config, devices, now)
	if snapshotErr != nil || configErr != nil || devicesErr != nil {
		// A partial network/SQLite read must not erase a previously known good
		// identity. Merge only while the refresh is degraded; a complete
		// snapshot replaces stale mappings normally.
		entries = mergeHostIdentityFallback(entries, h.hostIdentities.entries, now)
	}
	h.hostIdentities.entries = entries
	h.hostIdentities.lastRefresh = now
	return errors.Join(snapshotErr, configErr, devicesErr)
}

func (h *ConnectionsHandler) cachedHostIdentity(ip string) hostIdentity {
	ip = normalizeIdentityIP(ip)
	if ip == "" {
		return hostIdentity{}
	}
	now := time.Now().UTC()
	h.hostIdentities.mu.RLock()
	identity := h.hostIdentities.entries[ip]
	h.hostIdentities.mu.RUnlock()
	if !identity.ExpiresAt.IsZero() && now.After(identity.ExpiresAt) {
		return hostIdentity{}
	}
	return normalizeHostIdentity(identity)
}

func (h *ConnectionsHandler) resolveRemoteHost(ip string) hostIdentity {
	identity := h.cachedHostIdentity(ip)
	ptr := h.resolveDNSInfo(ip, false)
	if ptr.Name != "" {
		identity = preferHostIdentity(identity, hostIdentity{
			Name:       ptr.Name,
			Source:     "ptr",
			Confidence: "low",
			ObservedAt: ptr.ObservedAt,
			ExpiresAt:  ptr.ExpiresAt,
		})
	}
	return identity
}

func isHostIdentitySource(source string) bool {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "ptr", "manual", "dhcp", "dhcp-reservation", "reservation", "network-device", "hosts", "mdns", "llmnr", "netbios":
		return true
	default:
		return false
	}
}

func splitStoredConnectionName(name, source, confidence string) (string, hostIdentity) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", hostIdentity{}
	}
	if isHostIdentitySource(source) {
		return "", normalizeHostIdentity(hostIdentity{Name: name, Source: source, Confidence: confidence})
	}
	return normalizeDomain(name), hostIdentity{}
}
