// Package requestaudit carries a bounded, sanitized description of an
// authenticated control-plane mutation through the HTTP request context.
// Handlers never expose raw request bodies to the audit trail.
package requestaudit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
)

type contextKey struct{}

// Snapshot is the immutable view consumed after the handler has completed.
type Snapshot struct {
	RequestID  string
	Action     string
	TargetType string
	TargetID   string
	Details    map[string]any
}

type record struct {
	mu         sync.Mutex
	requestID  string
	action     string
	targetType string
	targetID   string
	details    map[string]any
}

// Begin creates the per-request semantic record and returns a derived request.
func Begin(r *http.Request) *http.Request {
	action, targetType, targetID := describeRoute(r.Method, r.URL.Path)
	record := &record{
		requestID:  NewRequestID(),
		action:     action,
		targetType: targetType,
		targetID:   targetID,
		details:    map[string]any{},
	}
	return r.WithContext(context.WithValue(r.Context(), contextKey{}, record))
}

// NewRequestID returns a cryptographically random correlation identifier.
func NewRequestID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "audit-unavailable"
	}
	return hex.EncodeToString(raw[:])
}

// RequestID returns the correlation identifier assigned by Begin.
func RequestID(ctx context.Context) string {
	record, _ := ctx.Value(contextKey{}).(*record)
	if record == nil {
		return ""
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	return record.requestID
}

// CaptureInput stores only explicitly allowlisted fields from a decoded input.
// Passwords, tokens, secrets and arbitrary bodies are never accepted.
func CaptureInput(r *http.Request, input any) {
	record, _ := r.Context().Value(contextKey{}).(*record)
	if record == nil || len(allowedInputFields(record.action)) == 0 {
		return
	}
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > 64*1024 {
		return
	}
	var decoded map[string]any
	if json.Unmarshal(raw, &decoded) != nil {
		return
	}
	allowed := allowedInputFields(record.action)
	sanitized := make(map[string]any)
	for key, value := range decoded {
		if allowed[key] && !sensitiveKey(key) {
			sanitized[key] = boundedValue(value, 0)
		}
	}
	if len(sanitized) == 0 {
		return
	}
	record.mu.Lock()
	for key, value := range sanitized {
		record.details[key] = value
	}
	if record.targetID == "" {
		for _, key := range []string{"id", "name", "domain", "hostname", "mac"} {
			if value, ok := sanitized[key].(string); ok && strings.TrimSpace(value) != "" {
				record.targetID = strings.TrimSpace(value)
				break
			}
		}
	}
	record.mu.Unlock()
}

// Enrich appends handler-derived facts such as generated IDs, before/after
// summaries and result counts. Callers must pass already sanitized values.
func Enrich(ctx context.Context, targetID string, details map[string]any) {
	record, _ := ctx.Value(contextKey{}).(*record)
	if record == nil {
		return
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	if strings.TrimSpace(targetID) != "" {
		record.targetID = strings.TrimSpace(targetID)
	}
	for key, value := range details {
		if sensitiveKey(key) {
			continue
		}
		record.details[key] = boundedValue(value, 0)
	}
}

// Current returns a defensive copy of the request audit description.
func Current(ctx context.Context) Snapshot {
	record, _ := ctx.Value(contextKey{}).(*record)
	if record == nil {
		return Snapshot{}
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	details := make(map[string]any, len(record.details))
	for key, value := range record.details {
		details[key] = value
	}
	return Snapshot{
		RequestID: record.requestID, Action: record.action,
		TargetType: record.targetType, TargetID: record.targetID, Details: details,
	}
}

func boundedValue(value any, depth int) any {
	if depth > 3 {
		return "[limite de profundidade]"
	}
	switch typed := value.(type) {
	case string:
		if len(typed) > 512 {
			return typed[:512] + "…"
		}
		return typed
	case []any:
		limit := len(typed)
		if limit > 32 {
			limit = 32
		}
		result := make([]any, 0, limit)
		for _, item := range typed[:limit] {
			result = append(result, boundedValue(item, depth+1))
		}
		return result
	case map[string]any:
		result := make(map[string]any)
		for key, item := range typed {
			if !sensitiveKey(key) && len(result) < 48 {
				result[key] = boundedValue(item, depth+1)
			}
		}
		return result
	default:
		return value
	}
}

func sensitiveKey(key string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", "_"), " ", "_"))
	for _, fragment := range []string{"password", "passwd", "token", "secret", "credential", "private_key", "api_key", "hash"} {
		if strings.Contains(normalized, fragment) {
			return true
		}
	}
	return false
}

func allowedInputFields(action string) map[string]bool {
	groups := map[string][]string{
		"firewall.rule.create":       {"name", "description", "priority", "chain", "family", "protocol", "src_addr", "dst_addr", "src_port", "dst_port", "action", "enabled"},
		"firewall.rule.update":       {"name", "description", "priority", "chain", "family", "protocol", "src_addr", "dst_addr", "src_port", "dst_port", "action", "enabled"},
		"firewall.rule.state":        {"enabled"},
		"nat.rule.create":            {"name", "protocol", "interface", "ext_port", "int_ip", "int_port", "enabled"},
		"nat.rule.state":             {"enabled"},
		"dns.upstream.update":        {"dns_upstream_profile", "dns_upstream_custom"},
		"dns.override.create":        {"domain", "type"},
		"dns.blocklist.create":       {"name", "url", "category", "format"},
		"dns.blocklist.state":        {"enabled"},
		"ids.config.update":          {"mode", "interface", "home_networks", "profile", "max_pending", "autostart"},
		"ids.sources.update":         {"id", "enabled", "sources"},
		"tetragon.probe":             {"runtime"},
		"network.interface.update":   {"name", "kind", "parent", "vlan_id", "members", "role", "display_name", "link_managed", "admin_up", "mtu", "ipv4", "ipv6"},
		"network.interface.create":   {"name", "kind", "parent", "vlan_id", "members", "role", "display_name", "mtu", "ipv4", "ipv6", "admin_up"},
		"network.vlan.create":        {"name", "parent", "vlan_id", "mtu", "ipv4", "ipv6", "admin_up"},
		"network.route.create":       {"id", "family", "destination", "gateway", "interface", "metric", "enabled", "description"},
		"network.route.update":       {"id", "family", "destination", "gateway", "interface", "metric", "enabled", "description"},
		"network.gateway.create":     {"id", "name", "family", "address", "interface", "metric", "enabled", "description"},
		"network.gateway.update":     {"id", "name", "family", "address", "interface", "metric", "enabled", "description"},
		"network.dhcp.update":        {"enabled", "interface", "range_start", "range_end", "netmask", "gateway", "dns", "domain", "lease_time_minutes", "authoritative", "scopes"},
		"network.reservation.create": {"id", "mac", "ipv4", "hostname", "scope_id", "client_id", "duid", "ipv6", "device_type", "comment"},
		"network.device.update":      {"name", "hostname", "device_type", "trusted", "blocked"},
	}
	fields := make(map[string]bool)
	for _, field := range groups[action] {
		fields[field] = true
	}
	return fields
}

func describeRoute(method, path string) (string, string, string) {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	segment := func(index int) string {
		if index >= 0 && index < len(segments) {
			return segments[index]
		}
		return ""
	}
	// segments[0] is "api" for every Manager endpoint.
	switch segment(1) {
	case "firewall":
		if segment(2) == "apply" {
			return "firewall.policy.apply", "firewall", "inet secentral"
		}
		if segment(2) == "rules" {
			switch method {
			case http.MethodPost:
				return "firewall.rule.create", "firewall", ""
			case http.MethodPut:
				return "firewall.rule.update", "firewall", segment(3)
			case http.MethodPatch:
				return "firewall.rule.state", "firewall", segment(3)
			case http.MethodDelete:
				return "firewall.rule.delete", "firewall", segment(3)
			}
		}
	case "nat":
		if segment(2) == "rules" {
			switch method {
			case http.MethodPost:
				return "nat.rule.create", "nat", ""
			case http.MethodPut:
				return "nat.rule.state", "nat", segment(3)
			case http.MethodDelete:
				return "nat.rule.delete", "nat", segment(3)
			}
		}
	case "blocklists":
		if segment(2) == "update" {
			return "dns.blocklists.update", "dns", "all"
		}
		if segment(3) == "update" {
			return "dns.blocklist.update", "dns", segment(2)
		}
		switch method {
		case http.MethodPost:
			return "dns.blocklist.create", "dns", ""
		case http.MethodPut:
			return "dns.blocklist.state", "dns", segment(2)
		case http.MethodDelete:
			return "dns.blocklist.delete", "dns", segment(2)
		}
	case "dns":
		if segment(2) == "upstream" && method == http.MethodPost {
			return "dns.upstream.update", "dns", "upstream"
		}
		if segment(2) == "overrides" {
			if method == http.MethodPost {
				return "dns.override.create", "dns", ""
			}
			if method == http.MethodDelete {
				return "dns.override.delete", "dns", segment(3)
			}
		}
	case "ids":
		if segment(2) == "config" {
			return "ids.config.update", "ids", "suricata"
		}
		if segment(2) == "sources" && segment(3) == "update" {
			return "ids.rules.update", "ids", "suricata"
		}
		if segment(2) == "sources" {
			return "ids.sources.update", "ids", "suricata"
		}
	case "tetragon":
		if segment(2) == "probe" && method == http.MethodPost {
			return "tetragon.probe", "tetragon", "runtime"
		}
	case "network":
		target := segment(3)
		switch segment(2) {
		case "interfaces":
			if segment(3) == "managed" {
				target = segment(4)
			}
			switch method {
			case http.MethodPost:
				return "network.interface.create", "network", ""
			case http.MethodPut:
				return "network.interface.update", "network", target
			case http.MethodDelete:
				return "network.interface.delete", "network", target
			}
		case "vlans":
			if method == http.MethodPost {
				return "network.vlan.create", "network", ""
			}
			return "network.vlan.delete", "network", target
		case "routes":
			if method == http.MethodPost {
				return "network.route.create", "network", ""
			}
			if method == http.MethodPut {
				return "network.route.update", "network", target
			}
			return "network.route.delete", "network", target
		case "gateways":
			if method == http.MethodPost {
				return "network.gateway.create", "network", ""
			}
			if method == http.MethodPut {
				return "network.gateway.update", "network", target
			}
			return "network.gateway.delete", "network", target
		case "dhcp":
			if segment(3) == "reservations" {
				if method == http.MethodPost {
					return "network.reservation.create", "network", ""
				}
				return "network.reservation.delete", "network", segment(4)
			}
			return "network.dhcp.update", "network", "dhcp"
		case "devices":
			if method == http.MethodPut {
				return "network.device.update", "network", target
			}
			return "network.device.forget", "network", target
		}
	case "system":
		if segment(2) == "updates" {
			return "system.updates.check", "system", "apt"
		}
		if segment(2) == "services" {
			return "service." + segment(4), "service", segment(3)
		}
	case "config":
		return "config.update", "config", "manager"
	}
	return "panel.request", segment(1), path
}
