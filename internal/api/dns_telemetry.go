package api

import (
	"encoding/json"

	"github.com/secentral/secentral/internal/dnsobserver"
)

// DNSTelemetrySource is implemented by the local dnstap observer.
type DNSTelemetrySource interface {
	Telemetry() dnsobserver.Telemetry
}

// applyDNSTelemetry replaces the less reliable global Unbound RPZ counters
// only while dnstap has an active stream. The resulting payload is consumed by
// both the live Dashboard and the compact historical sampler.
func applyDNSTelemetry(
	payload json.RawMessage,
	source DNSTelemetrySource,
) json.RawMessage {
	if source == nil {
		return payload
	}
	telemetry := source.Telemetry()
	if !telemetry.Available {
		return payload
	}

	var metrics map[string]any
	if err := json.Unmarshal(payload, &metrics); err != nil {
		return payload
	}
	existingPolicy, _ := metrics["dns_policy"].(map[string]any)
	mergedPolicy := map[string]any{
		"available":          true,
		"source":             telemetry.Source,
		"queries_total":      telemetry.QueriesTotal,
		"blocked_total":      telemetry.BlockedTotal,
		"allowed_total":      telemetry.AllowedTotal,
		"blocked_rate":       telemetry.BlockedRate,
		"allowed_rate":       telemetry.AllowedRate,
		"cache_hits":         0,
		"recursive":          0,
		"nxdomain":           0,
		"category_cache":     0,
		"category_recursive": 0,
		"category_blocked":   0,
		"category_nxdomain":  0,
		"hit_rate_pct":       0.0,
	}
	if existingPolicy != nil {
		// dnstap is authoritative for observed allow/block decisions, while
		// these resolver categories remain sourced from Unbound. Preserve them
		// so enriching the policy never empties the Dashboard DNS breakdown.
		for _, key := range []string{
			"cache_hits",
			"recursive",
			"nxdomain",
			"category_cache",
			"category_recursive",
			"category_blocked",
			"category_nxdomain",
			"hit_rate_pct",
		} {
			if value, ok := existingPolicy[key]; ok {
				mergedPolicy[key] = value
			}
		}
	}
	metrics["dns_policy"] = mergedPolicy
	merged, err := json.Marshal(metrics)
	if err != nil {
		return payload
	}
	return merged
}
