package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// FirewallRuntimeStatus is reported by the privileged Net-Daemon. Values in
// this structure come from the running kernel/runtime, never from UI defaults.
type FirewallRuntimeStatus struct {
	Status              string        `json:"status"`
	Version             string        `json:"version,omitempty"`
	Table               string        `json:"table"`
	Backend             string        `json:"backend"`
	Mode                OperatingMode `json:"mode"`
	AppliedPolicies     int           `json:"applied_policies"`
	AppliedSignature    string        `json:"applied_signature,omitempty"`
	LastAppliedAt       string        `json:"last_applied_at,omitempty"`
	NATAppliedRules     int           `json:"nat_applied_rules"`
	NATAppliedSignature string        `json:"nat_applied_signature,omitempty"`
	NATLastAppliedAt    string        `json:"nat_last_applied_at,omitempty"`
}

// StateSignature returns a deterministic digest for a typed desired-state
// payload. Manager and Net-Daemon use the same helper so synchronization is
// based on the content that crossed IPC, not merely on a rule count.
func StateSignature(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
