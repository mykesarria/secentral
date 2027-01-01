package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/secentral/secentral/internal/model"
)

const (
	minFirewallConfirmSeconds = 15
	maxFirewallConfirmSeconds = 300
)

type firewallPreviewPayload struct {
	ChangeID       string               `json:"change_id"`
	TimeoutSeconds int                  `json:"timeout_seconds"`
	Rules          []model.FirewallRule `json:"rules"`
}

type firewallChangePayload struct {
	ChangeID string `json:"change_id"`
}

type pendingFirewallChange struct {
	ID               string
	PreviousPayload  json.RawMessage
	CandidatePayload json.RawMessage
	CandidateRules   []model.FirewallRule
	Signature        string
	ExpiresAt        time.Time
	Timer            *time.Timer
}

func (d *Dispatcher) handleFirewallPreview(ctx context.Context, req Request) Response {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.pendingFirewall != nil {
		return errResp(req.ID, "another firewall change is awaiting confirmation")
	}

	var preview firewallPreviewPayload
	if err := decodePayload(req.Payload, &preview); err != nil {
		return errResp(req.ID, "preview_rules: invalid payload: "+err.Error())
	}
	if preview.ChangeID == "" {
		return errResp(req.ID, "preview_rules: change_id is required")
	}
	if preview.TimeoutSeconds < minFirewallConfirmSeconds || preview.TimeoutSeconds > maxFirewallConfirmSeconds {
		return errResp(req.ID, fmt.Sprintf("preview_rules: timeout_seconds must be between %d and %d", minFirewallConfirmSeconds, maxFirewallConfirmSeconds))
	}

	candidatePayload, err := json.Marshal(preview.Rules)
	if err != nil {
		return errResp(req.ID, "preview_rules: encode validated payload")
	}
	signature, err := model.StateSignature(preview.Rules)
	if err != nil {
		return errResp(req.ID, "preview_rules: sign desired state")
	}

	d.firewallStatusMu.RLock()
	previousPayload := append(json.RawMessage(nil), d.lastFirewallPayload...)
	d.firewallStatusMu.RUnlock()
	if len(previousPayload) == 0 {
		return errResp(req.ID, "preview_rules: no confirmed firewall baseline is available")
	}

	baseline := captureConnectivityBaseline()
	if err := d.fw.ApplyRules(ctx, candidatePayload); err != nil {
		return errResp(req.ID, "preview_rules: "+err.Error())
	}
	time.Sleep(500 * time.Millisecond)
	if healthErr := verifyConnectivityBaseline(baseline); healthErr != nil {
		if rollbackErr := d.fw.ApplyRules(context.Background(), previousPayload); rollbackErr != nil {
			slog.Error("firewall preview canary failed and rollback failed", "err", rollbackErr, "change_id", preview.ChangeID)
			if safeModeErr := d.applyFailClosedRecovery(); safeModeErr != nil {
				return errResp(req.ID, "preview connectivity failed; rollback and fail-closed recovery also failed: "+safeModeErr.Error())
			}
			return errResp(req.ID, "preview connectivity failed; fail-closed recovery activated: "+healthErr.Error())
		}
		return errResp(req.ID, "firewall preview rolled back because connectivity changed: "+healthErr.Error())
	}

	expiresAt := time.Now().UTC().Add(time.Duration(preview.TimeoutSeconds) * time.Second)
	pending := &pendingFirewallChange{
		ID:               preview.ChangeID,
		PreviousPayload:  previousPayload,
		CandidatePayload: append(json.RawMessage(nil), candidatePayload...),
		CandidateRules:   append([]model.FirewallRule(nil), preview.Rules...),
		Signature:        signature,
		ExpiresAt:        expiresAt,
	}
	pending.Timer = time.AfterFunc(time.Until(expiresAt), func() {
		d.rollbackFirewallPreview(preview.ChangeID, "confirmation timeout")
	})
	d.pendingFirewall = pending
	slog.Warn("firewall policy applied temporarily; awaiting operator confirmation", "change_id", preview.ChangeID, "expires_at", expiresAt)
	return okResp(req.ID, map[string]any{
		"change_id":  preview.ChangeID,
		"expires_at": expiresAt.Format(time.RFC3339Nano),
		"signature":  signature,
	})
}

func (d *Dispatcher) handleFirewallConfirm(req Request) Response {
	d.mu.Lock()
	defer d.mu.Unlock()
	var input firewallChangePayload
	if err := decodePayload(req.Payload, &input); err != nil || input.ChangeID == "" {
		return errResp(req.ID, "confirm_rules: change_id is required")
	}
	pending := d.pendingFirewall
	if pending == nil || pending.ID != input.ChangeID {
		return errResp(req.ID, "confirm_rules: firewall change is not pending or already expired")
	}
	if time.Now().After(pending.ExpiresAt) {
		if err := d.rollbackFirewallPreviewLocked(input.ChangeID, "late confirmation"); err != nil {
			return errResp(req.ID, "confirm_rules: change expired and rollback failed: "+err.Error())
		}
		return errResp(req.ID, "confirm_rules: confirmation window expired")
	}
	if err := persistRecoveryFirewall(d.cfg.RecoveryNftablesPath, d.cfg, pending.CandidateRules); err != nil {
		return errResp(req.ID, "confirm_rules: recovery policy persistence failed: "+err.Error())
	}
	if pending.Timer != nil {
		pending.Timer.Stop()
	}
	effective := 0
	for _, rule := range pending.CandidateRules {
		if !rule.Enabled {
			continue
		}
		if d.cfg.Mode.IsHost() && rule.Chain == model.ChainForward {
			continue
		}
		effective++
	}
	d.firewallStatusMu.Lock()
	d.lastFirewallApply = time.Now().UTC()
	d.lastFirewallRules = effective
	d.lastFirewallSignature = pending.Signature
	d.lastFirewallPayload = append(d.lastFirewallPayload[:0], pending.CandidatePayload...)
	d.firewallSafeMode = false
	d.firewallStatusMu.Unlock()
	d.pendingFirewall = nil
	slog.Info("firewall policy confirmed by operator", "change_id", input.ChangeID, "signature", pending.Signature)
	return okResp(req.ID, nil)
}

func (d *Dispatcher) handleFirewallCancel(req Request) Response {
	d.mu.Lock()
	defer d.mu.Unlock()
	var input firewallChangePayload
	if err := decodePayload(req.Payload, &input); err != nil || input.ChangeID == "" {
		return errResp(req.ID, "cancel_rules: change_id is required")
	}
	if err := d.rollbackFirewallPreviewLocked(input.ChangeID, "operator rejected change"); err != nil {
		return errResp(req.ID, "cancel_rules: "+err.Error())
	}
	return okResp(req.ID, nil)
}

func (d *Dispatcher) rollbackFirewallPreview(changeID, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.rollbackFirewallPreviewLocked(changeID, reason); err != nil {
		slog.Error("automatic firewall preview rollback failed", "change_id", changeID, "reason", reason, "err", err)
		if safeModeErr := d.applyFailClosedRecovery(); safeModeErr != nil {
			slog.Error("fail-closed firewall recovery activation after preview rollback failure also failed", "err", safeModeErr)
		}
	}
}

func (d *Dispatcher) rollbackFirewallPreviewLocked(changeID, reason string) error {
	pending := d.pendingFirewall
	if pending == nil || pending.ID != changeID {
		return fmt.Errorf("firewall change is not pending or already expired")
	}
	if pending.Timer != nil {
		pending.Timer.Stop()
	}
	if err := d.fw.ApplyRules(context.Background(), pending.PreviousPayload); err != nil {
		return fmt.Errorf("restore last confirmed policy: %w", err)
	}
	d.pendingFirewall = nil
	slog.Warn("temporary firewall policy rolled back", "change_id", changeID, "reason", reason)
	return nil
}
