// Blocklist commit transaction split from the IPC action dispatcher.
package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/secentral/secentral/internal/blocklist"
)

type blocklistCommitRequest struct {
	requestID       string
	policy          blocklist.RPZPolicy
	rpzPath         string
	rpzName         string
	snapshotPath    string
	policySignature string
	allCIDRs        []string
	newCount        int
	ipv4CIDRs       int
	ipv6CIDRs       int
	ipSanitizeStats blocklist.IPSanitizeStats
	updateResults   map[string]int
	cachedResults   map[string]int
	fetchErrors     []string
	fetchWarnings   []string
	parserResults   map[string]blocklist.ParseStats
}

func (d *Dispatcher) commitBlocklistPolicy(ctx context.Context, input blocklistCommitRequest) Response {
	// Install the aggregate RPZ atomically, validate the full Unbound
	// configuration, and roll back automatically on validation/reload error.
	// Only this local commit phase holds the canonical Unbound/Netlink lock
	// order; remote downloads and parsing remain outside the global lock.
	d.unboundMu.Lock()
	defer d.unboundMu.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()

	input.policy.ZoneName = input.rpzName
	tx, err := blocklist.WriteUnboundRPZ(input.policy, input.rpzPath)
	if err != nil {
		return errResp(input.requestID, "write Unbound RPZ: "+err.Error())
	}

	rollbackRPZ := func(cause error) Response {
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			slog.Error("RPZ rollback failed", "cause", cause, "rollback_err", rollbackErr)
			return errResp(input.requestID, cause.Error()+"; rollback failed: "+rollbackErr.Error())
		}
		if status, _ := d.sysd.ServiceStatus(ctx, "unbound"); status == "active" {
			_ = d.sysd.ReloadService(ctx, "unbound")
		}
		return errResp(input.requestID, cause.Error())
	}

	if err := validateUnboundConfig(ctx); err != nil {
		return rollbackRPZ(fmt.Errorf("generated RPZ failed Unbound validation: %w", err))
	}
	if status, _ := d.sysd.ServiceStatus(ctx, "unbound"); status == "active" {
		if err := d.sysd.ReloadService(ctx, "unbound"); err != nil {
			return rollbackRPZ(fmt.Errorf("reload Unbound after RPZ update: %w", err))
		}
	}
	slog.Info("Unbound RPZ installed",
		"block_exact", len(input.policy.BlockExact),
		"block_descendants", len(input.policy.BlockDescendants),
		"block_subtrees", len(input.policy.BlockSubtrees),
		"passthru_exact", len(input.policy.PassthruExact),
		"passthru_subtrees", len(input.policy.PassthruSubtrees),
		"passthru_descendants", len(input.policy.PassthruDescendants),
		"path", input.rpzPath)

	// Apply IP feeds through the dedicated nftables interval set and persist
	// the canonical CIDRs so they can be restored before the next download.
	ipStatePath := getenv("SECENTRAL_IP_BLOCKLIST_STATE", "/var/lib/secentral/blocklist/ip-cidrs.txt")
	previousCIDRs, err := blocklist.ReadIPBlocklistSnapshot(ipStatePath)
	if err != nil {
		return rollbackRPZ(fmt.Errorf("read previous IP blocklist state: %w", err))
	}
	if err := d.fw.ApplyIPBlocklist(input.allCIDRs); err != nil {
		return rollbackRPZ(fmt.Errorf("apply nftables IP blocklist: %w", err))
	}
	if err := blocklist.WriteIPBlocklistSnapshot(input.allCIDRs, ipStatePath); err != nil {
		if restoreErr := d.fw.ApplyIPBlocklist(previousCIDRs); restoreErr != nil {
			slog.Error("restore previous IP blocklist after snapshot failure", "err", restoreErr)
		}
		return rollbackRPZ(fmt.Errorf("persist IP blocklist state: %w", err))
	}
	// Commit the canary only after both DNS and IP policy are installed.
	if err := writeBlocklistCanaryState(input.snapshotPath, input.newCount, input.policySignature); err != nil {
		slog.Warn("write blocklist snapshot", "err", err)
	}
	slog.Info("nftables IP blocklist applied", "cidrs", len(input.allCIDRs), "path", ipStatePath)

	return okResp(input.requestID, map[string]any{
		"dns_domains":                input.newCount,
		"dns_records":                input.policy.RecordCount(),
		"dns_block_exact":            len(input.policy.BlockExact),
		"dns_block_descendants":      len(input.policy.BlockDescendants),
		"dns_block_subtrees":         len(input.policy.BlockSubtrees),
		"dns_passthru_exact":         len(input.policy.PassthruExact),
		"dns_passthru_subtrees":      len(input.policy.PassthruSubtrees),
		"dns_passthru_descendants":   len(input.policy.PassthruDescendants),
		"ip_cidrs":                   len(input.allCIDRs),
		"ip_cidrs_ipv4":              input.ipv4CIDRs,
		"ip_cidrs_ipv6":              input.ipv6CIDRs,
		"ip_cidrs_skipped_protected": input.ipSanitizeStats.SkippedProtected,
		"results":                    input.updateResults,
		"cached_results":             input.cachedResults,
		"errors":                     input.fetchErrors,
		"warnings":                   input.fetchWarnings,
		"parser":                     input.parserResults,
	})
}
