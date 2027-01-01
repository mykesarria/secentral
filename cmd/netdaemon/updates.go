// System update inspection through the privileged APT boundary.
package main

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func cloneSystemUpdates(value model.SystemUpdatesResponse) model.SystemUpdatesResponse {
	value.Packages = append([]model.SystemUpdatePackage(nil), value.Packages...)
	return value
}

func (d *Dispatcher) getSystemUpdates(ctx context.Context, force bool) (model.SystemUpdatesResponse, error) {
	const cacheTTL = 10 * time.Minute
	if !force {
		d.updatesMu.Lock()
		if !d.updatesCachedAt.IsZero() && time.Since(d.updatesCachedAt) < cacheTTL {
			cached := cloneSystemUpdates(d.updatesCache)
			d.updatesMu.Unlock()
			return cached, nil
		}
		d.updatesMu.Unlock()
	}
	if !d.updatesMu.TryLock() {
		return model.SystemUpdatesResponse{}, errors.New("system update check is already running")
	}
	defer d.updatesMu.Unlock()
	// Another caller may have refreshed the cache while this request waited to
	// acquire the update lock.
	if !force && !d.updatesCachedAt.IsZero() && time.Since(d.updatesCachedAt) < cacheTTL {
		return cloneSystemUpdates(d.updatesCache), nil
	}

	result := model.SystemUpdatesResponse{
		Packages:  []model.SystemUpdatePackage{},
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}

	if force {
		updateCtx, cancel := context.WithTimeout(ctx, 2*time.Minute+15*time.Second)
		output, updateErr := runAPTRefreshCommand(updateCtx,
			"-o", "DPkg::Lock::Timeout=30",
			"-o", "Acquire::Retries=2",
			"-o", "Acquire::http::Timeout=20",
			"-o", "Acquire::https::Timeout=20",
			"-o", "APT::Update::Error-Mode=any",
			"update", "-qq",
		)
		cancel()
		if updateErr != nil {
			result.Stale = true
			warning := boundedUpdateError("não foi possível atualizar os índices APT; usando os índices existentes", updateErr, output)
			result.Warning = appendUpdateWarning(result.Warning, warning)
			slog.Warn("APT index refresh failed; falling back to existing indexes", "err", updateErr, "output", strings.TrimSpace(output))
		} else {
			result.Refreshed = true
		}
	}

	listCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	output, listErr := runAPTCommand(listCtx, "apt", "list", "--upgradable")
	cancel()
	if listErr != nil {
		failure := boundedUpdateError("não foi possível listar os pacotes atualizáveis", listErr, output)
		if !d.updatesCachedAt.IsZero() && d.updatesCache.CheckedAt != "" {
			cached := cloneSystemUpdates(d.updatesCache)
			cached.Stale = true
			cached.Refreshed = false
			cached.Warning = appendUpdateWarning(cached.Warning, failure+"; exibindo o último resultado disponível")
			slog.Warn("APT package listing failed; returning stale cache", "err", listErr, "output", strings.TrimSpace(output))
			return cached, nil
		}
		return result, errors.New(failure)
	}
	result.Packages = parseAPTUpgradable(output)
	result.Total = len(result.Packages)

	kernelCtx, cancelKernel := context.WithTimeout(ctx, 5*time.Second)
	kernelOutput, kernelErr := runBoundedCommand(kernelCtx, "uname", "-r")
	cancelKernel()
	if kernelErr == nil {
		result.Kernel = strings.TrimSpace(kernelOutput)
	} else {
		result.Warning = appendUpdateWarning(result.Warning, boundedUpdateError("não foi possível identificar o kernel", kernelErr, kernelOutput))
	}

	securityCtx, cancelSecurity := context.WithTimeout(ctx, 55*time.Second)
	securityOutput, securityErr := runAPTCommand(securityCtx, "apt-get",
		"-o", "DPkg::Lock::Timeout=30",
		"-o", "Debug::NoLocking=1",
		"-s", "dist-upgrade",
	)
	cancelSecurity()
	if securityErr == nil {
		result.Security = countSecurityUpdates(securityOutput)
	} else {
		warning := boundedUpdateError("não foi possível classificar as atualizações de segurança", securityErr, securityOutput)
		result.Warning = appendUpdateWarning(result.Warning, warning)
		slog.Warn("security update simulation failed", "err", securityErr, "output", strings.TrimSpace(securityOutput))
	}
	d.updatesCache = cloneSystemUpdates(result)
	d.updatesCachedAt = time.Now()
	return result, nil
}

func parseAPTUpgradable(output string) []model.SystemUpdatePackage {
	packages := make([]model.SystemUpdatePackage, 0)
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(strings.ReplaceAll(output, "\x00", ""), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Listing") || strings.HasPrefix(line, "WARNING:") {
			continue
		}
		parts := strings.SplitN(line, "/", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		fields := strings.Fields(parts[1])
		if name == "" || len(fields) < 3 {
			continue
		}
		key := name + "\x00" + fields[1] + "\x00" + fields[2]
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		packages = append(packages, model.SystemUpdatePackage{Name: name, Version: fields[1], Arch: fields[2]})
	}
	sort.Slice(packages, func(i, j int) bool {
		return packages[i].Name < packages[j].Name
	})
	return packages
}

func countSecurityUpdates(output string) int {
	count := 0
	for _, rawLine := range strings.Split(strings.ReplaceAll(output, "\x00", ""), "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "Inst ") && strings.Contains(strings.ToLower(line), "security") {
			count++
		}
	}
	return count
}
