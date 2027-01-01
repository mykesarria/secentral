package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	unboundMainConfigPath     = "/etc/unbound/unbound.conf"
	unboundIncludeDirectory   = "/etc/unbound/unbound.conf.d"
	unboundForwardConfigPath  = "/etc/unbound/unbound.conf.d/secentral-forward.conf"
	unboundFeaturesConfigPath = "/etc/unbound/unbound.conf.d/secentral-features.conf"
	unboundNetworksConfigPath = "/etc/unbound/unbound.conf.d/secentral-networks.conf"
)

type unboundFileSnapshot struct {
	exists bool
	data   []byte
	mode   os.FileMode
}

func snapshotUnboundConfigPath(path string) (unboundFileSnapshot, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return unboundFileSnapshot{}, nil
	}
	if err != nil {
		return unboundFileSnapshot{}, fmt.Errorf("stat %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return unboundFileSnapshot{}, fmt.Errorf("read %s: %w", path, err)
	}
	return unboundFileSnapshot{exists: true, data: data, mode: info.Mode().Perm()}, nil
}

func restoreUnboundConfigFile(path string, snapshot unboundFileSnapshot, installer func([]byte) error) error {
	if !snapshot.exists {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove newly-created %s: %w", path, err)
		}
		return nil
	}
	if err := installer(snapshot.data); err != nil {
		return fmt.Errorf("restore %s: %w", path, err)
	}
	if snapshot.mode != 0 {
		if err := os.Chmod(path, snapshot.mode); err != nil {
			return fmt.Errorf("restore %s mode: %w", path, err)
		}
	}
	return nil
}

func validateUnboundCandidates(ctx context.Context, forwardCandidate, featuresCandidate []byte) error {
	mainConfig, err := os.ReadFile(unboundMainConfigPath)
	if err != nil {
		return fmt.Errorf("read Unbound main config: %w", err)
	}

	stageDir, err := os.MkdirTemp("", "secentral-unbound-check-*")
	if err != nil {
		return fmt.Errorf("create Unbound validation staging directory: %w", err)
	}
	defer os.RemoveAll(stageDir)
	stageIncludes := filepath.Join(stageDir, "conf.d")
	if err := os.Mkdir(stageIncludes, 0755); err != nil {
		return fmt.Errorf("create staged Unbound include directory: %w", err)
	}

	fragments, err := filepath.Glob(filepath.Join(unboundIncludeDirectory, "*.conf"))
	if err != nil {
		return fmt.Errorf("enumerate Unbound include fragments: %w", err)
	}
	for _, fragment := range fragments {
		if filepath.Clean(fragment) == filepath.Clean(unboundForwardConfigPath) || filepath.Clean(fragment) == filepath.Clean(unboundFeaturesConfigPath) {
			continue
		}
		link := filepath.Join(stageIncludes, filepath.Base(fragment))
		if err := os.Symlink(fragment, link); err != nil {
			return fmt.Errorf("stage Unbound fragment %s: %w", fragment, err)
		}
	}
	if len(forwardCandidate) > 0 {
		candidatePath := filepath.Join(stageIncludes, filepath.Base(unboundForwardConfigPath))
		if err := os.WriteFile(candidatePath, forwardCandidate, 0640); err != nil {
			return fmt.Errorf("stage Unbound forward candidate: %w", err)
		}
	}
	if len(featuresCandidate) > 0 {
		candidatePath := filepath.Join(stageIncludes, filepath.Base(unboundFeaturesConfigPath))
		if err := os.WriteFile(candidatePath, featuresCandidate, 0640); err != nil {
			return fmt.Errorf("stage Unbound features candidate: %w", err)
		}
	}

	liveGlob := filepath.Join(unboundIncludeDirectory, "*.conf")
	stagedGlob := filepath.Join(stageIncludes, "*.conf")
	stagedMain := strings.ReplaceAll(string(mainConfig), liveGlob, stagedGlob)
	if stagedMain == string(mainConfig) {
		return fmt.Errorf("Unbound main config does not include expected %s glob; refusing unsafe forward update", liveGlob)
	}
	stagedMainPath := filepath.Join(stageDir, "unbound.conf")
	if err := os.WriteFile(stagedMainPath, []byte(stagedMain), 0600); err != nil {
		return fmt.Errorf("write staged Unbound main config: %w", err)
	}

	output, err := exec.CommandContext(ctx, "unbound-checkconf", stagedMainPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("invalid Unbound candidate: %w — %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func reloadUnboundConfig(ctx context.Context) error {
	output, err := exec.CommandContext(ctx, "unbound-control", "reload_keep_cache").CombinedOutput()
	if err == nil {
		return nil
	}
	// reload_keep_cache is supported by modern packaged Unbound versions, but a
	// plain reload remains a safe compatibility fallback for older packages.
	fallback, fallbackErr := exec.CommandContext(ctx, "unbound-control", "reload").CombinedOutput()
	if fallbackErr == nil {
		return nil
	}
	// Direct systemctl reload fallback (signals Unbound via systemd)
	if sysErr := exec.CommandContext(ctx, "systemctl", "reload", "unbound").Run(); sysErr == nil {
		return nil
	}
	// systemctl kill scopes the signal to the unit's process group, preventing
	// accidental SIGHUP to unrelated unbound instances in multi-tenant environments.
	if hupErr := exec.CommandContext(ctx, "systemctl", "kill", "-s", "HUP", "unbound").Run(); hupErr == nil {
		return nil
	}
	return fmt.Errorf("reload Unbound: reload_keep_cache=%v (%s); reload=%v (%s)", err, strings.TrimSpace(string(output)), fallbackErr, strings.TrimSpace(string(fallback)))
}
