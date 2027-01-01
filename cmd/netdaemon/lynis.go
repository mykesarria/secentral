package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/secentral/secentral/internal/model"
)

const (
	maxLynisReportBytes      = int64(4 * 1024 * 1024)
	maxLynisProfileBytes     = int64(1024 * 1024)
	maxLynisFindings         = 500
	maxLynisFieldBytes       = 1200
	maxLynisReportEntries    = 2_000
	maxLynisReportValueBytes = 4 * 1024
)

var lynisBinaryCandidates = []string{
	"/usr/sbin/lynis",
	"/usr/bin/lynis",
}

type lynisLayoutCandidate struct {
	profilePath string
	runtimeRoot string
}

var lynisLayoutCandidates = []lynisLayoutCandidate{
	{profilePath: "/etc/lynis/default.prf", runtimeRoot: "/usr/share/lynis"},
	{profilePath: "/usr/share/lynis/default.prf", runtimeRoot: "/usr/share/lynis"},
}

const lynisManagedProfileOverrides = `
# SECENTRAL managed overrides. Keep the audit local and deterministic.
profile-name=SECENTRAL Managed Audit
quick=yes
refresh-repositories=no
show-report-solution=yes
show-tool-tips=no
skip-plugins=yes
skip-upgrade-test=yes
upload=no
error-on-warnings=no
`

func (d *Dispatcher) lynisStatus(ctx context.Context) (model.LynisRuntimeStatus, error) {
	status := model.LynisRuntimeStatus{
		TimerStatus:   "not-found",
		ServiceStatus: "not-found",
		OperatingMode: d.cfg.Mode.String(),
		ObservedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	binary, err := findSafeLynisBinary()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			status.IssueCode = "not_installed"
			status.IssueMessage = "Lynis não está instalado neste host."
			return status, nil
		}
		status.Installed = true
		status.IssueCode = "runtime_integrity"
		status.IssueMessage = "A instalação local do Lynis não passou pela verificação de integridade do SECENTRAL."
		return status, nil
	}
	status.Installed = true
	if _, _, err := findSafeLynisLayout(); err != nil {
		status.IssueCode = "runtime_integrity"
		status.IssueMessage = "O perfil ou o runtime local do Lynis não passou pela verificação de integridade do SECENTRAL."
		return status, nil
	}
	status.Version = readLynisVersion(ctx, binary)
	status.TimerStatus, status.TimerEnabled, status.TimerMasked = lynisTimerState(ctx)
	status.ServiceStatus, status.ServiceActive = lynisServiceState(ctx)
	status.ScheduleSafe = !status.TimerEnabled && !status.ServiceActive
	status.ScanRunning = lynisScanLocked(&d.lynisMu)
	switch {
	case status.ScanRunning:
		status.IssueCode = "scan_running"
		status.IssueMessage = "Uma auditoria Lynis já está em execução."
	case !status.ScheduleSafe:
		status.IssueCode = "external_schedule_active"
		status.IssueMessage = "O agendamento ou serviço externo do Lynis precisa permanecer inativo para auditorias sob demanda."
	default:
		status.Ready = true
	}
	return status, nil
}

func lynisScanLocked(mu *sync.Mutex) bool {
	if mu.TryLock() {
		mu.Unlock()
		return false
	}
	return true
}

func (d *Dispatcher) runLynisAudit(ctx context.Context) (model.LynisScanResult, error) {
	if !d.lynisMu.TryLock() {
		return model.LynisScanResult{}, errors.New("Lynis audit is already running")
	}
	defer d.lynisMu.Unlock()

	binary, err := findSafeLynisBinary()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.LynisScanResult{}, errors.New("Lynis is not installed")
		}
		return model.LynisScanResult{}, err
	}
	if timerStatus, enabled, _ := lynisTimerState(ctx); enabled {
		return model.LynisScanResult{}, fmt.Errorf("lynis.timer is %s; disable scheduled Lynis audits before using SECENTRAL on-demand scans", timerStatus)
	}
	if lynisServiceActive(ctx) {
		return model.LynisScanResult{}, errors.New("another Lynis service audit is already active")
	}
	if err := ensurePrivilegedStateDir(d.cfg.PrivilegedStateDir); err != nil {
		return model.LynisScanResult{}, fmt.Errorf("prepare privileged state: %w", err)
	}
	stateDir := filepath.Join(d.cfg.PrivilegedStateDir, "lynis")
	if err := ensureRootOnlyDirectory(stateDir); err != nil {
		return model.LynisScanResult{}, fmt.Errorf("prepare Lynis state: %w", err)
	}

	report, err := os.CreateTemp(stateDir, "audit-*.dat")
	if err != nil {
		return model.LynisScanResult{}, errors.New("create Lynis report")
	}
	reportPath := report.Name()
	if err := report.Chmod(0o600); err != nil {
		_ = report.Close()
		_ = os.Remove(reportPath)
		return model.LynisScanResult{}, errors.New("secure Lynis report")
	}
	if err := report.Close(); err != nil {
		_ = os.Remove(reportPath)
		return model.LynisScanResult{}, errors.New("prepare Lynis report")
	}
	defer os.Remove(reportPath)

	logFile, err := os.CreateTemp(stateDir, "audit-*.log")
	if err != nil {
		return model.LynisScanResult{}, errors.New("create Lynis log")
	}
	logPath := logFile.Name()
	if err := logFile.Chmod(0o600); err != nil {
		_ = logFile.Close()
		_ = os.Remove(logPath)
		return model.LynisScanResult{}, errors.New("secure Lynis log")
	}
	if err := logFile.Close(); err != nil {
		_ = os.Remove(logPath)
		return model.LynisScanResult{}, errors.New("prepare Lynis log")
	}
	defer os.Remove(logPath)

	profileSource, runtimeRoot, err := findSafeLynisLayout()
	if err != nil {
		return model.LynisScanResult{}, fmt.Errorf("locate Lynis runtime layout: %w", err)
	}
	runtimeDir, err := createIsolatedLynisRuntime(stateDir, runtimeRoot)
	if err != nil {
		return model.LynisScanResult{}, fmt.Errorf("prepare isolated Lynis runtime: %w", err)
	}
	defer os.RemoveAll(runtimeDir)

	profilePath, err := createManagedLynisProfile(runtimeDir, profileSource)
	if err != nil {
		return model.LynisScanResult{}, fmt.Errorf("prepare Lynis profile: %w", err)
	}
	defer os.Remove(profilePath)

	started := time.Now().UTC()
	cmd := exec.CommandContext(ctx, binary,
		"audit", "system",
		"--cronjob",
		"--no-colors",
		"--usecwd",
		"--skip-plugins",
		"--plugindir", filepath.Join(runtimeDir, "plugins"),
		"--profile", profilePath,
		"--report-file", reportPath,
		"--log-file", logPath,
		"--auditor", "SECENTRAL",
	)
	cmd.Dir = runtimeDir
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C",
		"LC_ALL=C",
		"HOME=/root",
		"TMPDIR=" + runtimeDir,
		"TMP=" + runtimeDir,
		"TEMP=" + runtimeDir,
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return model.LynisScanResult{}, ctx.Err()
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return model.LynisScanResult{}, fmt.Errorf("Lynis audit exited with status %d", exitErr.ExitCode())
		}
		return model.LynisScanResult{}, errors.New("Lynis audit failed to start")
	}
	completed := time.Now().UTC()

	result, err := parseLynisReport(reportPath)
	if err != nil {
		return model.LynisScanResult{}, err
	}
	result.Status = "completed"
	result.StartedAt = started.Format(time.RFC3339)
	result.CompletedAt = completed.Format(time.RFC3339)
	result.DurationMS = completed.Sub(started).Milliseconds()
	result.OperatingMode = d.cfg.Mode.String()
	if result.Version == "" {
		result.Version = readLynisVersion(ctx, binary)
	}
	return result, nil
}

func findSafeLynisBinary() (string, error) {
	for _, candidate := range lynisBinaryCandidates {
		info, err := os.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("inspect Lynis binary: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fmt.Errorf("unsafe Lynis binary type at %s", candidate)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return "", errors.New("Lynis binary must be owned by root")
		}
		if info.Mode().Perm()&0o022 != 0 {
			return "", errors.New("Lynis binary must not be group/world writable")
		}
		return candidate, nil
	}
	return "", os.ErrNotExist
}

func findSafeLynisLayout() (string, string, error) {
	for _, candidate := range lynisLayoutCandidates {
		profileInfo, err := os.Lstat(candidate.profilePath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", "", fmt.Errorf("inspect Lynis profile: %w", err)
		}
		if err := validateLynisProfileInfo(candidate.profilePath, profileInfo); err != nil {
			return "", "", err
		}
		if err := validateLynisRuntimeRoot(candidate.runtimeRoot); err != nil {
			return "", "", err
		}
		return candidate.profilePath, candidate.runtimeRoot, nil
	}
	return "", "", os.ErrNotExist
}

func validateLynisRuntimeRoot(root string) error {
	for _, path := range []string{root, filepath.Join(root, "include"), filepath.Join(root, "db")} {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect Lynis runtime directory %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("unsafe Lynis runtime directory type at %s", path)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return fmt.Errorf("Lynis runtime directory must be owned by root: %s", path)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("Lynis runtime directory must not be group/world writable: %s", path)
		}
	}
	return nil
}

func createIsolatedLynisRuntime(stateDir, runtimeRoot string) (string, error) {
	if err := validateLynisRuntimeRoot(runtimeRoot); err != nil {
		return "", err
	}
	runtimeDir, err := os.MkdirTemp(stateDir, "runtime-*")
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(runtimeDir)
		}
	}()
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		return "", err
	}
	if err := ensureRootOnlyDirectory(runtimeDir); err != nil {
		return "", err
	}
	for _, name := range []string{"include", "db"} {
		target := filepath.Join(runtimeRoot, name)
		if err := os.Symlink(target, filepath.Join(runtimeDir, name)); err != nil {
			return "", err
		}
	}
	if err := os.Mkdir(filepath.Join(runtimeDir, "plugins"), 0o700); err != nil {
		return "", err
	}
	cleanup = false
	return runtimeDir, nil
}

func validateLynisProfileInfo(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe Lynis profile type at %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("Lynis profile must be owned by root")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("Lynis profile must not be group/world writable")
	}
	if info.Size() < 1 || info.Size() > maxLynisProfileBytes {
		return errors.New("Lynis profile size is outside the allowed bounds")
	}
	return nil
}

func readSafeLynisProfile(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("open Lynis profile")
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if err := validateLynisProfileInfo(path, info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxLynisProfileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() || int64(len(data)) > maxLynisProfileBytes {
		return nil, errors.New("Lynis profile changed while being prepared")
	}
	return data, nil
}

func createManagedLynisProfile(stateDir, sourcePath string) (string, error) {
	data, err := readSafeLynisProfile(sourcePath)
	if err != nil {
		return "", err
	}
	profile, err := os.CreateTemp(stateDir, "profile-*.prf")
	if err != nil {
		return "", err
	}
	profilePath := profile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(profilePath)
		}
	}()
	if err := profile.Chmod(0o600); err != nil {
		_ = profile.Close()
		return "", err
	}
	if _, err := profile.Write(data); err != nil {
		_ = profile.Close()
		return "", err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		if _, err := profile.WriteString("\n"); err != nil {
			_ = profile.Close()
			return "", err
		}
	}
	if _, err := profile.WriteString(lynisManagedProfileOverrides); err != nil {
		_ = profile.Close()
		return "", err
	}
	if err := profile.Sync(); err != nil {
		_ = profile.Close()
		return "", err
	}
	if err := profile.Close(); err != nil {
		return "", err
	}
	cleanup = false
	return profilePath, nil
}

func ensureRootOnlyDirectory(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("state path is not a real directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("state directory is not root-owned")
	}
	return os.Chmod(path, 0o700)
}

func readLynisVersion(ctx context.Context, binary string) string {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, binary, "show", "version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=/root"}
	output := &boundedCommandBuffer{limit: 16 * 1024}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Run(); err != nil {
		return ""
	}
	for _, token := range strings.Fields(output.String()) {
		trimmed := strings.Trim(token, "vV,;()[]")
		if looksLikeVersion(trimmed) {
			return boundedLynisText(trimmed, 64)
		}
	}
	return ""
}

func looksLikeVersion(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func lynisServiceActive(ctx context.Context) bool {
	_, active := lynisServiceState(ctx)
	return active
}

func lynisServiceState(ctx context.Context) (string, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output := &boundedCommandBuffer{limit: 4 * 1024}
	cmd := exec.CommandContext(probeCtx, "/bin/systemctl", "is-active", "lynis.service")
	cmd.Stdout = output
	cmd.Stderr = output
	_ = cmd.Run()
	state := strings.TrimSpace(output.String())
	if idx := strings.IndexByte(state, '\n'); idx >= 0 {
		state = state[:idx]
	}
	switch state {
	case "active", "activating", "reloading":
		return state, true
	case "inactive", "failed", "deactivating":
		return state, false
	default:
		return "not-found", false
	}
}

func lynisTimerState(ctx context.Context) (string, bool, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, "/bin/systemctl", "is-enabled", "lynis.timer")
	output := &boundedCommandBuffer{limit: 4 * 1024}
	cmd.Stdout = output
	cmd.Stderr = output
	_ = cmd.Run()
	state := strings.TrimSpace(output.String())
	if idx := strings.IndexByte(state, '\n'); idx >= 0 {
		state = state[:idx]
	}
	switch state {
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "alias":
		return state, true, false
	case "masked", "masked-runtime":
		return state, false, true
	case "disabled", "static", "indirect", "generated", "transient":
		return state, false, false
	default:
		return "not-found", false, false
	}
}

func parseLynisReport(path string) (model.LynisScanResult, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return model.LynisScanResult{}, errors.New("read Lynis report")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return model.LynisScanResult{}, errors.New("Lynis report is not a regular file")
	}
	if info.Size() < 1 || info.Size() > maxLynisReportBytes {
		return model.LynisScanResult{}, errors.New("Lynis report size is outside the allowed bounds")
	}
	file, err := os.Open(path)
	if err != nil {
		return model.LynisScanResult{}, errors.New("open Lynis report")
	}
	defer file.Close()

	result := model.LynisScanResult{
		HardeningIndex: -1,
		ReportBytes:    info.Size(),
		Findings:       []model.LynisFinding{},
		Report:         []model.LynisReportEntry{},
	}
	recognizedFields := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 256*1024)
	findingsTruncated := false
	reportTruncated := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		reportKey := boundedLynisReportKey(key)
		if reportKey != "" {
			if len(result.Report) < maxLynisReportEntries {
				result.Report = append(result.Report, model.LynisReportEntry{
					Key: reportKey, Value: boundedLynisText(value, maxLynisReportValueBytes),
				})
			} else {
				reportTruncated = true
			}
		}
		switch key {
		case "lynis_version":
			result.Version = boundedLynisText(value, 64)
			recognizedFields++
		case "hardening_index":
			result.HardeningIndex = boundedLynisInt(value, 0, 100)
			recognizedFields++
		case "lynis_tests_done":
			result.TestsPerformed = boundedLynisInt(value, 0, 100000)
			recognizedFields++
		case "warning[]", "suggestion[]":
			recognizedFields++
			kind := strings.TrimSuffix(key, "[]")
			if kind == "warning" {
				result.WarningCount++
			} else {
				result.SuggestionCount++
			}
			if len(result.Findings) >= maxLynisFindings {
				findingsTruncated = true
				continue
			}
			finding := parseLynisFinding(kind, value)
			if finding.Message == "" && finding.TestID == "" {
				continue
			}
			result.Findings = append(result.Findings, finding)
		}
	}
	if err := scanner.Err(); err != nil {
		return model.LynisScanResult{}, fmt.Errorf("parse Lynis report: %w", err)
	}
	if recognizedFields == 0 {
		return model.LynisScanResult{}, errors.New("Lynis report did not contain recognized audit fields")
	}
	var notices []string
	if findingsTruncated {
		notices = append(notices, fmt.Sprintf(
			"A lista foi limitada aos primeiros %d achados normalizados; as contagens preservam o total do relatório.",
			maxLynisFindings,
		))
	}
	if reportTruncated {
		notices = append(notices, fmt.Sprintf(
			"A visualização técnica foi limitada aos primeiros %d campos normalizados por segurança.",
			maxLynisReportEntries,
		))
	}
	result.Notice = strings.Join(notices, " ")
	return result, nil
}

func boundedLynisReportKey(value string) string {
	value = strings.TrimSpace(value)
	var builder strings.Builder
	for _, r := range value {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("_[]-.", r) {
			builder.WriteRune(r)
		}
		if builder.Len() >= 120 {
			break
		}
	}
	return builder.String()
}

func parseLynisFinding(kind, value string) model.LynisFinding {
	// Lynis emits TEST|MESSAGE|DETAILS|SOLUTION|. Real findings can contain an
	// unescaped pipe inside the payload. Only decompose an unambiguous record;
	// otherwise preserve the payload as message instead of mislabeling fields.
	parts := strings.Split(value, "|")
	if len(parts) == 5 && parts[4] == "" {
		return model.LynisFinding{
			Kind: kind, TestID: boundedLynisTestID(parts[0]),
			Message:  boundedLynisText(parts[1], maxLynisFieldBytes),
			Context:  boundedLynisText(parts[2], maxLynisFieldBytes),
			Solution: boundedLynisText(parts[3], maxLynisFieldBytes),
		}
	}
	if len(parts) == 4 {
		return model.LynisFinding{
			Kind: kind, TestID: boundedLynisTestID(parts[0]),
			Message:  boundedLynisText(parts[1], maxLynisFieldBytes),
			Context:  boundedLynisText(parts[2], maxLynisFieldBytes),
			Solution: boundedLynisText(parts[3], maxLynisFieldBytes),
		}
	}
	testID, payload, ok := strings.Cut(value, "|")
	if !ok {
		return model.LynisFinding{Kind: kind, Message: boundedLynisText(value, maxLynisFieldBytes)}
	}
	payload = strings.TrimSuffix(payload, "|")
	return model.LynisFinding{Kind: kind, TestID: boundedLynisTestID(testID), Message: boundedLynisText(payload, maxLynisFieldBytes)}
}

func boundedLynisTestID(value string) string {
	value = strings.TrimSpace(value)
	var builder strings.Builder
	for _, r := range value {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			builder.WriteRune(r)
		}
		if builder.Len() >= 80 {
			break
		}
	}
	return builder.String()
}

func boundedLynisText(value string, limit int) string {
	value = strings.TrimSpace(value)
	var builder strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			continue
		}
		if builder.Len()+len(string(r)) > limit {
			break
		}
		builder.WriteRune(r)
	}
	return strings.TrimSpace(builder.String())
}

func boundedLynisInt(value string, min, max int) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || parsed < min || parsed > max {
		return 0
	}
	return parsed
}
