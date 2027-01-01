package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/secentral/secentral/internal/model"
)

const (
	maxChkrootkitOutputBytes = 2 * 1024 * 1024
	maxChkrootkitStderrBytes = 256 * 1024
	maxChkrootkitConfigBytes = int64(256 * 1024)
	maxChkrootkitFindings    = 500
	maxChkrootkitFieldBytes  = 1600
)

const (
	chkrootkitBinaryPath  = "/usr/sbin/chkrootkit"
	chkrootkitRuntimeDir  = "/usr/lib/chkrootkit"
	chkrootkitConfigPath  = "/etc/chkrootkit/chkrootkit.conf"
	chkrootkitTrustedPath = "/usr/sbin:/usr/bin:/sbin:/bin"
)

var (
	errChkrootkitEmptyOutput             = errors.New("chkrootkit output is empty")
	errChkrootkitOutputTooLarge          = errors.New("chkrootkit output exceeds parser safety bounds")
	errChkrootkitUnrecognized            = errors.New("chkrootkit output did not contain recognized test records")
	errChkrootkitRuntimeDependency       = errors.New("chkrootkit runtime dependency unavailable")
	errChkrootkitNFSExclusionUnsupported = errors.New("chkrootkit NFS exclusion option is incompatible with the installed package")
)

// chkrootkit resolves external commands before it prints the first test record.
// SECENTRAL supports both Ubuntu and Debian families (including derivatives),
// whose repositories can ship different chkrootkit script generations. Older
// package revisions can use egrep/netstat directly; newer Debian patches derive
// egrep from grep, add xargs and can prefer ss. Keep the historical superset in
// the trusted PATH and let execution parsing handle package-specific behavior
// without weakening the PATH boundary.
var chkrootkitRequiredCommands = []string{
	"awk", "cut", "echo", "egrep", "grep", "find", "head", "id", "ls", "netstat", "ps", "sed", "strings", "uname", "xargs",
}

type strictCommandBuffer struct {
	mu        sync.Mutex
	buffer    bytes.Buffer
	limit     int
	truncated bool
}

func (w *strictCommandBuffer) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	original := len(data)
	remaining := w.limit - w.buffer.Len()
	if remaining <= 0 {
		w.truncated = true
		return original, nil
	}
	if len(data) > remaining {
		w.truncated = true
		data = data[:remaining]
	}
	_, _ = w.buffer.Write(data)
	return original, nil
}

func (w *strictCommandBuffer) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.buffer.Bytes()...)
}

func (w *strictCommandBuffer) Truncated() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncated
}

func (d *Dispatcher) chkrootkitStatus(ctx context.Context) (model.ChkrootkitRuntimeStatus, error) {
	status := model.ChkrootkitRuntimeStatus{
		TimerStatus:   "not-found",
		ServiceStatus: "not-found",
		DailyStatus:   "not-found",
		OperatingMode: d.cfg.Mode.String(),
		ObservedAt:    time.Now().UTC().Format(time.RFC3339),
	}

	if _, err := os.Lstat(chkrootkitBinaryPath); errors.Is(err, os.ErrNotExist) {
		status.IssueCode = "not_installed"
		status.IssueMessage = "chkrootkit não está instalado neste host."
		return status, nil
	} else if err != nil {
		status.IssueCode = "runtime_unavailable"
		status.IssueMessage = "Não foi possível verificar a instalação local do chkrootkit."
		return status, nil
	}
	status.Installed = true

	if err := validateChkrootkitRuntime(); err != nil {
		if errors.Is(err, errChkrootkitRuntimeDependency) {
			status.IssueCode = "runtime_dependency"
			status.IssueMessage = "Faltam utilitários locais necessários para executar o chkrootkit com o PATH restrito do SECENTRAL."
		} else {
			status.IssueCode = "runtime_integrity"
			status.IssueMessage = "A instalação local do chkrootkit não passou pela verificação de integridade do SECENTRAL."
		}
		return status, nil
	}

	status.Version = readChkrootkitVersion(ctx)
	status.TimerStatus, status.TimerEnabled, status.TimerMasked = chkrootkitUnitState(ctx, "chkrootkit.timer")
	status.ServiceStatus, _, status.ServiceMasked = chkrootkitUnitState(ctx, "chkrootkit.service")
	status.ServiceActive = chkrootkitServiceActive(ctx)
	status.DailyStatus, status.DailyEnabled, _ = chkrootkitDailyState()
	status.ScheduleSafe = status.TimerMasked && status.ServiceMasked && !status.ServiceActive && !status.DailyEnabled
	status.ScanRunning = chkrootkitScanLocked(&d.chkrootkitMu)

	switch {
	case status.ScanRunning:
		status.IssueCode = "scan_running"
		status.IssueMessage = "Uma varredura chkrootkit já está em execução."
	case !status.ScheduleSafe:
		status.IssueCode = "external_schedule_active"
		status.IssueMessage = "O agendamento externo do chkrootkit precisa permanecer desativado para o SECENTRAL executar varreduras sob demanda."
	default:
		status.Ready = true
	}
	return status, nil
}

func chkrootkitScanLocked(mu *sync.Mutex) bool {
	if mu.TryLock() {
		mu.Unlock()
		return false
	}
	return true
}

func (d *Dispatcher) runChkrootkitScan(ctx context.Context) (model.ChkrootkitScanResult, error) {
	if !d.chkrootkitMu.TryLock() {
		return model.ChkrootkitScanResult{}, errors.New("chkrootkit scan is already running")
	}
	defer d.chkrootkitMu.Unlock()

	if err := validateChkrootkitRuntime(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.ChkrootkitScanResult{}, errors.New("chkrootkit is not installed")
		}
		return model.ChkrootkitScanResult{}, err
	}
	timerState, timerEnabled, timerMasked := chkrootkitUnitState(ctx, "chkrootkit.timer")
	if timerEnabled || !timerMasked {
		return model.ChkrootkitScanResult{}, fmt.Errorf("chkrootkit.timer is %s; SECENTRAL requires it to be masked", timerState)
	}
	serviceState, _, serviceMasked := chkrootkitUnitState(ctx, "chkrootkit.service")
	if !serviceMasked {
		return model.ChkrootkitScanResult{}, fmt.Errorf("chkrootkit.service is %s; SECENTRAL requires it to be masked", serviceState)
	}
	if chkrootkitServiceActive(ctx) {
		return model.ChkrootkitScanResult{}, errors.New("another chkrootkit service scan is already active")
	}
	dailyState, dailyEnabled, err := chkrootkitDailyState()
	if err != nil {
		return model.ChkrootkitScanResult{}, errors.New("chkrootkit daily schedule state is unavailable")
	}
	if dailyEnabled {
		return model.ChkrootkitScanResult{}, fmt.Errorf("chkrootkit RUN_DAILY is %s; SECENTRAL requires daily scheduling to be disabled", dailyState)
	}

	if err := ensurePrivilegedStateDir(d.cfg.PrivilegedStateDir); err != nil {
		return model.ChkrootkitScanResult{}, fmt.Errorf("prepare privileged state: %w", err)
	}
	stateDir := filepath.Join(d.cfg.PrivilegedStateDir, "chkrootkit")
	if err := ensureRootOnlyDirectory(stateDir); err != nil {
		return model.ChkrootkitScanResult{}, fmt.Errorf("prepare chkrootkit state: %w", err)
	}
	runtimeDir, err := os.MkdirTemp(stateDir, "runtime-*")
	if err != nil {
		return model.ChkrootkitScanResult{}, errors.New("prepare chkrootkit runtime")
	}
	defer os.RemoveAll(runtimeDir)
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		return model.ChkrootkitScanResult{}, errors.New("secure chkrootkit runtime")
	}
	if err := ensureRootOnlyDirectory(runtimeDir); err != nil {
		return model.ChkrootkitScanResult{}, errors.New("secure chkrootkit runtime")
	}

	started := time.Now().UTC()
	stdout := &strictCommandBuffer{limit: maxChkrootkitOutputBytes}
	stderr := &strictCommandBuffer{limit: maxChkrootkitStderrBytes}
	cmd := exec.CommandContext(ctx, chkrootkitBinaryPath,
		"-n",
		"-p", chkrootkitTrustedPath,
	)
	cmd.Dir = chkrootkitRuntimeDir
	cmd.Env, err = chkrootkitExecutionEnvironment(runtimeDir, chkrootkitTrustedPath)
	if err != nil {
		return model.ChkrootkitScanResult{}, err
	}
	// Keep stdout and stderr separate. chkrootkit prints the canonical test
	// stream on stdout, while helpers may write diagnostics to stderr between
	// the prefix and outcome of a check. Merging both file descriptors into
	// one byte stream can corrupt otherwise parseable records.
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return model.ChkrootkitScanResult{}, ctx.Err()
	}
	exitCode := 0
	if runErr != nil {
		exitErr, ok := runErr.(*exec.ExitError)
		if !ok {
			return model.ChkrootkitScanResult{}, errors.New("chkrootkit scan failed to start")
		}
		exitCode = exitErr.ExitCode()
	}
	if stdout.Truncated() || stderr.Truncated() {
		return model.ChkrootkitScanResult{}, errors.New("chkrootkit output exceeded the safety limit")
	}
	completed := time.Now().UTC()

	stdoutRaw := stdout.Bytes()
	stderrRaw := stderr.Bytes()
	if exitCode != 0 && len(stdoutRaw) == 0 && chkrootkitNFSOptionCompatibilityFailure(stderrRaw) {
		return model.ChkrootkitScanResult{}, fmt.Errorf("%w: trusted grep/find bootstrap was rejected", errChkrootkitNFSExclusionUnsupported)
	}
	result, err := finalizeChkrootkitStreams(stdoutRaw, stderrRaw, exitCode)
	if err != nil {
		return model.ChkrootkitScanResult{}, err
	}
	result.Status = "completed"
	result.StartedAt = started.Format(time.RFC3339)
	result.CompletedAt = completed.Format(time.RFC3339)
	result.DurationMS = completed.Sub(started).Milliseconds()
	result.Version = readChkrootkitVersion(ctx)
	result.OperatingMode = d.cfg.Mode.String()
	result.OutputBytes = int64(len(stdoutRaw) + len(stderrRaw))
	return result, nil
}

func chkrootkitNFSOptionCompatibilityFailure(raw []byte) bool {
	return strings.EqualFold(strings.TrimSpace(string(raw)), "Invalid fstype: nfs")
}

// chkrootkitExecutionEnvironment seeds only the two command variables used by
// exclude_fstype while -n is parsed. Several Debian/Ubuntu-family revisions
// initialize those variables later in the script, which makes a valid -n fail
// before their normal trusted-command resolution. Pre-resolving grep/find from
// SECENTRAL's restricted PATH preserves -n and avoids any broader scan fallback.
func chkrootkitExecutionEnvironment(runtimeDir, pathValue string) ([]string, error) {
	grepPath, ok := chkrootkitExecutablePath("grep", pathValue)
	if !ok {
		return nil, fmt.Errorf("%w: grep", errChkrootkitRuntimeDependency)
	}
	findPath, ok := chkrootkitExecutablePath("find", pathValue)
	if !ok {
		return nil, fmt.Errorf("%w: find", errChkrootkitRuntimeDependency)
	}
	return []string{
		"PATH=" + pathValue,
		"LANG=C",
		"LC_ALL=C",
		"HOME=/root",
		"SHELL=/bin/sh",
		"TMPDIR=" + runtimeDir,
		"TMP=" + runtimeDir,
		"TEMP=" + runtimeDir,
		"egrep=" + grepPath + " -E",
		"find=" + findPath,
	}, nil
}

const minChkrootkitCompletedTests = 20

// finalizeChkrootkitOutput deliberately separates process status from scan
// semantics. Some distro-packaged chkrootkit releases can return a small
// non-zero shell status even after printing a complete, parseable full scan.
// SECENTRAL accepts that compatibility case only when the normalized output
// contains enough checks plus an end-of-suite marker. Truncated/partial output,
// large/fatal exit codes, and unparseable output remain failures.
func finalizeChkrootkitOutput(raw []byte, exitCode int) (model.ChkrootkitScanResult, error) {
	return finalizeChkrootkitStreams(raw, nil, exitCode)
}

// finalizeChkrootkitStreams parses the scanner data channel independently from
// diagnostics. A small number of distro wrappers/tools can place the structured
// report on stderr, so stderr is a compatibility fallback only when stdout did
// not contain a valid chkrootkit report. The streams are never concatenated.
func finalizeChkrootkitStreams(stdoutRaw, stderrRaw []byte, exitCode int) (model.ChkrootkitScanResult, error) {
	parsedRaw := stdoutRaw
	result, err := parseChkrootkitOutput(stdoutRaw)
	if err != nil && len(stderrRaw) > 0 {
		stderrResult, stderrErr := parseChkrootkitOutput(stderrRaw)
		if stderrErr == nil {
			result = stderrResult
			parsedRaw = stderrRaw
			err = nil
		} else if len(stdoutRaw) == 0 {
			// When the scanner aborts before producing stdout, keep the stderr
			// parser failure as the most representative structural diagnosis.
			err = stderrErr
		}
	}
	if err != nil {
		diagnostic := fmt.Sprintf("stdout[%s] stderr[%s]", describeChkrootkitOutput(stdoutRaw), describeChkrootkitOutput(stderrRaw))
		if exitCode != 0 {
			if chkrootkitStartupDependencyFailure(stderrRaw) {
				return model.ChkrootkitScanResult{}, fmt.Errorf("%w; shape=%s", errChkrootkitRuntimeDependency, diagnostic)
			}
			return model.ChkrootkitScanResult{}, fmt.Errorf("chkrootkit scan exited with status %d before valid output: %w; shape=%s", exitCode, err, diagnostic)
		}
		return model.ChkrootkitScanResult{}, fmt.Errorf("%w; shape=%s", err, diagnostic)
	}
	if exitCode == 0 {
		return result, nil
	}
	if exitCode < 0 || exitCode > 2 || !chkrootkitOutputLooksComplete(parsedRaw, result.TestsChecked) {
		return model.ChkrootkitScanResult{}, fmt.Errorf("chkrootkit scan exited with status %d before a complete result", exitCode)
	}

	notice := fmt.Sprintf("O chkrootkit retornou código de saída %d após produzir uma varredura estruturada completa; o SECENTRAL preservou o resultado normalizado e registrou esta condição de compatibilidade.", exitCode)
	if result.Notice == "" {
		result.Notice = notice
	} else {
		result.Notice = result.Notice + " " + notice
	}
	return result, nil
}

func chkrootkitOutputLooksComplete(raw []byte, testsChecked int) bool {
	if testsChecked < minChkrootkitCompletedTests {
		return false
	}
	// These checks live at the tail of the full chkrootkit suite across the
	// distro releases supported by SECENTRAL. Requiring one of them prevents a
	// process that aborted after only a handful of valid records from being
	// mistaken for a completed scan.
	terminalTests := map[string]struct{}{
		"OSX_RSPLUG": {},
		"chkutmp":    {},
		"z2":         {},
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 256*1024)
	for scanner.Scan() {
		line := sanitizeChkrootkitLine(scanner.Text())
		test, outcome, _, ok := parseChkrootkitRecordLine(line)
		if !ok {
			continue
		}
		if _, terminal := terminalTests[test]; terminal && !strings.EqualFold(strings.TrimSpace(outcome), "started") {
			return true
		}
	}
	return false
}

func validateChkrootkitRuntime() error {
	if err := validateRootOwnedRegularFile(chkrootkitBinaryPath, true); err != nil {
		return err
	}
	if err := validateRootOwnedDirectory(chkrootkitRuntimeDir); err != nil {
		return err
	}
	entries, err := os.ReadDir(chkrootkitRuntimeDir)
	if err != nil {
		return fmt.Errorf("read chkrootkit runtime: %w", err)
	}
	if len(entries) == 0 {
		return errors.New("chkrootkit runtime directory is empty")
	}
	for _, entry := range entries {
		path := filepath.Join(chkrootkitRuntimeDir, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe chkrootkit helper symlink: %s", entry.Name())
		}
		if entry.IsDir() {
			if err := validateRootOwnedDirectory(path); err != nil {
				return err
			}
			continue
		}
		if err := validateRootOwnedRegularFile(path, false); err != nil {
			return err
		}
	}
	if err := validateChkrootkitCommandPath(chkrootkitTrustedPath, chkrootkitRequiredCommands); err != nil {
		return err
	}
	return nil
}

func validateChkrootkitCommandPath(pathValue string, required []string) error {
	for _, command := range required {
		if !chkrootkitExecutableAvailable(command, pathValue) {
			return fmt.Errorf("%w: %s", errChkrootkitRuntimeDependency, command)
		}
	}
	return nil
}

func chkrootkitExecutableAvailable(command, pathValue string) bool {
	_, ok := chkrootkitExecutablePath(command, pathValue)
	return ok
}

func chkrootkitExecutablePath(command, pathValue string) (string, bool) {
	if command == "" || filepath.Base(command) != command {
		return "", false
	}
	for _, dir := range strings.Split(pathValue, ":") {
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		path := filepath.Join(dir, command)
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return path, true
		}
	}
	return "", false
}

func validateRootOwnedRegularFile(path string, requireExecutable bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil {
		return fmt.Errorf("inspect trusted file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe trusted file type at %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("trusted file must be owned by root: %s", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("trusted file must not be group/world writable: %s", path)
	}
	if requireExecutable && info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("trusted executable is not executable: %s", path)
	}
	return nil
}

func validateRootOwnedDirectory(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil {
		return fmt.Errorf("inspect trusted directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("unsafe trusted directory type at %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("trusted directory must be owned by root: %s", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("trusted directory must not be group/world writable: %s", path)
	}
	return nil
}

func readChkrootkitVersion(ctx context.Context) string {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output := &strictCommandBuffer{limit: 8 * 1024}
	cmd := exec.CommandContext(probeCtx, chkrootkitBinaryPath, "-V")
	cmd.Dir = chkrootkitRuntimeDir
	cmd.Env = []string{"PATH=" + chkrootkitTrustedPath, "LANG=C", "LC_ALL=C", "HOME=/root", "SHELL=/bin/sh"}
	cmd.Stdout = output
	cmd.Stderr = output
	runErr := cmd.Run()
	if probeCtx.Err() != nil || output.Truncated() {
		return ""
	}
	if runErr != nil {
		exitErr, ok := runErr.(*exec.ExitError)
		// Several Debian/Ubuntu-family chkrootkit packages print -V and exit 1.
		// Accept only that packaging quirk; execution/start failures
		// and other statuses still invalidate the probe.
		if !ok || exitErr.ExitCode() != 1 {
			return ""
		}
	}
	return parseChkrootkitVersionOutput(output.Bytes())
}

func parseChkrootkitVersionOutput(raw []byte) string {
	for _, token := range strings.Fields(string(raw)) {
		candidate := strings.Trim(token, "vV,;()[]")
		if looksLikeChkrootkitVersion(candidate) {
			return boundedChkrootkitText(candidate, 64)
		}
	}
	return ""
}

func looksLikeChkrootkitVersion(value string) bool {
	if len(value) < 3 || len(value) > 32 || value[0] < '0' || value[0] > '9' || !strings.Contains(value, ".") {
		return false
	}
	for _, r := range value {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '.' || r == '-' || r == '_' || r == '+' {
			continue
		}
		return false
	}
	return true
}

func chkrootkitServiceActive(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, "/bin/systemctl", "is-active", "--quiet", "chkrootkit.service")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run() == nil
}

func chkrootkitUnitState(ctx context.Context, unit string) (string, bool, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output := &strictCommandBuffer{limit: 4 * 1024}
	cmd := exec.CommandContext(probeCtx, "/bin/systemctl", "is-enabled", unit)
	cmd.Stdout = output
	cmd.Stderr = output
	_ = cmd.Run()
	state := strings.TrimSpace(string(output.Bytes()))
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

func chkrootkitDailyState() (string, bool, error) {
	info, err := os.Lstat(chkrootkitConfigPath)
	if errors.Is(err, os.ErrNotExist) {
		return "missing", true, nil
	}
	if err != nil {
		return "unknown", true, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "unsafe", true, nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 || info.Size() < 1 || info.Size() > maxChkrootkitConfigBytes {
		return "unsafe", true, nil
	}
	fd, err := syscall.Open(chkrootkitConfigPath, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "unknown", true, err
	}
	file := os.NewFile(uintptr(fd), chkrootkitConfigPath)
	if file == nil {
		_ = syscall.Close(fd)
		return "unknown", true, errors.New("open chkrootkit config")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxChkrootkitConfigBytes+1))
	if err != nil || int64(len(data)) > maxChkrootkitConfigBytes {
		return "unknown", true, errors.New("read chkrootkit config")
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "RUN_DAILY=") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "RUN_DAILY="))
		value = strings.Trim(value, "\"'")
		switch strings.ToLower(value) {
		case "false", "no", "0":
			return "disabled", false, nil
		case "true", "yes", "1":
			return "enabled", true, nil
		default:
			return "unknown", true, nil
		}
	}
	return "unknown", true, nil
}

type chkrootkitTestResult struct {
	test   string
	search bool
	lines  []string
}

func parseChkrootkitOutput(raw []byte) (model.ChkrootkitScanResult, error) {
	if len(raw) == 0 {
		return model.ChkrootkitScanResult{}, errChkrootkitEmptyOutput
	}
	if len(raw) > maxChkrootkitOutputBytes {
		return model.ChkrootkitScanResult{}, errChkrootkitOutputTooLarge
	}
	result := model.ChkrootkitScanResult{Findings: []model.ChkrootkitFinding{}}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 256*1024)
	var current *chkrootkitTestResult
	truncatedFindings := false
	flush := func() {
		if current == nil {
			return
		}
		message := boundedChkrootkitText(strings.Join(current.lines, " "), maxChkrootkitFieldBytes)
		kind, class := classifyChkrootkitOutcome(message, current.search)
		if class == "wrapper" {
			current = nil
			return
		}
		result.TestsChecked++
		switch class {
		case "clean":
			result.CleanCount++
		case "signal":
			result.SignalCount++
		case "incomplete":
			result.IncompleteCount++
		}
		if kind != "" && class != "clean" {
			if len(result.Findings) < maxChkrootkitFindings {
				result.Findings = append(result.Findings, model.ChkrootkitFinding{
					Kind: kind, Test: boundedChkrootkitText(current.test, 96), Message: message,
				})
			} else {
				truncatedFindings = true
			}
		}
		current = nil
	}

	for scanner.Scan() {
		line := sanitizeChkrootkitLine(scanner.Text())
		if line == "" {
			continue
		}
		if test, outcome, search, ok := parseChkrootkitRecordLine(line); ok {
			flush()
			current = &chkrootkitTestResult{test: test, search: search}
			if outcome != "" {
				current.lines = append(current.lines, outcome)
			}
			continue
		}
		if current != nil {
			current.lines = append(current.lines, line)
			if len(current.lines) > 20 {
				current.lines = current.lines[:20]
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return model.ChkrootkitScanResult{}, fmt.Errorf("parse chkrootkit output: %w", err)
	}
	flush()
	if result.TestsChecked == 0 {
		return model.ChkrootkitScanResult{}, errChkrootkitUnrecognized
	}
	if truncatedFindings {
		result.Notice = fmt.Sprintf("A lista foi limitada aos primeiros %d sinais/incompletudes normalizados; as contagens preservam o total por teste.", maxChkrootkitFindings)
	}
	return result, nil
}

func parseChkrootkitRecordLine(line string) (string, string, bool, bool) {
	rest, search, ok := parseChkrootkitRecordPrefix(line)
	if !ok {
		return "", "", false, false
	}
	test, outcome, ok := splitChkrootkitRecord(rest)
	if !ok {
		return "", "", false, false
	}
	return test, outcome, search, true
}

func parseChkrootkitRecordPrefix(line string) (string, bool, bool) {
	line = strings.TrimSpace(line)
	lower := strings.ToLower(line)
	prefixes := []struct {
		prefix string
		search bool
	}{
		{prefix: "checking ", search: false},
		{prefix: "checking:", search: false},
		{prefix: "searching for ", search: true},
		{prefix: "searching ", search: true},
	}
	for _, candidate := range prefixes {
		if strings.HasPrefix(lower, candidate.prefix) {
			return strings.TrimSpace(line[len(candidate.prefix):]), candidate.search, true
		}
	}
	return "", false, false
}

func splitChkrootkitRecord(rest string) (string, string, bool) {
	rest = strings.TrimSpace(rest)
	for _, separator := range []string{"...", "…"} {
		if idx := strings.Index(rest, separator); idx >= 0 {
			test := normalizeChkrootkitTestName(rest[:idx])
			if test == "" {
				return "", "", false
			}
			return test, strings.TrimSpace(rest[idx+len(separator):]), true
		}
	}

	// Some wrappers format the quoted test without the traditional three-dot
	// separator. Preserve compatibility without accepting arbitrary status
	// lines: the test must still be explicitly quoted after Checking.
	if test, tail, ok := splitQuotedChkrootkitTest(rest); ok {
		tail = strings.TrimSpace(strings.TrimLeft(tail, ".:-"))
		return test, tail, true
	}
	return "", "", false
}

func normalizeChkrootkitTestName(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, "`'\"‘’“” ")
	return boundedChkrootkitText(value, 96)
}

func splitQuotedChkrootkitTest(value string) (string, string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", "", false
	}
	closers := map[rune]rune{'`': '\'', '\'': '\'', '"': '"', '‘': '’', '“': '”'}
	runes := []rune(value)
	closer, ok := closers[runes[0]]
	if !ok {
		return "", "", false
	}
	for idx := 1; idx < len(runes); idx++ {
		if runes[idx] != closer {
			continue
		}
		test := normalizeChkrootkitTestName(string(runes[1:idx]))
		if test == "" {
			return "", "", false
		}
		return test, string(runes[idx+1:]), true
	}
	return "", "", false
}

func classifyChkrootkitOutcome(message string, search bool) (string, string) {
	lower := strings.ToLower(message)
	upper := strings.ToUpper(message)
	trimmed := strings.TrimSpace(lower)
	if trimmed == "started" || trimmed == "finished" {
		return "", "wrapper"
	}
	if strings.Contains(lower, "not infected") || strings.Contains(lower, "no suspect files") ||
		strings.Contains(lower, "no suspicious") || strings.Contains(lower, "no packet sniffer") ||
		strings.Contains(lower, "nothing found") {
		return "", "clean"
	}
	if strings.Contains(lower, "not tested") {
		return "not_tested", "incomplete"
	}
	if strings.Contains(lower, "not found") {
		if search {
			return "", "clean"
		}
		return "not_found", "incomplete"
	}
	if strings.Contains(upper, "INFECTED") {
		return "infected_indicator", "signal"
	}
	if strings.Contains(lower, "vulnerable but disabled") {
		return "vulnerable_disabled", "signal"
	}
	if strings.Contains(upper, "PACKET SNIFFER") {
		return "packet_sniffer", "signal"
	}
	if strings.Contains(upper, "WARNING") {
		return "warning", "signal"
	}
	if strings.Contains(lower, "suspicious") || strings.Contains(lower, "suspect") {
		return "suspicious", "signal"
	}
	return "", "neutral"
}

func sanitizeChkrootkitLine(value string) string {
	value = stripChkrootkitTerminalEscapes(value)
	value = strings.TrimPrefix(value, "\uFEFF")
	value = strings.ReplaceAll(value, "\x00", "")
	value = strings.ReplaceAll(value, "\u00a0", " ")
	value = strings.Map(func(r rune) rune {
		if r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, value)
	return strings.TrimSpace(value)
}

func stripChkrootkitTerminalEscapes(value string) string {
	var out strings.Builder
	for i := 0; i < len(value); {
		if value[i] != 0x1b {
			out.WriteByte(value[i])
			i++
			continue
		}
		i++
		if i >= len(value) {
			break
		}
		if value[i] == '[' {
			i++
			for i < len(value) {
				b := value[i]
				i++
				if b >= 0x40 && b <= 0x7e {
					break
				}
			}
			continue
		}
		// Skip one-byte non-CSI escape sequences.
		i++
	}
	return out.String()
}

// describeChkrootkitOutput returns structural metadata only. It deliberately
// avoids raw command text, file names and paths so parser failures can be
// diagnosed in the privileged journal without crossing the IPC/privacy
// boundary established for chkrootkit output.
func describeChkrootkitOutput(raw []byte) string {
	if len(raw) == 0 {
		return "bytes=0,lines=0,checking=0,searching=0,rootdir=false,usage=false,shell_error=false,missing_command=false"
	}
	lines := 0
	checking := 0
	searching := 0
	rootdir := false
	usage := false
	shellError := false
	missingCommand := false
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 256*1024)
	for scanner.Scan() {
		line := strings.ToLower(sanitizeChkrootkitLine(scanner.Text()))
		if line == "" {
			continue
		}
		lines++
		if strings.Contains(line, "checking ") || strings.Contains(line, "checking:") {
			checking++
		}
		if strings.Contains(line, "searching for ") || strings.HasPrefix(line, "searching ") {
			searching++
		}
		rootdir = rootdir || strings.Contains(line, "rootdir is")
		usage = usage || strings.Contains(line, "usage:") || strings.Contains(line, "invalid option") || strings.Contains(line, "unknown option")
		missingCommand = missingCommand || strings.Contains(line, "can't find") || strings.Contains(line, "cannot find") || strings.Contains(line, "command not found") || strings.Contains(line, ": not found")
		shellError = shellError || missingCommand || strings.Contains(line, "syntax error") || strings.Contains(line, "cannot open") || strings.Contains(line, "can't exec") || strings.Contains(line, "permission denied") || strings.Contains(line, "operation not permitted")
	}
	return fmt.Sprintf("bytes=%d,lines=%d,checking=%d,searching=%d,rootdir=%t,usage=%t,shell_error=%t,missing_command=%t", len(raw), lines, checking, searching, rootdir, usage, shellError, missingCommand)
}

func chkrootkitStartupDependencyFailure(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	text := strings.ToLower(string(raw))
	return strings.Contains(text, "can't find") ||
		strings.Contains(text, "cannot find") ||
		strings.Contains(text, "can't exec") ||
		strings.Contains(text, "command not found") ||
		strings.Contains(text, ": not found")
}

func boundedChkrootkitText(value string, maxBytes int) string {
	value = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) || r == '\t' {
			return r
		}
		return -1
	}, value))
	if len(value) <= maxBytes {
		return value
	}
	value = value[:maxBytes]
	for len(value) > 0 && !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return strings.TrimSpace(value) + "…"
}
