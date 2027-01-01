package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/secentral/secentral/internal/model"
)

const (
	maxTetragonLogReadBytes = int64(4 << 20)
	maxTetragonLogSize      = int64(512 << 20)
	maxTetragonEventLine    = 256 << 10
)

var (
	tetragonEventLogPath = "/var/log/tetragon/tetragon.log"
	tetragonSocketPath   = "/var/run/tetragon/tetragon.sock"
	tetragonBTFPath      = "/sys/kernel/btf/vmlinux"
	tetragonBPFFSPath    = "/sys/fs/bpf"
	tetragonLockdownPath = "/sys/kernel/security/lockdown"
	tetragonKernelPath   = "/proc/sys/kernel/osrelease"
	tetragonBinaryPaths  = []string{"/usr/bin/tetragon", "/usr/local/bin/tetragon"}
	tetraBinaryPaths     = []string{"/usr/bin/tetra", "/usr/local/bin/tetra"}
)

func (d *Dispatcher) tetragonOverview(ctx context.Context) (model.TetragonOverview, error) {
	now := time.Now().UTC()
	overview := model.TetragonOverview{
		Runtime: model.TetragonRuntimeStatus{
			ServiceStatus: "not_installed",
			OperatingMode: string(d.cfg.Mode),
			ObservedAt:    now.Format(time.RFC3339Nano),
		},
		Compatibility: make([]model.TetragonCompatibilityCheck, 0, 6),
		Policies:      make([]model.TetragonPolicyStatus, 0, len(tetragonManagedPolicies)+1),
		Warnings:      make([]string, 0, 2),
	}

	tetragonPath, installed := executablePath("tetragon")
	overview.Runtime.Installed = installed
	if installed {
		version, versionErr := boundedCommand(ctx, tetragonPath, "--version")
		if versionErr == nil {
			overview.Runtime.Version = firstCommandLine(version)
		} else {
			overview.Warnings = append(overview.Warnings, "O binário Tetragon foi encontrado, mas sua versão não pôde ser confirmada.")
		}
	}
	_, overview.TetraAvailable = executablePath("tetra")

	if info, err := d.sysd.InspectService(ctx, "tetragon"); err == nil {
		overview.Runtime.ServiceStatus = info.Status
		if enabled, enabledErr := d.sysd.ServiceEnabled(ctx, "tetragon"); enabledErr == nil {
			overview.Runtime.ServiceEnabled = enabled
		} else {
			overview.Warnings = append(overview.Warnings, "Não foi possível confirmar se o serviço Tetragon inicia com o sistema.")
		}
	} else if installed {
		overview.Runtime.ServiceStatus = "unknown"
		overview.Warnings = append(overview.Warnings, "O binário Tetragon foi encontrado, mas a unidade systemd não pôde ser inspecionada.")
	}

	if info, err := os.Stat(tetragonSocketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
		overview.Runtime.SocketAvailable = true
	}
	if info, err := os.Stat(tetragonEventLogPath); err == nil && info.Mode().IsRegular() {
		overview.Runtime.EventLogReady = true
		overview.Runtime.EventLogBytes = info.Size()
	}

	overview.Compatibility = append(overview.Compatibility,
		kernelCompatibilityCheck(),
		btfCompatibilityCheck(),
		bpffsCompatibilityCheck(),
		lockdownCompatibilityCheck(),
		architectureCompatibilityCheck(),
		binaryCompatibilityCheck(installed, overview.TetraAvailable),
	)
	overview.Policies = tetragonPolicyStatuses(installed, overview.Runtime.ServiceStatus)
	return overview, nil
}

func executablePath(name string) (string, bool) {
	var candidates []string
	switch name {
	case "tetragon":
		candidates = tetragonBinaryPaths
	case "tetra":
		candidates = tetraBinaryPaths
	default:
		return "", false
	}
	for _, path := range candidates {
		if err := validateRootOwnedRegularFile(path, true); err == nil {
			return path, true
		}
	}
	return "", false
}

func boundedCommand(ctx context.Context, path string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, path, args...)
	output := &boundedCommandBuffer{limit: settingsCommandOutputLimit}
	command.Stdout = output
	command.Stderr = output
	err := command.Run()
	return output.String(), err
}

func firstCommandLine(text string) string {
	lines := commandLines(text)
	if len(lines) == 0 {
		return ""
	}
	return truncateTetragonText(lines[0], 240)
}

func kernelCompatibilityCheck() model.TetragonCompatibilityCheck {
	release, err := os.ReadFile(tetragonKernelPath)
	if err != nil {
		return model.TetragonCompatibilityCheck{ID: "kernel", Label: "Kernel Linux 4.19+", Status: "unknown", Detail: "Não foi possível identificar a versão do kernel."}
	}
	version := strings.TrimSpace(string(release))
	major, minor, parsed := parseKernelVersion(version)
	if !parsed {
		return model.TetragonCompatibilityCheck{ID: "kernel", Label: "Kernel Linux 4.19+", Status: "unknown", Detail: "Versão do kernel não reconhecida: " + truncateTetragonText(version, 120)}
	}
	if major > 4 || (major == 4 && minor >= 19) {
		return model.TetragonCompatibilityCheck{ID: "kernel", Label: "Kernel Linux 4.19+", Status: "pass", Detail: "Kernel " + version + " atende ao requisito mínimo."}
	}
	return model.TetragonCompatibilityCheck{ID: "kernel", Label: "Kernel Linux 4.19+", Status: "fail", Detail: "Kernel " + version + " é anterior ao mínimo suportado."}
}

func parseKernelVersion(value string) (int, int, bool) {
	parts := strings.SplitN(strings.TrimSpace(value), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, majorErr := strconv.Atoi(parts[0])
	minor, minorErr := strconv.Atoi(parts[1])
	return major, minor, majorErr == nil && minorErr == nil && major >= 0 && minor >= 0
}

func btfCompatibilityCheck() model.TetragonCompatibilityCheck {
	info, err := os.Stat(tetragonBTFPath)
	if err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		return model.TetragonCompatibilityCheck{ID: "btf", Label: "BTF do kernel", Status: "pass", Detail: "BTF disponível em /sys/kernel/btf/vmlinux."}
	}
	if errors.Is(err, os.ErrNotExist) {
		return model.TetragonCompatibilityCheck{ID: "btf", Label: "BTF do kernel", Status: "fail", Detail: "BTF não foi encontrado em /sys/kernel/btf/vmlinux."}
	}
	return model.TetragonCompatibilityCheck{ID: "btf", Label: "BTF do kernel", Status: "unknown", Detail: "Não foi possível verificar o BTF do kernel."}
}

func bpffsCompatibilityCheck() model.TetragonCompatibilityCheck {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(tetragonBPFFSPath, &stat); err != nil {
		return model.TetragonCompatibilityCheck{ID: "bpffs", Label: "Sistema de arquivos BPF", Status: "fail", Detail: "bpffs não está montado em /sys/fs/bpf."}
	}
	if stat.Type != unix.BPF_FS_MAGIC {
		return model.TetragonCompatibilityCheck{ID: "bpffs", Label: "Sistema de arquivos BPF", Status: "warning", Detail: "/sys/fs/bpf existe, mas não foi identificado como bpffs."}
	}
	return model.TetragonCompatibilityCheck{ID: "bpffs", Label: "Sistema de arquivos BPF", Status: "pass", Detail: "bpffs está montado em /sys/fs/bpf."}
}

func lockdownCompatibilityCheck() model.TetragonCompatibilityCheck {
	data, err := os.ReadFile(tetragonLockdownPath)
	if errors.Is(err, os.ErrNotExist) {
		return model.TetragonCompatibilityCheck{ID: "lockdown", Label: "Kernel Lockdown", Status: "pass", Detail: "Kernel Lockdown não está exposto neste sistema."}
	}
	if err != nil {
		return model.TetragonCompatibilityCheck{ID: "lockdown", Label: "Kernel Lockdown", Status: "unknown", Detail: "Não foi possível consultar o modo Kernel Lockdown."}
	}
	value := strings.ToLower(string(data))
	if strings.Contains(value, "[confidentiality]") {
		return model.TetragonCompatibilityCheck{ID: "lockdown", Label: "Kernel Lockdown", Status: "fail", Detail: "O modo confidentiality impede o carregamento de programas eBPF pelo Tetragon."}
	}
	return model.TetragonCompatibilityCheck{ID: "lockdown", Label: "Kernel Lockdown", Status: "pass", Detail: "Nenhum bloqueio confidentiality foi detectado."}
}

func architectureCompatibilityCheck() model.TetragonCompatibilityCheck {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return model.TetragonCompatibilityCheck{ID: "architecture", Label: "Arquitetura", Status: "pass", Detail: runtime.GOARCH + " é suportada pelos pacotes oficiais."}
	default:
		return model.TetragonCompatibilityCheck{ID: "architecture", Label: "Arquitetura", Status: "warning", Detail: runtime.GOARCH + " exige validação manual antes da instalação."}
	}
}

func binaryCompatibilityCheck(tetragonAvailable, tetraAvailable bool) model.TetragonCompatibilityCheck {
	if !tetragonAvailable {
		return model.TetragonCompatibilityCheck{ID: "binary", Label: "Pacote Tetragon", Status: "warning", Detail: "Tetragon ainda não está instalado; o diagnóstico de pré-requisitos continua disponível."}
	}
	if !tetraAvailable {
		return model.TetragonCompatibilityCheck{ID: "binary", Label: "Pacote Tetragon", Status: "warning", Detail: "O serviço foi encontrado, mas a ferramenta tetra não está disponível para executar as sondas."}
	}
	return model.TetragonCompatibilityCheck{ID: "binary", Label: "Pacote Tetragon", Status: "pass", Detail: "Binários tetragon e tetra disponíveis para observação e diagnóstico."}
}

func (d *Dispatcher) runTetragonProbe(ctx context.Context, request model.TetragonProbeRequest) (model.TetragonProbeResult, error) {
	path, available := executablePath("tetra")
	result := model.TetragonProbeResult{
		Config:     model.TetragonProbeCommand{Available: available},
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if !available {
		result.Config.Output = []string{"A ferramenta tetra não está instalada."}
		return result, nil
	}
	configOutput, configErr := boundedCommand(ctx, path, "probe", "config")
	result.Config.Success = configErr == nil
	result.Config.Output = commandLines(configOutput)
	if configErr != nil && len(result.Config.Output) == 0 {
		result.Config.Output = []string{"tetra probe config falhou sem saída de diagnóstico."}
	}
	if !request.Runtime {
		return result, nil
	}
	runtimeOutput, runtimeErr := boundedCommand(ctx, path, "probe")
	runtimeResult := &model.TetragonProbeCommand{
		Available: true,
		Success:   runtimeErr == nil,
		Output:    commandLines(runtimeOutput),
	}
	if runtimeErr != nil && len(runtimeResult.Output) == 0 {
		runtimeResult.Output = []string{"tetra probe falhou sem saída de diagnóstico."}
	}
	result.Runtime = runtimeResult
	return result, nil
}

func (d *Dispatcher) tetragonEvents(_ context.Context, request model.TetragonEventQuery) (model.TetragonEventPage, error) {
	request = normalizeTetragonEventQuery(request)
	page := model.TetragonEventPage{
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		SinceMinutes: request.SinceMinutes,
		Limit:        request.Limit,
		Events:       make([]model.TetragonEvent, 0, request.Limit),
	}
	file, info, err := openTetragonEventLog(tetragonEventLogPath)
	if errors.Is(err, os.ErrNotExist) {
		page.Warning = "O log JSON do Tetragon ainda não está disponível. Inicie o serviço depois de concluir os requisitos."
		return page, nil
	}
	if err != nil {
		page.Warning = "Não foi possível ler o log JSON do Tetragon com segurança."
		return page, nil
	}
	defer file.Close()
	page.LogAvailable = true
	page.LogBytes = info.Size()
	if info.Size() > maxTetragonLogSize {
		page.Warning = "O log excede o limite de leitura da tela; somente a parte mais recente foi considerada."
	}
	start := info.Size() - maxTetragonLogReadBytes
	if start > 0 {
		if _, err := file.Seek(start, io.SeekStart); err != nil {
			return page, fmt.Errorf("seek Tetragon log: %w", err)
		}
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), maxTetragonEventLine)
	if start > 0 {
		// The first fragment can begin in the middle of a JSON line.
		_ = scanner.Scan()
	}
	since := time.Now().UTC().Add(-time.Duration(request.SinceMinutes) * time.Minute)
	for scanner.Scan() {
		event, ok := normalizeTetragonEvent(scanner.Bytes())
		if !ok || !tetragonEventMatches(event, request.Category, since) {
			continue
		}
		page.Events = append(page.Events, event)
		if len(page.Events) > request.Limit {
			page.Events = page.Events[1:]
		}
	}
	if err := scanner.Err(); err != nil {
		page.Warning = "Parte do log atual excede o limite seguro por evento e foi ignorada."
	}
	return page, nil
}

func normalizeTetragonEventQuery(request model.TetragonEventQuery) model.TetragonEventQuery {
	if request.SinceMinutes < 1 {
		request.SinceMinutes = 60
	}
	if request.SinceMinutes > 1_440 {
		request.SinceMinutes = 1_440
	}
	if request.Limit < 1 {
		request.Limit = 100
	}
	if request.Limit > 200 {
		request.Limit = 200
	}
	request.Category = strings.ToLower(strings.TrimSpace(request.Category))
	return request
}

func openTetragonEventLog(path string) (*os.File, os.FileInfo, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, nil, os.ErrNotExist
		}
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, errors.New("Tetragon event log is not a regular file")
	}
	return file, info, nil
}

func normalizeTetragonEvent(line []byte) (model.TetragonEvent, bool) {
	var raw map[string]any
	if err := json.Unmarshal(line, &raw); err != nil {
		return model.TetragonEvent{}, false
	}
	eventType, payload := tetragonEventPayload(raw)
	if eventType == "" {
		return model.TetragonEvent{}, false
	}
	process := nestedTetragonObject(payload, "process")
	if len(process) == 0 {
		process = nestedTetragonObject(payload, "parent")
	}
	binary := tetragonString(process["binary"])
	arguments := redactTetragonText(tetragonString(process["arguments"]))
	detailParts := make([]string, 0, 3)
	if binary != "" {
		detailParts = append(detailParts, binary)
	}
	if arguments != "" {
		detailParts = append(detailParts, arguments)
	}
	if function := tetragonString(payload["function_name"]); function != "" {
		detailParts = append(detailParts, function)
	} else if policy := tetragonString(payload["policy_name"]); policy != "" {
		detailParts = append(detailParts, "política: "+policy)
	}
	timestamp := tetragonString(raw["time"])
	if _, err := time.Parse(time.RFC3339Nano, timestamp); err != nil {
		timestamp = ""
	}
	return model.TetragonEvent{
		Timestamp: timestamp,
		Category:  tetragonEventCategory(eventType, payload),
		EventType: eventType,
		Process:   truncateTetragonText(binary, 320),
		PID:       tetragonInt(process["pid"]),
		UID:       tetragonInt(process["uid"]),
		Detail:    truncateTetragonText(strings.Join(detailParts, " · "), 900),
	}, true
}

func tetragonEventPayload(raw map[string]any) (string, map[string]any) {
	for _, key := range []string{"process_exec", "process_exit", "process_kprobe", "process_tracepoint", "process_loader", "process_lsm", "process_uprobe", "process_usdt", "rate_limit_info"} {
		if payload, ok := raw[key].(map[string]any); ok {
			return key, payload
		}
	}
	return "", nil
}

func tetragonEventCategory(eventType string, payload map[string]any) string {
	switch eventType {
	case "process_exec", "process_exit":
		return "process"
	}
	semantic := strings.ToLower(strings.Join([]string{eventType, tetragonString(payload["function_name"]), tetragonString(payload["policy_name"])}, " "))
	switch {
	case strings.Contains(semantic, "file"), strings.Contains(semantic, "open"), strings.Contains(semantic, "write"):
		return "file"
	case strings.Contains(semantic, "capabil"), strings.Contains(semantic, "cred"), strings.Contains(semantic, "privileg"):
		return "privilege"
	case strings.Contains(semantic, "bpf"), strings.Contains(semantic, "module"), strings.Contains(semantic, "kernel"):
		return "ebpf"
	case strings.Contains(semantic, "socket"), strings.Contains(semantic, "connect"), strings.Contains(semantic, "accept"):
		return "network"
	default:
		return "other"
	}
}

func tetragonEventMatches(event model.TetragonEvent, category string, since time.Time) bool {
	if category != "" && category != "all" && event.Category != category {
		return false
	}
	if event.Timestamp == "" {
		return false
	}
	timestamp, err := time.Parse(time.RFC3339Nano, event.Timestamp)
	return err == nil && !timestamp.Before(since)
}

func nestedTetragonObject(value map[string]any, key string) map[string]any {
	result, _ := value[key].(map[string]any)
	return result
}

func tetragonString(value any) string {
	text, _ := value.(string)
	return truncateTetragonText(text, 1_200)
}

func tetragonInt(value any) int {
	maxInt := uint64(^uint(0) >> 1)
	switch typed := value.(type) {
	case float64:
		if typed >= 0 && typed <= float64(maxInt) {
			return int(typed)
		}
	case json.Number:
		parsed, _ := typed.Int64()
		if parsed >= 0 && uint64(parsed) <= maxInt {
			return int(parsed)
		}
	}
	return 0
}

func redactTetragonText(value string) string {
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, value)
	for _, marker := range []string{"password", "passwd", "token", "secret", "api_key", "api-key", "apikey", "authorization", "bearer", "sshpass"} {
		value = redactTetragonMarker(value, marker)
	}
	return truncateTetragonText(strings.TrimSpace(value), 900)
}

func redactTetragonMarker(value, marker string) string {
	lower := strings.ToLower(value)
	start := 0
	for {
		index := strings.Index(lower[start:], marker)
		if index < 0 {
			return value
		}
		index += start
		end := index + len(marker)
		for end < len(value) && (value[end] == ' ' || value[end] == '\t' || value[end] == '=' || value[end] == ':') {
			end++
		}
		if marker == "authorization" && strings.HasPrefix(strings.ToLower(value[end:]), "bearer") {
			end += len("bearer")
			for end < len(value) && (value[end] == ' ' || value[end] == '\t') {
				end++
			}
		}
		secretEnd := end
		for secretEnd < len(value) && value[secretEnd] != ' ' && value[secretEnd] != '\t' && value[secretEnd] != '\n' {
			secretEnd++
		}
		if secretEnd > end {
			value = value[:end] + "[REDACTED]" + value[secretEnd:]
			lower = strings.ToLower(value)
			start = end + len("[REDACTED]")
			continue
		}
		start = end
		if start >= len(value) {
			return value
		}
	}
}

func truncateTetragonText(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "…"
}
