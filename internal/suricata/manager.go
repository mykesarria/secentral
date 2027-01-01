// Package suricata contains the privileged, deterministic Suricata
// integration used by the Net-Daemon. It never accepts command names or rule
// source identifiers outside the built-in allowlist.
package suricata

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/model"
	configtemplate "github.com/secentral/secentral/internal/template"
)

const maxCommandOutput = 16 * 1024

const (
	managedLocalRulesBegin = "# BEGIN SECENTRAL MANAGED OBSERVABILITY RULES"
	managedLocalRulesEnd   = "# END SECENTRAL MANAGED OBSERVABILITY RULES"
)

const managedLocalRules = `# BEGIN SECENTRAL MANAGED OBSERVABILITY RULES
# Informational canary: proves the IDS can observe the DNS-over-TLS path used by Unbound.
alert tcp $HOME_NET any -> $EXTERNAL_NET 853 (msg:"SECENTRAL INFO DNS over TLS observado"; flow:to_server; classtype:misc-activity; sid:9900001; rev:1; threshold: type limit, track by_dst, count 1, seconds 300;)
# END SECENTRAL MANAGED OBSERVABILITY RULES
`

var managedRuleArtifacts = []string{
	"suricata.rules",
	"local.rules",
	"classification.config",
	"reference.config",
}

var allowedSources = map[string]struct{}{
	"et/open":                  {},
	"abuse.ch/feodotracker":    {},
	"abuse.ch/sslbl-blacklist": {},
	"abuse.ch/urlhaus":         {},
	"oisf/trafficid":           {},
	"ptrules/open":             {},
}

var (
	binaryOnce          sync.Once
	binaryInstalled     bool
	binaryVersion       string
	binaryNFQSupported  bool
	ruleCacheMu         sync.Mutex
	ruleCacheKey        string
	ruleCacheCount      int
	ruleCacheBlockCount int
	alertCacheMu        sync.Mutex
	alertFileCache      = make(map[string]cachedAlertFile)
)

type cachedAlertFile struct {
	size       int64
	modified   int64
	prefix     string
	compressed bool
	pending    []byte
	alerts     []model.SuricataAlert
	fileInfo   os.FileInfo
}

type Paths struct {
	ConfigFile    string
	RulesDir      string
	LogDir        string
	EVEFile       string
	Environment   string
	ServiceDropIn string
}

func DefaultPaths() Paths {
	return Paths{
		ConfigFile:    "/etc/suricata/suricata-secentral.yaml",
		RulesDir:      "/var/lib/suricata/rules",
		LogDir:        "/var/log/secentral",
		EVEFile:       "/var/log/secentral/suricata-eve.json",
		Environment:   "/etc/secentral/suricata.env",
		ServiceDropIn: "/etc/systemd/system/suricata.service.d/secentral.conf",
	}
}

func ValidateConfig(config model.SuricataConfig) error {
	if config.Mode != "ids" && config.Mode != "ips" {
		return errors.New("Suricata mode must be ids or ips")
	}
	if config.Profile != "essential" && config.Profile != "balanced" &&
		config.Profile != "strict" && config.Profile != "custom" {
		return errors.New("invalid Suricata protection profile")
	}
	if config.Mode == "ids" && !validInterfaceName(config.Interface) {
		return errors.New("invalid Suricata capture interface")
	}
	if config.Mode == "ips" && config.Interface != "" && !validInterfaceName(config.Interface) {
		return errors.New("invalid Suricata capture interface")
	}
	if len(config.HomeNetworks) == 0 || len(config.HomeNetworks) > 32 {
		return errors.New("HOME_NET must contain between 1 and 32 networks")
	}
	for _, network := range config.HomeNetworks {
		if _, err := netip.ParsePrefix(strings.TrimSpace(network)); err != nil {
			return fmt.Errorf("invalid HOME_NET network %q", network)
		}
	}
	if config.MaxPending < 256 || config.MaxPending > 65535 {
		return errors.New("max pending packets must be between 256 and 65535")
	}
	return nil
}

func WriteConfig(config model.SuricataConfig, paths Paths) error {
	if err := ValidateConfig(config); err != nil {
		return err
	}
	binary, err := exec.LookPath("suricata")
	if err != nil {
		return errors.New("Suricata is not installed")
	}
	for _, directory := range []string{
		filepath.Dir(paths.ConfigFile), paths.RulesDir, paths.LogDir,
		filepath.Dir(paths.Environment), filepath.Dir(paths.ServiceDropIn),
	} {
		if err := os.MkdirAll(directory, 0755); err != nil {
			return fmt.Errorf("create Suricata directory %s: %w", directory, err)
		}
	}
	localRules := filepath.Join(paths.RulesDir, "local.rules")
	if err := ensureManagedLocalRules(localRules); err != nil {
		return fmt.Errorf("prepare local Suricata rules: %w", err)
	}
	if err := ensureRuleSupportFiles(paths.RulesDir); err != nil {
		return err
	}

	if err := writeEngineConfig(config, paths, paths.ConfigFile, paths.RulesDir); err != nil {
		return fmt.Errorf("write Suricata configuration: %w", err)
	}

	captureArgs := "--af-packet"
	if config.Mode == "ips" {
		captureArgs = "-q 0"
	}
	envContents := []byte("SURICATA_CAPTURE_ARGS=\"" + captureArgs + "\"\n")
	if err := atomicWrite(paths.Environment, envContents, 0640); err != nil {
		return fmt.Errorf("write Suricata environment: %w", err)
	}
	serviceDropIn := fmt.Sprintf(`[Unit]
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=
ExecReload=
ExecStop=
RuntimeDirectory=suricata
RuntimeDirectoryMode=0755
ExecStart=%s --init-errors-fatal -c %s --pidfile /run/suricata.pid --set unix-command.enabled=yes --set unix-command.filename=%s %s
# Capture mode is written directly into ExecStart. Do not rely on environment
# expansion here: a missing EnvironmentFile silently leaves Suricata without
# --af-packet/-q and it exits after printing CLI usage.
# A failed managed start must be reported to the web operation immediately.
# The Manager owns explicit starts and boot autostart reconciliation; systemd
# restart loops would hide the original failure and hold the operation open.
Restart=no
RestartSec=10s
KillSignal=SIGTERM
TimeoutStopSec=45s
`, binary, paths.ConfigFile, controlSocketConfigValue, captureArgs)
	if err := atomicWrite(paths.ServiceDropIn, []byte(serviceDropIn), 0644); err != nil {
		return fmt.Errorf("write Suricata systemd override: %w", err)
	}
	return nil
}

func mergeManagedLocalRules(contents []byte) ([]byte, error) {
	text := string(contents)
	if strings.TrimSpace(text) == "" {
		text = "# SECENTRAL local Suricata rules\n"
	}
	if start := strings.Index(text, managedLocalRulesBegin); start >= 0 {
		endRelative := strings.Index(text[start:], managedLocalRulesEnd)
		if endRelative < 0 {
			return nil, errors.New("managed local Suricata rule block is incomplete")
		}
		end := start + endRelative + len(managedLocalRulesEnd)
		for end < len(text) && (text[end] == '\r' || text[end] == '\n') {
			end++
		}
		text = text[:start] + text[end:]
	}
	text = strings.TrimRight(text, "\r\n")
	if text != "" {
		text += "\n\n"
	}
	text += managedLocalRules
	return []byte(text), nil
}

func ensureManagedLocalRules(path string) error {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		contents = []byte("# SECENTRAL local Suricata rules\n")
	} else if err != nil {
		return err
	}
	merged, err := mergeManagedLocalRules(contents)
	if err != nil {
		return err
	}
	return atomicWrite(path, merged, 0640)
}

func writeEngineConfig(config model.SuricataConfig, paths Paths, configPath, rulesDir string) error {
	homeNet := strings.Join(cleanNetworks(config.HomeNetworks), ",")
	return configtemplate.WriteSuricataConfig(configtemplate.SuricataConfig{
		Mode:        config.Mode,
		Interface:   config.Interface,
		NFQueueNum:  0,
		RulesDir:    rulesDir,
		LogDir:      paths.LogDir,
		HomeNetwork: homeNet,
		MaxPending:  config.MaxPending,
	}, configPath)
}

func ensureRuleSupportFiles(directory string) error {
	for _, name := range []string{"classification.config", "reference.config"} {
		destination := filepath.Join(directory, name)
		if _, err := os.Stat(destination); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect Suricata %s: %w", name, err)
		}
		contents, err := os.ReadFile(filepath.Join("/etc/suricata", name))
		if errors.Is(err, os.ErrNotExist) {
			contents = []byte("# SECENTRAL seed " + name + " -- refreshed by suricata-update\n")
		} else if err != nil {
			return fmt.Errorf("read distro Suricata %s: %w", name, err)
		}
		if err := atomicWrite(destination, contents, 0640); err != nil {
			return fmt.Errorf("create Suricata %s: %w", name, err)
		}
	}
	return nil
}

// PrepareConfig writes and validates a candidate configuration. If Suricata
// rejects it, the previously working files are restored before the error is
// returned, so an unsuccessful UI save cannot poison the next service start.
func PrepareConfig(ctx context.Context, config model.SuricataConfig, paths Paths) error {
	_, err := PrepareConfigWithRollback(ctx, config, paths)
	return err
}

// PrepareConfigWithRollback returns a rollback closure after the candidate has
// passed `suricata -T`. Callers that subsequently restart/reload the live engine
// can restore the previous on-disk LKG if the runtime transition fails.
func PrepareConfigWithRollback(ctx context.Context, config model.SuricataConfig, paths Paths) (func() error, error) {
	type backup struct {
		path        string
		contents    []byte
		permissions os.FileMode
		existed     bool
	}
	backups := make([]backup, 0, 4)
	for _, path := range []string{paths.ConfigFile, paths.Environment, paths.ServiceDropIn, filepath.Join(paths.RulesDir, "local.rules")} {
		item := backup{path: path, permissions: 0644}
		if filepath.Base(path) == "local.rules" {
			item.permissions = 0640
		}
		if info, err := os.Stat(path); err == nil {
			item.existed = true
			item.permissions = info.Mode().Perm()
			contents, readErr := os.ReadFile(path)
			if readErr != nil {
				return nil, fmt.Errorf("backup current Suricata file %s: %w", path, readErr)
			}
			item.contents = contents
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("inspect current Suricata file %s: %w", path, err)
		}
		backups = append(backups, item)
	}
	restore := func() error {
		var restoreErrors []error
		for _, item := range backups {
			if item.existed {
				if err := atomicWrite(item.path, item.contents, item.permissions); err != nil {
					restoreErrors = append(restoreErrors, fmt.Errorf("restore %s: %w", item.path, err))
				}
				continue
			}
			if err := os.Remove(item.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				restoreErrors = append(restoreErrors, fmt.Errorf("remove candidate %s: %w", item.path, err))
			}
		}
		return errors.Join(restoreErrors...)
	}
	if err := WriteConfig(config, paths); err != nil {
		if restoreErr := restore(); restoreErr != nil {
			return nil, fmt.Errorf("%w; restore previous Suricata files: %v", err, restoreErr)
		}
		return nil, err
	}
	if err := TestConfig(ctx, paths.ConfigFile); err != nil {
		if restoreErr := restore(); restoreErr != nil {
			return nil, fmt.Errorf("%w; restore previous Suricata files: %v", err, restoreErr)
		}
		return nil, err
	}
	return restore, nil
}

func TestConfig(ctx context.Context, path string) error {
	if _, err := exec.LookPath("suricata"); err != nil {
		return errors.New("Suricata is not installed")
	}
	cmd := exec.CommandContext(ctx, "suricata", "-T", "--init-errors-fatal", "-c", path)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Suricata rejected the configuration: %s", boundedOutput(output))
	}
	return nil
}

// UpdateRules builds a complete candidate ruleset outside the live directory,
// validates it with Suricata itself, and only then atomically replaces the
// merged production file. The returned rollback function remains valid until
// the caller has restarted the service successfully.
func UpdateRules(
	ctx context.Context,
	enabled []string,
	config model.SuricataConfig,
	paths Paths,
) (model.SuricataRulesUpdateResult, func() error, error) {
	if _, err := exec.LookPath("suricata-update"); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, errors.New("suricata-update is not installed")
	}
	if err := ValidateConfig(config); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, err
	}
	enabledSet := make(map[string]struct{}, len(enabled))
	for _, source := range enabled {
		if _, ok := allowedSources[source]; !ok {
			return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("unsupported Suricata rule source %q", source)
		}
		enabledSet[source] = struct{}{}
	}
	if len(enabledSet) == 0 {
		return model.SuricataRulesUpdateResult{}, nil, errors.New("at least one Suricata rule source must be enabled")
	}
	parentDir := filepath.Dir(paths.RulesDir)
	if err := os.MkdirAll(parentDir, 0750); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, err
	}
	stagingDir, err := os.MkdirTemp(parentDir, ".secentral-rules-")
	if err != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("create candidate rules directory: %w", err)
	}
	defer os.RemoveAll(stagingDir)
	if err := os.Chmod(stagingDir, 0750); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, err
	}

	localRulesPath := filepath.Join(paths.RulesDir, "local.rules")
	localRules, err := os.ReadFile(localRulesPath)
	if errors.Is(err, os.ErrNotExist) {
		localRules = []byte("# SECENTRAL local Suricata rules\n")
	} else if err != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("read local Suricata rules: %w", err)
	}
	localRules, err = mergeManagedLocalRules(localRules)
	if err != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("prepare managed local Suricata rules: %w", err)
	}
	if err := atomicWrite(filepath.Join(stagingDir, "local.rules"), localRules, 0640); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("stage local Suricata rules: %w", err)
	}
	for _, name := range []string{"classification.config", "reference.config"} {
		contents, readErr := os.ReadFile(filepath.Join(paths.RulesDir, name))
		if errors.Is(readErr, os.ErrNotExist) {
			contents, readErr = os.ReadFile(filepath.Join("/etc/suricata", name))
		}
		if errors.Is(readErr, os.ErrNotExist) {
			contents = []byte("# SECENTRAL seed " + name + " -- refreshed by suricata-update\n")
		} else if readErr != nil {
			return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("stage Suricata %s: %w", name, readErr)
		}
		if err := atomicWrite(filepath.Join(stagingDir, name), contents, 0640); err != nil {
			return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("stage Suricata %s: %w", name, err)
		}
	}
	candidateConfig := filepath.Join(stagingDir, "suricata-candidate.yaml")
	if err := writeEngineConfig(config, paths, candidateConfig, stagingDir); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("write candidate Suricata configuration: %w", err)
	}
	dropConfig := filepath.Join(stagingDir, "drop.conf")
	if err := atomicWrite(dropConfig, []byte(dropPolicy(config)), 0640); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("write candidate IPS action policy: %w", err)
	}
	disableConfig := filepath.Join(stagingDir, "disable.conf")
	if err := atomicWrite(disableConfig, []byte(disabledRulesPolicy()), 0640); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("write candidate compatibility policy: %w", err)
	}

	type artifactBackup struct {
		path        string
		contents    []byte
		permissions os.FileMode
		existed     bool
	}
	backups := make([]artifactBackup, 0, len(managedRuleArtifacts))
	for _, name := range managedRuleArtifacts {
		item := artifactBackup{path: filepath.Join(paths.RulesDir, name), permissions: 0640}
		contents, readErr := os.ReadFile(item.path)
		if readErr == nil {
			item.existed = true
			item.contents = contents
			if info, statErr := os.Stat(item.path); statErr == nil {
				item.permissions = info.Mode().Perm()
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("backup current Suricata %s: %w", name, readErr)
		}
		backups = append(backups, item)
	}
	rollbackRules := func() error {
		var firstErr error
		for _, item := range backups {
			if item.existed {
				if err := atomicWrite(item.path, item.contents, item.permissions); err != nil && firstErr == nil {
					firstErr = fmt.Errorf("restore %s: %w", filepath.Base(item.path), err)
				}
				continue
			}
			if err := os.Remove(item.path); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = fmt.Errorf("remove new %s: %w", filepath.Base(item.path), err)
			}
		}
		return firstErr
	}

	currentCount, _, currentCountErr := CountRuleActions(paths.RulesDir)
	if currentCountErr != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("inspect current Suricata ruleset: %w", currentCountErr)
	}

	var combined bytes.Buffer
	warnings := make([]string, 0, 8)
	if err := runUpdateCommand(ctx, &combined, "update-sources"); err != nil {
		// Debian/Ubuntu ship a bundled source index. TLS interception can prevent
		// refreshing the online catalog even though sources from the local catalog
		// remain usable. Do not make the whole IDS update depend on catalog freshness.
		warnings = appendUniqueString(warnings, "O catálogo online do suricata-update não pôde ser renovado; o SECENTRAL usará apenas fontes presentes no catálogo local e preservará o último ruleset válido.")
	}
	availableSources, catalogKnown, catalogErr := discoverAvailableSources(ctx, &combined)
	if catalogErr != nil {
		warnings = appendUniqueString(warnings, "O catálogo local do suricata-update não pôde ser enumerado; as fontes serão validadas individualmente antes da atualização.")
	}
	allSources := make([]string, 0, len(allowedSources))
	for source := range allowedSources {
		allSources = append(allSources, source)
	}
	sort.Strings(allSources)
	effectiveEnabled := 0
	for _, source := range allSources {
		_, requested := enabledSet[source]
		if catalogKnown {
			if _, available := availableSources[source]; !available {
				if requested {
					warnings = appendUniqueString(warnings, fmt.Sprintf("Fonte selecionada %s não está disponível no catálogo local do suricata-update e foi ignorada nesta atualização; renove o catálogo quando houver acesso ao índice OISF.", source))
				}
				continue
			}
		}
		action := "disable-source"
		if requested {
			action = "enable-source"
		}
		if err := runUpdateCommand(ctx, &combined, action, source); err != nil {
			if isUnknownSuricataSourceError(err) {
				if requested {
					warnings = appendUniqueString(warnings, fmt.Sprintf("Fonte selecionada %s não existe no catálogo local do suricata-update e foi ignorada nesta atualização.", source))
				}
				continue
			}
			return model.SuricataRulesUpdateResult{}, nil, err
		}
		if requested {
			effectiveEnabled++
		}
	}
	if effectiveEnabled == 0 {
		return model.SuricataRulesUpdateResult{}, nil, errors.New("nenhuma das fontes de regras selecionadas está disponível no catálogo local do suricata-update")
	}
	if err := runUpdateCommand(ctx, &combined,
		"--no-reload", "--no-test",
		"--suricata-conf", candidateConfig,
		"--disable-conf", disableConfig,
		"--drop-conf", dropConfig,
		"--output", stagingDir,
	); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, err
	}
	feedWarnings := detectSuricataUpdateWarnings(combined.String())
	for _, warning := range feedWarnings {
		warnings = appendUniqueString(warnings, warning)
	}
	degraded := len(warnings) > 0
	if err := TestConfig(ctx, candidateConfig); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("new rule set failed validation before activation: %w", err)
	}
	count, blockingCount, err := CountRuleActions(stagingDir)
	if err != nil {
		return model.SuricataRulesUpdateResult{}, nil, err
	}
	if count == 0 {
		return model.SuricataRulesUpdateResult{}, nil, errors.New("candidate Suricata ruleset contains no active rules")
	}
	if degraded && currentCount >= 1000 && count*2 < currentCount {
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf(
			"candidate Suricata ruleset shrank from %d to %d rules while rule feeds were degraded; previous rules preserved",
			currentCount, count,
		)
	}
	candidateArtifacts := make(map[string][]byte, len(managedRuleArtifacts))
	for _, name := range managedRuleArtifacts {
		contents, readErr := os.ReadFile(filepath.Join(stagingDir, name))
		if readErr != nil {
			return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("read validated candidate %s: %w", name, readErr)
		}
		candidateArtifacts[name] = contents
	}
	if err := os.MkdirAll(paths.RulesDir, 0750); err != nil {
		return model.SuricataRulesUpdateResult{}, nil, err
	}
	for _, name := range managedRuleArtifacts {
		if err := atomicWrite(filepath.Join(paths.RulesDir, name), candidateArtifacts[name], 0640); err != nil {
			rollbackErr := rollbackRules()
			if rollbackErr != nil {
				return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("activate validated %s: %w; rollback failed: %v", name, err, rollbackErr)
			}
			return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("activate validated %s: %w", name, err)
		}
	}
	if err := TestConfig(ctx, paths.ConfigFile); err != nil {
		rollbackErr := rollbackRules()
		if rollbackErr != nil {
			return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("production validation failed: %w; rollback failed: %v", err, rollbackErr)
		}
		return model.SuricataRulesUpdateResult{}, nil, fmt.Errorf("production validation failed and rules were rolled back: %w", err)
	}
	return model.SuricataRulesUpdateResult{
		RuleCount:         count,
		BlockingRuleCount: blockingCount,
		UpdatedAt:         time.Now().UTC(),
		Output:            boundedOutput(combined.Bytes()),
		Warnings:          warnings,
		Degraded:          degraded,
	}, rollbackRules, nil
}

func ReadCaptureStats(path string, now time.Time) (model.SuricataCaptureRuntime, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return model.SuricataCaptureRuntime{}, nil
	}
	if err != nil {
		return model.SuricataCaptureRuntime{}, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return model.SuricataCaptureRuntime{}, err
	}
	const tailBytes int64 = 4 * 1024 * 1024
	start := stat.Size() - tailBytes
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return model.SuricataCaptureRuntime{}, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	if start > 0 && scanner.Scan() {
		// First line can be a partial JSON record.
	}
	var latest model.SuricataCaptureRuntime
	for scanner.Scan() {
		var event struct {
			Timestamp string `json:"timestamp"`
			EventType string `json:"event_type"`
			Stats     struct {
				Decoder struct {
					Pkts uint64 `json:"pkts"`
				} `json:"decoder"`
				Capture struct {
					KernelPackets uint64 `json:"kernel_packets"`
					KernelDrops   uint64 `json:"kernel_drops"`
				} `json:"capture"`
				Detect struct {
					Alert uint64 `json:"alert"`
				} `json:"detect"`
			} `json:"stats"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil || event.EventType != "stats" {
			continue
		}
		observedAt, err := parseEVETimestamp(event.Timestamp)
		if err != nil {
			continue
		}
		latest.Available = true
		latest.StatsAt = &observedAt
		latest.DecoderPackets = event.Stats.Decoder.Pkts
		latest.KernelPackets = event.Stats.Capture.KernelPackets
		latest.KernelDrops = event.Stats.Capture.KernelDrops
		latest.EngineAlerts = event.Stats.Detect.Alert
	}
	if err := scanner.Err(); err != nil {
		return model.SuricataCaptureRuntime{}, err
	}
	if latest.StatsAt != nil {
		age := now.Sub(latest.StatsAt.UTC())
		latest.Fresh = age >= -5*time.Second && age <= 45*time.Second
	}
	return latest, nil
}

func detectSuricataUpdateWarnings(output string) []string {
	lower := strings.ToLower(output)
	warnings := make([]string, 0, 2)
	if strings.Contains(lower, "failed to fetch") || strings.Contains(lower, "failed to download") {
		warnings = append(warnings, "Uma ou mais fontes externas de regras não puderam ser baixadas; o conjunto validado usa fallback local/distribuição quando disponível.")
	}
	if strings.Contains(lower, "no index exists") || strings.Contains(lower, "will use bundled") || strings.Contains(lower, "using bundled") {
		warnings = appendUniqueString(warnings, "O catálogo online do suricata-update não está disponível; foi usado o catálogo empacotado no sistema.")
	}
	return warnings
}

func appendUniqueString(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	for _, current := range values {
		if current == value {
			return values
		}
	}
	return append(values, value)
}

func Inspect(paths Paths, limit int) (installed bool, version string, nfqSupported bool, valid bool, configError string, ruleCount int, blockingRuleCount int, alerts []model.SuricataAlert) {
	installed, version, nfqSupported = Capabilities()
	if installed {
		if _, err := os.Stat(paths.ConfigFile); err == nil {
			valid = true
		} else {
			configError = "Configuração gerenciada do Suricata não encontrada: " + err.Error()
		}
	}
	ruleCount, blockingRuleCount, _ = CountRuleActions(paths.RulesDir)
	alerts, _ = ReadAlerts(paths.EVEFile, limit)
	return
}

func Capabilities() (installed bool, version string, nfqSupported bool) {
	binaryOnce.Do(func() {
		binary, err := exec.LookPath("suricata")
		if err != nil {
			return
		}
		binaryInstalled = true
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if output, commandErr := exec.CommandContext(ctx, binary, "--build-info").Output(); commandErr == nil {
			buildInfo := string(output)
			binaryVersion = parseVersion(buildInfo)
			binaryNFQSupported = supportsNFQ(buildInfo)
		}
	})
	return binaryInstalled, binaryVersion, binaryNFQSupported
}

func CountRules(directory string) (int, error) {
	total, _, err := CountRuleActions(directory)
	return total, err
}

func CountRuleActions(directory string) (total int, blocking int, err error) {
	files, err := filepath.Glob(filepath.Join(directory, "*.rules"))
	if err != nil {
		return 0, 0, err
	}
	var fingerprint strings.Builder
	for _, path := range files {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return 0, 0, statErr
		}
		fingerprint.WriteString(path)
		fingerprint.WriteByte(':')
		fingerprint.WriteString(strconv.FormatInt(info.Size(), 10))
		fingerprint.WriteByte(':')
		fingerprint.WriteString(strconv.FormatInt(info.ModTime().UnixNano(), 10))
		fingerprint.WriteByte(';')
	}
	cacheKey := fingerprint.String()
	ruleCacheMu.Lock()
	if cacheKey == ruleCacheKey {
		count := ruleCacheCount
		blockCount := ruleCacheBlockCount
		ruleCacheMu.Unlock()
		return count, blockCount, nil
	}
	ruleCacheMu.Unlock()

	for _, path := range files {
		file, err := os.Open(path)
		if err != nil {
			return 0, 0, err
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			switch fields[0] {
			case "alert", "pass":
				total++
			case "drop", "reject", "rejectsrc", "rejectdst", "rejectboth":
				total++
				blocking++
			}
		}
		scanErr := scanner.Err()
		_ = file.Close()
		if scanErr != nil {
			return 0, 0, scanErr
		}
	}
	ruleCacheMu.Lock()
	ruleCacheKey = cacheKey
	ruleCacheCount = total
	ruleCacheBlockCount = blocking
	ruleCacheMu.Unlock()
	return total, blocking, nil
}

func ReadAlerts(path string, limit int) ([]model.SuricataAlert, error) {
	if limit < 1 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return []model.SuricataAlert{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	const tailBytes int64 = 4 * 1024 * 1024
	start := stat.Size() - tailBytes
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	if start > 0 && scanner.Scan() {
		// The first record can be a partial JSON line.
	}
	alerts := make([]model.SuricataAlert, 0, limit)
	for scanner.Scan() {
		var event eveEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil || event.EventType != "alert" {
			continue
		}
		timestamp, err := parseEVETimestamp(event.Timestamp)
		if err != nil {
			// Never expose Go's year-one zero value in the dashboard. Suricata's
			// normal EVE offsets with and without a colon are both accepted below;
			// records outside those formats are malformed and are skipped.
			continue
		}
		alerts = append(alerts, model.SuricataAlert{
			Timestamp: timestamp, SignatureID: event.Alert.SignatureID,
			Signature: event.Alert.Signature, Category: event.Alert.Category,
			Severity: event.Alert.Severity, Action: normalizeAction(event.Alert.Action, event.Verdict.Action),
			SourceIP: event.SourceIP, SourcePort: event.SourcePort,
			DestIP: event.DestIP, DestPort: event.DestPort,
			Protocol: event.Protocol, AppProtocol: event.AppProtocol,
			Interface: event.Interface,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(alerts) > limit {
		alerts = alerts[len(alerts)-limit:]
	}
	for left, right := 0, len(alerts)-1; left < right; left, right = left+1, right-1 {
		alerts[left], alerts[right] = alerts[right], alerts[left]
	}
	return alerts, nil
}

// QueryAlerts reads the current EVE file and the rotations managed by the
// SECENTRAL logrotate policy. File snapshots are cached and regular files are
// consumed incrementally, avoiding a full 50 MiB rescan on every UI refresh.
// The files themselves remain the source of truth, so alerts survive browser,
// Manager and Net-Daemon restarts for as long as log retention keeps them.
func QueryAlerts(path string, query model.SuricataAlertQuery) (model.SuricataAlertPage, error) {
	if query.Since.IsZero() || query.Until.IsZero() || !query.Since.Before(query.Until) {
		return model.SuricataAlertPage{}, errors.New("invalid Suricata alert time range")
	}
	if query.Limit < 1 || query.Limit > 1000 {
		return model.SuricataAlertPage{}, errors.New("Suricata alert page limit must be between 1 and 1000")
	}
	if query.Offset < 0 {
		return model.SuricataAlertPage{}, errors.New("Suricata alert offset cannot be negative")
	}

	files, err := discoverEVEFiles(path)
	if err != nil {
		return model.SuricataAlertPage{}, err
	}
	all := make([]model.SuricataAlert, 0)
	for _, file := range files {
		alerts, readErr := cachedEVEAlerts(file)
		if readErr != nil {
			return model.SuricataAlertPage{}, fmt.Errorf("read EVE alerts from %s: %w", file, readErr)
		}
		all = append(all, alerts...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		return all[i].Timestamp.After(all[j].Timestamp)
	})

	severity := strings.ToLower(strings.TrimSpace(query.Severity))
	action := strings.ToLower(strings.TrimSpace(query.Action))
	search := strings.ToLower(strings.TrimSpace(query.Search))
	filtered := make([]model.SuricataAlert, 0, len(all))
	periodTotal, periodBlocked := 0, 0
	type alertIdentity struct {
		timestamp            int64
		signatureID          int64
		sourceIP, destIP     string
		sourcePort, destPort int
		protocol, action     string
	}
	seen := make(map[alertIdentity]struct{}, len(all))
	for _, alert := range all {
		if alert.Timestamp.Before(query.Since) || alert.Timestamp.After(query.Until) {
			continue
		}
		identity := alertIdentity{
			timestamp: alert.Timestamp.UnixNano(), signatureID: alert.SignatureID,
			sourceIP: alert.SourceIP, destIP: alert.DestIP,
			sourcePort: alert.SourcePort, destPort: alert.DestPort,
			protocol: alert.Protocol, action: alert.Action,
		}
		if _, duplicated := seen[identity]; duplicated {
			continue
		}
		seen[identity] = struct{}{}
		periodTotal++
		if alert.Action == "blocked" {
			periodBlocked++
		}
		if !matchesAlertSeverity(alert.Severity, severity) ||
			(action != "" && action != "all" && alert.Action != action) ||
			!matchesAlertSearch(alert, search) {
			continue
		}
		filtered = append(filtered, alert)
	}

	start := query.Offset
	if start > len(filtered) {
		start = len(filtered)
	}
	end := start + query.Limit
	if end > len(filtered) {
		end = len(filtered)
	}
	// Keep the JSON contract stable when the period has no events. A nil Go
	// slice is encoded as null, while every UI consumer expects an array.
	pageAlerts := make([]model.SuricataAlert, 0, end-start)
	pageAlerts = append(pageAlerts, filtered[start:end]...)
	return model.SuricataAlertPage{
		Since: query.Since, Until: query.Until,
		Total: len(filtered), PeriodTotal: periodTotal,
		PeriodBlocked: periodBlocked, PeriodAlerted: periodTotal - periodBlocked,
		Limit: query.Limit, Offset: query.Offset, Alerts: pageAlerts,
		FilesRead: len(files),
	}, nil
}

func discoverEVEFiles(path string) ([]string, error) {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "." || path == string(filepath.Separator) {
		return nil, errors.New("invalid EVE log path")
	}
	candidates := []string{path}
	rotated, err := filepath.Glob(path + ".*")
	if err != nil {
		return nil, err
	}
	for _, candidate := range rotated {
		suffix := strings.TrimPrefix(candidate, path+".")
		numeric := strings.TrimSuffix(suffix, ".gz")
		if numeric == suffix && strings.HasSuffix(suffix, ".gz") {
			continue
		}
		if _, parseErr := strconv.Atoi(numeric); parseErr == nil {
			candidates = append(candidates, candidate)
		}
	}
	available := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		info, statErr := os.Stat(candidate)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			return nil, statErr
		}
		if info.Mode().IsRegular() {
			available = append(available, candidate)
		}
	}
	sort.Strings(available)
	return available, nil
}

func cachedEVEAlerts(path string) ([]model.SuricataAlert, error) {
	alertCacheMu.Lock()
	defer alertCacheMu.Unlock()

	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	compressed := strings.HasSuffix(path, ".gz")
	cached, found := alertFileCache[path]
	if found && os.SameFile(cached.fileInfo, info) && cached.size == info.Size() && cached.modified == info.ModTime().UnixNano() {
		return cached.alerts, nil
	}

	if compressed {
		alerts, readErr := readCompressedEVE(path)
		if readErr != nil {
			return nil, readErr
		}
		alertFileCache[path] = cachedAlertFile{
			size: info.Size(), modified: info.ModTime().UnixNano(),
			compressed: true, alerts: alerts, fileInfo: info,
		}
		return alerts, nil
	}

	prefix, err := readFilePrefix(path, 256)
	if err != nil {
		return nil, err
	}
	canAppend := found && os.SameFile(cached.fileInfo, info) && !cached.compressed && info.Size() >= cached.size &&
		cached.prefix == prefix
	start := int64(0)
	dataPrefix := []byte(nil)
	alerts := make([]model.SuricataAlert, 0)
	if canAppend {
		start = cached.size
		dataPrefix = cached.pending
		alerts = append(alerts, cached.alerts...)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if start > 0 {
		if _, err = file.Seek(start, io.SeekStart); err != nil {
			_ = file.Close()
			return nil, err
		}
	}
	// Read only the size observed by Stat. Suricata may append while this
	// request is running; the next incremental pass will consume those bytes
	// once, instead of accidentally caching and then rereading them.
	remaining := info.Size() - start
	appended, readErr := io.ReadAll(io.LimitReader(file, remaining))
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	chunk := append(append([]byte(nil), dataPrefix...), appended...)
	parsed, pending := parseEVEAlertBytes(chunk, true)
	alerts = append(alerts, parsed...)
	alertFileCache[path] = cachedAlertFile{
		size: info.Size(), modified: info.ModTime().UnixNano(), prefix: prefix,
		pending: pending, alerts: alerts, fileInfo: info,
	}
	return alerts, nil
}

func readCompressedEVE(path string) ([]model.SuricataAlert, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	reader, err := gzip.NewReader(file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	contents, readErr := io.ReadAll(reader)
	closeGzipErr := reader.Close()
	closeFileErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeGzipErr != nil {
		return nil, closeGzipErr
	}
	if closeFileErr != nil {
		return nil, closeFileErr
	}
	alerts, _ := parseEVEAlertBytes(contents, false)
	return alerts, nil
}

func readFilePrefix(path string, size int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	buffer := make([]byte, size)
	read, err := file.Read(buffer)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return string(buffer[:read]), nil
}

func parseEVEAlertBytes(contents []byte, preservePartial bool) ([]model.SuricataAlert, []byte) {
	pending := []byte(nil)
	if preservePartial {
		if lastNewline := bytes.LastIndexByte(contents, '\n'); lastNewline >= 0 {
			pending = append([]byte(nil), contents[lastNewline+1:]...)
			contents = contents[:lastNewline+1]
		} else {
			return nil, append([]byte(nil), contents...)
		}
	}
	alerts := make([]model.SuricataAlert, 0)
	scanner := bufio.NewScanner(bytes.NewReader(contents))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		if alert, ok := decodeEVEAlert(scanner.Bytes()); ok {
			alerts = append(alerts, alert)
		}
	}
	return alerts, pending
}

func decodeEVEAlert(record []byte) (model.SuricataAlert, bool) {
	var event eveEvent
	if err := json.Unmarshal(record, &event); err != nil || event.EventType != "alert" {
		return model.SuricataAlert{}, false
	}
	timestamp, err := parseEVETimestamp(event.Timestamp)
	if err != nil {
		return model.SuricataAlert{}, false
	}
	return model.SuricataAlert{
		Timestamp: timestamp, SignatureID: event.Alert.SignatureID,
		Signature: event.Alert.Signature, Category: event.Alert.Category,
		Severity: event.Alert.Severity, Action: normalizeAction(event.Alert.Action, event.Verdict.Action),
		SourceIP: event.SourceIP, SourcePort: event.SourcePort,
		DestIP: event.DestIP, DestPort: event.DestPort,
		Protocol: event.Protocol, AppProtocol: event.AppProtocol,
		Interface: event.Interface,
	}, true
}

func matchesAlertSeverity(value int, filter string) bool {
	switch filter {
	case "", "all":
		return true
	case "high":
		return value <= 1
	case "medium":
		return value == 2
	case "low":
		return value >= 3
	default:
		return false
	}
}

func matchesAlertSearch(alert model.SuricataAlert, search string) bool {
	if search == "" {
		return true
	}
	values := []string{
		alert.Signature, alert.Category, alert.SourceIP, alert.DestIP,
		alert.Protocol, alert.AppProtocol, alert.Interface,
		strconv.FormatInt(alert.SignatureID, 10),
	}
	for _, value := range values {
		if strings.Contains(strings.ToLower(value), search) {
			return true
		}
	}
	return false
}

func parseEVETimestamp(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if timestamp, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return timestamp, nil
	}
	// Suricata 7 commonly writes numeric offsets as -0400 while RFC3339 uses
	// -04:00. Normalize only a terminal numeric offset so the timestamp body is
	// left untouched.
	if len(value) >= 5 {
		offset := value[len(value)-5:]
		if (offset[0] == '+' || offset[0] == '-') &&
			offset[1] >= '0' && offset[1] <= '9' &&
			offset[2] >= '0' && offset[2] <= '9' &&
			offset[3] >= '0' && offset[3] <= '9' &&
			offset[4] >= '0' && offset[4] <= '9' {
			normalized := value[:len(value)-2] + ":" + value[len(value)-2:]
			if timestamp, err := time.Parse(time.RFC3339Nano, normalized); err == nil {
				return timestamp, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("unsupported EVE timestamp %q", value)
}

type eveEvent struct {
	Timestamp   string `json:"timestamp"`
	EventType   string `json:"event_type"`
	SourceIP    string `json:"src_ip"`
	SourcePort  int    `json:"src_port"`
	DestIP      string `json:"dest_ip"`
	DestPort    int    `json:"dest_port"`
	Protocol    string `json:"proto"`
	AppProtocol string `json:"app_proto"`
	Interface   string `json:"in_iface"`
	Alert       struct {
		Action      string `json:"action"`
		SignatureID int64  `json:"signature_id"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
	Verdict struct {
		Action string `json:"action"`
	} `json:"verdict"`
}

func normalizeAction(value string, verdict ...string) string {
	// When present, verdict is Suricata's final packet decision after every
	// matching signature. It is more authoritative than alert.action, which
	// can describe only one of several matches on the same packet.
	if len(verdict) > 0 && strings.TrimSpace(verdict[0]) != "" {
		switch strings.ToLower(strings.TrimSpace(verdict[0])) {
		case "drop", "blocked", "reject":
			return "blocked"
		default:
			return "allowed"
		}
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "blocked", "drop", "reject":
		return "blocked"
	default:
		return "allowed"
	}
}

func runUpdateCommand(ctx context.Context, combined *bytes.Buffer, args ...string) error {
	_, err := runUpdateCommandOutput(ctx, combined, args...)
	return err
}

func runUpdateCommandOutput(ctx context.Context, combined *bytes.Buffer, args ...string) (string, error) {
	command := exec.CommandContext(ctx, "suricata-update", args...)
	output, err := command.CombinedOutput()
	if combined.Len() < maxCommandOutput {
		remaining := maxCommandOutput - combined.Len()
		toAppend := output
		if len(toAppend) > remaining {
			toAppend = toAppend[len(toAppend)-remaining:]
		}
		_, _ = combined.Write(toAppend)
	}
	text := boundedOutput(output)
	if err != nil {
		return text, fmt.Errorf("suricata-update %s failed: %s", strings.Join(args, " "), text)
	}
	return text, nil
}

func discoverAvailableSources(ctx context.Context, combined *bytes.Buffer) (map[string]struct{}, bool, error) {
	output, err := runUpdateCommandOutput(ctx, combined, "list-sources")
	if err != nil {
		return nil, false, err
	}
	available := parseAvailableSuricataSources(output)
	if len(available) == 0 {
		return nil, false, errors.New("suricata-update list-sources returned no recognized source identifiers")
	}
	return available, true, nil
}

func parseAvailableSuricataSources(output string) map[string]struct{} {
	available := make(map[string]struct{})
	for _, line := range strings.Split(output, "\n") {
		for _, field := range strings.Fields(line) {
			candidate := strings.Trim(field, " \t,:;[]()")
			if _, ok := allowedSources[candidate]; ok {
				available[candidate] = struct{}{}
			}
		}
	}
	return available
}

func isUnknownSuricataSourceError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "unknown source") || strings.Contains(lower, "source not found")
}

func boundedOutput(output []byte) string {
	if len(output) > maxCommandOutput {
		output = output[len(output)-maxCommandOutput:]
	}
	return strings.TrimSpace(string(output))
}

func parseVersion(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for index, field := range fields {
			if strings.EqualFold(strings.Trim(field, " ,:()"), "version") && index+1 < len(fields) {
				return strings.Trim(fields[index+1], " ,:()")
			}
		}
	}
	return "installed"
}

func supportsNFQ(buildInfo string) bool {
	for _, line := range strings.Split(strings.ToLower(buildInfo), "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if (strings.Contains(line, "nfq support:") || strings.Contains(line, "nfqueue support:")) &&
			(strings.HasSuffix(line, "yes") || strings.HasSuffix(line, "enabled")) {
			return true
		}
	}
	return false
}

// dropPolicy is deliberately conservative. ET/Open and the community feeds
// contain many informational signatures; converting every alert to drop would
// turn normal browsing and protocol discovery into false-positive outages.
// suricata-update evaluates these documented metadata/regex matchers while it
// builds the candidate ruleset.
func dropPolicy(config model.SuricataConfig) string {
	var policy strings.Builder
	policy.WriteString("# Generated by SECENTRAL -- only used while building this candidate ruleset.\n")
	if config.Mode != "ips" {
		policy.WriteString("# IDS mode: signatures retain their upstream actions.\n")
		return policy.String()
	}
	// ET marks informational rules that must never be promoted to blocking with
	// deployment alert_only. Match the complete rule so that marker can be
	// excluded while selecting severity metadata.
	policy.WriteString("re:^(?!.*deployment\\s+alert_only).*metadata:.*signature_severity\\s+Critical\n")
	if config.Profile == "balanced" || config.Profile == "strict" || config.Profile == "custom" {
		policy.WriteString("re:^(?!.*deployment\\s+alert_only).*metadata:.*signature_severity\\s+Major\n")
	}
	if config.Profile == "strict" {
		policy.WriteString("re:^(?!.*deployment\\s+alert_only).*classtype:(trojan-activity|shellcode-detect|web-application-attack|attempted-admin|successful-admin|successful-user|targeted-activity)\n")
	}
	return policy.String()
}

// Debian and Ubuntu ship decoder-event rule groups for industrial protocols
// even though their stock YAML disables the corresponding parsers. Because
// SECENTRAL deliberately keeps those uncommon parsers opt-in, exclude the
// incompatible groups from the shared merged ruleset. Group selectors handle
// future revisions; the stable built-in SIDs also cover older suricata-update
// releases that lose distribution-file grouping while merging.
func disabledRulesPolicy() string {
	return `# Generated by SECENTRAL -- compatibility with the stock and managed YAML files.
group:dnp3-events.rules
group:modbus-events.rules
2270000
2270001
2270002
2270003
2270004
2250001
2250002
2250003
2250004
2250005
2250006
2250007
2250008
2250009
`
}

func cleanNetworks(networks []string) []string {
	cleaned := make([]string, 0, len(networks))
	seen := make(map[string]struct{}, len(networks))
	for _, network := range networks {
		network = strings.TrimSpace(network)
		if _, ok := seen[network]; !ok {
			seen[network] = struct{}{}
			cleaned = append(cleaned, network)
		}
	}
	return cleaned
}

func validInterfaceName(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, character := range name {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '_' || character == '-' || character == '.' {
			continue
		}
		return false
	}
	return true
}

func atomicWrite(path string, contents []byte, permissions os.FileMode) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".secentral-suricata-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(permissions); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
