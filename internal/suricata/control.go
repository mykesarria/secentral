package suricata

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

var failedRulesPattern = regexp.MustCompile(`(?i)(?:rules[_ -]?)?failed['\"]?\s*[:=]\s*([0-9]+)`)

// Suricata 7 resolves unix-command.filename relative to the build-time
// local-state base directory (typically /var on Debian/Ubuntu). It does not
// resolve it relative to run-dir and an absolute value is not portable. Using
// var/run's relative suffix lands on /var/run/suricata, which is the same
// runtime directory as /run/suricata on supported systemd distributions.
const (
	controlSocketConfigValue = "run/suricata/secentral-command.socket"
	controlSocketPath        = "/run/suricata/secentral-command.socket"
)

var candidateControlSocketPaths = []string{
	"/run/suricata/secentral-command.socket",
	"/var/run/suricata/secentral-command.socket",
	// Migration candidates from earlier development packages.
	"/var/secentral-command.socket",
	"/run/suricata/suricata-command.socket",
	"/var/run/suricata/suricata-command.socket",
	"/run/suricata-command.socket",
	"/run/secentral-command.socket",
	"/var/run/secentral-command.socket",
	"/var/run/suricata-command.socket",
}

func resolvedControlSocketPath() string {
	for _, candidate := range candidateControlSocketPaths {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return controlSocketPath
}

// ControlCommand executes a Suricata unix-command through the distro-provided
// suricatasc client. The generated configuration enables the command socket
// explicitly so readiness and maintenance never depend on an implicit distro
// default.
func ControlCommand(ctx context.Context, command string) (string, error) {
	binary, err := exec.LookPath("suricatasc")
	if err != nil {
		return "", errors.New("suricatasc is not installed")
	}
	// Use the SECENTRAL-owned socket explicitly. Relying on suricatasc's
	// distribution default can connect to a stale or differently located
	// socket when the packaged service and the managed service coexist.
	output, err := exec.CommandContext(ctx, binary, resolvedControlSocketPath(), "-c", command).CombinedOutput()
	text := strings.TrimSpace(string(output))
	if err != nil {
		return text, fmt.Errorf("suricatasc %q failed: %s", command, boundedOutput(output))
	}
	if text == "" {
		return "", fmt.Errorf("suricatasc %q returned an empty response", command)
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "'return': 'nok'") || strings.Contains(lower, `"return": "nok"`) ||
		strings.Contains(lower, `"return":"nok"`) {
		return text, fmt.Errorf("suricatasc %q was rejected: %s", command, text)
	}
	return text, nil
}

func rulesetStatsHealthy(output string) error {
	match := failedRulesPattern.FindStringSubmatch(output)
	if len(match) != 2 {
		// Suricata versions vary in the exact representation returned by
		// suricatasc. A successful command is still useful readiness evidence;
		// only reject a non-zero failed-rule count when one is exposed.
		return nil
	}
	failed, err := strconv.Atoi(match[1])
	if err != nil {
		return nil
	}
	if failed != 0 {
		return fmt.Errorf("Suricata ruleset reports %d failed rules", failed)
	}
	return nil
}

// CheckReadiness proves that the engine control plane is responsive and that
// the active capture mode matches the requested SECENTRAL mode. For passive
// IDS, expectedInterfaces can be supplied to verify the configured capture
// devices once multi-interface capture is enabled.
func CheckReadiness(ctx context.Context, mode string, expectedInterfaces []string) error {
	if _, err := ControlCommand(ctx, "uptime"); err != nil {
		return fmt.Errorf("Suricata control socket not ready: %w", err)
	}
	capture, err := ControlCommand(ctx, "capture-mode")
	if err != nil {
		return fmt.Errorf("read Suricata capture mode: %w", err)
	}
	upperCapture := strings.ToUpper(capture)
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "ips":
		if !strings.Contains(upperCapture, "NFQ") {
			return fmt.Errorf("Suricata capture mode is not NFQ: %s", capture)
		}
	case "ids":
		if !strings.Contains(upperCapture, "AF_PACKET") {
			return fmt.Errorf("Suricata capture mode is not AF_PACKET: %s", capture)
		}
	default:
		return fmt.Errorf("unsupported Suricata mode %q", mode)
	}
	stats, err := ControlCommand(ctx, "ruleset-stats")
	if err != nil {
		return fmt.Errorf("read Suricata ruleset status: %w", err)
	}
	if err := rulesetStatsHealthy(stats); err != nil {
		return err
	}
	if len(expectedInterfaces) > 0 && strings.EqualFold(mode, "ids") {
		listed, err := ControlCommand(ctx, "iface-list")
		if err != nil {
			return fmt.Errorf("read Suricata capture interfaces: %w", err)
		}
		for _, iface := range expectedInterfaces {
			iface = strings.TrimSpace(iface)
			if iface != "" && !strings.Contains(listed, iface) {
				return fmt.Errorf("Suricata is not reporting configured interface %s", iface)
			}
		}
	}
	return nil
}

func ReloadRules(ctx context.Context) error {
	if _, err := ControlCommand(ctx, "reload-rules"); err != nil {
		return err
	}
	stats, err := ControlCommand(ctx, "ruleset-stats")
	if err != nil {
		return err
	}
	return rulesetStatsHealthy(stats)
}

func ReopenLogFiles(ctx context.Context) error {
	_, err := ControlCommand(ctx, "reopen-log-files")
	return err
}
