// Pure Settings parsing, formatting and validation helpers.
package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/auth"
)

func readFileField(path, prefix string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, prefix) {
			val := strings.TrimPrefix(line, prefix)
			return strings.Trim(val, "\"")
		}
		// For /proc/cpuinfo "model name\t:" pattern
		if strings.Contains(line, prefix) {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return ""
}

func readUptime() string {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "—"
	}
	var secs float64
	fmt.Sscanf(string(data), "%f", &secs)
	d := time.Duration(secs) * time.Second
	return settingsFormatDuration(d)
}

func settingsFormatDuration(d time.Duration) string {
	days := int(d.Hours() / 24)
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func readSysctlValue(ctx context.Context, key string) string {
	out, err := exec.CommandContext(ctx, "sysctl", "-n", key).Output()
	if err != nil {
		path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return "—"
		}
		return strings.TrimSpace(string(data))
	}
	return strings.TrimSpace(string(out))
}

func parseSint64(s string) int64 {
	var n int64
	fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n
}

func findUnitByID(id string) string {
	for _, u := range managedUnits {
		if u.id == id {
			return u.unit
		}
	}
	return ""
}

func settingsSelfPath() string {
	path, err := os.Executable()
	if err != nil {
		return "unknown"
	}
	return path
}

func validateSettingsUsername(username string) error {
	if len(username) < 3 || len(username) > 64 {
		return errors.New("username must contain between 3 and 64 characters")
	}
	for i, r := range username {
		valid := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if !valid || (i == 0 && (r == '.' || r == '-')) {
			return errors.New("username may contain only lowercase letters, numbers, dot, underscore and hyphen")
		}
	}
	return nil
}

func validateSettingsPassword(password string) error {
	if len(password) < 12 || len([]byte(password)) > auth.BCryptMaxPasswordBytes {
		return errors.New("password must contain at least 12 characters and at most 72 bytes")
	}
	var lower, upper, digit, symbol bool
	for _, r := range password {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	if !lower || !upper || !digit || !symbol {
		return errors.New("password must include uppercase, lowercase, number and symbol")
	}
	return nil
}

func validateSettingsEmail(email string) error {
	if email == "" {
		return nil
	}
	if len(email) > 254 {
		return errors.New("email is too long")
	}
	address, err := mail.ParseAddress(email)
	if err != nil || !strings.EqualFold(address.Address, email) {
		return errors.New("invalid email")
	}
	return nil
}

func isUniqueConstraint(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "constraint failed")
}
