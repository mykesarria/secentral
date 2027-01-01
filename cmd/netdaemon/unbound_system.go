// Unbound generated files, resolver takeover and rollback implementation.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/blocklist"
)

func ensureUnboundManagedFiles() error {
	path := getenv("SECENTRAL_UNBOUND_RPZ_ZONE", "/var/lib/unbound/secentral/rpz/secentral.rpz")
	zoneName := getenv("SECENTRAL_UNBOUND_RPZ_NAME", "secentral.rpz")
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("create RPZ directory: %w", err)
	}
	gid, err := unboundGroupGID()
	if err != nil {
		return err
	}
	if err := os.Chown(dir, 0, gid); err != nil {
		return fmt.Errorf("chown RPZ directory: %w", err)
	}
	if err := os.Chmod(dir, 0750); err != nil {
		return fmt.Errorf("chmod RPZ directory: %w", err)
	}

	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if _, err := blocklist.WriteUnboundRPZ(blocklist.RPZPolicy{ZoneName: zoneName}, path); err != nil {
			return fmt.Errorf("create empty RPZ zone: %w", err)
		}
	} else if err != nil {
		return err
	}
	if err := os.Chmod(path, 0640); err != nil {
		return fmt.Errorf("chmod RPZ zone: %w", err)
	}
	if err := os.Chown(path, 0, gid); err != nil {
		return fmt.Errorf("chown RPZ zone: %w", err)
	}
	return nil
}

func unboundUserIDs() (int, int, error) {
	account, err := user.Lookup("unbound")
	if err != nil {
		return -1, -1, fmt.Errorf("lookup unbound user: %w", err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return -1, -1, fmt.Errorf("parse unbound user id: %w", err)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return -1, -1, fmt.Errorf("parse unbound primary group id: %w", err)
	}
	return uid, gid, nil
}

// ensureUnboundRootAnchor repairs the package-managed DNSSEC trust anchor when
// it was removed before the next service start. Ubuntu, Linux Mint and Debian
// normally ship a current seed at /usr/share/dns/root.key.
func ensureUnboundRootAnchor() error {
	const (
		anchorPath = "/var/lib/unbound/root.key"
		seedPath   = "/usr/share/dns/root.key"
	)
	uid, gid, err := unboundUserIDs()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(anchorPath), 0755); err != nil {
		return fmt.Errorf("create root anchor directory: %w", err)
	}
	if err := os.Chown(filepath.Dir(anchorPath), uid, gid); err != nil {
		return fmt.Errorf("chown root anchor directory: %w", err)
	}
	if data, readErr := os.ReadFile(anchorPath); readErr == nil && len(data) > 0 {
		if bytes.Contains(data, []byte("IN DS")) || bytes.Contains(data, []byte("IN DNSKEY")) {
			return nil
		}
		// File exists but is malformed/corrupted, overwrite with trusted seed
		slog.Warn("repairing corrupted DNSSEC root anchor", "path", anchorPath)
	}

	seed, err := os.ReadFile(seedPath)
	if err != nil {
		// Fallback to unbound-anchor command if seed is missing
		cmd := exec.Command("unbound-anchor", "-a", anchorPath)
		if anchorErr := cmd.Run(); anchorErr == nil {
			_ = os.Chown(anchorPath, uid, gid)
			_ = os.Chmod(anchorPath, 0644)
			return nil
		}
		return fmt.Errorf("read DNSSEC root anchor seed %s: %w", seedPath, err)
	}
	if len(bytes.TrimSpace(seed)) == 0 {
		return fmt.Errorf("DNSSEC root anchor seed %s is empty", seedPath)
	}
	tmp, err := os.CreateTemp(filepath.Dir(anchorPath), ".root-key-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary root anchor: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(seed); err != nil {
		cleanup()
		return fmt.Errorf("write temporary root anchor: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temporary root anchor: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temporary root anchor: %w", err)
	}
	if err := os.Chown(tmpPath, uid, gid); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chown temporary root anchor: %w", err)
	}
	if err := os.Chmod(tmpPath, 0644); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temporary root anchor: %w", err)
	}
	if err := os.Rename(tmpPath, anchorPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install root anchor: %w", err)
	}
	return nil
}

// ensureUnboundControlFiles recreates the TLS material required by
// unbound-control when package cleanup or an interrupted installation removed
// it. Existing keys are never regenerated automatically.
func ensureUnboundControlFiles(ctx context.Context) error {
	paths := []string{
		"/etc/unbound/unbound_server.key",
		"/etc/unbound/unbound_server.pem",
		"/etc/unbound/unbound_control.key",
		"/etc/unbound/unbound_control.pem",
	}
	allPresent := true
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 {
			allPresent = false
			break
		}
	}
	if allPresent {
		return nil
	}

	output, err := exec.CommandContext(ctx, "unbound-control-setup").CombinedOutput()
	if err != nil {
		return fmt.Errorf("unbound-control-setup: %w — %s", err, strings.TrimSpace(string(output)))
	}
	gid, err := unboundGroupGID()
	if err != nil {
		return err
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("remote-control file %s: %w", path, err)
		}
		if info.Size() == 0 {
			return fmt.Errorf("remote-control file %s is empty", path)
		}
		if err := os.Chown(path, 0, gid); err != nil {
			return fmt.Errorf("chown remote-control file %s: %w", path, err)
		}
		if err := os.Chmod(path, 0640); err != nil {
			return fmt.Errorf("chmod remote-control file %s: %w", path, err)
		}
	}
	return nil
}

func unboundGroupGID() (int, error) {
	group, err := user.LookupGroup("unbound")
	if err != nil {
		return -1, fmt.Errorf("lookup unbound group: %w", err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return -1, fmt.Errorf("parse unbound group id: %w", err)
	}
	return gid, nil
}

func validateUnboundConfig(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "unbound-checkconf", "/etc/unbound/unbound.conf")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("invalid Unbound configuration: %w — %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func waitForUnbound(ctx context.Context) error {
	deadline := time.Now().Add(12 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		output, err := exec.CommandContext(cmdCtx, "unbound-control", "status").CombinedOutput()
		cancel()
		last = strings.TrimSpace(string(output))
		if err == nil {
			// unbound-control status varies between packaged Unbound versions;
			// a zero exit status is the stable readiness signal.
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return fmt.Errorf("service did not become ready: %s", last)
}

func parseUnboundTotalQueries(raw []byte) (int64, error) {
	var total float64
	var threadTotal float64
	foundTotal := false
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(scanner.Text()), "=")
		if !ok {
			continue
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil || parsed < 0 {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "total.num.queries" {
			total = parsed
			foundTotal = true
		}
		if strings.HasPrefix(key, "thread") && strings.HasSuffix(key, ".num.queries") {
			threadTotal += parsed
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if foundTotal {
		return int64(total), nil
	}
	if threadTotal > 0 {
		return int64(threadTotal), nil
	}
	return 0, errors.New("Unbound statistics do not expose a query counter")
}

func readUnboundTotalQueries(ctx context.Context) (int64, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(cmdCtx, "unbound-control", "stats_noreset").Output()
	if err != nil {
		return 0, fmt.Errorf("read Unbound query counter: %w", err)
	}
	return parseUnboundTotalQueries(raw)
}

func runSystemResolverProbe(ctx context.Context, name string) error {
	if path, err := exec.LookPath("getent"); err == nil {
		probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		// NXDOMAIN is an acceptable command result: the purpose is to ensure the
		// NSS query reaches Unbound, not to require this random name to exist.
		_ = exec.CommandContext(probeCtx, path, "ahostsv4", name).Run()
		return nil
	}
	if path, err := exec.LookPath("resolvectl"); err == nil {
		probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		_ = exec.CommandContext(probeCtx, path, "query", "-4", name).Run()
		return nil
	}
	return errors.New("neither getent nor resolvectl is available for resolver verification")
}

func resolverInterface(d *Dispatcher) string {
	if d == nil {
		return ""
	}
	if d.cfg.Mode.IsGateway() {
		return strings.TrimSpace(d.cfg.WANIface)
	}
	return strings.TrimSpace(d.cfg.Iface)
}

func resolvectlLinkValues(raw, iface string) []string {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return nil
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "("+iface+"):") {
			continue
		}
		_, values, ok := strings.Cut(line, ":")
		if !ok {
			return nil
		}
		return strings.Fields(strings.TrimSpace(values))
	}
	return nil
}

func resolvedLinkRoutesToLocalUnbound(dnsOutput, domainOutput, iface string) bool {
	dnsLocal := false
	for _, value := range resolvectlLinkValues(dnsOutput, iface) {
		value = strings.Trim(value, "[](),")
		if value == "127.0.0.1" || value == "::1" {
			dnsLocal = true
			break
		}
	}
	if !dnsLocal {
		return false
	}
	for _, value := range resolvectlLinkValues(domainOutput, iface) {
		if strings.Trim(value, "[](),") == "~." {
			return true
		}
	}
	return false
}

func runResolvectl(ctx context.Context, args ...string) error {
	path, err := exec.LookPath("resolvectl")
	if err != nil {
		return err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	output, err := exec.CommandContext(cmdCtx, path, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("resolvectl %s: %w — %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func configureResolvedLink(ctx context.Context, d *Dispatcher) error {
	iface := resolverInterface(d)
	if iface == "" {
		return errors.New("cannot configure systemd-resolved: primary resolver interface is empty")
	}
	for _, args := range [][]string{
		{"dns", iface, "127.0.0.1"},
		{"domain", iface, "~."},
		{"default-route", iface, "yes"},
		{"flush-caches"},
	} {
		if err := runResolvectl(ctx, args...); err != nil {
			return err
		}
	}
	return nil
}

func revertResolvedLink(ctx context.Context, d *Dispatcher) {
	iface := resolverInterface(d)
	if iface == "" {
		return
	}
	if err := runResolvectl(ctx, "revert", iface); err != nil {
		// Removing the global drop-in and restarting resolved below remains the
		// authoritative rollback. A disappeared interface must not strand DNS.
		slog.Warn("could not revert per-link systemd-resolved settings", "interface", iface, "err", err)
	}
}

func resolverConfiguredForLocalUnbound(ctx context.Context, d *Dispatcher) (bool, string) {
	mode := resolverOwnershipMode(d.cfg.PrivilegedStateDir)
	// ── networkmanager-static: dns=none approach ───────────────────────────
	// NM leaves resolv.conf entirely alone; just verify the file content.
	if mode == networkManagerStaticResolverMode {
		data, err := os.ReadFile("/etc/resolv.conf")
		if err != nil {
			return false, err.Error()
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) >= 2 && fields[0] == "nameserver" &&
				(fields[1] == "127.0.0.1" || fields[1] == "::1") {
				return true, strings.TrimSpace(line)
			}
		}
		return false, strings.TrimSpace(string(data))
	}
	// ── networkmanager (legacy per-profile approach) ───────────────────────
	if mode == networkManagerResolverMode {
		return networkManagerProfileUsesLocalUnbound(ctx, d)
	}
	if systemdUnitLoaded(ctx, "systemd-resolved.service") {
		iface := resolverInterface(d)
		if path, err := exec.LookPath("resolvectl"); err == nil {
			statusCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			dnsOutput, dnsErr := exec.CommandContext(statusCtx, path, "dns").CombinedOutput()
			cancel()
			statusCtx, cancel = context.WithTimeout(ctx, 3*time.Second)
			domainOutput, domainErr := exec.CommandContext(statusCtx, path, "domain").CombinedOutput()
			cancel()
			detail := "dns=" + strings.TrimSpace(string(dnsOutput)) + "; domains=" + strings.TrimSpace(string(domainOutput))
			if dnsErr == nil && domainErr == nil {
				return resolvedLinkRoutesToLocalUnbound(string(dnsOutput), string(domainOutput), iface), detail
			}
			return false, detail
		}
	}
	// ── static / unowned: fallback to resolv.conf content ────────────────
	// When the mode is "static" (or empty — first boot, or after restore),
	// check first if NetworkManager is available but the comprehensive dns=none
	// conf.d drop-in is missing. If so, trigger a proactive upgrade: returning
	// false causes ensureUnboundRuntime to call takeoverDNS which will install
	// conf.d + dispatcher and write the "networkmanager-static" mode marker.
	// The check is cheap: os.Stat is O(1) and networkManagerRunning is only
	// called when the conf.d file does not exist. After the one-time upgrade
	// the conf.d file always exists, so networkManagerRunning is never called
	// again from this path.
	if _, statErr := os.Stat(nmConfDPath); os.IsNotExist(statErr) {
		if running, _ := networkManagerRunning(ctx); running {
			return false, "NetworkManager available but dns=none conf.d not installed: triggering upgrade to networkmanager-static"
		}
	}

	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return false, err.Error()
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[0] == "nameserver" &&
			(fields[1] == "127.0.0.1" || fields[1] == "::1") {
			return true, strings.TrimSpace(line)
		}
	}
	return false, strings.TrimSpace(string(data))
}

// verifySystemDNSUsesUnbound proves that normal operating-system resolution is
// traversing Unbound. Merely seeing unbound.service active is insufficient: a
// generic systemctl start can leave systemd-resolved pointed at another DNS
// server, which starves both the cache (medium confidence) and dnstap (high).
func verifySystemDNSUsesUnbound(ctx context.Context, d *Dispatcher) error {
	configured, routeDetail := resolverConfiguredForLocalUnbound(ctx, d)
	if !configured {
		return fmt.Errorf("system resolver is not routed to local Unbound: %s", routeDetail)
	}
	before, err := readUnboundTotalQueries(ctx)
	if err != nil {
		return err
	}
	if path, lookErr := exec.LookPath("resolvectl"); lookErr == nil {
		flushCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_ = exec.CommandContext(flushCtx, path, "flush-caches").Run()
		cancel()
	}
	probeName := fmt.Sprintf("secentral-probe-%d.example.com", time.Now().UnixNano())
	if err := runSystemResolverProbe(ctx, probeName); err != nil {
		return err
	}
	deadline := time.Now().Add(4 * time.Second)
	var after int64
	for time.Now().Before(deadline) {
		after, err = readUnboundTotalQueries(ctx)
		if err == nil && after > before {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	detail := ""
	if path, lookErr := exec.LookPath("resolvectl"); lookErr == nil {
		statusCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if output, statusErr := exec.CommandContext(statusCtx, path, "dns").CombinedOutput(); statusErr == nil {
			detail = strings.TrimSpace(string(output))
		}
		cancel()
	}
	if detail != "" {
		return fmt.Errorf("system DNS probe did not reach Unbound (queries %d -> %d; resolvectl dns: %s)", before, after, detail)
	}
	return fmt.Errorf("system DNS probe did not reach Unbound (queries %d -> %d)", before, after)
}

func systemdUnitLoaded(ctx context.Context, unit string) bool {
	cmd := exec.CommandContext(ctx, "systemctl", "show", "--property=LoadState", "--value", unit)
	output, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(output)) == "loaded"
}

func ensurePrivilegedStateDir(path string) error {
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path, 0700); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("privileged state path %q must be a real directory", path)
	}
	if err := os.Chown(path, 0, 0); err != nil {
		return err
	}
	return os.Chmod(path, 0700)
}

func resolverStatePaths(stateDir string) (backup, marker string) {
	return filepath.Join(stateDir, "resolv.conf.bak"), filepath.Join(stateDir, "resolver-mode")
}

func resolverOwnershipMode(stateDir string) string {
	_, marker := resolverStatePaths(stateDir)
	data, err := os.ReadFile(marker)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func backupResolvConf(stateDir string) error {
	if err := ensurePrivilegedStateDir(stateDir); err != nil {
		return fmt.Errorf("prepare privileged resolver state: %w", err)
	}
	backup, _ := resolverStatePaths(stateDir)
	if info, err := os.Lstat(backup); err == nil {
		if info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		return errors.New("resolver backup path contains an unsupported file type")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	info, err := os.Lstat("/etc/resolv.conf")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink("/etc/resolv.conf")
		if err != nil {
			return err
		}
		return os.Symlink(target, backup)
	}
	if !info.Mode().IsRegular() {
		return errors.New("/etc/resolv.conf is neither a regular file nor a symlink")
	}
	source, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return err
	}
	defer source.Close()
	destination, err := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	copyErr := error(nil)
	if _, err := io.Copy(destination, source); err != nil {
		copyErr = err
	} else if err := destination.Sync(); err != nil {
		copyErr = err
	}
	if err := destination.Close(); copyErr == nil {
		copyErr = err
	}
	if copyErr != nil {
		_ = os.Remove(backup)
	}
	return copyErr
}

func resolvConfUsesLocalResolvedStub() (bool, error) {
	return resolvConfUsesLocalResolvedStubAt("/etc/resolv.conf")
}

func resolvConfUsesLocalResolvedStubAt(resolvConf string) (bool, error) {
	const (
		stub     = "/run/systemd/resolve/stub-resolv.conf"
		resolved = "/run/systemd/resolve/resolv.conf"
	)

	info, err := os.Lstat(resolvConf)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, readErr := os.Readlink(resolvConf)
		if readErr != nil {
			return false, readErr
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(resolvConf), target)
		}
		target = filepath.Clean(target)
		if target == stub || target == resolved || strings.HasPrefix(target, "/run/systemd/resolve/") {
			return true, nil
		}
	}

	// NetworkManager may own /etc/resolv.conf while still pointing applications
	// at systemd-resolved. Reading through the symlink is enough to detect that
	// safe arrangement without replacing a path whose parent directory is
	// intentionally read-only in the Net-Daemon sandbox.
	data, err := os.ReadFile(resolvConf)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[0] == "nameserver" &&
			(fields[1] == "127.0.0.53" || fields[1] == "127.0.0.1") {
			return true, nil
		}
	}
	return false, nil
}

func useResolvedStub(ctx context.Context, stateDir string) (bool, error) {
	const stub = "/run/systemd/resolve/stub-resolv.conf"
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		if _, err := os.Stat(stub); err == nil {
			lastErr = nil
			break
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return false, fmt.Errorf("systemd-resolved stub is unavailable: %w", lastErr)
	}
	compatible, err := resolvConfUsesLocalResolvedStub()
	if err != nil {
		return false, err
	}
	if compatible {
		backup, _ := resolverStatePaths(stateDir)
		// A previous failed transition may have left a backup even though the
		// operating system resolver was never replaced. It must not be replayed
		// later when Unbound is stopped.
		_ = os.Remove(backup)
		return false, nil
	}
	if err := backupResolvConf(stateDir); err != nil {
		return false, err
	}
	if err := os.Remove("/etc/resolv.conf"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Symlink(stub, "/etc/resolv.conf"); err != nil {
		return false, err
	}
	return true, nil
}

func useStaticLocalResolver(stateDir string) error {
	if err := backupResolvConf(stateDir); err != nil {
		return err
	}
	// Write to a temp file in the same directory then rename atomically.
	// O_TRUNC would zero /etc/resolv.conf before the write completes,
	// leaving a window with no DNS if the write fails for any reason.
	content := []byte("nameserver 127.0.0.1\noptions edns0 trust-ad\n")
	tmp, err := os.CreateTemp("/etc", ".resolv.conf.secentral-*")
	if err != nil {
		return fmt.Errorf("create temporary resolv.conf: %w", err)
	}
	tmpPath := tmp.Name()
	if _, writeErr := tmp.Write(content); writeErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temporary resolv.conf: %w", writeErr)
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temporary resolv.conf: %w", syncErr)
	}
	if closeErr := tmp.Close(); closeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temporary resolv.conf: %w", closeErr)
	}
	if err := os.Chmod(tmpPath, 0644); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temporary resolv.conf: %w", err)
	}
	if err := os.Rename(tmpPath, "/etc/resolv.conf"); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install managed resolv.conf: %w", err)
	}
	return nil
}

func restoreResolvConfBackup(backup string, replacePath bool) error {
	info, err := os.Lstat(backup)
	if err != nil {
		return err
	}
	if replacePath {
		if err := os.Remove("/etc/resolv.conf"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return os.Rename(backup, "/etc/resolv.conf")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("static resolver backup must be a regular file")
	}
	if !info.Mode().IsRegular() {
		return errors.New("resolver backup path contains an unsupported file type")
	}

	source, err := os.Open(backup)
	if err != nil {
		return err
	}
	defer source.Close()
	destination, err := os.OpenFile("/etc/resolv.conf", os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return fmt.Errorf("open /etc/resolv.conf for restore: %w", err)
	}
	copyErr := error(nil)
	if _, err := io.Copy(destination, source); err != nil {
		copyErr = err
	} else if err := destination.Sync(); err != nil {
		copyErr = err
	}
	if err := destination.Close(); copyErr == nil {
		copyErr = err
	}
	if copyErr != nil {
		return copyErr
	}
	return os.Remove(backup)
}

// takeoverDNS keeps systemd-resolved when available and configures it to use
// Unbound as its upstream. This avoids the 0.0.0.0:53 collision and preserves
// the standard 127.0.0.53 stub expected by Ubuntu and Linux Mint. Debian hosts
// whose resolver is owned by NetworkManager are changed through the active NM
// profile; only hosts with neither resolver manager use the static resolv.conf
// fallback.
func takeoverDNS(ctx context.Context, d *Dispatcher) error {
	slog.Info("configuring system DNS for Unbound")
	if err := ensurePrivilegedStateDir(d.cfg.PrivilegedStateDir); err != nil {
		return err
	}
	_, marker := resolverStatePaths(d.cfg.PrivilegedStateDir)

	if systemdUnitLoaded(ctx, "systemd-resolved.service") {
		if err := os.MkdirAll("/etc/systemd/resolved.conf.d", 0755); err != nil {
			return err
		}
		config := []byte("[Resolve]\nDNS=127.0.0.1\nFallbackDNS=\nDomains=~.\nDNSStubListener=yes\n")
		if err := os.WriteFile("/etc/systemd/resolved.conf.d/90-secentral-unbound.conf", config, 0644); err != nil {
			return err
		}
		if err := d.sysd.EnableService(ctx, "systemd-resolved"); err != nil {
			_ = os.Remove("/etc/systemd/resolved.conf.d/90-secentral-unbound.conf")
			return err
		}
		if err := d.sysd.RestartService(ctx, "systemd-resolved"); err != nil {
			_ = os.Remove("/etc/systemd/resolved.conf.d/90-secentral-unbound.conf")
			return err
		}
		replaced, err := useResolvedStub(ctx, d.cfg.PrivilegedStateDir)
		if err != nil {
			return err
		}
		// NetworkManager commonly installs a per-link DNS server that outranks a
		// global resolved.conf value. Program the protected/WAN link explicitly
		// so normal NSS lookups actually traverse Unbound.
		if err := configureResolvedLink(ctx, d); err != nil {
			return err
		}
		mode := "resolved-existing\n"
		if replaced {
			mode = "resolved-replaced\n"
		}
		if err := os.WriteFile(marker, []byte(mode), 0640); err != nil {
			return err
		}
		// On Ubuntu and Linux Mint, NetworkManager is active alongside
		// systemd-resolved and injects per-link DNS via D-Bus on every network
		// event, outranking the global Domains=~. routing domain we just set.
		// The dispatcher hook clears those per-link overrides and re-applies
		// the SECentral per-link settings (DNS=127.0.0.1, domain=~.) immediately
		// on each interface-up or DHCP-change event.
		if hookErr := installNMDispatcherHook(); hookErr != nil {
			slog.Warn("could not install NM dispatcher hook for resolved host", "err", hookErr)
		}
		return nil
	}

	if uuid, managed, err := activeNetworkManagerConnection(ctx, d); err != nil {
		return fmt.Errorf("NetworkManager resolver discovery: %w", err)
	} else if managed {
		if err := takeoverNetworkManagerDNS(ctx, d, uuid); err != nil {
			return fmt.Errorf("configure NetworkManager DNS: %w", err)
		}
		return nil
	}

	if err := os.WriteFile(marker, []byte("static\n"), 0640); err != nil {
		return err
	}
	if err := useStaticLocalResolver(d.cfg.PrivilegedStateDir); err != nil {
		return err
	}
	return nil
}

// restoreDNS hands resolver ownership back to the operating system. It is
// idempotent so failed starts and repeated stop requests can safely call it.
func restoreDNS(ctx context.Context, d *Dispatcher) error {
	slog.Info("restoring system DNS to OS defaults")
	if err := ensurePrivilegedStateDir(d.cfg.PrivilegedStateDir); err != nil {
		return err
	}
	backup, marker := resolverStatePaths(d.cfg.PrivilegedStateDir)
	modeBytes, _ := os.ReadFile(marker)
	mode := strings.TrimSpace(string(modeBytes))

	if mode == networkManagerStaticResolverMode {
		// Remove the dns=none conf.d drop-in so NM regains resolv.conf control.
		removeNMGlobalDNSNone()
		// Remove the dispatcher hook — it is only meaningful while SECentral owns DNS.
		removeNMDispatcherHook()
		// Reload NM (SIGHUP) so it picks up the removed conf.d immediately.
		if reloadErr := d.sysd.ReloadService(ctx, "NetworkManager"); reloadErr != nil {
			slog.Warn("could not reload NetworkManager on DNS restore", "err", reloadErr)
		}
		// Restore /etc/resolv.conf from the backup taken during takeoverDNS.
		if _, statErr := os.Lstat(backup); statErr == nil {
			if restoreErr := restoreResolvConfBackup(backup, true); restoreErr != nil {
				return fmt.Errorf("restore /etc/resolv.conf: %w", restoreErr)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		_ = os.Remove(marker)
		return nil
	}

	if mode == networkManagerResolverMode {
		// Legacy per-profile mode: restore the original NM connection profile.
		removeNMDispatcherHook()
		if err := restoreNetworkManagerDNSState(ctx, d.cfg.PrivilegedStateDir, true); err != nil {
			return fmt.Errorf("restore NetworkManager DNS profile: %w", err)
		}
		_ = os.Remove(backup)
		_ = os.Remove(marker)
		return nil
	}


	resolvedMode := strings.HasPrefix(mode, "resolved-") || mode == "resolved"
	if resolvedMode || systemdUnitLoaded(ctx, "systemd-resolved.service") {
		revertResolvedLink(ctx, d)
		_ = os.Remove("/etc/systemd/resolved.conf.d/90-secentral-unbound.conf")
		// Remove the NM dispatcher hook installed to protect per-link DNS
		// overrides on Ubuntu/Mint hosts.
		if resolvedMode {
			removeNMDispatcherHook()
		}
		if err := d.sysd.RestartService(ctx, "systemd-resolved"); err != nil && resolvedMode {
			return err
		}
	}

	if mode == "resolved-existing" {
		// The OS already used systemd-resolved, so SECENTRAL never replaced
		// /etc/resolv.conf. Removing a stale backup is both sufficient and safer
		// than attempting to rename a file inside the read-only /etc sandbox.
		_ = os.Remove(backup)
	} else if _, err := os.Lstat(backup); err == nil && (mode == "resolved-replaced" || mode == "resolved" || mode == "static") {
		replacePath := mode == "resolved-replaced" || mode == "resolved"
		if err := restoreResolvConfBackup(backup, replacePath); err != nil {
			return fmt.Errorf("restore /etc/resolv.conf: %w", err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	} else if mode == "static" {
		// Stopping Unbound while the only resolver points to 127.0.0.1 would
		// strand the host without DNS. Keep the service running and surface the
		// missing root-owned rollback artifact instead.
		return errors.New("cannot restore system DNS: resolver backup is missing")
	} else if mode == "" {
		_ = os.Remove(backup)
	}
	_ = os.Remove(marker)
	return nil
}
