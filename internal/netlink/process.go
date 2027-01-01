package netlink

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const processCacheTTL = 10 * time.Second

// ProcessInfo identifies the local owner of a socket in host mode.
type ProcessInfo struct {
	PID  int
	UID  int
	Name string
	User string
}

type processResolver struct {
	mu          sync.RWMutex
	lastRefresh time.Time
	refreshing  bool
	tuples      map[string]ProcessInfo
}

var hostProcessResolver = &processResolver{}

func (r *processResolver) IsListening(protocol, localIP, localPort string) bool {
	if strings.ToLower(protocol) != "tcp" || localIP == "" || localPort == "" {
		return false
	}
	r.refreshIfNeeded()
	remoteWildcard := wildcardIP(localIP)
	keys := []string{
		processTupleKey(protocol, localIP, localPort, remoteWildcard, "0"),
		processTupleKey(protocol, wildcardIP(localIP), localPort, remoteWildcard, "0"),
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, key := range keys {
		if _, ok := r.tuples[key]; ok {
			return true
		}
	}
	return false
}

func (r *processResolver) Resolve(protocol, localIP, localPort, remoteIP, remotePort string) ProcessInfo {
	if localIP == "" || localPort == "" {
		return ProcessInfo{}
	}
	r.refreshIfNeeded()
	keys := []string{
		processTupleKey(protocol, localIP, localPort, remoteIP, remotePort),
		processTupleKey(protocol, localIP, localPort, wildcardIP(localIP), "0"),
		processTupleKey(protocol, wildcardIP(localIP), localPort, wildcardIP(localIP), "0"),
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, key := range keys {
		if process, ok := r.tuples[key]; ok {
			return process
		}
	}
	return ProcessInfo{}
}

func (r *processResolver) refreshIfNeeded() {
	r.mu.RLock()
	fresh := time.Since(r.lastRefresh) < processCacheTTL
	refreshing := r.refreshing
	r.mu.RUnlock()
	if fresh || refreshing {
		return
	}

	r.mu.Lock()
	if time.Since(r.lastRefresh) < processCacheTTL || r.refreshing {
		r.mu.Unlock()
		return
	}
	r.refreshing = true
	r.mu.Unlock()

	// A desktop /proc tree can contain thousands of descriptors. Do not make
	// /api/connections wait for that scan. Serve the last known snapshot and
	// refresh ownership asynchronously; the next polling cycle picks it up.
	go func() {
		tuples := collectProcessSockets("/proc")
		now := time.Now()

		r.mu.Lock()
		if len(tuples) > 0 || len(r.tuples) == 0 {
			r.tuples = tuples
		}
		r.lastRefresh = now
		r.refreshing = false
		r.mu.Unlock()
	}()
}

func collectProcessSockets(procRoot string) map[string]ProcessInfo {
	entries := make(map[string]string)
	for _, table := range []struct {
		path     string
		protocol string
		ipv6     bool
	}{
		{"net/tcp", "tcp", false},
		{"net/tcp6", "tcp", true},
		{"net/udp", "udp", false},
		{"net/udp6", "udp", true},
	} {
		parsed, err := parseProcNetTable(filepath.Join(procRoot, table.path), table.protocol, table.ipv6)
		if err != nil {
			continue
		}
		for key, inode := range parsed {
			entries[key] = inode
		}
	}
	if len(entries) == 0 {
		return map[string]ProcessInfo{}
	}

	wanted := make(map[string]struct{}, len(entries))
	for _, inode := range entries {
		wanted[inode] = struct{}{}
	}
	owners := findSocketOwners(procRoot, wanted)
	result := make(map[string]ProcessInfo, len(entries))
	for key, inode := range entries {
		if owner, ok := owners[inode]; ok {
			result[key] = owner
		}
	}
	return result
}

func parseProcNetTable(path, protocol string, ipv6 bool) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	result := make(map[string]string)
	scanner := bufio.NewScanner(file)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			continue
		}
		localIP, localPort, err := parseProcEndpoint(fields[1], ipv6)
		if err != nil {
			continue
		}
		remoteIP, remotePort, err := parseProcEndpoint(fields[2], ipv6)
		if err != nil {
			continue
		}
		inode := fields[9]
		if inode == "" || inode == "0" {
			continue
		}
		result[processTupleKey(protocol, localIP, localPort, remoteIP, remotePort)] = inode
	}
	return result, scanner.Err()
}

func parseProcEndpoint(value string, ipv6 bool) (string, string, error) {
	address, portHex, ok := strings.Cut(value, ":")
	if !ok {
		return "", "", fmt.Errorf("invalid proc endpoint %q", value)
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", "", err
	}
	ip, err := parseProcIP(address, ipv6)
	if err != nil {
		return "", "", err
	}
	return ip, strconv.FormatUint(port, 10), nil
}

func parseProcIP(value string, ipv6 bool) (string, error) {
	raw, err := hex.DecodeString(value)
	if err != nil {
		return "", err
	}
	if !ipv6 {
		if len(raw) != net.IPv4len {
			return "", fmt.Errorf("invalid IPv4 length")
		}
		raw[0], raw[3] = raw[3], raw[0]
		raw[1], raw[2] = raw[2], raw[1]
		return net.IP(raw).String(), nil
	}
	if len(raw) != net.IPv6len {
		return "", fmt.Errorf("invalid IPv6 length")
	}
	for offset := 0; offset < len(raw); offset += 4 {
		raw[offset], raw[offset+3] = raw[offset+3], raw[offset]
		raw[offset+1], raw[offset+2] = raw[offset+2], raw[offset+1]
	}
	return net.IP(raw).String(), nil
}

func findSocketOwners(procRoot string, wanted map[string]struct{}) map[string]ProcessInfo {
	result := make(map[string]ProcessInfo)
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return result
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join(procRoot, entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var process ProcessInfo
		loaded := false
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, needed := wanted[inode]; !needed {
				continue
			}
			if !loaded {
				process = readProcessInfo(procRoot, pid)
				loaded = true
			}
			if process.PID != 0 {
				result[inode] = process
				if len(result) == len(wanted) {
					return result
				}
			}
		}
	}
	return result
}

func readProcessInfo(procRoot string, pid int) ProcessInfo {
	result := ProcessInfo{PID: pid, UID: -1}
	processDir := filepath.Join(procRoot, strconv.Itoa(pid))
	if name, err := os.ReadFile(filepath.Join(processDir, "comm")); err == nil {
		result.Name = strings.TrimSpace(string(name))
	}
	if target, err := os.Readlink(filepath.Join(processDir, "exe")); err == nil {
		exeName := strings.TrimSuffix(filepath.Base(target), " (deleted)")
		// /proc/<pid>/comm is limited to TASK_COMM_LEN (15 displayable bytes).
		// Prefer the executable basename only when comm is missing or clearly
		// truncated, preserving intentional short process names.
		if exeName != "" && (result.Name == "" || (len(result.Name) >= 15 && strings.HasPrefix(exeName, result.Name))) {
			result.Name = exeName
		}
	}
	if status, err := os.Open(filepath.Join(procRoot, strconv.Itoa(pid), "status")); err == nil {
		scanner := bufio.NewScanner(status)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) >= 2 && fields[0] == "Uid:" {
				if uid, err := strconv.Atoi(fields[1]); err == nil {
					result.UID = uid
				}
				break
			}
		}
		status.Close()
	}
	if result.UID >= 0 {
		if account, err := user.LookupId(strconv.Itoa(result.UID)); err == nil {
			result.User = account.Username
		}
	}
	return result
}

func processTupleKey(protocol, localIP, localPort, remoteIP, remotePort string) string {
	return strings.ToLower(protocol) + "|" + normalizeProcessIP(localIP) + "|" + localPort + "|" + normalizeProcessIP(remoteIP) + "|" + remotePort
}

func normalizeProcessIP(value string) string {
	ip := net.ParseIP(value)
	if ip == nil {
		return value
	}
	return ip.String()
}

func wildcardIP(value string) string {
	ip := net.ParseIP(value)
	if ip != nil && ip.To4() == nil {
		return "::"
	}
	return "0.0.0.0"
}
