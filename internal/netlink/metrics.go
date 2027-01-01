// Package netlink - MetricsCollector reads live system metrics.
// Uses /proc filesystem directly (no shell commands like `top` or `free`).
// For interface stats, prefers Netlink over /proc/net/dev for accuracy.
package netlink

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// SystemMetrics is the payload returned by get_metrics.
type SystemMetrics struct {
	CPUPercent       float64           `json:"cpu_percent"`
	CPUCores         int               `json:"cpu_cores"`
	CPUTemp          float64           `json:"cpu_temp"`
	CPUTempAvailable bool              `json:"cpu_temp_available"`
	CPUTempSource    string            `json:"cpu_temp_source,omitempty"`
	MemUsedMB        uint64            `json:"mem_used_mb"`
	MemTotalMB       uint64            `json:"mem_total_mb"`
	MemPercent       float64           `json:"mem_percent"`
	DiskUsedGB       float64           `json:"disk_used_gb"`
	DiskTotalGB      float64           `json:"disk_total_gb"`
	DiskPercent      float64           `json:"disk_percent"`
	DiskReadMBps     float64           `json:"disk_read_mbps"`
	DiskWriteMBps    float64           `json:"disk_write_mbps"`
	UptimeS          uint64            `json:"uptime_s"`
	LoadAvg          [3]float64        `json:"load_avg"`
	Interfaces       []IfaceMetrics    `json:"interfaces"`
	Conntrack        ConntrackStats    `json:"conntrack"`
	Services         map[string]string `json:"services"`
	Mode             string            `json:"mode"`
	Gateway          string            `json:"gateway"`
	GatewayIPv6      string            `json:"gateway_ipv6"`
	WANProbeReady    bool              `json:"wan_probe_ready"`
	WANRTTMs         float64           `json:"wan_rtt_ms"`
	WANLossPct       float64           `json:"wan_loss_pct"`
	ActiveSockets    int               `json:"active_sockets"`
	LANClients       int               `json:"lan_clients"`
	LANLANMbps       float64           `json:"lan_lan_mbps"`
	DNS              string            `json:"dns"`
	Hostname         string            `json:"hostname"`
	OSName           string            `json:"os_name"`
	KernelVer        string            `json:"kernel_version"`
	ProcessHealth    []ProcHealth      `json:"process_health"`
	DNSPolicy        DNSPolicyMetrics  `json:"dns_policy"`
	Timestamp        int64             `json:"timestamp_ms"`
}

type IfaceMetrics struct {
	Name       string   `json:"name"`
	Role       string   `json:"role,omitempty"`
	IPv4       string   `json:"ipv4"`
	IPv6       []string `json:"ipv6"`
	MAC        string   `json:"mac"`
	Up         bool     `json:"up"`
	RxBytes    uint64   `json:"rx_bytes"`
	TxBytes    uint64   `json:"tx_bytes"`
	RxDrops    uint64   `json:"rx_drops"`
	TxDrops    uint64   `json:"tx_drops"`
	RxPPS      float64  `json:"rx_pps"`
	TxPPS      float64  `json:"tx_pps"`
	RxMbps     float64  `json:"rx_mbps"`
	TxMbps     float64  `json:"tx_mbps"`
	PeakRxMbps float64  `json:"peak_rx_mbps_1h"`
	SpeedMbps  int      `json:"speed_mbps,omitempty"`
}

type ProcHealth struct {
	Name   string  `json:"name"`
	PID    int     `json:"pid"`
	Active bool    `json:"active"`
	CPU    float64 `json:"cpu_percent"`
	MemMB  float64 `json:"mem_mb"`
	Error  string  `json:"error,omitempty"`
}

type ConntrackStats struct {
	Total    int `json:"total"`
	Max      int `json:"max"`
	TCP      int `json:"tcp"`
	UDP      int `json:"udp"`
	TCPEst   int `json:"tcp_established"`
	UDPUNREP int `json:"udp_unreplied"`
}

// DNSPolicyMetrics contains cumulative Unbound counters and the rate measured
// between two lightweight stats snapshots. It deliberately describes only RPZ
// decisions; firewall packets and IDS alerts use different units and must not
// be silently added to these values.
type DNSPolicyMetrics struct {
	Available         bool    `json:"available"`
	Source            string  `json:"source"`
	QueriesTotal      uint64  `json:"queries_total"`
	BlockedTotal      uint64  `json:"blocked_total"`
	AllowedTotal      uint64  `json:"allowed_total"`
	CacheHits         uint64  `json:"cache_hits"`
	Recursive         uint64  `json:"recursive"`
	NXDomain          uint64  `json:"nxdomain"`
	CategoryCache     uint64  `json:"category_cache"`
	CategoryRecursive uint64  `json:"category_recursive"`
	CategoryBlocked   uint64  `json:"category_blocked"`
	CategoryNXDomain  uint64  `json:"category_nxdomain"`
	HitRatePct        float64 `json:"hit_rate_pct"`
	BlockedRate       float64 `json:"blocked_rate"`
	AllowedRate       float64 `json:"allowed_rate"`
}

// MetricsCollector keeps a previous snapshot to calculate deltas (pps, Mbps)
type MetricsCollector struct {
	collectMu    sync.Mutex
	mu           sync.Mutex
	prev         map[string]ifaceSnapshot
	prevTime     time.Time
	prevDiskTime time.Time
	prevDiskRD   uint64
	prevDiskWR   uint64
	prevCPU      cpuStat
	cpuReady     bool
	peakRX       map[string][]peakSample

	gatewayProbeMu sync.Mutex
	gatewayProbe   gatewayProbeResult
	gatewayRunning bool

	healthCachedAt      time.Time
	cachedServices      map[string]string
	cachedProcessHealth []ProcHealth

	// Cached system info
	hostname  string
	osName    string
	kernelVer string
}

type ifaceSnapshot struct {
	rx, tx       uint64
	rxPkt, txPkt uint64
}

type peakSample struct {
	at   time.Time
	mbps float64
}

type gatewayProbeResult struct {
	gateway   string
	checkedAt time.Time
	ready     bool
	rttMs     float64
	lossPct   float64
}

func NewMetricsCollector() *MetricsCollector {
	mc := &MetricsCollector{
		prev:   make(map[string]ifaceSnapshot),
		peakRX: make(map[string][]peakSample),
	}
	now := time.Now()
	// Seed every monotonic baseline. An unseeded map previously made the first
	// network rate sample depend on time since year zero, and counter resets could
	// underflow uint64 deltas into impossible traffic spikes.
	mc.prev = mc.collectIfaceSnapshots()
	mc.prevTime = now
	mc.prevDiskRD, mc.prevDiskWR = readDiskSectors()
	mc.prevDiskTime = now
	if cpu, err := readCPUStat(); err == nil {
		mc.prevCPU = cpu
		mc.cpuReady = true
	}

	mc.hostname, _ = os.Hostname()
	mc.osName = readOSRelease()
	mc.kernelVer = readKernelRelease()

	return mc
}

func readOSRelease() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
		}
	}
	return "Linux"
}

func readKernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "unknown"
	}
	var buf []byte
	for _, b := range uts.Release {
		if b == 0 {
			break
		}
		buf = append(buf, byte(b))
	}
	return string(buf)
}

// Collect reads all metrics and returns a filled SystemMetrics struct.
// Called by the dispatcher on every get_metrics IPC request.
func (mc *MetricsCollector) Collect() (*SystemMetrics, error) {
	// Delta metrics share mutable baselines. IPC can serve concurrent requests,
	// so serialize complete samples to prevent overlapping collectors from
	// corrupting network, disk or CPU deltas.
	mc.collectMu.Lock()
	defer mc.collectMu.Unlock()

	m := &SystemMetrics{
		Timestamp: time.Now().UnixMilli(),
		Hostname:  mc.hostname,
		OSName:    mc.osName,
		KernelVer: mc.kernelVer,
	}

	// CPU — calculated from the previous collector sample without sleeping.
	cpu, err := mc.collectCPUPercent()
	if err == nil {
		m.CPUPercent = cpu
	}
	m.CPUCores = runtime.NumCPU()
	temperature := readCPUTemperature("/sys/class")
	m.CPUTemp = temperature.celsius
	m.CPUTempAvailable = temperature.available
	m.CPUTempSource = temperature.source

	// Memory
	memTotal, memAvail, err := readMemInfo()
	if err == nil {
		m.MemTotalMB = memTotal / 1024
		used := memTotal - memAvail
		m.MemUsedMB = used / 1024
		if memTotal > 0 {
			m.MemPercent = float64(used) / float64(memTotal) * 100
		}
	}

	// Disk space
	diskUsed, diskTotal, err := readDiskStats("/")
	if err == nil {
		m.DiskUsedGB = diskUsed
		m.DiskTotalGB = diskTotal
		if diskTotal > 0 {
			m.DiskPercent = diskUsed / diskTotal * 100
		}
	}

	// Disk I/O Delta
	now := time.Now()
	rd, wr := readDiskSectors()
	diskDt := now.Sub(mc.prevDiskTime).Seconds()
	if diskDt > 0 {
		rdSectors := monotonicDelta(rd, mc.prevDiskRD)
		wrSectors := monotonicDelta(wr, mc.prevDiskWR)
		// 1 sector = 512 bytes on Linux
		m.DiskReadMBps = float64(rdSectors) * 512 / 1024 / 1024 / diskDt
		m.DiskWriteMBps = float64(wrSectors) * 512 / 1024 / 1024 / diskDt
	}
	mc.prevDiskRD = rd
	mc.prevDiskWR = wr
	mc.prevDiskTime = now

	// Uptime
	m.UptimeS = readUptime()

	// Load average
	m.LoadAvg = readLoadAvg()

	// Network interfaces — use Netlink for accurate byte counts
	m.Interfaces = mc.collectIfaceMetrics()
	m.ActiveSockets = readActiveSockets()

	// Conntrack
	m.Conntrack = readConntrack()

	// Service/process probes execute systemctl/pgrep. Cache them briefly so the
	// two-second dashboard stream does not spawn a dozen subprocesses per frame.
	m.Services, m.ProcessHealth = mc.collectCachedHealth(now)

	// Mode (Host vs Gateway proxy by IP forwarding)
	m.Mode = "host"
	ipv4Forwarding, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	ipv6Forwarding, _ := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
	if strings.TrimSpace(string(ipv4Forwarding)) == "1" ||
		strings.TrimSpace(string(ipv6Forwarding)) == "1" {
		m.Mode = "gateway"
	}

	// Keep default gateways separate so neither family is discarded.
	m.Gateway = readDefaultGateway()
	m.GatewayIPv6 = readDefaultGatewayIPv6()
	probe := mc.gatewayProbeSnapshot(m.Gateway, now)
	m.WANProbeReady = probe.ready
	m.WANRTTMs = probe.rttMs
	m.WANLossPct = probe.lossPct

	// DNS
	m.DNS = readDNS()

	return m, nil
}

const systemHealthCacheTTL = 5 * time.Second

func (mc *MetricsCollector) collectCachedHealth(now time.Time) (map[string]string, []ProcHealth) {
	if mc.healthCachedAt.IsZero() || now.Sub(mc.healthCachedAt) >= systemHealthCacheTTL {
		mc.cachedServices = map[string]string{
			"nftables": getServiceState("nftables"),
			"unbound":  getServiceState("unbound"),
			"suricata": getServiceState("suricata"),
			"dhcp":     getServiceState("secentral-dhcp"),
		}
		mc.cachedProcessHealth = []ProcHealth{
			getProcHealth("secentral-manager"),
			getProcHealth("secentral-netdaemon"),
			getProcHealthByUnit("nftables"),
			getProcHealthByUnit("unbound"),
			getProcHealthByUnit("suricata"),
			getProcHealthByUnit("secentral-dhcp"),
			getProcHealthByUnits(
				"networking",
				"NetworkManager.service",
				"systemd-networkd.service",
				"networking.service",
				"wicked.service",
				"connman.service",
				"dhcpcd.service",
			),
		}
		mc.healthCachedAt = now
	}
	services := make(map[string]string, len(mc.cachedServices))
	for key, value := range mc.cachedServices {
		services[key] = value
	}
	health := append([]ProcHealth(nil), mc.cachedProcessHealth...)
	return services, health
}

func getServiceState(name string) string {
	out, err := exec.Command("systemctl", "is-active", name).Output()
	state := strings.TrimSpace(string(out))
	if err != nil {
		if state == "" {
			return "stopped"
		}
		// Typically returns "inactive" or "failed" if there's an error
		if state == "inactive" {
			return "stopped"
		}
		return state
	}
	if state == "active" {
		return "running"
	}
	return state
}

// ── /proc readers ─────────────────────────────────────────────

// collectCPUPercent calculates CPU utilization from consecutive collector
// samples. It deliberately does not sleep inside the request path, which keeps
// the metrics IPC responsive even when several dashboards reconnect together.
func (mc *MetricsCollector) collectCPUPercent() (float64, error) {
	current, err := readCPUStat()
	if err != nil {
		return 0, err
	}
	previous := mc.prevCPU
	ready := mc.cpuReady
	mc.prevCPU = current
	mc.cpuReady = true
	if !ready || current.total < previous.total || current.idle < previous.idle {
		return 0, nil
	}
	totalDelta := current.total - previous.total
	if totalDelta == 0 {
		return 0, nil
	}
	idleDelta := current.idle - previous.idle
	value := (1 - float64(idleDelta)/float64(totalDelta)) * 100
	if value < 0 {
		return 0, nil
	}
	if value > 100 {
		return 100, nil
	}
	return value, nil
}

type cpuStat struct{ idle, total uint64 }

func readCPUStat() (cpuStat, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuStat{}, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			break
		}
		nums := make([]uint64, len(fields)-1)
		for i, s := range fields[1:] {
			nums[i], _ = strconv.ParseUint(s, 10, 64)
		}
		// idle = index 3 (idle) + index 4 (iowait)
		idle := nums[3] + nums[4]
		total := uint64(0)
		for _, n := range nums {
			total += n
		}
		return cpuStat{idle: idle, total: total}, nil
	}
	return cpuStat{}, fmt.Errorf("cpu line not found in /proc/stat")
}

// readMemInfo parses /proc/meminfo for MemTotal and MemAvailable (kB).
func readMemInfo() (total, avail uint64, err error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			total = val
		case "MemAvailable:":
			avail = val
		}
		if total > 0 && avail > 0 {
			break
		}
	}
	return total, avail, nil
}

// readDiskStats uses syscall.Statfs to get disk usage for a path.
func readDiskStats(path string) (usedGB, totalGB float64, err error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, 0, err
	}
	total := float64(stat.Blocks) * float64(stat.Bsize)
	free := float64(stat.Bfree) * float64(stat.Bsize)
	used := total - free
	return used / 1e9, total / 1e9, nil
}

// readDiskSectors uses /proc/diskstats to count total sectors read/write across standard block devs.
func readDiskSectors() (rd uint64, wr uint64) {
	f, err := os.Open("/proc/diskstats")
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 14 {
			dev := fields[2]
			// Aggregate only whole physical/virtual disks. Counting both a disk and
			// its partitions double-counts I/O (notably nvme0n1 + nvme0n1p1).
			if !isWholeDiskDevice(dev) {
				continue
			}
			r, _ := strconv.ParseUint(fields[5], 10, 64) // sectors read
			w, _ := strconv.ParseUint(fields[9], 10, 64) // sectors written
			rd += r
			wr += w
		}
	}
	return
}

func isWholeDiskDevice(dev string) bool {
	if strings.HasPrefix(dev, "nvme") {
		return !strings.Contains(dev, "p")
	}
	if strings.HasPrefix(dev, "mmcblk") {
		return !strings.Contains(dev, "p")
	}
	for _, prefix := range []string{"sd", "vd", "xvd"} {
		if strings.HasPrefix(dev, prefix) {
			return dev != "" && !strings.ContainsAny(dev[len(prefix):], "0123456789")
		}
	}
	return false
}

// readUptime reads /proc/uptime (seconds since boot).
func readUptime() uint64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	f, _ := strconv.ParseFloat(fields[0], 64)
	return uint64(f)
}

// readLoadAvg reads /proc/loadavg.
func readLoadAvg() [3]float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return [3]float64{}
	}
	fields := strings.Fields(string(data))
	var la [3]float64
	for i := 0; i < 3 && i < len(fields); i++ {
		la[i], _ = strconv.ParseFloat(fields[i], 64)
	}
	return la
}

func readActiveSockets() int {
	data, err := os.ReadFile("/proc/net/sockstat")
	if err != nil {
		return 0
	}
	return parseActiveSockets(bytes.NewReader(data))
}

func parseActiveSockets(reader io.Reader) int {
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 3 && fields[0] == "sockets:" && fields[1] == "used" {
			value, err := strconv.Atoi(fields[2])
			if err == nil && value >= 0 {
				return value
			}
		}
	}
	return 0
}

const gatewayProbeInterval = 15 * time.Second

var (
	pingLossPattern = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)% packet loss`)
	pingRTTPattern  = regexp.MustCompile(`=\s*[0-9.]+/([0-9.]+)/[0-9.]+(?:/[0-9.]+)?\s*ms`)
)

// gatewayProbeSnapshot returns the last complete probe immediately and starts
// a refresh in the background when it becomes stale. Network health probes
// must never stall the two-second metrics stream.
func (mc *MetricsCollector) gatewayProbeSnapshot(gateway string, now time.Time) gatewayProbeResult {
	gateway = strings.TrimSpace(gateway)
	if gateway == "" {
		return gatewayProbeResult{}
	}

	mc.gatewayProbeMu.Lock()
	if mc.gatewayProbe.gateway != gateway {
		mc.gatewayProbe = gatewayProbeResult{gateway: gateway}
	}
	result := mc.gatewayProbe
	stale := result.checkedAt.IsZero() || now.Sub(result.checkedAt) >= gatewayProbeInterval
	if stale && !mc.gatewayRunning {
		mc.gatewayRunning = true
		go mc.refreshGatewayProbe(gateway)
	}
	mc.gatewayProbeMu.Unlock()
	return result
}

func (mc *MetricsCollector) refreshGatewayProbe(gateway string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ping", "-n", "-q", "-c", "3", "-W", "1", gateway)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, _ := cmd.CombinedOutput()
	rtt, loss, ready := parsePingSummary(output)

	mc.gatewayProbeMu.Lock()
	defer mc.gatewayProbeMu.Unlock()
	if mc.gatewayProbe.gateway == gateway {
		mc.gatewayProbe = gatewayProbeResult{
			gateway:   gateway,
			checkedAt: time.Now(),
			ready:     ready,
			rttMs:     rtt,
			lossPct:   loss,
		}
	}
	mc.gatewayRunning = false
}

func parsePingSummary(output []byte) (rttMs, lossPct float64, ready bool) {
	lossMatch := pingLossPattern.FindSubmatch(output)
	if len(lossMatch) != 2 {
		return 0, 0, false
	}
	lossPct, err := strconv.ParseFloat(string(lossMatch[1]), 64)
	if err != nil {
		return 0, 0, false
	}
	ready = true
	if rttMatch := pingRTTPattern.FindSubmatch(output); len(rttMatch) == 2 {
		rttMs, _ = strconv.ParseFloat(string(rttMatch[1]), 64)
	}
	return rttMs, lossPct, ready
}

// ── Interface metrics via Netlink ─────────────────────────────

func (mc *MetricsCollector) collectIfaceSnapshots() map[string]ifaceSnapshot {
	result := make(map[string]ifaceSnapshot)
	links, err := vnl.LinkList()
	if err != nil {
		return result
	}
	for _, l := range links {
		s := l.Attrs().Statistics
		if s == nil {
			continue
		}
		result[l.Attrs().Name] = ifaceSnapshot{
			rx: s.RxBytes, tx: s.TxBytes,
			rxPkt: s.RxPackets, txPkt: s.TxPackets,
		}
	}
	return result
}

func (mc *MetricsCollector) collectIfaceMetrics() []IfaceMetrics {
	mc.mu.Lock()
	defer mc.mu.Unlock()

	now := time.Now()
	current := mc.collectIfaceSnapshots()
	dt := now.Sub(mc.prevTime).Seconds()
	if dt <= 0 {
		dt = 1
	}

	var result []IfaceMetrics
	links, _ := vnl.LinkList()
	for _, l := range links {
		name := l.Attrs().Name
		cur, ok := current[name]
		if !ok {
			continue
		}

		var rxDelta, txDelta, rxPktDelta, txPktDelta uint64
		if previous, exists := mc.prev[name]; exists {
			rxDelta = monotonicDelta(cur.rx, previous.rx)
			txDelta = monotonicDelta(cur.tx, previous.tx)
			rxPktDelta = monotonicDelta(cur.rxPkt, previous.rxPkt)
			txPktDelta = monotonicDelta(cur.txPkt, previous.txPkt)
		}

		im := IfaceMetrics{
			Name:      name,
			Up:        l.Attrs().OperState == vnl.OperUp || l.Attrs().Flags&0x1 != 0,
			MAC:       l.Attrs().HardwareAddr.String(),
			RxBytes:   cur.rx,
			TxBytes:   cur.tx,
			RxPPS:     float64(rxPktDelta) / dt,
			TxPPS:     float64(txPktDelta) / dt,
			RxMbps:    float64(rxDelta) * 8 / dt / 1e6,
			TxMbps:    float64(txDelta) * 8 / dt / 1e6,
			SpeedMbps: readLinkSpeedMbps(name),
		}
		if stats := l.Attrs().Statistics; stats != nil {
			im.RxDrops = stats.RxDropped
			im.TxDrops = stats.TxDropped
		}
		im.PeakRxMbps = mc.recordPeakRX(name, now, im.RxMbps)

		// Keep the compact first-IPv4 field for compatibility and preserve all
		// IPv6 addresses for dual-stack presentation and future interface work.
		addrs, err := vnl.AddrList(l, vnl.FAMILY_V4)
		if err == nil && len(addrs) > 0 {
			im.IPv4 = addrs[0].IP.String()
		}
		addrs, err = vnl.AddrList(l, vnl.FAMILY_V6)
		if err == nil {
			for _, address := range addrs {
				if address.IP != nil {
					im.IPv6 = append(im.IPv6, address.IP.String())
				}
			}
		}

		result = append(result, im)
	}

	mc.prev = current
	mc.prevTime = now
	for name := range mc.peakRX {
		if _, exists := current[name]; !exists {
			delete(mc.peakRX, name)
		}
	}
	return result
}

func (mc *MetricsCollector) recordPeakRX(name string, now time.Time, value float64) float64 {
	cutoff := now.Add(-time.Hour)
	samples := mc.peakRX[name]
	first := 0
	for first < len(samples) && samples[first].at.Before(cutoff) {
		first++
	}
	if first > 0 {
		samples = append([]peakSample(nil), samples[first:]...)
	}
	samples = append(samples, peakSample{at: now, mbps: value})
	mc.peakRX[name] = samples
	peak := 0.0
	for _, sample := range samples {
		if sample.mbps > peak {
			peak = sample.mbps
		}
	}
	return peak
}

func monotonicDelta(current, previous uint64) uint64 {
	if current < previous {
		return 0
	}
	return current - previous
}

func readLinkSpeedMbps(name string) int {
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		return 0
	}
	data, err := os.ReadFile("/sys/class/net/" + name + "/speed")
	if err != nil {
		return 0
	}
	speed, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || speed <= 0 {
		return 0
	}
	return speed
}

// readDefaultGateway reads /proc/net/route for the default gateway.
func readDefaultGateway() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 3 && fields[1] == "00000000" {
			// Gateway is hex-encoded in little-endian
			gw, err := strconv.ParseUint(fields[2], 16, 32)
			if err == nil {
				return fmt.Sprintf("%d.%d.%d.%d", byte(gw), byte(gw>>8), byte(gw>>16), byte(gw>>24))
			}
		}
	}
	return ""
}

func readDefaultGatewayIPv6() string {
	routes, err := vnl.RouteList(nil, vnl.FAMILY_V6)
	if err != nil {
		return ""
	}
	for _, route := range routes {
		if route.Gw == nil {
			continue
		}
		if route.Dst == nil {
			return route.Gw.String()
		}
		ones, bits := route.Dst.Mask.Size()
		if bits == 128 && ones == 0 {
			return route.Gw.String()
		}
	}
	return ""
}

// readDNS reads the first nameserver from /etc/resolv.conf.
func readDNS() string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "nameserver") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				return parts[1]
			}
		}
	}
	return ""
}

// getProcHealth reads /proc for a named process and returns health info.
func getProcHealth(name string) ProcHealth {
	ph := ProcHealth{Name: name}
	out, err := exec.Command("pgrep", "-f", name).Output()
	if err != nil {
		ph.Error = "not running"
		return ph
	}
	pidStr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	pid, err := strconv.Atoi(pidStr)
	if err != nil {
		ph.Error = "pid parse error"
		return ph
	}
	ph.PID = pid
	ph.Active = true

	// Read VmRSS from /proc/[pid]/status
	statusData, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err == nil {
		for _, line := range strings.Split(string(statusData), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					kb, _ := strconv.ParseFloat(parts[1], 64)
					ph.MemMB = kb / 1024
				}
			}
		}
	}

	// Read CPU from /proc/[pid]/stat (rough: utime+stime ticks)
	statData, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err == nil {
		fields := strings.Fields(string(statData))
		if len(fields) > 14 {
			utime, _ := strconv.ParseFloat(fields[13], 64)
			stime, _ := strconv.ParseFloat(fields[14], 64)
			uptime := readUptime()
			starttime, _ := strconv.ParseFloat(fields[21], 64)
			clkTck := 100.0 // sysconf(_SC_CLK_TCK) is 100 on most Linux
			procUptime := float64(uptime) - (starttime / clkTck)
			if procUptime > 0 {
				ph.CPU = ((utime + stime) / clkTck / procUptime) * 100
			}
		}
	}

	return ph
}

// getProcHealthByUnit reads process health for a systemd unit.
// Uses `systemctl show` to get MainPID (no shell needed, direct exec).
// Handles oneshot services (like nftables) that have PID=0 when active.
func getProcHealthByUnit(unitName string) ProcHealth {
	ph := ProcHealth{Name: unitName}

	// Check if the service is active
	stateOut, err := exec.Command("systemctl", "is-active", unitName).Output()
	state := strings.TrimSpace(string(stateOut))
	if err != nil || (state != "active" && state != "activating") {
		ph.Error = "not running"
		return ph
	}
	ph.Active = true

	// Get the MainPID from systemd
	pidOut, err := exec.Command("systemctl", "show", "-p", "MainPID", "--value", unitName).Output()
	if err != nil {
		return ph
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidOut)))
	if err != nil || pid == 0 {
		// Oneshot services (nftables) have PID 0 — they're active but have no resident process
		return ph
	}
	ph.PID = pid

	// Read VmRSS from /proc/[pid]/status
	statusData, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err == nil {
		for _, line := range strings.Split(string(statusData), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					kb, _ := strconv.ParseFloat(parts[1], 64)
					ph.MemMB = kb / 1024
				}
			}
		}
	}

	// Read CPU from /proc/[pid]/stat
	statData, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err == nil {
		fields := strings.Fields(string(statData))
		if len(fields) > 14 {
			utime, _ := strconv.ParseFloat(fields[13], 64)
			stime, _ := strconv.ParseFloat(fields[14], 64)
			uptime := readUptime()
			starttime, _ := strconv.ParseFloat(fields[21], 64)
			clkTck := 100.0
			procUptime := float64(uptime) - (starttime / clkTck)
			if procUptime > 0 {
				ph.CPU = ((utime + stime) / clkTck / procUptime) * 100
			}
		}
	}

	return ph
}

// getProcHealthByUnits reports one logical service backed by the first active
// distribution-specific systemd unit. Linux distributions do not share a
// canonical network-manager unit, so probing only networking.service makes a
// healthy NetworkManager or systemd-networkd host look unknown in the UI.
func getProcHealthByUnits(logicalName string, unitNames ...string) ProcHealth {
	for _, unitName := range unitNames {
		health := getProcHealthByUnit(unitName)
		if !health.Active {
			continue
		}
		health.Name = logicalName
		return health
	}
	return ProcHealth{Name: logicalName, Error: "not running"}
}

func addConntrackProtocol(stats *ConntrackStats, protocol uint8) {
	stats.Total++
	switch protocol {
	case unix.IPPROTO_TCP:
		stats.TCP++
	case unix.IPPROTO_UDP:
		stats.UDP++
	}
}

func readConntrackNetlink() (ConntrackStats, bool) {
	var stats ConntrackStats
	detailed := false
	for _, family := range []vnl.InetFamily{unix.AF_INET, unix.AF_INET6} {
		flows, err := vnl.ConntrackTableList(vnl.ConntrackTable, family)
		if err != nil {
			continue
		}
		detailed = true
		for _, flow := range flows {
			if flow == nil {
				continue
			}
			addConntrackProtocol(&stats, flow.Forward.Protocol)
			if flow.Forward.Protocol == unix.IPPROTO_TCP && flow.ProtoInfo != nil {
				if tcpInfo, ok := flow.ProtoInfo.(*vnl.ProtoInfoTCP); ok &&
					tcpStateToString(tcpInfo.State) == "ESTABLISHED" {
					stats.TCPEst++
				}
			}
			if flow.Forward.Protocol == unix.IPPROTO_UDP &&
				flow.Reverse.Packets == 0 {
				stats.UDPUNREP++
			}
		}
	}
	return stats, detailed
}

// readConntrack reads the same IPv4/IPv6 Netlink tables used by the
// Connections screen. The sysctl remains a reliable fallback for the total
// when detailed protocol data is unavailable.
func readConntrack() ConntrackStats {
	var stats ConntrackStats

	// Always read max — it's world-readable
	if b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max"); err == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			stats.Max = v
		}
	}

	if detailed, ok := readConntrackNetlink(); ok {
		detailed.Max = stats.Max
		return detailed
	}

	// Compatibility fallback for kernels that still expose the proc table.
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		f, err = os.Open("/proc/net/ip_conntrack")
	}
	if err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			fields := strings.Fields(line)
			if len(fields) < 3 {
				addConntrackProtocol(&stats, 0)
				continue
			}
			switch strings.ToLower(fields[2]) {
			case "tcp":
				addConntrackProtocol(&stats, unix.IPPROTO_TCP)
				if strings.Contains(line, "ESTABLISHED") {
					stats.TCPEst++
				}
			case "udp":
				addConntrackProtocol(&stats, unix.IPPROTO_UDP)
				if strings.Contains(line, "UNREPLIED") {
					stats.UDPUNREP++
				}
			default:
				addConntrackProtocol(&stats, 0)
			}
		}
	} else {
		// Fallback: read the count from sysctl (world-readable)
		if b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count"); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				stats.Total = v
			}
		}
	}

	return stats
}

// suppress unused import if not on Linux
var _ = runtime.GOOS
