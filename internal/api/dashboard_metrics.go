package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const dashboardMetricSampleInterval = 30 * time.Second

// DashboardMetricSample is one compact operational snapshot retained by the
// Manager. The table stores only numeric series used by the charts; service
// details, addresses and other sensitive/live-only fields are not duplicated.
type DashboardMetricSample struct {
	Timestamp           time.Time
	CPUPercent          float64
	MemoryPercent       float64
	DiskPercent         float64
	RXMbps              float64
	TXMbps              float64
	RXBytesTotal        uint64
	TXBytesTotal        uint64
	TrafficAvailable    bool
	RXBytes             uint64
	TXBytes             uint64
	LANRXMbps           float64
	LANTXMbps           float64
	LANRXBytesTotal     uint64
	LANTXBytesTotal     uint64
	LANTrafficObserved  bool
	LANTrafficAvailable bool
	LANRXBytes          uint64
	LANTXBytes          uint64
	DiskReadMbps        float64
	DiskWriteMbps       float64
	ConntrackTotal      int
	DNSAvailable        bool
	DNSBlockedTotal     uint64
	DNSAllowedTotal     uint64
	DNSBlocked          uint64
	DNSAllowed          uint64
	// Peak values — highest instantaneous reading observed during the 30-second
	// window before this sample was written. Zero means no peak was tracked
	// (e.g. rows recorded before this field was added).
	RXMbpsPeak        float64
	TXMbpsPeak        float64
	LANRXMbpsPeak     float64
	LANTXMbpsPeak     float64
	DiskReadMbpsPeak  float64
	DiskWriteMbpsPeak float64
}

type DashboardTimelineFilter struct {
	Since         time.Time
	Until         time.Time
	BucketSeconds int
	BucketCount   int
}

type DashboardTimelinePoint struct {
	BucketIndex         int       `json:"-"`
	Timestamp           time.Time `json:"timestamp"`
	Samples             int       `json:"samples"`
	CPUPercent          float64   `json:"cpu_percent"`
	MemoryPercent       float64   `json:"memory_percent"`
	DiskPercent         float64   `json:"disk_percent"`
	RXMbps              float64   `json:"rx_mbps"`
	TXMbps              float64   `json:"tx_mbps"`
	RXBytes             uint64    `json:"rx_bytes"`
	TXBytes             uint64    `json:"tx_bytes"`
	TrafficAvailable    int       `json:"traffic_available_samples"`
	LANRXMbps           float64   `json:"lan_rx_mbps"`
	LANTXMbps           float64   `json:"lan_tx_mbps"`
	LANRXBytes          uint64    `json:"lan_rx_bytes"`
	LANTXBytes          uint64    `json:"lan_tx_bytes"`
	LANTrafficAvailable int       `json:"lan_traffic_available_samples"`
	DiskReadMbps        float64   `json:"disk_read_mbps"`
	DiskWriteMbps       float64   `json:"disk_write_mbps"`
	ConntrackTotal      float64   `json:"conntrack_total"`
	DNSAvailable        int       `json:"dns_available_samples"`
	DNSBlocked          uint64    `json:"dns_blocked"`
	DNSAllowed          uint64    `json:"dns_allowed"`
	// Peak fields — MAX of the per-sample peaks within the bucket.
	// Zero means no peak data was recorded (rows pre-dating this feature).
	RXMbpsPeak        float64 `json:"rx_mbps_peak"`
	TXMbpsPeak        float64 `json:"tx_mbps_peak"`
	LANRXMbpsPeak     float64 `json:"lan_rx_mbps_peak"`
	LANTXMbpsPeak     float64 `json:"lan_tx_mbps_peak"`
	DiskReadMbpsPeak  float64 `json:"disk_read_mbps_peak"`
	DiskWriteMbpsPeak float64 `json:"disk_write_mbps_peak"`
}

type DashboardHistoryWriter interface {
	InsertDashboardMetricSample(DashboardMetricSample) error
	DeleteOldDashboardMetricSamples(int) error
}

type DashboardTimelineStore interface {
	AggregateDashboardTimeline(
		DashboardTimelineFilter,
	) ([]DashboardTimelinePoint, error)
}

type DashboardHandler struct {
	store DashboardTimelineStore
}

func NewDashboardHandler(store DashboardTimelineStore) *DashboardHandler {
	return &DashboardHandler{store: store}
}

func dashboardTimelineBucketShape(
	rangeSeconds int,
	requestedBuckets int,
) (int, int) {
	if rangeSeconds < 1 {
		rangeSeconds = 1
	}
	if requestedBuckets < 24 {
		requestedBuckets = 24
	}
	if requestedBuckets > 120 {
		requestedBuckets = 120
	}

	sampleSeconds := int(dashboardMetricSampleInterval / time.Second)
	maxUsefulBuckets := (rangeSeconds + sampleSeconds - 1) / sampleSeconds
	if maxUsefulBuckets < 1 {
		maxUsefulBuckets = 1
	}
	if requestedBuckets > maxUsefulBuckets {
		requestedBuckets = maxUsefulBuckets
	}

	bucketSeconds := (rangeSeconds + requestedBuckets - 1) /
		requestedBuckets
	if bucketSeconds < 1 {
		bucketSeconds = 1
	}
	return requestedBuckets, bucketSeconds
}

// DecodeDashboardMetricSample extracts chart series from a Net-Daemon metrics
// response. Host retains its protected interface as the primary series.
// Gateway keeps WAN as the primary series and records the configured LAN role
// independently, so the dashboard never presents WAN input as LAN traffic.
func DecodeDashboardMetricSample(
	payload json.RawMessage,
) (DashboardMetricSample, error) {
	var raw struct {
		CPUPercent    float64 `json:"cpu_percent"`
		MemoryPercent float64 `json:"mem_percent"`
		DiskPercent   float64 `json:"disk_percent"`
		DiskReadMbps  float64 `json:"disk_read_mbps"`
		DiskWriteMbps float64 `json:"disk_write_mbps"`
		Mode          string  `json:"mode"`
		Timestamp     int64   `json:"timestamp_ms"`
		Interfaces    []struct {
			Name    string  `json:"name"`
			Role    string  `json:"role"`
			RXMbps  float64 `json:"rx_mbps"`
			TXMbps  float64 `json:"tx_mbps"`
			RXBytes uint64  `json:"rx_bytes"`
			TXBytes uint64  `json:"tx_bytes"`
		} `json:"interfaces"`
		Conntrack struct {
			Total int `json:"total"`
		} `json:"conntrack"`
		DNSPolicy struct {
			Available    bool   `json:"available"`
			BlockedTotal uint64 `json:"blocked_total"`
			AllowedTotal uint64 `json:"allowed_total"`
		} `json:"dns_policy"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return DashboardMetricSample{}, err
	}

	primary := -1
	primaryRole := "host"
	gatewayMode := strings.EqualFold(raw.Mode, "gateway")
	if gatewayMode {
		primaryRole = "wan"
	}
	var lanRXMbps, lanTXMbps float64
	var lanRXBytes, lanTXBytes uint64
	lanObserved := false
	for index, item := range raw.Interfaces {
		role := strings.ToLower(strings.TrimSpace(item.Role))
		if role == primaryRole {
			primary = index
		}
		if gatewayMode && role == "lan" {
			lanObserved = true
			lanRXMbps += item.RXMbps
			lanTXMbps += item.TXMbps
			lanRXBytes += item.RXBytes
			lanTXBytes += item.TXBytes
		}
	}
	// Compatibility fallback for metrics emitted by an older Net-Daemon.
	if primary < 0 {
		for index, item := range raw.Interfaces {
			name := strings.ToLower(item.Name)
			if name != "lo" && !strings.Contains(name, "lan") {
				primary = index
				break
			}
		}
	}
	if primary < 0 && len(raw.Interfaces) > 0 {
		primary = 0
	}
	timestamp := time.Now().UTC()
	if raw.Timestamp > 0 {
		timestamp = time.UnixMilli(raw.Timestamp).UTC()
	}
	sample := DashboardMetricSample{
		Timestamp:       timestamp,
		CPUPercent:      raw.CPUPercent,
		MemoryPercent:   raw.MemoryPercent,
		DiskPercent:     raw.DiskPercent,
		DiskReadMbps:    raw.DiskReadMbps,
		DiskWriteMbps:   raw.DiskWriteMbps,
		ConntrackTotal:  raw.Conntrack.Total,
		DNSAvailable:    raw.DNSPolicy.Available,
		DNSBlockedTotal: raw.DNSPolicy.BlockedTotal,
		DNSAllowedTotal: raw.DNSPolicy.AllowedTotal,
	}
	if primary >= 0 {
		sample.RXMbps = raw.Interfaces[primary].RXMbps
		sample.TXMbps = raw.Interfaces[primary].TXMbps
		sample.RXBytesTotal = raw.Interfaces[primary].RXBytes
		sample.TXBytesTotal = raw.Interfaces[primary].TXBytes
	}
	if lanObserved {
		sample.LANRXMbps = lanRXMbps
		sample.LANTXMbps = lanTXMbps
		sample.LANRXBytesTotal = lanRXBytes
		sample.LANTXBytesTotal = lanTXBytes
		sample.LANTrafficObserved = true
	}
	return sample, nil
}

// GET /api/dashboard/timeline
func (h *DashboardHandler) GetTimeline(
	w http.ResponseWriter,
	r *http.Request,
) {
	since, until, err := connectionHistoryRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	bucketCount := 60
	if parsed, parseErr := strconv.Atoi(
		r.URL.Query().Get("buckets"),
	); parseErr == nil {
		bucketCount = parsed
	}
	rangeSeconds := int(until.Sub(since) / time.Second)
	bucketCount, bucketSeconds := dashboardTimelineBucketShape(
		rangeSeconds,
		bucketCount,
	)

	rows, err := h.store.AggregateDashboardTimeline(
		DashboardTimelineFilter{
			Since:         since,
			Until:         until,
			BucketSeconds: bucketSeconds,
			BucketCount:   bucketCount,
		},
	)
	if err != nil {
		writeError(
			w,
			http.StatusInternalServerError,
			"failed to aggregate dashboard timeline: "+err.Error(),
		)
		return
	}

	points := make([]DashboardTimelinePoint, bucketCount)
	for index := range points {
		points[index].BucketIndex = index
		points[index].Timestamp = since.Add(
			time.Duration(index*bucketSeconds) * time.Second,
		)
	}
	for _, row := range rows {
		if row.BucketIndex < 0 || row.BucketIndex >= len(points) {
			continue
		}
		row.Timestamp = points[row.BucketIndex].Timestamp
		points[row.BucketIndex] = row
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"from":           since,
		"to":             until,
		"bucket_seconds": bucketSeconds,
		"sample_interval_seconds": int(
			dashboardMetricSampleInterval / time.Second,
		),
		"security_source": "dnstap-rpz-ra",
		"points":          points,
	})
}
