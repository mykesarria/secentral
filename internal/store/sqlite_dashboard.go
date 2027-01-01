package store

import (
	"fmt"
	"strings"
)

// migrateDashboardMetricColumns adds the traffic, LAN and peak columns to
// databases created before those dashboard series existed.
func (s *DB) migrateDashboardMetricColumns() error {
	dashboardMetricColumns := []string{
		`ALTER TABLE dashboard_metric_samples ADD COLUMN traffic_available INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN rx_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN tx_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_rx_mbps REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_tx_mbps REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_traffic_available INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_rx_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_tx_bytes INTEGER NOT NULL DEFAULT 0`,
		// Peak columns — track the highest rate seen across all 2-second polls
		// within the 30-second history window. Rows from before this migration
		// have 0, which the aggregation query treats as "no peak data available".
		`ALTER TABLE dashboard_metric_samples ADD COLUMN rx_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN tx_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_rx_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_tx_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN disk_read_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN disk_write_mbps_peak REAL NOT NULL DEFAULT 0`,
	}
	for _, statement := range dashboardMetricColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil &&
			!strings.Contains(
				strings.ToLower(alterErr.Error()),
				"duplicate column",
			) {
			return fmt.Errorf(
				"migrate dashboard metric samples: %w",
				alterErr,
			)
		}
	}
	return nil
}
