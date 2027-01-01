// Connectivity-baseline capture used to protect firewall changes.
package main

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	vnl "github.com/vishvananda/netlink"
)

type connectivityBaseline struct {
	Targets []string
}

func connectivityCandidates() []string {
	targets := make([]string, 0, 8)
	if configured := strings.TrimSpace(os.Getenv("SECENTRAL_HEALTHCHECK_TARGETS")); configured != "" {
		for _, target := range strings.Split(configured, ",") {
			target = strings.TrimSpace(target)
			if _, _, err := net.SplitHostPort(target); err == nil {
				targets = append(targets, target)
			} else {
				slog.Warn("ignoring invalid health-check target", "target", target, "err", err)
			}
		}
	}
	if gateway := detectDefaultGateway(); gateway != "" {
		for _, port := range []string{"22", "80", "443"} {
			targets = append(targets, net.JoinHostPort(gateway, port))
		}
	}
	return append(targets, "9.9.9.9:53", "1.1.1.1:53")
}

func probeConnectivityTarget(target string) error {
	dialer := net.Dialer{Timeout: 1500 * time.Millisecond}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return err
	}
	return conn.Close()
}

// captureConnectivityBaseline records only targets that were demonstrably
// reachable before a firewall/IPS mutation. An offline or isolated deployment
// therefore has an empty baseline instead of being misclassified as broken.
func captureConnectivityBaseline() connectivityBaseline {
	baseline := connectivityBaseline{Targets: []string{}}
	for _, target := range connectivityCandidates() {
		if err := probeConnectivityTarget(target); err == nil {
			baseline.Targets = append(baseline.Targets, target)
		}
	}
	return baseline
}

// verifyConnectivityBaseline rolls back only when every previously reachable
// canary becomes unavailable after the change. Multiple attempts absorb short
// route/neighbor convergence and transient packet loss.
func verifyConnectivityBaseline(baseline connectivityBaseline) error {
	if len(baseline.Targets) == 0 {
		slog.Warn("connectivity rollback skipped because no pre-change canary was reachable")
		return nil
	}
	var failures []string
	for attempt := 1; attempt <= 3; attempt++ {
		failures = failures[:0]
		for _, target := range baseline.Targets {
			if err := probeConnectivityTarget(target); err == nil {
				slog.Info("connectivity baseline preserved", "target", target, "attempt", attempt)
				return nil
			} else {
				failures = append(failures, fmt.Sprintf("%s (%v)", target, err))
			}
		}
		if attempt < 3 {
			time.Sleep(500 * time.Millisecond)
		}
	}
	return fmt.Errorf("all pre-change connectivity canaries became unreachable: %v", failures)
}

// detectDefaultGateway returns the IP of the default IPv4 gateway, or empty string.
func detectDefaultGateway() string {
	routes, err := vnl.RouteList(nil, vnl.FAMILY_V4)
	if err != nil {
		return ""
	}
	for _, r := range routes {
		if r.Dst == nil && r.Gw != nil { // default route with gateway
			return r.Gw.String()
		}
	}
	return ""
}
