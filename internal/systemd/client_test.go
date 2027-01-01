package systemd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetUnitSymlink(t *testing.T) {
	dir := t.TempDir()
	wants := filepath.Join(dir, "multi-user.target.wants")
	fragment := filepath.Join(dir, "suricata.service")
	if err := os.WriteFile(fragment, []byte("[Unit]\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := setUnitSymlink(wants, fragment, "suricata.service", true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	link := filepath.Join(wants, "suricata.service")
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	if target != fragment {
		t.Fatalf("target = %q, want %q", target, fragment)
	}
	if err := setUnitSymlink(wants, fragment, "suricata.service", true); err != nil {
		t.Fatalf("idempotent enable: %v", err)
	}
	if err := setUnitSymlink(wants, fragment, "suricata.service", false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("link still exists after disable: %v", err)
	}
	if err := setUnitSymlink(wants, fragment, "suricata.service", false); err != nil {
		t.Fatalf("idempotent disable: %v", err)
	}
}

func TestSetUnitSymlinkRefusesRegularFile(t *testing.T) {
	dir := t.TempDir()
	wants := filepath.Join(dir, "multi-user.target.wants")
	if err := os.MkdirAll(wants, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(wants, "unbound.service")
	if err := os.WriteFile(link, []byte("do not replace"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := setUnitSymlink(wants, filepath.Join(dir, "unbound.service"), "unbound.service", true); err == nil {
		t.Fatal("expected refusal to replace a regular file")
	}
}

func TestParseServiceInfoKeepsOneshotExecutionData(t *testing.T) {
	output := `ExecMainPID=20455
MainPID=0
SubState=exited
ActiveState=active
Type=oneshot
MemoryCurrent=[not set]
CPUUsageNSec=7000000
ActiveEnterTimestampMonotonic=10000000
`
	info := parseServiceInfo(output, 32)
	if info.Status != "active" || info.Type != "oneshot" || info.SubState != "exited" {
		t.Fatalf("unexpected unit state: %+v", info)
	}
	if info.PID != 20455 {
		t.Fatalf("PID = %d, want ExecMainPID 20455", info.PID)
	}
	if info.CPUUsageNSec != 7_000_000 {
		t.Fatalf("CPUUsageNSec = %d", info.CPUUsageNSec)
	}
	if info.Memory != 0 {
		t.Fatalf("non-resident oneshot memory = %d, want 0", info.Memory)
	}
	if info.UptimeSeconds != 22 {
		t.Fatalf("uptime = %d, want 22", info.UptimeSeconds)
	}
}

func TestServiceStateNeedsFailedReset(t *testing.T) {
	tests := []struct {
		status string
		want   bool
	}{
		{status: "failed", want: true},
		{status: " FAILED\n", want: true},
		{status: "inactive", want: false},
		{status: "active", want: false},
		// An installed but inactive unit may already have been garbage-collected
		// by systemd and is then reported as unknown/not loaded. Starting it is
		// still the correct operation; reset-failed must not block that start.
		{status: "unknown", want: false},
	}

	for _, test := range tests {
		if got := serviceStateNeedsFailedReset(test.status); got != test.want {
			t.Errorf("serviceStateNeedsFailedReset(%q) = %t, want %t", test.status, got, test.want)
		}
	}
}
