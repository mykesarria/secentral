package netlink

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTemperatureFixture(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadCPUTemperatureIdentifiesSensors(t *testing.T) {
	tests := []struct {
		name   string
		files  map[string]string
		want   float64
		source string
	}{
		{
			name: "CPU at 74 despite ACPI at 20 and hotter unrelated sensors",
			files: map[string]string{
				"thermal/thermal_zone0/type": "acpitz", "thermal/thermal_zone0/temp": "20000",
				"hwmon/hwmon0/name": "nvme", "hwmon/hwmon0/temp1_input": "110000",
				"hwmon/hwmon1/name": "iwlwifi_1", "hwmon/hwmon1/temp1_input": "95000",
				"hwmon/hwmon2/name": "nct6798", "hwmon/hwmon2/temp1_label": "CPU",
				"hwmon/hwmon2/temp1_input": "100000",
				"hwmon/hwmon9/name":        "coretemp", "hwmon/hwmon9/temp1_label": "Package id 0",
				"hwmon/hwmon9/temp1_input": "74000", "hwmon/hwmon9/temp2_label": "Core 0",
				"hwmon/hwmon9/temp2_input": "68000",
			}, want: 74, source: "coretemp · Package id 0",
		},
		{
			name: "hottest CPU core without package sensor",
			files: map[string]string{
				"hwmon/hwmon5/name": "coretemp", "hwmon/hwmon5/temp2_label": "Core 0",
				"hwmon/hwmon5/temp2_input": "74000", "hwmon/hwmon5/temp6_label": "Core 4",
				"hwmon/hwmon5/temp6_input": "86000",
			}, want: 86, source: "coretemp · Core 4",
		},
		{
			name: "hottest CPU across sockets",
			files: map[string]string{
				"hwmon/hwmon3/name": "coretemp", "hwmon/hwmon3/temp1_label": "Package id 0",
				"hwmon/hwmon3/temp1_input": "58000",
				"hwmon/hwmon10/name":       "coretemp", "hwmon/hwmon10/temp1_label": "Package id 1",
				"hwmon/hwmon10/temp1_input": "74000",
			}, want: 74, source: "coretemp · Package id 1",
		},
		{
			name: "named CPU thermal fallback at any zone index",
			files: map[string]string{
				"thermal/thermal_zone0/type": "acpitz", "thermal/thermal_zone0/temp": "20000",
				"thermal/thermal_zone8/type": "x86_pkg_temp", "thermal/thermal_zone8/temp": "74000",
			}, want: 74, source: "x86_pkg_temp · thermal_zone8",
		},
		{
			name: "CPU thermal zone on other architectures",
			files: map[string]string{
				"thermal/thermal_zone4/type": "cpu-thermal", "thermal/thermal_zone4/temp": "74500",
			}, want: 74.5, source: "cpu-thermal · thermal_zone4",
		},
		{
			name: "labelled motherboard CPU fallback",
			files: map[string]string{
				"hwmon/hwmon4/name": "nct6798", "hwmon/hwmon4/temp1_label": "SYSTIN",
				"hwmon/hwmon4/temp1_input": "100000", "hwmon/hwmon4/temp2_label": "CPUTIN",
				"hwmon/hwmon4/temp2_input": "74000",
			}, want: 74, source: "nct6798 · CPUTIN",
		},
		{
			name: "AMD measured temperature excludes fan control offset",
			files: map[string]string{
				"hwmon/hwmon6/name": "k10temp", "hwmon/hwmon6/temp1_label": "Tctl",
				"hwmon/hwmon6/temp1_input": "94000", "hwmon/hwmon6/temp2_label": "Tdie",
				"hwmon/hwmon6/temp2_input": "74000", "hwmon/hwmon6/temp3_label": "Tccd1",
				"hwmon/hwmon6/temp3_input": "70000",
			}, want: 74, source: "k10temp · Tdie",
		},
		{
			name: "AMD control-only sensor retains explicit source",
			files: map[string]string{
				"hwmon/hwmon6/name": "k10temp", "hwmon/hwmon6/temp1_input": "74000",
			}, want: 74, source: "k10temp · Tctl",
		},
		{
			name: "disabled and faulted CPU inputs do not win",
			files: map[string]string{
				"hwmon/hwmon3/name":        "coretemp",
				"hwmon/hwmon3/temp1_input": "90000", "hwmon/hwmon3/temp1_fault": "1",
				"hwmon/hwmon3/temp2_input": "95000", "hwmon/hwmon3/temp2_enable": "0",
				"hwmon/hwmon3/temp3_input": "74000", "hwmon/hwmon3/temp3_label": "Core 1",
			}, want: 74, source: "coretemp · Core 1",
		},
		{
			name: "genuine zero is available",
			files: map[string]string{
				"hwmon/hwmon3/name": "coretemp", "hwmon/hwmon3/temp1_input": "0",
			}, want: 0, source: "coretemp · temp1",
		},
		{
			name: "invalid hardware reading falls back to CPU zone",
			files: map[string]string{
				"hwmon/hwmon3/name": "coretemp", "hwmon/hwmon3/temp1_input": "not a number",
				"thermal/thermal_zone6/type": "TCPU", "thermal/thermal_zone6/temp": "74000",
			}, want: 74, source: "tcpu · thermal_zone6",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeTemperatureFixture(t, root, tt.files)
			got := readCPUTemperature(root)
			if !got.available || got.celsius != tt.want || got.source != tt.source {
				t.Fatalf("temperature = %+v; want available, %v C, source %q", got, tt.want, tt.source)
			}
		})
	}
}

func TestReadCPUTemperatureUnavailable(t *testing.T) {
	for _, input := range []string{"", "NaN", "Inf", "-128000", "151000", "9223372036854775808"} {
		t.Run(input, func(t *testing.T) {
			root := t.TempDir()
			writeTemperatureFixture(t, root, map[string]string{
				"hwmon/hwmon0/name": "nvme", "hwmon/hwmon0/temp1_input": "74000",
				"hwmon/hwmon1/name": "acpitz", "hwmon/hwmon1/temp1_input": "20000",
				"thermal/thermal_zone0/type": "INT3400 Thermal", "thermal/thermal_zone0/temp": "20000",
				"hwmon/hwmon3/name": "coretemp", "hwmon/hwmon3/temp1_input": input,
			})
			if got := readCPUTemperature(root); got.available || got.source != "" || got.celsius != 0 {
				t.Fatalf("unavailable temperature replaced with unrelated/faulty reading: %+v", got)
			}
		})
	}
	if got := readCPUTemperature(filepath.Join(t.TempDir(), "missing")); got.available {
		t.Fatalf("missing sysfs should be unavailable: %+v", got)
	}
}

func TestReadCPUTemperatureRefreshesAndRecovers(t *testing.T) {
	root := t.TempDir()
	input := "hwmon/hwmon3/temp1_input"
	writeTemperatureFixture(t, root, map[string]string{
		"hwmon/hwmon3/name": "coretemp", input: "20000",
	})
	for _, sample := range []struct {
		value string
		want  float64
	}{
		{"20000", 20}, {"74000", 74}, {"36000", 36},
	} {
		writeTemperatureFixture(t, root, map[string]string{input: sample.value})
		got := readCPUTemperature(root)
		if !got.available || got.celsius != sample.want {
			t.Fatalf("fresh sample %q: %+v", sample.value, got)
		}
	}
	if err := os.Remove(filepath.Join(root, input)); err != nil {
		t.Fatal(err)
	}
	if got := readCPUTemperature(root); got.available {
		t.Fatalf("removed sensor retained stale sample: %+v", got)
	}
	writeTemperatureFixture(t, root, map[string]string{
		"hwmon/hwmon12/name": "coretemp", "hwmon/hwmon12/temp1_input": "74000",
	})
	if got := readCPUTemperature(root); !got.available || got.celsius != 74 {
		t.Fatalf("sensor at new index was not discovered: %+v", got)
	}
}
