package netlink

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type cpuTemperature struct {
	celsius   float64
	available bool
	source    string
	priority  int
}

// Sysfs indices describe discovery order, not sensor identity. In particular,
// thermal_zone0 can be an ACPI/ambient reading that stays at 20 C under CPU load.
// Prefer CPU silicon sensors, then CPU thermal zones, then explicitly labelled
// motherboard CPU inputs. Never substitute a disk, Wi-Fi or anonymous ACPI zone.
var cpuSensorName = regexp.MustCompile(`^(cpu[0-9]*|tcpu|cputin)([ _:-].*)?$`)

func cpuSensorPriority(driver, label string) int {
	switch driver {
	case "coretemp", "k10temp", "k8temp", "zenpower":
		return 3
	case "x86_pkg_temp", "cpu_thermal", "cpu-thermal":
		return 2
	}
	if cpuSensorName.MatchString(driver) {
		return 2
	}
	if cpuSensorName.MatchString(strings.ToLower(label)) {
		return 1
	}
	return 0
}

func sensorText(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func sensorFlagAllows(path, expected string) bool {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return true // Optional hwmon ABI attribute.
	}
	return err == nil && strings.TrimSpace(string(b)) == expected
}

func readTemperatureInput(path, source string, priority int) cpuTemperature {
	b, err := os.ReadFile(path)
	if err != nil || priority == 0 {
		return cpuTemperature{}
	}
	millidegrees, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	// Reject disconnected-sensor sentinels and malformed data, not genuine zero.
	if err != nil || millidegrees < -50000 || millidegrees > 150000 {
		return cpuTemperature{}
	}
	return cpuTemperature{
		celsius:   float64(millidegrees) / 1000,
		available: true,
		source:    source,
		priority:  priority,
	}
}

func warmerCPUTemperature(current, candidate cpuTemperature) cpuTemperature {
	if candidate.available && (!current.available || candidate.priority > current.priority ||
		(candidate.priority == current.priority && candidate.celsius > current.celsius)) {
		return candidate
	}
	return current
}

func readCPUTemperature(classRoot string) cpuTemperature {
	var selected cpuTemperature
	devices, _ := filepath.Glob(filepath.Join(classRoot, "hwmon", "hwmon*"))
	for _, device := range devices {
		driver := strings.ToLower(sensorText(filepath.Join(device, "name")))
		inputs, _ := filepath.Glob(filepath.Join(device, "temp*_input"))
		var measured, control cpuTemperature
		for _, input := range inputs {
			base := strings.TrimSuffix(input, "_input")
			label := sensorText(base + "_label")
			priority := cpuSensorPriority(driver, label)
			if priority == 0 || !sensorFlagAllows(base+"_fault", "0") ||
				!sensorFlagAllows(base+"_enable", "1") {
				continue
			}
			// AMD Tctl may include a fan-control offset; use measured Tdie/CCD
			// readings when this device provides them. Keep Tctl as a labelled
			// fallback for CPUs exposing only that input.
			isControl := (driver == "k10temp" || driver == "k8temp" || driver == "zenpower") &&
				(strings.EqualFold(label, "Tctl") || (label == "" && filepath.Base(input) == "temp1_input"))
			if label == "" {
				label = filepath.Base(base)
				if isControl {
					label = "Tctl"
				}
			}
			candidate := readTemperatureInput(input, driver+" · "+label, priority)
			if isControl {
				control = warmerCPUTemperature(control, candidate)
			} else {
				measured = warmerCPUTemperature(measured, candidate)
			}
		}
		if !measured.available {
			measured = control
		}
		selected = warmerCPUTemperature(selected, measured)
	}

	zones, _ := filepath.Glob(filepath.Join(classRoot, "thermal", "thermal_zone*"))
	for _, zone := range zones {
		kind := strings.ToLower(sensorText(filepath.Join(zone, "type")))
		priority := cpuSensorPriority(kind, "")
		if priority == 0 {
			continue
		}
		selected = warmerCPUTemperature(selected, readTemperatureInput(
			filepath.Join(zone, "temp"), kind+" · "+filepath.Base(zone), priority,
		))
	}
	return selected
}
