package api

import (
	"testing"
	"time"
)

func TestSettingsFormatCPU(t *testing.T) {
	if got := settingsFormatCPU(0); got != "—" {
		t.Fatalf("zero CPU = %q", got)
	}
	if got := settingsFormatCPU(int64(7 * time.Millisecond)); got != "7ms" {
		t.Fatalf("millisecond CPU = %q", got)
	}
	if got := settingsFormatCPU(int64(22510 * time.Millisecond)); got != "22.51s" {
		t.Fatalf("second CPU = %q", got)
	}
}
