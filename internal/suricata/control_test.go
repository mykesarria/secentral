package suricata

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestControlCommandUsesManagedSocket(t *testing.T) {
	binDir := t.TempDir()
	argsPath := filepath.Join(binDir, "args")
	fakeClient := filepath.Join(binDir, "suricatasc")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$SECENTRAL_TEST_ARGS\"\nprintf \"{'return': 'OK', 'message': 1}\\n\"\n"
	if err := os.WriteFile(fakeClient, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SECENTRAL_TEST_ARGS", argsPath)

	if _, err := ControlCommand(context.Background(), "uptime"); err != nil {
		t.Fatalf("ControlCommand failed: %v", err)
	}
	args, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	want := controlSocketPath + " -c uptime"
	if strings.TrimSpace(string(args)) != want {
		t.Fatalf("suricatasc args = %q, want %q", strings.TrimSpace(string(args)), want)
	}
}
