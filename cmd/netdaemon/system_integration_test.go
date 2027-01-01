package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Runs the distribution's scanners and parses their real output. Run with
// scripts/test-system-packages.sh in a disposable container.
func systemScannerDispatcher(t *testing.T) *Dispatcher {
	t.Helper()
	if os.Getenv("SECENTRAL_TEST_SYSTEM_PACKAGES") != "1" {
		t.Skip("set SECENTRAL_TEST_SYSTEM_PACKAGES=1 in a disposable container")
	}
	dispatcher := &Dispatcher{}
	dispatcher.cfg.PrivilegedStateDir = filepath.Join("/var/lib", "secentral-test-"+filepath.Base(t.TempDir()), "privileged")
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(dispatcher.cfg.PrivilegedStateDir)) })
	return dispatcher
}

func TestSystemLynisAudit(t *testing.T) {
	dispatcher := systemScannerDispatcher(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	result, err := dispatcher.runLynisAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "completed" || result.Version == "" || result.HardeningIndex == 0 || result.TestsPerformed == 0 {
		t.Fatalf("incomplete Lynis result: %+v", result)
	}
}

func TestSystemChkrootkitScan(t *testing.T) {
	dispatcher := systemScannerDispatcher(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	result, err := dispatcher.runChkrootkitScan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "completed" || result.Version == "" || result.TestsChecked == 0 {
		t.Fatalf("incomplete chkrootkit result: %+v", result)
	}
}
