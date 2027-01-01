package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLynisReportNormalizesFindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.dat")
	data := strings.Join([]string{
		"lynis_version=3.1.4",
		"hardening_index=82",
		"lynis_tests_done=245",
		"warning[]=SSH-7408|Review SSH settings|sshd_config|Disable weak options|",
		"suggestion[]=KRNL-6000|Review kernel sysctl values|sysctl|Apply hardened values|",
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := parseLynisReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.HardeningIndex != 82 || got.TestsPerformed != 245 || got.WarningCount != 1 || got.SuggestionCount != 1 {
		t.Fatalf("unexpected summary: %+v", got)
	}
	if len(got.Findings) != 2 || got.Findings[0].TestID != "SSH-7408" || got.Findings[0].Solution != "Disable weak options" {
		t.Fatalf("unexpected findings: %+v", got.Findings)
	}
	if len(got.Report) != 5 || got.Report[0].Key != "lynis_version" || got.Report[3].Key != "warning[]" {
		t.Fatalf("complete normalized report was not preserved: %+v", got.Report)
	}
}

func TestLynisReportEntriesSanitizeKeysAndValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.dat")
	data := "lynis_version=3.1.4\ncustom key!=value\x01kept\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := parseLynisReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Report) != 2 || got.Report[1].Key != "customkey" || got.Report[1].Value != "valuekept" {
		t.Fatalf("unsafe report projection: %+v", got.Report)
	}
}

func TestParseLynisFindingPreservesAmbiguousPipePayload(t *testing.T) {
	got := parseLynisFinding("suggestion", "AUTH-9328|Check PAM rule foo|bar before deploying|context|solution|")
	if got.TestID != "AUTH-9328" {
		t.Fatalf("test id = %q", got.TestID)
	}
	if !strings.Contains(got.Message, "foo|bar") {
		t.Fatalf("ambiguous payload was re-labeled instead of preserved: %+v", got)
	}
	if got.Context != "" || got.Solution != "" {
		t.Fatalf("ambiguous payload populated unsafe field boundaries: %+v", got)
	}
}

func TestParseLynisReportRejectsOversizeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.dat")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxLynisReportBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	file.Close()
	if _, err := parseLynisReport(path); err == nil {
		t.Fatal("oversized Lynis report was accepted")
	}
}

func TestLynisFindingFieldsAreBounded(t *testing.T) {
	id := strings.Repeat("A", 200) + " !"
	message := strings.Repeat("x", maxLynisFieldBytes+200)
	got := parseLynisFinding("warning", id+"|"+message+"|context|solution|")
	if len(got.TestID) > 80 {
		t.Fatalf("test id length = %d", len(got.TestID))
	}
	if len(got.Message) > maxLynisFieldBytes {
		t.Fatalf("message length = %d", len(got.Message))
	}
}

func TestParseLynisReportRejectsUnrecognizedContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.dat")
	if err := os.WriteFile(path, []byte("unrelated=value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseLynisReport(path); err == nil {
		t.Fatal("unrecognized Lynis report was accepted")
	}
}

func TestParseLynisReportUsesUnknownHardeningSentinel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.dat")
	if err := os.WriteFile(path, []byte("lynis_version=3.1.4\nlynis_tests_done=12\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := parseLynisReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.HardeningIndex != -1 {
		t.Fatalf("hardening index = %d, want -1 when absent", got.HardeningIndex)
	}
}
