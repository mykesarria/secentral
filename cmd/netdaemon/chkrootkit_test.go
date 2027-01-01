package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseChkrootkitOutputNormalizesSignalsAndIncompleteTests(t *testing.T) {
	raw := strings.Join([]string{
		"Checking `amd'... not infected",
		"Checking `bindshell'... INFECTED (PORTS: 6667)",
		"Checking `lkm'... not tested: can't read /dev/kmem",
		"Checking `sniffer'... eth0: PACKET SNIFFER(/usr/sbin/tcpdump[1234])",
		"Checking `wted'... not found",
		"Checking `systemd'... Vulnerable but disabled",
	}, "\n")

	result, err := parseChkrootkitOutput([]byte(raw))
	if err != nil {
		t.Fatalf("parseChkrootkitOutput: %v", err)
	}
	if result.TestsChecked != 6 || result.CleanCount != 1 || result.SignalCount != 3 || result.IncompleteCount != 2 {
		t.Fatalf("unexpected summary: %+v", result)
	}
	if len(result.Findings) != 5 {
		t.Fatalf("findings=%d, want 5: %+v", len(result.Findings), result.Findings)
	}
	kinds := map[string]bool{}
	for _, finding := range result.Findings {
		kinds[finding.Kind] = true
	}
	for _, want := range []string{"infected_indicator", "packet_sniffer", "vulnerable_disabled", "not_tested", "not_found"} {
		if !kinds[want] {
			t.Fatalf("missing normalized finding kind %q: %+v", want, result.Findings)
		}
	}
}

func TestParseChkrootkitOutputDoesNotTreatNotInfectedAsSignal(t *testing.T) {
	result, err := parseChkrootkitOutput([]byte("Checking `foo'... not infected\nChecking `bar'... no suspect files\n"))
	if err != nil {
		t.Fatal(err)
	}
	if result.SignalCount != 0 || result.CleanCount != 2 || len(result.Findings) != 0 {
		t.Fatalf("clean results misclassified: %+v", result)
	}
}

func TestParseChkrootkitOutputKeepsContinuationWithCurrentTest(t *testing.T) {
	raw := "Checking `sniffer'...\neth0: PACKET SNIFFER(/usr/bin/example[42])\n"
	result, err := parseChkrootkitOutput([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if result.TestsChecked != 1 || result.SignalCount != 1 || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.Findings[0].Test != "sniffer" || !strings.Contains(result.Findings[0].Message, "PACKET SNIFFER") {
		t.Fatalf("continuation lost test context: %+v", result.Findings[0])
	}
}

func TestParseChkrootkitOutputUnderstandsDebianSearchingRecords(t *testing.T) {
	raw := strings.Join([]string{
		"Searching for suspicious files and dirs, it may take a while... not found",
		"Searching for Linux/Ebury - Operation Windigo ssh... WARNING",
		"WARNING: Possible Linux/Ebury infection signal for manual review",
		"Searching for hidden processes... not tested",
		"Checking `sshd'... not found",
	}, "\n")

	result, err := parseChkrootkitOutput([]byte(raw))
	if err != nil {
		t.Fatalf("parseChkrootkitOutput: %v", err)
	}
	if result.TestsChecked != 4 {
		t.Fatalf("tests=%d, want 4: %+v", result.TestsChecked, result)
	}
	if result.CleanCount != 1 || result.SignalCount != 1 || result.IncompleteCount != 2 {
		t.Fatalf("unexpected summary: %+v", result)
	}
	if len(result.Findings) != 3 {
		t.Fatalf("findings=%d, want 3: %+v", len(result.Findings), result.Findings)
	}
	if result.Findings[0].Kind != "warning" || !strings.Contains(result.Findings[0].Message, "Possible Linux/Ebury") {
		t.Fatalf("warning continuation was not preserved: %+v", result.Findings[0])
	}
	if result.Findings[1].Kind != "not_tested" || result.Findings[2].Kind != "not_found" {
		t.Fatalf("expected searching not-tested and checking not-found to stay incomplete: %+v", result.Findings)
	}
}

func TestParseChkrootkitOutputRequiresRecognizedChecks(t *testing.T) {
	if _, err := parseChkrootkitOutput([]byte("random output without chkrootkit checks\n")); err == nil {
		t.Fatal("unrecognized output must fail closed")
	}
}

func TestParseChkrootkitOutputDistinguishesEmptyAndOversizedData(t *testing.T) {
	if _, err := parseChkrootkitOutput(nil); !errors.Is(err, errChkrootkitEmptyOutput) {
		t.Fatalf("empty output error=%v", err)
	}
	oversized := make([]byte, maxChkrootkitOutputBytes+1)
	if _, err := parseChkrootkitOutput(oversized); !errors.Is(err, errChkrootkitOutputTooLarge) {
		t.Fatalf("oversized output error=%v", err)
	}
}

func TestChkrootkitVersionRecognition(t *testing.T) {
	for _, version := range []string{"0.58b", "0.59", "0.59-1"} {
		if !looksLikeChkrootkitVersion(version) {
			t.Fatalf("version %q should be accepted", version)
		}
	}
	for _, version := range []string{"", "latest", "v0.59;rm -rf /"} {
		if looksLikeChkrootkitVersion(version) {
			t.Fatalf("version %q should be rejected", version)
		}
	}
}

func TestBoundedChkrootkitTextPreservesValidUTF8(t *testing.T) {
	got := boundedChkrootkitText("segurança local com acentuação", 13)
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("expected truncation marker, got %q", got)
	}
	if strings.ContainsRune(got, '\uFFFD') {
		t.Fatalf("invalid UTF-8 replacement leaked into %q", got)
	}
}

func TestClassifyChkrootkitDocumentedStatuses(t *testing.T) {
	tests := []struct {
		message string
		search  bool
		kind    string
		class   string
	}{
		{"not infected", false, "", "clean"},
		{"not tested", false, "not_tested", "incomplete"},
		{"not found", false, "not_found", "incomplete"},
		{"not found", true, "", "clean"},
		{"INFECTED", false, "infected_indicator", "signal"},
		{"Vulnerable but disabled", false, "vulnerable_disabled", "signal"},
		{"eth0: PACKET SNIFFER(/usr/sbin/tcpdump[123])", false, "packet_sniffer", "signal"},
		{"WARNING: possible infection", true, "warning", "signal"},
	}
	for _, tc := range tests {
		kind, class := classifyChkrootkitOutcome(tc.message, tc.search)
		if kind != tc.kind || class != tc.class {
			t.Fatalf("%q search=%v => kind=%q class=%q, want %q/%q", tc.message, tc.search, kind, class, tc.kind, tc.class)
		}
	}
}

func TestParseChkrootkitOutputKeepsInformationalChecksInTotal(t *testing.T) {
	result, err := parseChkrootkitOutput([]byte("Checking `informational'... feature enabled\n"))
	if err != nil {
		t.Fatal(err)
	}
	if result.TestsChecked != 1 || result.CleanCount != 0 || result.SignalCount != 0 || result.IncompleteCount != 0 {
		t.Fatalf("unexpected informational accounting: %+v", result)
	}
}

func TestParseChkrootkitOutputIgnoresStartedFinishedWrappers(t *testing.T) {
	raw := strings.Join([]string{
		"Checking `aliens'... started",
		"Searching for suspicious files and dirs... not found",
		"Checking `aliens'... finished",
		"Checking `lkm'... started",
		"Searching for hidden processes... not tested",
		"Checking `lkm'... finished",
	}, "\n")

	result, err := parseChkrootkitOutput([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if result.TestsChecked != 2 || result.CleanCount != 1 || result.IncompleteCount != 1 || result.SignalCount != 0 {
		t.Fatalf("wrapper records must not inflate scan totals: %+v", result)
	}
	if len(result.Findings) != 1 || result.Findings[0].Kind != "not_tested" {
		t.Fatalf("expected only the incomplete hidden-process check: %+v", result.Findings)
	}
}

func fullChkrootkitFixture() []byte {
	lines := make([]string, 0, minChkrootkitCompletedTests+1)
	for i := 0; i < minChkrootkitCompletedTests; i++ {
		lines = append(lines, fmt.Sprintf("Checking `fixture-%02d'... not infected", i))
	}
	lines = append(lines, "Checking `chkutmp'... chkutmp: nothing deleted")
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestFinalizeChkrootkitOutputAcceptsCompleteStructuredOutputAfterCompatibleExit(t *testing.T) {
	result, err := finalizeChkrootkitOutput(fullChkrootkitFixture(), 1)
	if err != nil {
		t.Fatalf("complete structured scan with compatibility exit should be preserved: %v", err)
	}
	if result.TestsChecked < minChkrootkitCompletedTests {
		t.Fatalf("tests=%d, want at least %d", result.TestsChecked, minChkrootkitCompletedTests)
	}
	if !strings.Contains(result.Notice, "código de saída 1") || !strings.Contains(result.Notice, "resultado normalizado") {
		t.Fatalf("compatibility exit must stay visible to the operator: %q", result.Notice)
	}
}

func TestFinalizeChkrootkitOutputRejectsPartialStructuredOutputAfterNonZeroExit(t *testing.T) {
	_, err := finalizeChkrootkitOutput([]byte("Checking `amd'... not infected\n"), 1)
	if err == nil || !strings.Contains(err.Error(), "before a complete result") {
		t.Fatalf("partial non-zero scan must fail closed, got %v", err)
	}
}

func TestFinalizeChkrootkitOutputRejectsFatalExitEvenWithCompleteOutput(t *testing.T) {
	_, err := finalizeChkrootkitOutput(fullChkrootkitFixture(), 127)
	if err == nil || !strings.Contains(err.Error(), "status 127") {
		t.Fatalf("fatal process exit must not be converted to a completed scan, got %v", err)
	}
}

func TestFinalizeChkrootkitOutputKeepsNormalZeroExitBehavior(t *testing.T) {
	result, err := finalizeChkrootkitOutput([]byte("Checking `amd'... not infected\n"), 0)
	if err != nil {
		t.Fatalf("zero-exit parseable scan should remain valid: %v", err)
	}
	if result.TestsChecked != 1 || result.Notice != "" {
		t.Fatalf("zero-exit result changed unexpectedly: %+v", result)
	}
}

func TestParseChkrootkitVersionOutputAcceptsDebianVersionBanner(t *testing.T) {
	got := parseChkrootkitVersionOutput([]byte("chkrootkit version 0.58b\n"))
	if got != "0.58b" {
		t.Fatalf("version=%q, want 0.58b", got)
	}
}

func TestParseChkrootkitOutputAcceptsSafeFormattingVariants(t *testing.T) {
	raw := strings.Join([]string{
		"\x1b[32mchecking `basename'… not infected\x1b[0m",
		"Checking `sshd' not found",
		"SEARCHING FOR suspicious files and dirs... nothing found",
	}, "\n")
	result, err := parseChkrootkitOutput([]byte(raw))
	if err != nil {
		t.Fatalf("parse formatting variants: %v", err)
	}
	if result.TestsChecked != 3 || result.CleanCount != 2 || result.IncompleteCount != 1 || result.SignalCount != 0 {
		t.Fatalf("unexpected formatting-variant result: %+v", result)
	}
}

func TestFinalizeChkrootkitStreamsKeepsDiagnosticsOutOfStructuredReport(t *testing.T) {
	stdout := []byte("Checking `amd'... not infected\nChecking `sshd'... not found\n")
	stderr := []byte("helper diagnostic that must not become a continuation line\n")
	result, err := finalizeChkrootkitStreams(stdout, stderr, 0)
	if err != nil {
		t.Fatalf("separate stdout/stderr parse: %v", err)
	}
	if result.TestsChecked != 2 || result.CleanCount != 1 || result.IncompleteCount != 1 {
		t.Fatalf("unexpected stream result: %+v", result)
	}
	for _, finding := range result.Findings {
		if strings.Contains(finding.Message, "helper diagnostic") {
			t.Fatalf("stderr diagnostic leaked into normalized finding: %+v", finding)
		}
	}
}

func TestFinalizeChkrootkitStreamsCanUseStructuredStderrFallback(t *testing.T) {
	stdout := []byte("wrapper preamble only\n")
	stderr := []byte("Checking `amd'... not infected\n")
	result, err := finalizeChkrootkitStreams(stdout, stderr, 0)
	if err != nil {
		t.Fatalf("structured stderr compatibility fallback: %v", err)
	}
	if result.TestsChecked != 1 || result.CleanCount != 1 {
		t.Fatalf("unexpected stderr fallback result: %+v", result)
	}
}

func TestFinalizeChkrootkitStreamsRecognizesMissingRuntimeCommand(t *testing.T) {
	stderr := []byte("chkrootkit: can't find `strings'.\n")
	_, err := finalizeChkrootkitStreams(nil, stderr, 1)
	if !errors.Is(err, errChkrootkitRuntimeDependency) {
		t.Fatalf("missing helper must be a runtime dependency failure, got %v", err)
	}
	if !strings.Contains(err.Error(), "missing_command=true") {
		t.Fatalf("structural diagnosis should record missing command category: %v", err)
	}
	if strings.Contains(err.Error(), "strings") {
		t.Fatalf("raw helper diagnostic leaked into normalized error: %v", err)
	}
}

func TestChkrootkitHistoricalDistroCommandSetCoversDebianFamilyVariants(t *testing.T) {
	for _, required := range []string{"egrep", "netstat", "grep", "xargs"} {
		found := false
		for _, command := range chkrootkitRequiredCommands {
			if command == required {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("required distro bootstrap command %q missing from trusted command set", required)
		}
	}
}

func TestFinalizeChkrootkitStreamsRecognizesShellStyleNotFound(t *testing.T) {
	stderr := []byte("ifconfig: not found\n")
	_, err := finalizeChkrootkitStreams(nil, stderr, 1)
	if !errors.Is(err, errChkrootkitRuntimeDependency) {
		t.Fatalf("shell-style missing helper must be a runtime dependency failure, got %v", err)
	}
	if !strings.Contains(err.Error(), "missing_command=true") {
		t.Fatalf("structural diagnosis should record shell-style missing command: %v", err)
	}
	if strings.Contains(err.Error(), "ifconfig") {
		t.Fatalf("raw helper name leaked into normalized error: %v", err)
	}
}

func TestValidateChkrootkitCommandPathRequiresEveryExecutable(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"awk", "strings"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateChkrootkitCommandPath(dir, []string{"awk", "strings"}); err != nil {
		t.Fatalf("complete trusted command path rejected: %v", err)
	}
	if err := validateChkrootkitCommandPath(dir, []string{"awk", "xargs"}); !errors.Is(err, errChkrootkitRuntimeDependency) {
		t.Fatalf("missing command error=%v", err)
	}
}

func TestDescribeChkrootkitOutputIsStructuralAndRedacted(t *testing.T) {
	raw := []byte("Usage: chkrootkit /secret/operator/path\nChecking `amd'... not infected\n")
	description := describeChkrootkitOutput(raw)
	for _, want := range []string{"bytes=", "lines=2", "checking=1", "usage=true"} {
		if !strings.Contains(description, want) {
			t.Fatalf("description %q missing %q", description, want)
		}
	}
	for _, forbidden := range []string{"secret", "operator", "/path", "amd"} {
		if strings.Contains(description, forbidden) {
			t.Fatalf("description leaked raw content %q: %q", forbidden, description)
		}
	}
}

func TestDescribeChkrootkitOutputClassifiesMissingCommandWithoutLeakingIt(t *testing.T) {
	description := describeChkrootkitOutput([]byte("chkrootkit: can't find `strings'.\n"))
	for _, want := range []string{"lines=1", "shell_error=true", "missing_command=true"} {
		if !strings.Contains(description, want) {
			t.Fatalf("description %q missing %q", description, want)
		}
	}
	if strings.Contains(description, "strings") {
		t.Fatalf("description leaked helper name: %q", description)
	}
}

func TestChkrootkitNFSOptionCompatibilityFailureIsExact(t *testing.T) {
	if !chkrootkitNFSOptionCompatibilityFailure([]byte("Invalid fstype: nfs\n")) {
		t.Fatal("known distro -n bootstrap failure was not recognized")
	}
	for _, raw := range [][]byte{
		[]byte("Invalid fstype: nfs4\n"),
		[]byte("chkrootkit: invalid option -- n\n"),
		[]byte("Invalid fstype: nfs\nextra diagnostic\n"),
	} {
		if chkrootkitNFSOptionCompatibilityFailure(raw) {
			t.Fatalf("unrelated stderr must not be classified as the known -n bootstrap defect: %q", raw)
		}
	}
}

func TestChkrootkitExecutionEnvironmentSeedsTrustedPreOptionCommands(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"grep", "find"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env, err := chkrootkitExecutionEnvironment("/tmp/secentral-chk", dir)
	if err != nil {
		t.Fatalf("chkrootkitExecutionEnvironment: %v", err)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"PATH=" + dir,
		"egrep=" + filepath.Join(dir, "grep") + " -E",
		"find=" + filepath.Join(dir, "find"),
		"TMPDIR=/tmp/secentral-chk",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("execution environment missing %q: %s", want, joined)
		}
	}
	if _, err := chkrootkitExecutionEnvironment("/tmp/secentral-chk", filepath.Join(dir, "missing")); !errors.Is(err, errChkrootkitRuntimeDependency) {
		t.Fatalf("missing bootstrap commands must fail as runtime dependency, got %v", err)
	}
}
