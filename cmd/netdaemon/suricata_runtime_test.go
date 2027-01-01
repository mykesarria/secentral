package main

import "testing"

func TestIsSuricataStartupDiagnosticIgnoresNFQZeroErrorCounter(t *testing.T) {
	line := `[93596 - RX-NFQ#0] 2026-08-20 15:17:05 Notice: nfq: (RX-NFQ#0) Treated: Pkts 0, Bytes 0, Errors 0`
	if isSuricataStartupDiagnostic(line) {
		t.Fatalf("benign NFQ statistics were classified as a startup diagnostic: %q", line)
	}
}

func TestIsSuricataStartupDiagnosticAcceptsStructuredFailures(t *testing.T) {
	cases := []string{
		`20/8/2026 -- 15:17:05 - <Warning> - unix-manager: Unable to create unix command socket`,
		`20/8/2026 -- 15:17:05 - <Error> - af-packet: interface enp1s0 not found`,
		`20/8/2026 -- 15:17:05 - <Fatal> - engine initialization failed`,
		`20/8/2026 -- 15:17:05 - <Critical> - capture initialization failed`,
		`20/8/2026 -- 15:17:05 - [ERRCODE: SC_ERR_INVALID_ARGUMENT(13)] - invalid argument`,
	}
	for _, line := range cases {
		if !isSuricataStartupDiagnostic(line) {
			t.Errorf("structured Suricata diagnostic was ignored: %q", line)
		}
	}
}
