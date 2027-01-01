package model

import "testing"

func TestParseOperatingMode(t *testing.T) {
	tests := []struct {
		input string
		want  OperatingMode
		ok    bool
	}{
		{input: "host", want: ModeHost, ok: true},
		{input: " HOST ", want: ModeHost, ok: true},
		{input: "gateway", want: ModeGateway, ok: true},
		{input: "router", ok: false},
	}

	for _, test := range tests {
		got, err := ParseOperatingMode(test.input)
		if test.ok && err != nil {
			t.Fatalf("ParseOperatingMode(%q): %v", test.input, err)
		}
		if !test.ok && err == nil {
			t.Fatalf("ParseOperatingMode(%q) unexpectedly succeeded", test.input)
		}
		if test.ok && got != test.want {
			t.Fatalf("ParseOperatingMode(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestStateSignatureIsDeterministicAndSensitiveToContent(t *testing.T) {
	first := []NATRule{{ID: "one", Protocol: "tcp", Interface: "wan0", ExtPort: "443", IntIP: "192.168.10.20", IntPort: "443", Enabled: true}}
	a, err := StateSignature(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := StateSignature(first)
	if err != nil {
		t.Fatal(err)
	}
	if a == "" || a != b {
		t.Fatalf("signature is not deterministic: %q != %q", a, b)
	}
	changed := append([]NATRule(nil), first...)
	changed[0].IntIP = "192.168.10.21"
	c, err := StateSignature(changed)
	if err != nil {
		t.Fatal(err)
	}
	if a == c {
		t.Fatal("signature did not change with desired-state content")
	}
}
