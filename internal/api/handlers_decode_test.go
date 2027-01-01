package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeBodyRejectsUnknownAndTrailingJSON(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "unknown field", body: `{"known":"ok","unexpected":true}`},
		{name: "trailing document", body: `{"known":"ok"}{"known":"again"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", strings.NewReader(test.body))
			var target struct {
				Known string `json:"known"`
			}
			if err := decodeBody(r, &target); err == nil {
				t.Fatal("decodeBody accepted a non-canonical request body")
			}
		})
	}
}

func TestDecodeBodyAcceptsSingleObject(t *testing.T) {
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"known":"ok"}`))
	var target struct {
		Known string `json:"known"`
	}
	if err := decodeBody(r, &target); err != nil {
		t.Fatalf("decodeBody returned error: %v", err)
	}
	if target.Known != "ok" {
		t.Fatalf("decoded value = %q", target.Known)
	}
}
