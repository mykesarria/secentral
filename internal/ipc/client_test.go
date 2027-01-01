package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWithTimeoutReturnsIndependentClient(t *testing.T) {
	base := NewClient("/tmp/secentral-test.sock")
	custom := base.WithTimeout(45 * time.Second)

	if base == custom {
		t.Fatal("WithTimeout returned the shared client")
	}
	if base.timeout != defaultTimeout {
		t.Fatalf("base timeout changed to %s", base.timeout)
	}
	if custom.timeout != 45*time.Second {
		t.Fatalf("custom timeout = %s", custom.timeout)
	}
	if custom.socketPath != base.socketPath {
		t.Fatalf("socket path changed: %q", custom.socketPath)
	}
}

func TestApplyRulesSendsJSONArrayPayload(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	done := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer connection.Close()

		var request Request
		if decodeErr := json.NewDecoder(connection).Decode(&request); decodeErr != nil {
			done <- decodeErr
			return
		}
		if request.Action != "apply_rules" {
			done <- fmt.Errorf("action = %q", request.Action)
			return
		}
		trimmed := bytes.TrimSpace(request.Payload)
		if len(trimmed) == 0 || trimmed[0] != '[' {
			done <- fmt.Errorf("payload is not a JSON array: %s", trimmed)
			return
		}
		var rules []map[string]any
		if decodeErr := json.Unmarshal(request.Payload, &rules); decodeErr != nil {
			done <- fmt.Errorf("decode rules: %w", decodeErr)
			return
		}
		if len(rules) != 1 || rules[0]["id"] != "def-lo" {
			done <- fmt.Errorf("unexpected rules: %#v", rules)
			return
		}
		done <- json.NewEncoder(connection).Encode(Response{ID: request.ID, OK: true})
	}()

	client := NewClient(socketPath)
	rules := []struct {
		ID string `json:"id"`
	}{{ID: "def-lo"}}
	if err := client.ApplyRules(context.Background(), rules); err != nil {
		t.Fatalf("ApplyRules: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUpdateBlocklistsPreservesStructuredResult(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	done := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer connection.Close()

		var request Request
		if decodeErr := json.NewDecoder(connection).Decode(&request); decodeErr != nil {
			done <- decodeErr
			return
		}
		payload, marshalErr := json.Marshal(map[string]any{
			"dns_domains":                120,
			"dns_records":                230,
			"ip_cidrs":                   45,
			"ip_cidrs_ipv4":              30,
			"ip_cidrs_ipv6":              15,
			"ip_cidrs_skipped_protected": 7,
			"results":                    map[string]int{"easylist": 100},
			"cached_results": map[string]int{
				"easyprivacy": 80,
			},
			"warnings": []string{"easyprivacy: cached"},
			"parser": map[string]any{
				"easylist": map[string]int{
					"lines":            1000,
					"blocks":           100,
					"skipped_cosmetic": 700,
				},
			},
		})
		if marshalErr != nil {
			done <- marshalErr
			return
		}
		done <- json.NewEncoder(connection).Encode(Response{ID: request.ID, OK: true, Payload: payload})
	}()

	result, err := NewClient(socketPath).UpdateBlocklists(context.Background(), UpdateBlocklistsPayload{})
	if err != nil {
		t.Fatal(err)
	}
	if result.DNSDomains != 120 || result.DNSRecords != 230 || result.IPCIDRs != 45 {
		t.Fatalf("summary=%+v", result)
	}
	if result.IPCIDRsIPv4 != 30 || result.IPCIDRsIPv6 != 15 {
		t.Fatalf("IP family summary=%+v", result)
	}
	if result.IPCIDRsSkippedProtected != 7 {
		t.Fatalf("protected IP summary=%+v", result)
	}
	if result.Results["easylist"] != 100 {
		t.Fatalf("results=%v", result.Results)
	}
	if result.CachedResults["easyprivacy"] != 80 || len(result.Warnings) != 1 {
		t.Fatalf("cache fallback=%+v", result)
	}
	stats := result.Parser["easylist"]
	if stats.Lines != 1000 || stats.Blocks != 100 || stats.SkippedCosmetic != 700 {
		t.Fatalf("parser=%+v", stats)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSendHalfClosesRequestStreamBeforeWaitingForResponse(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	done := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer connection.Close()
		if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			done <- err
			return
		}

		decoder := json.NewDecoder(connection)
		var request Request
		if decodeErr := decoder.Decode(&request); decodeErr != nil {
			done <- decodeErr
			return
		}
		if decodeErr := decoder.Decode(&struct{}{}); decodeErr != io.EOF {
			done <- fmt.Errorf("request stream not half-closed: %v", decodeErr)
			return
		}
		done <- json.NewEncoder(connection).Encode(Response{ID: request.ID, OK: true})
	}()

	client := NewClient(socketPath).WithTimeout(2 * time.Second)
	response, err := client.Send(context.Background(), "get_metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !response.OK {
		t.Fatalf("response = %+v", response)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDecodeResponseRejectsAmbiguousFrames(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "empty", input: "   \n"},
		{name: "unknown field", input: `{"id":"one","ok":true,"command":"ignored"}`},
		{name: "second document", input: `{"id":"one","ok":true}` + "\n" + `{"id":"two","ok":true}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodeResponse(strings.NewReader(test.input)); err == nil {
				t.Fatalf("ambiguous IPC response was accepted: %s", test.input)
			}
		})
	}
}

func TestSendContextCancellationInterruptsResponseWait(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	accepted := make(chan struct{})
	release := make(chan struct{})
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		_, _ = io.ReadAll(connection)
		close(accepted)
		<-release
	}()

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, sendErr := NewClient(socketPath).WithTimeout(30*time.Second).Send(ctx, "get_metrics", nil)
		result <- sendErr
	}()

	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("test daemon did not receive the request")
	}
	cancel()

	select {
	case sendErr := <-result:
		close(release)
		if !errors.Is(sendErr, context.Canceled) {
			t.Fatalf("Send error = %v, want context.Canceled", sendErr)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("context cancellation did not interrupt IPC response wait")
	}
}
