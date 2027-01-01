package dnsobserver

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestObserverUnixSocketIndexesDnstapResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	index := NewIndex()
	socketPath := filepath.Join(t.TempDir(), "dnstap.sock")
	observer := New(Config{SocketPath: socketPath, SocketGID: -1, SocketMode: 0600}, index)
	if err := observer.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if info, err := os.Stat(filepath.Dir(socketPath)); err != nil || info.Mode().Perm() != 0750 {
		t.Fatalf("runtime directory mode = %v, %v; want 0750", info, err)
	}
	if info, err := os.Stat(socketPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("socket mode = %v, %v; want 0600", info, err)
	}

	connection, err := net.DialTimeout("unix", socketPath, time.Second)
	if err != nil {
		t.Fatalf("dial observer: %v", err)
	}
	reader := bufio.NewReader(connection)
	writer := bufio.NewWriter(connection)
	if err := writeControlFrame(writer, controlFrame{Type: frameControlReady, ContentTypes: [][]byte{dnstapContentType}}); err != nil {
		t.Fatal(err)
	}
	if frame, err := readControlFrame(reader, true); err != nil || frame.Type != frameControlAccept {
		t.Fatalf("ACCEPT = %#v, %v", frame, err)
	}
	if err := writeControlFrame(writer, controlFrame{Type: frameControlStart, ContentTypes: [][]byte{dnstapContentType}}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Add(-time.Second)
	message := make([]byte, 0)
	message = appendProtoVarint(message, 1, clientResponseType)
	message = appendProtoVarint(message, 2, 1)
	message = appendProtoVarint(message, 3, 1)
	message = appendProtoBytes(message, 4, net.ParseIP("192.168.1.77").To4())
	message = appendProtoVarint(message, 12, uint64(now.Unix()))
	message = appendProtoFixed32(message, 13, uint32(now.Nanosecond()))
	message = appendProtoBytes(message, 14, buildDNSResponse(t))
	frame := appendProtoBytes(nil, 14, message)
	if err := binary.Write(writer, binary.BigEndian, uint32(len(frame))); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(frame); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if resolution, ok := index.Lookup("192.168.1.77", "203.0.113.10", time.Now()); ok {
			if resolution.Name != "www.example.com" || resolution.Confidence != "high" {
				t.Fatalf("resolution = %+v", resolution)
			}
			connection.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	connection.Close()
	t.Fatal("dnstap event was not indexed")
}

func TestObserverLimitsConcurrentStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socketPath := filepath.Join(t.TempDir(), "dnstap.sock")
	observer := New(Config{SocketPath: socketPath, SocketGID: -1, SocketMode: 0600, MaxStreams: 1}, NewIndex())
	if err := observer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	first, err := net.DialTimeout("unix", socketPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	deadline := time.Now().Add(time.Second)
	for observer.Status().Streams != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	second, err := net.DialTimeout("unix", socketPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	for time.Now().Before(deadline) {
		if strings.Contains(observer.Status().LastErr, "stream limit") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("stream limit was not reported: %+v", observer.Status())
}

func TestExpectedDnstapStreamClose(t *testing.T) {
	if !isExpectedStreamClose(syscall.EPIPE) {
		t.Fatal("EPIPE should be treated as an expected dnstap reconnect")
	}
	if !isExpectedStreamClose(fmt.Errorf("wrapped: %w", syscall.ECONNRESET)) {
		t.Fatal("wrapped ECONNRESET should be treated as expected")
	}
}
