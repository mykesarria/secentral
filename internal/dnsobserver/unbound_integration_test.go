package dnsobserver

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestUnboundDnstapIntegration is opt-in because it requires an Unbound build
// with --enable-dnstap. Run with:
// SECENTRAL_TEST_UNBOUND=1 go test -run TestUnboundDnstapIntegration ./internal/dnsobserver
func TestUnboundDnstapIntegration(t *testing.T) {
	if os.Getenv("SECENTRAL_TEST_UNBOUND") != "1" {
		t.Skip("set SECENTRAL_TEST_UNBOUND=1 to run the real Unbound integration")
	}
	unbound, err := exec.LookPath("unbound")
	if err != nil {
		t.Skip("unbound executable not installed")
	}
	version, err := exec.Command(unbound, "-V").CombinedOutput()
	if err != nil || !strings.Contains(string(version), "--enable-dnstap") {
		t.Skip("installed Unbound does not advertise --enable-dnstap")
	}

	tempDir := t.TempDir()
	socketPath := filepath.Join(tempDir, "dnstap.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	index := NewIndex()
	observer := New(Config{SocketPath: socketPath, SocketGID: -1, SocketMode: 0600}, index)
	if err := observer.Start(ctx); err != nil {
		t.Fatalf("start observer: %v", err)
	}

	port := reserveUDPPort(t)
	configPath := filepath.Join(tempDir, "unbound.conf")
	config := fmt.Sprintf(`server:
    interface: 127.0.0.1
    port: %d
    do-daemonize: no
    use-syslog: no
    verbosity: 1
    username: ""
    chroot: ""
    directory: "%s"
    local-zone: "integration.test." static
    local-data: "integration.test. 60 IN A 203.0.113.200"

dnstap:
    dnstap-enable: yes
    dnstap-bidirectional: yes
    dnstap-socket-path: "%s"
    dnstap-log-client-query-messages: no
    dnstap-log-client-response-messages: yes
`, port, tempDir, socketPath)
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	command := exec.CommandContext(ctx, unbound, "-d", "-c", configPath)
	output := &processOutput{}
	command.Stdout = output
	command.Stderr = output
	if err := command.Start(); err != nil {
		t.Fatalf("start unbound: %v", err)
	}
	defer func() {
		cancel()
		_ = command.Wait()
	}()

	address := fmt.Sprintf("127.0.0.1:%d", port)
	response := waitForDNSResponse(t, address, "integration.test", output)
	parsed, err := parseDNSResponse(response)
	if err != nil || len(parsed.AnswerIPs) != 1 || parsed.AnswerIPs[0] != "203.0.113.200" {
		t.Fatalf("unexpected DNS response: %+v, %v; unbound=%s", parsed, err, output.String())
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resolution, ok := index.Lookup("127.0.0.1", "203.0.113.200", time.Now())
		if ok {
			if resolution.Name != "integration.test" || resolution.Confidence != "high" {
				t.Fatalf("resolution = %+v", resolution)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("Unbound response was not received through dnstap; status=%+v output=%s", observer.Status(), output.String())
}

// processOutput can be read while the process is still writing to it.
type processOutput struct {
	mu   sync.Mutex
	text strings.Builder
}

func (o *processOutput) Write(data []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.text.Write(data)
}

func (o *processOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.text.String()
}

func reserveUDPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	listener.Close()
	return port
}

func waitForDNSResponse(t *testing.T, address, name string, output *processOutput) []byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		response, err := tryDNSQuery(address, name)
		if err == nil {
			return response
		}
		lastErr = err
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("Unbound did not answer on %s: %v; output=%s", address, lastErr, output.String())
	return nil
}

func exchangeDNSQuery(t *testing.T, address, name string) []byte {
	t.Helper()
	response, err := tryDNSQuery(address, name)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func tryDNSQuery(address, name string) ([]byte, error) {
	query := make([]byte, 12)
	binary.BigEndian.PutUint16(query[0:2], 0x4242)
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)
	query = append(query, encodeDNSName(name)...)
	query = appendUint16(query, dnsTypeA)
	query = appendUint16(query, 1)

	connection, err := net.DialTimeout("udp", address, 150*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		return nil, err
	}
	if _, err := connection.Write(query); err != nil {
		return nil, err
	}
	buffer := make([]byte, 4096)
	read, err := connection.Read(buffer)
	if err != nil {
		return nil, err
	}
	if read < 12 || binary.BigEndian.Uint16(buffer[0:2]) != 0x4242 {
		return nil, fmt.Errorf("invalid DNS response")
	}
	return append([]byte(nil), buffer[:read]...), nil
}
