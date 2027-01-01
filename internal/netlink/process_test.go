package netlink

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseProcIP(t *testing.T) {
	ipv4, err := parseProcIP("0100007F", false)
	if err != nil || ipv4 != "127.0.0.1" {
		t.Fatalf("IPv4 = %q, %v", ipv4, err)
	}
	ipv6, err := parseProcIP("00000000000000000000000001000000", true)
	if err != nil || ipv6 != "::1" {
		t.Fatalf("IPv6 = %q, %v", ipv6, err)
	}
}

func TestParseProcNetTable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tcp")
	contents := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:1F90 147100CB:C350 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0000000000000000\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	entries, err := parseProcNetTable(path, "tcp", false)
	if err != nil {
		t.Fatal(err)
	}
	key := processTupleKey("tcp", "127.0.0.1", "8080", "203.0.113.20", "50000")
	if entries[key] != "424242" {
		t.Fatalf("inode = %q for key %q; entries=%#v", entries[key], key, entries)
	}
}

func TestProcessResolverRecognizesWildcardTCPListener(t *testing.T) {
	resolver := &processResolver{
		lastRefresh: time.Now(),
		tuples: map[string]ProcessInfo{
			processTupleKey("tcp", "0.0.0.0", "22", "0.0.0.0", "0"): {PID: 100, Name: "sshd"},
		},
	}
	if !resolver.IsListening("tcp", "192.168.122.10", "22") {
		t.Fatal("wildcard sshd listener was not recognized")
	}
	if resolver.IsListening("tcp", "192.168.122.10", "51000") {
		t.Fatal("ephemeral client port was incorrectly recognized as a listener")
	}
}

func TestReadProcessInfoUsesExecutableForTruncatedComm(t *testing.T) {
	procRoot := t.TempDir()
	pid := 4242
	processDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(processDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(processDir, "comm"), []byte("secentral-netda\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(processDir, "status"), []byte("Name:\tsecentral-netda\nUid:\t0\t0\t0\t0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/local/bin/secentral-netdaemon", filepath.Join(processDir, "exe")); err != nil {
		t.Fatal(err)
	}

	got := readProcessInfo(procRoot, pid)
	if got.Name != "secentral-netdaemon" {
		t.Fatalf("process name = %q, want secentral-netdaemon", got.Name)
	}
}

func TestProcessResolverStaleRefreshDoesNotDiscardLastKnownGood(t *testing.T) {
	resolver := &processResolver{
		lastRefresh: time.Now(),
		tuples: map[string]ProcessInfo{
			processTupleKey("tcp", "192.0.2.10", "50000", "203.0.113.20", "443"): {PID: 10, Name: "browser"},
		},
	}
	got := resolver.Resolve("tcp", "192.0.2.10", "50000", "203.0.113.20", "443")
	if got.Name != "browser" {
		t.Fatalf("cached process = %+v, want browser", got)
	}
}
