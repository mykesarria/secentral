// WireGuard runtime telemetry parsing split from configuration management.
package main

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
)

type wireGuardDump struct {
	publicKey  string
	listenPort int
	peers      map[string]model.WireGuardPeerRuntime
}

func readWireGuardDump(ctx context.Context) (wireGuardDump, error) {
	cmd := exec.CommandContext(ctx, wireGuardBinary, "show", wireGuardInterface, "dump")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &boundedCommandBuffer{limit: 4096}
	if err := cmd.Run(); err != nil {
		return wireGuardDump{}, err
	}
	return parseWireGuardDump(stdout.String(), time.Now().UTC())
}

func parseWireGuardDump(output string, now time.Time) (wireGuardDump, error) {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return wireGuardDump{}, errors.New("empty WireGuard dump")
	}
	interfaceFields := strings.Split(lines[0], "\t")
	if len(interfaceFields) < 4 {
		return wireGuardDump{}, errors.New("invalid WireGuard interface dump")
	}
	if err := validateWireGuardKey(interfaceFields[1]); err != nil {
		return wireGuardDump{}, errors.New("invalid public key in WireGuard dump")
	}
	listenPort, _ := strconv.Atoi(interfaceFields[2])
	result := wireGuardDump{publicKey: interfaceFields[1], listenPort: listenPort, peers: make(map[string]model.WireGuardPeerRuntime)}
	for _, line := range lines[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) < 8 || validateWireGuardKey(fields[0]) != nil {
			continue
		}
		handshakeUnix, _ := strconv.ParseInt(fields[4], 10, 64)
		receiveBytes, _ := strconv.ParseUint(fields[5], 10, 64)
		transmitBytes, _ := strconv.ParseUint(fields[6], 10, 64)
		keepalive, _ := strconv.Atoi(fields[7])
		peer := model.WireGuardPeerRuntime{
			PublicKey: fields[0], Endpoint: fields[2], AllowedIPs: splitWireGuardList(fields[3]),
			ReceiveBytes: receiveBytes, TransmitBytes: transmitBytes, PersistentKeepalive: keepalive,
		}
		if handshakeUnix > 0 {
			handshake := time.Unix(handshakeUnix, 0).UTC()
			peer.LatestHandshake = handshake.Format(time.RFC3339)
			peer.Connected = !handshake.After(now.Add(30*time.Second)) && now.Sub(handshake) <= 3*time.Minute
		}
		result.peers[fields[0]] = peer
	}
	return result, nil
}

func splitWireGuardList(value string) []string {
	if value == "" || value == "(none)" {
		return []string{}
	}
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
