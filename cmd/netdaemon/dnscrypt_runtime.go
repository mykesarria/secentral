package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/secentral/secentral/internal/unboundconfig"
)

const (
	dnscryptConfigPath        = "/etc/dnscrypt-proxy/dnscrypt-proxy.toml"
	dnscryptSocketDropInPath  = "/etc/systemd/system/dnscrypt-proxy.socket.d/secentral.conf"
	dnscryptServiceDropInPath = "/etc/systemd/system/dnscrypt-proxy.service.d/secentral.conf"
)

func (d *Dispatcher) reconcileDNSCryptProxy(ctx context.Context, profile string) error {
	isDNSCrypt := profile == "dnscrypt"
	if !isDNSCrypt {
		// Stop, disable and mask dnscrypt-proxy socket & service so systemd doesn't auto-activate it
		_ = d.sysd.StopService(ctx, "dnscrypt-proxy.socket")
		_ = d.sysd.StopService(ctx, "dnscrypt-proxy.service")
		_ = d.sysd.DisableService(ctx, "dnscrypt-proxy.socket")
		_ = d.sysd.DisableService(ctx, "dnscrypt-proxy.service")
		_ = d.sysd.MaskService(ctx, "dnscrypt-proxy.socket")
		_ = d.sysd.MaskService(ctx, "dnscrypt-proxy.service")
		slog.Info("dnscrypt-proxy socket & service fully stopped and masked", "upstream_profile", profile)
		return nil
	}

	// Prepare /etc/dnscrypt-proxy directory
	cfgDir := filepath.Dir(dnscryptConfigPath)
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
		return fmt.Errorf("create dnscrypt-proxy config dir: %w", err)
	}

	// Generate standard hardened configuration (listening strictly on 127.0.0.1:5354)
	cfg := unboundconfig.DefaultDNSCryptConfig()
	content := unboundconfig.RenderDNSCryptConfig(cfg)
	if err := os.WriteFile(dnscryptConfigPath, content, 0644); err != nil {
		return fmt.Errorf("write %s: %w", dnscryptConfigPath, err)
	}

	// Prepare systemd isolation drop-ins preventing any bind collisions on port 53 (Debian/Ubuntu)
	socketDropInDir := filepath.Dir(dnscryptSocketDropInPath)
	if err := os.MkdirAll(socketDropInDir, 0755); err != nil {
		return fmt.Errorf("create dnscrypt-proxy socket drop-in dir: %w", err)
	}
	socketDropIn := `[Socket]
ListenStream=
ListenDatagram=
ListenStream=127.0.0.1:5354
ListenDatagram=127.0.0.1:5354
`
	if err := os.WriteFile(dnscryptSocketDropInPath, []byte(socketDropIn), 0644); err != nil {
		return fmt.Errorf("write %s: %w", dnscryptSocketDropInPath, err)
	}

	serviceDropInDir := filepath.Dir(dnscryptServiceDropInPath)
	if err := os.MkdirAll(serviceDropInDir, 0755); err != nil {
		return fmt.Errorf("create dnscrypt-proxy service drop-in dir: %w", err)
	}
	serviceDropIn := fmt.Sprintf(`[Service]
ExecStart=
ExecStart=/usr/bin/dnscrypt-proxy -config %s
Restart=on-failure
RestartSec=5s
`, dnscryptConfigPath)
	if err := os.WriteFile(dnscryptServiceDropInPath, []byte(serviceDropIn), 0644); err != nil {
		return fmt.Errorf("write %s: %w", dnscryptServiceDropInPath, err)
	}

	_ = d.sysd.DaemonReload(ctx)
	_ = d.sysd.UnmaskService(ctx, "dnscrypt-proxy")
	_ = d.sysd.EnableService(ctx, "dnscrypt-proxy")
	if err := d.sysd.RestartService(ctx, "dnscrypt-proxy"); err != nil {
		slog.Warn("dnscrypt-proxy start warning", "err", err)
	} else {
		slog.Info("dnscrypt-proxy active and isolated on 127.0.0.1:5354")
	}

	return nil
}
