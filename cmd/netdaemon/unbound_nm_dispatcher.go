package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// nmConfDPath is the drop-in that instructs NetworkManager to stop writing
// resolv.conf entirely. With dns=none, NM hands over /etc/resolv.conf
// management to whoever owns it — in this case SECentral/Unbound.
const nmConfDPath = "/etc/NetworkManager/conf.d/90-secentral.conf"

// nmDispatcherPath is a dispatcher script that NM calls whenever a network
// event occurs (interface up, DHCP renewal, etc.). For resolved-based hosts
// it clears per-link DNS overrides so NM cannot route queries away from
// Unbound. For pure-NM hosts dns=none already prevents resolv.conf changes,
// but the dispatcher also re-installs the static resolv.conf as a last resort.
const nmDispatcherPath = "/etc/NetworkManager/dispatcher.d/95-secentral"

// nmConf is the NetworkManager drop-in content. "dns=none" tells NM to leave
// /etc/resolv.conf completely alone — NM still manages IPs, routes, and
// everything else; only DNS file management is surrendered.
const nmConf = `# Managed by SECentral — do not edit.
# Tells NetworkManager to leave /etc/resolv.conf management to SECentral/Unbound.
[main]
dns=none
`

// nmDispatcherScript is the shell script installed at nmDispatcherPath.
// It handles two scenarios on any "up" or DHCP-change event:
//  1. systemd-resolved hosts: clears per-link DNS pushed by NM so the global
//     resolved.conf.d/90-secentral-unbound.conf (DNS=127.0.0.1, Domains=~.)
//     always wins the routing decision.
//  2. static hosts (dns=none): re-writes /etc/resolv.conf with 127.0.0.1 if
//     something else (e.g. a DHCP client called from a hook) replaced it.
const nmDispatcherScript = `#!/bin/sh
# Managed by SECentral — do not edit.
# Called by NetworkManager on every network event.

INTERFACE="$1"
ACTION="$2"
MARKER="/var/lib/secentral-privileged/resolver-mode"

# Nothing to do if SECentral does not own DNS.
[ -f "$MARKER" ] || exit 0
MODE=$(cat "$MARKER" 2>/dev/null | tr -d '[:space:]')
[ -z "$MODE" ] && exit 0

# Loopback events are irrelevant.
[ "$INTERFACE" = "lo" ] && exit 0

case "$ACTION" in
    up|dhcp4-change|dhcp6-change)
        # ── systemd-resolved path ──────────────────────────────────────────
        # NM injects per-link DNS via D-Bus even when resolved.conf.d already
        # sets a global DNS=127.0.0.1. Clear the per-link override so that
        # the global routing domain (Domains=~.) is always authoritative.
        if systemctl -q is-active systemd-resolved.service 2>/dev/null; then
            resolvectl dns    "$INTERFACE" ""  2>/dev/null || true
            resolvectl domain "$INTERFACE" ""  2>/dev/null || true
            # Re-apply the SECentral per-link settings (DNS + catch-all routing).
            resolvectl dns          "$INTERFACE" "127.0.0.1" 2>/dev/null || true
            resolvectl domain       "$INTERFACE" "~."        2>/dev/null || true
            resolvectl default-route "$INTERFACE" "yes"      2>/dev/null || true
            resolvectl flush-caches                          2>/dev/null || true
        fi

        # ── static resolv.conf path (dns=none) ────────────────────────────
        # If /etc/resolv.conf was replaced by a DHCP client hook or other
        # tool, restore the SECentral-managed file.
        if [ "$MODE" = "networkmanager-static" ]; then
            CURRENT_NS=$(grep -m1 '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}')
            if [ "$CURRENT_NS" != "127.0.0.1" ]; then
                printf '# Managed by SECentral\nnameserver 127.0.0.1\noptions edns0 trust-ad\n' \
                    > /etc/resolv.conf.secentral.tmp && \
                mv -f /etc/resolv.conf.secentral.tmp /etc/resolv.conf 2>/dev/null || true
            fi
        fi
        ;;
esac
exit 0
`

// installNMGlobalDNSNone writes the NetworkManager conf.d drop-in that
// disables NM's resolv.conf management. A subsequent NM reload (SIGHUP)
// activates the setting without disconnecting any interfaces.
func installNMGlobalDNSNone() error {
	if err := os.MkdirAll(filepath.Dir(nmConfDPath), 0755); err != nil {
		return fmt.Errorf("create NetworkManager conf.d directory: %w", err)
	}
	if err := os.WriteFile(nmConfDPath, []byte(nmConf), 0644); err != nil {
		return fmt.Errorf("write NetworkManager dns=none conf: %w", err)
	}
	return nil
}

// removeNMGlobalDNSNone removes the conf.d drop-in installed by
// installNMGlobalDNSNone. A subsequent NM reload re-enables NM's normal
// resolv.conf management.
func removeNMGlobalDNSNone() {
	_ = os.Remove(nmConfDPath)
}

// installNMDispatcherHook writes the NetworkManager dispatcher script that
// protects DNS on every network event. It is safe to call multiple times.
func installNMDispatcherHook() error {
	if err := os.MkdirAll(filepath.Dir(nmDispatcherPath), 0755); err != nil {
		return fmt.Errorf("create NM dispatcher directory: %w", err)
	}
	if err := os.WriteFile(nmDispatcherPath, []byte(nmDispatcherScript), 0755); err != nil {
		return fmt.Errorf("write NM dispatcher hook: %w", err)
	}
	return nil
}

// removeNMDispatcherHook removes the dispatcher script. Called on DNS restore.
func removeNMDispatcherHook() {
	_ = os.Remove(nmDispatcherPath)
}
