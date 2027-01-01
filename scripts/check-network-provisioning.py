#!/usr/bin/env python3
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
errors = []

def text(path):
    return (ROOT / path).read_text(encoding="utf-8")

def require(haystack, needle, label):
    if needle not in haystack:
        errors.append(f"missing {label}: {needle}")

def forbid(haystack, needle, label):
    if needle in haystack:
        errors.append(f"forbidden {label}: {needle}")

installer = text("installer/install.sh")
inputs = text("installer/lib/input.sh")
manager = text("cmd/manager/main.go")
model = text("internal/model/network.go")
network_api = text("internal/api/network.go")
netlink = text("internal/netlink/network.go")
watchdog = text("cmd/netdaemon/interface_watchdog.go")
dispatcher = text("cmd/netdaemon/dispatcher.go")
store = text("internal/store/network.go")
schema = text("internal/store/sqlite.go")
firewall = text("internal/netlink/firewall.go")
store_firewall = text("internal/store/firewall.go")
handlers = text("internal/api/handlers.go")
routes = manager
dhcp = text("internal/networking/dhcp.go")
dhcp_unit = text("configs/systemd/secentral-dhcp.service")
view = text("webui/src/features/network/NetworkView.vue")
composable = text("webui/src/features/network/useNetwork.ts")
api = text("webui/src/features/network/network.api.ts")
compat = text("cmd/manager/web/app/generated/network-provisioning.js")
source_index = text("webui/index.html")
embedded_index = text("cmd/manager/web/app/index.html")

a = [
    (installer, '--wan-address-mode MODE', "installer WAN address-mode option"),
    (installer, '--wan-address CIDR', "installer WAN static CIDR option"),
    (installer, '--wan-gateway IP', "installer WAN gateway option"),
    (installer, '--lan-address CIDR', "installer LAN CIDR option"),
    (installer, '--lan-dhcp on|off', "installer LAN DHCP option"),
    (installer, '--lan-dhcp-dns "IPS"', "installer explicit DHCP DNS option"),
    (installer, '--management-access MODE', "installer management-access option"),
    (installer, '_lan_default_cidr="192.168.10.1/24"', "deterministic appliance LAN default"),
    (installer, 'prompt_menu_choice "  Interfaces permitidas [1]: " 1 2', "interactive LAN-only management default"),
    (installer, '[[ "$PROMPT_RESULT" == "2" ]] && MANAGEMENT_ACCESS="wan-lan" || MANAGEMENT_ACCESS="lan"', "explicit WAN+LAN management opt-in"),
    (installer, 'ipv4.method=disabled', "single-owner LAN L3 NetworkManager guidance"),
    (installer, 'SECENTRAL_INITIAL_NETWORK_PROVISIONING=${NETWORK_PROVISIONING}', "Manager bootstrap provisioning env"),
    (installer, 'SECENTRAL_INITIAL_LAN_DHCP_DNS=$(systemd_env_quote "${LAN_DHCP_DNS}")', "Manager bootstrap DHCP DNS env"),
    (installer, 'SECENTRAL_INITIAL_UNBOUND_AUTOSTART=${UNBOUND_AUTOSTART}', "Manager bootstrap Unbound dependency env"),
    (installer, 'configure_dnsmasq_apparmor() {', "dnsmasq AppArmor integration"),
    (installer, '/var/lib/secentral/dhcp/dnsmasq.leases rw,', "dnsmasq AppArmor lease permission"),
    (installer, '/etc/secentral/dnsmasq-dhcp.conf r,', "dnsmasq AppArmor config permission"),
    (dhcp, 'fmt.Fprintln(w, "user=dnsmasq")', "dedicated dnsmasq runtime identity"),
    (dhcp_unit, 'CAP_DAC_OVERRIDE', "dnsmasq lease-open startup capability"),
    (installer, '${WAN_IPV4_CIDR%/*}', "desired WAN IP TLS SAN"),
    (installer, '${LAN_IPV4_CIDR%/*}', "desired LAN IP TLS SAN"),
    (inputs, 'secentral_valid_gateway_for_cidr()', "gateway validation"),
    (inputs, 'secentral_valid_dhcp_pool()', "DHCP-pool validation"),
    (inputs, 'secentral_normalize_ipv4_list()', "DHCP DNS validation"),
    (inputs, 'secentral_ipv4_cidrs_overlap()', "WAN/LAN overlap validation"),
    (manager, 'func seedInitialNetworkProvisioning', "first-boot network seed"),
    (manager, 'func parseInitialDHCPDNS', "Manager DHCP DNS parser"),
    (manager, 'func dhcpNeedsLocalResolver', "DHCP local resolver dependency detection"),
    (manager, 'daemonClient.StartUnbound(ctx, unboundConfig)', "Unbound-before-DHCP bootstrap dependency"),
    (manager, 'configs["installer_network_provisioning_pending"] != "1"', "one-shot provisioning guard"),
    (manager, 'AddressMode: "static"', "static LAN ownership seed"),
    (manager, 'ID: "initial-lan"', "initial LAN DHCP scope"),
    (model, 'ManageAddresses bool', "physical address ownership IPC field"),
    (model, 'AddressMode string', "persisted physical address mode"),
    (schema, 'address_mode TEXT NOT NULL DEFAULT \'system\'', "address-mode schema"),
    (store, 'address_mode=excluded.address_mode', "address persistence update"),
    (network_api, 'ManageAddresses: manageAddresses', "physical address apply request"),
    (netlink, 'if config.ManageAddresses {', "opt-in physical address reconciliation"),
    (netlink, 'applyManagedAddresses(link, config.IPv4, config.IPv6)', "physical desired address reconciliation"),
    (firewall, 'r.SystemMatch == "management_wan_lan" || r.SystemMatch == "management_wan_lan_egress"', "WAN+LAN management firewall expansion"),
    (store_firewall, 'ID: "def-ssh", Priority: 4', "Gateway SSH seed"),
    (store_firewall, 'SystemMatch: "management_interface"', "Gateway management interface scoping"),
    (handlers, 'func (h *FirewallHandler) GetManagementAccess', "management-access read API"),
    (handlers, 'func (h *FirewallHandler) SetManagementAccess', "management-access mutation API"),
    (routes, 'GET /api/network/management-access', "management-access GET route"),
    (routes, 'PUT /api/network/management-access', "management-access PUT route"),
    (view, 'Gerenciamento de endereços', "native physical addressing UI"),
    (view, 'ACESSO ADMINISTRATIVO', "native management access UI"),
    (composable, 'managementAccess', "network UI management state"),
    (api, 'saveManagementAccess', "network UI management API"),
    (source_index, 'secentral-native-network-provisioning', "future native-build compatibility marker"),
    (embedded_index, '/app/generated/network-provisioning.js', "current embedded compatibility runtime"),
    (compat, '/api/network/management-access', "compat management-access API"),
    (compat, 'payload.address_mode = state.mode', "compat physical address payload"),
]
for haystack, needle, label in a:
    require(haystack, needle, label)

# Existing upgrades keep OS-owned physical addressing unless the operator explicitly
# selects static SECENTRAL ownership.
require(schema, "DEFAULT 'system'", "upgrade-safe system address mode default")
forbid(netlink, 'if !config.ManageAddresses {\n\t\treturn applyManagedAddresses', "implicit physical address takeover")
require(watchdog, 'delete(d.managedInterfaces, config.Name)', "watchdog stale static ownership release")
forbid(watchdog, 'RestartService(ctx, "secentral-dhcp")', "watchdog-driven DHCP restart storm")
require(dispatcher, 'ResetFailedService(ctx, "secentral-dhcp")', "operator DHCP start-limit recovery")

# Appliance-grade Gateway bootstrap must not flap the whole network manager,
# must keep IPv6 forwarding off until IPv6 is provisioned end-to-end, and must
# not advertise the Gateway as DNS unless the local resolver dependency exists.
forbid(installer, 'systemctl restart NetworkManager', "global NetworkManager restart")
require(installer, 'net.ipv6.conf.all.forwarding = 0', "installer IPv6 forwarding disabled")
require(installer, 'net.ipv6.conf.default.forwarding = 0', "installer default IPv6 forwarding disabled")
require(manager, 'InitialUnboundAutostart', "initial Unbound dependency config")
require(manager, 'applyConfig.Enabled = false', "DHCP fail-closed when resolver dependency fails")
require(installer, 'DNS IPv4 externo anunciado pelo DHCP [9.9.9.9,1.1.1.1]', "external initial DHCP DNS default")
require(installer, 'Unbound será instalado parado e só será ativado pelo operador no painel', "explicit Unbound web opt-in")
forbid(installer, 'UNBOUND_AUTOSTART=true', "implicit Unbound activation")
require(installer, r'SSH_RULES="${SSH_RULES}    iifname \"${iface}\" tcp dport ${port} counter accept', "Gateway SSH recovery interface scoping")

if errors:
    for error in errors:
        print(f"FAIL: {error}")
    sys.exit(1)
print("PASS: Gateway first-provisioning, physical-address ownership, DHCP and management-access invariants hold")
