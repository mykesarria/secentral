# SECENTRAL

**English** | [Português (Brasil)](README.pt-BR.md)

> [!WARNING]
> **Work in progress (0.1.0-dev). Do not use in production.**
>
> - Installing it takes over the machine's firewall: it disables UFW and
>   firewalld and erases existing rules, including those of Docker and libvirt.
> - The installer and the uninstaller have not been validated on a real machine
>   yet. Test only in a disposable VM.
> - There has been no external security audit. The API, database and
>   configuration may change without compatibility between versions.
> - The software comes with no warranty, under the terms of the
>   [AGPL-3.0](LICENSE).

SECENTRAL is a Linux firewall with a web interface, inspired by the OPNsense and
pfSense experience but designed for two protection scenarios:

- **Host:** protects only the machine where SECENTRAL is installed;
- **Gateway:** acts as an edge firewall for the devices on the LAN.

The web interface and the rest of the documentation are in Brazilian Portuguese
for now.

![SECENTRAL dashboard in Gateway mode](docs/screenshots/dashboard.png)

| Firewall | Network |
|---|---|
| ![Firewall rules](docs/screenshots/firewall.png) | ![Interfaces and VLANs](docs/screenshots/rede.png) |
| **DNS** | **Connections** |
| ![Unbound and DNS events](docs/screenshots/dns.png) | ![Observed flows](docs/screenshots/conexoes.png) |
| **WireGuard VPN** | **Security** |
| ![Tunnel and peers](docs/screenshots/vpn.png) | ![Security center](docs/screenshots/seguranca.png) |

There is also a [light theme](docs/screenshots/dashboard-claro.png). The
screenshots use made-up data.

## How it works

In **Host mode**, a new installation is isolated by default: `INPUT` uses a
`DROP` policy, and SSH, the web panel, diagnostic ICMP and DNS exposure start
disabled. Loopback and `established,related` connections remain allowed. DHCP
client replies are limited to the selected Host interface, and only the
structural ICMPv6 types needed for errors/PMTU, Router Advertisement and
Neighbor Discovery are accepted. **Echo requests stay blocked.** These
exceptions keep the IP stack working without publishing a service. The panel
remains available locally over loopback (`https://127.0.0.1:1699`). Remote ports
become reachable only when a matching SECENTRAL rule is explicitly enabled or
created. Upgrades do not reseed the existing SQLite database, so the operator's
rules and choices are preserved. When a Host upgrade finds only SECENTRAL's own
ruleset on the same interface, the active ruleset is also kept until
reconciliation, which avoids a temporary window that would close permissions
already confirmed in SECENTRAL.

The installation takes **exclusive ownership of the firewall**. UFW, firewalld
and legacy iptables persistence services are disabled and masked, and the
previously active ruleset is replaced by nftables managed by SECENTRAL. The
installer does not try to merge rules from another firewall. It records the
previous state for the [uninstaller](docs/operations/uninstall.md), but that does
not replace a system backup or snapshot, which is the operator's responsibility.

The project separates the control plane from the privileged plane. The Manager
serves the API, the interface, authentication and the SQLite database without
network privileges. The Net-Daemon is the only process allowed to interact with
nftables, conntrack, interfaces and system services.

## Download

Packages are on the [releases page](../../releases),
each with its SHA-256 checksum. They are pre-releases for testing. On a
development version, the installer compiles the source again instead of using the
bundled binaries.

### Supported distributions

| Distribution | Suricata | nftables | Status |
|---|---|---|---|
| Debian 13 | 7.0 | 1.1.3 | Programs tested in CI |
| Ubuntu 24.04 LTS | 7.0 | 1.0.9 | Programs tested in CI |
| Ubuntu 26.04 LTS | 8.0 | 1.1.6 | Programs tested in CI |
| Debian 12, Ubuntu 22.04 | missing or 6.0 | | Refused by the installer |

The CI runs each distribution's own programs with the configuration SECENTRAL
generates. The complete installation has not been validated on a real machine yet.

## Development requirements

- Linux;
- Go 1.26 or later;
- Node.js 26 LTS and npm;
- optional Linux tools for integration tests: nftables, conntrack, Unbound with
  dnstap, and systemd.

## First commands

Install the dependencies and generate the interface:

```bash
make frontend
```

Run the full validation available in your environment:

```bash
make verify
```

For a quick check of contracts and layout without compiling:

```bash
make check-contracts
make docs-check
```

Validate buttons, HTTP calls, states and screen teardown in Chromium:

```bash
make test-frontend-behavior
```

The `make test-frontend-behavior-optional` variant runs the contracts and skips
only the browser stage when Chromium/Chrome is not available.

Build the interface and both binaries:

```bash
make build-all
```

Package the buildable source and the historical evidence separately:

```bash
make package-source
make package-evidence
```

Produce the complete delivery with:

```bash
make package-release
```

To use an official Go 1.27.5 archive without replacing the system's Go:

```bash
mkdir -p "$HOME/.local/toolchains/go1.27.5"
tar -xzf go1.27.5.linux-amd64.tar.gz \
  -C "$HOME/.local/toolchains/go1.27.5" --strip-components=1
export PATH="$HOME/.local/toolchains/go1.27.5/bin:$PATH"
export GOTOOLCHAIN=local
go version
./scripts/verify.sh
```

The script downloads the dependencies declared in `go.mod`, compiles the
frontend, runs the tests and `go vet`, and produces both binaries. The build
machine therefore needs Internet access on the first run, or an already
populated module cache.

### Firewall contract per mode

SECENTRAL keeps two deliberately different postures, and changes to one must not
be propagated automatically to the other:

- **Host:** protects the machine itself with `INPUT DROP` and `OUTPUT ACCEPT`. A
  new installation does not expose SSH, the HTTPS panel, DNS or diagnostic ICMP;
  those inputs exist only when the operator explicitly enables them. Loopback,
  established connections and the control traffic essential to connectivity
  remain allowed in a restricted way.
- **Gateway:** operates as an edge firewall. SSH and the HTTPS panel start
  enabled in the chosen management scope so the appliance can be administered,
  while `INPUT` and `FORWARD` stay fail-closed for all other traffic. The scope
  can be LAN only or WAN + LAN.

In both modes, SECENTRAL takes exclusive ownership of the `nftables` ruleset;
competing firewalls are disabled during the takeover. Upgrades preserve the
desired state already persisted by SECENTRAL itself.

### Initial provisioning in Gateway mode

The installer's wizard assigns WAN/LAN before activating the appliance policy.
The WAN can keep the address/DHCP already provided by the system or be configured
with static IPv4; the LAN receives an IPv4/CIDR managed by SECENTRAL and can start
a DHCP pool. In the first interactive provisioning, the HTTPS panel is **LAN
only** by default; the operator can choose **WAN + LAN** when commissioning over
the upstream network is needed, and change this policy later on the **Rede**
(Network) screen. NAT or CGNAT in front of SECENTRAL still requires
routing/forwarding on the upstream equipment.

Non-interactive example:

```bash
sudo ./installer/install.sh --mode gateway --wan enp1s0 --lan enp2s0 \
  --wan-address-mode static --wan-address 203.0.113.10/29 \
  --wan-gateway 203.0.113.9 --lan-address 192.168.50.1/24 \
  --lan-dhcp on --lan-dhcp-start 192.168.50.100 \
  --lan-dhcp-end 192.168.50.200 --management-access wan-lan
```

Existing installations keep physical addressing in **Sistema/DHCP existente**
(existing system/DHCP) mode until the operator explicitly chooses **Estático —
SECENTRAL** (static). Changing administrative access also synchronizes the
recovery policy that nftables loads on the next boot.

To remove it, returning the firewall, DNS, sysctl and services to the state
recorded before the installation (`--dry-run` shows what would be done):

```bash
sudo secentral-uninstall --dry-run
sudo secentral-uninstall
```

Your data is kept unless you use `--purge`. See
[docs/operations/uninstall.md](docs/operations/uninstall.md).

To develop only the interface, with the Manager listening on `127.0.0.1:1699`:

```bash
cd webui
npm ci
npm run dev
```

## Web interfaces

- `/`: authentication and redirection to the main interface;
- `/app/`: the only administrative interface, a Vue composition with every screen
  and the optional native Tetragon eBPF mockup; Interfaces, Routes and DHCP are
  grouped under **Rede** (Network);
- `/dashboard` and `/dashboard.html`: removed; the Manager answers `404`.

## Repository layout

| Directory | Responsibility |
|---|---|
| `cmd/manager` | unprivileged process, API and embedded web content |
| `cmd/netdaemon` | privileged process and Linux integration |
| `internal` | internal domain and infrastructure packages |
| `webui` | interface sources, generation, validation and build |
| `configs` | base files for systemd and Unbound |
| `installer` | installation, removal and distribution integration |
| `scripts` | project diagnostics and validation |
| `docs` | architecture, features, inventories, archive and historical reports |

The content of `cmd/manager/web` is prepared by the build to be embedded in the
Go binary. The editable `/app` screens are in `webui/src/features`. The material
in `webui/legacy` is only a historical migration/parity fixture and is not
served. The shell and parity components in `webui/src/generated` are generated
and must not be edited directly.

## Security and privacy

- [Security policy](SECURITY.md): how to report flaws and where secrets are kept;
- [Privacy and data protection](docs/privacy.md): what is recorded, for how long,
  and what leaves the machine;
- [Contributing](CONTRIBUTING.md).

Run `make privacy-check` before publishing any change.

## Documentation

Start with the [documentation index](docs/README.md). The
[architecture overview](docs/architecture/overview.md) describes the processes,
privilege boundaries and responsibilities. The interface migration flow is in
[frontend architecture](docs/architecture/frontend.md), the privilege boundary in
[Manager / Net-Daemon](docs/architecture/manager-netdaemon.md), and the single
service control in [canonical control](docs/architecture/service-control.md).
Route, IPC and page inventories are generated in `docs/generated`. Planned
features are kept separately in
[ideas and future releases](docs/roadmap/future-releases.md).

## Settings

The **Configurações** (Settings) screen has a real backend for General, Services,
Security, Maintenance, Network and System. Privileged operations are executed
only by the Net-Daemon; users, sessions and backups have their own revocation and
validation. See
[Settings: backend, API and security](docs/features/settings-backend.md) for the
endpoint matrix and the mandatory VM test script. The latest audit is in
[Backend, build and integrity](docs/reports/backend-integrity-audit-2026-08-04.md).

The operational integrity and performance review of 2026-08-12 is in
[Operational integrity and performance](docs/reports/operational-integrity-performance-2026-08-12.md).

## Visual polish and asynchronous loading

The Vue application uses a global shell and loads each screen on demand. The
build generates independent chunks for Dashboard, Firewall, NAT, Connections,
DNS, IDS/IPS, Security, Network, Settings and Logs. Run `npm run check:chunks` to
verify that no screen has returned to the initial bundle. The token base and the
global `MotionConfig` are in `webui/src/app`.

### Visual standardization — Phase 2

The shared visual identity is in `webui/src/app/design-system.css`. IDS/IPS and
Tetragon are the references for finish; the other screens keep their own
information architecture but use the same language for surfaces, controls,
tables, modals, focus and motion. The Firewall screen also shows the real
nftables status through the Net-Daemon. See the
[Phase 2 report](docs/reports/visual-polish-phase-2-2026-08-04.md) and the
[VM checklist](docs/testing/visual-polish-phase-2-checklist.md).

### Fluent identity 0.3

The Fluent / WinUI 3 redesign extends the contract to the modern dark, modern
light and classic themes, with structural Mica, Acrylic only on transient
surfaces, pointer-driven micro-lighting, and reduced effects independent of the
palette. The full reference is in
[Fluent visual identity](docs/design/secentral-identidade-visual-fluent-design.html).

## License

SECENTRAL is free software under the
[GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`), with no
warranty of any kind. Anyone who distributes a modified version, or lets other
people use it over a network, must offer them the corresponding source code.

Third-party libraries and fonts keep their own licenses, listed in
[`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt) and in
[`cmd/manager/web/vendor/licenses`](cmd/manager/web/vendor/licenses).
