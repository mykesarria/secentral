# SECENTRAL — Visual Hierarchy and Semantic Colour Review

Date: 2026-08-05

## Goal

Restore the visual hierarchy lost during the previous matte-style pass while preserving the requested qualities:

- Portmaster-inspired dark black, galaxy-blue and petroleum-blue atmosphere;
- matte surfaces, not metallic or textured controls;
- clear distinction between actions, labels, status and content;
- semantic colour for success, warning, danger, information and policy decisions;
- restrained light and motion on operational focal points;
- readable charts and tables with distinct header/content planes.

## Implemented hierarchy

### Action levels

1. **Primary** — saturated SECENTRAL blue and reserved for the principal action in a page, section, card or temporary modal flow.
2. **Default / medium** — petroleum-blue filled control, clearly clickable but below the principal action.
3. **Ghost / low** — darker black-blue control with visible border and hover surface; used for refresh, cancel, retry, pagination and supporting actions.
4. **Success** — green for activation or favorable operational actions.
5. **Warning** — amber for actions that require caution or materially change state.
6. **Danger** — red for destructive or blocking actions.

The generic `.btn` is no longer automatically promoted to primary. Important actions now receive `.btn-primary` explicitly in their owning component.

### Semantic tags and states

- allowed, active, healthy and successful: green;
- blocked, failed, locked and destructive: red;
- suspended, degraded, caution and pending intervention: amber;
- informational, protocol and read-only: blue;
- administrator role: purple, avoiding the false implication that an administrator is an error;
- forwarding/routed policy: teal;
- neutral or unknown: muted blue-gray.

### Surface hierarchy

- page: `#050a11`;
- shell/sidebar: `#030811`;
- cards: `#081421`;
- card headers: `#0d1d2e`;
- table headers: `#0e2135`;
- table rows: `#07131f` / `#091724`;
- charts: `#040d17`;
- controls: petroleum blue rather than neutral legacy gray.

Borders support separation but do not lead the composition. Light, shadow, color temperature and surface tone establish depth.

## Contrast checks

Measured foreground/background contrast ratios:

| Pair | Ratio |
|---|---:|
| Primary button | 5.69:1 |
| Default button | 10.65:1 |
| Danger button | 6.56:1 |
| Success button | 6.19:1 |
| Warning button | 5.52:1 |
| Table heading | 6.99:1 |
| Body text | 16.53:1 |
| Muted text | 7.79:1 |

The automated guard rejects any of these text pairs below 4.5:1.

## Files changed

- `webui/src/app/visual-hierarchy.css`
- `webui/src/main.ts`
- `webui/src/features/firewall/FirewallView.vue`
- `webui/src/features/nat/NatView.vue`
- `webui/src/features/connections/ConnectionsView.vue`
- `webui/src/features/dns/DnsView.vue`
- `webui/src/features/ids-ips/IdsIpsView.vue`
- `webui/src/features/network/NetworkView.vue`
- `webui/src/features/settings/SettingsView.vue`
- `webui/src/features/blocklists/IpBlocklistsPanel.vue`
- `webui/tools/design/check-visual-hierarchy.mjs`
- `webui/package.json`

## Automated regression protection

New command:

```bash
npm run check:visual-hierarchy
```

It verifies:

- import order of the hierarchy layer;
- black-blue/petroleum surface tokens;
- explicit primary actions on key operational pages;
- semantic action variants;
- semantic role/status mapping;
- eight critical contrast pairs;
- prevention of the generic `.btn` becoming a primary button again.

The command is part of both `npm run build` and `npm run typecheck`.

## Browser verification

Routes inspected at 1648 × 900:

- Dashboard;
- Firewall;
- NAT;
- Connections;
- DNS;
- IDS/IPS;
- Tetragon;
- Network;
- Config;
- Logs.

Additional captures:

- Dashboard at 1648 × 1260;
- Firewall at 1024 × 768;
- Firewall keyboard focus state;
- Firewall rule modal.

No JavaScript exceptions were recorded. The frontend-only Vite preview recorded expected `/api/` failures because the Manager/Net-Daemon backend was not running in the capture environment; the UI handled those failures with explicit error and unavailable states.

## Evidence

- `docs/reports/visual-hierarchy/hierarchy-contact-sheet.png`
- `docs/reports/visual-hierarchy/dashboard-r3.png`
- `docs/reports/visual-hierarchy/firewall-r3.png`
- `docs/reports/visual-hierarchy/firewall-modal.png`
- `docs/reports/visual-hierarchy/firewall-focus.png`
- `docs/reports/visual-hierarchy/firewall-1024.png`
- `docs/reports/visual-hierarchy/dns-r3.png`
- `docs/reports/visual-hierarchy/ids-ips-r2.png`
- `docs/reports/visual-hierarchy/tetragon.png`
- `docs/reports/visual-hierarchy/connections-r3.png`
- `docs/reports/visual-hierarchy/system-r4.png`
- `docs/reports/visual-hierarchy/browser-qa.json`

## Remaining validation

The final P3 validation is to repeat the review in the Gateway VM with real services, populated tables, long labels, alerts and charts. That data density can reveal isolated spacing or color collisions that cannot be reproduced in the frontend-only preview.
