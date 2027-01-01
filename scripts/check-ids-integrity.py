#!/usr/bin/env python3
from pathlib import Path

from embedded_assets import embedded_entrypoint, unique_embedded_asset

ROOT = Path(__file__).resolve().parents[1]

def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")

def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")

manager = text("internal/suricata/manager.go")
model = text("internal/model/suricata.go")
ids = text("internal/api/ids.go")
template = text("internal/template/writer.go")
installer = text("installer/install.sh")
connections_api = text("webui/src/features/connections/connections.api.ts")
handlers = text("internal/api/handlers.go")
dispatcher = text("cmd/netdaemon/dispatcher.go")
protocol = text("cmd/netdaemon/protocol.go")
suricata_runtime = text("cmd/netdaemon/suricata_runtime.go")
app_index = text("cmd/manager/web/app/index.html")
try:
    connections_chunk = unique_embedded_asset(ROOT, "ConnectionsView-*.js")
    entry_chunk = embedded_entrypoint(ROOT)
except AssertionError as error:
    raise SystemExit(f"FAIL: embedded app entrypoint is missing or ambiguous: {error}") from error

require("BuildBlocklistUpdatePayload" in handlers and "DNSOverrideIPCEntry" in handlers,
        "DNS overrides are not narrowed to the strict privileged IPC contract")
require("cache_only=1" in connections_api and "FetchAllCached" in dispatcher and "CacheOnly" in protocol,
        "Connections DNS quick-block still depends on a live blocklist download")
require("cache_only=1" in connections_chunk.read_text(encoding="utf-8"),
        "embedded Connections bundle is not synchronized with cache-only DNS quick-block")
require(connections_chunk.name in entry_chunk.read_text(encoding="utf-8") and entry_chunk.name in app_index,
        "embedded app entrypoint is not cache-busted to the current entry carrying the active Connections bundle")
require('sid:9900001' in manager and 'SECENTRAL INFO DNS over TLS observado' in manager,
        "managed DoT observability canary is missing")
require('dp: 443, 853' in template and 'dp: 443, 853' in installer,
        "Suricata TLS probing does not include DNS-over-TLS port 853")
require("ReadCaptureStats" in manager and "SuricataCaptureRuntime" in model,
        "EVE capture health is not modeled")
require("capture.DecoderPackets" in ids and "capture.KernelDrops" in ids,
        "IDS health warnings do not validate actual packet capture")
require("detectSuricataUpdateWarnings" in manager and "currentCount >= 1000" in manager,
        "Suricata feed degradation and last-known-good shrink protection are missing")
require("discoverAvailableSources" in manager and "isUnknownSuricataSourceError" in manager and "effectiveEnabled" in manager,
        "Suricata source updates still trust hard-coded source availability instead of the local catalog")
require("warningForSuricataSource" in ids and "state.LastError = warning" in ids,
        "rule-source failures can still be misattributed to every enabled source")
require("suricataUpdateWarningsKey" not in ids and "Feed/update errors are deliberately not repeated as global health" in ids,
        "completed Suricata update warnings are still promoted into permanent overview banners")
require("result.Warnings" in ids and "LastError" in ids,
        "degraded rule-source warnings are not persisted for the UI")
require("fonte externa está degradada" in installer and "ET Open atualizado" in installer,
        "installer still reports external rules as healthy without distinguishing fallback")
require("--unix-socket=/run/suricata/secentral-command.socket" not in manager and
        "--unix-socket=/run/suricata/secentral-command.socket" not in installer,
        "Suricata service still selects UNIX_SOCKET capture mode instead of YAML af-packet/NFQ")
require('SURICATA_CAPTURE_ARGS=' in manager and 'SURICATA_CAPTURE_ARGS="--af-packet"' in installer and
        ' --af-packet' in manager and ' --af-packet' in installer and '$SURICATA_CAPTURE_ARGS' not in manager,
        "Suricata IDS capture mode is not explicit in the effective ExecStart")
require('unix-command:' in template and 'enabled: yes' in template and 'filename: run/suricata/secentral-command.socket' in template,
        "Suricata control socket must use Suricata's relative local-state semantics")
require("isSuricataStartupDiagnostic" in suricata_runtime and 'strings.Contains(lower, "error")' not in suricata_runtime,
        "Suricata startup diagnostics still misclassify NFQ counters such as Errors 0")
print("PASS: DNS quick-block IPC, Suricata capture/control separation, telemetry, DoT canary, catalog-aware feed trust and LKG invariants")
