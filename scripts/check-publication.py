#!/usr/bin/env python3
"""Report secrets and personal data in the files Git would publish.

Only tracked files and untracked files that are not ignored are read. Matches
are reported by file, line and kind; the matching text is never printed. Names
that only the maintainer knows (people, employer, hostnames) can be listed one
per line in `.private-terms`, which is ignored by Git.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]).resolve()

PRIVATE_FILES = re.compile(
    r"(\.(key|pem|p12|pfx|crt|db|sqlite3?|db-wal|db-shm|pcap|pcapng|har|log)$)|(^|/)(\.env(\..+)?|id_(rsa|ed25519|ecdsa))$",
    re.IGNORECASE,
)
SECRETS = {
    "chave privada": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "token do GitHub": re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{40,})"),
    "chave da AWS": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "token do Slack": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "chave de API do Google": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "token JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "chave do WireGuard": re.compile(r"(PrivateKey|PresharedKey)\s*=\s*[A-Za-z0-9+/]{42,43}="),
    "segredo do SECENTRAL": re.compile(r"SECENTRAL_(JWT_SECRET|INITIAL_ADMIN_PASSWORD)=[A-Za-z0-9+/=_-]{12,}"),
    "caminho pessoal": re.compile(r"/home/(?!user\b|usuario\b|secentral\b)[a-z][a-z0-9_-]+/"),
}
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.]*\d)")
# Public services the product itself refers to, and fixed test examples.
KNOWN_PUBLIC = {
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "9.9.9.10", "9.9.9.11", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    # Reviewed: third-party servers and made-up values used by the Go and shell tests.
    "1.2.3.4", "45.41.128.0", "45.194.67.0", "142.250.219.234", "172.67.177.198", "194.71.11.122",
    "192.0.3.0", "198.51.101.0", "203.0.114.1",
}


def published_files() -> list[Path]:
    listing = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, capture_output=True,
    ).stdout
    names = {name for name in listing.decode("utf-8", "surrogateescape").split("\0") if name}
    return [ROOT / name for name in sorted(names) if (ROOT / name).is_file()]


def personal_address(value: str) -> bool:
    if value in KNOWN_PUBLIC:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def private_terms() -> list[str]:
    path = ROOT / ".private-terms"
    if not path.is_file():
        return []
    return [line.strip().casefold() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main() -> int:
    terms = private_terms()
    findings: list[str] = []
    files = published_files()
    for path in files:
        name = path.relative_to(ROOT).as_posix()
        if PRIVATE_FILES.search(name):
            findings.append(f"{name}: arquivo que não deve ser publicado")
        data = path.read_bytes()
        # Binary content is still searched for the maintainer's private terms.
        for number, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
            folded = line.casefold()
            if any(term in folded for term in terms):
                findings.append(f"{name}:{number}: termo privado")
            if b"\0" in data:
                continue
            for kind, pattern in SECRETS.items():
                if pattern.search(line):
                    findings.append(f"{name}:{number}: {kind}")
            # Icon coordinates in minified libraries look like addresses.
            if not name.endswith(".min.js") and any(personal_address(match) for match in IPV4.findall(line)):
                findings.append(f"{name}:{number}: endereço IP público")
    if findings:
        print("\n".join(findings), file=sys.stderr)
        print(f"FALHA: {len(findings)} ocorrência(s) a revisar antes de publicar", file=sys.stderr)
        return 1
    suffix = "" if terms else " (sem .private-terms: nomes pessoais não foram verificados)"
    print(f"PASS: {len(files)} arquivos sem segredos ou dados pessoais conhecidos{suffix}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
