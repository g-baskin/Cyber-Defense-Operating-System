"""Scanner proving fixtures hold no real-looking addresses, domains or secrets (S03b, S12a)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
RESERVED_TLDS = frozenset({"example", "test", "invalid", "localhost"})
RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org"})
# File references inside manifests and documentation are not host names.
FILE_SUFFIXES = frozenset({"csv", "json", "log", "md", "ndjson", "py"})

_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![0-9A-Za-z:])")
_DOMAIN = re.compile(
    r"(?<![A-Za-z0-9.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})"
    r"(?![A-Za-z0-9_-])"
)
_SECRETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("cloud_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("forge_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("chat_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.")),
    ("url_credentials", re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@\"]+:[^/\s@\"]+@")),
    ("harness_credential", re.compile(r"cdos-dev-[A-Za-z0-9_-]{20,}")),
    (
        "secret_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?key|token|credential)s?"
            r"[\"']?\s*[:=]\s*[\"']?[^\s\"',}\]]{8,}"
        ),
    ),
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str
    # Secrets are reported by kind only; the matched value is never echoed.
    value: str


def _allowed_ip(text: str) -> bool | None:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None  # not an address (for example a time or an intentionally malformed value)
    return any(address in network for network in DOCUMENTATION_NETWORKS)


def _allowed_domain(name: str) -> bool:
    labels = name.lower().split(".")
    if labels[-1] in FILE_SUFFIXES:
        return True
    return labels[-1] in RESERVED_TLDS or ".".join(labels[-2:]) in RESERVED_DOMAINS


def catalog_tokens() -> frozenset[str]:
    """Exact identifiers declared in the packaged CDOS catalog (ENG-017).

    Profile IDs, mapping IDs and native field paths are dotted names such as ``mfa.factor`` that
    are not host names. They are read from the digest-verified catalog, never typed by hand, and
    only an exact match is exempt; every other dotted token is still checked.
    """

    from cdos.catalog import MappingVersion, ProfileVersion, load_approved_catalog

    tokens: set[str] = set()
    for record in load_approved_catalog()[1].records():
        if isinstance(record, ProfileVersion):
            tokens.add(record.profile_id)
            tokens.update(field.path for field in record.fields)
        elif isinstance(record, MappingVersion):
            tokens.add(record.mapping_id)
    return frozenset(tokens)


def scan_text(
    text: str, path: str = "<text>", *, ignored_tokens: frozenset[str] = frozenset()
) -> list[Finding]:
    """Scan text. ``ignored_tokens`` exempts exact non-host identifiers such as principal keys."""

    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for pattern, kind in ((_IPV4, "non_documentation_ipv4"), (_IPV6, "non_documentation_ipv6")):
            for match in pattern.finditer(line):
                if _allowed_ip(match.group(1)) is False:
                    findings.append(Finding(path, number, kind, match.group(1)))
        for match in _DOMAIN.finditer(line):
            if match.group(1) not in ignored_tokens and not _allowed_domain(match.group(1)):
                findings.append(Finding(path, number, "non_reserved_domain", match.group(1)))
        for kind, secret in _SECRETS:
            if secret.search(line):
                findings.append(Finding(path, number, kind, "[redacted]"))
    return findings


def scan_tree(
    root: Path, *, ignored_tokens: frozenset[str] = frozenset()
) -> tuple[list[Finding], int]:
    """Scan every file under ``root``. Returns findings and the number of files scanned."""

    findings: list[Finding] = []
    scanned = 0
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            findings.append(Finding(relative, 0, "non_text_fixture", "[binary]"))
            continue
        scanned += 1
        findings.extend(scan_text(text, relative, ignored_tokens=ignored_tokens))
    return findings, scanned
