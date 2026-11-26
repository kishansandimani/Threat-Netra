"""Conservative indicator normalization and validation helpers."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
HASH_RE = re.compile(r"(?i)\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b")
URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\.?")


def normalize_indicator(kind: str, value: str) -> tuple[str, str] | None:
    """Return (canonical_type, normalized_value), or None when invalid."""
    kind = kind.strip().lower().replace("-", "_")
    value = value.strip()
    aliases = {
        "ipv4": "ip", "ipv6": "ip", "ip_address": "ip", "ip:port": "ip_port",
        "fqdn": "domain", "hostname": "domain", "sha_256": "sha256",
        "sha_1": "sha1", "md5_hash": "md5", "sha1_hash": "sha1",
        "sha256_hash": "sha256", "file_hash_md5": "md5",
        "file_hash_sha1": "sha1", "file_hash_sha256": "sha256",
        "cve_id": "cve", "urlhaus_url": "url",
    }
    kind = aliases.get(kind, kind)
    edge_punctuation = (
        "\"'`<>(){},;!?" if kind == "ip_port"
        else "\"'`<>()[]{},;!?" if kind == "ip"
        else "\"'`<>()[]{}.,;:!?"
    )
    value = value.strip(edge_punctuation)

    if kind in {"ip", "ip_port"}:
        host = value
        port = None
        if kind == "ip_port" and value.startswith("[") and "]" in value:
            host, _, port_part = value[1:].partition("]")
            port = port_part.removeprefix(":") or None
        elif kind == "ip_port" and value.count(":") == 1:
            host, port = value.rsplit(":", 1)
        try:
            canonical = ipaddress.ip_address(host).compressed.lower()
            if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
                return None
            return ("ip", canonical) if not port else ("ip_port", f"{canonical}:{int(port)}")
        except ValueError:
            return None

    if kind in {"md5", "sha1", "sha256"}:
        lengths = {"md5": 32, "sha1": 40, "sha256": 64}
        return (kind, value.lower()) if len(value) == lengths[kind] and re.fullmatch(r"[a-fA-F0-9]+", value) else None

    if kind == "cve":
        return (kind, value.upper()) if CVE_RE.fullmatch(value) else None

    if kind == "url":
        try:
            parts = urlsplit(value)
            if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
                return None
            host = parts.hostname.encode("idna").decode("ascii").lower()
            netloc = f"[{host}]" if ":" in host else host
            if parts.port:
                netloc += f":{parts.port}"
            normalized = urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
            return kind, normalized
        except (ValueError, UnicodeError):
            return None

    if kind == "domain":
        domain = value.rstrip(".").encode("idna").decode("ascii").lower()
        try:
            ipaddress.ip_address(domain)
            return None
        except ValueError:
            pass
        if len(domain) > 253 or not DOMAIN_RE.fullmatch(domain):
            return None
        if any(len(label) > 63 or label.startswith("-") or label.endswith("-") for label in domain.split(".")):
            return None
        return kind, domain

    return None


def extract_indicators(text: str) -> list[tuple[str, str]]:
    """Extract validated IOCs from unstructured text, deduplicated by type/value."""
    found: dict[tuple[str, str], None] = {}
    for match in CVE_RE.findall(text):
        value = normalize_indicator("cve", match)
        if value:
            found[value] = None
    for match in URL_RE.findall(text):
        value = normalize_indicator("url", match.rstrip(".,;:!?)"))
        if value:
            found[value] = None
    for match in HASH_RE.findall(text):
        kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(match)]
        value = normalize_indicator(kind, match)
        if value:
            found[value] = None
    # Remove URL spans before scanning domains so URL hosts are not duplicated.
    without_urls = URL_RE.sub(" ", text)
    for match in DOMAIN_RE.findall(without_urls):
        value = normalize_indicator("domain", match)
        if value:
            found[value] = None
    # IPv4 is included in the domain-ish candidate scan only in some cases; parse IP literals explicitly.
    ipv4_pattern = r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?=$|[^\w.]|\.(?=$|[\s,;:!?)}\]]))"
    for candidate in re.findall(ipv4_pattern, without_urls):
        value = normalize_indicator("ip", candidate)
        if value:
            found[value] = None
    for candidate in re.findall(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])", without_urls):
        value = normalize_indicator("ip", candidate)
        if value:
            found[value] = None
    return list(found)
