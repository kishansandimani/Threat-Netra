"""Read-only clients for supported public threat-intelligence feeds."""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .normalization import extract_indicators, normalize_indicator

USER_AGENT = "ThreatNetra/0.1 (defensive threat-intelligence project)"
MAX_RESPONSE_BYTES = 32 * 1024 * 1024


class FeedUnavailable(Exception):
    """A source could not be queried or returned invalid data."""


@dataclass
class FeedRecord:
    source_record_id: str
    payload: dict[str, Any]
    source_url: str
    observed_at: str | None = None
    candidates: list[tuple[str, str, float | None, list[str]]] = field(default_factory=list)
    malware_names: list[str] = field(default_factory=list)
    malware_aliases: list[str] = field(default_factory=list)
    reported_actors: list[str] = field(default_factory=list)
    actor_aliases: list[str] = field(default_factory=list)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def request_json(url: str, *, headers: dict[str, str] | None = None, data: bytes | None = None) -> Any:
    request = urllib.request.Request(
        url,
        data=data,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})},
        method="POST" if data is not None else "GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=45, context=_ssl_context()) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise FeedUnavailable("Feed response exceeded the 32 MiB safety limit.")
            return json.loads(body.decode("utf-8-sig"))
    except urllib.error.HTTPError as exc:
        raise FeedUnavailable(f"Source returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise FeedUnavailable(f"Could not read source response: {exc}") from exc


def candidate(kind: str, value: object, confidence: object = None, tags: object = None):
    if not isinstance(value, str):
        return None
    normalized = normalize_indicator(kind, value)
    if normalized is None:
        # Infer the type of free-text values only when the source leaves it unspecified.
        extracted = extract_indicators(value)
        if len(extracted) == 1:
            normalized = extracted[0]
        else:
            return None
    numeric_confidence = None
    try:
        if confidence is not None:
            numeric_confidence = float(confidence)
            if numeric_confidence > 1:
                numeric_confidence /= 100
            numeric_confidence = min(1.0, max(0.0, numeric_confidence))
    except (TypeError, ValueError):
        pass
    clean_tags = [str(tag)[:100] for tag in tags] if isinstance(tags, list) else []
    return (*normalized, numeric_confidence, clean_tags)


def _record(record_id: object, payload: dict[str, Any], source_url: str, *, observed_at: str | None = None, candidates: list = None, malware: object = None, malware_aliases: object = None, actor: object = None, actor_aliases: object = None) -> FeedRecord:
    record = FeedRecord(
        source_record_id=str(record_id)[:250],
        payload=payload,
        source_url=source_url,
        observed_at=observed_at,
        malware_names=[str(malware).strip()[:160]] if isinstance(malware, str) and malware.strip() else [],
    )
    record.candidates = [value for value in (candidates or []) if value]
    if isinstance(malware_aliases, str):
        record.malware_aliases = [alias.strip()[:160] for alias in malware_aliases.replace(";", ",").split(",") if alias.strip()][:30]
    elif isinstance(malware_aliases, list):
        record.malware_aliases = [str(alias).strip()[:160] for alias in malware_aliases if str(alias).strip()][:30]
    if isinstance(actor, str) and actor.strip():
        record.reported_actors = [actor.strip()[:160]]
    if isinstance(actor_aliases, str):
        record.actor_aliases = [alias.strip()[:160] for alias in actor_aliases.replace(";", ",").split(",") if alias.strip()][:30]
    elif isinstance(actor_aliases, list):
        record.actor_aliases = [str(alias).strip()[:160] for alias in actor_aliases if str(alias).strip()][:30]
    return record


def fetch_cisa_kev() -> list[FeedRecord]:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    data = request_json(url)
    items = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise FeedUnavailable("CISA KEV response did not contain a vulnerabilities list.")
    records = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("cveID"), str):
            continue
        record = _record(
            item["cveID"], item, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            observed_at=item.get("dateAdded"), candidates=[candidate("cve", item["cveID"], tags=["cisa-kev"])],
        )
        # Extract other well-formed indicators present in CISA's source description/notes as source evidence.
        description = " ".join(str(item.get(key) or "") for key in ("shortDescription", "notes"))
        record.candidates.extend(
            (kind, value, None, ["cisa-kev", "description-extracted"])
            for kind, value in extract_indicators(description)
            if (kind, value) != ("cve", item["cveID"].upper())
        )
        records.append(record)
    return records


def fetch_urlhaus() -> list[FeedRecord]:
    key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not key:
        raise FeedUnavailable("URLHAUS_AUTH_KEY is not configured; URLhaus requires an Auth-Key.")
    url = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
    data = request_json(url, headers={"Auth-Key": key})
    items = data.get("urls") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise FeedUnavailable(f"URLhaus did not return a URL list (status: {data.get('query_status', 'unknown') if isinstance(data, dict) else 'invalid'}).")
    records = []
    for item in items:
        if not isinstance(item, dict):
            continue
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        evidence_tags = [*tags, f"url_status:{item.get('url_status', 'unknown')}"]
        candidates = [candidate("url", item.get("url"), tags=evidence_tags)]
        candidates.extend([candidate("domain", item.get("host"), tags=evidence_tags)])
        records.append(_record(item.get("id", item.get("url")), item, f"https://urlhaus.abuse.ch/url/{item.get('id', '')}/", observed_at=item.get("date_added"), candidates=candidates))
    return records


def fetch_threatfox() -> list[FeedRecord]:
    key = os.getenv("THREATFOX_AUTH_KEY", "").strip()
    if not key:
        raise FeedUnavailable("THREATFOX_AUTH_KEY is not configured; ThreatFox requires an Auth-Key.")
    payload = json.dumps({"query": "get_iocs", "days": 7}).encode()
    data = request_json("https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": key, "Content-Type": "application/json"}, data=payload)
    if not isinstance(data, dict):
        raise FeedUnavailable("ThreatFox returned an invalid response.")
    if data.get("query_status") in {"no_result", "no_results"}:
        return []
    items = data.get("data")
    if not isinstance(items, list):
        raise FeedUnavailable(f"ThreatFox query status: {data.get('query_status', 'unknown')}.")
    records = []
    for item in items:
        if not isinstance(item, dict):
            continue
        ioc_type = str(item.get("ioc_type") or "").lower()
        confidence = item.get("confidence_level")
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        candidates = [candidate(ioc_type, item.get("ioc"), confidence, tags)]
        for sample in item.get("malware_samples") or []:
            if isinstance(sample, dict):
                for field_name, hash_type in (("md5_hash", "md5"), ("sha256_hash", "sha256"), ("sha1_hash", "sha1")):
                    if sample.get(field_name):
                        candidates.append(candidate(hash_type, sample[field_name], confidence, tags))
        records.append(_record(
            item.get("id", item.get("ioc")), item,
            item.get("reference") or f"https://threatfox.abuse.ch/ioc/{item.get('id', '')}/",
            observed_at=item.get("first_seen"), candidates=candidates,
            malware=item.get("malware_printable") or item.get("malware"),
            malware_aliases=item.get("malware_alias"),
        ))
    return records


def fetch_otx() -> list[FeedRecord]:
    key = os.getenv("OTX_API_KEY", "").strip()
    if not key:
        raise FeedUnavailable("OTX_API_KEY is not configured; OTX requires an API key.")
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=100&page=1"
    data = request_json(url, headers={"X-OTX-API-KEY": key})
    pulses = data.get("results") if isinstance(data, dict) else None
    if not isinstance(pulses, list):
        raise FeedUnavailable("OTX returned an invalid subscribed-pulses response.")
    records = []
    for pulse in pulses:
        if not isinstance(pulse, dict):
            continue
        pulse_id = str(pulse.get("id") or "")
        for indicator in pulse.get("indicators") or []:
            if not isinstance(indicator, dict):
                continue
            indicator_value = indicator.get("indicator")
            ind_type = str(indicator.get("type") or "")
            parsed = candidate(ind_type, indicator_value, tags=pulse.get("tags"))
            if not parsed:
                # OTX types may be vendor-specific; infer from the validated value.
                inferred = extract_indicators(str(indicator_value or ""))
                parsed = (*inferred[0], None, []) if len(inferred) == 1 else None
            if not parsed:
                continue
            ident = indicator.get("id") or f"{pulse_id}:{parsed[0]}:{parsed[1]}"
            records.append(_record(
                ident, {"pulse": {key: pulse.get(key) for key in ("id", "name", "description", "created", "modified", "tags", "adversary", "references")}, "indicator": indicator},
                f"https://otx.alienvault.com/pulse/{pulse_id}" if pulse_id else "https://otx.alienvault.com/",
                observed_at=indicator.get("created") or pulse.get("modified"), candidates=[parsed],
                actor=pulse.get("adversary"), actor_aliases=pulse.get("adversary_aliases"),
            ))
            if len(records) >= 1000:
                return records
    return records


FETCHERS = {
    "cisa-kev": fetch_cisa_kev,
    "urlhaus": fetch_urlhaus,
    "threatfox": fetch_threatfox,
    "otx": fetch_otx,
}
