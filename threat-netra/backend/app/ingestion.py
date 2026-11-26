"""Persist normalized feed observations and their source evidence."""

from __future__ import annotations

import hashlib
import itertools
import json
from datetime import datetime, timezone

from .database import connection_scope
from .feeds import FeedRecord, utc_now
from .neo4j_store import upsert_feed_records, upsert_risk_assessments
from .risk import calculate_and_store_risk


def _source_timestamp(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip().replace(" UTC", "+00:00")
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except ValueError:
        # Keep invalid source timestamps in the preserved raw payload, not in
        # normalized fields that are ordered and filtered as ISO date strings.
        return None


def _insert_reported_entity(connection, indicator_id: int, raw_record_id: int, observation_id: int,
                            entity_type: str, label: str, aliases: list[str], feed_key: str,
                            source_url: str, created_at: str) -> None:
    canonical = label.casefold().strip()
    if not canonical:
        return
    connection.execute(
        """INSERT INTO entities (entity_type, canonical_name, display_name, verification_status,
                                  description, source_url, evidence_raw_record_id, created_at, updated_at)
           VALUES (?, ?, ?, 'source_reported', ?, ?, ?, ?, ?)
           ON CONFLICT(entity_type, canonical_name) DO UPDATE SET
               evidence_raw_record_id=COALESCE(entities.evidence_raw_record_id, excluded.evidence_raw_record_id),
               updated_at=excluded.updated_at""",
        (entity_type, canonical, label[:160], f"Label reported by {feed_key}; not independently verified.", source_url, raw_record_id, created_at, created_at),
    )
    entity_id = connection.execute(
        "SELECT id FROM entities WHERE entity_type=? AND canonical_name=?", (entity_type, canonical)
    ).fetchone()[0]
    for alias in aliases:
        alias_value = alias.strip()[:160]
        if alias_value and alias_value.casefold() != canonical:
            connection.execute(
                """INSERT OR IGNORE INTO entity_aliases
                   (entity_id, alias, verification_status, source_url, evidence_raw_record_id, created_at)
                   VALUES (?, ?, 'source_reported', ?, ?, ?)""",
                (entity_id, alias_value, source_url, raw_record_id, created_at),
            )
    evidence = json.dumps({"raw_record_id": raw_record_id, "observation_id": observation_id}, separators=(",", ":"))
    relationship_type = "source_reports_threat_actor" if entity_type == "threat_actor" else "source_reports_malware_family"
    connection.execute(
        """INSERT OR IGNORE INTO relationships
           (relationship_type, from_indicator_id, to_entity_id, method, method_version,
            explanation, evidence_refs_json, created_at)
           VALUES (?, ?, ?, 'explicit_feed_field', '1', ?, ?, ?)""",
        (relationship_type, indicator_id, entity_id,
         f"{feed_key} explicitly reports this indicator with {entity_type.replace('_', ' ')} label '{label[:160]}'. This is source-reported context, not independent attribution.",
         evidence, created_at),
    )


def store_feed_records(feed_key: str, records: list[FeedRecord]) -> dict[str, int]:
    now = utc_now()
    seen_count = len(records)
    new_indicator_count = 0
    observation_count = 0
    affected_indicator_ids: set[int] = set()
    # When configured, Neo4j receives the canonical indicator/evidence graph first.
    # A configured but unreachable graph fails the sync instead of silently falling
    # back to SQLite. SQLite remains the local operational/cache store for now.
    neo4j_enabled = upsert_feed_records(feed_key, records)
    with connection_scope() as connection:
        feed = connection.execute("SELECT id FROM feeds WHERE feed_key=?", (feed_key,)).fetchone()
        if not feed:
            raise ValueError(f"Unknown configured feed: {feed_key}")
        feed_id = int(feed[0])
        run_id = connection.execute(
            "INSERT INTO feed_runs (feed_id, started_at, status) VALUES (?, ?, 'running')",
            (feed_id, now),
        ).lastrowid
        for record in records:
            payload_json = json.dumps(record.payload, ensure_ascii=False, sort_keys=True, default=str)
            payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
            connection.execute(
                """INSERT INTO raw_records (feed_id, source_record_id, source_url, retrieved_at, payload_json, payload_sha256)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(feed_id, source_record_id, payload_sha256) DO NOTHING""",
                (feed_id, record.source_record_id, record.source_url, now, payload_json, payload_hash),
            )
            raw_id = int(connection.execute(
                "SELECT id FROM raw_records WHERE feed_id=? AND source_record_id=? AND payload_sha256=?",
                (feed_id, record.source_record_id, payload_hash),
            ).fetchone()[0])
            obs_ids: list[tuple[int, int]] = []
            unique_candidates = {}
            for kind, normalized, confidence, tags in record.candidates:
                unique_candidates[(kind, normalized)] = (confidence, tags)
            for (kind, normalized), (confidence, tags) in unique_candidates.items():
                indicator_exists = connection.execute(
                    "SELECT 1 FROM indicators WHERE indicator_type=? AND normalized_value=?",
                    (kind, normalized),
                ).fetchone()
                connection.execute(
                    """INSERT INTO indicators (indicator_type, normalized_value, display_value,
                                               first_seen_at, last_seen_at, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(indicator_type, normalized_value) DO UPDATE SET
                           first_seen_at=CASE WHEN indicators.first_seen_at IS NULL THEN excluded.first_seen_at
                               WHEN excluded.first_seen_at IS NULL THEN indicators.first_seen_at
                               ELSE MIN(indicators.first_seen_at, excluded.first_seen_at) END,
                           last_seen_at=CASE WHEN indicators.last_seen_at IS NULL THEN excluded.last_seen_at
                               WHEN excluded.last_seen_at IS NULL THEN indicators.last_seen_at
                               ELSE MAX(indicators.last_seen_at, excluded.last_seen_at) END,
                           updated_at=excluded.updated_at""",
                    (kind, normalized, normalized, _source_timestamp(record.observed_at), _source_timestamp(record.observed_at), now, now),
                )
                indicator_id = int(connection.execute(
                    "SELECT id FROM indicators WHERE indicator_type=? AND normalized_value=?", (kind, normalized)
                ).fetchone()[0])
                previous_observation = connection.execute(
                    "SELECT confidence, tags_json, source_first_seen_at, source_last_seen_at FROM observations WHERE indicator_id=? AND feed_id=? AND raw_record_id=?",
                    (indicator_id, feed_id, raw_id),
                ).fetchone()
                connection.execute(
                    """INSERT INTO observations (indicator_id, feed_id, raw_record_id, source_url,
                                                source_first_seen_at, source_last_seen_at, confidence,
                                                tags_json, observed_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(indicator_id, feed_id, raw_record_id) DO UPDATE SET
                           source_url=excluded.source_url, confidence=excluded.confidence,
                           tags_json=excluded.tags_json, observed_at=excluded.observed_at""",
                    (indicator_id, feed_id, raw_id, record.source_url,
                     _source_timestamp(record.observed_at), _source_timestamp(record.observed_at),
                     confidence, json.dumps(tags, ensure_ascii=False), now),
                )
                observation_id = int(connection.execute(
                    "SELECT id FROM observations WHERE indicator_id=? AND feed_id=? AND raw_record_id=?",
                    (indicator_id, feed_id, raw_id),
                ).fetchone()[0])
                if not previous_observation:
                    observation_count += 1
                    affected_indicator_ids.add(indicator_id)
                elif (previous_observation["confidence"] != confidence
                      or previous_observation["tags_json"] != json.dumps(tags, ensure_ascii=False)
                      or previous_observation["source_first_seen_at"] != _source_timestamp(record.observed_at)
                      or previous_observation["source_last_seen_at"] != _source_timestamp(record.observed_at)):
                    affected_indicator_ids.add(indicator_id)
                if not indicator_exists:
                    new_indicator_count += 1
                obs_ids.append((indicator_id, observation_id))
                for malware in record.malware_names:
                    _insert_reported_entity(connection, indicator_id, raw_id, observation_id, "malware", malware, record.malware_aliases, feed_key, record.source_url, now)
                for actor in record.reported_actors:
                    _insert_reported_entity(connection, indicator_id, raw_id, observation_id, "threat_actor", actor, record.actor_aliases, feed_key, record.source_url, now)

            # Co-reported indicators get an explainable edge with the exact shared source record.
            for (left, left_obs), (right, right_obs) in itertools.combinations(sorted(obs_ids), 2):
                evidence = json.dumps({"raw_record_id": raw_id, "observation_ids": [left_obs, right_obs]}, separators=(",", ":"))
                explanation = "Both indicators appear in the same upstream source record. This is co-reporting evidence, not proof of an operational relationship."
                connection.execute(
                    """INSERT OR IGNORE INTO relationships
                       (relationship_type, from_indicator_id, to_indicator_id, method, method_version,
                        explanation, evidence_refs_json, created_at)
                       VALUES ('co_reported_in_source_record', ?, ?, 'shared_source_record', '1', ?, ?, ?)""",
                    (left, right, explanation, evidence, now),
                )
        risk_updates = []
        for indicator_id in affected_indicator_ids:
            assessment = calculate_and_store_risk(connection, indicator_id)
            indicator = connection.execute(
                "SELECT indicator_type, normalized_value FROM indicators WHERE id=?", (indicator_id,)
            ).fetchone()
            if indicator:
                risk_updates.append({
                    "indicator_type": indicator["indicator_type"],
                    "normalized_value": indicator["normalized_value"],
                    "score": assessment["score"],
                    "breakdown_json": json.dumps(assessment["breakdown"], ensure_ascii=False),
                    "explanation": assessment["explanation"],
                    "scoring_version": assessment["scoring_version"],
                    "assessed_at": assessment["assessed_at"],
                    "evidence_refs_json": json.dumps(assessment["evidence_refs"], ensure_ascii=False),
                })
        if risk_updates:
            upsert_risk_assessments(risk_updates)
        connection.execute(
            """UPDATE feed_runs SET completed_at=?, status=?, records_seen=?, records_added=? WHERE id=?""",
            (utc_now(), "succeeded", seen_count, observation_count, run_id),
        )
    return {"records_seen": seen_count, "observations_added": observation_count, "new_indicators": new_indicator_count,
            "neo4j_written": neo4j_enabled}


def backfill_neo4j_page(limit: int = 250, after_id: int = 0) -> dict[str, int | bool]:
    """Mirror one bounded page of SQLite source evidence into Neo4j idempotently."""
    with connection_scope() as connection:
        rows = connection.execute(
            """SELECT rr.id, rr.source_record_id, rr.source_url, rr.payload_json,
                      f.feed_key
               FROM raw_records rr JOIN feeds f ON f.id=rr.feed_id
               WHERE rr.id > ? ORDER BY rr.id LIMIT ?""",
            (after_id, limit + 1),
        ).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        records_by_id: dict[int, tuple[str, FeedRecord]] = {}
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                payload = {"stored_evidence_unparsed": str(row["payload_json"])[:20000]}
            if not isinstance(payload, dict):
                payload = {"stored_evidence": payload}
            records_by_id[int(row["id"])] = (
                row["feed_key"],
                FeedRecord(
                    source_record_id=row["source_record_id"], payload=payload,
                    source_url=row["source_url"] or "", candidates=[],
                ),
            )

        if not records_by_id:
            return {"raw_records": 0, "indicator_observations": 0, "neo4j_written": False,
                    "next_after_id": after_id, "has_more": False}
        next_after_id = int(rows[-1]["id"])
        record_ids = list(records_by_id)
        placeholders = ",".join("?" for _ in record_ids)
        observation_rows = connection.execute(
            f"""SELECT o.raw_record_id, o.source_first_seen_at, o.confidence, o.tags_json,
                       i.indicator_type, i.normalized_value
                FROM observations o JOIN indicators i ON i.id=o.indicator_id
                WHERE o.raw_record_id IN ({placeholders}) ORDER BY o.id""",
            record_ids,
        ).fetchall()
        for row in observation_rows:
            record = records_by_id[int(row["raw_record_id"])][1]
            if record.observed_at is None:
                record.observed_at = row["source_first_seen_at"]
            try:
                tags = json.loads(row["tags_json"] or "[]")
            except json.JSONDecodeError:
                tags = []
            record.candidates.append((row["indicator_type"], row["normalized_value"], row["confidence"], tags))

        entity_relationships = connection.execute(
            """SELECT r.to_entity_id, r.evidence_refs_json, e.entity_type, e.display_name
               FROM relationships r JOIN entities e ON e.id=r.to_entity_id
               WHERE r.to_entity_id IS NOT NULL
                 AND r.relationship_type IN ('source_reports_threat_actor', 'source_reports_malware_family')"""
        ).fetchall()
        reported_entities: dict[int, dict[int, object]] = {}
        for row in entity_relationships:
            try:
                refs = json.loads(row["evidence_refs_json"] or "{}")
            except json.JSONDecodeError:
                continue
            raw_id = refs.get("raw_record_id") if isinstance(refs, dict) else None
            try:
                raw_id = int(raw_id)
            except (TypeError, ValueError):
                continue
            if raw_id in records_by_id:
                reported_entities.setdefault(raw_id, {})[int(row["to_entity_id"])] = row

        aliases_by_entity_record: dict[tuple[int, int], list[str]] = {}
        if reported_entities:
            alias_rows = connection.execute(
                f"SELECT entity_id, evidence_raw_record_id, alias FROM entity_aliases WHERE evidence_raw_record_id IN ({placeholders})",
                record_ids,
            ).fetchall()
            for alias in alias_rows:
                aliases_by_entity_record.setdefault(
                    (int(alias["entity_id"]), int(alias["evidence_raw_record_id"])), []
                ).append(alias["alias"])
            for raw_id, entities in reported_entities.items():
                record = records_by_id[raw_id][1]
                for entity_id, entity in entities.items():
                    aliases = aliases_by_entity_record.get((entity_id, raw_id), [])
                    if entity["entity_type"] == "threat_actor":
                        record.reported_actors.append(entity["display_name"])
                        record.actor_aliases.extend(aliases)
                    elif entity["entity_type"] == "malware":
                        record.malware_names.append(entity["display_name"])
                        record.malware_aliases.extend(aliases)

    records_by_feed: dict[str, list[FeedRecord]] = {}
    for feed_key, record in records_by_id.values():
        records_by_feed.setdefault(feed_key, []).append(record)
    written = False
    observations = sum(len(record.candidates) for records in records_by_feed.values() for record in records)
    for feed_key, records in records_by_feed.items():
        written = upsert_feed_records(feed_key, records) or written
    indicator_keys = {
        (kind, normalized)
        for _feed_key, record in records_by_id.values()
        for kind, normalized, _confidence, _tags in record.candidates
    }
    risk_updates = []
    if indicator_keys:
        with connection_scope() as connection:
            for kind, normalized in indicator_keys:
                row = connection.execute(
                    """SELECT i.indicator_type, i.normalized_value, r.score, r.breakdown_json,
                              r.explanation, r.scoring_version, r.assessed_at, r.evidence_refs_json
                       FROM indicators i JOIN risk_assessments r ON r.id=(
                           SELECT latest.id FROM risk_assessments latest WHERE latest.indicator_id=i.id
                           ORDER BY latest.assessed_at DESC, latest.id DESC LIMIT 1)
                       WHERE i.indicator_type=? AND i.normalized_value=?""",
                    (kind, normalized),
                ).fetchone()
                if row:
                    risk_updates.append(dict(row))
    if risk_updates:
        written = upsert_risk_assessments(risk_updates) or written
    return {"raw_records": len(records_by_id), "indicator_observations": observations,
            "neo4j_written": written, "next_after_id": next_after_id, "has_more": has_more}


def record_feed_skip(feed_key: str, message: str) -> None:
    now = utc_now()
    with connection_scope() as connection:
        feed = connection.execute("SELECT id FROM feeds WHERE feed_key=?", (feed_key,)).fetchone()
        if feed:
            connection.execute(
                """INSERT INTO feed_runs (feed_id, started_at, completed_at, status, error_summary)
                   VALUES (?, ?, ?, 'skipped', ?)""",
                (feed[0], now, now, message[:500]),
            )


def record_feed_failure(feed_key: str, message: str) -> None:
    now = utc_now()
    with connection_scope() as connection:
        feed = connection.execute("SELECT id FROM feeds WHERE feed_key=?", (feed_key,)).fetchone()
        if feed:
            connection.execute(
                """INSERT INTO feed_runs (feed_id, started_at, completed_at, status, error_summary)
                   VALUES (?, ?, ?, 'failed', ?)""",
                (feed[0], now, now, message[:500]),
            )


