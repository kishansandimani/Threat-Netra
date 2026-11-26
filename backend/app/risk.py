"""Versioned, explainable heuristic risk scoring."""

from __future__ import annotations

import json
from datetime import datetime, timezone


def calculate_and_store_risk(connection, indicator_id: int, now: datetime | None = None) -> dict[str, object]:
    now = now or datetime.now(timezone.utc)
    rows = connection.execute(
        """SELECT o.id AS observation_id, o.raw_record_id, o.confidence, o.tags_json,
                  o.source_last_seen_at, o.source_first_seen_at, f.feed_key
           FROM observations o JOIN feeds f ON f.id=o.feed_id WHERE o.indicator_id=?""",
        (indicator_id,),
    ).fetchall()
    source_count = len({row["feed_key"] for row in rows})
    evidence_refs = [{"observation_id": row["observation_id"], "raw_record_id": row["raw_record_id"]} for row in rows]
    source_diversity = min(25, source_count * 8)
    confidences = [float(row["confidence"]) for row in rows if row["confidence"] is not None]
    confidence_score = round(max(confidences) * 25) if confidences else 0
    latest_seen = None
    tags: set[str] = set()
    for row in rows:
        tags.update(json.loads(row["tags_json"] or "[]"))
        value = row["source_last_seen_at"] or row["source_first_seen_at"]
        if value:
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                latest_seen = max(latest_seen, parsed) if latest_seen else parsed
            except ValueError:
                continue
    freshness = 0
    age_days = None
    if latest_seen:
        age_days = max(0, (now - latest_seen.astimezone(timezone.utc)).total_seconds() / 86400)
        freshness = 25 if age_days <= 1 else 18 if age_days <= 7 else 10 if age_days <= 30 else 5 if age_days <= 90 else 0
    source_risk = 25 if any(row["feed_key"] == "cisa-kev" for row in rows) else 15 if "url_status:online" in tags else 0
    score = min(100, source_diversity + confidence_score + freshness + source_risk)
    breakdown = {
        "source_diversity": {"points": source_diversity, "max": 25, "evidence": f"{source_count} distinct source(s)"},
        "reported_confidence": {"points": confidence_score, "max": 25, "evidence": "Highest source-reported confidence; zero when sources provide none"},
        "freshness": {"points": freshness, "max": 25, "age_days": round(age_days, 2) if age_days is not None else None},
        "known_exploitation_or_active_url": {"points": source_risk, "max": 25, "evidence": "CISA KEV listed or URLhaus reports URL online; otherwise no points"},
        "scoring_note": "Heuristic triage score, not probability. Missing evidence contributes zero.",
    }
    explanation = f"Heuristic score {score}/100 from source diversity ({source_diversity}), source confidence ({confidence_score}), freshness ({freshness}), and known-exploitation/active-status evidence ({source_risk})."
    assessed_at = now.isoformat()
    cursor = connection.execute(
        """INSERT INTO risk_assessments (indicator_id, score, breakdown_json, explanation,
                   evidence_refs_json, scoring_version, assessed_at)
           VALUES (?, ?, ?, ?, ?, 'netra-heuristic-1', ?)""",
        (indicator_id, score, json.dumps(breakdown), explanation, json.dumps(evidence_refs), assessed_at),
    )
    return {"id": int(cursor.lastrowid), "indicator_id": indicator_id, "score": score,
            "breakdown": breakdown, "explanation": explanation,
            "scoring_version": "netra-heuristic-1", "assessed_at": assessed_at,
            "evidence_refs": evidence_refs}
