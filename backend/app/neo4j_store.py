"""Optional Neo4j graph store for canonical indicator and provenance graph data.

When NEO4J_URI and credentials are configured, feed ingestion writes the
indicator/evidence graph to Neo4j before updating the local relational cache.
Without Neo4j configuration the existing SQLite-only local mode remains
available; this is reported explicitly by health and settings endpoints.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

from .feeds import FeedRecord

_driver: Any | None = None
_driver_error: str | None = None


class Neo4jUnavailable(RuntimeError):
    """Neo4j is configured but the driver or server is unavailable."""


def configuration() -> dict[str, str]:
    return {
        "uri": os.getenv("NEO4J_URI", "").strip(),
        "username": os.getenv("NEO4J_USERNAME", "").strip(),
        "password": os.getenv("NEO4J_PASSWORD", "").strip(),
        "database": os.getenv("NEO4J_DATABASE", "neo4j").strip() or "neo4j",
    }


def is_configured() -> bool:
    cfg = configuration()
    return bool(cfg["uri"] and cfg["username"] and cfg["password"])


def _get_driver():
    global _driver, _driver_error
    if not is_configured():
        return None
    if _driver is not None:
        return _driver
    cfg = configuration()
    try:
        from neo4j import GraphDatabase

        candidate = GraphDatabase.driver(
            cfg["uri"],
            auth=(cfg["username"], cfg["password"]),
            connection_timeout=3,
            connection_acquisition_timeout=3,
        )
        candidate.verify_connectivity()
        _driver = candidate
        _driver_error = None
        return _driver
    except Exception as exc:
        _driver_error = f"Neo4j connection failed ({type(exc).__name__}). Check the configured URI, credentials, and database availability."
        try:
            candidate.close()
        except (NameError, Exception):
            pass
        raise Neo4jUnavailable(_driver_error) from exc


def initialize() -> dict[str, object]:
    """Create graph constraints/indexes if configured; never block SQLite-only startup."""
    if not is_configured():
        return {"configured": False, "connected": False, "mode": "sqlite_fallback", "message": "Neo4j credentials are not configured."}
    try:
        driver = _get_driver()
        cfg = configuration()
        constraints = (
            "CREATE CONSTRAINT indicator_id_unique IF NOT EXISTS FOR (n:Indicator) REQUIRE n.indicator_id IS UNIQUE",
            "CREATE CONSTRAINT source_key_unique IF NOT EXISTS FOR (n:Source) REQUIRE n.source_key IS UNIQUE",
            "CREATE CONSTRAINT evidence_key_unique IF NOT EXISTS FOR (n:Evidence) REQUIRE n.evidence_key IS UNIQUE",
            "CREATE CONSTRAINT entity_key_unique IF NOT EXISTS FOR (n:Entity) REQUIRE n.entity_key IS UNIQUE",
            "CREATE CONSTRAINT alias_key_unique IF NOT EXISTS FOR (n:Alias) REQUIRE n.alias_key IS UNIQUE",
            "CREATE INDEX indicator_value_index IF NOT EXISTS FOR (n:Indicator) ON (n.normalized_value)",
            "CREATE INDEX evidence_collected_at_index IF NOT EXISTS FOR (n:Evidence) ON (n.collected_at)",
        )
        with driver.session(database=cfg["database"]) as session:
            for query in constraints:
                session.run(query).consume()
        return {"configured": True, "connected": True, "mode": "neo4j", "message": "Neo4j graph schema is ready."}
    except Neo4jUnavailable as exc:
        return {"configured": True, "connected": False, "mode": "neo4j", "message": str(exc)}
    except Exception as exc:
        global _driver_error
        _driver_error = f"Neo4j schema initialization failed ({type(exc).__name__}). Check database permissions and server compatibility."
        return {"configured": True, "connected": False, "mode": "neo4j", "message": _driver_error}


def status() -> dict[str, object]:
    if not is_configured():
        return {"configured": False, "connected": False, "mode": "sqlite_fallback", "message": "Neo4j credentials are not configured."}
    try:
        driver = _get_driver()
        cfg = configuration()
        with driver.session(database=cfg["database"]) as session:
            result = session.run("RETURN 1 AS ready").single()
        return {"configured": True, "connected": bool(result and result["ready"] == 1), "mode": "neo4j", "message": "Neo4j is connected."}
    except Neo4jUnavailable as exc:
        return {"configured": True, "connected": False, "mode": "neo4j", "message": str(exc)}
    except Exception as exc:
        return {"configured": True, "connected": False, "mode": "neo4j", "message": f"Neo4j health query failed ({type(exc).__name__})."}


def _indicator_uid(kind: str, normalized_value: str) -> str:
    return hashlib.sha256(f"{kind}\0{normalized_value}".encode("utf-8")).hexdigest()


def indicator_uid(kind: str, normalized_value: str) -> str:
    """Return the stable, non-secret graph key for an indicator."""
    return _indicator_uid(kind, normalized_value)


def _entity_uid(entity_type: str, name: str) -> str:
    return hashlib.sha256(f"{entity_type}\0{name.casefold().strip()}".encode("utf-8")).hexdigest()


def _alias_uid(entity_key: str, alias: str) -> str:
    return hashlib.sha256(f"{entity_key}\0{alias.casefold().strip()}".encode("utf-8")).hexdigest()


def read_graph(limit: int = 500, indicator_uid: str | None = None) -> dict[str, object] | None:
    """Read graph nodes and provenance edges from Neo4j when it is configured."""
    if not is_configured():
        return None
    driver = _get_driver()
    cfg = configuration()
    query = """MATCH (a)-[r]->(b)
               WHERE type(r) IN ['OBSERVED_IN', 'CO_REPORTED_WITH', 'SOURCE_REPORTS_ENTITY', 'REPORTED_BY', 'ALIAS_OF']
                 AND ($indicator_uid IS NULL OR a.indicator_id=$indicator_uid OR b.indicator_id=$indicator_uid)
               RETURN a, r, b ORDER BY coalesce(r.observed_at, r.created_at, '') DESC LIMIT $limit"""
    nodes: dict[str, dict[str, object]] = {}
    edges: list[dict[str, object]] = []
    with driver.session(database=cfg["database"]) as session:
        records = session.run(query, indicator_uid=indicator_uid, limit=limit)
        for record in records:
            left, relationship, right = record["a"], record["r"], record["b"]
            left_labels, right_labels = set(left.labels), set(right.labels)

            def node_data(node, labels: set[str]) -> dict[str, object]:
                props = dict(node)
                if "Indicator" in labels:
                    node_id = f"indicator:{props.get('indicator_id')}"
                    try:
                        risk_breakdown = json.loads(props["risk_breakdown_json"]) if props.get("risk_breakdown_json") else None
                    except (TypeError, json.JSONDecodeError):
                        risk_breakdown = None
                    result = {
                        "id": node_id, "kind": "indicator", "indicator_type": props.get("indicator_type"),
                        "label": props.get("normalized_value"), "risk_score": props.get("risk_score"),
                        "risk_explanation": props.get("risk_explanation"), "risk_breakdown": risk_breakdown,
                        "risk_assessed_at": props.get("risk_assessed_at"),
                    }
                elif "Evidence" in labels:
                    node_id = f"evidence:{props.get('evidence_key')}"
                    result = {"id": node_id, "kind": "evidence", "label": props.get("source_record_id"), "source_url": props.get("source_url")}
                elif "Source" in labels:
                    node_id = f"source:{props.get('source_key')}"
                    result = {"id": node_id, "kind": "source", "label": props.get("display_name")}
                elif "Alias" in labels:
                    node_id = f"alias:{props.get('alias_key')}"
                    result = {
                        "id": node_id, "kind": "alias", "label": props.get("alias_text"),
                        "verification_status": props.get("verification_status"),
                        "verification_source_url": props.get("verification_source_url"),
                    }
                else:
                    node_id = f"entity:{props.get('entity_key')}"
                    result = {"id": node_id, "kind": props.get("entity_type", "entity"), "label": props.get("display_name")}
                nodes[node_id] = result
                return result

            left_data = node_data(left, left_labels)
            right_data = node_data(right, right_labels)
            props = dict(relationship)
            edges.append({
                "id": str(props.get("evidence_key", f"{relationship.type}:{len(edges)}")),
                "source": left_data["id"],
                "target": right_data["id"],
                "relationship_type": relationship.type.lower(),
                "confidence": props.get("confidence"),
                "method": props.get("method", "source_evidence"),
                "explanation": props.get("explanation", "Stored source-backed graph relationship."),
                "verification_status": props.get("verification_status"),
                "evidence": {"evidence_key": props.get("evidence_key"), "evidence_keys": props.get("evidence_keys")},
            })
    return {"nodes": list(nodes.values()), "edges": edges, "source": "neo4j stored source evidence"}


def cluster_edges(limit: int = 5000) -> list[dict[str, object]]:
    """Return only indicator-to-indicator/entity evidence edges for clustering.

    Evidence and source nodes are deliberately excluded from connectivity so a
    shared feed/source node cannot join every observation into one giant cluster.
    """
    if not is_configured():
        return []
    driver = _get_driver()
    cfg = configuration()
    query = """MATCH (a)-[r]->(b)
               WHERE type(r) IN ['CO_REPORTED_WITH', 'SOURCE_REPORTS_ENTITY']
               RETURN a, r, b
               ORDER BY coalesce(r.observed_at, r.evidence_key, '') DESC
               LIMIT $limit"""
    edges: list[dict[str, object]] = []
    with driver.session(database=cfg["database"]) as session:
        for record in session.run(query, limit=limit):
            left, relationship, right = record["a"], record["r"], record["b"]

            def node_key(node) -> dict[str, object]:
                props = dict(node)
                if "Indicator" in node.labels:
                    return {
                        "kind": "indicator",
                        "indicator_type": props.get("indicator_type"),
                        "label": props.get("normalized_value"),
                    }
                return {
                    "kind": props.get("entity_type", "entity"),
                    "label": props.get("canonical_name") or props.get("display_name"),
                }

            edges.append({
                "source": node_key(left),
                "target": node_key(right),
                "relationship_type": relationship.type,
                "evidence_key": dict(relationship).get("evidence_key"),
            })
    return edges


def upsert_feed_records(feed_key: str, records: list[FeedRecord]) -> bool:
    """Write validated IOCs and source-record provenance in a single graph transaction.

    Returns False in explicit SQLite fallback mode. Raises on a configured but
    unavailable Neo4j service so ingestion never silently switches stores.
    """
    if not is_configured():
        return False
    driver = _get_driver()
    cfg = configuration()
    collected_at = datetime.now(timezone.utc).isoformat()
    prepared: list[dict[str, Any]] = []
    for record in records:
        payload_json = json.dumps(record.payload, ensure_ascii=False, sort_keys=True, default=str)
        if len(payload_json.encode("utf-8")) > 1_000_000:
            raise ValueError(f"Source record {record.source_record_id} exceeds the Neo4j 1 MiB evidence limit.")
        evidence_key = hashlib.sha256(f"{feed_key}\0{record.source_record_id}\0{payload_json}".encode("utf-8")).hexdigest()
        indicators: dict[tuple[str, str], dict[str, Any]] = {}
        for kind, normalized, confidence, tags in record.candidates:
            key = (kind, normalized)
            indicators[key] = {
                "indicator_id": _indicator_uid(kind, normalized),
                "indicator_type": kind,
                "normalized_value": normalized,
                "confidence": confidence,
                "tags": [str(tag)[:100] for tag in tags],
            }
        malware = [{
            "entity_key": _entity_uid("malware", name), "entity_type": "malware", "name": name[:160],
            "aliases": [{"alias_key": _alias_uid(_entity_uid("malware", name), alias), "alias_text": alias[:160]}
                        for alias in dict.fromkeys(record.malware_aliases)
                        if alias.strip() and alias.casefold().strip() != name.casefold().strip()],
        } for name in record.malware_names if name.strip()]
        actors = [{
            "entity_key": _entity_uid("threat_actor", name), "entity_type": "threat_actor", "name": name[:160],
            "aliases": [{"alias_key": _alias_uid(_entity_uid("threat_actor", name), alias), "alias_text": alias[:160]}
                        for alias in dict.fromkeys(record.actor_aliases)
                        if alias.strip() and alias.casefold().strip() != name.casefold().strip()],
        } for name in record.reported_actors if name.strip()]
        prepared.append({
            "source_key": feed_key,
            "evidence_key": evidence_key,
            "source_record_id": record.source_record_id,
            "source_url": record.source_url,
            "observed_at": record.observed_at,
            "collected_at": collected_at,
            "payload_json": payload_json,
            "indicators": list(indicators.values()),
            "entities": malware + actors,
            "indicator_ids": [item["indicator_id"] for item in indicators.values()],
        })

    def write_batch(tx, batch: list[dict[str, Any]]) -> None:
        for item in batch:
            tx.run(
                """MERGE (s:Source {source_key: $source_key})
                   ON CREATE SET s.display_name=$source_key, s.created_at=$collected_at
                   SET s.updated_at=$collected_at
                   MERGE (e:Evidence {evidence_key: $evidence_key})
                   SET e.source_record_id=$source_record_id, e.source_url=$source_url,
                       e.observed_at=$observed_at, e.collected_at=$collected_at,
                       e.payload_json=$payload_json
                   MERGE (e)-[:REPORTED_BY]->(s)""",
                **item,
            ).consume()
            if item["indicators"]:
                tx.run(
                    """MATCH (e:Evidence {evidence_key: $evidence_key})
                       UNWIND $indicators AS row
                       MERGE (i:Indicator {indicator_id: row.indicator_id})
                       ON CREATE SET i.created_at=$collected_at
                       SET i.indicator_type=row.indicator_type, i.normalized_value=row.normalized_value,
                           i.display_value=row.normalized_value, i.updated_at=$collected_at
                       MERGE (i)-[o:OBSERVED_IN {evidence_key: $evidence_key}]->(e)
                       SET o.confidence=row.confidence, o.tags=row.tags, o.observed_at=$observed_at
                       WITH collect(i) AS found
                       UNWIND range(0, size(found)-1) AS left_index
                       UNWIND range(left_index+1, size(found)-1) AS right_index
                       WITH found[left_index] AS left, found[right_index] AS right
                       MERGE (left)-[r:CO_REPORTED_WITH {evidence_key: $evidence_key}]->(right)
                       SET r.method='shared_source_record',
                           r.explanation='Both indicators occur in the same source record; co-reporting is not proof of an operational relationship.'""",
                    evidence_key=item["evidence_key"], collected_at=item["collected_at"], observed_at=item["observed_at"], indicators=item["indicators"],
                ).consume()
            if item["entities"] and item["indicators"]:
                tx.run(
                    """MATCH (i:Indicator)-[:OBSERVED_IN]->(:Evidence {evidence_key: $evidence_key})
                       UNWIND $entities AS row
                       MERGE (e:Entity {entity_key: row.entity_key})
                       ON CREATE SET e.created_at=$collected_at
                       SET e.entity_type=row.entity_type, e.canonical_name=toLower(row.name),
                           e.display_name=row.name, e.verification_status='source_reported', e.updated_at=$collected_at
                       MERGE (i)-[r:SOURCE_REPORTS_ENTITY {evidence_key: $evidence_key}]->(e)
                       SET r.source_reported=true,
                           r.explanation='This entity label was explicitly supplied by the source; it is not independently verified.'
                       WITH e, row
                       UNWIND row.aliases AS alias_row
                       MERGE (a:Alias {alias_key: alias_row.alias_key})
                       ON CREATE SET a.alias_text=alias_row.alias_text,
                                     a.entity_type=row.entity_type,
                                     a.verification_status='source_reported',
                                     a.created_at=$collected_at
                       SET a.verification_status=CASE WHEN a.verification_status='verified' THEN 'verified' ELSE 'source_reported' END,
                           a.updated_at=$collected_at
                       MERGE (a)-[ar:ALIAS_OF]->(e)
                       SET ar.source_reported=true,
                           ar.evidence_keys=CASE WHEN $evidence_key IN coalesce(ar.evidence_keys, [])
                               THEN coalesce(ar.evidence_keys, [])
                               ELSE coalesce(ar.evidence_keys, []) + $evidence_key END""",
                    evidence_key=item["evidence_key"], collected_at=item["collected_at"], entities=item["entities"],
                ).consume()

    with driver.session(database=cfg["database"]) as session:
        session.execute_write(write_batch, prepared)
    return True


def upsert_risk_assessments(assessments: list[dict[str, Any]]) -> bool:
    """Mirror deterministic SQLite risk assessments onto canonical graph indicators."""
    if not is_configured():
        return False
    if not assessments:
        return True
    rows = [{
        "indicator_id": _indicator_uid(str(item["indicator_type"]), str(item["normalized_value"])),
        "indicator_type": str(item["indicator_type"]),
        "normalized_value": str(item["normalized_value"]),
        "score": int(item["score"]),
        "breakdown_json": str(item["breakdown_json"]),
        "explanation": str(item["explanation"]),
        "scoring_version": str(item["scoring_version"]),
        "assessed_at": str(item["assessed_at"]),
        "evidence_refs_json": str(item["evidence_refs_json"]),
    } for item in assessments]
    query = """UNWIND $rows AS row
               MERGE (i:Indicator {indicator_id: row.indicator_id})
               ON CREATE SET i.created_at=row.assessed_at, i.display_value=row.normalized_value
               SET i.indicator_type=row.indicator_type,
                   i.normalized_value=row.normalized_value,
                   i.updated_at=row.assessed_at,
                   i.risk_score=row.score,
                   i.risk_breakdown_json=row.breakdown_json,
                   i.risk_explanation=row.explanation,
                   i.risk_scoring_version=row.scoring_version,
                   i.risk_assessed_at=row.assessed_at,
                   i.risk_evidence_refs_json=row.evidence_refs_json"""
    driver = _get_driver()
    cfg = configuration()
    with driver.session(database=cfg["database"]) as session:
        session.run(query, rows=rows).consume()
    return True


def verify_alias(
    entity_type: str,
    entity_name: str,
    alias: str,
    verification_source_url: str,
    review_note: str,
    verified_at: str,
) -> bool:
    """Mirror a manually verified alias without inferring other actor links."""
    if not is_configured():
        return False
    driver = _get_driver()
    cfg = configuration()
    entity_key = _entity_uid(entity_type, entity_name)
    alias_key = _alias_uid(entity_key, alias)
    query = """MERGE (e:Entity {entity_key: $entity_key})
               ON CREATE SET e.entity_type=$entity_type,
                             e.canonical_name=toLower($entity_name),
                             e.display_name=$entity_name,
                             e.verification_status='unverified',
                             e.created_at=$verified_at
               SET e.updated_at=$verified_at
               MERGE (a:Alias {alias_key: $alias_key})
               ON CREATE SET a.entity_type=$entity_type, a.created_at=$verified_at
               SET a.alias_text=$alias,
                   a.verification_status='verified',
                   a.verification_source_url=$verification_source_url,
                   a.verification_note=$review_note,
                   a.verified_at=$verified_at,
                   a.updated_at=$verified_at
               MERGE (a)-[r:ALIAS_OF]->(e)
               SET r.verification_status='verified',
                   r.verification_source_url=$verification_source_url,
                   r.explanation='An analyst verified this alias using the recorded HTTPS reference.'"""
    with driver.session(database=cfg["database"]) as session:
        session.run(
            query,
            entity_key=entity_key,
            entity_type=entity_type,
            entity_name=entity_name[:160],
            alias_key=alias_key,
            alias=alias[:160],
            verification_source_url=verification_source_url,
            review_note=review_note[:1000],
            verified_at=verified_at,
        ).consume()
    return True


def close() -> None:
    global _driver
    if _driver is not None:
        _driver.close()
        _driver = None
