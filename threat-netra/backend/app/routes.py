"""Read-only API endpoints backed by stored Threat Netra evidence."""

import json
import hashlib
import os
import sqlite3
from typing import Annotated
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .database import connection_scope, get_connection
from .feeds import FETCHERS, FeedUnavailable
from .ingestion import backfill_neo4j_page, record_feed_failure, record_feed_skip, store_feed_records
from . import neo4j_store
from .reporting import generate_evidence_report
from .risk import calculate_and_store_risk
from .nlp import analyze_text, model_status

router = APIRouter(prefix="/api/v1", tags=["intelligence"])
Connection = Annotated[sqlite3.Connection, Depends(get_connection)]


class TextAnalysisRequest(BaseModel):
    text: str = Field(min_length=1, max_length=12000)


@router.get("/models/status")
def get_model_status() -> dict[str, object]:
    return {"hugging_face_ner": model_status()}


@router.get("/database/health")
def get_database_health(connection: Connection) -> dict[str, object]:
    sqlite_ok = connection.execute("SELECT 1").fetchone()[0] == 1
    graph = neo4j_store.status()
    return {
        "status": "ok" if sqlite_ok else "error",
        "relational_cache": {"configured": True, "connected": sqlite_ok, "engine": "sqlite"},
        "graph": graph,
    }


@router.post("/database/graph/backfill")
def backfill_graph(
    limit: Annotated[int, Query(ge=1, le=250)] = 250,
    after_id: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, object]:
    """Mirror one bounded, repeatable page of existing SQLite evidence into Neo4j."""
    graph = neo4j_store.status()
    if not graph["configured"]:
        raise HTTPException(status_code=409, detail="Configure NEO4J_URI, NEO4J_USERNAME, and NEO4J_PASSWORD before backfilling.")
    if not graph["connected"]:
        raise HTTPException(status_code=503, detail="Neo4j is configured but unavailable; no backfill was attempted.")
    try:
        result = backfill_neo4j_page(limit=limit, after_id=after_id)
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Graph backfill failed; verify Neo4j schema and connectivity, then retry this page.") from exc
    return {"status": "complete", "limit": limit, **result}


@router.post("/nlp/analyze")
def analyze_intelligence_text(request: TextAnalysisRequest) -> dict[str, object]:
    return analyze_text(request.text)


@router.get("/summary")
def get_summary(connection: Connection) -> dict[str, object]:
    """Return dashboard metrics computed only from persisted source evidence."""
    indicators = connection.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
    enabled_feeds = connection.execute(
        "SELECT COUNT(*) FROM feeds WHERE enabled = 1"
    ).fetchone()[0]
    reports = connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
    high_risk = connection.execute(
        """
        SELECT COUNT(*) FROM risk_assessments current
        WHERE current.score >= 80
          AND current.id = (
              SELECT MAX(latest.id) FROM risk_assessments latest
              WHERE latest.indicator_id = current.indicator_id
          )
        """
    ).fetchone()[0]
    critical = connection.execute(
        """SELECT COUNT(*) FROM risk_assessments current
           WHERE current.score >= 90 AND current.id=(SELECT MAX(latest.id) FROM risk_assessments latest
           WHERE latest.indicator_id=current.indicator_id)"""
    ).fetchone()[0]
    relationships = connection.execute("SELECT COUNT(*) FROM relationships").fetchone()[0]
    candidate_clusters = connection.execute("SELECT COUNT(*) FROM clusters WHERE status='candidate'").fetchone()[0]
    type_distribution = {
        row["indicator_type"]: row["total"]
        for row in connection.execute("SELECT indicator_type, COUNT(*) AS total FROM indicators GROUP BY indicator_type")
    }
    risk_distribution = connection.execute(
        """SELECT CASE WHEN score >= 90 THEN 'critical' WHEN score >= 80 THEN 'high'
                       WHEN score >= 50 THEN 'elevated' WHEN score >= 25 THEN 'moderate' ELSE 'low' END AS band, COUNT(*) AS total
           FROM risk_assessments current
           WHERE current.id=(SELECT MAX(latest.id) FROM risk_assessments latest WHERE latest.indicator_id=current.indicator_id)
           GROUP BY band"""
    ).fetchall()
    feeds = connection.execute(
        """SELECT f.feed_key, f.display_name,
                  run.status AS latest_status, run.started_at AS last_attempt_at,
                  run.completed_at AS last_completed_at, run.records_seen,
                  run.records_added, run.error_summary
           FROM feeds f LEFT JOIN feed_runs run ON run.id=(
               SELECT latest.id FROM feed_runs latest WHERE latest.feed_id=f.id
               ORDER BY latest.id DESC LIMIT 1)
           ORDER BY f.display_name"""
    ).fetchall()
    return {
        "indicator_count": indicators,
        "enabled_feed_count": enabled_feeds,
        "high_risk_indicator_count": high_risk,
        "critical_indicator_count": critical,
        "relationship_count": relationships,
        "candidate_cluster_count": candidate_clusters,
        "report_count": reports,
        "indicator_types": type_distribution,
        "risk_distribution": {row["band"]: row["total"] for row in risk_distribution},
        "feeds": [dict(row) for row in feeds],
        "classification_note": "No malicious/benign labels are inferred unless an upstream source explicitly provides them.",
    }


@router.get("/feeds")
def list_feeds(connection: Connection) -> dict[str, list[dict[str, object]]]:
    rows = connection.execute(
        """
        SELECT f.id, f.feed_key, f.display_name, f.base_url, f.enabled,
               run.status AS latest_run_status, run.started_at AS latest_run_started_at,
               run.completed_at AS latest_run_completed_at,
               run.records_seen AS latest_run_records_seen,
               run.records_added AS latest_run_records_added,
               run.error_summary AS latest_run_message
        FROM feeds f
        LEFT JOIN feed_runs run ON run.id = (
            SELECT latest.id FROM feed_runs latest
            WHERE latest.feed_id = f.id
            ORDER BY latest.started_at DESC, latest.id DESC LIMIT 1
        )
        ORDER BY f.display_name COLLATE NOCASE
        """
    ).fetchall()
    return {"items": [dict(row) for row in rows]}


@router.get("/feed-runs")
def list_feed_runs(
    connection: Connection,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict[str, list[dict[str, object]]]:
    rows = connection.execute(
        """SELECT r.id, f.feed_key, f.display_name, r.started_at, r.completed_at, r.status,
                  r.records_seen, r.records_added, r.error_summary
           FROM feed_runs r JOIN feeds f ON f.id=r.feed_id
           ORDER BY r.id DESC LIMIT ?""", (limit,)
    ).fetchall()
    return {"items": [dict(row) for row in rows]}


@router.post("/feeds/{feed_key}/sync")
def sync_feed(feed_key: str) -> dict[str, object]:
    """Fetch one configured feed on demand and store source-linked observations."""
    fetcher = FETCHERS.get(feed_key)
    if not fetcher:
        raise HTTPException(status_code=404, detail="Unknown feed key")
    try:
        records = fetcher()
        result = store_feed_records(feed_key, records)
        return {"feed_key": feed_key, "status": "succeeded", **result}
    except FeedUnavailable as exc:
        message = str(exc)
        if "not configured" in message:
            record_feed_skip(feed_key, message)
            return {"feed_key": feed_key, "status": "skipped", "message": message}
        record_feed_failure(feed_key, message)
        raise HTTPException(status_code=502, detail=message) from exc
    except Exception as exc:
        record_feed_failure(feed_key, str(exc))
        raise HTTPException(status_code=500, detail="Feed ingestion failed; see the feed run history.") from exc


class ReportRequest(BaseModel):
    title: str | None = Field(default=None, max_length=160)
    indicator_ids: list[int] = Field(default_factory=list, max_length=30)
    cluster_id: int | None = Field(default=None, ge=1)


class AliasReviewRequest(BaseModel):
    verification_source_url: str = Field(min_length=8, max_length=2000)
    review_note: str = Field(min_length=10, max_length=1000)


class ClusterReviewRequest(BaseModel):
    status: str = Field(pattern="^(candidate|reviewed|rejected)$")
    review_note: str = Field(min_length=5, max_length=1000)


@router.get("/settings/status")
def settings_status() -> dict[str, object]:
    """Reveal which integrations are configured without ever returning secrets."""
    return {
        "credentials": {
            "urlhaus": bool(os.getenv("URLHAUS_AUTH_KEY", "").strip()),
            "threatfox": bool(os.getenv("THREATFOX_AUTH_KEY", "").strip()),
            "otx": bool(os.getenv("OTX_API_KEY", "").strip()),
            "gemini": bool(os.getenv("GEMINI_API_KEY", "").strip()),
        },
        "graph_database": neo4j_store.status(),
        "configured_feeds": ["cisa-kev", "urlhaus", "threatfox", "otx"],
        "secrets_returned": False,
    }


@router.get("/entities/aliases")
def list_entity_aliases(
    connection: Connection,
    status: Annotated[str | None, Query(pattern="^(unverified|source_reported|verified)$")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> dict[str, list[dict[str, object]]]:
    sql = """SELECT a.id, a.alias, a.verification_status, a.source_url, a.verification_source_url,
                    a.verification_note, a.verified_at, e.entity_type, e.display_name AS entity_name,
                    rr.source_url AS evidence_source_url
             FROM entity_aliases a JOIN entities e ON e.id=a.entity_id
             LEFT JOIN raw_records rr ON rr.id=a.evidence_raw_record_id"""
    params: list[object] = []
    if status:
        sql += " WHERE a.verification_status=?"
        params.append(status)
    sql += " ORDER BY a.id DESC LIMIT ?"
    params.append(limit)
    return {"items": [dict(row) for row in connection.execute(sql, params).fetchall()]}


@router.post("/entities/aliases/{alias_id:int}/verify")
def verify_entity_alias(alias_id: int, request: AliasReviewRequest) -> dict[str, object]:
    """Record an analyst's manual alias verification and its HTTPS reference."""
    parsed = urlparse(request.verification_source_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise HTTPException(status_code=422, detail="A valid HTTPS verification source URL is required")
    with connection_scope() as connection:
        row = connection.execute(
            "SELECT a.id, a.alias, e.entity_type, e.canonical_name, e.display_name FROM entity_aliases a JOIN entities e ON e.id=a.entity_id WHERE a.id=?",
            (alias_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alias not found")

    verified_at = datetime.now(timezone.utc).isoformat()
    graph_status = neo4j_store.status()
    if graph_status["configured"]:
        if not graph_status["connected"]:
            raise HTTPException(status_code=503, detail="Neo4j is configured but unavailable; alias verification was not saved.")
        try:
            neo4j_store.verify_alias(
                row["entity_type"], row["display_name"], row["alias"],
                request.verification_source_url, request.review_note.strip(), verified_at,
            )
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Neo4j could not record the verified alias; no local verification was saved.") from exc

    with connection_scope() as connection:
        connection.execute(
            "UPDATE entity_aliases SET verification_status='verified', verification_source_url=?, verification_note=?, verified_at=? WHERE id=?",
            (request.verification_source_url, request.review_note.strip(), verified_at, alias_id),
        )
    return {"id": alias_id, "alias": row["alias"], "entity_name": row["display_name"], "verification_status": "verified", "verification_source_url": request.verification_source_url, "review_note": request.review_note, "verified_at": verified_at}


@router.get("/reports")
def list_reports(
    connection: Connection,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> dict[str, list[dict[str, object]]]:
    rows = connection.execute(
        """SELECT id, title, status, model_name, prompt_version, error_summary, created_at
           FROM reports ORDER BY id DESC LIMIT ?""", (limit,)
    ).fetchall()
    return {"items": [dict(row) for row in rows]}


@router.get("/reports/{report_id:int}")
def get_report(report_id: int, connection: Connection) -> dict[str, object]:
    row = connection.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Report not found")
    result = dict(row)
    result["evidence_refs"] = json.loads(result.pop("evidence_refs_json"))
    return result


@router.post("/reports/generate")
def create_report(request: ReportRequest) -> dict[str, object]:
    return generate_evidence_report(request.indicator_ids, request.cluster_id, request.title)


@router.get("/indicators/{indicator_id}")
def get_indicator(indicator_id: int, connection: Connection) -> dict[str, object]:
    row = connection.execute(
        """SELECT i.*, r.score AS risk_score, r.breakdown_json AS risk_breakdown,
                  r.explanation AS risk_explanation, r.evidence_refs_json AS risk_evidence_refs_json,
                  r.scoring_version
           FROM indicators i
           LEFT JOIN risk_assessments r ON r.id=(SELECT latest.id FROM risk_assessments latest
               WHERE latest.indicator_id=i.id ORDER BY latest.assessed_at DESC, latest.id DESC LIMIT 1)
           WHERE i.id=?""", (indicator_id,)
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Indicator not found")
    item = dict(row)
    breakdown = item.pop("risk_breakdown")
    item["risk_breakdown"] = json.loads(breakdown) if breakdown else None
    risk_refs = item.pop("risk_evidence_refs_json", None)
    item["risk_evidence_refs"] = json.loads(risk_refs) if risk_refs else []
    observations = connection.execute(
        """SELECT o.id, f.feed_key, f.display_name, o.source_url, o.source_first_seen_at,
                  o.source_last_seen_at, o.confidence, o.tags_json, o.observed_at,
                  rr.source_record_id, rr.payload_json
           FROM observations o JOIN feeds f ON f.id=o.feed_id
           LEFT JOIN raw_records rr ON rr.id=o.raw_record_id
           WHERE o.indicator_id=? ORDER BY o.observed_at DESC, o.id DESC""", (indicator_id,)
    ).fetchall()
    item["observations"] = [
        {**dict(obs), "tags": json.loads(obs["tags_json"]),
         "source_evidence": (json.loads(obs["payload_json"]) if len(obs["payload_json"] or "") <= 20000
                             else {"truncated": True, "preview": obs["payload_json"][:20000]}) if obs["payload_json"] else None}
        for obs in observations
    ]
    item.pop("risk_breakdown_json", None)
    return item


@router.post("/indicators/{indicator_id}/assess-risk")
def assess_indicator_risk(indicator_id: int) -> dict[str, object]:
    """Store an explainable heuristic score; missing evidence contributes zero."""
    with connection_scope() as connection:
        indicator = connection.execute("SELECT id, indicator_type, normalized_value FROM indicators WHERE id=?", (indicator_id,)).fetchone()
        if not indicator:
            raise HTTPException(status_code=404, detail="Indicator not found")
        assessment = calculate_and_store_risk(connection, indicator_id)
        try:
            neo4j_store.upsert_risk_assessments([{
                "indicator_type": indicator["indicator_type"],
                "normalized_value": indicator["normalized_value"],
                "score": assessment["score"],
                "breakdown_json": json.dumps(assessment["breakdown"], ensure_ascii=False),
                "explanation": assessment["explanation"],
                "scoring_version": assessment["scoring_version"],
                "assessed_at": assessment["assessed_at"],
                "evidence_refs_json": json.dumps(assessment["evidence_refs"], ensure_ascii=False),
            }])
        except Exception as exc:
            if neo4j_store.is_configured():
                raise HTTPException(status_code=503, detail="The risk assessment was not synchronized to the configured Neo4j graph.") from exc
        return assessment


@router.get("/graph")
def get_graph(
    connection: Connection,
    indicator_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 500,
) -> dict[str, object]:
    """Return only stored evidence-backed relationships and their endpoint nodes."""
    graph_status = neo4j_store.status()
    if graph_status["configured"]:
        if not graph_status["connected"]:
            raise HTTPException(status_code=503, detail="Neo4j is configured but unavailable; graph query was not redirected to another store.")
        indicator_uid = None
        if indicator_id is not None:
            indicator = connection.execute("SELECT indicator_type, normalized_value FROM indicators WHERE id=?", (indicator_id,)).fetchone()
            if not indicator:
                raise HTTPException(status_code=404, detail="Indicator not found")
            indicator_uid = neo4j_store.indicator_uid(indicator["indicator_type"], indicator["normalized_value"])
        result = neo4j_store.read_graph(limit, indicator_uid)
        if result is not None:
            for node in result["nodes"]:
                if node.get("kind") != "indicator":
                    continue
                local = connection.execute(
                    "SELECT id FROM indicators WHERE indicator_type=? AND normalized_value=?",
                    (node.get("indicator_type"), node.get("label")),
                ).fetchone()
                if local:
                    node["database_id"] = int(local["id"])
            return result
    query = """SELECT r.*, fi.indicator_type AS from_type, fi.normalized_value AS from_value,
                      ti.indicator_type AS to_type, ti.normalized_value AS to_value,
                      fir.score AS from_risk_score, fir.breakdown_json AS from_risk_breakdown,
                      fir.explanation AS from_risk_explanation,
                      tir.score AS to_risk_score, tir.breakdown_json AS to_risk_breakdown,
                      tir.explanation AS to_risk_explanation,
                      fe.entity_type AS from_entity_type, fe.display_name AS from_entity_name,
                      te.entity_type AS to_entity_type, te.display_name AS to_entity_name
               FROM relationships r
               LEFT JOIN indicators fi ON fi.id=r.from_indicator_id
               LEFT JOIN indicators ti ON ti.id=r.to_indicator_id
               LEFT JOIN risk_assessments fir ON fir.id=(SELECT latest.id FROM risk_assessments latest
                   WHERE latest.indicator_id=fi.id ORDER BY latest.assessed_at DESC, latest.id DESC LIMIT 1)
               LEFT JOIN risk_assessments tir ON tir.id=(SELECT latest.id FROM risk_assessments latest
                   WHERE latest.indicator_id=ti.id ORDER BY latest.assessed_at DESC, latest.id DESC LIMIT 1)
               LEFT JOIN entities fe ON fe.id=r.from_entity_id
               LEFT JOIN entities te ON te.id=r.to_entity_id"""
    params: list[object] = []
    if indicator_id is not None:
        query += " WHERE r.from_indicator_id=? OR r.to_indicator_id=?"
        params.extend([indicator_id, indicator_id])
    query += " ORDER BY r.id DESC LIMIT ?"
    params.append(limit)
    edges = connection.execute(query, params).fetchall()
    nodes: dict[str, dict[str, object]] = {}
    result_edges = []
    for edge in edges:
        row = dict(edge)
        endpoints = []
        for side in ("from", "to"):
            if row[f"{side}_indicator_id"] is not None:
                node_id = f"indicator:{row[f'{side}_indicator_id']}"
                breakdown_text = row[f"{side}_risk_breakdown"]
                try:
                    breakdown = json.loads(breakdown_text) if breakdown_text else None
                except (TypeError, json.JSONDecodeError):
                    breakdown = None
                node = {
                    "id": node_id, "kind": "indicator", "indicator_type": row[f"{side}_type"],
                    "label": row[f"{side}_value"], "risk_score": row[f"{side}_risk_score"],
                    "risk_explanation": row[f"{side}_risk_explanation"], "risk_breakdown": breakdown,
                }
            else:
                node_id = f"entity:{row[f'{side}_entity_id']}"
                node = {"id": node_id, "kind": row[f"{side}_entity_type"], "label": row[f"{side}_entity_name"]}
            nodes[node_id] = node
            endpoints.append(node_id)
        result_edges.append({"id": row["id"], "source": endpoints[0], "target": endpoints[1], "relationship_type": row["relationship_type"], "confidence": row["confidence"], "method": row["method"], "explanation": row["explanation"], "evidence": json.loads(row["evidence_refs_json"])})
    return {"nodes": list(nodes.values()), "edges": result_edges, "source": "stored relationships only"}


@router.get("/clusters")
def list_clusters(
    connection: Connection,
    status: Annotated[str | None, Query(pattern="^(candidate|reviewed|rejected)$")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> dict[str, list[dict[str, object]]]:
    sql = "SELECT id, name, signature, status, rationale, algorithm, algorithm_version, created_at, updated_at FROM clusters"
    params: list[object] = []
    if status:
        sql += " WHERE status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    clusters = connection.execute(sql, params).fetchall()
    items = []
    for cluster in clusters:
        item = dict(cluster)
        members = connection.execute(
            """SELECT cm.indicator_id, cm.entity_id, cm.rationale,
                      i.indicator_type, i.normalized_value, e.entity_type, e.display_name
               FROM cluster_members cm
               LEFT JOIN indicators i ON i.id=cm.indicator_id
               LEFT JOIN entities e ON e.id=cm.entity_id
               WHERE cm.cluster_id=? ORDER BY cm.id""", (cluster["id"],)
        ).fetchall()
        item["members"] = [dict(member) for member in members]
        items.append(item)
    return {"items": items}


@router.post("/clusters/recompute")
def recompute_clusters(connection: Connection) -> dict[str, object]:
    """Persist candidate components from the configured graph store's evidence edges."""
    try:
        import networkx as nx
    except ImportError as exc:
        raise HTTPException(status_code=503, detail="Install NetworkX with the backend requirements before computing clusters") from exc

    graph_status = neo4j_store.status()
    graph_source = "sqlite"
    edge_records: list[tuple[str, str, object]] = []
    if graph_status["configured"]:
        if not graph_status["connected"]:
            raise HTTPException(status_code=503, detail="Neo4j is configured but unavailable; cluster computation was not redirected to another store.")
        try:
            neo_edges = neo4j_store.cluster_edges()
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Neo4j cluster graph could not be read; check graph availability and schema.") from exc
        graph_source = "neo4j"
        for edge in neo_edges:
            endpoints: list[str] = []
            for node in (edge["source"], edge["target"]):
                kind = str(node.get("kind") or "")
                label = str(node.get("label") or "")
                if kind == "indicator":
                    row = connection.execute(
                        "SELECT id FROM indicators WHERE indicator_type=? AND normalized_value=?",
                        (node.get("indicator_type"), label),
                    ).fetchone()
                    prefix = "indicator"
                else:
                    row = connection.execute(
                        "SELECT id FROM entities WHERE entity_type=? AND canonical_name=?",
                        (kind, label.casefold()),
                    ).fetchone()
                    prefix = "entity"
                # A graph node missing from the local cache must not get an
                # invented local ID, so omit its edge from persisted cluster data.
                if not row:
                    endpoints = []
                    break
                endpoints.append(f"{prefix}:{int(row['id'])}")
            if len(endpoints) == 2:
                edge_records.append((endpoints[0], endpoints[1], edge.get("evidence_key") or "evidence"))
    else:
        relationships = connection.execute("SELECT * FROM relationships ORDER BY id").fetchall()
        for row in relationships:
            source = f"indicator:{row['from_indicator_id']}" if row["from_indicator_id"] is not None else f"entity:{row['from_entity_id']}"
            target = f"indicator:{row['to_indicator_id']}" if row["to_indicator_id"] is not None else f"entity:{row['to_entity_id']}"
            edge_records.append((source, target, row["id"]))

    graph = nx.Graph()
    for source, target, evidence_ref in edge_records:
        graph.add_edge(source, target, evidence_ref=evidence_ref)
    created = []
    for component in nx.connected_components(graph):
        if len(component) < 2:
            continue
        signature = hashlib.sha256("|".join(sorted(component)).encode()).hexdigest()
        component_graph = graph.subgraph(component)
        evidence_refs = sorted({str(data["evidence_ref"]) for _, _, data in component_graph.edges(data=True)})
        rationale = (f"Evidence-connected candidate with {len(component)} nodes and source evidence references {evidence_refs}. "
                     "Every edge comes from a persisted source observation or explicit source field; co-reporting does not prove operational linkage.")
        now = datetime.now(timezone.utc).isoformat()
        with connection_scope() as write_connection:
            write_connection.execute(
                """INSERT INTO clusters (signature, name, status, rationale, algorithm, algorithm_version, created_at, updated_at)
                   VALUES (?, ?, 'candidate', ?, 'evidence-connected-components', '1', ?, ?)
                   ON CONFLICT(signature) DO UPDATE SET rationale=excluded.rationale, updated_at=excluded.updated_at""",
                (signature, f"Evidence candidate {signature[:8]}", rationale, now, now),
            )
            cluster_id = int(write_connection.execute("SELECT id FROM clusters WHERE signature=?", (signature,)).fetchone()[0])
            for node in component:
                kind, raw_id = node.split(":", 1)
                column = "indicator_id" if kind == "indicator" else "entity_id"
                existing = write_connection.execute(
                    f"SELECT id FROM cluster_members WHERE cluster_id=? AND {column}=?", (cluster_id, int(raw_id))
                ).fetchone()
                if not existing:
                    write_connection.execute(
                        f"INSERT INTO cluster_members (cluster_id, {column}, rationale) VALUES (?, ?, ?)",
                        (cluster_id, int(raw_id), "Member of a stored evidence-connected component; analyst review required."),
                    )
        created.append({"id": cluster_id, "signature": signature, "nodes": len(component), "evidence_refs": evidence_refs})
    return {"status": "complete", "candidate_clusters": created, "edges_considered": len(edge_records), "graph_source": graph_source}


@router.post("/clusters/{cluster_id:int}/review")
def review_cluster(cluster_id: int, request: ClusterReviewRequest) -> dict[str, object]:
    """Record an analyst review decision without changing source evidence."""
    now = datetime.now(timezone.utc).isoformat()
    rationale_note = f"Analyst review ({request.status}) at {now}: {request.review_note.strip()}"
    with connection_scope() as connection:
        row = connection.execute("SELECT id, rationale FROM clusters WHERE id=?", (cluster_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Cluster not found")
        rationale = f"{row['rationale']}\n{rationale_note}"[:4000]
        connection.execute("UPDATE clusters SET status=?, rationale=?, updated_at=? WHERE id=?", (request.status, rationale, now, cluster_id))
    return {"id": cluster_id, "status": request.status, "review_note": request.review_note.strip(), "updated_at": now}


@router.get("/indicators")
def list_indicators(
    connection: Connection,
    q: Annotated[str | None, Query(max_length=250)] = None,
    indicator_type: Annotated[str | None, Query(alias="type", max_length=40)] = None,
    min_risk: Annotated[int | None, Query(ge=0, le=100)] = None,
    max_risk: Annotated[int | None, Query(ge=0, le=100)] = None,
    source: Annotated[str | None, Query(max_length=120)] = None,
    min_confidence: Annotated[float | None, Query(ge=0, le=1)] = None,
    seen_after: datetime | None = None,
    seen_before: datetime | None = None,
    sort: Annotated[str, Query(pattern="^(risk|first_seen|last_seen|value)$")] = "risk",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, object]:
    """Search stored indicators with the latest recorded risk score."""
    filters: list[str] = []
    parameters: list[object] = []
    if q:
        filters.append("(i.normalized_value LIKE ? OR i.display_value LIKE ?)")
        term = f"%{q}%"
        parameters.extend([term, term])
    if indicator_type:
        filters.append("i.indicator_type = ?")
        parameters.append(indicator_type.lower())
    if min_risk is not None:
        filters.append("r.score >= ?")
        parameters.append(min_risk)
    if max_risk is not None:
        filters.append("r.score <= ?")
        parameters.append(max_risk)
    if source:
        filters.append("EXISTS (SELECT 1 FROM observations so JOIN feeds sf ON sf.id=so.feed_id WHERE so.indicator_id=i.id AND (sf.feed_key=? OR sf.display_name LIKE ?))")
        parameters.extend([source, f"%{source}%"])
    if min_confidence is not None:
        filters.append("EXISTS (SELECT 1 FROM observations co WHERE co.indicator_id=i.id AND co.confidence >= ?)")
        parameters.append(min_confidence)
    if seen_after is not None:
        filters.append("i.last_seen_at >= ?")
        parameters.append((seen_after.replace(tzinfo=timezone.utc) if seen_after.tzinfo is None else seen_after.astimezone(timezone.utc)).isoformat())
    if seen_before is not None:
        filters.append("i.last_seen_at <= ?")
        parameters.append((seen_before.replace(tzinfo=timezone.utc) if seen_before.tzinfo is None else seen_before.astimezone(timezone.utc)).isoformat())

    where_sql = f"WHERE {' AND '.join(filters)}" if filters else ""
    latest_risk = """
        LEFT JOIN risk_assessments r ON r.id = (
            SELECT latest.id FROM risk_assessments latest
            WHERE latest.indicator_id = i.id
            ORDER BY latest.assessed_at DESC, latest.id DESC LIMIT 1
        )
    """
    total = connection.execute(
        f"SELECT COUNT(*) FROM indicators i {latest_risk} {where_sql}", parameters
    ).fetchone()[0]
    order_by = {
        "risk": "COALESCE(r.score, -1) DESC, i.last_seen_at DESC, i.id DESC",
        "first_seen": "i.first_seen_at ASC, i.id DESC",
        "last_seen": "i.last_seen_at DESC, i.id DESC",
        "value": "i.normalized_value COLLATE NOCASE ASC, i.id DESC",
    }[sort]
    rows = connection.execute(
        f"""
        SELECT i.id, i.indicator_type, i.normalized_value, i.display_value,
               i.first_seen_at, i.last_seen_at, i.created_at, i.updated_at,
               r.score AS risk_score, r.breakdown_json AS risk_breakdown,
               r.explanation AS risk_explanation, r.scoring_version,
               (SELECT COUNT(*) FROM observations o WHERE o.indicator_id = i.id) AS observation_count,
               (SELECT GROUP_CONCAT(DISTINCT f.display_name) FROM observations o
                   JOIN feeds f ON f.id=o.feed_id WHERE o.indicator_id=i.id) AS source_names,
               (SELECT MAX(o.confidence) FROM observations o WHERE o.indicator_id=i.id) AS max_confidence
        FROM indicators i
        {latest_risk}
        {where_sql}
        ORDER BY {order_by}
        LIMIT ? OFFSET ?
        """,
        [*parameters, limit, offset],
    ).fetchall()

    items = []
    for row in rows:
        item = dict(row)
        breakdown = item.pop("risk_breakdown")
        item["risk_breakdown"] = json.loads(breakdown) if breakdown else None
        items.append(item)
    return {
        "items": items,
        "pagination": {"limit": limit, "offset": offset, "total": total},
    }

