"""SQLite connection and initial schema for Threat Netra."""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = PROJECT_DIR / "backend" / "data" / "threat_netra.db"
DB_PATH = Path(os.getenv("THREAT_NETRA_DB_PATH", str(DEFAULT_DB_PATH))).expanduser()

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY,
    feed_key TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    base_url TEXT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feed_runs (
    id INTEGER PRIMARY KEY,
    feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE RESTRICT,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'partial', 'failed', 'skipped')),
    records_seen INTEGER NOT NULL DEFAULT 0 CHECK (records_seen >= 0),
    records_added INTEGER NOT NULL DEFAULT 0 CHECK (records_added >= 0),
    error_summary TEXT
);
CREATE INDEX IF NOT EXISTS idx_feed_runs_feed_started ON feed_runs(feed_id, started_at DESC);

CREATE TABLE IF NOT EXISTS raw_records (
    id INTEGER PRIMARY KEY,
    feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE RESTRICT,
    source_record_id TEXT NOT NULL,
    source_url TEXT,
    retrieved_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_sha256 TEXT,
    UNIQUE(feed_id, source_record_id, payload_sha256)
);
CREATE INDEX IF NOT EXISTS idx_raw_records_retrieved ON raw_records(retrieved_at DESC);

CREATE TABLE IF NOT EXISTS indicators (
    id INTEGER PRIMARY KEY,
    indicator_type TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    display_value TEXT NOT NULL,
    first_seen_at TEXT,
    last_seen_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(indicator_type, normalized_value)
);
CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(normalized_value);
CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(indicator_type);
CREATE INDEX IF NOT EXISTS idx_indicators_first_seen ON indicators(first_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_indicators_last_seen ON indicators(last_seen_at DESC);

CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY,
    indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE RESTRICT,
    raw_record_id INTEGER REFERENCES raw_records(id) ON DELETE SET NULL,
    source_url TEXT,
    source_first_seen_at TEXT,
    source_last_seen_at TEXT,
    confidence REAL CHECK (confidence IS NULL OR (confidence >= 0 AND confidence <= 1)),
    tags_json TEXT NOT NULL DEFAULT '[]',
    observed_at TEXT NOT NULL,
    UNIQUE(indicator_id, feed_id, raw_record_id)
);
CREATE INDEX IF NOT EXISTS idx_observations_indicator ON observations(indicator_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_observations_feed ON observations(feed_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY,
    entity_type TEXT NOT NULL,
    canonical_name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (verification_status IN ('unverified', 'source_reported', 'verified')),
    description TEXT,
    source_url TEXT,
    evidence_raw_record_id INTEGER REFERENCES raw_records(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(entity_type, canonical_name)
);

CREATE TABLE IF NOT EXISTS entity_aliases (
    id INTEGER PRIMARY KEY,
    entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    alias TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'source_reported'
        CHECK (verification_status IN ('unverified', 'source_reported', 'verified')),
    source_url TEXT,
    evidence_raw_record_id INTEGER REFERENCES raw_records(id) ON DELETE SET NULL,
    verification_source_url TEXT,
    verification_note TEXT,
    verified_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(entity_id, alias, evidence_raw_record_id)
);

CREATE TABLE IF NOT EXISTS relationships (
    id INTEGER PRIMARY KEY,
    relationship_type TEXT NOT NULL,
    from_indicator_id INTEGER REFERENCES indicators(id) ON DELETE CASCADE,
    to_indicator_id INTEGER REFERENCES indicators(id) ON DELETE CASCADE,
    from_entity_id INTEGER REFERENCES entities(id) ON DELETE CASCADE,
    to_entity_id INTEGER REFERENCES entities(id) ON DELETE CASCADE,
    confidence REAL CHECK (confidence IS NULL OR (confidence >= 0 AND confidence <= 1)),
    method TEXT NOT NULL,
    method_version TEXT NOT NULL,
    explanation TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    CHECK ((from_indicator_id IS NOT NULL) != (from_entity_id IS NOT NULL)),
    CHECK ((to_indicator_id IS NOT NULL) != (to_entity_id IS NOT NULL)),
    CHECK (from_indicator_id IS NOT to_indicator_id OR from_indicator_id IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_relationships_from_indicator ON relationships(from_indicator_id);
CREATE INDEX IF NOT EXISTS idx_relationships_to_indicator ON relationships(to_indicator_id);
CREATE INDEX IF NOT EXISTS idx_relationships_from_entity ON relationships(from_entity_id);
CREATE INDEX IF NOT EXISTS idx_relationships_to_entity ON relationships(to_entity_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_relationship_evidence_unique ON relationships(
    relationship_type,
    COALESCE(from_indicator_id, 0), COALESCE(to_indicator_id, 0),
    COALESCE(from_entity_id, 0), COALESCE(to_entity_id, 0),
    evidence_refs_json
);

CREATE TABLE IF NOT EXISTS clusters (
    id INTEGER PRIMARY KEY,
    signature TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'candidate'
        CHECK (status IN ('candidate', 'reviewed', 'rejected')),
    rationale TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    algorithm_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cluster_members (
    id INTEGER PRIMARY KEY,
    cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    indicator_id INTEGER REFERENCES indicators(id) ON DELETE CASCADE,
    entity_id INTEGER REFERENCES entities(id) ON DELETE CASCADE,
    rationale TEXT NOT NULL,
    CHECK ((indicator_id IS NOT NULL) != (entity_id IS NOT NULL)),
    UNIQUE(cluster_id, indicator_id, entity_id)
);

CREATE TABLE IF NOT EXISTS risk_assessments (
    id INTEGER PRIMARY KEY,
    indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
    breakdown_json TEXT NOT NULL,
    explanation TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    scoring_version TEXT NOT NULL,
    assessed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_risk_indicator_assessed ON risk_assessments(indicator_id, assessed_at DESC);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'complete', 'failed')),
    model_name TEXT,
    prompt_version TEXT,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    error_summary TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(expires_at);

CREATE TABLE IF NOT EXISTS auth_login_attempts (
    id INTEGER PRIMARY KEY,
    client_key TEXT NOT NULL,
    attempted_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_login_attempts_client_time
    ON auth_login_attempts(client_key, attempted_at);
"""

FEEDS = (
    ("cisa-kev", "CISA Known Exploited Vulnerabilities", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
    ("urlhaus", "URLhaus", "https://urlhaus-api.abuse.ch/v1/urls/recent/"),
    ("threatfox", "ThreatFox", "https://threatfox-api.abuse.ch/api/v1/"),
    ("otx", "AlienVault OTX", "https://otx.alienvault.com/api/v1/pulses/subscribed"),
)


def connect() -> sqlite3.Connection:
    """Open a configured database connection for one request."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Allow FastAPI threadpool workers to create, use, and close a per-request connection across threads.
    connection = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def connection_scope():
    """Commit or roll back a short operation and always close its connection."""
    connection = connect()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database() -> None:
    """Create missing schema objects; safe to run whenever the API starts."""
    with connection_scope() as connection:
        connection.executescript(SCHEMA)
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc).isoformat()
        connection.executemany(
            """INSERT INTO feeds (feed_key, display_name, base_url, enabled, created_at, updated_at)
               VALUES (?, ?, ?, 1, ?, ?)
               ON CONFLICT(feed_key) DO UPDATE SET display_name=excluded.display_name,
                   base_url=excluded.base_url, updated_at=excluded.updated_at""",
            [(key, name, url, now, now) for key, name, url in FEEDS],
        )
        # ISO timestamps with different offsets cannot be compared correctly as
        # plain SQLite text. Normalize historical source times once to UTC.
        if int(connection.execute("PRAGMA user_version").fetchone()[0]) < 1:
            timestamp_columns = (
                ("indicators", "first_seen_at"),
                ("indicators", "last_seen_at"),
                ("observations", "source_first_seen_at"),
                ("observations", "source_last_seen_at"),
            )
            for table, column in timestamp_columns:
                last_id = 0
                while True:
                    rows = connection.execute(
                        f"SELECT id, {column} AS timestamp FROM {table} WHERE id>? AND {column} IS NOT NULL ORDER BY id LIMIT 1000",
                        (last_id,),
                    ).fetchall()
                    if not rows:
                        break
                    updates = []
                    for row in rows:
                        last_id = int(row["id"])
                        raw = str(row["timestamp"]).strip().replace(" UTC", "+00:00")
                        try:
                            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                        except ValueError:
                            updates.append((None, last_id))
                            continue
                        if parsed.tzinfo is None:
                            parsed = parsed.replace(tzinfo=timezone.utc)
                        normalized = parsed.astimezone(timezone.utc).isoformat()
                        if normalized != row["timestamp"]:
                            updates.append((normalized, last_id))
                    connection.executemany(
                        f"UPDATE {table} SET {column}=? WHERE id=?", updates
                    )
            connection.execute("PRAGMA user_version=1")


def get_connection():
    """Yield a connection to FastAPI and reliably close it after the request."""
    connection = connect()
    try:
        yield connection
    finally:
        connection.close()


