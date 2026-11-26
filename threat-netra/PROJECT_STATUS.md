# Threat Netra Project Status

Last reviewed: 2026-11-26

## Current architecture

- Frontend: preserved Stitch standalone HTML pages, shared CSS/JavaScript assets, Tailwind CDN and Material Symbols CDN; there is no React or frontend build step.
- API: Python 3.13, FastAPI, prefers local IPv4 loopback port 8000 and reports a documented fallback port if it is occupied.
- Relational store: SQLite remains active for analyst account/session, feed runs/raw observations, indicators, risk assessments, clusters, aliases, and reports.
- Graph: optional Neo4j integration mirrors feed sources, evidence, indicators, co-reporting edges, and explicit source-reported malware/actor edges when configured. Graph reads use Neo4j when configured; the remaining application queries are not fully migrated.
- NLP: deterministic IOC extraction is always available. Optional CPU Hugging Face DistilBERT NER loads lazily and yields only unverified general-English entity suggestions. Rule-based category candidates are also explicitly labeled.
- Report generation: Gemini is optional and receives stored evidence. Missing-key behavior returns an error instead of inventing a report.

## Implemented and verified

- Local one-time analyst account setup, password login/logout, expiring HTTP-only session cookies, API route protection.
- Unauthenticated direct requests for application HTML pages redirect to sign-in; the login page and static assets remain accessible, and API data routes continue to require a valid session.
- Login throttling after five failed attempts from the same client address within 15 minutes, with a generic credential error and a `Retry-After` response; attempts use a hashed client key and old entries are pruned during login.
- CISA KEV, URLhaus, ThreatFox, and AlienVault OTX connector code with on-demand sync, bounded response reading, provenance and error recording.
- Deterministic validation and normalization for IPs, domains, URLs, common hashes, and CVEs.
- Source timestamps are normalized to UTC for new ingestion, with a one-time SQLite migration of existing ISO timestamps to keep text sorting and date filters chronologically correct.
- SQLite indexes the normalized first-seen and last-seen columns used by Explorer sorting and date filtering.
- SQLite evidence records, indicator search/detail, explainable risk assessments, evidence-supported relationships, and candidate clusters.
- Analyst review/rejection notes are now stored for potential clusters.
- Optional Neo4j driver wiring, graph schema constraints/indexes, source/evidence/indicator/alias writes, deterministic risk assessment mirrors (score, breakdown, explanation, version, timestamp, and evidence references), analyst alias verification mirroring, graph queries, evidence-edge cluster computation, bounded cursor-based SQLite-to-Neo4j backfill, and health/status reporting. Configured-but-unavailable Neo4j does not silently fall back for graph or cluster operations.
- Neo4j co-reporting edges preserve their evidence and non-attribution explanation but no longer receive an invented numeric confidence value; the graph displays confidence as unreported unless the source supplies one.
- Optional NLP API with fallback to deterministic extraction, including model inference-time exceptions. Threat Explorer exposes that API through a local report-text analyzer which separates validated IOCs, keyword-rule categories, and unverified pretrained NER suggestions; the text is not persisted as an indicator.
- Dynamic dashboard metrics and feed status data from API; sample content panels are hidden where API replacements exist. The hardcoded Stitch dashboard metric cards are suppressed in API mode, the triage footer count comes from the current API response, and its Explorer link is functional.
- Settings retains the functional local theme control and presents backend service/alias status; unsupported fabricated SOC identity, feed cadence, AI/SOAR, webhook, and session controls are hidden, and embedded sample webhook/API-key values were removed.
- Shared application pages retain their desktop navigation and now provide an accessible compact navigation menu below the desktop breakpoint, built from each page's existing links.
- Cluster page recomputation now reports the backend result, displays the real stored candidate count, and hides the Stitch example clusters and mascot panel. The fake timer-based "Graph Synchronized" success message was removed; cluster candidates remain evidence-based and analyst-reviewed.
- Feed Monitor history is searchable by time, source, status, counts, and error summary; its CSV export includes up to the 200 most recent stored runs and prefixes spreadsheet formula-like cell values to reduce CSV injection risk. Source cards show the real latest attempt and manual refresh status; unsupported real-time/latency claims and fictional region labels are suppressed.
- Reports now hides the original synthetic dossier, engine-confidence claims, sample mascots, and unsupported STIX/confidence controls when API mode is active. Generation accepts selected Explorer indicators, reportable stored candidate clusters, or both; it validates the 30-indicator limit before sending and tells the analyst only linked stored evidence is sent to Gemini. Successful reports use the stored-evidence endpoint and refresh saved report history; history count reflects API results.
- Threat Explorer now uses truthful partial-match wording, hides static volume/risk tiles and unsupported containment controls, supports type/risk/source/confidence/date filters and four sort orders, keeps selections synchronized with its select-all control, opens evidence-backed indicator details in the inspector, and carries selected IDs into report generation.
- Threat Graph now filters the loaded evidence graph by node label, node kind, and relationship type; preserves one-hop relationship context for matches; exports the filtered graph as JSON or SVG; and lets users inspect any visible node and its evidence-backed links by mouse or keyboard. Indicator node colors and inspectors use the stored explainable risk band, and nodes link to their evidence record.
- Settings now shows analyst-verified alias history and provides a batch control for the existing-evidence Neo4j backfill when the graph is connected.
- VS Code now launches through a Windows-friendly port selector: it prefers 8000, prints the selected URL, and starts Uvicorn without a reload subprocess. This launcher was observed selecting 8080 and completing FastAPI startup in the current environment.
- Offline integration tests: 45 passed with `.venv\Scripts\python.exe -m unittest discover -s tests -v`, including Explorer timestamp index schema coverage, timestamp normalization/migration and date-filter behavior, optional NER success labeling and inference-failure fallback, Neo4j co-report confidence handling and explainable risk mirroring, CISA KEV/URLhaus/ThreatFox/OTX adapter parsing with synthetic fixtures, keyed-feed missing-credential behavior, direct-page session enforcement, responsive navigation wiring, settings demo-control suppression, dashboard demo-metric suppression and live count wiring, login throttling, prevention of simulated cluster success, feed history UI wiring, report-page sample suppression, indicator and candidate-cluster report generation with stored evidence, explorer selection/inspector and text-analysis UI wiring, graph risk-band display plus filtering/export and accessible node-inspection wiring, graph-cluster computation, mocked Gemini report/history behavior, citation validation, credential-safe error storage, port selection, and graph backfill. Running the global `python` instead fails graph tests because that interpreter lacks NetworkX; use the project virtual environment.
- Python compile checks and the `frontend/assets/threat-netra.js` JavaScript syntax check passed.
- Explicit CORS origins allow credentialed requests for an optional separately served frontend; same-origin FastAPI hosting remains the default.

## Incomplete or environment-limited

- Neo4j driver 6.4.1 is installed, but Neo4j itself is not running and Docker is absent. Live Neo4j schema/write/read could not be verified. The app currently still uses SQLite for multiple core routes, so Neo4j is a graph mirror rather than a complete primary database.
- The Hugging Face optional dependencies/model weights are not installed/downloaded. Only deterministic extraction and rule-based classification were exercised; pretrained inference is unverified.
- Live feed API calls were not run during offline tests. URLhaus, ThreatFox and OTX require keys; CISA KEV is keyless.
- Gemini generation requires a user-supplied key and was not exercised; missing-key behavior was verified.
- UI browser rendering/responsive behavior has not been manually verified after the cleanup changes. The previously open Edge page was stale and showed login defaults that do not exist in the current workspace.
- Runtime startup was observed: Uvicorn started successfully on fallback port 8080 after the launcher reported port 8000 unavailable. An HTTP request from the verification shell to `127.0.0.1:8080` timed out, so live HTTP/browser smoke checks remain incomplete; the temporary server process was stopped after the attempt.
- Some original Stitch page content remains demo-only; each production surface still needs a page-by-page functional audit.
- Authentication is single-user/local, has no password recovery or account lockout management, and is intended for a local hackathon prototype rather than internet-facing production. Login throttling is an in-process client-address limit persisted in SQLite; it is suitable for this single-instance setup, not a substitute for a production identity provider or proxy-aware rate limiter.

## Environment and dependencies

- Python 3.13, Windows, VS Code.
- Core packages: FastAPI, Uvicorn, NetworkX, Google GenAI, Neo4j driver 6.4.1 (installed for this workspace).
- Environment caveat: global Python 3.13 lacks NetworkX; the project `.venv` has NetworkX 3.7 and the backend requirements are satisfied there.
- Optional NER packages in `backend/requirements-ml.txt`: Transformers and PyTorch CPU inference.
- No Node.js build system is used by the current frontend.
- Docker/Neo4j service is not installed in the inspected environment; a Neo4j server is not running.

## API configuration

- Required for optional sources: URLhaus/ThreatFox abuse.ch Auth-Key, AlienVault OTX key, Gemini key.
- Optional graph: `NEO4J_URI`, `NEO4J_USERNAME`, `NEO4J_PASSWORD`, `NEO4J_DATABASE`.
- Optional NER model: `HF_NER_MODEL` (defaults to `dslim/distilbert-NER`).
- Local SQLite DB path defaults to `backend/data/threat_netra.db`.

## Current phase and next steps

Current phase: evidence-backed integration and environment verification.

1. Open the project in local VS Code and manually check each page in a browser; the server starts in this environment, but its loopback HTTP port cannot be reached by the verification process.
2. Start Neo4j, verify schema initialization, ingestion writes, graph reads, and cluster computations; then migrate report/auth/risk/search records or clearly retain the documented hybrid store.
3. Optionally install and first-load Hugging Face NER; verify model inference and failure fallback.
4. Run a real CISA KEV sync and inspect source evidence; sync optional keyed feeds if credentials are supplied.
5. Finish removing or replacing remaining static sample content and wire each production page to real backend state.
6. Add Neo4j integration tests, API filtering tests, and browser-based page/render tests.
7. Complete `FINAL_TEST_REPORT.md` after runtime testing in an environment with Neo4j and required services.
