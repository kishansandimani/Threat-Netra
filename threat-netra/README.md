# Threat Netra — Ctrl Cuties · Avishkar'26

Threat Netra is a defensive threat-intelligence collection and analysis prototype. It preserves the supplied Stitch pages and runs locally with FastAPI and HTML/CSS/JavaScript. The current local relational store is SQLite. An optional Neo4j graph mirror stores source, evidence, indicator, and evidence-backed relationship nodes when Neo4j is configured. The Settings and health APIs identify which store is active. Sample Stitch content remains marked **DEMO DATA** and is not connected to real intelligence.

## What is implemented

- Manual feed sync for CISA KEV, URLhaus, ThreatFox, and AlienVault OTX. CISA is keyless. URLhaus and ThreatFox require an abuse.ch Auth-Key; OTX requires an OTX API key.
- Indicator validation, normalization, and deduplication for IPv4/IPv6, domains, URLs, MD5/SHA1/SHA256, and CVEs. Feed observations retain the source, source URL, raw record, tags, timestamps, and reported confidence.
- ThreatFox/OTX source-reported malware/actor context and aliases. Neo4j stores aliases as separate nodes linked to the named entity, with source evidence references. Alias nodes remain source-reported until an analyst records an HTTPS reference and review note; verification is mirrored into Neo4j when configured.
- Indicator search, type/risk filters, pagination, source evidence detail, and risk assessments on new evidence with a stored scoring breakdown (recalculation is also available from the detail view).
- Threat Explorer selection persists for evidence report generation; its inspector loads real stored indicator risk and source references. Static response controls and metrics that are not connected to the backend are hidden.
- Evidence-backed graph edges only: indicators co-reported in one source record, and entities explicitly named by a source. Co-reporting is labeled as evidence, not proof of an operational relationship. The graph view can filter by node label/type and relationship type, inspect nodes and their linked evidence by mouse or keyboard, and export the filtered graph as JSON or SVG.
- Candidate clusters computed from Neo4j evidence edges when configured (or SQLite evidence relationships in compatibility mode), with source evidence references, rationale, and analyst-review status. The Clusters page recompute action reports actual backend results and hides its original example cluster cards. A configured but unavailable Neo4j service returns an error instead of silently using SQLite for graph or cluster operations.
- Gemini report generation from selected indicators or a candidate cluster. Reports include evidence references, are saved to history, are labeled AI-generated, and require analyst review. Reports with uncited paragraphs or unknown/mismatched observation and raw-record IDs are rejected and recorded as failed.
- The Reports page shows stored report history and uses the live evidence report endpoint; its original synthetic dossier, model-status claims, and unsupported STIX/confidence controls are hidden while the API-backed page is active.
- The Settings screen reports whether provider keys are configured without returning the secrets.
- First-run local analyst account setup, password sign-in, expiring HTTP-only sessions, and sign-out. Intelligence API routes require a session. Five failed sign-in attempts from one client address within 15 minutes trigger a temporary 429 response.
- Offline IOC extraction is deterministic and validates IPv4/IPv6, domains, URLs, hashes, and CVEs. Threat Explorer also provides a report-text analysis panel backed by `/api/v1/nlp/analyze`; it shows validated indicators, keyword-rule category candidates, and optional general-purpose Hugging Face NER suggestions. Model entities remain unverified and are not treated as actor attribution, and submitted text is not saved to the indicator collection.
- Optional Neo4j graph schema initialization and evidence-backed feed graph writes, with deterministic risk score, breakdown, explanation, version and evidence references mirrored to indicator nodes. Neo4j is not required for SQLite compatibility mode.
- A bounded, repeatable `POST /api/v1/database/graph/backfill` endpoint mirrors previously collected SQLite records, observations, source-reported entities, and aliases into Neo4j after graph setup. It pages by stable raw-record ID cursors instead of SQL offsets.

Risk scores are a triage heuristic, not a probability: up to 25 points each for source diversity, highest reported confidence, freshness, and explicit CISA KEV / URLhaus-active evidence. Missing evidence earns no points, and each assessment stores the source-observation IDs behind it. Display bands are Low (0–24), Moderate (25–49), Elevated (50–79), High (80–89), and Critical (90–100).

Feed polling is on demand; the app does not run a background scheduler. Authentication is a single local analyst account stored in SQLite; there is no password reset or external SSO integration in this prototype. Neo4j is currently an optional graph mirror, not the primary store for all app records. Reports, account/session data, risk assessments, and the current indicator search APIs still use SQLite. The implementation environment has the Neo4j Python driver installed, but no Docker installation or running Neo4j service; live graph writes therefore remain unverified here.

Feed Monitor displays stored feed-run history, lets you filter the latest 200 runs, and exports those recent runs as CSV. It does not claim to show a live streaming IOC feed.

## Run on Windows / VS Code

In VS Code, choose **File → Open Folder…** and open the `threat-netra` folder itself (not its parent workspace). Open **Terminal → New Terminal**. Run these setup commands once:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and add the provider keys you have. Leave keys blank to keep those providers disabled. To start the server from VS Code, choose **Terminal → Run Task… → Threat Netra: Run server**. It prefers port 8000, then tries 8080, 8081, 8001, 8082, and 8765 if 8000 is occupied. The VS Code terminal prints the exact URL to open. Restart the task after changing Python code.

The standard `backend\requirements.txt` includes the Neo4j Python driver. To use the optional CPU NLP model, install the larger optional stack separately with `python -m pip install -r backend\requirements-ml.txt`. The first NER request downloads model weights from Hugging Face (about 261 MB); without the optional packages or model download, validated IOC extraction still works.

You can also start it manually from the VS Code terminal. First make sure the terminal is in the `threat-netra` folder, then run the virtual-environment interpreter directly. This avoids accidentally using a different global Python installation:

```powershell
.\.venv\Scripts\python.exe backend\run_server.py
```

Open the URL printed by the launcher (normally `http://127.0.0.1:8000/`). On first use, create the local analyst account with an email and a password of at least 12 characters. Later visits use that account to sign in. The database is created at `backend/data/threat_netra.db` on first start. `.env` and database files are ignored by Git.

To run the offline backend checks from the same VS Code terminal:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Provider keys

- **URLhaus and ThreatFox:** set `URLHAUS_AUTH_KEY` and `THREATFOX_AUTH_KEY`. abuse.ch currently requires an Auth-Key for both community APIs.
- **AlienVault OTX:** set `OTX_API_KEY` from your OTX account.
- **Gemini:** set `GEMINI_API_KEY`. The default model is `gemini-3.8-flash`; override with `GEMINI_MODEL` if your account uses another supported model.
- **CISA KEV:** no API key is needed.

Never put provider keys into HTML or JavaScript. The Settings page displays only whether a key exists. Gemini report generation sends stored evidence linked to selected indicators and/or a candidate cluster to Google; do not use it for evidence you are not allowed to share with that provider.

## Neo4j graph mirror (optional)

Neo4j requires a running database service in addition to the Python driver. Docker is not required by the app, but is one supported local option if Docker Desktop is installed. In PowerShell, start a local Neo4j 5 community container with a password you choose:

```powershell
docker run --name threat-netra-neo4j --detach `
  --publish 7474:7474 --publish 7687:7687 `
  --env NEO4J_AUTH=neo4j/Choose-A-Strong-Local-Password `
  neo4j:5-community
```

Then set `NEO4J_URI=bolt://localhost:7687`, `NEO4J_USERNAME=neo4j`, and the same `NEO4J_PASSWORD` in `.env`, restart Threat Netra, and check `GET /api/v1/database/health` or Settings. The app creates uniqueness constraints/indexes at startup and writes feed indicators and evidence to the graph during sync. To copy existing SQLite evidence, sign in and call `POST /api/v1/database/graph/backfill?limit=250&after_id=0`; use the returned `next_after_id` value on the next request until `has_more` is false. Repeating a page is safe because graph keys are stable. Stop the container with `docker stop threat-netra-neo4j`; a container started without `--rm` keeps its data for later runs. If Docker is unavailable, install Neo4j Desktop or connect to an existing Neo4j/Aura database and use its Bolt URI and credentials. Keep Neo4j credentials private. The graph mirror is not yet the primary store for reports, local accounts, scoring, or all search queries.

## Hugging Face model

The optional default model is [`dslim/distilbert-NER`](https://huggingface.co/dslim/distilbert-NER), a compact general English named-entity model with an Apache-2.0 model-card license. It was trained on CoNLL-2003 news text and emits person, organization, location, and miscellaneous labels; it is not cybersecurity-specific. Threat Netra returns those results as unverified suggestions only. Exact technical indicators still come from validated deterministic extraction. The model loads lazily on CPU, and a failed model load does not disable IOC extraction.

## Official provider references

- [CISA KEV JSON catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)
- [URLhaus community API docs](https://urlhaus.abuse.ch/api/)
- [ThreatFox community API docs](https://threatfox.abuse.ch/api/)
- [AlienVault OTX API](https://otx.alienvault.com/api)
- [Gemini API setup](https://ai.google.dev/gemini-api/docs/get-started)

## Main API routes

- `GET /api/v1/health`
- `GET /api/v1/database/health`, `GET /api/v1/models/status`, `POST /api/v1/nlp/analyze`
- `POST /api/v1/database/graph/backfill?limit=250&after_id=0`
- `GET /api/v1/auth/status`, `POST /api/v1/auth/setup`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`
- `GET /api/v1/summary`
- `GET /api/v1/feeds`, `GET /api/v1/feed-runs`
- `POST /api/v1/feeds/{feed_key}/sync`
- `GET /api/v1/indicators?q=&type=&min_risk=&max_risk=&source=&min_confidence=&seen_after=&seen_before=&sort=&limit=&offset=`
- `GET /api/v1/indicators/{id}` and `POST /api/v1/indicators/{id}/assess-risk`
- `GET /api/v1/graph`
- `GET /api/v1/clusters`, `POST /api/v1/clusters/recompute`, `POST /api/v1/clusters/{id}/review`
- `GET /api/v1/entities/aliases`, `POST /api/v1/entities/aliases/{id}/verify`
- `GET /api/v1/reports`, `POST /api/v1/reports/generate`, `GET /api/v1/reports/{id}`
- `GET /api/v1/settings/status`

Interactive API documentation is at the printed server URL with `/docs` appended (normally `http://127.0.0.1:8000/docs`). Feed HTTP requests use bounded timeouts and a response-size limit. No source is synced until you request it from Feed Monitor.

## Source window and limits

- CISA KEV is ingested from its public JSON catalog.
- URLhaus sync queries up to 1,000 recent URLs from its recent feed.
- ThreatFox queries IOCs from the last seven days, as supported by its community API.
- OTX sync reads the first page of up to 100 subscribed pulses and stores up to 1,000 valid indicators.
- No actor attribution or relationship is inferred from a name alone. A report may still contain model errors, so its saved source references should be checked by an analyst.

The UI loads its Stitch fonts/icons and Tailwind CSS from external CDNs, so those visual assets need an internet connection. Source ingestion itself is performed by the backend.




