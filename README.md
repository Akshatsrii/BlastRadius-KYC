# BlastRadius KYC

> If this employee account is compromised today, what customer data gets exposed?

BlastRadius KYC is a pre-breach Data Security Posture Management (DSPM) platform for Indian banking & KYC workflows. It detects sensitive PII in synthetic mailboxes and scanned images, models downstream exposure with a BFS Blast Radius graph, enforces human-approved remediation verified by rescan, retrieves grounded policy clauses via hybrid BM25 + TF-IDF RAG, exposes tools over an official stdio MCP server, and records every API action in an HMAC hash-chained audit trail.

**Status:** full-stack prototype verified locally (backend APIs, MongoDB, LRU cache, async queue, BFS graph, hybrid RAG, stdio MCP server, React console, and 22 unit tests).

## Why

In July 2026, Bank of Baroda reported that a compromised employee email account led to unauthorised access to certain data. This project explores how to measure and minimize what any single employee account can expose before a breach occurs.

It is an independent student project, not affiliated with any bank.

## Features & Architecture

- [x] **PII & Secret Scanner** ([scanner.js](scanner.js)): Verhoeff-checksum Aadhaar (`space`/`-`/`.` + order-prefix guard), PAN (`space`/`-`/case-insensitive + TitleCase guard), and credential detection with cross-mail deduplication; raw values are never returned or persisted.
- [x] **Blast Radius Graph Engine** ([graph.js](graph.js), [models/AccessEdge.js](models/AccessEdge.js)): Adjacency-list + **BFS shortest-path reachability** ($O(V + E)$) computing hop-decayed `blastScore`, max hops, and downstream customer records exposed (`GET /blast-radius/:employeeId`, `POST /graph/edges`).
- [x] **Hybrid Policy RAG** ([rag.js](rag.js), [policies/kyc-retention.md](policies/kyc-retention.md)): In-memory inverted index combining **BM25** ($k_1=1.5, b=0.75$) and **TF-IDF Cosine Similarity** over 8 banking KYC retention policies (`POST /rag/query`), grounding admin reminder drafts without sending raw PII.
- [x] **O(1) TTL LRU Cache & Write Invalidation** ([cache.js](cache.js)): Caches `GET /risk` aggregation (`X-Cache: HIT | MISS`) and invalidates on `POST /scan`, `POST /scan/async`, and `POST /scan/image`.
- [x] **Bounded Async Scan Queue** ([queue.js](queue.js)): Concurrency-limited worker queue with backpressure (`POST /scan/async` → `202 Accepted`, `GET /jobs/:id`).
- [x] **OCR Image Scan Endpoint** ([ocr.js](ocr.js), `POST /scan/image`): Preprocesses uploaded images via `sharp` + `tesseract.js`, runs `scan()`, and discards raw OCR text immediately.
- [x] **Bulk MongoDB Persistence & Compound Indexes** ([models/Scan.js](models/Scan.js), [models/Task.js](models/Task.js)): Index-backed `/risk` aggregation and `Task.bulkWrite` upserts with rescan state machine (`pending` → `approved` → `verified` or reopened to `pending`).
- [x] **Tamper-Evident Audit Hash Chain** ([audit.js](audit.js), [models/Audit.js](models/Audit.js)): Sequential `seq` + HMAC-SHA256 chaining with up to 5 `E11000` race retries (`GET /audit/verify`, `GET /audit/logs`).
- [x] **Stdio MCP Server** ([mcp-server.js](mcp-server.js)): Official `@modelcontextprotocol/sdk` server exposing `scan_text`, `query_security_policy`, `get_blast_radius`, `get_risk_ranking`, and `verify_audit_chain`.
- [x] **Multi-Role React Console** ([client/src/App.jsx](client/src/App.jsx), [client/src/BlastGraph.jsx](client/src/BlastGraph.jsx)):
  - **Admin console:** KPI strip, searchable risk ranking, interactive SVG Blast Radius hop graph + edge editor, task approval & Policy-RAG draft preview, Policy RAG search, and live HMAC audit verifier/table.
  - **Scanner console:** Sync text scan, async job queue polling, and OCR KYC image upload.
- [x] **GitHub Actions CI** ([.github/workflows/test.yml](.github/workflows/test.yml)): SHA-256 checkout + `npm test` (22 tests).
- [ ] **Docker Compose runtime verification:** `Dockerfile` and `docker-compose.yml` validated via `docker compose config`; live container run pending local Docker daemon.
- [ ] **Live Anthropic API verification:** `assist.js` + `POST /tasks/:id/draft` verified with mocked client; live `claude-sonnet-5-5` call requires setting `ANTHROPIC_API_KEY` in `.env`.

## API overview

| Method & Path | Role | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | Cache, queue, and policy-chunk telemetry |
| `POST /login` | Public (rate-limited) | Argon2id check → 1h JWT + `{ username, role }` |
| `POST /scan` | `scanner` | Sync scan, `Task.bulkWrite`, rescan task verification, cache invalidation |
| `POST /scan/async` | `scanner` | Enqueue scan on bounded `JobQueue` (`202 Accepted`) |
| `POST /scan/image` | `scanner` | Sharp + Tesseract OCR scan on base64 image (raw text discarded) |
| `GET /jobs/:id` | `scanner`, `admin` | Poll async scan job status |
| `GET /risk` | `admin` | LRU-cached employee risk ranking (`X-Cache: HIT/MISS`) |
| `GET /blast-radius/:employeeId` | `admin` | BFS shortest-path downstream exposure analysis |
| `POST /graph/edges` | `admin` | Upsert custom access graph edge |
| `GET /tasks` | `admin` | List pending remediation tasks |
| `POST /tasks/:id/approve` | `admin` | Approve pending task (verified on next clean rescan) |
| `POST /tasks/:id/draft` | `admin` | Draft reminder with Claude + Policy RAG citations |
| `POST /rag/query` | `admin`, `scanner` | Hybrid BM25 + TF-IDF policy retrieval |
| `GET /audit/verify` | `admin` | Verify HMAC sequential hash chain |
| `GET /audit/logs` | `admin` | Paginated latest audit trail entries |

## Quick start

```bash
npm install
cd client && npm install && cd ..
cp .env.example .env   # set separate 32+ char JWT_SECRET and AUDIT_KEY, plus MONGO_URI
npm test               # runs 22 tests across 7 suites
node seed.js scanner1 MyLongPass123 scanner
node seed.js admin1 MyLongPass456 admin
npm start
```

Start the React security console in a second terminal:

```bash
cd client && npm run dev
```

Run the stdio MCP server (for MCP clients like Claude Desktop / Cursor / Antigravity):

```bash
npm run mcp
```

Or run the end-to-end synthetic flow script against a running server + MongoDB:

```bash
node demo.js
```

## Evaluation & OCR metrics

- `node evaluate.js` & `node evalset.js evalset.json` measure per-type precision and recall (`1.00 / 1.00` on the 18-case starter set after fixing dotted Aadhaar, spaced/dashed PAN, and `boarding pass 4B` / `bus pass 2026` false positives). Because these cases were written alongside the regex updates, an independent 30+ case set from another author is still needed.
- `node ocr.js <image>` (`tesseract.js` + `sharp`) improved blurry/low-light `"PAN ABCDE1234F"` detection from `Confidence: 0` (`[]`) to `Confidence: 78` (`['PAN']`), while clean screenshots stayed at `91` (`['PAN']`) and `14°` tilted images remained `0` (`[]`) because EXIF `.rotate()` does not deskew arbitrary tilt angles.

## Known limitations

- Pattern matching misses reworded/obfuscated secrets and all-letter passwords without symbols/digits (`admin password: mysecretpass`), while `pass is <year>` prose can still false-positive.
- Risk weights and default graph topology counts are synthetic assumptions, not validated on real bank telemetry.
- Audit hash chain uses unique `seq` numbers with up to 5 duplicate-key retries and detects mid-log tampering, not truncation of newest tail entries without an external anchor.
- Partial-mailbox rescans can prematurely mark approved tasks `verified`; each scan is assumed to cover the full mailbox.
- Cleanup is simulated; the system does not delete real emails or prevent account compromise without MFA and monitoring.

## Data safety

Use **synthetic data only**. Never add real customer data, leaked breach dumps, or API keys to this repository.
