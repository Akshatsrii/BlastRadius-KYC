# BlastRadius KYC

> **"If this employee account is compromised today, what customer data gets exposed?"**

BlastRadius KYC is a pre-breach Data Security Posture Management (DSPM) platform for Indian banking & KYC workflows. Instead of waiting for an employee account compromise to discover leaked customer PII in mailboxes, it scores exposure beforehand, models downstream lateral-movement paths with a **BFS Blast Radius graph**, enforces **rescan-verified remediation**, retrieves grounded policy clauses via **Hybrid BM25 + TF-IDF RAG**, exposes safe tools over an official **stdio MCP server**, and records every API action in an **HMAC-SHA256 hash-chained audit trail**.

**Status:** full-stack prototype verified locally (`22` backend tests across `7` suites, `oxlint` `0` errors, Vite build, live MongoDB E2E flow, and live MCP stdio handshake).

---

## Why

In July 2026, Bank of Baroda reported that a compromised employee email account led to unauthorised access to certain data. This project explores how to measure and minimize what any single employee account can expose **before** a breach occurs.

*It is an independent student project, not affiliated with any bank.*

---

## System Architecture

```mermaid
flowchart LR
    UI["React Security Console (Admin / Scanner)"] -->|"Vite Proxy"| API["Express API + JWT/Argon2 RBAC"]
    MCP["MCP Client (Claude / IDE)"] -->|"stdio JSON-RPC"| MCPSRV["mcp-server.js (5 Tools)"]

    API -->|"Sync or 202 Queue"| Q["JobQueue (Bounded Concurrency)"]
    Q -->|"Text"| SCAN["scanner.js (Verhoeff Aadhaar, PAN, Secret)"]
    API -->|"Base64 Image"| OCR["ocr.js (Sharp + Tesseract)"]
    OCR -->|"Extracted Text (Discarded)"| SCAN

    API -->|"O(1) TTL Cache"| CACHE["LruCache (GET /risk)"]
    API -->|"Invalidates on Scan"| CACHE

    SCAN -->|"{ type, weight } Only"| DB[("MongoDB: Scan, Task, Audit, User, AccessEdge")]
    API -->|"O(V+E) BFS"| GRAPH["graph.js (Blast Radius Paths)"]
    GRAPH --> DB

    API -->|"BM25 + TF-IDF Cosine"| RAG["rag.js (policies/kyc-retention.md)"]
    RAG -->|"Citations + Counts Only"| LLM["assist.js (Anthropic Claude)"]

    API -->|"on finish (No Req Body)"| AUDIT["audit.js (seq + HMAC-SHA256 Chain)"]
    AUDIT --> DB

    MCPSRV --> SCAN
    MCPSRV --> GRAPH
    MCPSRV --> RAG
    MCPSRV --> DB
```

---

## How the Core Flows Work

### 1. Zero-PII Boundary (Scan, Draft & Audit)
Raw email bodies, raw PAN/Aadhaar strings, and uploaded KYC images **never** leave the volatile request memory:

```mermaid
sequenceDiagram
    participant S as Scanner Client
    participant API as Express API (app.js)
    participant DB as MongoDB
    participant RAG as Hybrid RAG (rag.js)
    participant LLM as Anthropic Claude

    S->>API: POST /scan (employeeId, mails)
    API->>API: scan(mails) -> [{ type, weight }]
    API->>DB: Scan.create + Task.bulkWrite (No raw PII)
    API->>API: Invalidate LruCache ("risk:")
    API-->>S: { risk, findings } (No raw values)
    Note over API,DB: Middleware logs { seq, username, action, status, prev, hash }

    Note over API,LLM: Later, Security Admin requests reminder draft
    API->>RAG: retrieve(task.type + action, topK=2)
    RAG-->>API: Grounded [POL-XX] Policy Citations
    API->>LLM: Counts {"PAN":1} + Policy Citations (Zero PII)
    LLM-->>API: Polite reminder draft for Admin review
```

### 2. Remediation & Rescan Verification State Machine
Admin approval **never** closes risk by itself — only a clean follow-up scan proves the data was actually removed:

```mermaid
flowchart LR
    DETECT["POST /scan finds PII"] -->|"Task.bulkWrite upsert"| PENDING["Task: pending"]
    PENDING -->|"POST /tasks/:id/approve (Admin)"| APPROVED["Task: approved"]
    APPROVED -->|"Rescan: finding gone ($nin)"| VERIFIED["Task: verified"]
    APPROVED -->|"Rescan: finding still present ($in)"| REOPENED["Task: pending ($unset approvedBy)"]
    REOPENED --> APPROVED
```

### 3. Blast Radius Graph Traversal (`graph.js`)
When an employee node is selected (`GET /blast-radius/:employeeId`), `analyzeBlastRadius()` builds an adjacency list and runs **Breadth-First Search (BFS)** up to `maxDepth = 4` (using `AccessEdge` records in MongoDB, or a default 3-hop banking topology fallback):
- Hop 1: `employee` → `mailbox`
- Hop 2: `mailbox` → `shared_drive`
- Hop 3: `shared_drive` → `kyc_vault`

Each hop computes shortest paths, total exposed customer records, and a hop-decayed `blastScore` ($\sum \frac{\text{sensitivity} \times 10}{\text{hop}}$).

### 4. Hybrid Policy RAG (`rag.js`)
[policies/kyc-retention.md](policies/kyc-retention.md) contains 8 structured policy clauses (`[POL-01]` to `[POL-08]`). `PolicyRag` builds an inverted index with stopword filtering and scores queries using a normalized blend of:
- **65% BM25** ($k_1 = 1.5, b = 0.75$) for exact keyword/identifier matching (`Aadhaar`, `PAN`, `POL-03`)
- **35% TF-IDF Cosine Similarity** for broader phrasing overlap

---

## System Design & SOLID Engineering

| Design Principle / Pattern | Where Applied | Honest Current Boundary |
| :--- | :--- | :--- |
| **Caching & Write Invalidation** | [cache.js](cache.js): $O(1)$ `Map`-based TTL LRU cache on `GET /risk` (`X-Cache: HIT \| MISS`), cleared on every scan | Single-node in-memory; multi-instance requires Redis |
| **Async Queue & Backpressure** | [queue.js](queue.js): Bounded `JobQueue` (`concurrency: 2`, `maxQueueSize: 50` → `429`) via `POST /scan/async` | In-process queue; durable jobs require BullMQ + Redis |
| **Batch Writes & DB Indexes** | [models/Scan.js](models/Scan.js) & [models/Task.js](models/Task.js) compound indexes; `Task.bulkWrite` in `app.js` | Aggregation scales cleanly per employee |
| **Concurrency-Safe Audit Chain** | [audit.js](audit.js): `seq` unique index + HMAC-SHA256 + up to 5 `E11000` race retries | Tail truncation needs an external log anchor |
| **Single Responsibility (SRP)** | Core engines isolated (`scanner.js`, `graph.js`, `rag.js`, `cache.js`, `queue.js`, `audit.js`, `BlastGraph.jsx`) | [app.js](app.js) & [client/src/App.jsx](client/src/App.jsx) can be split into `routes/` & tab subcomponents |
| **Open/Closed (OCP)** | [scanner.js](scanner.js) `detectors` table allows adding PII rules without changing `scan()` | Policy parser assumes `## [POL-XX]` headings |
| **Dependency Inversion (DIP)** | `createApp(..., { draft, scanImage, rag })`, `draftReminder(..., client)`, `createMcpTools({ rag, auditKey, ensureDb })` | Mongoose models are still imported directly inside `app.js` |

---

## Features

- [x] **PII & Secret Scanner** ([scanner.js](scanner.js)): Verhoeff-checksum Aadhaar (`space`/`-`/`.` + order-prefix guard), PAN (`space`/`-`/case-insensitive + TitleCase guard), and credential detection with cross-mail deduplication; raw values are never returned or persisted.
- [x] **Blast Radius Graph Engine** ([graph.js](graph.js), [models/AccessEdge.js](models/AccessEdge.js)): Adjacency-list + **BFS shortest-path reachability** ($O(V + E)$) computing hop-decayed `blastScore`, max hops, and downstream customer records exposed (`GET /blast-radius/:employeeId`, `POST /graph/edges`).
- [x] **Hybrid Policy RAG** ([rag.js](rag.js), [policies/kyc-retention.md](policies/kyc-retention.md)): Inverted-index **BM25 + TF-IDF Cosine Similarity** over 8 banking KYC retention policies (`POST /rag/query`).
- [x] **O(1) TTL LRU Cache & Write Invalidation** ([cache.js](cache.js)): Caches `GET /risk` (`X-Cache: HIT | MISS`) and invalidates on any scan.
- [x] **Bounded Async Scan Queue** ([queue.js](queue.js)): Worker queue with backpressure (`POST /scan/async` → `202`, `GET /jobs/:id`).
- [x] **OCR Image Scan Endpoint** ([ocr.js](ocr.js), `POST /scan/image`): `sharp` + `tesseract.js` scan; discards image and raw OCR text immediately.
- [x] **Tamper-Evident Audit Hash Chain** ([audit.js](audit.js), [models/Audit.js](models/Audit.js)): Sequential `seq` + HMAC-SHA256 chaining (`GET /audit/verify`, `GET /audit/logs`).
- [x] **Fix Tasks & Rescan Verification** ([fixes.js](fixes.js), [models/Task.js](models/Task.js)): `pending` → `approved` → `verified` (or reopened `pending`).
- [x] **Stdio MCP Server** ([mcp-server.js](mcp-server.js)): Official `@modelcontextprotocol/sdk` server exposing 5 tools (`scan_text`, `query_security_policy`, `get_blast_radius`, `get_risk_ranking`, `verify_audit_chain`).
- [x] **Multi-Role React Console** ([client/src/App.jsx](client/src/App.jsx), [client/src/BlastGraph.jsx](client/src/BlastGraph.jsx)): Separate **Admin** (KPIs, risk table, interactive SVG Blast Radius graph, approvals, RAG search, audit verifier) and **Scanner** (sync/async text scan, OCR image upload) interfaces.
- [x] **GitHub Actions CI** ([.github/workflows/test.yml](.github/workflows/test.yml)): SHA-256 repo checkout + `npm test` (`22` tests).
- [ ] **Docker Compose runtime verification:** `Dockerfile` and `docker-compose.yml` validated via `docker compose config`; live container run pending local Docker daemon.
- [ ] **Live Anthropic API verification:** `assist.js` + `POST /tasks/:id/draft` verified with mocked client; live `claude-sonnet-5-5` call requires setting `ANTHROPIC_API_KEY` in `.env`.

---

## API Overview

| Method & Path | Role | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | Cache, queue, and policy-chunk telemetry |
| `POST /login` | Public (rate-limited) | Argon2id check → 1h JWT + `{ username, role }` |
| `POST /scan` | `scanner` | Sync scan, `Task.bulkWrite`, rescan verification, cache invalidation |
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

---

## Repository Structure

```text
BlastRadius/
├── app.js               # Express app factory, RBAC middleware, routes, audit hook
├── app.test.js          # Auth, RBAC, cache, RAG, OCR, blast-radius, draft, leak tests
├── audit.js             # Serialized HMAC hash-chain writer (seq + E11000 retry) & verifier
├── audit.test.js        # Hash-chain verification, tamper, gap, and race-retry tests
├── assist.js            # Anthropic reminder draft helper (counts + citations only)
├── cache.js             # O(1) TTL LRU cache with prefix invalidation
├── cache.test.js        # LRU eviction, TTL expiry, and invalidation tests
├── demo.js              # End-to-end flow script (scan -> approve -> clean/dirty rescan -> audit)
├── evaluate.js          # Randomized synthetic precision/recall evaluator
├── evalset.js           # Precision/recall runner for labeled JSON test sets
├── evalset.json         # 18-case starter synthetic set (replace with 30+ unseen cases)
├── fixes.js             # Deterministic finding-to-action mapping
├── graph.js             # Adjacency-list + BFS Blast Radius reachability engine
├── graph.test.js        # BFS shortest-path, hop-decay, cycle, and fallback topology tests
├── mcp-server.js        # Official stdio MCP server exposing 5 BlastRadius tools
├── mcp.test.js          # MCP tool handler & zero-PII tests
├── ocr.js               # Sharp + Tesseract.js OCR prototype & buffer scanner
├── queue.js             # Bounded in-process async worker queue with backpressure
├── rag.js               # Hybrid BM25 + TF-IDF Cosine policy retriever
├── rag.test.js          # Policy RAG ranking tests
├── scanner.js           # Verhoeff Aadhaar, PAN, and password detectors
├── scanner.test.js      # Scanner unit tests
├── seed.js              # CLI user seeder (Argon2id hashes)
├── server.js            # Production entrypoint (dotenv + MongoDB + Express)
├── policies/
│   └── kyc-retention.md # 8 Indian banking KYC & credential hygiene policy clauses
├── models/              # Mongoose schemas: AccessEdge.js, Audit.js, Scan.js, Task.js, User.js
├── client/              # Vite + React multi-role security console (App.jsx, BlastGraph.jsx, api.js)
├── Dockerfile           # Node 22 container image
├── docker-compose.yml   # API + MongoDB 7 compose config
└── .github/workflows/   # CI workflow (test.yml)
```

---

## Quick Start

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

---

## Evaluation & OCR Metrics

- `node evaluate.js` & `node evalset.js evalset.json` measure per-type precision and recall (`1.00 / 1.00` on the 18-case starter set after fixing dotted Aadhaar, spaced/dashed PAN, and `boarding pass 4B` / `bus pass 2026` false positives). Because these cases were written alongside the regex updates, an independent 30+ case set from another author is still needed.
- `node ocr.js <image>` (`tesseract.js` + `sharp`) improved blurry/low-light `"PAN ABCDE1234F"` detection from `Confidence: 0` (`[]`) to `Confidence: 78` (`['PAN']`), while clean screenshots stayed at `91` (`['PAN']`) and `14°` tilted images remained `0` (`[]`) because EXIF `.rotate()` does not deskew arbitrary tilt angles.

## Known Limitations

- Pattern matching misses reworded/obfuscated secrets and all-letter passwords without symbols/digits (`admin password: mysecretpass`), while `pass is <year>` prose can still false-positive.
- Risk weights and default graph topology counts are synthetic assumptions, not validated on real bank telemetry.
- Audit hash chain uses unique `seq` numbers with up to 5 duplicate-key retries and detects mid-log tampering, not truncation of newest tail entries without an external anchor.
- Partial-mailbox rescans can prematurely mark approved tasks `verified`; each scan is assumed to cover the full mailbox.
- Cleanup is simulated; the system does not delete real emails or prevent account compromise without MFA and monitoring.

## Data Safety

Use **synthetic data only**. Never add real customer data, leaked breach dumps, or API keys to this repository.
