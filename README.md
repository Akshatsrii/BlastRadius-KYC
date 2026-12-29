# BlastRadius KYC

> **"If this employee account is compromised today, what customer data gets exposed?"**

BlastRadius KYC is a pre-breach Data Security Posture Management (DSPM) platform for Indian banking & KYC workflows. Instead of waiting for an employee account compromise to discover leaked customer PII in mailboxes, it scores exposure beforehand, models downstream lateral-movement paths with a **BFS Blast Radius graph**, enforces **rescan-verified remediation**, retrieves grounded policy clauses via **Hybrid BM25 + TF-IDF RAG**, exposes safe tools over an official **stdio MCP server**, and records every API action in an **HMAC-SHA256 hash-chained audit trail**.

**Live Demo:** https://blastradius-kyc.onrender.com *(deployed via Docker on Render + Neon Lakebase Postgres + Vercel Multi-Service `vercel.json` + Google Gemini)*

**Access Model & Provisioning** *(synthetic prototype data only)*:
- **Customer KYC Portal (`role: 'user'`):** Public customer registration with Email OTP verification (`Resend` / `Brevo` / Sandbox), **DigiLocker OAuth 2.0 PKCE** e-KYC pull, **Banking IFSC & Penny-Drop** verification (`ifsc.razorpay.com` + cross-name match), AES-256-GCM vault encryption, OCR document scan, and TOTP MFA.
- **Security Admin Console (`role: 'admin'`):** Provisioned privately via `node seed.js <adminUser> <strongPassword> admin` (public admin signup and demo shortcuts are disabled). Displays live Redis user presence, DigiLocker/Banking verification directory, What-If BFS Blast Graph, Dual-Control Approvals + RAG drafts, Audit Merkle Anchor, and AI Triage Agent.

**Status:** Verified (`57` backend & integration tests across `21` suites, `oxlint` `0` warnings / `0` errors across `16` files, Vite production build, Neon Lakebase Postgres migrations, Redis caching/presence/OTP with LRU fallback, Vercel multi-service bindings, and MCP stdio server).

---

## Why

In July 2026, Bank of Baroda reported that a compromised employee email account led to unauthorised access to certain data. This project explores how to measure and minimize what any single employee account can expose **before** a breach occurs.

*It is an independent student project, not affiliated with any bank.*

---

## Microservices Architecture (`npm run start:micro`)

BlastRadius runs either as a single modular Express composition (`npm start`) or as **4 zero-trust microservices** behind a resilient API Gateway (`npm run start:micro` / `docker-compose.microservices.yml`):

```mermaid
flowchart LR
    UI["React Security Console (Admin / Scanner)"] -->|"JWT + TOTP MFA"| GW["microservices/gateway (:3000)"]
    MCP["MCP Client"] -->|"stdio JSON-RPC"| MCPSRV["mcp-server.js (6 Tools)"]

    GW -->|"HMAC + CircuitBreaker"| SCANSVC["microservices/scanner-svc (:3001)"]
    GW -->|"HMAC + CircuitBreaker"| AISVC["microservices/ai-rag-svc (:3002)"]
    GW -->|"HMAC + CircuitBreaker"| AUDITSVC["microservices/audit-svc (:3003)"]

    SCANSVC -->|"AES-256-GCM + Blind Index"| DB[("MongoDB: Scan, Task, VaultToken, AccessEdge, Audit, User")]
    AISVC -->|"BFS + BM25/TF-IDF + Agent"| DB
    AUDITSVC -->|"seq + HMAC-SHA256 Chain"| DB
    AISVC -->|"Counts + [POL-XX] Only"| LLM["Anthropic Claude"]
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
| **Concurrency-Safe Audit Chain** | [audit.js](audit.js): `seq` unique index + HMAC-SHA256 + `E11000` race retries + SHA-256 Merkle root (`/audit/proof`) | Verifies tail truncation against anchored `merkleRoot` |
| **Single Responsibility (SRP)** | Modular Express `routes/` (`auth`, `scan`, `risk`, `tasks`, `rag`, `audit`), `services/scanService.js`, `middleware/`, and split React `components/` | Core engines remain framework-agnostic |
| **Open/Closed (OCP)** | [scanner.js](scanner.js) `detectors` table allows adding PII/secret rules without changing `scan()` | Policy parser assumes `## [POL-XX]` headings |
| **Dependency Inversion (DIP)** | `createApp(..., { draft, scanImage, rag })`, `createScanService({ Scan, Task, riskCache })`, `createMcpTools({ rag, auditKey, ensureDb })` | Mongoose models are passed from `app.js` composition root |

---

## Security Controls & Threat Model

| Threat / Weakness | Implemented Defense | File |
| :--- | :--- | :--- |
| **Raw PII Leakage & Evasion (DB / Logs / LLM)** | `Scan` persists zero raw PII; Unicode NFKC + zero-width stripping blocks DLP evasion; `POST /scan/redact` sanitizes threads in memory | [security/piiGuard.js](security/piiGuard.js), [scanner.js](scanner.js) |
| **Compromised / Logged-out JWT Reuse** | `jti` claim, pinned `HS256` + `iss`/`aud` validation, `/logout` & `/password/change` session revocation | [middleware/auth.js](middleware/auth.js), [routes/auth.js](routes/auth.js) |
| **Prompt Injection & LLM/OCR Abuse** | Normalized injection filtering on agent `goal`, PNG/JPEG/WEBP magic-byte validation, and per-route rate limits | [routes/scan.js](routes/scan.js), [middleware/security.js](middleware/security.js) |
| **ReDoS, Non-JSON & Prototype Pollution** | Mail size caps (`500` / `50k`), `415` non-JSON rejection, and recursive `__proto__` / `constructor` blocker (`400`) | [routes/scan.js](routes/scan.js), [middleware/security.js](middleware/security.js) |
| **CSV Formula Injection (CWE-1236)** | Leading `[=+\-@\t\r]` prefixed with `'` on `/audit/export?format=csv` | [routes/audit.js](routes/audit.js) |
| **Brute-Force / Timing Enumeration** | Constant-time dummy Argon2 verify, 5-attempt lockout (`423`), RFC-6238 TOTP 2FA, `/audit/alerts` | [routes/auth.js](routes/auth.js), [security/totp.js](security/totp.js) |
| **At-Rest Vault & Service Spoofing** | HKDF-SHA256 domain-separated AES-256-GCM (`v2`) `VaultToken` + HMAC blind indexing; zero-trust `x-service-signature` + `CircuitBreaker` | [security/cryptoVault.js](security/cryptoVault.js), [packages/shared/serviceAuth.js](packages/shared/serviceAuth.js) |
| **Clickjacking / Transport / Isolation** | `Strict-Transport-Security`, `CSP`, `COOP: same-origin`, `CORP: same-origin`, `X-Frame-Options: DENY`, `nosniff` | [middleware/security.js](middleware/security.js) |

---

## Features

- [x] **PII & Secret Scanner** ([scanner.js](scanner.js), [entropy.js](entropy.js)): Verhoeff-checksum Aadhaar (`space`/`-`/`.` + order-prefix guard), Luhn-checksum Payment Cards (`CARD`), PAN (`space`/`-`/case-insensitive + TitleCase guard), Indian `PHONE`, `IFSC`, `UPI_ID` (Indian PSP handles), context-guarded `PASSPORT` & `BANK_ACCOUNT`, password hygiene, and **Shannon-entropy API secret detection** (`sk-...`, `ghp_...`, `AKIA...`) with cross-mail deduplication and zero-PII location provenance (`mailIndex`, `line`, `severity`).
- [x] **Autonomous Security Triage AI Agent** ([agent.js](agent.js), [routes/agent.js](routes/agent.js)): Bounded multi-step tool-calling agent (`POST /agent/triage`) combining exposure lookup, BFS blast radius, pending tasks, hybrid Policy RAG, MITRE ATT&CK TTPs, impacted compliance controls, and least-privilege edge-cut prioritization.
- [x] **Blast Radius Graph, What-If Simulator & Risk Timeline** ([graph.js](graph.js), [models/AccessEdge.js](models/AccessEdge.js)): Adjacency-list + **BFS shortest-path reachability** ($O(V + E)$), interactive **What-If Edge Cut Simulator** (`POST /blast-radius/:employeeId/simulate`), edge revocation (`DELETE /graph/edges`), plus chronological scan history & spike detection (`GET /risk/:employeeId/history`).
- [x] **Hybrid Policy RAG (BM25 + Cosine + RRF)** ([rag.js](rag.js), [policies/kyc-retention.md](policies/kyc-retention.md)): Inverted-index **BM25 + TF-IDF Cosine Similarity + Reciprocal Rank Fusion (RRF)** with domain synonym expansion over 11 banking KYC, DPDP Act 2023, PCI-DSS & secret-rotation policies (`POST /rag/query`).
- [x] **Banking Regulatory Compliance Posture Engine** ([compliance.js](compliance.js)): Maps live exposures, SLA timers, and audit-chain integrity to **UIDAI / DPDP Act 2023**, **RBI KYC Master Direction**, **PCI-DSS v4.0**, and **CERT-In 2022** controls (`GET /compliance/posture`).
- [x] **O(1) TTL LRU Cache & Write Invalidation** ([cache.js](cache.js)): Caches `GET /risk` (`X-Cache: HIT | MISS`) and invalidates on any scan.
- [x] **Bounded Async Scan Queue** ([queue.js](queue.js)): Worker queue with backpressure (`POST /scan/async` → `202`, `GET /jobs/:id`).
- [x] **OCR Image Scan Endpoint** ([ocr.js](ocr.js), `POST /scan/image`): `sharp` + `tesseract.js` scan; discards image and raw OCR text immediately.
- [x] **Tamper-Evident Audit Hash Chain, Merkle Proof & CSV Export** ([audit.js](audit.js), [models/Audit.js](models/Audit.js)): Sequential `seq` + HMAC-SHA256 chaining + SHA-256 Merkle root anchoring (`GET /audit/verify`, `GET /audit/proof`, `GET /audit/logs`, `GET /audit/export?format=csv`).
- [x] **SRE Telemetry & Security Headers** ([metrics.js](metrics.js), [middleware/security.js](middleware/security.js)): Circular ring-buffer `p50`/`p95`/`p99` latency metrics (`GET /metrics`, `GET /metrics/prometheus`), `X-Request-Id` correlation, HSTS, COOP/CORP, `nosniff`, `DENY`, `415` JSON validation, and prototype-pollution blocking.
- [x] **4-Eyes Remediation Tasks & Rescan Verification** ([fixes.js](fixes.js), [models/Task.js](models/Task.js)): Severity-based SLA timers (`2h–72h`), dual-control (`POST /tasks/:id/co-approve`), false-positive rejection (`POST /tasks/:id/reject`), and `pending` → `approved` → `verified` (or reopened `pending`) rescan state machine.
- [x] **Stdio MCP Server** ([mcp-server.js](mcp-server.js)): Official `@modelcontextprotocol/sdk` server exposing 8 tools (`scan_text`, `redact_text`, `query_security_policy`, `get_blast_radius`, `simulate_blast_cut`, `get_risk_ranking`, `verify_audit_chain`, `run_triage_agent`).
- [x] **Modular SOLID Multi-Role React Console** ([client/src/App.jsx](client/src/App.jsx), [client/src/components/](client/src/components/)): Separate **Admin** (KPIs, Regulatory Compliance Posture tab, risk table + spike history, interactive SVG What-If Blast Radius simulator, 4-eyes task approvals/SLAs, RAG search, audit export/verifier, SRE Telemetry, AI Triage Agent tab) and **Scanner** (sync/async text scan, OCR image upload) interfaces.
- [x] **GitHub Actions CI** ([.github/workflows/test.yml](.github/workflows/test.yml)): SHA-256 repo checkout + `npm test` (`53` tests across `20` suites).
- [x] **Zero-Trust Microservices & Neon Lakebase Postgres (`npm run start:micro`):** `gateway`, `scanner-svc`, `ai-rag-svc`, and `audit-svc` verified end-to-end against live Neon Postgres (`DATABASE_URL` + `DATABASE_URL_UNPOOLED` migrations) with HMAC service auth, HKDF AES-256-GCM `VaultToken`s, and `CircuitBreaker`s.
- [x] **Live LLM Verification (Google Gemini):** `assist.js` (`POST /tasks/:id/draft`) and `agent.js` (`POST /agent/triage` `gemini-tool-loop`) verified live against `gemini-3.5-flash-lite` via [llmClient.js](llmClient.js) (`x-goog-api-key` header, zero raw PII).
- [x] **Live Cloud Deployment:** Deployed on Render (`https://blastradius-kyc.onrender.com`) with multi-stage Docker build serving React Console + Express API over **Neon Lakebase Postgres**.
- [ ] **Docker Compose local runtime verification:** `Dockerfile` and `docker-compose.yml` validated via `docker compose config`; Render live Docker deployment verified.

---

## API Overview

| Method & Path | Role | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | Cache, queue, and policy-chunk telemetry |
| `POST /login` | Public (rate-limited) | Constant-time Argon2id check + TOTP MFA → 1h JWT (`jti`, `iss`, `aud`) |
| `GET /session` | `admin`, `scanner` | Current authenticated user, MFA status, and token expiration |
| `POST /password/change` | `admin`, `scanner` | Password policy check + Argon2id rotation + immediate JWT revocation |
| `POST /logout` | `admin`, `scanner` | Revoke current JWT `jti` immediately |
| `POST /scan` | `scanner` | Sync scan, `Task.bulkWrite`, rescan verification, cache invalidation |
| `POST /scan/redact` | `scanner`, `admin` | Zero-persistence in-memory PII redaction (`[REDACTED:TYPE]`) |
| `POST /scan/async` | `scanner` | Enqueue scan on bounded `JobQueue` (`202 Accepted`) |
| `POST /scan/image` | `scanner` | Sharp + Tesseract OCR scan on base64 image (raw text discarded) |
| `GET /jobs/:id` | `scanner`, `admin` | Poll async scan job status |
| `GET /risk` | `admin` | LRU-cached employee risk ranking (`X-Cache: HIT/MISS`) |
| `GET /risk/:employeeId/history` | `admin` | Chronological scan timeline, risk delta & spike detection |
| `GET /blast-radius/:employeeId` | `admin` | BFS shortest-path downstream exposure analysis |
| `POST /blast-radius/:employeeId/simulate` | `admin` | What-If edge-cut blast reduction simulator + optimal cut ranking |
| `POST /graph/edges` | `admin` | Upsert custom access graph edge |
| `DELETE /graph/edges` | `admin` | Revoke custom downstream access edge |
| `GET /compliance/posture` | `admin` | RBI, DPDP Act 2023, PCI-DSS & CERT-In posture score |
| `POST /agent/triage` | `admin` | Run autonomous multi-step AI triage agent |
| `GET /tasks` | `admin` | List remediation tasks (`?status=pending\|approved\|verified\|rejected\|all`) |
| `POST /tasks/:id/approve` | `admin` | Approve pending task (verified on next clean rescan) |
| `POST /tasks/:id/co-approve` | `admin` | 4-eyes second-admin co-approval (blocks same admin with `409`) |
| `POST /tasks/:id/reject` | `admin` | Reject false positive / accept risk with reason |
| `POST /tasks/:id/draft` | `admin` | Draft reminder with Claude + Policy RAG citations |
| `POST /rag/query` | `admin`, `scanner` | Hybrid BM25 + TF-IDF policy retrieval |
| `GET /audit/verify` | `admin` | Verify HMAC sequential hash chain |
| `GET /audit/proof` | `admin` | Return SHA-256 Merkle ledger root & head sequence anchor |
| `GET /audit/alerts` | `admin` | Detect `401`/`403` spikes, `5xx` errors, and chain tampering |
| `GET /audit/logs` | `admin` | Paginated latest audit trail entries |
| `GET /audit/export` | `admin` | Export chained audit logs (`?format=csv` or JSON) |
| `GET /metrics` | `admin` | Ring-buffer latency (`p50`/`p95`/`p99`), route counts, cache & queue stats |
| `GET /metrics/prometheus` | `admin` | Prometheus text exposition telemetry |

---

## Repository Structure

```text
BlastRadius/
├── agent.js             # Bounded ReAct security triage AI agent (Anthropic tool loop + fallback)
├── agent.test.js        # Deterministic & mocked multi-turn tool-calling agent tests
├── app.js               # Composition root wiring middleware, services, routers, telemetry
├── app.test.js          # Auth, RBAC, cache, RAG, OCR, blast-radius, metrics, history tests
├── audit.js             # Serialized HMAC hash-chain writer (seq + E11000 retry) & verifier
├── audit.test.js        # Hash-chain verification, tamper, gap, and race-retry tests
├── assist.js            # Anthropic reminder draft helper (counts + citations only)
├── bench.js             # Scanner throughput and LRU cache lookup benchmark
├── cache.js             # O(1) TTL LRU cache with prefix invalidation
├── cache.test.js        # LRU eviction, TTL expiry, and invalidation tests
├── demo.js              # End-to-end flow script (scan -> approve -> clean/dirty rescan -> audit)
├── entropy.js           # Shannon entropy calculator for high-randomness secret detection
├── evaluate.js          # Randomized synthetic precision/recall evaluator
├── evalset.js           # Precision/recall runner for labeled JSON test sets
├── evalset.json         # 18-case starter synthetic set (replace with 30+ unseen cases)
├── fixes.js             # Deterministic finding-to-action mapping
├── graph.js             # Adjacency-list + BFS Blast Radius reachability engine
├── graph.test.js        # BFS shortest-path, hop-decay, cycle, and fallback topology tests
├── mcp-server.js        # Official stdio MCP server exposing 6 BlastRadius tools
├── mcp.test.js          # MCP tool handler & zero-PII tests
├── metrics.js           # Bounded circular ring-buffer p50/p95/p99 latency & Prometheus exporter
├── metrics.test.js      # Ring-buffer percentile, Prometheus, and Shannon entropy tests
├── ocr.js               # Sharp + Tesseract.js OCR prototype & buffer scanner
├── queue.js             # Bounded in-process async worker queue with backpressure
├── rag.js               # Hybrid BM25 + TF-IDF Cosine policy retriever
├── rag.test.js          # Policy RAG ranking tests
├── scanner.js           # Verhoeff Aadhaar, Luhn Card, PAN, Phone, IFSC, Password & Secret detectors
├── scanner.test.js      # Scanner unit tests
├── security.test.js     # AppSec regression tests (revocation, DLP, DoS, CWE-1236, alerts)
├── seed.js              # CLI user seeder (Argon2id hashes)
├── server.js            # Entrypoint with graceful SIGINT/SIGTERM shutdown
├── middleware/          # auth.js (JWT + RBAC + revocation), security.js (CSP, timing, limiters)
├── routes/              # auth.js, scan.js, risk.js, tasks.js, rag.js, audit.js, agent.js
├── security/            # piiGuard.js (outbound PII DLP firewall & prompt-injection filter)
├── services/            # scanService.js (Task.bulkWrite, rescan state machine, cache invalidation)
├── policies/
│   └── kyc-retention.md # 10 Indian banking KYC, PCI-DSS & secret hygiene policy clauses
├── models/              # Mongoose schemas: AccessEdge.js, Audit.js, Scan.js, Task.js, User.js
├── client/              # Modular Vite + React console (App.jsx, BlastGraph.jsx, components/*)
├── Dockerfile           # Node 22 container image
├── docker-compose.yml   # API + MongoDB 7 compose config
└── .github/workflows/   # CI workflow (test.yml)
```

---

## Quick Start

```bash
npm install
cd client && npm install && cd ..
cp .env.example .env   # set separate 32+ char JWT_SECRET, AUDIT_KEY, VAULT_KEY, plus DATABASE_URL / MONGO_URI & optional REDIS_URL
npm test               # runs 57 tests across 21 suites
node seed.js <admin_username> <StrongAdminPass!23> admin
npm start              # single-process server (or deploy via vercel.json multi-service gateway)
# OR boot all 4 zero-trust microservices locally:
npm run start:micro
```

Start the React security console in a second terminal:

```bash
cd client && npm run dev
```

Run the stdio MCP server (for MCP clients like Claude Desktop / Cursor / Antigravity):

```bash
npm run mcp
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "blastradius-kyc": {
      "command": "node",
      "args": ["mcp-server.js"],
      "cwd": "/path/to/BlastRadius",
      "env": {
        "MONGO_URI": "mongodb://127.0.0.1:27017/blastradius",
        "AUDIT_KEY": "<your-32-plus-char-audit-key>"
      }
    }
  }
}
```

### HTTP Status Reference

| Code | Meaning |
| :--- | :--- |
| `400` | Invalid request body, query, or malformed 24-hex ObjectId |
| `401` | Missing, expired, or invalid JWT (`HS256`) |
| `403` | Authenticated user lacks required role (`admin` vs `user`) or wrong portal |
| `404` | Task or async scan job ID not found |
| `429` | Login rate-limit exceeded or async `JobQueue` backpressure active |
| `503` | `ANTHROPIC_API_KEY` not configured for `/tasks/:id/draft` |

Or run the end-to-end synthetic flow script against a running server + MongoDB:

```bash
node demo.js
```

---

## Evaluation, Benchmark & OCR Metrics

- `node bench.js` (measured locally across 5,000 synthetic emails and 10,000 cache lookups): **~174,674 emails/sec** (`28.62ms` total) for `scan()` and **0.53 µs/lookup** (`5.30ms` total) for `LruCache`.
- `node evaluate.js` & `node evalset.js evalset.json` measure per-type precision and recall (`1.00 / 1.00` on the 18-case starter set after fixing dotted Aadhaar, spaced/dashed PAN, and `boarding pass 4B` / `bus pass 2026` false positives). Because these cases were written alongside the regex updates, an independent 30+ case set from another author is still needed.
- `node ocr.js <image>` (`tesseract.js` + `sharp`) improved blurry/low-light `"PAN ABCDE1234F"` detection from `Confidence: 0` (`[]`) to `Confidence: 78` (`['PAN']`), while clean screenshots stayed at `91` (`['PAN']`) and `14°` tilted images remained `0` (`[]`) because EXIF `.rotate()` does not deskew arbitrary tilt angles.

## Known Limitations

- Pattern matching misses reworded/obfuscated secrets and all-letter passwords without symbols/digits (`admin password: mysecretpass`), while `pass is <year>` prose can still false-positive.
- Risk weights and default graph topology counts are synthetic assumptions, not validated on real bank telemetry.
- Audit hash chain uses unique `seq` numbers with up to 5 duplicate-key retries; tail truncation is detectable when comparing `/audit/proof` `merkleRoot` against an external anchor (SIEM/WORM storage).
- Partial-mailbox rescans can prematurely mark approved tasks `verified`; each scan is assumed to cover the full mailbox.
- Cleanup is simulated; the system does not delete real emails or prevent account compromise without MFA and monitoring.

## Data Safety

Use **synthetic data only**. Never add real customer data, leaked breach dumps, or API keys to this repository.
