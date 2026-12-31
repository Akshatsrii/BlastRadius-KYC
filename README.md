# BlastRadius KYC

[![Tests](https://img.shields.io/badge/tests-57%20passing%20(21%20suites)-16a34a?style=flat-square)](#evaluation-benchmark--ocr-metrics)
[![Lint](https://img.shields.io/badge/oxlint-0%20warnings%20%7C%200%20errors-0ea5e9?style=flat-square)](#quick-start)
[![Security](https://img.shields.io/badge/security-Zero--PII%20AES--256--GCM-f97316?style=flat-square)](#security-controls--threat-model)
[![Database](https://img.shields.io/badge/database-Neon%20Postgres%20%7C%20MongoDB-334155?style=flat-square)](#environment-variables--cloud-deployment)
[![Cache](https://img.shields.io/badge/redis-Cache%20%2B%20OTP%20%2B%20Presence-dc2626?style=flat-square)](#system-design--solid-engineering)
[![Deploy](https://img.shields.io/badge/deploy-Render%20Docker%20%2B%20Vercel%20Services-0f172a?style=flat-square)](#environment-variables--cloud-deployment)

> **"If an account or KYC credential is exposed today, how do you verify customers securely and contain the blast radius before a breach?"**

BlastRadius KYC is a **zero-PII Indian Banking KYC Verification & Pre-Breach DSPM Platform**. It combines a **Customer KYC Verification Portal** (Email OTP registration, **DigiLocker OAuth 2.0 PKCE** e-KYC pull, **live IFSC Bank & Penny-Drop** verification with cross-name matching, and OCR document inspection) with a **Security Admin SOC Console** (live Redis user presence, **BFS Blast Radius graph** + What-If simulator, 4-eyes remediation with rescan verification, **Hybrid BM25 + TF-IDF Policy RAG**, **stdio MCP server**, and an **HMAC-SHA256 hash-chained audit ledger**).

**Live Deployment:** https://blastradius-kyc.onrender.com *(Docker on Render + Neon Lakebase Postgres + Vercel Multi-Service `vercel.json` + Google Gemini)*

**Access Model & Provisioning** *(synthetic prototype data only)*:
- **Customer KYC Portal (`role: 'user'`):** Open self-registration (`POST /register`) with optional free Email OTP (`Resend` / `Brevo` / Sandbox), DigiLocker OAuth 2.0 PKCE consent flow, live IFSC (`ifsc.razorpay.com`) & penny-drop verification, cross-name match scoring, AES-256-GCM vault storage, OCR scanning, and TOTP 2FA.
- **Security Admin Console (`role: 'admin'`):** Isolated Admin Portal login (`portal: 'admin'`); public admin signup and demo shortcuts are disabled. Admins are provisioned privately via `node seed.js <adminUser> <strongPassword> admin`.

**Verified Build & Test Status:** `57 / 57` tests passing across `21` suites (`npm test`), `oxlint` `0` warnings / `0` errors across `16` client files, Vite production bundle clean, Neon Postgres migrations (`001`–`003`), Redis/LRU fallback, and Vercel 5-service gateway routing verified.

---

## Why

In July 2026, Bank of Baroda reported that a compromised employee email account led to unauthorised access to certain data. This project explores how to measure and minimize what any single employee account can expose **before** a breach occurs.

*It is an independent student project, not affiliated with any bank.*

---

## Architecture: Monolith (`app.js`) & Zero-Trust Microservices (`vercel.json` / `npm run start:micro`)

BlastRadius runs as a single Express + Postgres/Mongo server (`npm start` on Render/Docker) **or** as **5 coordinated Vercel Services / 4 zero-trust backend microservices** behind an API Gateway (`vercel.json` / `docker-compose.microservices.yml`):

```mermaid
flowchart LR
    UI["React Console (Customer KYC Portal / Admin SOC) — /"] -->|"/api/* (JWT + TOTP MFA)"| GW["microservices/gateway (Public)"]
    MCP["MCP Client"] -->|"stdio JSON-RPC"| MCPSRV["mcp-server.js (8 Tools)"]

    GW -->|"SCANNER_SVC_URL + HMAC + CircuitBreaker"| SCANSVC["microservices/scanner-svc (Internal)"]
    GW -->|"AI_RAG_SVC_URL + HMAC + CircuitBreaker"| AISVC["microservices/ai-rag-svc (Internal)"]
    GW -->|"AUDIT_SVC_URL + HMAC + CircuitBreaker"| AUDITSVC["microservices/audit-svc (Internal)"]

    GW <-->|"Cache, OTP TTL, Presence, Revoked JTI"| REDIS[("Redis / LruCache Fallback")]
    GW -->|"OAuth2 PKCE + Live IFSC"| EXT["DigiLocker / Razorpay IFSC / Resend & Brevo"]
    SCANSVC -->|"AES-256-GCM + Blind Index"| DB[("Neon Lakebase Postgres / MongoDB")]
    AISVC -->|"BFS + BM25/TF-IDF + Agent"| DB
    AUDITSVC -->|"seq + HMAC-SHA256 Merkle Chain"| DB
    AISVC -->|"Counts + [POL-XX] Only"| LLM["Google Gemini / Anthropic Claude"]
```

---

## How the Core Flows Work

### 1. Customer DigiLocker PKCE & Banking Verification Flow
Customers onboard with Email OTP, verify identity documents via DigiLocker PKCE (`S256`), and verify bank accounts via live IFSC resolution & penny-drop cross-checking — while **zero raw Aadhaar, PAN, or bank account numbers** are persisted in plaintext or returned over any API:

```mermaid
sequenceDiagram
    participant U as Customer Portal
    participant API as Gateway / App
    participant R as Redis (otpStore / presenceStore)
    participant DL as DigiLocker OAuth2 PKCE / Sandbox
    participant BK as Razorpay IFSC & Penny-Drop
    participant DB as Neon Postgres / MongoDB

    U->>API: POST /api/otp/send -> POST /api/register
    API->>R: Store HMAC OTP (5m TTL) & online presence (90s TTL)
    U->>API: POST /api/digilocker/authorize
    API->>R: Save PKCE codeVerifier under 5m state
    API-->>U: authorizeUrl (live) OR PKCE challenge (sandbox)
    U->>DL: Consent & pull masked ADHAR + PANCR
    API->>DB: Store masked IDs, AES-256-GCM enc, VaultToken blind hashes
    U->>API: POST /api/profile/verify (Account, IFSC, Holder Name)
    API->>BK: GET ifsc.razorpay.com/:ifsc + Penny-Drop + Name Match Score
    API->>DB: Update kycStatus (verified or flagged if mismatch < 60%)
    Note over API,DB: Admin Console Directory reflects live online & KYC status every 10s
```

### 2. Zero-PII Boundary (Scan, Draft & Audit)
Raw email bodies, raw PAN/Aadhaar strings, and uploaded KYC images **never** leave volatile request memory:

```mermaid
sequenceDiagram
    participant U as Customer / Operator Client
    participant API as Express API (app.js / gateway)
    participant DB as Neon Postgres / MongoDB
    participant RAG as Hybrid RAG (rag.js)
    participant LLM as Gemini / Claude

    U->>API: POST /api/scan (server-locked account ID for role=user)
    API->>API: scan(mails) -> [{ type, weight }]
    API->>DB: Scan.create + Task.bulkWrite (No raw PII)
    API->>API: Invalidate Redis/LRU cache ("risk:*")
    API-->>U: { risk, findings } (Zero raw values)
    Note over API,DB: Audit chain appends { seq, username, action, status, prev, hash }

    Note over API,LLM: Security Admin requests remediation reminder draft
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
| **Dual-Mode Redis + LRU Fallback** | [redisStore.js](redisStore.js) & [cache.js](cache.js): Risk cache (`X-Cache: HIT \| MISS`), 5m OTP TTL, JWT revocation list, and 90s user presence | Uses `LruCache` automatically in-process when `REDIS_URL` is unset |
| **Async Queue & Backpressure** | [queue.js](queue.js): Bounded `JobQueue` (`concurrency: 2`, `maxQueueSize: 50` → `429`) via `POST /scan/async` | In-process queue; durable worker retries require BullMQ + Redis |
| **Batch Writes & DB Abstraction** | [db/pgRepositories.js](db/pgRepositories.js) & [models/](models/): Seamless Neon Postgres SQL (`001`–`003`) & Mongoose parity (`Task.bulkWrite`, `VaultToken`) | Postgres repository filters map core operational patterns cleanly |
| **Concurrency-Safe Audit Chain** | [audit.js](audit.js): `seq` unique constraint + HMAC-SHA256 + `E11000`/`23505` race retries + SHA-256 Merkle root (`/audit/proof`) | Verifies tail truncation against an external anchored `merkleRoot` |
| **Single Responsibility (SRP)** | Split routers (`routes/auth`, `profile`, `digilocker`, `scan`, `risk`, `tasks`, `rag`, `audit`, `agent`), `services/`, `middleware/`, and UI `components/` | Core analyzers stay framework-agnostic |
| **Open/Closed (OCP)** | [scanner.js](scanner.js) `detectors` table + [services/bankVerification.js](services/bankVerification.js) allow adding rules/providers cleanly | Policy parser expects `## [POL-XX]` markdown sections |
| **Dependency Inversion (DIP)** | `createApp(..., { draft, scanImage, rag, models })`, runtime Vercel binding resolvers in [microservices/gateway/index.js](microservices/gateway/index.js) | Composition root injects models cleanly for unit/integration isolation |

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
- [x] **Customer Account Onboarding, OTP & Role-Isolated Auth** ([routes/auth.js](routes/auth.js), [services/otpService.js](services/otpService.js)): Customer self-signup (`POST /register`), free Email OTP (`Resend`, `Brevo`, or labeled Sandbox preview), strict `portal: 'customer' | 'admin'` login enforcement, 5-attempt lockout (`423`), and RFC-6238 TOTP MFA.
- [x] **DigiLocker OAuth 2.0 PKCE e-KYC** ([services/digilockerService.js](services/digilockerService.js), [routes/digilocker.js](routes/digilocker.js)): `S256` PKCE state stored in Redis (`5m` TTL), supporting live MeriPehchaan / DigiLocker OAuth2 partner callback or labeled Sandbox e-KYC pull (`ADHAR`, `PANCR`, `BNKVR`).
- [x] **Live Banking Verification (IFSC + Penny-Drop + Cross-Match)** ([services/bankVerification.js](services/bankVerification.js), [routes/profile.js](routes/profile.js)): Real-time IFSC Bank/Branch/Rail resolution (`https://ifsc.razorpay.com/:code` + RBI fallback), PAN entity classification, IMPS penny-drop adapter/sandbox trace, and automatic **DigiLocker-to-Bank Name Match Scoring** (`flagged` posture if mismatch `< 60%`).
- [x] **Real-Time Redis Store & Admin User Directory** ([redisStore.js](redisStore.js), `GET /admin/users`): Risk caching, distributed JWT revocation, 5m OTP TTLs, 90s online presence tracking, and 10s Admin Directory auto-sync with KYC/DigiLocker filter chips.
- [x] **Vercel Multi-Service Deployment Config** ([vercel.json](vercel.json)): 5-service deployment (`gateway`, `scanner`, `ai_rag`, `audit`, `client`) with internal `url` service bindings (`SCANNER_SVC_URL`, `AI_RAG_SVC_URL`, `AUDIT_SVC_URL`) and `/api/(.*)` / `/(.*)` rewrites.
- [x] **Modular SOLID Multi-Role React Console** ([client/src/App.jsx](client/src/App.jsx), [client/src/components/](client/src/components/)): **Admin SOC Console** (Live `Users & KYC` directory, KPIs, Regulatory Compliance Posture tab, risk table + spike history, interactive SVG What-If Blast Radius simulator, 4-eyes task approvals/SLAs, RAG search, audit export/verifier, SRE Telemetry, AI Triage Agent, Security Settings) and **Customer KYC Portal** (DigiLocker pipeline, live IFSC/Penny-Drop verify, Message & Redact inspection, OCR document verification, MFA).
- [x] **GitHub Actions CI** ([.github/workflows/test.yml](.github/workflows/test.yml)): SHA-256 repo checkout + `npm test` (`57` tests across `21` suites).
- [x] **Zero-Trust Microservices & Neon Lakebase Postgres (`npm run start:micro`):** `gateway`, `scanner-svc`, `ai-rag-svc`, and `audit-svc` verified end-to-end against live Neon Postgres (`DATABASE_URL` + `DATABASE_URL_UNPOOLED` migrations) with HMAC service auth, HKDF AES-256-GCM `VaultToken`s, and `CircuitBreaker`s.
- [x] **Live LLM Verification (Google Gemini):** `assist.js` (`POST /tasks/:id/draft`) and `agent.js` (`POST /agent/triage` `gemini-tool-loop`) verified live against `gemini-3.5-flash-lite` via [llmClient.js](llmClient.js) (`x-goog-api-key` header, zero raw PII).
- [x] **Live Cloud Deployment:** Deployed on Render (`https://blastradius-kyc.onrender.com`) with multi-stage Docker build serving React Console + Express API over **Neon Lakebase Postgres**.
- [ ] **Docker Compose local runtime verification:** `Dockerfile` and `docker-compose.yml` validated via `docker compose config`; Render live Docker deployment verified.

---

## API Overview

> **Routing Note:** All endpoints below are served both directly (`/...`) and under the `/api/...` prefix (used by Vite dev proxy and [vercel.json](vercel.json) rewrites to `gateway`).

| Method & Path | Role | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | DB mode, Redis/LRU cache, queue, and policy-chunk telemetry |
| `GET /auth/config` | Public | Returns active OTP delivery channel and runtime Clerk SSO config |
| `POST /otp/send` | Public (rate-limited) | Issue 6-digit HMAC OTP via Gmail/SMTP, Brevo, Resend, or Sandbox (`5m` TTL) |
| `POST /register` | Public (rate-limited) | Self-register Customer (`role: 'user'`) with optional OTP verification |
| `POST /login` | Public (rate-limited) | Argon2id + `portal` check + TOTP MFA → 1h JWT (`jti`, `iss`, `aud`) |
| `POST /auth/otp/login` | Public (rate-limited) | Passwordless Customer sign-in via verified Email OTP |
| `POST /auth/clerk/exchange` | Public (rate-limited) | Verify Clerk Google/Email JWT (`@clerk/backend`) and mint internal customer JWT |
| `GET /session` | `admin`, `user`, `scanner` | Current user profile, `fullName`, MFA status, and token expiration |
| `POST /password/change` | `admin`, `user`, `scanner` | Strong password rotation + immediate JWT revocation |
| `POST /logout` | `admin`, `user`, `scanner` | Revoke current JWT `jti` immediately across Redis/memory |
| `GET /profile/me` | `user`, `scanner`, `admin` | Fetch authenticated user's masked KYC vault & DigiLocker status |
| `POST /profile/verify` | `user`, `scanner`, `admin` | Live IFSC + penny-drop bank verify, name-match check & AES-256-GCM vault save |
| `GET /banking/ifsc/:code` | `user`, `scanner`, `admin` | Resolve bank name, branch, city, and IMPS/NEFT/RTGS/UPI rails |
| `GET /digilocker/status` | `user`, `scanner`, `admin` | DigiLocker PKCE verification state & partner/sandbox mode |
| `POST /digilocker/authorize` | `user`, `scanner`, `admin` | Initialize 5m PKCE (`S256`) state in Redis/`otpStore` |
| `GET /digilocker/callback` | Public OAuth Callback | Verify DigiLocker OAuth2 state, exchange code, and store masked docs |
| `POST /digilocker/sandbox-verify` | `user`, `scanner`, `admin` | Consent-driven sandbox e-Aadhaar/PAN pull with Verhoeff & VaultTokens |
| `GET /admin/users` | `admin` | Real-time customer directory merging Redis online presence & KYC status |
| `POST /scan` | `user`, `scanner` | Sync exposure scan (server-locked to `req.user.username` for `role: 'user'`) |
| `POST /scan/redact` | `user`, `scanner`, `admin` | Zero-persistence in-memory PII redaction (`[REDACTED:TYPE]`) |
| `POST /scan/async` | `user`, `scanner` | Enqueue scan on bounded `JobQueue` (`202 Accepted`) |
| `POST /scan/image` | `user`, `scanner` | Sharp + Tesseract OCR scan on base64 image (raw bytes/text discarded) |
| `GET /jobs/:id` | `user`, `scanner`, `admin` | Poll async scan job status |
| `GET /risk` | `admin` | Redis/LRU-cached account risk ranking (`X-Cache: HIT \| MISS`) |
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
| `POST /tasks/:id/draft` | `admin` | Draft reminder with Gemini/Claude + Policy RAG citations |
| `POST /rag/query` | `admin`, `user`, `scanner` | Hybrid BM25 + TF-IDF policy retrieval |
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
├── app.js               # Monolith Express composition root (Render / local server)
├── server.js            # Startup entrypoint running Neon SQL migrations + graceful shutdown
├── vercel.json          # Vercel Multi-Service config (gateway, scanner, ai_rag, audit, client)
├── redisStore.js        # Dual-mode Redis + O(1) LruCache store (risk cache, OTP, presence, JWT revocation)
├── db/                  # Neon Postgres pool, migrations (001–003), & pgRepositories.js
├── microservices/       # gateway/, scanner-svc/, ai-rag-svc/, audit-svc/ (Vercel & Docker ready)
├── packages/shared/     # Zero-trust HMAC serviceAuth.js & CircuitBreaker.js
├── routes/              # auth.js, profile.js, digilocker.js, scan.js, risk.js, tasks.js, rag.js, audit.js, agent.js
├── services/            # bankVerification.js, digilockerService.js, otpService.js, scanService.js
├── security/            # cryptoVault.js (HKDF AES-256-GCM), piiGuard.js, totp.js (RFC-6238)
├── middleware/          # auth.js (JWT + RBAC + revocation), security.js (CSP, timing, limiters)
├── models/              # Mongoose schemas: User, UserProfile, VaultToken, Scan, Task, Audit, AccessEdge
├── policies/            # kyc-retention.md (structured Indian banking compliance clauses)
├── client/              # Modular Vite + React console (App.jsx, UserPortal, AdminConsole, BlastGraph)
├── agent.js / assist.js / llmClient.js  # ReAct Triage Agent & Gemini/Anthropic zero-PII adapters
├── graph.js / rag.js / compliance.js    # BFS Blast Radius, Hybrid RAG & regulatory posture engine
├── scanner.js / ocr.js / entropy.js     # Verhoeff Aadhaar, Luhn Card, PAN, IFSC & Tesseract/Sharp OCR
├── audit.js / cache.js / queue.js / metrics.js / mcp-server.js
├── Dockerfile / docker-compose.yml / docker-compose.microservices.yml
└── *.test.js            # 21 Node test suites covering all 57 tests
```

---

## Environment Variables & Cloud Deployment

Copy [.env.example](.env.example) to `.env` for local runs, or set these in **Render** / **Vercel Project Settings**:

| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` / `DATABASE_URL_UNPOOLED` | Postgres mode | Neon Lakebase Postgres connection strings (omit to use `MONGO_URI`) |
| `JWT_SECRET`, `AUDIT_KEY`, `VAULT_KEY`, `SERVICE_HMAC_SECRET` | **Yes** | Distinct 32+ character secrets for JWTs, audit chain, AES-256-GCM vault & internal HMAC |
| `REDIS_URL` | Optional | Managed Redis (e.g., Upstash) for presence, OTP & cache; defaults to in-memory `LruCache` |
| `GEMINI_API_KEY` / `ANTHROPIC_API_KEY` | Optional | Enables AI triage/drafting via Gemini (`gemini-3.5-flash-lite`) or Claude |
| `RESEND_API_KEY` or `BREVO_API_KEY` | Optional | REST API Email OTP (`3,000/mo` Resend or `300/day` Brevo) |
| `GMAIL_USER` / `GMAIL_APP_PASSWORD` (or `SMTP_*`) | Optional | Real SMTP Email OTP via Nodemailer (works immediately with any Gmail App Password) |
| `CLERK_PUBLISHABLE_KEY`, `CLERK_SECRET_KEY` | Optional | Enables Google OAuth + Email auth in Customer Portal via Clerk + `/auth/clerk/exchange` (see [Clerk Setup Guide](docs/CLERK_SETUP.md)) |
| `DIGILOCKER_CLIENT_ID`, `_SECRET`, `_REDIRECT_URI` | Optional | Official DigiLocker/MeriPehchaan OAuth2 PKCE; falls back to `sandbox-digilocker` |
| `BANK_VERIFY_API_URL`, `BANK_VERIFY_API_KEY` | Optional | Live Penny-Drop webhook; IFSC lookup calls `https://ifsc.razorpay.com` automatically |

### Vercel Multi-Service Architecture ([vercel.json](vercel.json))
- **Public Services:** `client` (`client/`, rewritten on `/(.*)`) and `gateway` (`microservices/gateway/`, rewritten on `/api/(.*)`).
- **Internal Services (private, unreachable publicly):** `scanner` (`SCANNER_SVC_URL`), `ai_rag` (`AI_RAG_SVC_URL`), and `audit` (`AUDIT_SVC_URL`), injected automatically into `gateway` as runtime URL bindings with HMAC-SHA256 request signing.

---

## Quick Start

```bash
npm install
cd client && npm install && cd ..
cp .env.example .env
npm test                                   # runs 57 tests across 21 suites
node seed.js <admin_user> <StrongPass!23> admin
npm start                                  # monolith server + Neon auto-migrations
# OR run all 4 microservices locally:
npm run start:micro
```

Start the Vite dev server in a second terminal (`cd client && npm run dev`, proxying `/api/*` to `:3000`), or run the stdio MCP server (`npm run mcp`).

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
| `400` | Invalid request body, IFSC/Aadhaar/PAN format, or ID |
| `401` | Missing, expired, or revoked JWT (`HS256`) or invalid TOTP/credentials |
| `403` | Insufficient role (`admin` vs `user`) or cross-portal sign-in blocked |
| `404` | Task, profile, or async scan job ID not found |
| `423` | Account locked (`15m`) after 5 failed password attempts |
| `429` | Rate limit exceeded or bounded `JobQueue` backpressure active |
| `503` | LLM key unset for `/tasks/:id/draft` or microservice circuit breaker open |

Run the synthetic end-to-end verification flow against a local server:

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
