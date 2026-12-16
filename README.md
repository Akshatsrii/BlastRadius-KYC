# BlastRadius KYC

> If this employee account is compromised today, what customer data gets exposed?

BlastRadius KYC scans synthetic employee mailboxes for exposed Indian KYC data and credentials, scores per-employee risk before an account is compromised, tracks admin remediation approvals verified by re-scan, and logs every API action in an HMAC hash-chained audit trail.

**Status:** working prototype (local backend, MongoDB, React dashboard, unit tests, and standalone OCR/eval scripts verified).

## Why

In July 2026, Bank of Baroda reported that a compromised employee email account led to unauthorised access to certain data. This project explores how to measure and reduce what any single account can expose before a breach occurs.

It is an independent student project, not affiliated with any bank.

## Features

- [x] Detect Aadhaar (Verhoeff checksum, space/dash/dot formats, order-number prefix guard), PAN (case-insensitive, space/dash formats), and passwords
- [x] Weighted risk score with cross-mail deduplication
- [x] JWT (`HS256`) authentication, `scanner` / `admin` RBAC, Argon2id password hashes, and login rate limiting
- [x] `POST /scan` returns only finding types and weights — raw PII and mail text are never returned or stored
- [x] Per-employee latest risk ranking (`GET /risk`, `admin` only)
- [x] Tamper-evident audit log with HMAC-SHA256 hash chain and unique `seq` retries (`GET /audit/verify`, request bodies never logged)
- [x] Fix tasks with admin approval, verified by rescan (`pending` → `approved` → `verified`, or reopened to `pending` if data persists)
- [x] React dashboard (`client/`, Vite proxy, exposure table, pending task approval, and reminder draft preview)
- [x] GitHub Actions CI workflow (`.github/workflows/test.yml`, SHA-256 repo checkout + `npm test`)
- [ ] Docker Compose runtime verification (`Dockerfile` and `docker-compose.yml` added; `docker compose config` validated, live container run pending local Docker daemon)
- [ ] OCR for scanned documents (standalone `ocr.js` prototype tested with `tesseract.js` + `sharp`; deskewing and API integration pending)
- [ ] Live LLM reminder assistant (`assist.js` + `POST /tasks/:id/draft` verified with mocked tests; live Anthropic API call pending `ANTHROPIC_API_KEY` in `.env`)

## API overview

| Method & Path | Role | Purpose |
| :--- | :--- | :--- |
| `POST /login` | Public (rate-limited) | Verify credentials with Argon2id and issue 1h JWT |
| `POST /scan` | `scanner` | Scan `mails`, save `{ type, weight }` + `risk`, update/reopen tasks |
| `GET /risk` | `admin` | Latest risk score per employee, highest risk first |
| `GET /tasks` | `admin` | List pending remediation tasks |
| `POST /tasks/:id/approve` | `admin` | Approve a pending fix task (verified on next rescan) |
| `POST /tasks/:id/draft` | `admin` | Draft polite reminder using finding counts only (never raw PII) |
| `GET /audit/verify` | `admin` | Verify HMAC hash chain (`firstBadIndex: -1` if intact) |

## Repository structure

```text
BlastRadius/
├── app.js               # Express app factory, RBAC middleware, routes, audit hook
├── app.test.js          # Auth, RBAC, raw-PII leak, task rescan, and draft tests
├── audit.js             # Serialized HMAC hash-chain writer (seq + E11000 retry) & verifier
├── audit.test.js        # Hash-chain verification, tamper, gap, and race-retry tests
├── assist.js            # Anthropic reminder draft helper (counts-only prompt)
├── demo.js              # End-to-end flow script (scan -> approve -> clean/dirty rescan -> audit)
├── evaluate.js          # Randomized synthetic precision/recall evaluator
├── evalset.js           # Precision/recall runner for labeled JSON test sets
├── evalset.json         # 18-case starter synthetic set (replace with 30+ unseen cases)
├── fixes.js             # Deterministic finding-to-action mapping
├── ocr.js               # Standalone Tesseract.js + Sharp preprocessing prototype
├── scanner.js           # Verhoeff Aadhaar, PAN, and password detectors
├── scanner.test.js      # Scanner unit tests
├── seed.js              # CLI user seeder (Argon2id hashes)
├── server.js            # Production entrypoint (dotenv + MongoDB + Express)
├── models/              # Mongoose schemas: Audit.js, Scan.js, Task.js, User.js
├── client/              # Vite + React admin dashboard
├── Dockerfile           # Node 22 container image
├── docker-compose.yml   # API + MongoDB 7 compose config
└── .github/workflows/   # CI workflow (test.yml)
```

## Quick start

```bash
npm install
cd client && npm install && cd ..
cp .env.example .env   # set separate 32+ char JWT_SECRET and AUDIT_KEY, plus MONGO_URI
npm test
node seed.js scanner1 MyLongPass123 scanner
node seed.js admin1 MyLongPass456 admin
npm start
```

In a second terminal, start the React dashboard:

```bash
cd client && npm run dev
```

Or run the end-to-end flow against a running server + MongoDB:

```bash
node demo.js
```

## Evaluation

`node evaluate.js` and `node evalset.js evalset.json` measure per-type precision and recall on synthetic cases:

- On the 18-case starter `evalset.json` (which added dot-separated Aadhaar, space/dash-separated PAN, bare `password <secret>`, and `boarding pass 4B` / `bus pass 2026` false-positive traps), `PAN` recall improved from `0.75` to `1.00` and `PASSWORD` precision improved from `0.75` to `1.00`.
- Because these cases were written alongside the regex fixes, the numbers are optimistic. Known remaining regex gaps include all-letter passwords (`admin password: mysecretpass` missed) and `pass is <year>` prose (`your bus pass is 2026 valid` false positive).
- Replace or expand `evalset.json` with 30+ unseen examples written by someone else for an independent score.

## OCR prototype (`node ocr.js <image>`)

Tested on 3 synthetic images containing `"PAN ABCDE1234F"` before and after `sharp` preprocessing (raw OCR text is never logged or saved):

| Image Condition | Before (Raw) | After (`sharp`) |
| :--- | :---: | :--- |
| Clean high-contrast screenshot | `Confidence: 91`, `['PAN']` | `Confidence: 91`, `['PAN']` |
| Tilted (14°, lower contrast) | `Confidence: 0`, `[]` | `Confidence: 0`, `[]` |
| Blurry & low-light | `Confidence: 0`, `[]` | `Confidence: 78`, `['PAN']` |

## Known limitations

- Pattern matching only. Reworded or obfuscated secrets (and all-letter passwords without digits/symbols) are missed.
- Risk weights are assumptions, not validated.
- The audit chain uses unique `seq` numbers with up to 5 duplicate-key retries (high write contention can exceed 5 retries) and detects edits or deletions in the middle of the log, not truncation at the end.
- A rescan with only some mails can wrongly mark a task as verified. Each scan is assumed to cover the whole mailbox.
- Cleanup is simulated. The tool does not delete real mail.
- OCR preprocessing via `sharp` does not deskew tilted photos (`14°` still missed) and can confuse `0`/`O` or `1`/`I`.
- Does not prevent account compromise. MFA and monitoring are still needed.

## Demo

Sample verified output from `node demo.js`:

```text
1. Pehla scan (demo-emp): {
  risk: 22,
  findings: [ { type: 'PAN', weight: 7 }, { type: 'PASSWORD', weight: 15 } ]
}
2. Tasks: [
  'Password turant badlo, phir mail delete karo',
  'PAN wali mail hatao ya mask karke bhejo'
]
3. Approved: 2
4. Cleanup ke baad scan: { risk: 0, findings: [] }
5. Remaining pending (demo-emp): 0
6. Dirty rescan reopened pending (demo-emp-2): [ 'PAN:pending' ]
7. Audit: { entries: 36, firstBadIndex: -1 }
```

- Demo video: *(add 2-minute walkthrough link here)*
- Screenshots: *(add 2 dashboard screenshots here — exposure table & pending fix approvals)*

## Tech stack

Current: Node.js, Express, MongoDB (Mongoose), JWT, Argon2, express-rate-limit, React (Vite), Tesseract.js + Sharp (`ocr.js`), `@anthropic-ai/sdk` (`assist.js`, mocked in tests), GitHub Actions.
Planned: OCR API integration with deskewing, live LLM/RAG policy assistant, Docker Compose runtime verification.

## Data safety

Use **synthetic data only**. Never add real customer data or leaked breach data to this repository, its tests or issues.
