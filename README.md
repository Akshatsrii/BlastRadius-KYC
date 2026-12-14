# BlastRadius KYC

> If this employee account is compromised today, what customer data gets exposed?

BlastRadius KYC finds sensitive Indian KYC data sitting in mailboxes and scores the exposure, so it can be cleaned up **before** an account is compromised.

**Status:** early development.

## Why

In July 2026, Bank of Baroda said a compromised employee email account led to unauthorised access to certain data. This project explores how to reduce what any single account can expose.

It is an independent student project, not affiliated with any bank.

## Features

- [x] Detect Aadhaar (with Verhoeff checksum, space/hyphen formats, and order-number prefix filtering), PAN (case-insensitive) and passwords (`:`, `=`, `-`, `hai`/`is` connectors)
- [x] Weighted risk score
- [x] `POST /scan` API that never returns the raw values
- [x] MongoDB scan history (`employeeId`, `risk`, `{ type, weight }` only) and `GET /risk` ranking
- [ ] Encrypted storage (AES-256-GCM)
- [x] Authentication and role-based access (`scanner` vs `admin`, JWT + Argon2 + login rate limiting)
- [x] Tamper-evident HMAC hash-chain audit log (`GET /audit/verify` for `admin`, never logs request bodies)
- [x] React dashboard (admin login + employee risk exposure table via Vite proxy)
- [x] Synthetic evaluation suite (`evaluate.js`) measuring per-type precision and recall
- [x] GitHub Actions CI workflow (`.github/workflows/test.yml`)
- [ ] Docker Compose runtime verification (`Dockerfile`, `docker-compose.yml` added; run `docker compose up --build` locally to verify)
- [ ] OCR for scanned KYC documents (standalone `ocr.js` prototype tested; preprocessing + API integration planned)
- [x] Fix suggestions with human approval (`GET /tasks`, `POST /tasks/:id/approve`, plus dashboard approval table)

## Demo

- Demo video: *(add 2-minute walkthrough link here)*
- Screenshots: *(add 2 dashboard screenshots here — exposure table & pending fix approvals)*

## Quick start

```bash
npm install
cd client && npm install && cd ..
cp .env.example .env   # set separate 32+ char JWT_SECRET and AUDIT_KEY, plus MONGO_URI
npm test
node evaluate.js
node seed.js scanner1 MyLongPass123 scanner
node seed.js admin1 MyLongPass456 admin
npm start
```

Or run API + MongoDB via Docker Compose:

```bash
docker compose up --build
docker compose exec api node seed.js admin1 MyLongPass456 admin
```

In a second terminal, start the React dashboard:

```bash
cd client && npm run dev
```

1. Login as `scanner1` (`POST /login`) to get a bearer token.
2. Scan text with the `scanner` token:

```bash
curl -X POST http://127.0.0.1:3000/scan \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <SCANNER_TOKEN>" \
  -d '{"employeeId":"emp-1","mails":["PAN ABCDE1234F"]}'
```

Expected response:

```json
{ "risk": 7, "findings": [{ "type": "PAN", "weight": 7 }] }
```

3. Login as `admin1` in the React dashboard (or `POST /login` + `GET /risk`) to view ranked employee exposure, approve pending fix tasks (`GET /tasks`, `POST /tasks/:id/approve`), and verify audit log integrity (`GET /audit/verify`). Re-scan after remediation to confirm risk drops.

## Tech stack

Current: Node.js, Express, MongoDB (Mongoose), JWT, Argon2, express-rate-limit, React (Vite), Tesseract.js + Sharp (`ocr.js` prototype), GitHub Actions.
Planned: Deskewing + OCR API integration, Redis + BullMQ, LLM with RAG, Docker Compose verification.

## OCR Prototype Results (`node ocr.js <image>`)

Tested on 3 synthetic images containing `"PAN ABCDE1234F"` before and after `sharp` preprocessing (`.rotate().resize({ width: 2000 }).grayscale().normalize().sharpen()`; raw OCR text is never logged or saved):

| Image Condition | Before (Raw) | After (`sharp`) |
| :--- | :---: | :---: |
| Clean high-contrast screenshot | `Confidence: 91`, `['PAN']` | `Confidence: 91`, `['PAN']` |
| Tilted (14°, lower contrast) | `Confidence: 0`, `[]` | `Confidence: 0`, `[]` |
| Blurry & low-light | `Confidence: 0`, `[]` | `Confidence: 78`, `['PAN']` |

`sharp` contrast normalization + upscaling + sharpening recovered the blurry/low-light image (`0` → `78`, `PAN` found), whereas EXIF `.rotate()` does not deskew arbitrary tilt angles (`14°` still missed) and OCR can still confuse `0`/`O` or `1`/`I`.

## Limitations

- Pattern matching misses reworded or obfuscated secrets and can raise false positives.
- Risk weights are assumptions and have not been validated.
- Audit hash chain uses unique `seq` numbers with up to 5 duplicate-key retries for multi-server safety (high write contention could still exhaust 5 retries), and cannot detect truncation of the newest tail entries without an external anchor.
- This does not prevent account compromise. MFA and monitoring are still needed.

## Data safety

Use **synthetic data only**. Never add real customer data or leaked breach data to this repository, its tests or issues.
