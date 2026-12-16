# BlastRadius KYC

> If this employee account is compromised today, what customer data gets exposed?

BlastRadius KYC finds sensitive Indian KYC data sitting in mailboxes and scores the exposure, so it can be cleaned up **before** an account is compromised.

**Status:** early development.

## Why

In July 2026, Bank of Baroda said a compromised employee email account led to unauthorised access to certain data. This project explores how to reduce what any single account can expose.

It is an independent student project, not affiliated with any bank.

## Features

- [x] Detect Aadhaar (Verhoeff checksum), PAN, passwords
- [x] Weighted risk score
- [x] JWT login, admin/scanner roles, Argon2id passwords
- [x] `POST /scan` returns only finding types, never raw values
- [x] Per-employee risk list (`GET /risk`)
- [x] Audit log with HMAC hash chain (`GET /audit/verify`)
- [x] Fix tasks with admin approval, verified by rescan (`pending` -> `approved` -> `verified` or reopened to `pending`)
- [x] React dashboard
- [x] GitHub Actions CI (`.github/workflows/test.yml`)
- [ ] Docker Compose runtime verification (`Dockerfile` and `docker-compose.yml` added; not yet run against a live local Docker daemon)
- [ ] OCR for scanned documents (experimental, see `ocr.js`)
- [ ] LLM reminder draft assistant (`assist.js` + `POST /tasks/:id/draft` added; live Anthropic API call pending `ANTHROPIC_API_KEY` in `.env`)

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

Or run the end-to-end synthetic flow script (with the server running):

```bash
node demo.js
```

## Evaluation

`node evaluate.js` and `node evalset.js evalset.json` measure per-type precision and recall on synthetic cases:

- On the 15-case starter `evalset.json` (covering dot-separated Aadhaar, space-separated PAN, and bare `password <secret>`), recall improved from `0.67` across all three types (precision `1.00`) to `1.00` after updating `scanner.js`.
- Because these cases were written alongside the regex fixes, the numbers are optimistic. Replace or expand `evalset.json` with 30+ unseen examples written by someone else for an independent score.

## OCR prototype (`node ocr.js <image>`)

Tested on 3 synthetic images containing `"PAN ABCDE1234F"` before and after `sharp` preprocessing (raw OCR text is never logged or saved):

| Image Condition | Before (Raw) | After (`sharp`) |
| :--- | :---: | :--- |
| Clean high-contrast screenshot | `Confidence: 91`, `['PAN']` | `Confidence: 91`, `['PAN']` |
| Tilted (14°, lower contrast) | `Confidence: 0`, `[]` | `Confidence: 0`, `[]` |
| Blurry & low-light | `Confidence: 0`, `[]` | `Confidence: 78`, `['PAN']` |

## Known limitations

- Pattern matching only. Reworded or obfuscated secrets are missed.
- Risk weights are assumptions, not validated.
- The audit chain uses unique `seq` numbers with up to 5 duplicate-key retries (high write contention can exceed 5 retries) and detects edits or deletions in the middle of the log, not truncation at the end.
- A rescan with only some mails can wrongly mark a task as verified. Each scan is assumed to cover the whole mailbox.
- Cleanup is simulated. The tool does not delete real mail.
- OCR preprocessing via `sharp` does not deskew tilted photos (`14°` still missed) and can confuse `0`/`O` or `1`/`I`.
- Does not prevent account compromise. MFA and monitoring are still needed.

## Demo

- Demo video: *(add 2-minute walkthrough link here)*
- Screenshots: *(add 2 dashboard screenshots here — exposure table & pending fix approvals)*

## Tech stack

Current: Node.js, Express, MongoDB (Mongoose), JWT, Argon2, express-rate-limit, React (Vite), Tesseract.js + Sharp (`ocr.js` prototype), GitHub Actions.
Planned: OCR API integration with deskewing, LLM/RAG policy assistant, Docker Compose verification.

## Data safety

Use **synthetic data only**. Never add real customer data or leaked breach data to this repository, its tests or issues.
