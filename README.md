# BlastRadius

> **"If this employee account is compromised today, what customer data leaks?"**

BlastRadius is a pre-breach Data Security Posture Management (DSPM) prototype designed around Indian banking & KYC workflows. Instead of waiting for a breach to discover what was sitting in mailboxes and shared drives, it scans accounts beforehand, scores exposure risk, maps downstream access, and guides safe, approval-gated remediation.

> [!NOTE]
> **Security Rule:** Raw PII (Aadhaar, PAN, phone numbers, credentials) is **never** returned by the API, stored in the database, or sent to an LLM. Only masked values (`XXXX-XXXX-9012`, `XXXXX1234X`), types, and locations are kept.

---

## What's Built (v0.1 — Current)

Right now, the repository contains the **Authenticated Scan API, RBAC, Unit Tests & MongoDB Persistence**:

- [x] **Stateless PII & Secret Scanner** ([scanner.js](scanner.js)):
  - Detects Verhoeff-validated `AADHAAR` (weight `10`), `PAN` (weight `7`), and `PASSWORD` (`:`, `=`, `-` formats, weight `15`).
  - Deduplicates repeated findings across inputs and returns **only** `{ type, weight }` — raw values are never returned or stored.
- [x] **JWT Auth, Argon2 & Role-Based Access Control** ([app.js](app.js), [models/User.js](models/User.js), [seed.js](seed.js)):
  - `POST /login` with Argon2id password verification and rate limiting (10 req / 15 min), returning a 1h HS256 JWT.
  - `POST /scan` restricted to `scanner` role (`401` if unauthenticated, `403` if wrong role).
  - `GET /risk` restricted to `admin` role, returning each employee's latest risk score sorted highest-risk first.
- [x] **MongoDB Storage** ([server.js](server.js), [models/Scan.js](models/Scan.js)):
  - Persists **only** `employeeId`, `risk`, and finding `{ type, weight }` (never raw mail text or PII).
- [x] **Tests** ([app.test.js](app.test.js), [scanner.test.js](scanner.test.js)):
  - Verified with `npm test` (`node --test`): scanner edge cases, `401`/`403` role guards, and zero raw-PII leak checks.

### Quick Start (Current Prototype)

```bash
npm install
cp .env.example .env   # set JWT_SECRET (min 32 chars) and MONGO_URI
npm test
node seed.js scanner1 MyLongPass123 scanner
node seed.js admin1 MyLongPass456 admin
npm start
```

1. Login as `scanner1` (`POST /login`) → use token on `POST /scan` (`{ "employeeId": "emp-1", "mails": ["PAN ABCDE1234F"] }`).
2. Login as `admin1` (`POST /login`) → use token on `GET /risk` to view ranked employee risk scores.

Expected response (no raw PAN exposed):

```json
{
  "risk": 7,
  "findings": [
    {
      "type": "PAN",
      "weight": 7,
      "masked": "XXXXX1234X",
      "mailIndex": 0
    }
  ]
}
```

---

## Planned Architecture & Roadmap

The full MERN + AI system will be built incrementally on top of this scanner:

- [ ] **Week 1–2:** Synthetic Indian banking mailbox & KYC dataset generator + precision/recall evaluation suite (including tricky edge cases like `pwd - abc123`).
- [ ] **Week 3–4:** MongoDB storage (masked metadata & encrypted locations), Express REST API, authentication & RBAC.
- [ ] **Week 5–6:** React dashboard showing per-employee blast radius scores and exposure graphs (files/systems reachable from an account).
- [ ] **Week 7–8:** Background scanning pipeline with Redis + BullMQ and Tesseract OCR for scanned Indian KYC documents (Hindi + English).
- [ ] **Week 9–10:** Policy RAG (LangChain.js + MongoDB Vector Search) for retention-policy-backed remediation plans, human-in-the-loop fix approvals, re-scan verification, and Docker deployment.

---

## Tech Stack (Target)

| Layer | Technology | Status |
| :--- | :--- | :--- |
| API & Scanner | Node.js, Express | Built (v0.1) |
| Database | MongoDB | Planned |
| Background Queue | Redis, BullMQ | Planned |
| Scanned KYC OCR | Tesseract OCR | Planned |
| Policy RAG & Fixes | LangChain.js, MongoDB Vector Search, LLM API | Planned |
| Frontend Dashboard | React | Planned |
| Deployment | Docker | Planned |

---

## Disclaimer

This project uses **only synthetic / dummy data** (fake employees, fake mailboxes, fake Aadhaar/PAN strings) for demonstration and testing. Never scan, download, or use real leaked breach data.
