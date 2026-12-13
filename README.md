# BlastRadius

> **"If this employee account is compromised today, what customer data leaks?"**

BlastRadius is a pre-breach Data Security Posture Management (DSPM) prototype designed around Indian banking & KYC workflows. Instead of waiting for a breach to discover what was sitting in mailboxes and shared drives, it scans accounts beforehand, scores exposure risk, maps downstream access, and guides safe, approval-gated remediation.

> [!NOTE]
> **Security Rule:** Raw PII (Aadhaar, PAN, phone numbers, credentials) is **never** returned by the API, stored in the database, or sent to an LLM. Only masked values (`XXXX-XXXX-9012`, `XXXXX1234X`), types, and locations are kept.

---

## What's Built (v0.1 — Current)

Right now, the repository contains the **Scan API, Unit Tests & MongoDB Persistence**:

- [x] **Stateless PII & Secret Scanner** ([scanner.js](scanner.js)):
  - Detects Indian `AADHAAR` (weight `8`, ignores plain order/reference numbers), `PAN` (weight `7`), `PHONE` (weight `4`), `IFSC` (weight `3`), and `PASSWORD` (`:`, `=`, `-` formats, weight `9`).
  - Deduplicates repeated findings across inputs using one-way hashes and masks all detected values before returning results.
- [x] **Express API & MongoDB Storage** ([server.js](server.js), [models/Scan.js](models/Scan.js)):
  - `POST /scan` accepts `{ "employeeId": "emp-1", "mails": ["..."] }`, returns `{ risk, findings }`, and stores **only** `employeeId`, `risk`, and finding `{ type, weight }` in MongoDB (never raw mail text or PII).
  - `GET /risk` returns each employee's latest risk score sorted highest-risk first.
- [x] **Scanner Unit Tests** ([scanner.test.js](scanner.test.js)):
  - Verified with `node --test` (PAN detection, order-number false-positive avoidance, cross-mail deduplication, and `pwd - ...` detection).

### Quick Start (Current Prototype)

```bash
npm install
cp .env.example .env   # add your MongoDB Atlas MONGO_URI (or use local MongoDB)
npm start
```

Test the `/scan` endpoint:

```bash
curl -X POST http://127.0.0.1:3000/scan \
  -H "Content-Type: application/json" \
  -d '{"employeeId":"emp-1","mails":["PAN ABCDE1234F"]}'
```

Check per-employee risk rankings:

```bash
curl http://127.0.0.1:3000/risk
```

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
