# BreachForge — Self-Hosted 72-Hour GDPR Art. 33 / VN PDPD / SEC 4-Day Security Breach Assessment & Notification Countdown Studio

**BreachForge** is a zero-dependency, single-container Node.js 18+ commercial security breach response platform that replaces **$18,000–$45,000/yr** legacy incident-reporting suites (**BreachRx**, **RadarFirst**, **OneTrust Incident Response**) with a self-hosted studio running at **$0–$5/mo OpEx**.

> **Monetization:** `$39–$129/mo Flat SaaS` or `$249 Self-Hosted Pro License (one-time)` | **Runtime:** Node.js 18+ (0 external npm packages)

---

## Why Teams Buy BreachForge

When a security incident hits, legal, DPO, and CISO teams face overlapping statutory clocks across multiple jurisdictions—with heavy fines for missing deadlines or failing to document non-reportable decisions under **GDPR Article 33(5)**:

| Regime | Statutory Deadline | Key Capabilities Built into BreachForge |
|---|---|---|
| **EU GDPR (Art. 33 / Art. 34)** | **72 hours** from awareness | Mandatory Art. 33(5) internal breach register, ENISA harm scoring, Encryption Safe Harbor, Art. 34 subject notice batches |
| **Vietnam PDPD (Decree 13/2023/ND-CP Art. 23)** | **72 hours** from detection | MPS A05 Form 03-VPCP structured dossier, mandatory late-filing delay explanation enforcement |
| **US SEC Form 8-K (Item 1.05)** | **4 business days** from materiality | Exact UTC US business-day calculator skipping weekends & US Federal Holidays + DOJ National Security Delay extension |
| **EU NIS2 Directive (Art. 23)** | **24h** Early Warning → **72h** Notice → **30d** Final Report | Full 3-stage CSIRT countdown tracking |
| **US HIPAA (45 CFR § 164.404-408)** | **60 calendar days** | Unsecured PHI safe harbor & `>=500` OCR/media notice detection |
| **UK GDPR (ICO)** | **72 hours** | ICO filing receipts & Art. 33(5) register |
| **California CCPA / CPPA** | **45-day SLA guardrail** (`>500` CA AG sample notice) | Unencrypted PII check & CA AG threshold trigger |
| **Singapore PDPA (Sec. 26D)** | **3 calendar days** | PDPC significant-scale (`>=500`) threshold check |

---

## Key Commercial Features

1. **Multi-Jurisdiction Statutory Breach Clock Engine (`src/jurisdiction-engine.js`)**
   - Exact UTC hour, calendar-day, multi-stage (NIS2 24h/72h/30d), and US Federal Holiday-aware business-day math (SEC Form 8-K 4 business days).
   - Live status classification (`ON_TRACK`, `WARNING`, `URGENT`, `OVERDUE`, `FILED_ON_TIME`, `FILED_LATE`, `NOT_REPORTABLE`).
2. **Deterministic ENISA Harm-Threshold Risk Scorer & Encryption Safe Harbor**
   - Weighted risk engine scoring data sensitivity, affected subject volume, CIA triad & exfiltration vector, containment, and automatic **AES-256 Encryption Safe Harbor** reduction when KMS keys remain uncompromised.
3. **Dual-Control Segregation of Duties for Non-Reportable Closures (`BFAC1`)**
   - Closing an incident as non-reportable under GDPR Art. 33(5) requires two independent actors (Step 1: Proposal, Step 2: Independent Approval — self-approval blocked with `409 SELF_APPROVAL_FORBIDDEN`) and seals an offline-verifiable **Ed25519 `BFAC1`** certificate.
4. **Cryptographically Sealed Filings (`BFNR1`), Subject Notices (`BFSN1`), Forensics (`BFFC1`) & Posture (`BFPR1`)**
   - Native Node.js **Ed25519** signing with zero-downtime dual-key rotation exposed at `/.well-known/breachforge-keys.json`.
   - Late regulator filings enforce mandatory GDPR Art. 33(1) / VN PDPD Art. 23 `delayExplanation` (`400 DELAY_EXPLANATION_REQUIRED`).
5. **AES-256-GCM AAD-Bound Forensics Chain-of-Custody Vault (`src/forensics-vault.js`)**
   - Stores SIEM log extracts, IOC manifests, and privileged counsel memos encrypted at rest with AAD binding (`bf-evidence:<incidentId>:<evidenceId>`), immutable SHA-256 custody transfer ledger, Legal Hold deletion locks (`409 LEGAL_HOLD_ACTIVE`), and zero-downtime vault KEK re-wrap rotation.
6. **Zero-Leakage External Counsel & Regulator Portal (`BFCP1` + scrypt PIN + JTI Revocation)**
   - Share a single scoped incident dossier with external privacy counsel or regulators without exposing internal API keys, raw encrypted forensics blobs, vault KEKs, webhooks, or other workspace incidents.
7. **7-View War Room Studio UI + 1-Line Shadow-DOM Readiness Widget + Exports**
   - Strict CSP hygiene (`script-src 'self'; style-src 'self'`, zero inline scripts/styles/handlers).
   - Printable **A4 Regulator Breach Dossier HTML**, **A4 GDPR Art. 33(5) Breach Register HTML**, Structured JSON Filing Bundle, **Formula-Safe UTF-8 BOM CSVs**, and **Prometheus `/metrics`**.
   - **SSRF-Guarded Dual-Secret HMAC Webhooks** (`X-BreachForge-Signature` & `X-BreachForge-Signature-Next`), **24h-Cooldown SLA Sweep**, **SSE Live Stream**, and **Tamper-Evident SHA-256 Audit Chain**.

---

## Quick Start

```bash
# Start BreachForge Studio on http://127.0.0.1:3941
node src/server.js

# Run full 30-test automated verification suite
node --test tests/breachforge.test.js
```

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `BREACHFORGE_PORT` | `3941` | HTTP server port |
| `BREACHFORGE_HOST` | `127.0.0.1` | Bind host |
| `BREACHFORGE_DATA_FILE` | `./data/breachforge.json` | Atomic JSON persistence path |
| `BREACHFORGE_DEMO_MODE` | `true` | Set to `false` in production to disable `/api/demo/credentials` |
| `BREACHFORGE_ALLOW_LOOPBACK_WEBHOOKS` | `false` | Strictly keep `false` in production (SSRF defense) |

---

## Official Zero-Dependency SDK & Express Middlewares

```js
const {
  BreachForgeClient,
  verifyCertificateOffline,
  requireBreachReadinessGate,
  breachForgeWebhookMiddleware
} = require('./sdk');

const client = new BreachForgeClient({
  baseUrl: 'http://127.0.0.1:3941',
  apiKey: process.env.BREACHFORGE_API_KEY
});

// Express middleware returning HTTP 451 if overdue statutory breach clocks exist
app.use('/api/release', requireBreachReadinessGate(client));

// Timing-safe dual-secret HMAC webhook verification
app.post('/webhooks/breachforge', breachForgeWebhookMiddleware(process.env.WH_SECRET), handler);

// Offline Ed25519 certificate verification (air-gapped)
const jwks = await client.getJwks();
const check = verifyCertificateOffline(filing.certificate, jwks, 'BFNR1');
```

## Official CLI (`bin/breachforge.js`)

```bash
node bin/breachforge.js status --url http://127.0.0.1:3941
node bin/breachforge.js readiness-gate --url http://127.0.0.1:3941 --key bf_adm_...
node bin/breachforge.js export-dossier inc_prod_oauth --out dossier.html --key bf_adm_...
node bin/breachforge.js verify-cert "<BFNR1_CERT>" --typ BFNR1 --url http://127.0.0.1:3941
```

## 1-Line Embeddable Trust Widget

```html
<script src="https://breachforge.yourcompany.com/widget.js" data-breachforge-url="https://breachforge.yourcompany.com"></script>
```
