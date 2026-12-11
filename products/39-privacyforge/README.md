# PrivacyForge — Self-Hosted GDPR Art. 30 RoPA, DPIA Risk Studio, Retention Purge Ledger & Cross-Border Transfer Vault

> **Commercial Positioning:** Replaces OneTrust Privacy Automation, TrustArc & Osano ($15,000–$45,000/yr) with a zero-dependency Node.js 18+ single-container privacy governance suite ($0–$5/mo OpEx).  
> **Monetization:** `$39–$129/mo Flat SaaS` or `$249 One-Time Self-Hosted Pro License` (zero per-seat or per-record taxes).  
> **Compliance Coverage:** GDPR Art. 30 (RoPA), Art. 35/36 (DPIA & Prior Consultation), Art. 38(6) (DPO Independence), Chapter V (Schrems II TIA & EU SCC 2021), Art. 5(1)(e) & Art. 17 (Retention & Deletion), UK GDPR, CCPA/CPRA, and **Vietnam PDPD Decree 13/2023 (Art. 25 60-Day Cross-Border Dossier Tracking)**.

---

## Core Capabilities

1. **GDPR Article 30 Record of Processing Activities (RoPA) Register & CI/CD Launch Gate**
   - Enforces Art. 6 lawful basis validation and mandatory Art. 9(2) exemptions for special-category personal data.
   - Automatic EDPB WP248 / Art. 35(3) 9-criteria DPIA trigger evaluation (`systematic_profiling`, `special_category_data`, `large_scale_monitoring`, `vulnerable_subjects`, `dataset_combining`, `innovative_tech`, `cross_border_non_adequate`, `denial_of_service_right`, `high_volume_subjects >= 50k`).
   - Deterministic **Privacy Launch Gate (`GET /api/ropa/:id/launch-gate`)** blocks feature deployment (`451 PRIVACY_GATE_BLOCKED` in Express middleware / exit code `2` in CLI) when mandatory DPIAs, cross-border TIAs, or overdue retention purges are unresolved.

2. **DPIA Risk Assessment Studio (GDPR Art. 35 & Art. 36) with Ed25519 `PFDP1` Certificates**
   - Weighted 5-vector inherent & residual risk scoring (`unauthorized_access`, `unwanted_modification`, `data_loss_unavailability`, `excessive_collection_reidentification`, `unlawful_cross_border_disclosure`) with capped mitigation factors (`<= 0.68`) so residual risk is never falsely zeroed.
   - **GDPR Art. 38(6) Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`)**: Process owners/submitters cannot self-approve their own DPIA.
   - **GDPR Art. 36 Prior Consultation Guard (`409 PRIOR_CONSULTATION_REQUIRED`)**: Critical residual risk (`>= 75`) blocks silent sign-off until residual risk is mitigated or a Supervisory Authority consultation reference is recorded.
   - Seals every approved DPIA with a native **Ed25519 `PFDP1` Certificate** verifiable offline via `/.well-known/privacyforge-keys.json` JWKS.

3. **Cross-Border Transfer Impact Assessment (TIA / SCC) Vault with Ed25519 `PFTR1` Certificates**
   - Built-in EEA/EU + adequacy decision registry (UK, CH, JP, KR, CA, NZ, IL, AR, UY, plus EU-US DPF verification).
   - Evaluates Schrems II supplementary technical & contractual safeguards (`e2e_encryption_customer_keys`, `pseudonymization`, `split_processing`, `tls_in_transit`, `access_transparency_log`).
   - Tracks **Vietnam PDPD Decree 13 Art. 25** 60-day MPS cross-border impact assessment dossier filing deadlines.

4. **Data Retention Purge Ledger, Litigation Legal Holds & Ed25519 `PFRP1` Deletion Certificates**
   - Tracks retention schedules, exact UTC due dates, minimization scores, and automated deletion methods (`hard_delete`, `crypto_shred`, `irreversible_anonymize`).
   - **Litigation Legal Hold Guard (`409 LEGAL_HOLD_ACTIVE`)**: Freezes purges to prevent spoliation of evidence unless an explicit partial bypass documents `recordsRetainedLegalHold > 0`.
   - Dual-control certification (`409 SELF_CERTIFICATION_FORBIDDEN`) issues native Ed25519 `PFRP1` Purge Certificates and advances `nextPurgeDueAt`.

5. **AES-256-GCM AAD-Bound Privacy Evidence Vault + Zero-Downtime Key Rotation**
   - Encrypts signed DPAs, EU SCC annexes, and SQL purge logs using per-document AAD binding (`org:entityType:entityId:docId`).
   - One-click **Zero-Downtime Vault KEK Re-Wrap Rotation** (`POST /api/crypto/rotate-vault-key`) and **Dual-Key Ed25519 JWKS Rotation** (`POST /api/crypto/rotate-signing-key`).

6. **Zero-Leakage PIN-Gated Department Owner Portal (`PFOP1`), 1-Line Shadow-DOM Widget & Enterprise Ops**
   - Scoped `PFOP1` tokens + salted `scrypt` PINs + instant JTI revocation (`/portal`). Strictly isolates departments and strips internal privileged legal memos.
   - 7-View Privacy Governance Command Studio (`/`) with strict CSP (`script-src 'self'; style-src 'self'`, zero inline scripts/handlers).
   - 1-Line Shadow-DOM Privacy Trust Badge Widget (`/widget/:orgSlug.js`).
   - SSRF-guarded outbound webhooks (blocks cloud metadata, private IPv4, link-local & IPv4-mapped IPv6) with 24h dual-secret HMAC rotation & 1-click replay.
   - Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, XSS-safe printable A4 GDPR Art. 30 Regulator Evidence Pack HTML, Prometheus `/metrics`, Forensic JSON Bundle, Real-Time SSE `/api/stream`, and Tamper-Evident SHA-256 Audit Chain.

---

## Quickstart

```bash
cd products/39-privacyforge
npm start
# Studio UI:  http://127.0.0.1:3939/
# Portal UI:  http://127.0.0.1:3939/portal
# JWKS:       http://127.0.0.1:3939/.well-known/privacyforge-keys.json
# Metrics:    http://127.0.0.1:3939/metrics
```

Run automated verification suite (30 tests):

```bash
npm test
```

---

## Official SDK & Express Middleware

```js
const {
  PrivacyForgeClient,
  verifyCertificateOffline,
  requireActivityPrivacyGate,
  privacyForgeWebhookMiddleware
} = require('./sdk');

const client = new PrivacyForgeClient({
  baseUrl: 'http://127.0.0.1:3939',
  apiKey: process.env.PRIVACYFORGE_API_KEY
});

// Block production API endpoints if their RoPA activity fails GDPR Art. 30/35/Ch.V/Retention gates
app.post('/api/ai-scoring/run', requireActivityPrivacyGate(client, 'ROPA-002'), handler);

// Verify inbound PrivacyForge webhooks with timing-safe HMAC-SHA256 + dual-secret rotation grace
app.post('/webhooks/privacyforge', privacyForgeWebhookMiddleware(process.env.PF_WEBHOOK_SECRET), onEvent);

// Offline Ed25519 certificate verification (PFDP1 / PFRP1 / PFTR1 / PFRO1)
const jwks = await client.getJwks();
const check = verifyCertificateOffline(dpia.certificate, jwks, 'PFDP1');
```

## Official Async CLI (CI/CD Privacy Gate)

```bash
node bin/privacyforge.js status --url http://127.0.0.1:3939
node bin/privacyforge.js posture --url http://127.0.0.1:3939 --key $PF_KEY
node bin/privacyforge.js privacy-gate ROPA-002 --url http://127.0.0.1:3939 --key $PF_KEY
node bin/privacyforge.js export-pack --url http://127.0.0.1:3939 --key $PF_KEY --out regulator-pack.html
```

---

## Architecture

- `src/security.js` — RBAC API key generator, `scrypt` PINs, HS256 `PFOP1` tokens + JTI revocation, Ed25519 certs (`PFDP1`/`PFRP1`/`PFTR1`/`PFRO1`), AES-256-GCM AAD vault, IPv4/IPv6 SSRF guard, SHA-256 tamper-evident audit chain
- `src/privacy-engine.js` — GDPR Art. 35 9-criteria DPIA trigger engine, 5-vector residual risk scorer, Art. 36 prior consultation threshold, Schrems II adequacy/TIA calculator, VN PDPD 60-day deadline tracker, retention SLA & minimization scorer
- `src/ropa-engine.js` — RoPA/DPIA/TIA/Retention/Legal Hold/Evidence Vault state machines & Launch Gate evaluator
- `src/compliance-engine.js` — Multi-framework posture scorer, idempotent 24h-cooldown governance sweep, `PFRO1` readiness certificate issuer
- `src/exporters.js` — Raw UTF-8 BOM formula-safe CSV, XSS-safe A4 Regulator Pack HTML, Prometheus metrics, Forensic JSON bundle
- `src/webhook-engine.js` — SSRF-guarded dual-secret HMAC-SHA256 webhook dispatcher & verifier
- `src/sse-hub.js` — Real-time Server-Sent Events broadcast hub
- `src/store.js` — Atomic tmp-write + rename JSON persistence
- `src/seed.js` — Commercial demo dataset (CloudPulse Technologies Ltd.)
- `src/server.js` — Zero-dependency HTTP server, strict CSP, RBAC & Portal routes
- `public/` — 7-View Command Studio (`index.html`, `app.js`, `styles.css`), Zero-Leakage Owner Portal (`portal.html`, `portal.js`), 1-Line Shadow-DOM Widget (`widget.js`)
- `sdk/index.js` — Official Zero-Dependency Node.js SDK + Express Middlewares
- `bin/privacyforge.js` — Official Async CLI
- `tests/privacyforge.test.js` — 30 end-to-end automated tests
