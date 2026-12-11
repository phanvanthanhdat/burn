# ReleaseForge

> **Self-Hosted CI/CD Release Readiness Gate, Deployment Freeze Calendar, Dual-Control CAB Sign-Off, DORA Metrics Ledger & SOC2 CC8.1 Change Evidence Studio**

Zero-dependency Node.js 18+ single-container commercial product designed for B2B SaaS engineering leaders, DevOps/SRE teams, regulated fintech/healthtech startups, and digital agencies replacing LinearB ($49/dev/mo), Sleuth, and ServiceNow CAB.

---

## Commercial Positioning & Pricing

- **Target Buyers:** Engineering VPs, DevOps/SRE leads, SOC2/ISO27001 compliance leads, regulated B2B SaaS teams (10–250 engineers), and agencies shipping to enterprise clients.
- **Monetization:**
  - **Flat Team SaaS:** `$39 – $119 / month` (unlimited seats — eliminates $49/developer/month DORA & change-control taxes).
  - **Self-Hosted Pro License:** `$249` one-time (single container, zero external DB/Redis required, air-gapped Ed25519 certificate verification).
- **Operating Cost (OpEx):** `$0 – $5 / month` (zero npm runtime dependencies, atomic JSON persistence, Node.js 18+ built-in `crypto` & `http`).

---

## Core Capabilities

1. **HTTP CI/CD Release Readiness Gate (`ALLOW` / `BLOCK`):**
   - Evaluates active deployment freeze windows, mandatory readiness checklist items, rollback runbook presence, service P1 incident locks, and dual-control CAB approval quorum in a single HTTP or CLI call (`exit 0` on `ALLOW`, `exit 1` on `BLOCK`).
2. **Deployment Freeze Calendar & Time-Boxed Break-Glass Overrides:**
   - Supports one-off scheduled freezes (e.g., Q4 Peak Blackout) and recurring weekly freezes (e.g., Friday 20:00 UTC → Sunday 23:59 UTC) scoped by environment and service.
   - Admin-only time-boxed Break-Glass Emergency Override requires written justification + incident ticket reference, and is permanently recorded in the SHA-256 audit ledger.
3. **Deterministic Change Risk Scoring & SOC2 CC8.1 Dual-Control CAB:**
   - Scores every release (`0–100`: `low`, `medium`, `high`, `critical`) based on environment, change type, blast radius, diff size, breaking flag, service criticality, rollback plan presence, and recent failure rate.
   - Enforces **Strict Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`)** — release authors cannot approve their own releases. High/Critical releases automatically require 2 distinct reviewers plus Security/QA specialist sign-off.
4. **Native Ed25519 Release Approval Certificates (`RFGR1`) & JWKS Rotation:**
   - Cryptographically binds `{ releaseId, serviceId, version, commitSha, environment, riskTier, approvers, checklistDigest }` into a compact Ed25519 certificate verifiable **100% offline** via `/.well-known/releaseforge-keys.json` with zero-downtime dual-key rotation.
5. **AES-256-GCM AAD-Bound Encrypted CI Evidence Vault:**
   - Encrypts sensitive SAST reports, CI test logs, and rollback proofs with per-artifact AAD binding (`release:<id>:evidence:<evId>`) and supports zero-downtime Vault KEK re-wrapping rotation.
6. **Real DORA Metrics Ledger & Idempotent Governance Sweep:**
   - Calculates Deployment Frequency, Lead Time for Changes (median & p90), Change Failure Rate, Mean Time to Restore (MTTR), overall DORA tier (`elite`/`high`/`medium`/`low`), per-service breakdown, and SOC2 CC8.1 certification rate.
   - 24h-cooldown governance radar detects stale CAB SLA breaches, unverified rollbacks, and upcoming freezes.
7. **Zero-Leakage Customer Release Notes Portal, 1-Click CAB Sign-Off & Shadow-DOM Widget:**
   - Public or Salted-Scrypt PIN-gated Customer Release Notes Portal (`/portal`) strictly strips internal whisper notes, private emails, vault blobs, and secret hashes.
   - Signed `RFCA1` 1-click CAB approver magic links with instant JTI revocation (`401 TOKEN_REVOKED`).
   - 1-line Shadow-DOM embeddable changelog & freeze status widget (`/widget/:slug.js`).
8. **Enterprise Security & Auditor Exports:**
   - 5 Scoped Service-Pinned RBAC API Key roles (`rlf_adm_`, `rlf_cab_`, `rlf_rel_`, `rlf_ci_`, `rlf_obs_`), SSRF-guarded Dual-Secret HMAC-SHA256 Webhooks (JSON/Slack/Discord + 24h rotation grace + 1-click replay), Live SSE stream (`/api/stream`), Raw UTF-8 BOM formula-safe CSVs, XSS-safe A4 SOC2 CC8.1 HTML Evidence Pack, Prometheus `/metrics`, Forensic JSON Bundle, and SHA-256 tamper-evident audit chain.

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3333)
npm start

# Run automated verification suite (30 tests)
npm test

# Evaluate a CI/CD release gate from CLI
node bin/releaseforge.js gate rel_demo_004 --url http://127.0.0.1:3333 --key rlf_ci_demo_releaseforge_pipeline_key_0004
```

### Official SDK Example

```js
const { ReleaseForgeClient, ciGateAssert, verifyReleaseCertificateOffline } = require('./sdk');

const client = new ReleaseForgeClient({
  baseUrl: 'http://127.0.0.1:3333',
  apiKey: process.env.RELEASEFORGE_API_KEY
});

// 1-line CI/CD pipeline gate (throws if blocked)
const gate = await ciGateAssert({
  baseUrl: 'http://127.0.0.1:3333',
  apiKey: process.env.RELEASEFORGE_CI_KEY,
  releaseId: 'rel_demo_001',
  ciRunId: 'gha-98231'
});

// Air-gapped offline Ed25519 certificate verification
const jwks = await client.getJwks();
const check = verifyReleaseCertificateOffline(certString, jwks, 'RFGR1');
console.log(check.valid, check.payload);
```
