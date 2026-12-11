# VendorForge — Self-Hosted TPRM, Subprocessor Reviews & SaaS Auto-Renewal Kill-Switch

> **Eliminate $12,000–$35,000/yr Vanta TPRM, Drata Vendor Risk, OneTrust Vendorpedia & Vendr contracts.**  
> **Zero-Dependency Node.js 18+ Single-Container | ~$0–$5/mo OpEx | SOC 2 CC9.2, ISO 27001 A.15, GDPR Art. 28 & EU DORA Ready**

---

## Commercial Positioning & Monetization

- **Target Buyers**: B2B SaaS InfoSec, Compliance & Finance teams preparing for SOC 2 CC9.2 / ISO 27001 / EU DORA audits; Mid-Market IT Procurement; Digital Agencies managing client subprocessors.
- **Pricing Model**:
  - **Self-Hosted Pro License**: **$279 one-time** (unlimited vendors, contracts, portals, Ed25519 certificates, white-label subprocessor widget).
  - **Managed Cloud Flat SaaS**: **$49–$149/mo flat** (zero per-vendor or per-seat taxes).
- **Operating Cost**: **$0–$5/mo** (pure Node.js 18+ standard library, atomic JSON persistence, zero external DB or SaaS dependencies).

---

## Key Commercial Capabilities

1. **Deterministic Inherent & Residual Risk Scoring Engine (`src/risk-engine.js`)**:
   - Calculates transparent **Inherent Risk (0–100)** & **Tier (`critical` / `high` / `medium` / `low`)** from Data Classification (`pii`/`financial`/`phi`/`credentials_keys`), Access Privilege (`admin_infra`/`production_code`), Operational Criticality, Subprocessor status, AI/LLM Training Exposure, and Cross-Border Transfers.
   - Calculates **Residual Risk (0–100)** by applying verified non-expired assurance credits (SOC 2 Type II, ISO 27001, GDPR DPA, HIPAA BAA, PenTest, Cyber Insurance) and questionnaire scores while penalizing open/overdue findings and expired certs.
   - **Hard SOC 2 CC9.2 Compliance Gate (`409 COMPLIANCE_GATE_BLOCKED`)**: Blocks approval of Critical/High vendors without verified SOC 2/ISO 27001, subprocessors without a verified GDPR DPA, PHI vendors without HIPAA BAA, or vendors with open Critical findings — unless an **Admin** executes a documented Risk Acceptance Override (`overrideWithRiskAcceptance: true`).

2. **SaaS Auto-Renewal Kill-Switch Radar & Spend Overlap Analytics (`src/contract-engine.js`)**:
   - Exact integer-cent SaaS contract ledger with automatic **`cancelByDate = renewalDate - noticeWindowDays`** computation and urgency buckets (`missed_window`, `critical_14d`, `urgent_30d`, `warning_60d`, `upcoming_90d`, `safe`).
   - **1-Click Signed Kill-Switch Links (`VFRK1`)**: Let department owners `renew`, `renegotiate`, or fire `terminate` (disabling `autoRenew` and logging termination notice) with full audit history.
   - **Duplicate Category Overlap Savings Detector**: Flags categories with ≥2 overlapping paid tools (e.g., two APM tools) and quantifies estimated annual consolidation savings.
   - **Idempotent Sweep Engine (`POST /api/radar/tick`)**: Cooldown-deduplicated alerts for approaching cancel deadlines, missed auto-renewal windows, overdue annual TPRM re-reviews, expiring/expired compliance certificates, and breached finding remediation SLAs.

3. **Zero-Leakage Vendor Self-Assessment Portal & Auto-Grading (`src/assessment-engine.js`, `public/portal.html`)**:
   - Built-in **SOC 2 CC9.2 / SIG-Lite** and **AI / LLM Data Governance Addendum** templates with weighted scoring and `knockout: true` flags.
   - Signed HMAC-SHA256 `VFVA1` portal links with optional **Salted Scrypt PIN Gate** and instant JTI revocation (`POST /api/tokens/revoke`).
   - Submitting a questionnaire automatically grades answers (0–100%), auto-generates tracked Risk Findings with remediation SLAs for failed knockout controls, recalculates residual risk, and triggers webhooks/SSE.
   - **Zero-Leakage Guarantee**: Vendor portals never expose internal notes, SaaS spend, contract terms, other vendors, or internal risk findings.

4. **AES-256-GCM Encrypted Evidence Vault & Native Ed25519 Certificates (`src/security.js`)**:
   - Vendor evidence docs (SOC 2 reports, DPAs, PenTests) are encrypted at rest with **AES-256-GCM + AAD (`vendorId:evidenceId:vN`)** and support zero-downtime vault key rotation (`POST /api/keys/rotate-vault`) that re-wraps all artifacts cleanly.
   - Approving or rejecting a vendor issues a tamper-proof **Native Ed25519 `VFRA1` Review Certificate**, verifiable offline via `/.well-known/vendorforge-keys.json` JWKS with zero-downtime dual-key rotation (`POST /api/keys/rotate-signing`).

5. **Public Subprocessor Directory, 1-Line Shadow-DOM Widget & SOC 2 Evidence Exports (`src/exporters.js`)**:
   - Zero-leakage public directory (`/subprocessors` & `GET /api/public/subprocessors`) and **1-line Shadow-DOM embeddable widget** (`/widget/:slug.js`).
   - Printable **A4 SOC 2 CC9.2 / ISO 27001 A.15 Evidence Pack HTML** (Executive & Public Subprocessor modes), **Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) Formula-Safe CSVs**, **Prometheus `/metrics`**, **Forensic Compliance Bundle JSON**, and a **SHA-256 Hash-Chained Audit Ledger**.

6. **Enterprise Security & Integrations**:
   - Scoped RBAC API Keys (`vfg_adm_`, `vfg_sec_`, `vfg_fin_`, `vfg_pub_`, `vfg_obs_`) with optional `vendorIds` pinning and automatic observer redaction.
   - SSRF-guarded (`169.254.169.254`, private IPv4/IPv6 & IPv4-mapped IPv6 blocked) **Dual-Secret HMAC-SHA256 Webhooks** (JSON, Slack, Discord) with 24h rotation grace and 1-click replay.
   - Real-time **Server-Sent Events (`/api/stream`)**, Official Zero-Dependency **Node.js SDK (`sdk/index.js`)**, and **Async CLI (`bin/vendorforge.js`)**.

---

## Quick Start

```bash
# 1. Start VendorForge (Node.js 18+, zero npm install required!)
node src/server.js

# 2. Open the 7-View TPRM & SaaS Renewal Command Studio
#    http://127.0.0.1:3200
#    Demo Admin Key: vfg_adm_demo_master_key_2026_vendorforge

# 3. Run the 30-Test Automated Verification Suite
node --test tests/vendorforge.test.js
```

### Official CLI Usage

```bash
node bin/vendorforge.js status --url http://127.0.0.1:3200
node bin/vendorforge.js radar --url http://127.0.0.1:3200
node bin/vendorforge.js sweep --url http://127.0.0.1:3200
node bin/vendorforge.js audit-verify --url http://127.0.0.1:3200
```

### Official SDK & Offline Ed25519 Verification

```js
const {
  VendorForgeClient,
  verifyReviewCertificateOffline,
  webhookVerifierMiddleware
} = require('./sdk');

const client = new VendorForgeClient({
  baseUrl: 'http://127.0.0.1:3200',
  apiKey: 'vfg_adm_demo_master_key_2026_vendorforge'
});

const jwks = await client.getJwks();
const { certificates } = await client.listCertificates();
const verified = verifyReviewCertificateOffline(certificates[0].certificate, jwks);
console.log(verified.valid, verified.payload.vendorName);
```
