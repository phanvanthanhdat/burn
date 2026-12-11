# LienForge

> **Self-Hosted Construction & Commercial Mechanics Lien Waiver, Statutory Notice-to-Owner (NTO) Deadline Radar, AIA G702/G703 Progress-Billing Retainage Ledger & Zero-Leakage Subcontractor Waiver Exchange Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces Levelset / Procore Pay ($15k–$75k/yr + draw fees), Oracle Textura, GCPay & Built Technologies**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$49–$169/mo** (flat, unlimited projects, subcontracts, waivers & draws — **0% draw/payment fee**) | General Contractors (GCs), Commercial Developers, Construction CFOs & Subcontractor Finance Teams |
| **Self-Hosted Pro License** | **$289 one-time** (air-gapped single container) | Multi-State Developers, Construction Lenders, Title Companies & Commercial Real Estate Asset Managers |

---

## Core Capabilities

1. **50-State Statutory Mechanics Lien Engine & Subcontract Linter (`src/statute-engine.js`)**
   - Covers core commercial construction states with authentic statutory rules (`CA` Cal. Civ. Code §§8132–8138/8200, `TX` Tex. Prop. Code Ch. 53 / HB 2237, `FL` Fla. Stat. Ch. 713, `NY` N.Y. Lien Law §34 & 5% Prompt Payment Retainage Cap, `IL` 770 ILCS 60/5 Sworn Statement, `GA` O.C.G.A. §44-14-366, `AZ` A.R.S. §33-992.01 120% Estimate Tolerance, `MS` Miss. Code Ann. §85-7-433 Mandatory Notarization).
   - Deterministic Preliminary Notice (NTO) & Lien-Filing Deadline Calculator (including Notice of Completion shortening windows).
   - Static Subcontract Compliance Linter (`HTTP 409 SUBCONTRACT_LINT_BLOCKED`) blocking illegal advance "no-lien" clauses, retainage exceeding state caps (e.g., >5% in NY/MS), non-statutory waiver templates in mandatory states, and missing Illinois §5 Sworn Statement clauses.
2. **Exact `BigInt` AIA G702/G703 Progress Billing, Retainage & Statutory Waiver Guard (`src/billing-engine.js`)**
   - Zero-drift integer-cent G702 math (`scheduledValue`, `completedPrev`, `completedThisPeriod`, `storedMaterials`, `cumulativeRetainage`, `currentPaymentDue`, `balanceToFinish`), blocking over-billing (`422 OVER_BILLING_EXCEEDS_CONTRACT_SUM`) and enforcing Illinois §5 Sworn Statement refs (`422 SWORN_STATEMENT_REQUIRED`).
   - Certified Mail RRR enforcement for Preliminary Notices (`422 CERTIFIED_MAIL_REQUIRED`) + Dual-Control SoD Ed25519 **`LFNW1`** certification.
   - **Hard Statutory Waiver Guards**: blocks `UNCONDITIONAL_PROGRESS` / `UNCONDITIONAL_FINAL` before payment clears escrow (`409 UNCONDITIONAL_BEFORE_PAYMENT`), enforces exact state statutory form codes (`422 INVALID_STATUTORY_WAIVER_FORM`), mandates notarization in Mississippi (`422 NOTARIZATION_REQUIRED`), blocks dollar mismatches (`422 WAIVER_AMOUNT_MISMATCH`), and enforces Dual-Control SoD Ed25519 **`LFWV1`** approval (`409 SELF_APPROVAL_FORBIDDEN`).
3. **Lender Draw Assembly, Lower-Tier Cascade Gate, Balanced GAAP JEs & Radar (`src/draw-engine.js`)**
   - **Lower-Tier Sub-Sub & Supplier Waiver Cascade Gate (`409 LOWER_TIER_WAIVER_MISSING`)**: blocks lender draw certification if any active Tier-2 subcontractor or supplier under a Tier-1 pay app lacks an approved waiver (unless covered by an approved `JOINT_CHECK_LOWER_TIER` **`LFWA1`** exception).
   - **Active Mechanics Lien Claim & Bond-Off Registry**: active recorded liens block draw certification (`409 ACTIVE_LIEN_CLAIM_BLOCK`) until bonded off / released or covered by a `SURETY_BOND_OFF` **`LFWA1`** waiver.
   - Strictly balanced Construction AP & Retainage GAAP Journal Entries (`DR 1510 CIP` / `CR 2120 Retainage Payable` / `CR 2010 AP`, `Total Debits === Total Credits`).
   - Dual-Control SoD Draw Certification & Lock (**`LFDR1`**, `423 DRAW_LOCKED`), Global Lender/Title Audit Freeze (`423`), ERP / Lender Draw Release Gate (`HTTP 451` Express middleware / CLI exit `0`/`2`), and 24-Hour Cooldown Posture Radar (**`LFPS1`**, `429`).
4. **Zero-Leakage Subcontractor Waiver Portal (`/portal`, `LFSP1`) & 1-Line Shadow-DOM Title Clearance Widget (`/widget.js`)**
   - Salted-scrypt PIN authentication issuing HMAC-SHA256 `LFSP1` bearer tokens with instant JTI revocation (`401 PORTAL_TOKEN_REVOKED`) and strict single-subcontract isolation (`403 PORTAL_SUBCONTRACTOR_ISOLATION`).
5. **Enterprise Security & 7-Year Construction Title Evidence Vault**
   - 6-role state-scoped RBAC (`ADMIN`, `CONSTRUCTION_CFO`, `LEGAL_COUNSEL`, `PROJECT_CONTROLLER`, `STATE_COMPLIANCE_MGR` [CA-only isolation], `AUDITOR`).
   - 7-Year AES-256-GCM AAD Sworn Statement & Waiver Vault (KEK rotation, tamper detection `422`, legal hold `409`, crypto-shredding `410`), dual-key Ed25519 JWKS rotation, protocol-first + obfuscated-IP + hex IPv4-mapped IPv6 SSRF guard, dual-secret HMAC webhooks with replay, live SSE, raw UTF-8 BOM CSVs with Excel formula neutralization, authentic AIA G702 Lender Draw Text Dossier with SHA-256 digest, XSS-safe A4 Audit Pack HTML, Prometheus `/metrics`, and tamper-evident SHA-256 audit log chain.

---

## Quick Start

```bash
# Start LienForge (default port 3084, zero dependencies)
node products/84-lienforge/src/server.js

# Run the full 60-test automated verification suite
node --test products/84-lienforge/tests/lienforge.test.js
```

- **Command Studio**: `http://localhost:3084/`
- **Subcontractor Waiver Portal**: `http://localhost:3084/portal` (Demo Invite: `inv_demo_sub_ca`, PIN: `618429`)
- **Ed25519 JWKS**: `http://localhost:3084/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3084/metrics`

---

## SDK & Async CLI

```js
const {
  LienForgeClient,
  verifyNtoCertificate,
  verifyLienWaiverCertificate,
  verifyDrawPackageCertificate,
  requireDrawWaiversCleared,
  lienForgeWebhookMiddleware,
} = require('./sdk/index');

const lf = new LienForgeClient({ baseUrl: 'http://localhost:3084', apiKey: 'lf_admin_key' });
const gate = await lf.getDrawGate({ projectCode: 'PRJ-CA-2026-01', drawNumber: 1 });
```

```bash
# Lender / ERP Draw Release Gate (exit 0 = PASS, exit 2 = BLOCKED)
node bin/lienforge.js draw-gate --project-code=PRJ-CA-2026-01 --draw=1 --url=http://localhost:3084
node bin/lienforge.js deadlines --state=CA --role=TIER1_SUB --first-date=2026-10-01
node bin/lienforge.js lint-subcontract --state=NY --retainage-bps=1000
node bin/lienforge.js verify-cert <LFDR1_TOKEN> --prefix=LFDR1
```
