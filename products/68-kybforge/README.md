# KYBForge

**Self-Hosted B2B Know-Your-Business (KYB) Onboarding, UBO & Corporate Registry Verifier, AML Risk Scoring Engine, Periodic Review Radar & Zero-Leakage Counterparty Document Portal**

> Replace **$15,000–$60,000/yr** per-verification KYB SaaS contracts (Middesk, Persona KYB, Alloy, Sumsub) with a single **zero-dependency Node.js 18+** container running at **$0–$5/mo OpEx** with full data residency, BSA 5-year recordkeeping, and offline-verifiable cryptographic attestations.

---

## Why KYBForge Exists

B2B fintechs, payment facilitators, embedded finance platforms, and regulated marketplaces must satisfy **FinCEN CDD Rule (31 CFR §1010.230)**, **FATF Recommendations 10 & 24**, **EU 6AMLD**, and **BSA 5-year recordkeeping** before onboarding or disbursing funds to commercial counterparties. Paying per-business lookup taxes and handing sensitive shareholder passports, formation documents, and tax IDs to third-party clouds creates runaway OpEx and vendor data-custody risk.

KYBForge delivers deterministic corporate identifier verification, multi-layer transitive UBO ownership discovery, FATF/MCC AML risk scoring, Dual-Control SoD onboarding approvals, Perpetual KYC (pKYC) trigger downgrades, and a zero-leakage encrypted counterparty upload portal—out of the box.

---

## Core Capabilities

1. **Multi-Jurisdiction Entity & Tax ID Checksum Verifiers (`src/registry-engine.js`)**
   - **US EIN**: IRS campus prefix validation and zero-serial rejection.
   - **ISO 17442 LEI**: Exact `MOD 97-10` alphanumeric check-digit verification.
   - **Vietnam Enterprise Tax Code (`VN_MST`)**: Official General Department of Taxation (GDT) exact `MOD-11` weighted checksum.
   - **EU/UK VAT**: Country-specific mathematical checksums (`DE`, `FR`, `NL`, `BE`, `PL`, `GB`).
   - **Singapore UEN** & **UK Companies House CRN**: Structural and check-character validators.
   - Registry standing checks (`DISSOLVED` / `STRUCK_OFF` hard blocks), virtual-office/mail-drop address heuristics, and cross-border incorporation mismatch flags.

2. **Multi-Layer Transitive UBO Discovery Graph (`src/ubo-engine.js`)**
   - Exact integer basis-point (`10,000 bps = 100.00%`) ownership DAG supporting direct + multi-hop holding-company aggregation.
   - Enforces **FinCEN CDD 25% (`2500 bps`)** standard threshold and automatically tightens to **10% (`1000 bps`)** for High-Risk EDD entities.
   - Detects ownership cycles (`409`), `>100%` equity overflows (`409`), natural-person-owned-by-entity violations (`400`), missing Control Prong officers, and opaque offshore holding layers.

3. **FATF / BSA AML Risk Scoring & Shell-Company Heuristics (`src/risk-engine.js`)**
   - Scores jurisdiction risk (FATF Blacklist hard-blocks, Greylist, Offshore Financial Centers), High-Risk MCCs (Crypto VASP `6051`, Money Services, Shell Banks), PEP/Sanctioned UBOs, and High-Velocity Shell heuristics (`<90d` incorporation age with `>=$500k/mo` expected volume).
   - Assigns dynamic review cadences (`LOW` 36 months, `MEDIUM` 24 months, `HIGH` 12 months) and mandatory EDD document checklists.

4. **Strict Dual-Control SoD Approval, Risk Waivers & Ed25519 Certificates (`src/application-engine.js`, `src/governance-engine.js`)**
   - Enforces **Separation of Duties** (`409 SELF_APPROVAL_FORBIDDEN`) so submitting analysts cannot self-approve their own KYB packets.
   - Hard-blocks incomplete EDD/UBO CDD packets and statutory prohibited entities (`409 STATUTORY_KYB_BLOCK`).
   - Seals offline-verifiable **Ed25519** certificates (`KYBA1` Approval, `KYBD1` Adverse Rejection/SAR, `KYBW1` Dual-Control Risk Waiver, `KYPS1` Workspace Posture) with zero-downtime dual-key JWKS rotation (`/.well-known/jwks.json`).

5. **Periodic KYB Review Radar & Perpetual KYC (pKYC) Downgrades (`src/radar-engine.js`)**
   - Detects overdue periodic reviews (`app_berlin_saas` pre-seeded demo) and processes material-change pKYC triggers (ownership shift, sanctions hit, standing change), automatically downgrading `APPROVED` entities and blocking the payout/onboarding compliance gate.

6. **AES-256-GCM AAD BSA Vault & Zero-Leakage Counterparty Portal (`/portal`)**
   - Per-artifact random 256-bit DEKs wrapped by rotatable KEKs, AAD-bound to artifact metadata, with mandatory audit-reason decryption guards, ciphertext tamper detection (`422`), 5-year BSA Legal Hold (`409 LEGAL_HOLD_ACTIVE`), and GDPR/retention crypto-shredding (`410`).
   - Salted-scrypt PIN-gated HMAC (`KYCP1`) Counterparty Document Portal with instant JTI revocation (`401 TOKEN_REVOKED`) so counterparties upload formation articles and UBO IDs directly into the encrypted vault without seeing internal AML scores or SAR flags.

7. **7-View KYB Command Studio, 1-Line Widget, Official SDK & Async CLI**
   - Strict CSP (`script-src 'self'; style-src 'self'`, zero inline scripts/styles/handlers/`innerHTML`), live SSE stream (`/api/events`), protocol-first SSRF-guarded dual-secret HMAC webhooks with replay, raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSV exports, printable A4 BSA Audit Dossier HTML, and SHA-256 tamper-evident audit chain.
   - Official zero-dependency SDK (`sdk/index.js`) with Express `requireKybCleared` (`451`) & `kybForgeWebhookMiddleware`, plus async CLI (`bin/kybforge.js`).

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3068)
npm start

# Run 38 automated KYB, UBO, AML & security tests
npm test
```

### Demo Personas (Pre-Seeded)
| Role | API Key | Notes |
|---|---|---|
| Chief Compliance Officer (Admin) | `kb_adm_demo_2026` | Full studio administration, KEK/JWKS rotation |
| Senior KYB Analyst (Reviewer) | `kb_rev_demo_2026` | Submits applications, verifies docs, cannot self-approve |
| MLRO Approver (Reviewer) | `kb_sec_demo_2026` | Dual-control SoD approver for KYB & risk waivers |
| BSA/AML Examiner (Auditor) | `kb_aud_demo_2026` | Read-only compliance inspection & audit exports |

### Demo Counterparty Portal Credentials
- Seeded Application: `app_saigon_pay` (SaigonPay Digital Commerce JSC — 2-layer SG/VN holding UBO graph)
- Counterparty Portal PIN: `482910`

---

## SDK & CLI Examples

```js
const { KYBForgeClient, requireKybCleared, verifyCertificateOffline } = require('./sdk');

const client = new KYBForgeClient({
  baseUrl: 'http://127.0.0.1:3068',
  apiKey: process.env.KYBFORGE_API_KEY,
});

// Express payout/onboarding compliance gate returning HTTP 451 if KYB is unapproved, overdue, or blocked
app.post(
  '/api/payouts',
  requireKybCleared({ client, getApplicationId: (req) => req.body.merchantApplicationId }),
  handler
);
```

```bash
# Offline corporate tax/registry ID checksum verification
node bin/kybforge.js validate-id --type VN_MST --value 0315248910
node bin/kybforge.js validate-id --type EU_VAT --value DE294817367

# Evaluate 25% FinCEN CDD transitive UBO graph
node bin/kybforge.js ubo-check --entity ent_app_saigon_pay

# CI/CD & payout compliance gate (exit 0 = ALLOW, exit 2 = BLOCK)
node bin/kybforge.js kyb-gate --application app_acme_cloud

# Verify any Ed25519 certificate offline against JWKS
node bin/kybforge.js verify-cert --id KYBA1_...
```

---

## Commercial Licensing & Deployment

- **Managed SaaS Tiers:** $49/mo (Fintech Seed — up to 100 entities) | $109/mo (Growth Platform — unlimited UBO graphs & pKYC) | $169/mo (Enterprise Unlimited + Custom Registries)
- **Self-Hosted Pro License:** **$289 one-time** (unlimited business onboardings, unlimited UBO lookups, full source code, zero per-check fees)
- **OpEx:** $0–$5/mo on any Node.js 18+ VPS, Fly.io, Render, or internal Docker host with zero external database dependencies.
