# ReachForge

**Self-Hosted EU REACH SVHC, RoHS 3 (2015/863), ECHA SCIP & US TSCA/PFAS Chemical Substance Compliance Studio, Homogeneous-Material PPM Engine, IPC-1752A FMD Ledger & Zero-Leakage Supplier Chemical Portal**

> **Zero External Dependencies (`Node.js 18+` built-ins only)** • **$0–$5/mo OpEx** • **Target Pricing:** $39–$149/mo Flat Team SaaS or $269 Self-Hosted Pro License (Zero Per-Part / Per-CAS Surcharge — replacing Assent Compliance, Sphera Product Compliance, ComplianceXL & Enhesa).

---

## Core Regulatory Capabilities

1. **Exact `BigInt` Homogeneous-Material PPM & O5A Article Engine (`src/substance-engine.js`)**
   - Official **CAS Registry Number check-digit verification** (`NNNNNNN-NN-C`) rejecting malformed or corrupted CAS numbers before ingestion.
   - Zero floating-point drift using integer microgram (`ug`) -> `PPM` (`1,000,000` scale) & `PPB` (`1,000,000,000` scale) half-up `BigInt` arithmetic.
   - **EU RoHS 3 (2011/65/EU + Delegated Directive 2015/863)**: All 10 restricted substances with exact `1000 ppm` limit and strict `100 ppm` (`0.01% w/w`) Cadmium limit evaluated per homogeneous material.
   - **RoHS Annex III Exemption Expiry Radar**: Tracks active, expiring-soon (`<=90d`), renewal-pending grace, and expired exemptions (`6(c)`, `7(c)-I`, `15(a)`). Expired exemptions deterministically block market release.
   - **EU REACH SVHC "Once an Article, Always an Article" (O5A — ECJ Case C-106/14)**: Evaluates `0.1% w/w` (`1000 ppm`) at the component article level, triggering REACH Art. 33 communication and ECHA SCIP notification bands.
   - **EU REACH Annex XVII Restrictions**, **US EPA TSCA Section 6(h) PBT Bans** (`PIP (3:1)`, `DecaBDE`, `2,4,6-TTBP`, `HCBD`, `PCTP`), and **PFAS Governance** (EU POPs `25 ppb` limit for PFOA/PFHxS + US EPA TSCA §8(a)(7) PFAS reporting).
   - **IPC-1752A Class C / Class D Full Material Disclosure (FMD) Linter**: Enforces `<= 50 bps` (`0.50%`) mass-balance reconciliation and CAS integrity.

2. **Dual-Control Separation of Duties & Cryptographic Certificates (`src/fmd-engine.js`, `src/scip-engine.js`, `src/security.js`)**
   - Offline-verifiable **Ed25519 (`EdDSA`)** certificates backed by dual-key rotating `/.well-known/jwks.json`:
     - `RFSB1` — Regulated Substance Rule Certification
     - `RFFM1` — IPC-1752A Full Material Disclosure Certification
     - `RFSC1` — ECHA SCIP IUCLID & EU RoHS 3 DoC Certification
     - `RFWA1` — Dual-Control Chemical Compliance Waiver
     - `RFPS1` — 24h-Cooldown Compliance Posture Radar Attestation
   - **Strict SoD (`HTTP 409`)**: Submitter/requester cannot self-certify or self-approve.
   - **Region Governance Freeze (`HTTP 423`)**: Instantly locks certifications and waivers during ECHA/market-surveillance audits.

3. **Zero-Leakage Supplier Chemical Portal (`/portal`) & 7-Year AES-256-GCM AAD Vault (`src/vault-engine.js`)**
   - Salted-scrypt PIN login issuing HMAC-SHA256 `RFSP1` session tokens with instant JTI revocation.
   - Suppliers can only see their own requested parts, submit IPC-1752A FMDs, and upload ISO/IEC 17025 lab test evidence — zero cross-supplier or BOM leakage.
   - Per-supplier wrapped DEKs, zero-downtime Master KEK rotation, AES-256-GCM AAD tamper detection (`422`), statutory legal hold (`409`), and cryptographic shredding (`410`).

4. **Enterprise Integration Suite**
   - **Official Zero-Dependency SDK (`sdk/index.js`)**: `ReachForgeClient`, offline Ed25519 verifiers, `requireChemicalComplianceCleared` Express middleware (`HTTP 451` on blocked SKU), and `reachForgeWebhookMiddleware` (`HTTP 401` on invalid dual-secret HMAC signature).
   - **Official Async CLI (`bin/reachforge.js`)**: `status`, `validate-cas`, `calc-ppm`, `check-exemption`, `lint-fmd`, `market-gate` (CI/ERP gate exit `0` PASS / `2` BLOCKED), `verify-cert`.
   - **Exports (`src/exporters.js`)**: Raw UTF-8 BOM CSV exports with Excel formula-injection neutralization, ECHA IUCLID6 SCIP JSON export, and XSS-safe printable A4 EU RoHS 3 DoC & REACH SCIP HTML pack.
   - **1-Line Shadow-DOM Public Posture Widget (`public/widget.js`)**: Embeddable chemical compliance status badge with zero internal PII leakage.

---

## Quick Start

```bash
cd products/89-reachforge
node src/server.js
```

Open:
- **7-View Compliance Command Studio**: `http://127.0.0.1:3089/`
- **Zero-Leakage Supplier Chemical Portal**: `http://127.0.0.1:3089/portal` (Demo invite: `RF-NORDIC-2026`, PIN: `892026`)
- **Public JWKS**: `http://127.0.0.1:3089/.well-known/jwks.json`

## Verification

```bash
node --test tests/reachforge.test.js
```
