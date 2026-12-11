# CBAMForge

> **Self-Hosted EU CBAM (Regulation 2023/956) & UK CBAM Embedded Emissions Ledger, Free-Allocation Phase-Out & Carbon-Price Deduction Engine, 80% Quarterly Certificate Holding Guard & Zero-Leakage Non-EU Installation Supplier Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces CarbonChain, Carbmee, Dubrink, Sphera CBAM & SAP Sustainability Footprint Mgmt ($25k–$100k+/yr Contracts)**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$49–$169/mo** (flat, unlimited CN codes, customs MRNs, non-EU installations & quarterly/annual CBAM declarations — **zero per-supplier or per-CN-code surcharge**) | EU & UK Importers of Iron/Steel, Aluminium, Cement, Fertilizers, Hydrogen & Electricity + Customs Brokers + Non-EU Export Mills (Vietnam, India, Turkey, China, US) |
| **Self-Hosted Pro License** | **$289 one-time** (air-gapped single container) | Industrial OEMs, Steel/Aluminium Importers, Customs Compliance & Trade CFO Teams |

---

## Core Capabilities

1. **Exact `BigInt` EU CBAM (2023/956) & UK CBAM Embedded Emissions Engine (`src/cbam-engine.js`)**
   - **6 Covered Annex I Sectors & CN Code Catalog**: Iron & Steel (`72081000`, `73181595`, `72071114`), Aluminium (`76011000`, `76042100`), Cement (`25231000`, `25232900`), Fertilizers (`31021010`, `28141000`), Hydrogen (`28041000`), and Electricity (`27160000`).
   - **Direct + Indirect + Precursor Mass-Balance SEE Math**: Computes Specific Embedded Emissions in exact integer `gCO2e/kg`, enforces EU Annex II indirect-emission exclusions (Steel/Aluminium/Hydrogen) vs UK CBAM all-sector indirect coverage, rolls up multi-tier precursor emissions, and exempts Annex III EU-linked ETS origins (`CH`, `NO`, `IS`, `LI`).
   - **Statutory 2026–2034 EU ETS Free-Allocation Phase-Out Curve & Punitive Default Mark-Ups**: Applies exact basis-point free-allocation deductions (`2026: 97.5%`, `2027: 95.0%`, ..., `2034: 0.0%`) against EU ETS benchmarks and enforces `+10%` (2026), `+20%` (2027), and `+30%` (2028+) punitive mark-ups on EU default values.
   - **Article 9 Foreign Carbon Price Deduction**: Converts verified third-party carbon taxes/ETS payments (UK ETS, China ETS, Korea K-ETS, Canada OBPS) net of export rebates into exact certificate credits while disallowing unverified claims.
   - **Omnibus 50-Tonne Annual De Minimis & Art. 22(2)/23/26 Certificate Treasury Math**: Tracks the 50t cumulative annual threshold across mass-based sectors (retroactively taxable from kg 1 upon breach; excluded for Hydrogen & Electricity), enforces the **80% Quarterly Certificate Holding Rule**, caps repurchases at **1/3 (33.33%)**, calculates **July 1 zero-value cancellation exposure**, and computes Art. 26 `€100/tCO2e` (3x repeat) statutory penalties.

2. **Authorized Declarants, Non-EU Installations, Declarations & IFRS/IAS 37 Ledger (`src/declaration-engine.js`)**
   - Validates EU EORI (`^[A-Z]{2}[A-Z0-9]{8,15}$`), deduplicates Customs MRNs (`409 DUPLICATE_MRN`), locks certified periods (`423 PERIOD_LOCKED`), enforces Art. 23 repurchase caps (`409 REPURCHASE_LIMIT_EXCEEDED`), and executes Strict Separation-of-Duties Dual-Control certifications (`409 SELF_APPROVAL_FORBIDDEN`) sealing offline-verifiable Ed25519 **`CBIN1`** (Installation), **`CBDC1`** (Declaration), and **`CBCH1`** (80% Holding) certificates while posting strictly balanced Double-Entry IAS 37 / IFRIC 3 Journal Entries (`Debits === Credits`).

3. **Programmable Customs Release Gate, Waivers, Posture Radar & Zero-Leakage Supplier Portal (`src/governance-engine.js`)**
   - Programmable `PASS`/`BLOCKED` Customs Release Gate (`HTTP 451` Express middleware & Async CLI `cbam-gate` exit `0`/`2`), Dual-Control Temporary Waivers (**`CBWA1`**, strictly prohibiting bypass of unauthorized declarant status or falsified emissions `409 STATUTORY_PROHIBITION`), Global Customs Audit Freeze (`423`), and 24h-cooldown CBAM Posture Radar (**`CBPS1`** / `429`).
   - **Zero-Leakage Non-EU Installation Supplier Portal (`/portal`, `CBSP1`)**: Salted-scrypt PIN login strictly scoped per installation (`403 PORTAL_INSTALLATION_ISOLATION`), live actual SEE & precursor submission, zero leakage of importer treasury/margins, and instant Admin JTI revocation (`401 PORTAL_TOKEN_REVOKED`).

4. **Enterprise Security, 7-Year Customs Evidence Vault & EU CBAM Registry XML**
   - 6-role Member-State-Scoped RBAC (`ADMIN`, `TRADE_CFO`, `CBAM_COMPLIANCE_MGR`, `CUSTOMS_SPECIALIST`, `EU_MEMBER_STATE_MGR` [DE-only across API, Vault, Gate & CSV/HTML exports], `VERIFIER_AUDITOR`).
   - 7-Year AES-256-GCM AAD Vault (per-installation DEKs, KEK rotation, tamper detection `422`, statutory legal hold `409`, crypto-shredding `410`), dual-key Ed25519 JWKS rotation, prototype-pollution defense (`400`), protocol-first + obfuscated-IP + hex IPv6 SSRF guard, dual-secret HMAC-SHA256 webhooks & replay, live SSE, raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, authentic EU CBAM Registry XML Dossier with SHA-256 integrity digest, XSS-safe A4 Audit Pack HTML, Prometheus `/metrics`, 1-line Shadow-DOM posture widget, strict CSP hygiene, and tamper-evident SHA-256 audit chain.

---

## Quick Start

```bash
# Start CBAMForge (default port 3088, zero dependencies)
node products/88-cbamforge/src/server.js

# Run the full 60-point commercial verification suite
node --test products/88-cbamforge/tests/cbamforge.test.js
```

- **Command Studio**: `http://localhost:3088/` (Admin API Key: `cb_admin_key`)
- **Non-EU Installation Supplier Portal**: `http://localhost:3088/portal` (Demo Invite: `inv_demo_inst_vn`, PIN: `618492`)
- **Ed25519 JWKS**: `http://localhost:3088/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3088/metrics`
