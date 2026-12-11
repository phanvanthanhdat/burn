# IPForge — Self-Hosted Software IP Chain-of-Title, PIIA Radar & M&A Legal Diligence Studio

> **Never let a missing PIIA, pre-incorporation founder gap, or AGPL contamination stall your Series A–C financing or M&A closing.**  
> Self-hosted, zero-dependency Node.js 18+ software IP governance studio with Stanford v. Roche present-tense PIIA linting, exact integer-basis-point commit chain-of-title coverage, Prior-Invention Exhibit A conflict scoring, Chinese-wall Clean-Room certification, AI-code provenance & USCO copyrightability guardrails, OSS copyleft scanning, formal IP asset title alignment, AES-256-GCM AAD Invention Vault, native Ed25519 certificates (`IPAS1`/`IPCR1`/`IPDD1`/`IPWA1`/`IPPS1`), and a zero-leakage PIN-gated M&A Buyer Counsel Diligence Portal.

---

## Commercial Positioning & Pricing

| Metric | Legacy M&A Cleanup & Legal Retainers | **IPForge** |
|---|---|---|
| **Cost** | **$25,000–$100,000+** emergency M&A law-firm IP cleanup + $20k–$60k/yr Black Duck/FOSSA | **$39–$139/mo Flat SaaS** or **$259 Self-Hosted Pro License** |
| **Data Residency** | Signed PIIAs, trade secrets & patent drafts scattered across Drive/email/external SaaS | **100% Self-Hosted** + AES-256-GCM AAD Encrypted Invention Vault |
| **Operating Cost** | Heavy cloud SaaS overhead | **$0–$5/mo** (Single-Container Zero-Dependency Node.js 18+) |
| **Audit Proof** | Ad-hoc spreadsheets | **Ed25519 Signed `IPAS1`/`IPCR1`/`IPDD1`/`IPPS1` Certs + SHA-256 Audit Chain** |

---

## Core Capabilities

1. **Contributor & Contractor PIIA Chain-of-Title Engine (`src/assignment-engine.js`)**
   - **Stanford v. Roche Present-Tense Linter**: Flags weak future-tense phrasing (`"agrees to assign"`) vs enforceable present transfer (`"hereby assigns"`), checks moral rights waivers, power of attorney, and mandatory statutory employee invention exclusion notices (CA Lab. Code §2870, WA, DE, IL, MN, NY, NC, KS, UT, NJ, NV).
   - **Pre-Incorporation & Contractor Work-for-Hire Trap Detection**: Automatically catches founders committing code before `incorporationDate` without a `FOUNDER_IP_ASSIGNMENT`, contractors/agencies lacking explicit written present-tense `CONTRACTOR_WORK_FOR_HIRE` assignments (17 U.S.C. §101), effective-date commit gaps, and external employer/university affiliations without verified waivers.
   - **Exact Basis-Point Coverage (`10,000 bps = 100%`)**: Seals Ed25519 **`IPAS1`** assignment certificates.
2. **Prior-Invention Carve-Out (Exhibit A) Conflict Engine (`src/conflict-engine.js`)**
   - Computes deterministic 0–100 overlap scores matching disclosed prior inventions against repository technology domains, keywords, and contributor repo access.
   - Blocks casual clearance of high-overlap (`>= 70`) conflicts unless licensed, assigned, or isolated via clean-room.
3. **Clean-Room Engineering, AI-Code Provenance & OSS Copyleft Ledger (`src/provenance-engine.js`)**
   - **Chinese-Wall Contamination Guard (`409 CLEAN_ROOM_CONTAMINATION`)**: Hard-blocks any engineer from joining both `specificationTeam` and `implementationTeam`, enforces Strict SoD independent verification, and seals Ed25519 **`IPCR1`** certificates.
   - **AI-Code Provenance & USCO Copyrightability**: Flags `individual_unindemnified` AI tools, missing training opt-out on `tier_0_core` repos, and `>50%` unmodified AI LOC copyrightability risk.
   - **OSS Copyleft Contamination**: Flags `AGPL-3.0`/`GPL-3.0`/`SSPL-1.0`/`UNKNOWN`/`PROPRIETARY_UNLICENSED` dependencies and tracks legal remediation.
4. **Formal IP Asset Portfolio & Renewal Radar (`src/asset-engine.js`, `src/radar-engine.js`)**
   - Detects `TITLE_ASSIGNMENT_MISMATCH` when patents, trademarks, or domains remain in a founder's personal name instead of the legal corporate entity.
   - Tracks 12-month provisional patent conversion cliffs & statutory renewals; runs 24h-cooldown compliance sweeps sealing Ed25519 **`IPPS1`** posture certificates.
5. **Dual-Control M&A Diligence Gate, SoD Waivers & Zero-Leakage Buyer Portal (`src/governance-engine.js`)**
   - Hard gate (`POST /api/gate/evaluate`, CLI `diligence-gate` exit `0`/`2`, Express `requireIpDiligenceGate` HTTP `451`), Strict SoD waivers (`IPWA1`, `409 SELF_APPROVAL_FORBIDDEN`), Strict SoD pack certification (`IPDD1`), and Global IP Freeze (`423`).
   - Salted-Scrypt PIN-gated **M&A Buyer Counsel Portal (`IPDP1`)** with instant JTI revocation and zero leakage of personal emails, privileged internal legal notes, or vault plaintexts.
6. **AES-256-GCM AAD Encrypted Invention Vault (`src/vault-engine.js`)**
   - Mandatory decrypt reason, AAD tamper detection (`422`), zero-downtime KEK rotation, M&A/Litigation Legal Hold (`409 LEGAL_HOLD_ACTIVE`), and permanent crypto-shredding (`410`).

---

## Quick Start

```bash
# Start server (Node.js 18+, zero npm install required)
node src/server.js

# Run full 36-test automated verification suite
node --test tests/ipforge.test.js
```

Open **Command Studio** at `http://127.0.0.1:3065/` and **Zero-Leakage M&A Portal** at `http://127.0.0.1:3065/portal?slug=ma-series-b-2026` (Demo PIN: `20264090`).

---

## Official SDK, Express Middleware & CLI

```js
const { IPForgeClient, requireIpDiligenceGate, verifyDiligenceCertificate } = require('./sdk');

const client = new IPForgeClient({ baseUrl: 'http://127.0.0.1:3065', apiKey: process.env.IPFORGE_API_KEY });
const cov = await client.getCoverage();
const jwks = await client.getJwks();
```

```bash
# CI / M&A pre-release IP diligence gate (exit 0 ALLOW, exit 2 BLOCK)
node bin/ipforge.js diligence-gate --url http://127.0.0.1:3065 --key $IPFORGE_API_KEY
```
