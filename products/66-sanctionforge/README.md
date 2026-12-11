# SanctionForge — Self-Hosted B2B Export Control, OFAC 50%-Rule UBO & Sanctions Compliance Studio

> **Screen B2B customers, beneficial owners, crypto wallets, and software exports on your own infrastructure — with zero per-check overages, zero third-party PII upload, and cryptographic audit proofs.**  
> Zero-dependency Node.js 18+ commercial compliance platform with multi-signal fuzzy watchlist screening (OFAC SDN, BIS Entity List, EU Consolidated, UK OFSI, UN), exact integer-basis-point **OFAC 50% Rule** transitive UBO ownership graph, **BIS EAR / ECCN** software export classifier (`5D002`/`5D992`/`EAR99`/`TSU`/`ENC`), dual-control SoD hit triage & specific license waivers, AES-256-GCM AAD encrypted KYC/OFAC vault with 5-year statutory legal hold, native Ed25519 certificates (`SFSC1`/`SFCL1`/`SFEC1`/`SFWA1`/`SFPS1`), and a zero-leakage PIN-gated Bank & Enterprise Auditor Portal.

---

## Commercial Positioning & Pricing

| Metric | Legacy Sanctions & Export Control Vendors | **SanctionForge** |
|---|---|---|
| **Cost** | **$15,000–$75,000+/yr** (Dow Jones Risk, LexisNexis Bridger, ComplyAdvantage, Descartes Visual Compliance, Castellum.AI) + per-check overages | **$49–$169/mo Flat Team SaaS** or **$289 Self-Hosted Pro License** |
| **Data Residency** | Mandatory upload of customer KYB/UBO/passport PII to external cloud vendors | **100% Self-Hosted** + AES-256-GCM AAD Encrypted KYC Vault |
| **Operating Cost** | High cloud vendor lock-in | **$0–$5/mo** (Single-Container Zero-Dependency Node.js 18+) |
| **Audit Proof** | Manual PDF screenshots | **Ed25519 Signed `SFSC1`/`SFCL1`/`SFEC1`/`SFWA1`/`SFPS1` Certs + SHA-256 Audit Chain** |

---

## Core Capabilities

1. **Multi-Regime Sanctions Watchlist & Deterministic Fuzzy Matcher (`src/watchlist-engine.js`)**
   - Supports OFAC SDN, BIS Entity List, EU Consolidated, UK OFSI, and UN Security Council lists with canonical `listVersionSha256`.
   - Deterministic multi-signal matching: Unicode NFD diacritic folding, corporate suffix normalization, Jaro-Winkler, Damerau-Levenshtein typo tolerance, order-insensitive Token Jaccard, Soundex phonetic matching, plus exact Tax ID, domain, and crypto wallet hits (`100` score).
   - Comprehensive embargoed country & IP geo hard-blocks (`CU`, `IR`, `KP`, `SY`, `UA-CRIMEA`, `UA-DNR`, `UA-LNR`).
2. **OFAC 50% Rule Transitive UBO Ownership Graph (`src/ownership-engine.js`)**
   - Exact integer basis-point (`10,000 bps = 100.00%`) corporate ownership graph with cycle detection (`409 OWNERSHIP_CYCLE_DETECTED`) and direct-stake overflow guard (`<= 10,000 bps`).
   - Automatically aggregates stakes of multiple blocked owners (`35% + 25% = 60% -> BLOCKED_BY_50_PERCENT_RULE`), propagates chained blocked-entity control to subsidiaries, computes diluted transitive minority stakes, and flags `25%–49.99%` Enhanced Due Diligence warnings.
3. **Continuous Delta Rescreening & Dual-Control Hit Triage (`src/screening-engine.js`)**
   - Re-screens all accounts when watchlists update; binds false-positive allowlist suppressions strictly to `listVersionSha256` (auto-invalidating if the watchlist entry changes).
   - Enforces Strict Separation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) for high-score (`>= 85`) hit resolutions, sealing Ed25519 **`SFSC1`** & **`SFCL1`** certificates.
4. **BIS EAR / ECCN Software Export Classifier & License Exception Engine (`src/export-engine.js`)**
   - Deterministic ECCN classification (`5D002.c.1` ENC Unrestricted, `5D992.c` Mass Market, `5D002` TSU Open-Source, `EAR99`, `5D001`), export transaction checks against `E:1`/`E:2` embargoes and `EAR §744.21` Military End-User restrictions, BIS Annual Self-Classification CSV generator, and Ed25519 **`SFEC1`** certificates.
5. **Dual-Control Export/Onboarding Gate, Encrypted KYC Vault & Zero-Leakage Auditor Portal (`src/governance-engine.js`, `src/vault-engine.js`)**
   - Hard gate (`POST /api/gate/evaluate`, Express `requireSanctionsCleared` HTTP `451`, CLI `export-gate` exit `0`/`2`), Global Compliance Freeze (`423`), Dual-Control SoD waivers (`SFWA1`), 24h-cooldown Radar Sweep (`SFPS1`), AES-256-GCM AAD Vault with 5-year OFAC 31 C.F.R. §501.601 Legal Hold & KEK rotation, and salted-scrypt PIN-gated Bank/Enterprise Auditor Portal (`SFAP1` + instant JTI revocation).

---

## Quick Start

```bash
# Start server (Node.js 18+, zero npm install required)
node src/server.js

# Run full 36-test automated verification suite
node --test tests/sanctionforge.test.js
```

Open **Command Studio** at `http://127.0.0.1:3066/` and **Zero-Leakage Bank/Enterprise Auditor Portal** at `http://127.0.0.1:3066/portal?slug=bank-kyb-audit-2026` (Demo PIN: `20265050`).

---

## Official SDK, Express Middleware & CLI

```js
const { SanctionForgeClient, requireSanctionsCleared, verifyCertificateOffline } = require('./sdk');

const client = new SanctionForgeClient({ baseUrl: 'http://127.0.0.1:3066', apiKey: process.env.SANCTIONFORGE_API_KEY });
app.post('/api/provision', requireSanctionsCleared({ client, getAccountId: (req) => req.body.accountId }), handler);
```

```bash
# CI/CD & onboarding export compliance gate (exit 0 ALLOW, exit 2 BLOCK)
node bin/sanctionforge.js export-gate --account acc_stripe_clean --url http://127.0.0.1:3066 --key $SANCTIONFORGE_API_KEY
```
