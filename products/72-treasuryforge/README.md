# TreasuryForge — Self-Hosted Multi-Bank Cash Sweep, FDIC Concentration Radar, 13-Week Cash-Flow & Lender Covenant Studio

**Zero-Dependency Node.js 18+ Commercial Product** | **OpEx: $0–$5/mo** | **Pricing: $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License**

TreasuryForge replaces expensive enterprise treasury management platforms (Kyriba $30k–$120k/yr, Trovata $24k–$60k/yr, Nilus, Modern Treasury) with a single-container, zero-dependency, cryptographically verifiable corporate treasury engine built for Series A–D SaaS CFOs, Controllers, Treasury Ops, and Venture-Backed Startups.

---

## Key Commercial Capabilities

1. **Exact Integer-Cent Multi-Bank, Multi-Currency Cash Ledger & FX Consolidation (`src/cash-ledger-engine.js`)**
   - Tracks Checking, Savings, US Treasury MMFs, T-Bill Ladders, IntraFi ICS Sweeps, and Restricted Escrow accounts across multiple legal entities and currencies (`USD`, `EUR`, `GBP`, `SGD`, `CAD`, `AUD`, `VND`) using BigInt micro-USD FX rates with **zero floating-point drift**.
   - Balanced double-entry cash transfers (`DEPOSIT`, `DISBURSEMENT`, `INTERNAL_TRANSFER`, `SWEEP_TRANSFER`, `FX_CONVERSION`, `INTEREST_ACCRUAL`, `DEBT_DRAWDOWN`), overdraft guards (`422`), account freeze locks (`423`), weighted-average portfolio yield (bps), and idle checking cash opportunity-cost analytics.

2. **FDIC $250k Shared-Charter / SIPC / ICS Concentration Radar & Dual-Control Cash Sweep Studio (`src/concentration-engine.js`)**
   - Enforces the real statutory FDIC rule: multiple accounts for the same legal entity at the same FDIC charter share **one $250,000 coverage cap**. Supports `FDIC_250K`, `FDIC_ICS_INSURED`, `SIPC_500K`, `US_TREASURY_DIRECT` (100% sovereign), `EU_DGS_100K`, and `UK_FSCS_85K`.
   - Computes optimal cash-sweep recommendations from over-exposed operating checking accounts into high-yield US Treasury MMFs or ICS reciprocal networks with exact yield uplift (bps & USD) and uninsured exposure reduction.
   - Dual-control SoD Cash Sweep execution (`409 SELF_APPROVAL_FORBIDDEN`) issuing native Ed25519 **`TFSW1`** Cash Sweep Execution Certificates.

3. **13-Week Direct Cash-Flow Forecast, Stress Testing & Runway Engine (`src/forecast-engine.js`)**
   - Rolling 13-week direct cash-flow projection (`WEEKLY`, `BIWEEKLY`, `MONTHLY`, `ONE_TIME`) in exact integer cents with opening/closing balances, lowest cash week, monthly net burn, runway months/weeks, and Default-Alive classification.
   - Built-in 3-scenario stress testing (`BASE`, `DOWNSIDE_CHURN`, `SEVERE_SHOCK` including AR delay weeks and temporary bank liquidity freeze haircut) plus Forecast-vs-Actual variance reporting.

4. **Venture Debt Covenant Engine, Lender Certification & Payment Release Gate (`src/covenant-engine.js`)**
   - Evaluates `MIN_UNRESTRICTED_CASH`, `MIN_RUNWAY_MONTHS`, `MAX_SINGLE_BANK_SHARE_BPS`, `MIN_INSURED_RATIO_BPS`, `MAX_MONTHLY_NET_BURN`, and `MIN_LIQUIDITY_TO_DEBT_BPS` with live headroom, `PASS`/`WATCH`/`BREACH`/`WAIVED` states, and Dual-Control SoD Ed25519 **`TFCV1`** Covenant Compliance Certificates.
   - Programmable Payment Release Gate (`POST /api/gate/treasury`, Express `451` middleware, CLI exit `0`/`2`) blocks outbound disbursements that would trip hard venture-debt liquidity covenants.

5. **Enterprise Audit, Vault, Board/Lender Portal & Integration Stack**
   - **AES-256-GCM AAD Bank Mandate & Credit Agreement Vault**: Per-entity wrapped DEKs, KEK rotation, tamper detection (`422`), 7-year SOX/BSA legal holds (`409`), and irreversible crypto-shredding (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated Board & Lender Covenant Portal (`/portal`, `TFLP1`)**: Entity-scoped lender room with instant JTI revocation and Q&A comments — zero leakage of API keys, webhook secrets, vault KEKs, or out-of-scope entities.
   - **Dual-Control Policy Waivers (`TFWA1`)**, **24h-Cooldown Posture Radar Sweeps (`TFPS1`)**, **6-Role Entity-Scoped RBAC**, **Dual-Key Ed25519 JWKS Rotation**, **Protocol-First & Obfuscated-IP SSRF-Guarded Dual-Secret HMAC Webhooks**, **Live SSE**, **Formula-Safe UTF-8 BOM CSVs**, **XSS-Safe Printable A4 Board Pack HTML**, **Prometheus `/metrics`**, **Official SDK (`sdk/index.js`)**, and **Async CLI (`bin/treasuryforge.js`)**.

---

## Quick Start

```bash
cd products/72-treasuryforge
npm start
# Open Studio: http://127.0.0.1:3072
# Demo Admin Key: tf_adm_demo_admin_key_72treasuryforge
# Board/Lender Portal: http://127.0.0.1:3072/portal (Invite: inv_lender_demo, PIN: 842910)
```

## Run Automated Verification Suite

```bash
node --test tests/treasuryforge.test.js
```

## CLI Usage

```bash
node bin/treasuryforge.js status --url http://127.0.0.1:3072
node bin/treasuryforge.js concentration --url http://127.0.0.1:3072 --key tf_adm_demo_admin_key_72treasuryforge --entity ent_us_hq
node bin/treasuryforge.js covenant-gate --url http://127.0.0.1:3072 --key tf_adm_demo_admin_key_72treasuryforge --entity ent_us_hq --disbursement 50000000
```
