# CommishForge — Self-Hosted B2B Sales Commission (ICM), Quota Accelerators, Clawbacks, ASC 606 Capitalization Studio & Zero-Leakage Rep Portal

**CommishForge** is a zero-dependency, single-container Node.js 18+ commercial Incentive Compensation Management (ICM) and ASC 606 commission accounting platform built for B2B SaaS VP of Sales, RevOps, CFO, and Finance teams replacing **CaptivateIQ ($15,000–$60,000/yr)**, **Spiff ($18,000–$75,000/yr)**, and **QuotaPath ($10,000–$35,000/yr)** at **$0–$5/mo OpEx**.

---

## Core Capabilities

1. **Declarative Multi-Tier Compensation Plans & Zero-Eval Static Linter (`src/commission-engine.js`)**
   - Supports **Marginal Tiered Accelerators** (progressive brackets like tax brackets), **Cliff Retroactive Accelerators**, **Flat Rate**, **Multi-Year Deal Kickers**, **New-Logo SPIFFs**, **Manager Override Roll-Ups**, and **Recoverable / Non-Recoverable Ramp Draws**.
   - Static Plan Linter blocks overlapping or non-contiguous attainment brackets, negative/excessive rates, invalid clawback/amortization windows, and unsafe dynamic `eval()` payloads (`HTTP 409 PLAN_LINT_BLOCKED`).
   - Cryptographic Ed25519 **`CMPA1`** Rep Plan Acknowledgment Certificates.

2. **Exact Integer-Cent Deal Splits, Quota Attainment & Clawback Engine**
   - Idempotent deal ingestion (`idempotencyKey`), multi-rep primary credit splits with largest-remainder cent reconciliation (`sum(primarySplitBps) <= 10000`), SE technical overlay credits, and automatic VP/Manager override roll-ups.
   - Transparent per-bracket `calculationTrace[]` for every rep and an **Interactive What-If Deal Simulator**.
   - Proportional **Customer Churn / Refund Clawback Engine** enforcing plan `clawbackWindowDays`, negative balance carry-forward across payroll periods, and automatic ASC 606 unamortized asset write-off.

3. **Payroll Run Generator, Recoverable Draw Netting & ASC 606 Double-Entry Ledger (`src/accounting-engine.js`)**
   - Generates period payroll statements with **Recoverable Draw Floor Guarantee & Surplus Netting** and seals Ed25519 **`CMST1`** Rep Statement Certificates.
   - **ASC 606 (Topic 606 / IFRS 15) Commission Capitalization**: automatically builds exact integer-cent monthly straight-line amortization schedules with largest-remainder reconciliation (`sum(monthlySchedule) === capitalizedCents`) and zero-drift Double-Entry General Ledger journals (`DR 1450 / CR 2150`, monthly `DR 6120 / CR 1451`, clawback reversals).

4. **Strict Dual-Control Payroll Lock (`CMPL1`), Disputes, Waivers (`CMWA1`) & Payroll Gate (`src/governance-engine.js`)**
   - Strict Segregation of Duties (`HTTP 409 SELF_APPROVAL_FORBIDDEN`) across payroll approval/lock, dispute resolution, and CFO exception waivers.
   - Locked payroll runs and global/period freezes reject retroactive deal mutations with `HTTP 423`.
   - **Payroll Release Gate** (`POST /api/gate/evaluate`, CLI `payroll-gate` exit `0`/`2`, Express `requirePayrollCleared` `HTTP 451`) blocks payout when open high-severity disputes, unacknowledged active plans, ASC 606 ledger drift, or freezes exist.

5. **AES-256-GCM AAD Encrypted Comp-Plan Vault & Zero-Leakage Rep Portal (`src/vault-engine.js`, `public/portal.html`)**
   - Stores signed plans and audit memos with AES-256-GCM AAD tamper detection (`HTTP 422`), zero-downtime KEK rotation, legal hold anti-shredding (`HTTP 409`), and permanent crypto-shredding (`HTTP 410`).
   - Salted-Scrypt PIN-gated Rep Statement Portal (`CMSP1` HMAC-SHA256 + instant JTI revocation) with strict zero-leakage isolation and built-in What-If simulator.

6. **Compliance Radar (`CMPS1`), Hardened Webhooks, Live SSE, BOM CSVs, A4 Pack, SDK & Async CLI**
   - 24h-cooldown Compliance Radar Sweep sealing `CMPS1` posture certificates.
   - SSRF-hardened dual-secret HMAC-SHA256 webhooks with secret rotation & delivery replay + Live SSE `/api/events`.
   - Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-injection-safe CSVs (`payroll.csv`, `asc606.csv`, `deals.csv`) + XSS-safe Printable A4 Executive Payroll & ASC 606 Audit Pack HTML + Prometheus `/metrics` + Tamper-Evident SHA-256 Audit Chain.

---

## Quick Start

```bash
node products/62-commishforge/src/server.js
# Studio UI: http://127.0.0.1:4062/
# Demo Rep Portal: http://127.0.0.1:4062/portal/maya-chen-comp (PIN: 620606)
```

## Run Automated Test Suite

```bash
node --test products/62-commishforge/tests/commishforge.test.js
```

## Commercial Positioning & Pricing

- **Starter SaaS**: `$49/mo` flat (up to 15 sales reps, marginal/cliff accelerators, clawbacks & rep portals)
- **Growth SaaS**: `$109/mo` flat (unlimited reps, ASC 606 amortization ledger, CFO dual-control locks & webhooks)
- **Enterprise RevOps**: `$169/mo` flat (multi-team overrides, encrypted vault, CI/CD payroll gates & A4 audit packs)
- **Self-Hosted Pro License**: `$289` one-time (full Node.js source + Docker deployment + commercial rights, $0–$5/mo OpEx)
