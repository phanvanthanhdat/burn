# CapForge — Self-Hosted Startup Cap Table, SAFE/Convertible Dilution & Waterfall Modeler, 409A Vesting Ledger, Board Consents & Stakeholder Equity Portal

**CapForge** is a zero-dependency, single-container Node.js 18+ commercial equity governance and cap table platform built for Seed-to-Series B SaaS startups, venture studios, fractional CFOs, and startup law firms replacing **Carta ($2,800–$15,000+/yr)**, **Pulley ($1,200–$6,000+/yr)**, and **AngelList Stack** at **$0–$5/mo OpEx**.

---

## Core Capabilities

1. **Exact Integer-Share & Integer-Cent Cap Table Ledger (`src/equity-engine.js`)**
   - Multi-class Common & Preferred Share Classes with authorized limits, par value (micro-dollars), liquidation preference multiples (`bps`), seniority rank, participating / non-participating flags, conversion ratios, voting multipliers, and anti-dilution settings.
   - Option Pool (Equity Incentive Plan) reserve enforcement — blocks over-issuance and pool exhaustion with HTTP `409`.
   - Exact largest-remainder basis-point ownership allocation (`sum(ownershipBps) === 10000` guaranteed).
   - Signed Ed25519 **`CFGR1`** Stock Certificate & Option Grant Proofs.

2. **IRC §409A Safe-Harbor Guard & Deterministic Cliff Vesting Ledger**
   - Tracks independent 409A valuations (`OPM Backsolve`, `PWERM`, `DCF`, `Market Multiple`) with 12-month safe-harbor expiry and material-event invalidation.
   - Hard-blocks below-FMV ISO/NSO option grants (`BELOW_409A_FMV`) and expired/invalidated 409A grants.
   - Deterministic cliff + monthly/quarterly/annual vesting engine with exact integer remainder reconciliation, option exercise (minting Common Stock certificates + exact cash cost), employee termination freeze, unvested share return-to-pool, and PTEP (Post-Termination Exercise Period) enforcement.

3. **YC Post-Money SAFE, Convertible Note, Priced Round Dilution & Multi-Tier Exit Waterfall Modeler (`src/modeling-engine.js`)**
   - Registers **YC Post-Money SAFEs**, **Pre-Money SAFEs**, and **Convertible Notes** (with exact simple interest accrual).
   - **Priced Round Dilution Modeler**: Iterative fixed-point solver for YC Post-Money SAFE conversion, valuation cap vs. discount comparison, pre-round option pool top-up shuffle, exact before/after dilution deltas (`bps`), and signed Ed25519 **`CFWR1`** model certificates.
   - **Multi-Tier Exit Liquidation Waterfall Modeler**: Seniority-rank preference payout, automatic rational convert-to-common optimality for non-participating preferred, participating preferred, in-the-money option net-exercise proceeds, unconverted SAFE/note preferences, and exact penny-reconciled distribution (`sum(payoutsCents) + carveOutCents === exitProceedsCents`).

4. **Board Consent Resolutions (`CFBC1`), Dual-Control Waivers & Closing Readiness Gate (`src/governance-engine.js`)**
   - Delaware §141(f) unanimous and majority Board Consent voting with duplicate-vote blocking, Strict Segregation of Duties (SoD), and Ed25519 **`CFBC1`** adoption certificates.
   - Dual-control Governance Waivers (`SOD_VIOLATION` on self-approval).
   - Workspace & Share-Class Freeze controls (HTTP `423 Locked`) and Closing Readiness Gate (`PASS` / `WARN` / `BLOCK`).

5. **AES-256-GCM AAD Encrypted Legal Vault & Zero-Leakage Stakeholder Portal (`src/vault-engine.js`, `public/portal.html`)**
   - Stores signed SAFEs, 409A reports, IRS 83(b) certified-mail receipts, and SPAs with AES-256-GCM AAD tamper detection, KEK rotation (`kek-v1 -> kek-v2`), legal hold anti-shredding, and permanent crypto-shredding (HTTP `410`).
   - Salted-Scrypt PIN-gated Stakeholder Equity Portal (`CFSP1` HMAC-SHA256 tokens + instant JTI revocation) with strict zero-leakage isolation (stakeholders see ONLY their own holdings, vesting, exercise cost, and certificates).

6. **Compliance Radar (`CFPS1`), Hardened Webhooks, Live SSE, Exporters, SDK & Async CLI**
   - Automated radar sweep for 409A expiry, 30-day IRS 83(b) windows, option pool utilization, note maturity, and PTEP deadlines.
   - SSRF-hardened dual-secret HMAC-SHA256 webhooks with delivery replay + Live SSE `/api/events`.
   - Raw UTF-8 BOM CSV exports (formula-injection protected) + XSS-safe A4 Board Due Diligence Pack HTML.
   - Zero-dependency SDK (`sdk/index.js`) with offline Ed25519 verifiers + Express `requireEquityGate` (`451`) & `capForgeWebhookMiddleware`.
   - Async CLI (`bin/capforge.js`): `lint-round`, `closing-gate`, `verify-cert`, `status`.

---

## Quick Start

```bash
node products/61-capforge/src/server.js
# Studio UI: http://127.0.0.1:4061/
# Demo Stakeholder Portal: http://127.0.0.1:4061/portal/priya-nair-equity (PIN: 610409)
```

## Run Automated Test Suite

```bash
node --test products/61-capforge/tests/capforge.test.js
```

## Commercial Positioning & Pricing

- **Starter SaaS**: `$39/mo` flat (up to 50 stakeholders, unlimited 409A logs & SAFE/waterfall modeling)
- **Growth SaaS**: `$89/mo` flat (unlimited stakeholders, Stakeholder Portals, Board Consents, Vault & Webhooks)
- **Venture Studio / Law Firm**: `$139/mo` flat (multi-entity readiness, white-label A4 due diligence packs & CI/CD gates)
- **Self-Hosted Pro License**: `$259` one-time (full Node.js source + Docker deployment + commercial rights, $0–$5/mo OpEx)
