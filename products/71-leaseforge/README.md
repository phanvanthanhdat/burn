# LeaseForge — Self-Hosted ASC 842 & IFRS 16 Lease Accounting Engine

**Zero-Dependency Node.js 18+ Commercial Product** | **OpEx: $0–$5/mo** | **Pricing: $39–$149/mo Flat Team SaaS or $269 Self-Hosted Pro License**

LeaseForge replaces expensive annual lease accounting platforms (LeaseQuery $6k–$25k/yr, Visual Lease, LeaseCrunch, NetLease) with a single-container, zero-dependency, cryptographically verifiable ASC 842 & IFRS 16 lease accounting engine built for Series A–D CFOs, Controllers, Mid-Market Finance Teams, and Big-4/CPA Audit Firms.

---

## Key Commercial Capabilities

1. **ASC 842 5-Test Classifier & IFRS 16 Single Lessee Engine (`src/classification-engine.js`)**
   - Deterministic evaluation of all 5 ASC 842-10-25-2 finance criteria (Ownership Transfer, Reasonably Certain Purchase Option, >=75% Remaining Economic Life, >=90% Fair Value PV, Specialized Asset).
   - Full IFRS 16 single balance-sheet model plus Short-Term (`<=12 mo`) and IFRS 16 Low-Value (`<= $5,000` — explicitly rejected under ASC 842) practical expedients.
   - Built-in ±50 bps / ±100 bps IBR sensitivity tables for CPA audit workpapers.

2. **Exact Integer-Cent Present Value & Zero-Drift Amortization Engine (`src/schedule-engine.js`)**
   - Supports Advance (annuity due) and Arrears (ordinary annuity) payment timing, rent-free abatement periods, annual % escalations (bps), stepped rents, initial direct costs (IDC), prepaids, lease incentives (TI allowances), and residual value guarantees.
   - Guaranteed zero-penny-drift closing balances (`endingLiability === 0`, `endingRouAsset === 0`) with Current (next 12 months principal) vs Non-Current balance sheet splits.
   - Issues native Ed25519 **`LFSC1`** Schedule Certificates binding canonical schedule SHA-256 digests.

3. **Lease Modification, Termination & ASC 360 Impairment Studio (`src/modification-engine.js`)**
   - Remeasures `TERM_EXTENSION`, `TERM_REDUCTION`, `RENT_CONCESSION`, `PARTIAL_TERMINATION` (proportionate ROU/Liability reduction + immediate P&L Gain/Loss per ASC 842-10-25-13 / IFRS 16.46(a)), `FULL_TERMINATION` (with early buyout penalty), and `IMPAIRMENT` (switching operating lease ROU amortization to straight-line per ASC 842-20-25-7).
   - Enforces **Strict Separation of Duties (SoD)** dual-control approval for material modifications and blocks retroactive edits in locked periods (`423 PERIOD_CLOSED_LOCKED`) without an approved CFO waiver (`LFWA1`).
   - Issues Ed25519 **`LFMD1`** Modification Remeasurement Certificates.

4. **Zero-Drift Double-Entry Journal Entries, Period Close Locks & Footnote Disclosures (`src/ledger-engine.js`)**
   - Automatically generates balanced (`sum(Debits) === sum(Credits)`) Initial Recognition, Monthly Accrual, and Modification/Termination/Impairment JEs mapped to customizable entity GL accounts.
   - Dual-control SoD Period Close locks (`409 SELF_APPROVAL_FORBIDDEN`) issuing Ed25519 **`LFJE1`** Journal Close Certificates.
   - Compiles mandatory ASC 842-20-50 / IFRS 16.53–58 Footnote Disclosures: Lease Cost Summary, Operating vs Finance Balance Sheet, Weighted-Average Remaining Term & IBR, and **5-Year Undiscounted Maturity Analysis** reconciling penny-for-penny to the Balance Sheet Lease Liability.

5. **Enterprise Audit, Vault, Portal & Integration Stack**
   - **AES-256-GCM AAD Lease Contract Vault**: Per-entity wrapped DEKs, KEK rotation, tamper detection (`422`), 7-year SOX/IRS legal holds (`409`), and irreversible crypto-shredding (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated CPA Workpaper Portal (`/portal`, `LFCP1`)**: Scoped external auditor room with instant JTI revocation and PBC comment threads — zero leakage of internal API keys, webhook secrets, vault KEKs, or other entities.
   - **Covenant & Renewal Radar (`LFPS1`)**, **Dual-Control Waivers (`LFWA1`)**, **Entity-Scoped 6-Role RBAC**, **Protocol-First SSRF-Guarded Dual-Secret HMAC Webhooks**, **Live SSE**, **Formula-Safe UTF-8 BOM CSVs**, **Printable A4 Audit Pack HTML**, **Prometheus `/metrics`**, **Official Zero-Dependency SDK (`sdk/index.js`)**, and **Async CLI (`bin/leaseforge.js`)**.

---

## Quick Start

```bash
cd products/71-leaseforge
npm start
# Open Studio: http://localhost:3071
# Demo Admin Key: lf_adm_demo_admin_key_71leaseforge
```

## Run Automated Verification Suite

```bash
node --test tests/leaseforge.test.js
```

## CLI Usage

```bash
node bin/leaseforge.js classify --standard ASC_842 --term 60 --payment 2500000 --ibr 650 --fv 650000000 --life 360
node bin/leaseforge.js close-gate --url http://localhost:3071 --key lf_adm_demo_admin_key_71leaseforge --entity ent_us_hq --period 2026-01
```
