# ESGForge — Self-Hosted GHG Protocol Scope 1/2/3 Carbon Ledger & CSRD/ISSB S2 Studio

> **Replace Persefoni ($20k–$80k/yr), Watershed ($30k–$100k/yr), Sweep & Plan A with a zero-dependency, self-hosted Node.js 18+ sustainability ledger.**
> **Pricing:** $39–$149/mo Flat Team SaaS | **$269 One-Time Self-Hosted Pro License** | **Operating Cost:** $0–$5/mo.

## Commercial Positioning & Core Capabilities

Enterprise procurement teams and regulators (EU CSRD ESRS E1, ISSB IFRS S2, EcoVadis, California SB 253) increasingly require auditable Scope 1, Scope 2 (Location & Market-Based), and Scope 3 GHG inventories before signing SaaS and supply-chain contracts. **ESGForge** gives B2B SaaS vendors and mid-market companies an audit-grade, cryptographically verifiable carbon accounting engine running on a single container with zero external database or API costs:

1. **Exact Integer-Gram (`BigInt`) GHG Protocol Scope 1/2/3 Ledger**:
   - Eliminates floating-point drift across million-unit cloud vCPU-hour and energy datasets.
   - Multi-entity organizational boundaries (`OPERATIONAL_CONTROL`, `FINANCIAL_CONTROL`, `EQUITY_SHARE` with exact `equityShareBps` allocation, e.g., `5100 bps` = 51.00% JV).
   - Versioned EPA, DEFRA, IEA, IPCC AR6, Cloud Carbon Footprint (CCF) & EPA USEEIO emission factor registry with immutable per-activity factor snapshots.
   - PCAF/GHG Protocol Data Quality Scoring (DQS 1–5) & carbon intensity metrics (`tCO2e / $1M ARR`, `tCO2e / FTE`, `gCO2e / Active Customer`).
2. **Scope 2 Dual-Reporting & Zero Double-Counting REC/GO Engine**:
   - Computes both **Location-Based** (regional grid factor) and **Market-Based** (0 gCO2e for matched RECs + regional residual mix for unmatched kWh) footprints simultaneously.
   - Enforces GHG Protocol Scope 2 Quality Criteria: **Market-Boundary Match (`422`)**, **Vintage Window (`422`)**, and **Over-Allocation / Double-Counting Guard (`409`)**.
3. **SBTi 1.5°C Trajectory, Internal Carbon Pricing & Supplier Primary-Data Engine**:
   - Models 4.2%/yr linear 1.5°C reduction budgets, GHG Protocol Ch. 5 **>=5% (`500 bps`) Base-Year Recalculation Triggers**, internal shadow carbon liabilities (exact integer cents), marginal abatement cost (`$/tCO2e`), and Scope 3 supplier spend-to-primary migration coverage.
4. **CSRD ESRS E1 / ISSB IFRS S2 Assurance Gates & Offline Ed25519 Certificates**:
   - Dual-Control Strict Separation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) for Period Assurance Locks (**`ESGG1`** + `423 REPORTING_PERIOD_LOCKED` freeze), CSRD/ISSB S2 Disclosure Certifications (**`ESGC1`**), Methodology Waivers (**`ESGW1`**), and 24-hour Cooldown Carbon Radar Sweeps (**`ESGP1`** / `429`).
   - Dual-key Ed25519 JWKS rotation (`/.well-known/esgforge-keys.json`) with offline SDK & CLI verification.
5. **AES-256-GCM AAD Evidence Vault & Zero-Leakage Buyer RFP Portal**:
   - Envelope-encrypted utility bills, cloud carbon statements, and REC certificates with AAD tamper detection (`422`), zero-downtime KEK rotation, **10-Year CSRD/SEC Legal Hold (`409`)**, and GDPR crypto-shredding (`410`).
   - Salted-`scrypt` PIN-gated External Enterprise Buyer RFP Portal (`/portal`) using `ESGR1` tokens + instant JTI revocation — exposes ONLY verified Scope 1/2/3 totals, hydrated RFP/EcoVadis answers, and Ed25519 proofs while stripping internal spend, utility bills, waivers, and unrelated entities.

## Quickstart

```bash
cd products/73-esgforge
npm start
# Studio UI:  http://localhost:4730/
# RFP Portal: http://localhost:4730/portal  (Demo Invite: inv_rfp_demo_01 | PIN: 842910)
# Widget:     <script src="http://localhost:4730/widget.js" data-entity="ent_us_hq"></script>
```

## Verification

```bash
npm test
```

## Official SDK & CLI

```js
const { ESGForgeClient, verifyGhgInventoryCert, requireEsgComplianceGate } = require('./sdk');

const client = new ESGForgeClient({
  baseUrl: 'http://localhost:4730',
  apiKey: 'esg_adm_demo_master_key_0001',
});

// Express RFP Compliance Gate (returns HTTP 451 if CSRD/ISSB readiness fails)
app.post('/api/rfp/submit', requireEsgComplianceGate({ client, entityId: 'ent_us_hq', minReadinessBps: 7500 }), handler);
```

```bash
node bin/esgforge.js calc --factor S2_GRID_US_CAMX --qty 240000
node bin/esgforge.js rfp-gate --url http://localhost:4730 --entity ent_us_hq --min-readiness-bps 7500
node bin/esgforge.js verify-cert --token ESGG1... --url http://localhost:4730
```
