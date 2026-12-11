# DataForge

**Self-Hosted Data Observability, ODCS Data Contract Registry, Freshness/Volume/PSI Quality Engine, Column-Lineage Blast-Radius DAG & Zero-Leakage Consumer Data SLA Portal**

> Built for B2B SaaS Data Engineering, Analytics Engineering, AI/ML Platform & FinTech Teams.  
> Drop-in self-hosted alternative to **Monte Carlo ($30k–$120k/yr)**, **Soda Cloud ($15k–$45k/yr)**, and **Bigeye**.  
> **Zero external dependencies** (pure Node.js 18+ standard library) · **~$0–$5/mo OpEx** · **$49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License**.

---

## Key Commercial Capabilities

1. **ODCS Data Contract Registry, Zero-Eval Static Linter & Breaking Schema Differ (`src/contract-engine.js`)**
   - Versioned ODCS v3.0.1 data contracts with canonical `contractVersionSha256`, revision history, PII/masking classifications, and YAML export (`GET /api/contracts/:datasetKey/odcs`).
   - **Zero-Eval Static Linter** (`POST /api/contracts/lint`) blocks unsafe JS/SQL expressions, duplicate/unknown columns, ReDoS-vulnerable regex patterns, and unmasked Tier-0 PII (`409 CONTRACT_LINT_BLOCKED`).
   - **Deterministic Breaking Schema Differ** detects `COLUMN_DROPPED`, `TYPE_INCOMPATIBLE`, `NULLABILITY_WIDENED`, `PRIMARY_KEY_REMOVED`, and `PII_UNMASKED` vs safe `TYPE_WIDENED` and `COLUMN_ADDED`.
2. **Deterministic Data Quality, Freshness, Volume Z-Score & PSI Drift Engine (`src/quality-engine.js`)**
   - Single idempotent run (`idempotencyKey`) evaluates Freshness SLA lag, Volume Bounds + Rolling Z-Score anomalies, Population Stability Index (**PSI** `<0.10 STABLE`, `0.10–0.25 MODERATE_DRIFT`, `>=0.25 SEVERE_DRIFT`), column rules (`not_null`, `unique`, `accepted_values`, `range`, `pattern`, `referential`, `no_unmasked_pii`), and inline observed schema diffs.
   - Automatically scrubs leaked secrets/SSNs/DB URIs from metadata and notes before persistence, opens deduplicated blast-radius incidents, and seals an **Ed25519 `DFQT1` Quality Run Certificate**.
   - **CI/CD Pipeline Promotion Gate** (`POST /api/gate/evaluate`) enforces global/dataset freezes (`423`), open incidents, live freshness lag, `strictWarn`, and transitive upstream dependency health (`409 DATA_GATE_BLOCKED`).
3. **Cycle-Safe Table & Column Lineage Blast-Radius DAG (`src/lineage-engine.js`)**
   - Strictly acyclic DAG (`409 LINEAGE_CYCLE_DETECTED`) tracking multi-hop downstream datasets, executive dashboards, ML models, reverse-ETL syncs, and customer APIs.
   - Computes exact integer-cent `totalCustomerImpactArrCents`, `blastRadiusScore`, upstream root-cause dependencies, and column-level lineage traces (`?column=amount_cents`).
4. **Dual-Control SoD Contract Waivers, Radar & Monthly SLA Certificates (`src/waiver-engine.js`, `src/radar-engine.js`)**
   - Engineers submit `contractVersionSha256`-bound waivers; strict **Separation of Duties** blocks self-approval (`409 SELF_APPROVAL_FORBIDDEN`). Independent `data_governance`/`admin` approval seals an **Ed25519 `DFWA1` Waiver Certificate**.
   - Radar sweep (`POST /api/radar/sweep`) auto-expires elapsed waivers, deduplicates 24h staleness/expiry alerts, and issues **Ed25519 `DFSL1` Monthly Data SLA** & **`DFPS1` Workspace Posture** certificates.
5. **Enterprise Security, Quarantine Vault & Zero-Leakage Consumer SLA Portal (`src/vault-engine.js`, `src/security.js`)**
   - **AES-256-GCM AAD-Bound Quarantine Vault** with automatic secret scrubbing, tamper detection (`422 VAULT_TAMPER_DETECTED`), and zero-downtime KEK rotation (`POST /api/vault/rotate-kek`).
   - **Salted-Scrypt PIN-Gated Consumer Data SLA Portal** (`/portal/:slug`, `DFCP1` tokens + instant JTI revocation `401 TOKEN_REVOKED`) strictly strips internal notes, warehouse connection hints, vault artifacts, and postmortem notes.
   - 6-role Domain/Dataset-Scoped RBAC (`df_adm_`, `df_eng_`, `df_anl_`, `df_gov_`, `df_con_`, `df_obs_`), dual-key Ed25519 JWKS rotation (`/.well-known/jwks.json`), SSRF-hardened dual-secret HMAC webhooks (`X-DataForge-Signature`), live SSE stream (`/api/stream`), formula-safe UTF-8 BOM CSV exports, printable A4 Governance Pack HTML, Prometheus `/metrics`, SHA-256 tamper-evident audit chain, and 1-line Shadow-DOM Data Health Badge (`/widget.js`).

---

## Quick Start

```bash
node src/server.js
```

- **Command Studio UI:** `http://127.0.0.1:4056/`
- **Demo Consumer Data SLA Portal:** `http://127.0.0.1:4056/portal/acme-analytics-sla` (Demo PIN: `5619`)
- **Public JWKS:** `http://127.0.0.1:4056/.well-known/jwks.json`
- **Prometheus Metrics:** `http://127.0.0.1:4056/metrics`

### Run Automated Verification Suite

```bash
node --test tests/dataforge.test.js
```

---

## Official SDK & Express Middleware (`sdk/index.js`)

```js
const {
  DataForgeClient,
  requireHealthyDataset,
  dataForgeWebhookMiddleware,
  verifyCertificateOffline,
} = require('./sdk');

const client = new DataForgeClient({
  baseUrl: 'http://127.0.0.1:4056',
  apiKey: process.env.DATAFORGE_API_KEY,
});

// Block ML inference or customer BI API when upstream dataset fails SLA
app.get('/api/v1/billing-preview', requireHealthyDataset({
  client,
  datasetKey: 'subscriptions_mrr',
  includeUpstream: true,
}), billingPreviewHandler);
```

## Official CI/CD CLI (`bin/dataforge.js`)

```bash
# CI/CD Pipeline Promotion Gate (exits 0 ALLOW, 2 BLOCK)
node bin/dataforge.js data-gate --dataset orders_fact --server http://127.0.0.1:4056 --api-key $DATAFORGE_API_KEY

# Compute Column-Level Lineage Blast Radius
node bin/dataforge.js blast-radius --dataset orders_fact --column amount_cents --server http://127.0.0.1:4056 --api-key $DATAFORGE_API_KEY

# Static Lint ODCS Data Contract JSON
node bin/dataforge.js lint-contract ./orders_fact.contract.json

# Offline Ed25519 Certificate Verification
node bin/dataforge.js verify-cert ./dfqt1-cert.json --jwks http://127.0.0.1:4056/.well-known/jwks.json
```

## Embeddable 1-Line Data Health Badge Widget

```html
<script src="http://127.0.0.1:4056/widget.js" data-server="http://127.0.0.1:4056"></script>
```
