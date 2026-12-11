# ImportForge

**Self-Hosted B2B SaaS Customer CSV/JSON Data Importer, Fuzzy Column Auto-Mapper, Row-Level Validation & Quarantine Engine, Atomic Rollback Ledger & Zero-Leakage Customer Import Portal**

> Built for B2B SaaS Product, Onboarding & Platform Engineering Teams.  
> Drop-in self-hosted alternative to **Flatfile ($15k–$50k/yr)** and **OneSchema ($12k–$36k/yr)**.  
> **Zero external dependencies** (pure Node.js 18+ standard library) · **~$0–$5/mo OpEx** · **$39–$139/mo Flat SaaS or $259 Self-Hosted Pro License**.

---

## Key Commercial Capabilities

1. **Declarative Import Blueprint Registry & Zero-Eval Static Linter (`src/blueprint-engine.js`)**
   - Versioned schemas with canonical `blueprintVersionSha256`, revision archiving, column aliases, PII masking policies, composite `uniqueKeys`, JSON Schema Draft 2020-12 export, and UTF-8 BOM CSV template downloads.
   - **Zero-Eval Linter** (`POST /api/blueprints/lint`) blocks unsafe dynamic expressions (`eval(`, `Function(`, `require(`, `process.env`), ReDoS-vulnerable regexes, unsupported types/transforms, and unmasked PII policy violations (`409 BLUEPRINT_LINT_BLOCKED`).
2. **Pure-JS RFC 4180 CSV/TSV/JSON Parser & Damerau-Levenshtein Fuzzy Auto-Mapper (`src/parser-mapper.js`)**
   - Handles UTF-8 BOM, multiline quoted fields, escaped quotes, auto-delimiter detection (`,`, `;`, `\t`, `|`), JSON arrays, and NDJSON.
   - Scores every uploaded header against blueprint keys, labels, aliases, token Jaccard + Damerau-Levenshtein fuzzy similarity, and sample-value type inference (`email`, `currency_cents`, `date_iso`, `phone_e164`, `uuid`, `url`, `boolean`).
3. **Deterministic Bulk Transform, Row Validator & Quarantine Repair Engine (`src/transform-validator.js`)**
   - Applies ordered zero-eval transforms (`trim`, `lowercase`, `uppercase`, `collapse_whitespace`, `strip_currency`, `normalize_phone`, `parse_date_iso`, `boolean_coerce`, `null_if_empty`, `strip_formula_prefix`).
   - Exact integer-cent currency conversion (`$1,234.56` -> `123456`, zero floating-point drift), single & composite `uniqueKeys` duplicate detection, raw credential/secret leak blocking (`SECRET_DETECTED_IN_CELL`), and inline cell-level quarantine patching (`POST /api/sessions/:id/quarantine/patch`) without re-uploading.
4. **Idempotent Atomic Commit, 1-Click Rollback & Dual-Control SoD Waivers (`src/commit-engine.js`, `src/waiver-engine.js`)**
   - Enforces `idempotencyKey` deduplication, Global/Blueprint Freeze (`423`), error-rate caps (`maxErrorRatePct`), strict zero-quarantine mode, and `requireGovernanceOverRows` thresholds (`409 GOVERNANCE_WAIVER_REQUIRED`).
   - Strict **Separation of Duties** blocks waiver self-approval (`409 SELF_APPROVAL_FORBIDDEN`) and seals Ed25519 **`IFWA1`** certificates.
   - Commits generate an immutable rollback manifest, encrypt staging rows into the **AES-256-GCM AAD Vault**, seal Ed25519 **`IFCM1`** certificates, and dispatch signed webhooks. **1-Click Atomic Rollback** (`POST /api/commits/:id/rollback`) seals Ed25519 **`IFRB1`** and broadcasts `import.rolled_back` with exact `revertedRecordIds`.
5. **Enterprise Security, Staging PII Vault & Zero-Leakage Customer Import Portal (`src/vault-engine.js`, `src/security.js`)**
   - **AES-256-GCM AAD-Bound Staging PII Vault** with mandatory decrypt reason, tamper detection (`422 VAULT_TAMPER_DETECTED`), zero-downtime KEK rotation, and GDPR cryptographic shredding.
   - **Salted-Scrypt PIN-Gated Customer Import Portal** (`/portal/:slug`, `IFCP1` tokens + instant JTI revocation `401 TOKEN_REVOKED`) lets customers upload CSVs, fix quarantined rows, and commit imports with zero exposure of internal notes, webhook URLs, or other customers' data.
   - 6-role Domain/Blueprint-Scoped RBAC (`if_adm_`, `if_eng_`, `if_ops_`, `if_gov_`, `if_app_`, `if_obs_`), dual-key Ed25519 JWKS rotation (`/.well-known/jwks.json`), SSRF-hardened dual-secret HMAC webhooks (`X-ImportForge-Signature`), live SSE stream (`/api/stream`), formula-safe raw UTF-8 BOM CSVs, printable A4 Governance Pack HTML, Prometheus `/metrics`, SHA-256 tamper-evident audit chain, and 1-line Shadow-DOM Widget (`/widget.js`).

---

## Quick Start

```bash
node src/server.js
```

- **Command Studio UI:** `http://127.0.0.1:4057/`
- **Demo Customer Import Portal:** `http://127.0.0.1:4057/portal/acme-crm-onboarding` (Demo PIN: `5721`)
- **Public JWKS:** `http://127.0.0.1:4057/.well-known/jwks.json`
- **Prometheus Metrics:** `http://127.0.0.1:4057/metrics`

### Run Automated Verification Suite

```bash
node --test tests/importforge.test.js
```

---

## Official SDK & Express Middleware (`sdk/index.js`)

```js
const {
  ImportForgeClient,
  requireCleanImportSession,
  importForgeWebhookMiddleware,
  verifyCertificateOffline,
} = require('./sdk');

const client = new ImportForgeClient({
  baseUrl: 'http://127.0.0.1:4057',
  apiKey: process.env.IMPORTFORGE_API_KEY,
});

// Guard downstream ingestion endpoint until customer import session passes ImportForge Gate
app.post('/api/v1/crm/apply-import', requireCleanImportSession({
  client,
  blueprintKey: 'crm_contacts',
  strictZeroQuarantine: true,
}), applyImportHandler);
```

## Official Async CLI (`bin/importforge.js`)

```bash
# Static lint an Import Blueprint JSON
node bin/importforge.js lint-blueprint ./crm_contacts.blueprint.json

# Preview Damerau-Levenshtein Fuzzy Auto-Mapping for a customer CSV
node bin/importforge.js auto-map --blueprint ./crm_contacts.blueprint.json --file ./customer.csv

# CI/CD Import Gate (exits 0 ALLOW/WARN, 2 BLOCK)
node bin/importforge.js import-gate --session imp_123456 --server http://127.0.0.1:4057 --api-key $IMPORTFORGE_API_KEY

# Offline Ed25519 IFCM1/IFRB1/IFWA1/IFPS1 Certificate Verification
node bin/importforge.js verify-cert ./ifcm1-cert.json --jwks http://127.0.0.1:4057/.well-known/jwks.json
```

## Embeddable 1-Line Customer Importer Widget

```html
<script src="http://127.0.0.1:4057/widget.js" data-server="http://127.0.0.1:4057" data-portal="acme-crm-onboarding"></script>
```
