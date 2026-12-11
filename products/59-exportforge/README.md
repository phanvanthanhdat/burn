# ExportForge

**Self-Hosted B2B SaaS Scheduled Data Export, White-Label Customer Reporting Studio, Role-Based PII Masking Engine & Zero-Leakage Expiring Download Portal**

> Built for B2B SaaS Product, Platform & Data Engineering Teams shipping customer-facing reporting and scheduled exports without enterprise BI taxes.  
> Drop-in self-hosted alternative to **Metabase Enterprise ($500–$2,000+/mo)**, **Explo ($600–$2,500+/mo)** & **Embeddable**.  
> **Zero external dependencies** (pure Node.js 18+ standard library) · **~$0–$5/mo OpEx** · **$39–$139/mo Flat SaaS or $259 Self-Hosted Pro License**.

---

## Key Commercial Capabilities

1. **Declarative White-Label Report Blueprints & Zero-Eval Static Linter (`src/blueprint-engine.js`)**
   - Versioned report schemas (`blueprintVersionSha256` + revision archive), custom company branding/accent colors/watermarks, group-by aggregations (`count`/`sum`/`avg`/`min`/`max`), and static linter (`POST /api/blueprints/lint`, `409 BLUEPRINT_LINT_BLOCKED`) blocking `eval`/`Function`/`require`/ReDoS and unmasked sensitive PII (`ssn`/`card`).
2. **Role-Based PII Masking & Multi-Format Deterministic Renderers (`src/masking-engine.js`)**
   - Strictly enforces per-tenant isolation (`row.tenantId === tenantId`) so cross-tenant rows can never leak into any export.
   - 7 masking strategies: `redact`, `partial_email`, `last4`, `hash_sha256` (salted deterministic pseudonym), `generalize_bucket`, `drop`, and `none` (governed by Dual-Control SoD waivers), plus automatic deep secret scrubbing for AWS/Stripe/GitHub/JWT/DB URI leaks.
   - Multi-format deterministic output: **Formula-Safe Raw UTF-8 BOM CSV (`0xEF 0xBB 0xBF`)**, **White-Label Printable A4 HTML**, **JSON Envelope**, and **NDJSON**.
3. **Expiring Burn-After-N Download Links, Cron Schedules & Ed25519 Certificates (`src/export-engine.js`, `src/schedule-engine.js`)**
   - Every export run is encrypted into the **AES-256-GCM AAD Vault** and sealed with an offline-verifiable Ed25519 **`EXPR1`** certificate (`/.well-known/jwks.json`).
   - Expiring download links enforce TTL expiry (`410 LINK_EXPIRED`), burn-after-N download caps (`410 DOWNLOAD_LIMIT_REACHED`), manual revocation (`410 LINK_REVOKED`), and forensic headers (`X-ExportForge-Watermark`, `X-ExportForge-SHA256`, `X-ExportForge-Cert-Id`).
   - Scheduled report ticker (`POST /api/schedules/tick`) runs idempotent due schedules and seals **`EXSC1`** delivery receipts.
4. **Dual-Control SoD PII Exception Waivers & Compliance Gate (`src/waiver-engine.js`, `src/radar-engine.js`)**
   - Blocks unmasked PII exports (`409 RAW_PII_WAIVER_REQUIRED`) and row-cap overrides (`409 ROW_LIMIT_EXCEEDED`) unless backed by a time-boxed, version-bound **`EXWA1`** waiver approved by a distinct steward (`409 SELF_APPROVAL_FORBIDDEN`).
   - Global & per-tenant export freezes (`423`), 24h cooldown radar sweep sealing **`EXPS1`** posture certificates, and CI/CD / Runtime Export Compliance Gate (`POST /api/gate/evaluate`, Express `requireExportComplianceGate`, Async CLI `export-gate`).
5. **Enterprise Security, AES-256-GCM Vault & Zero-Leakage Customer Portal (`src/vault-engine.js`, `src/security.js`)**
   - AES-256-GCM AAD-bound vault with mandatory decrypt audit reason, tamper detection (`422 VAULT_TAMPER_DETECTED`), zero-downtime KEK rotation, and GDPR cryptographic shredding (`410 ARTIFACT_SHREDDED`).
   - **Salted-Scrypt PIN-Gated Customer Download Portal** (`/portal/:slug`, `EXCP1` + instant JTI revocation `401 TOKEN_REVOKED`) — customers view ONLY their tenant's masked exports and trigger self-serve masked reports with zero cross-tenant or internal-note leakage.
   - 6-role tenant/blueprint-scoped RBAC (`ef_adm_`, `ef_dpo_`, `ef_anl_`, `ef_pub_`, `ef_app_`, `ef_obs_`), dual-key Ed25519 JWKS rotation, hardened SSRF dual-secret HMAC webhooks (`X-ExportForge-Signature`), live SSE stream (`/api/stream`), Prometheus `/metrics`, printable A4 Governance Pack HTML, SHA-256 tamper-evident audit chain, and 1-line Shadow-DOM Widget (`/widget.js`).

---

## Quick Start

```bash
node src/server.js
```

- **Command Studio UI:** `http://127.0.0.1:4059/`
- **Demo Customer Portal:** `http://127.0.0.1:4059/portal/acme-corp-reports` (Demo PIN: `5924`)
- **Public JWKS:** `http://127.0.0.1:4059/.well-known/jwks.json`
- **Prometheus Metrics:** `http://127.0.0.1:4059/metrics`

### Run Automated Verification Suite

```bash
node --test tests/exportforge.test.js
```

---

## Official SDK & Express Middleware (`sdk/index.js`)

```js
const {
  ExportForgeClient,
  requireExportComplianceGate,
  exportForgeWebhookMiddleware,
  verifyCertificateOffline,
} = require('./sdk');

const client = new ExportForgeClient({
  baseUrl: 'http://127.0.0.1:4059',
  apiKey: process.env.EXPORTFORGE_API_KEY,
});

// Block uncompliant or unwaived raw-PII export triggers at API edge
app.post('/api/v1/reports/export', requireExportComplianceGate({
  client,
}), exportHandler);
```

## Official Async CLI (`bin/exportforge.js`)

```bash
# Static lint a report blueprint JSON (exit 0 clean, 2 blocked)
node bin/exportforge.js lint-blueprint ./blueprint.json

# CI/CD or runtime export compliance gate (exit 0 ALLOW/WARN, 2 BLOCK)
node bin/exportforge.js export-gate --blueprint bp-tenant-billing-ledger --tenant acme-corp --server http://127.0.0.1:4059 --api-key $EXPORTFORGE_API_KEY

# Offline Ed25519 EXPR1/EXWA1/EXSC1/EXPS1 Certificate Verification
node bin/exportforge.js verify-cert ./expr1-cert.json --jwks http://127.0.0.1:4059/.well-known/jwks.json
```

## Embeddable 1-Line Trust & Report Portal Widget

```html
<script src="http://127.0.0.1:4059/widget.js" data-server="http://127.0.0.1:4059" data-portal="acme-corp-reports"></script>
```
