# QuotaForge

**Self-Hosted B2B SaaS Seat, Feature Entitlement & Usage Plan Matrix Engine, Enterprise Custom-Contract Override Ledger, Overage Soft/Hard Guardrails & Zero-Leakage Customer Plan Inspector Portal**

> Built for B2B SaaS Product, Platform & RevOps Teams shipping **PLG + Enterprise Hybrid Tiers**.  
> Drop-in self-hosted alternative to **Stigg ($300–$1,500+/mo)**, **Schematic ($250–$1,200+/mo)**, and **LaunchDarkly Entitlements**.  
> **Zero external dependencies** (pure Node.js 18+ standard library) · **~$0–$5/mo OpEx** · **$39–$139/mo Flat SaaS or $259 Self-Hosted Pro License**.

---

## Key Commercial Capabilities

1. **Versioned Plan Matrix, Inheritance & Zero-Eval Linter (`src/catalog-engine.js`)**
   - Supports 3 first-class SaaS entitlement types: **Boolean Flags** (`sso_saml`, `audit_log_export`), **Metered Quotas** (`ai_copilot_queries`, `api_requests_monthly`), and **Named Seat Pools** (`builder_seats`, `viewer_seats`).
   - Plans support cycle-safe `extendsPlanKey` inheritance (`free` → `starter` → `growth` → `enterprise`), immutable version bumps with canonical `matrixVersionSha256`, and stackable commercial **Add-Ons**.
   - **Zero-Eval Plan Linter** (`POST /api/plans/lint`) blocks unsafe expressions, unknown feature references, negative limits, and cyclic inheritance (`409 PLAN_LINT_BLOCKED`).
   - **Controlled Plan Migration Engine** (`migrate/preview` + `migrate/execute`) identifies customer gains/regressions, supports automatic grandfathering of over-limit accounts, and seals an Ed25519 **`QFMG1`** migration certificate.
2. **Deterministic Multi-Layer Entitlement Resolver & Guardrails (`src/entitlement-engine.js`)**
   - Resolves entitlements with a transparent, explainable `resolutionTrace`: `Base Plan (Inherited)` → `Stackable Add-Ons` → `Approved Custom-Contract Overrides` → `Suspension / Emergency Freeze`.
   - Enforces 4 commercial overage policies: `hard_block` (`402 QUOTA_EXCEEDED` / `SEAT_LIMIT_EXCEEDED`), `grace_buffer` (configurable % buffer), `soft_warn` (80%/95% expansion alerts), and `payg_overage` (exact integer-cent accrued overage billing) — returning dynamic `upgradeSuggestion` recommendations on every warning or block.
   - Idempotent metered consumption (`idempotencyKey`), named-seat allocation/reclamation, and Ed25519 **`QFEN1`** signed offline entitlement snapshots for sub-ms edge evaluation.
3. **Enterprise Custom-Contract Override Ledger with Dual-Control SoD (`src/override-engine.js`)**
   - Allows RevOps/Sales to submit time-boxed enterprise overrides bound to CRM `contractRef` and `overridePayloadSha256`.
   - Enforces strict **Separation of Duties** (`409 SELF_APPROVAL_FORBIDDEN`): only an independent `admin` or `finance_approver` can approve, sealing an Ed25519 **`QFOV1`** Override Certificate and pushing instant SSE invalidation.
   - Automatic expiry reversion during radar sweeps (`POST /api/radar/sweep`).
4. **Expansion Signal Radar, AES-256-GCM Contract Vault & Zero-Leakage Customer Portal (`src/radar-engine.js`, `src/vault-engine.js`)**
   - Surfaces hot PLG expansion signals (tenants ≥ 80% quota), expiring enterprise overrides, overage revenue, and issues Ed25519 **`QFPS1`** Workspace Posture Certificates.
   - Encrypts executed Order Forms in an **AES-256-GCM AAD-bound Vault** with tamper detection (`422 VAULT_TAMPER_DETECTED`) and zero-downtime KEK rotation (`POST /api/vault/rotate-kek`).
   - **Salted-Scrypt PIN-Gated Customer Plan Inspector Portal** (`QFCP1` tokens + instant JTI revocation `401 TOKEN_REVOKED`) strictly isolates tenant data with zero internal margin/COGS/note leakage.
5. **Enterprise Security & Ecosystem**
   - 6-role RBAC API keys (`qf_adm_`, `qf_prd_`, `qf_rev_`, `qf_fin_`, `qf_app_`, `qf_obs_`) with optional `allowedTenants` & `allowedFeatures` scoping.
   - Dual-key zero-downtime Ed25519 JWKS rotation (`/.well-known/jwks.json`), SSRF-hardened dual-secret HMAC webhooks (`X-QuotaForge-Signature`), live SSE stream (`/api/stream`), formula-safe UTF-8 BOM CSV exports, printable A4 Governance Pack HTML, Prometheus `/metrics`, tamper-evident SHA-256 audit chain, and 1-line Shadow-DOM usage widget (`/widget.js`).

---

## Quick Start

```bash
node src/server.js
```

- **Command Studio UI:** `http://127.0.0.1:4055/`
- **Demo Customer Plan Inspector Portal:** `http://127.0.0.1:4055/portal/acme-corp-plan` (Demo PIN: `5519`)
- **Public JWKS:** `http://127.0.0.1:4055/.well-known/jwks.json`
- **Prometheus Metrics:** `http://127.0.0.1:4055/metrics`

### Run Automated Verification Suite

```bash
node --test tests/quotaforge.test.js
```

---

## Official SDK, Sub-ms Local Cache & Express Middleware (`sdk/index.js`)

```js
const {
  QuotaForgeClient,
  requireEntitlement,
  quotaForgeWebhookMiddleware,
  verifyEntitlementSnapshot,
} = require('./sdk');

const client = new QuotaForgeClient({
  baseUrl: 'http://127.0.0.1:4055',
  apiKey: process.env.QUOTAFORGE_API_KEY,
});

// Sub-ms local offline evaluator backed by Ed25519 QFEN1 snapshots
const localEval = client.createLocalEvaluator({ ttlMs: 60000 });
await localEval.syncTenantSnapshot('acme-corp');
const fastCheck = localEval.evaluateLocal('acme-corp', 'sso_saml');

// Drop-in Express middleware enforcing feature access & metered quotas
app.post('/api/ai/query', requireEntitlement({
  client,
  featureKey: 'ai_copilot_queries',
  amount: 1,
  consume: true,
}), aiQueryHandler);
```

## Official CI/CD & Ops CLI (`bin/quotaforge.js`)

```bash
# Entitlement Gate (exits 0 on ALLOW, 2 on BLOCK)
node bin/quotaforge.js entitlement-gate --tenant acme-corp --feature sso_saml --server http://127.0.0.1:4055 --api-key $QUOTAFORGE_API_KEY

# Lint a plan matrix JSON before publishing
node bin/quotaforge.js lint-plan ./plan-spec.json

# Offline Ed25519 Certificate Verification
node bin/quotaforge.js verify-cert ./qfen1-cert.json --jwks http://127.0.0.1:4055/.well-known/jwks.json
```

## Embeddable 1-Line Usage & Plan Widget

```html
<script src="http://127.0.0.1:4055/widget.js" data-server="http://127.0.0.1:4055" data-tenant="velox-labs"></script>
```
