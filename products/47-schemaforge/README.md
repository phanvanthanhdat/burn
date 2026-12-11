# SchemaForge — Self-Hosted API Contract Registry & Breaking-Change Governance Studio

**Stop shipping silent breaking API changes to enterprise partners.**

SchemaForge is a zero-dependency Node.js 18+ commercial API contract registry, deterministic OpenAPI 3.x / JSON-Schema AST breaking-change detector, RFC 8594 Deprecation & Sunset Radar, Consumer ARR Blast-Radius Matrix, and Zero-Leakage Partner API Migration Portal — designed to replace Optic, Bump.sh, Redocly Enterprise, and Postman API Governance at **$0–$5/mo self-hosted OpEx**.

## Key Commercial Capabilities

1. **Deterministic OpenAPI 3.0/3.1 & JSON-Schema AST Breaking-Change Engine**
   - Cycle-safe internal `$ref` JSON Pointer dereferencer (`#/components/schemas/...`, RFC 6901 unescaping) + `allOf` flattening.
   - Type-theory-aware Request (contravariant) vs. Response (covariant) schema diffing across 20+ rules: removed endpoints/params/fields, newly required inputs, tightened enums/bounds/formats/nullability, response enum expansion, response nullability widening, and security scheme tightening.
   - Automatic SemVer bump recommendation & SemVer major-bump enforcement.
   - Spectral-style Governance Linter (HTTPS servers, `operationId`, authenticated mutating routes, 2xx/4xx response coverage).

2. **Hard CI/CD Breaking-Change Gate + Dual-Control SoD Waivers (`SFDW1`)**
   - Blocks breaking contract publishes (`409 BREAKING_CHANGE_GATE_BLOCKED`) unless backed by an approved Dual-Control Waiver (`SFDW1`) or Admin Break-Glass override.
   - Enforces Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) so engineers cannot self-approve their own breaking changes.
   - Mints offline-verifiable native Ed25519 **`SFCR1` Contract Release**, **`SFDW1` Waiver**, **`SFDS1` Sunset Decommission**, and **`SFPS1` Workspace Posture** certificates with zero-downtime dual-key JWKS rotation.

3. **RFC 8594 Sunset Radar & Consumer ARR Blast-Radius Matrix**
   - Tracks internal & external API consumers with subscribed endpoints and ARR USD at risk.
   - Enforces minimum notice windows (90 days for enterprise partners, 30 days standard) and generates exact RFC 9745 `Deprecation`, RFC 8594 `Sunset`, and `Link` headers plus copy-paste Nginx gateway configs.
   - Blocks unsafe endpoint decommission (`409 DECOMMISSION_GATE_BLOCKED`) while active consumers remain unmigrated.
   - Idempotent 24h-cooldown Governance Radar Sweep with SSRF-guarded HMAC-SHA256 webhooks (`t=...,v1=...,v0=...` dual-secret rotation).

4. **Zero-Leakage Partner API Migration Portal (`SFPP1`) & Trust Widget**
   - Salted `scrypt` PIN-gated migration portals strictly scoped to a single partner (zero leakage of other customers, ARR, or internal notes) with instant JTI revocation and self-service migration sign-off.
   - 1-Line Shadow-DOM API Stability Trust Badge Widget (`/widget.js`).

5. **AES-256-GCM AAD-Bound Spec & Runbook Vault**
   - Encrypts sensitive OpenAPI contracts and NDA migration runbooks with per-document AAD binding, audited decryption reason enforcement, and zero-downtime KEK re-wrap rotation.

## Quick Start

```bash
cd products/47-schemaforge
npm start
# Open http://127.0.0.1:4747
# Demo Admin Key: sf_adm_demo_admin_key_2026_schemaforge
# Demo Partner Portal PIN: 2026
```

## CLI Usage (CI/CD Ready)

```bash
# Offline AST breaking-change diff (exit 0 = compatible, exit 2 = breaking)
node bin/schemaforge.js diff --base v1.json --target v2.json --markdown

# Remote CI/CD release gate (exit 0 = PASS, exit 2 = FAIL)
node bin/schemaforge.js ci-gate --url http://127.0.0.1:4747 --key sf_adm_... --api payments-core --spec candidate.json --version 2.3.0

# Export ready-to-deploy Nginx RFC 8594 Sunset headers
node bin/schemaforge.js sunset-nginx --url http://127.0.0.1:4747 --key sf_adm_... --api payments-core
```

## SDK & Express Middlewares

```js
const {
  SchemaForgeClient,
  rfc8594SunsetMiddleware,
  requireContractComplianceGate,
  schemaForgeWebhookMiddleware,
  verifyContractCertificate
} = require('./sdk');

const sf = new SchemaForgeClient({ baseUrl: 'http://127.0.0.1:4747', apiKey: process.env.SCHEMAFORGE_KEY });
app.use(rfc8594SunsetMiddleware(sf, { apiSlug: 'payments-core' }));
```

## Verification

```bash
node --test tests/schemaforge.test.js
```

## Commercial Licensing & Unit Economics

- **Target Buyers:** B2B SaaS API/Platform Engineering Teams, Fintech/Payment API Providers, Dev Shops.
- **Pricing:** $39–$139/mo Flat Team SaaS or **$259 Self-Hosted Pro License** (unlimited APIs, seats, and partner portals).
- **OpEx:** **$0–$5/mo** (Single zero-dependency Node.js 18+ container, zero external DB required).
