# RunbookForge

**Self-Hosted Automated Incident Runbook & SOP Execution Ledger, Step-by-Step Break-Glass Dual-Control Approval Gate, Runbook Freshness Radar & Post-Incident Evidence Studio**

> Built for SRE, DevOps, Platform Engineering Teams, MSPs & Regulated B2B SaaS Vendors (**SOC2 CC7.4 · EU DORA Art. 11/17 · ISO 27001 A.5.24 · PCI-DSS 4.0 Req 12.10**).  
> Drop-in self-hosted alternative to **PagerDuty Process Automation / Rundeck Enterprise ($20k–$60k/yr)**, **FireHydrant ($15k–$45k/yr)**, and **Rootly ($18k–$50k/yr)**.  
> **Zero external dependencies** (pure Node.js 18+ standard library) · **~$0–$5/mo OpEx** · **$39–$139/mo Flat Team SaaS or $259 Self-Hosted Pro License**.

---

## Key Commercial Capabilities

1. **SHA-256 Version-Locked Runbook & SOP Registry (`src/runbook-engine.js`)**
   - Every published runbook revision computes a canonical `versionSha256` hash across its parameters, steps, blast-radius tiers, and rollback references.
   - Immutable step snapshots lock in-flight incident executions so mid-outage edits can never silently mutate running procedures.
   - Deterministic version-to-version diff (`GET /api/runbooks/:id/diff?from=1&to=2`).
2. **Zero-Eval Static Safety Linter (`POST /api/runbooks/lint` & CLI `lint`)**
   - Blocks dangerous unguarded commands (`rm -rf /`, `DROP DATABASE`, `TRUNCATE TABLE`, `kubectl delete namespace`, `curl|sh`), hardcoded production credentials, undeclared `{{param}}` placeholders, invalid rollback references, and unguarded production critical steps before publish (`409 RUNBOOK_LINT_BLOCKED`).
3. **Step-by-Step Execution Ledger & Break-Glass Dual-Control Gate (`src/execution-engine.js`)**
   - Strict parameter schema validation & shell-metacharacter injection blocking (`400 UNSAFE_PARAMETER_VALUE`).
   - Production `critical` / `break_glass_mutation` steps enforce hard Dual-Control Separation of Duties (`409 DUAL_CONTROL_APPROVAL_REQUIRED`, `409 SELF_APPROVAL_FORBIDDEN`).
   - Approvers (`admin`, `incident_commander`, `sre_lead`) issue time-boxed Ed25519 **`RFAP1`** Break-Glass Approval Certificates cryptographically bound to `runbookVersionSha256` and `renderedCommandSha256`.
   - Automatic secret scrubbing on captured operator outputs (Stripe, AWS, GitHub, Slack, Bearer tokens, DB URIs) before ledger persistence.
   - Finalized executions automatically seal Ed25519 **`RFEX1`** Execution Completion Certificates and export clean Post-Incident Timeline Markdown reports.
4. **Runbook Freshness Radar & Service Tier-0/Tier-1 Coverage Matrix (`src/radar-engine.js`)**
   - Classifies every runbook (`fresh`, `expiring_soon`, `stale`, `critically_stale`), tracks tabletop/staging drill attestations (**`RFDR1`**), flags uncovered Tier-0/Tier-1 services, identifies step failure hotspots, and issues Ed25519 **`RFPS1`** Workspace Readiness Posture Certificates.
5. **CI/CD Production Change Readiness Gate (`src/gate-engine.js` & CLI `readiness-gate`)**
   - Blocks production releases (`409` / CLI exit `2`) when a service lacks published SEV1 runbooks, has stale critical runbooks, has an active SEV1 incident execution in progress, or when Global Execution Freeze is active.
6. **AES-256-GCM AAD-Bound RCA Vault & Zero-Leakage Auditor Portals (`src/vault-engine.js`)**
   - Post-incident RCA transcripts encrypted at rest with AES-256-GCM bound to `${workspaceId}|${docId}|v${version}|${classification}` AAD + zero-downtime KEK re-wrapping rotation.
   - Salted-scrypt PIN-gated External Auditor & Stakeholder Portals (`RFIP1` HMAC tokens + instant JTI revocation) exposing strictly scoped services/runbooks/executions without leaking internal secrets or keys.
7. **Enterprise Hardening**
   - 6-role RBAC API keys (`rf_adm_`, `rf_cmd_`, `rf_sre_`, `rf_ops_`, `rf_aud_`, `rf_obs_`) with environment & service scoping.
   - Dual-key zero-downtime Ed25519 JWKS rotation (`/.well-known/jwks.json`).
   - SSRF-hardened outbound webhooks (blocks obfuscated decimal/hex/octal hosts, IPv4-mapped IPv6 `[::ffff:169.254.169.254]`, cloud metadata, private ranges, embedded creds) with dual-secret HMAC signing (`X-RunbookForge-Signature`).
   - Tamper-evident SHA-256 hash-chained audit ledger, formula-safe UTF-8 BOM CSV exports, printable A4 Audit Pack HTML, Prometheus `/metrics`, SSE live stream, 1-line Shadow-DOM Readiness Widget, and strict CSP (`script-src 'self'; style-src 'self'`).

---

## Quick Start

```bash
node src/server.js
```

- **Command Studio UI:** `http://127.0.0.1:4053/`
- **Demo Auditor Portal:** `http://127.0.0.1:4053/portal/vanguard-soc2-audit` (Demo PIN: `8842`)
- **Public JWKS:** `http://127.0.0.1:4053/.well-known/jwks.json`
- **Prometheus Metrics:** `http://127.0.0.1:4053/metrics`

### Run Automated Verification Suite

```bash
node --test tests/runbookforge.test.js
```

---

## Official SDK & Express Middleware (`sdk/index.js`)

```js
const {
  RunbookForgeClient,
  requireRunbookReadinessGate,
  runbookForgeWebhookMiddleware,
  verifyExecutionCertificate,
} = require('./sdk');

const client = new RunbookForgeClient({
  baseUrl: 'http://127.0.0.1:4053',
  apiKey: process.env.RUNBOOKFORGE_API_KEY,
});

// Block deployments/endpoints if Tier-0 service has stale runbooks or an active SEV1 outage
app.post('/deploy/payments', requireRunbookReadinessGate({
  client,
  serviceSlug: 'payments-ledger-api',
  environment: 'prod',
}), deployHandler);
```

## Official CI/CD CLI (`bin/runbookforge.js`)

```bash
# CI/CD Readiness Gate (exits 0 on ALLOW, 2 on BLOCK)
node bin/runbookforge.js readiness-gate --service payments-ledger-api --env prod --server http://127.0.0.1:4053 --api-key $RUNBOOKFORGE_API_KEY

# Static Safety Linter on a local runbook JSON file
node bin/runbookforge.js lint ./my-runbook.json

# Offline Ed25519 Certificate Verification
node bin/runbookforge.js verify-cert ./rfex1-cert.json --jwks http://127.0.0.1:4053/.well-known/jwks.json
```

## Embeddable 1-Line Readiness Widget

```html
<script src="http://127.0.0.1:4053/widget.js" data-server="http://127.0.0.1:4053"></script>
```
