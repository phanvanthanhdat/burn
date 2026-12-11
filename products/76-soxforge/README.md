# SOXForge — Self-Hosted SOX 404 ICFR & PCAOB AS 2201 Internal Controls Studio

> **Replace AuditBoard ($40k–$120k/yr), Workiva ($50k–$150k/yr) & FloQast Compliance ($25k–$60k/yr) with a zero-dependency, self-hosted Node.js 18+ SOX 404 / §302 compliance studio that runs for $0–$5/mo.**

## Commercial Positioning & Target Market
- **Target Buyers**: Pre-IPO Series B–D SaaS CFOs, Controllers, Internal Audit Leaders, Public Mid-Market Finance Teams (SOX §404/§302, PCAOB AS 2201, COSO 2013, J-SOX).
- **Pricing Tiers**:
  - **Managed Flat Team SaaS**: $49/mo (Pre-IPO Starter), $99/mo (Multi-Entity Growth), $169/mo (Enterprise Unlimited Auditors & Entities — 0 per-seat auditor taxes).
  - **Self-Hosted Pro License**: **$289 one-time** (full source deployment inside customer VPC/on-prem with 0 external SaaS data egress).
- **Operating Cost**: **$0–$5/mo** (single-container Node.js 18+ with zero external runtime dependencies).

## Core Technical Capabilities
1. **Top-Down Risk Assessment & Exact Integer-Cent Materiality (`src/scoping-engine.js`)**:
   - Exact `BigInt` bps calculation for Overall Materiality (`OM`), Performance Materiality / Tolerable Misstatement (`PM`), and Clearly Trivial (`SAD`).
   - Automatic FSLA scoping (quantitative >= PM or qualitative fraud/ASC 606/related-party risk).
   - Zero-eval Static RCM Linter (`lintControl`) enforcing Segregation of Duties (`ownerEmail !== reviewerEmail`), PCAOB assertion mapping, IPE source-report declarations, ITGC dependencies, and Management Review Control (MRC) precision thresholds (`<= PM`).
2. **Deterministic PCAOB AS 2201 Sampling, Walkthroughs & Testing (`src/testing-engine.js`)**:
   - Exact Big-4 / PCAOB attribute sampling matrix (`ANNUAL` through `MULTIPLE_DAILY` & `AUTOMATED` Test-of-One).
   - **Automatic ITGC Reliance Escalation**: Automated controls automatically escalate from Test-of-One (1) to full manual transactional sample sizes (25/40/60) whenever any dependent ITGC is untested or ineffective!
   - Interim-to-year-end Roll-Forward sample calculation & exception expansion guardrails.
   - Dual-Control SoD certification (`409 SELF_APPROVAL_FORBIDDEN`) minting offline-verifiable Ed25519 `SXWT1` (Walkthrough) and `SXTE1` (TOE) certificates.
3. **Deficiency Severity Classifier & Materiality Aggregator (`src/deficiency-engine.js`)**:
   - Deterministic PCAOB AS 2201.62–.70 classifier (`CONTROL_DEFICIENCY`, `SIGNIFICANT_DEFICIENCY`, `MATERIAL_WEAKNESS`) with verified compensating-control mitigation rules and non-downgradeable strong indicators (senior management fraud, restatement).
   - **Account-Level & ITGC Root-Cause Aggregation**: Automatically escalates multiple CDs/SDs sharing an FSLA account or ITGC into an **Aggregated Material Weakness** when combined residual exposure reaches Overall Materiality or `>= 2` open SDs share a root cause.
   - Independent Re-Test Verification Gate (`409 RETEST_REQUIRED` / `409 SELF_APPROVAL_FORBIDDEN`).
4. **SOX §302/§404 Sub-Certifications, Period Lock & Filing Gate (`src/governance-engine.js`)**:
   - Dual-Control CFO/Controller sub-certification (`SXSC1`) that cryptographically locks fiscal periods (`423 PERIOD_LOCKED`).
   - Global SEC/PCAOB Audit Freeze (`423 AUDIT_FREEZE_ACTIVE`).
   - Dual-Control Temporary Waivers (`SXWA1`) + 24h-Cooldown ICFR Posture Radar (`SXPS1`, `429`).
   - Machine-enforceable **SOX 404 Filing / ERP Close Gate** (`POST /api/gate/evaluate`, Express `requireSox404Compliant` HTTP `451`, Async CLI `sox-gate` exit `0`/`2`).
5. **7-Year AES-256-GCM AAD Workpaper Vault (`src/vault-engine.js`)**:
   - Per-entity DEKs wrapped by rotatable KEK (`POST /api/vault/rotate-kek`).
   - AAD bound to `entityId|controlId|artifactId|v{version}` (`422 VAULT_TAMPER_DETECTED` on tampering).
   - 7-year SOX §802 / PCAOB AS 1215 legal hold (`409 LEGAL_HOLD_ACTIVE`) + irreversible crypto-shredding (`410 ARTIFACT_SHREDDED`).
6. **Zero-Leakage PIN-Gated External Big-4 Auditor Portal (`/portal`)**:
   - Scoped `SXAP1` HS256 session tokens backed by `scrypt`-hashed PINs, instant JTI revocation (`401 PORTAL_TOKEN_REVOKED`), and PBC Q&A workflow with zero leakage of internal secrets or out-of-scope entities.
7. **Enterprise Security, Exports & Observability**:
   - 6-role entity-scoped RBAC (`admin`, `cfo_approver`, `ia_manager`, `control_owner`, `external_auditor`, `entity_observer`).
   - Dual-key Ed25519 JWKS (`/.well-known/soxforge-keys.json`), hash-chained tamper-evident `auditLog`, prototype-pollution protection, protocol-first + obfuscated-IP + hex IPv4-mapped IPv6 SSRF guard, dual-secret HMAC webhooks with replay, live SSE, UTF-8 BOM CSV exports with formula neutralization, XSS-safe A4 HTML Assertion Pack, Prometheus `/metrics`, strict CSP, and AtomicStore durability.

## Quickstart
```bash
node src/server.js
# Studio UI:          http://127.0.0.1:3076/
# Big-4 Portal:       http://127.0.0.1:3076/portal (Invite: audinv_big4_fy26, PIN: 404900)
# JWKS Discovery:     http://127.0.0.1:3076/.well-known/soxforge-keys.json
# Prometheus Metrics: http://127.0.0.1:3076/metrics
```

## Official CLI Usage
```bash
# Offline PCAOB AS 2201 sample-size calculator (with ITGC failure escalation)
node bin/soxforge.js sample-size --frequency AUTOMATED --risk HIGH --type AUTOMATED --itgc-failed

# CI/CD or ERP Filing Close Gate (exits 0 on ALLOW, 2 on BLOCK)
node bin/soxforge.js sox-gate --period 2026-FY

# Offline Ed25519 certificate verification
node bin/soxforge.js verify-cert --token <SXWT1|SXTE1|SXSC1|SXWA1|SXPS1>
```

## Official SDK & Express Middleware
```js
const { SOXForgeClient, requireSox404Compliant, verifySubCert } = require('./sdk');

app.post('/api/erp/close-fiscal-year',
  requireSox404Compliant({ baseUrl: 'http://127.0.0.1:3076', apiKey: process.env.SOXFORGE_API_KEY }),
  handler
);
```

## Running Tests
```bash
npm test
# or
node --test tests/soxforge.test.js
```
