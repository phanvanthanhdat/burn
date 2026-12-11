# EvidenceForge

**Self-Hosted Continuous Compliance Evidence Collector, SOC2/ISO27001/HIPAA Control Test Scheduler, Automated Auditor PBC Request Room & Cryptographic Control-Pass Ledger**

> Built for B2B SaaS Startups, Regulated Fintech/Healthtech Vendors & Mid-Market Engineering/Compliance Teams preparing for **SOC 2 Type II · ISO/IEC 27001:2022 · HIPAA Security Rule · PCI-DSS v4.0.1**.  
> Drop-in self-hosted alternative to **Vanta ($10k–$40k/yr)**, **Drata ($15k–$50k/yr)**, and **Secureframe ($12k–$35k/yr)**.  
> **Zero external dependencies** (pure Node.js 18+ standard library) · **~$0–$5/mo OpEx** · **$49–$159/mo Flat SaaS or $279 Self-Hosted Pro License**.

---

## Key Commercial Capabilities

1. **Multi-Framework "Collect Once, Comply Many" Crosswalk Registry (`src/framework-engine.js`)**
   - Unified controls map simultaneously to **SOC 2 (CC1–CC9, A1)**, **ISO/IEC 27001:2022 Annex A**, **HIPAA Security Rule**, and **PCI-DSS v4.0.1**.
   - Every control specification is version-locked with a canonical `ruleVersionSha256` digest and validated by a **Zero-Eval Static Rule Linter** (`POST /api/controls/lint-rules`) before creation or update (`409 ASSERTION_LINT_BLOCKED`).
   - Built-in **Audit Observation Windows** (Type I Point-in-Time & Type II Continuous Observation) with automated sampling-gap analysis (`GET /api/audit-windows/:id/coverage`).
2. **Zero-Eval Deterministic Continuous Control Test Engine (`src/test-engine.js`)**
   - Evaluates ingested cloud/SaaS collector snapshots (Okta/AWS IAM MFA, GitHub branch protection, RDS/S3 encryption, backup restore drills, vulnerability SLAs, MDM disk encryption, TLS ingress, SIEM retention) using declarative operators (`all_match`, `none_match`, `min_ratio`, `max_count`, `eq`, `gte`, `lte`, `in`, `exists`, `max_age_hours`).
   - Reports exact failing entity IDs (e.g., users missing MFA or unencrypted buckets), automatically scrubs accidental secrets (Stripe/AWS/GitHub/Slack/Bearer/DB URIs) before persistence, and seals an Ed25519 **`EFCT1`** Control-Pass/Fail Certificate.
3. **Automated Auditor PBC Request Room & Dual-Control Exceptions (`src/pbc-engine.js`)**
   - Full Prepared-By-Client (PBC) lifecycle (`requested` → `submitted` → `clarification_needed` / `accepted` / `rejected`) with SHA-256 `evidenceBundleSha256` hashing and Ed25519 **`EFPB1`** Fulfillment & Acceptance Certificates.
   - Enforces hard Separation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) on both PBC acceptance and time-boxed Compensating Control Exceptions (**`EFEX1`**).
4. **Evidence Freshness Radar & CI/CD Compliance Readiness Gate (`src/radar-engine.js`, `src/gate-engine.js`)**
   - Tracks passing, waived, failing, stale, expiring-soon, and untested controls across all frameworks, plus overdue PBC items and expiring waivers.
   - `POST /api/gates/evaluate` and CLI `compliance-gate` return `ALLOW` (exit `0`) or `BLOCK` (`409` / exit `2`) when critical controls fail, evidence goes stale, readiness drops below threshold, or Global Audit Freeze is active.
   - Issues Ed25519 **`EFAR1`** Audit Window Readiness Certificates and **`EFPS1`** Workspace Posture Certificates.
5. **AES-256-GCM AAD-Bound Evidence Vault & Zero-Leakage External Auditor Portal (`src/vault-engine.js`)**
   - Encrypts sensitive artifacts (pentest reports, HR rosters, bridge letters) at rest with AES-256-GCM bound to `${workspaceId}|${artifactId}|v${version}|${classification}` AAD + zero-downtime KEK re-wrapping rotation (`POST /api/vault/rotate-kek`).
   - Salted-scrypt PIN-gated External Auditor PBC Rooms (`EFAP1` HMAC tokens + instant JTI revocation) strictly scoped to allowed frameworks without leaking internal secrets or unshared restricted vault artifacts.
6. **Enterprise Hardening**
   - 6-role RBAC API keys (`ef_adm_`, `ef_cmp_`, `ef_eng_`, `ef_sec_`, `ef_aud_`, `ef_obs_`) with optional framework & domain scoping.
   - Dual-key zero-downtime Ed25519 JWKS rotation (`/.well-known/jwks.json`).
   - SSRF-hardened outbound webhooks (blocks obfuscated decimal/hex/octal hosts, IPv4-mapped IPv6 `[::ffff:169.254.169.254]`, cloud metadata, private ranges, embedded creds) with dual-secret HMAC signing (`X-EvidenceForge-Signature`).
   - Tamper-evident SHA-256 hash-chained audit ledger, formula-safe UTF-8 BOM CSV exports, printable A4 Audit Evidence Pack HTML, Prometheus `/metrics`, live SSE stream, 1-line Shadow-DOM Compliance Badge Widget, and strict CSP (`script-src 'self'; style-src 'self'`).

---

## Quick Start

```bash
node src/server.js
```

- **Command Studio UI:** `http://127.0.0.1:4054/`
- **Demo External Auditor PBC Room:** `http://127.0.0.1:4054/portal/meridian-soc2-type2-2026` (Demo PIN: `4920`)
- **Public JWKS:** `http://127.0.0.1:4054/.well-known/jwks.json`
- **Prometheus Metrics:** `http://127.0.0.1:4054/metrics`

### Run Automated Verification Suite

```bash
node --test tests/evidenceforge.test.js
```

---

## Official SDK & Express Middleware (`sdk/index.js`)

```js
const {
  EvidenceForgeClient,
  requireComplianceGate,
  evidenceForgeWebhookMiddleware,
  verifyControlTestCertificate,
} = require('./sdk');

const client = new EvidenceForgeClient({
  baseUrl: 'http://127.0.0.1:4054',
  apiKey: process.env.EVIDENCEFORGE_API_KEY,
});

// Gate production release or enterprise tenant provisioning on live SOC 2 readiness
app.post('/release/prod', requireComplianceGate({
  client,
  framework: 'SOC2',
  minScore: 90,
  strictPbc: true,
}), releaseHandler);
```

## Official CI/CD CLI (`bin/evidenceforge.js`)

```bash
# CI/CD Compliance Gate (exits 0 on ALLOW, 2 on BLOCK)
node bin/evidenceforge.js compliance-gate --framework SOC2 --min-score 85 --server http://127.0.0.1:4054 --api-key $EVIDENCEFORGE_API_KEY

# Run a local collector snapshot against an automated control
node bin/evidenceforge.js run-test --control IAM-MFA-01 --snapshot ./iam-snapshot.json --server http://127.0.0.1:4054 --api-key $EVIDENCEFORGE_API_KEY

# Lint control assertion rules locally (Zero-Eval policy)
node bin/evidenceforge.js lint-rules ./control-rules.json

# Offline Ed25519 Certificate Verification
node bin/evidenceforge.js verify-cert ./efct1-cert.json --jwks http://127.0.0.1:4054/.well-known/jwks.json
```

## Embeddable 1-Line Compliance Posture Widget

```html
<script src="http://127.0.0.1:4054/widget.js" data-server="http://127.0.0.1:4054"></script>
```
