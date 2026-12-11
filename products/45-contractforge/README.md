# ContractForge

**Self-Hosted B2B SaaS Contract Lifecycle (CLM) & Obligation Radar, MSA/DPA Clause Playbook Risk Scorer, Auto-Renewal & Price-Escalator Kill-Switch & Zero-Leakage Counterparty Review Portal**

> Replace Ironclad ($30k–$80k/yr), Juro ($15k–$40k/yr), and LinkSquares with a single zero-dependency Node.js 18+ container costing **$0–$5/mo** to operate.

---

## Commercial Value Proposition

- **Target Buyers**: B2B SaaS Legal, RevOps, Procurement, and Finance teams; Digital Agencies & MSPs managing client MSAs/DPAs and SaaS vendor renewals.
- **Monetization**: **$39–$139/mo Flat Team SaaS** or **$259 One-Time Self-Hosted Pro License**.
- **Operating Cost**: **$0–$5/mo** (zero npm dependencies, zero database cluster required, atomic JSON persistence, native Node.js Ed25519 & AES-256-GCM cryptography).

---

## Core Capabilities

1. **Deterministic MSA/DPA Clause Playbook & Risk Scorer (`src/playbook-engine.js`)**
   - 10 enterprise B2B SaaS clause families: Limitation of Liability, Indemnification, GDPR/CCPA DPA Breach Notice, Auto-Renewal Notice Window, Price Escalator / CPI Cap, Termination for Convenience, IP Ownership / Work-for-Hire, SLA Credits, Governing Law, and Payment Terms.
   - Zero-eval, zero-ReDoS risk analysis (`0–100` score, `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` bands) with fallback-tier recommendations and automatic approval-track routing (`LEGAL`, `FINANCE`).
2. **Dual-Control Deviation Approval Gate & Native Ed25519 Certificates (`src/lifecycle-engine.js`)**
   - Strict Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) preventing contract owners/submitters from self-approving deviations, plus distinct-actor dual control on high-risk deals.
   - Hard execution gate (`409 LEGAL_GATE_BLOCKED`) blocking execution if open redlines or required approvals remain unresolved.
   - Native Ed25519 certificates (`CTLA1` Legal Execution, `CTOB1` Obligation Fulfillment, `CTRN1` Renewal Kill-Switch Notice, `CTPS1` Posture Snapshot) with zero-downtime dual-key JWKS rotation (`/.well-known/jwks.json`) and offline SDK verification.
3. **Auto-Renewal & Price-Escalator Kill-Switch + Obligation Radar (`src/radar-engine.js`)**
   - Exact UTC calendar opt-out deadline math (`endDate - noticePeriodDays`) and exact integer-cent CPI uplift exposure.
   - 1-click **Auto-Renewal Kill-Switch** generating a formal timestamped non-renewal / price-cap renegotiation notice, encrypting it into the AES-256-GCM vault, and issuing an Ed25519 `CTRN1` dispatch proof certificate.
   - Post-execution Obligation SLA tracker with recurring auto-scheduling, 24h-cooldown alert sweep (`POST /api/radar/sweep`), and deterministic CRM/CI/CD `deal-gate` (`ALLOW`/`WARN`/`BLOCK`, CLI Exit `0`/`2`, Express HTTP `451`).
4. **Counterparty Redline Versioning & Pure-JS Line Diff Studio (`src/redline-engine.js`)**
   - Versioned drafts (`v1`, `v2`, ...) with SHA-256 pinning, automatic approval invalidation on material edits, and pure-JS LCS line diffing.
   - **Zero-Leakage Salted Scrypt PIN-Gated Counterparty Review Portal (`CTCP1`)** with instant JTI revocation (`401 TOKEN_REVOKED`) that strips internal walk-away floors, internal notes, and fallback playbooks.
5. **AES-256-GCM AAD-Bound Contract Vault (`src/vault-engine.js`)**
   - Encrypts executed contracts and legal notices with AAD binding (`contractforge:v1:<ws>:<docId>:<docType>`), mandatory audit-logged decrypt reason, tamper detection, and zero-downtime KEK re-wrap rotation.
6. **Enterprise Security & Audit Exports**
   - 6-role scoped RBAC API keys (`ct_adm_`, `ct_leg_`, `ct_fin_`, `ct_rev_`, `ct_aud_`, `ct_obs_`).
   - Hardened SSRF guard (blocks private IPs, loopback, cloud metadata, IPv6 ULA/link-local, credentials, and raw decimal/hex/octal numeric IPs) + dual-secret HMAC-SHA256 webhooks (`v1` + `v0`).
   - Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, XSS-safe printable A4 Executive Board Pack HTML, Forensic Compliance Bundle JSON, Prometheus `/metrics`, and tamper-evident SHA-256 Audit Chain.

---

## Quick Start

```bash
npm start
# Studio UI: http://127.0.0.1:3045/
# Counterparty Portal: http://127.0.0.1:3045/portal
# JWKS: http://127.0.0.1:3045/.well-known/jwks.json
# Metrics: http://127.0.0.1:3045/metrics
```

## Run Automated Verification Suite

```bash
npm test
# Runs 32 end-to-end tests covering Playbook, Redlines, SoD Approval Gate, Ed25519 JWKS,
# Auto-Renewal Kill-Switch, Obligations, AES-256-GCM Vault, Counterparty Zero-Leakage Portal,
# SSRF Webhooks, BOM CSVs, A4 HTML XSS Safety, CLI Deal-Gate, SDK Middlewares & Persistence.
```

## Official SDK & Express Middleware

```js
const {
  ContractForgeClient,
  verifyLegalApprovalCertOffline,
  requireContractCleared,
  contractForgeWebhookMiddleware
} = require('./sdk');

const client = new ContractForgeClient({
  baseUrl: 'http://127.0.0.1:3045',
  apiKey: process.env.CONTRACTFORGE_API_KEY
});

// Gate customer tenant provisioning on executed, low-risk MSA (returns HTTP 451 if blocked)
app.post('/provision-tenant', requireContractCleared({ client, requireExecuted: true }), handler);
```

## Official CLI

```bash
node bin/contractforge.js status --url http://127.0.0.1:3045 --key $CONTRACTFORGE_API_KEY
node bin/contractforge.js deal-gate --contract ctr_globex_msa --require-executed
node bin/contractforge.js radar --as-of 2026-12-06
node bin/contractforge.js audit-verify
```
