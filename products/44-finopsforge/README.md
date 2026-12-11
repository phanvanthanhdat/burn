# FinOpsForge — Self-Hosted Cloud & AI FinOps, Unit-Economics & Budget Kill-Switch Studio

> **Zero-Dependency Node.js 18+ Enterprise FinOps Platform** replacing Vantage ($250–$2,500+/mo), CloudZero ($24k–$60k/yr), and Finout ($18k–$50k/yr) with ~$0–$5/mo self-hosted OpEx.

## Commercial Positioning & Pricing
- **Target Buyers**: AI SaaS Founders, B2B SaaS Engineering/FinOps/CFO Teams, Cloud Agencies & Platform Teams.
- **Monetization**:
  - **Managed Flat SaaS**: **$49–$169/mo** (no % of cloud spend tax!)
  - **Self-Hosted Pro License**: **$289 one-time** (unlimited workspaces, full source, air-gapped Docker/Node deployment)
- **Operating Cost (OpEx)**: ~$0–$5/mo single container, zero external databases, zero npm dependencies.

## Core Commercial Capabilities
1. **FOCUS 1.0, AWS CUR & AI LLM/GPU Token Ingest**:
   - RFC 4180 CSV & JSON ingestion for FinOps FOCUS 1.0 and AWS Cost & Usage Reports (CUR).
   - Built-in & extensible AI rate cards (`gpt-4o`, `gpt-4o-mini`, `claude-3-7-sonnet`, `gemini-2.5-pro`, `gemini-2.5-flash`, `llama-3.3-70b`, `h100-gpu-hour`) computing exact integer **micro-dollars** (`$1.00 = 1,000,000 micros`) with zero floating-point drift.
   - Deterministic SHA-256 idempotency deduplication preventing double-counted imports.
2. **Exact Zero-Drift Shared-Cost Reallocation (Hamilton Largest-Remainder)**:
   - Zero-eval priority allocation rules + Tag Hygiene Scorecard (`env`, `owner`, `cost_center`).
   - Redistributes shared platform pools (`shared-platform` EKS/NAT/observability) across cost centers & tenants with **0 micros reconciliation drift**.
3. **Per-Tenant Unit Economics & Gross Margin Ledger**:
   - Joins Cloud COGS + AI Token/GPU COGS + reallocated shared infrastructure against tenant MRR/ARR to flag **UNDERWATER (<50%)**, **WATCH (50–70%)**, and **HEALTHY (>=70%)** SaaS customers, plus Cost/User and Cost/1k API Calls.
4. **Statistical Spend Anomaly Detector & Budget Kill-Switch Guardrails**:
   - Rolling Baseline **Z-Score + IQR** anomaly detection across Services, Cost Centers, Tenants, and AI Models.
   - Hard/Soft budget guardrails with burn-rate forecasting, **CI/CD `budget-gate` CLI (exit `0` vs `2`)**, Express `requireWithinBudget` HTTP `402` middleware, and **Dual-Control CFO Break-Glass Override** (`409 SELF_APPROVAL_FORBIDDEN`) minting Ed25519 `FFBG1` certificates.
5. **Rightsizing Savings Ledger & AES-256-GCM Commitment Vault**:
   - Automated waste discovery (uncached LLM prompts, frontier-to-flash routing, orphaned untagged resources).
   - Dual-Control SoD Savings Verification (`implementer != verifier`) minting offline-verifiable Ed25519 `FFSV1` Savings Certificates with zero-downtime dual-key JWKS rotation (`/.well-known/jwks.json`).
   - AES-256-GCM AAD-bound Encrypted EDP/Contract Vault with zero-downtime **KEK re-wrap rotation**.
6. **Zero-Leakage PIN-Gated Showback Portal (`FFSP1`) & Executive Exports**:
   - Scoped department/customer showback portal with `scrypt` PIN gate, instant JTI revocation, certified Ed25519 `FFSH1` statements, 1-line Shadow-DOM FinOps Posture Widget (`FFPS1`), UTF-8 BOM formula-safe CSVs, and printable A4 CFO Board Pack HTML.

## Quick Start
```bash
# Start FinOpsForge Studio on http://127.0.0.1:4444
node products/44-finopsforge/src/server.js

# Run full 32-test automated verification suite
node --test products/44-finopsforge/tests/finopsforge.test.js

# CI/CD Budget Kill-Switch Gate (exits 0 on ALLOW/WARN, exits 2 on BLOCK)
node products/44-finopsforge/bin/finopsforge.js budget-gate --tenant tnt_hyperprompt_ai
```

## Security & Compliance Architecture
- **6-Role RBAC**: `admin` (`ff_adm_`), `finops_lead` (`ff_fin_`), `cfo_approver` (`ff_cfo_`), `eng_owner` (`ff_eng_`), `auditor` (`ff_aud_`), `observer` (`ff_obs_`).
- **Strict CSP**: `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` — zero inline scripts, zero inline event handlers, zero inline styles.
- **Tamper-Evident Audit Chain**: Every write action is linked in a verifiable SHA-256 hash chain (`/api/audit/verify`).
- **SSRF-Guarded Dual-Secret Webhooks**: Blocks private/loopback/metadata/credentialed URLs and signs deliveries with `X-FinOpsForge-Signature: t=...,v1=...,v0=...`.
