# DPAForge

**Self-Hosted B2B SaaS Data Processing Agreement (DPA), Subprocessor Change-Notice Radar, Cross-Border SCC/UK-IDTA Annex Generator & Zero-Leakage Customer Privacy Counter-Sign Portal**

> Replace OneTrust DPA ($18k–$45k/yr), Juro & SafeBase DPA add-ons with a single-container, zero-dependency Node.js 18+ commercial compliance platform ($0–$5/mo OpEx).

---

## Commercial Positioning & Pricing

- **Target Buyers:** B2B SaaS Founders, Legal/Privacy/DPO Teams, RevOps Deal Desks, and Digital Agencies closing EU, UK, US, and Vietnam/APAC enterprise contracts.
- **Suggested Monetization:**
  - **Flat Team SaaS:** `$39 – $139/mo` (unlimited customer DPAs, subprocessors, and portals)
  - **Self-Hosted Pro License:** `$259 one-time` (air-gapped Docker/Node deployment + full SDK/CLI + offline Ed25519 JWKS verification)
- **Operating Cost:** `~$0 – $5/mo` (zero external runtime dependencies, zero database overhead, native `node:crypto` Ed25519 & AES-256-GCM).

---

## Core Capabilities

1. **Multi-Jurisdiction DPA & Annex I–IV Auto-Assembler (`src/dpa-engine.js`)**
   - Automatically selects transfer frameworks based on customer role (`controller` vs `processor`) and target jurisdictions:
     - **EU GDPR Art. 28 + 2021 EU SCCs** (Module 2 Controller-to-Processor or Module 3 Processor-to-Processor)
     - **UK GDPR + UK IDTA / International Data Transfer Addendum**
     - **Swiss revFADP Addendum**
     - **US CCPA / CPRA Service Provider Addendum**
     - **Vietnam PDPD Decree 13/2023/ND-CP & Art. 25 Cross-Border Dossier Addendum**
   - Auto-assembles **Annex I** (Processing Scope), **Annex II** (TOMs catalog + SHA-256 hash), **Annex III** (Authorized Subprocessors snapshot), and **Annex IV** (Schrems II TIA & Supplementary Measures).
   - **Clause Playbook Redline Risk Scorer:** Deterministically scores custom deal redlines (shortened breach SLAs, unlimited liability caps, aggressive deletion SLAs, unrestricted on-site audits, GDPR Art. 9 special category data) and enforces Dual-Control SoD waivers before execution.

2. **GDPR Art. 28(2) Subprocessor Change-Notice Radar & Hard Activation Gate (`src/subprocessor-engine.js`)**
   - Publishes statutory 30-day prior change notices with SHA-256 subscriber delivery ledger snapshots.
   - **Hard Activation Gate (`409 SUBPROCESSOR_NOTICE_GATE_BLOCKED`):** Prevents onboarding a subprocessor while the statutory notice countdown is active, any customer objection remains unresolved, upstream flow-down DPA is missing, or a third-country TIA is incomplete.
   - Formal customer objection intake and DPO resolution workflow (`mitigated_opt_out`, `alternative_region_pinned`, `subprocessor_withdrawn`, `termination_right_granted`) sealed with Ed25519 `DPAO1` certificates.

3. **CRM Deal-Close Gate & Dual-Control SoD Redline Waivers (`src/gate-engine.js`)**
   - Evaluates whether a tenant/customer has a valid executed DPA (`DPAC1`) covering required jurisdictions with no unwaived high-risk redlines (`409 DPA_GATE_BLOCKED` / Express middleware `451 Unavailable For Legal Reasons`).
   - Enforces strict Separation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) so the requester cannot approve their own liability-cap or breach-SLA waiver.

4. **Native Ed25519 Offline-Verifiable Certificates & Zero-Downtime Dual-Key JWKS (`/.well-known/jwks.json`)**
   - `DPAC1`: Executed DPA & Annexes I–IV Counter-Sign Seal
   - `DPAS1`: Subprocessor 30-Day Statutory Notice & Activation Attestation
   - `DPAO1`: Dual-Control SoD Redline Waiver / Objection Resolution Certificate
   - `DPPS1`: Workspace Privacy & DPA Readiness Posture Certificate

5. **Zero-Leakage Salted-Scrypt PIN Customer Privacy Portal & 1-Line Shadow-DOM Widget**
   - Scoped HMAC-SHA256 `DPCP1` tokens with instant JTI revocation reveal **only** that customer's DPA, printable A4 legal view, and active subprocessor notices — zero cross-tenant leakage.
   - 1-line `<script src=".../widget.js"></script>` Shadow-DOM badge for marketing & trust pages.

6. **AES-256-GCM AAD-Bound Legal/TIA Vault & SSRF-Hardened Dual-Secret Webhooks**
   - Authenticated encryption bound to document/scope/type AAD with zero-downtime KEK re-wrap rotation.
   - Hardened SSRF filter blocking private ranges, cloud metadata (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`), IPv4-mapped IPv6 hex bypasses (`[::ffff:169.254.169.254]`), numeric/octal/hex IPs, and embedded credentials.

---

## Quick Start

```bash
node src/server.js
```

On first run, DPAForge boots on `http://127.0.0.1:4050`, seeds the demo workspace (*VertexCloud AI*), prints the 6 RBAC API keys (`admin`, `dpo`, `legal_counsel`, `revops`, `security_lead`, `observer`), and prints a live PIN-gated Customer Counter-Sign Portal URL.

### Run Automated Verification Suite

```bash
node --test tests/dpaforge.test.js
```

### SDK & Express Middleware Usage

```js
const {
  DPAForgeClient,
  requireExecutedDpa,
  dpaForgeWebhookMiddleware,
  verifyDpaCertificate
} = require('./sdk');

const client = new DPAForgeClient({
  baseUrl: 'http://127.0.0.1:4050',
  apiKey: process.env.DPAFORGE_API_KEY
});

// Block EU/UK tenant data ingestion with HTTP 451 until DPA is executed
app.use('/api/tenant/:customerSlug/ingest', requireExecutedDpa(client, {
  requiredJurisdictions: ['EU', 'UK']
}));

// Verify DPAForge webhooks with zero-downtime dual-secret rotation support
app.post('/webhooks/dpaforge', dpaForgeWebhookMiddleware({
  secret: process.env.DPAFORGE_WEBHOOK_SECRET,
  previousSecret: process.env.DPAFORGE_WEBHOOK_PREV_SECRET
}), handler);
```

### CLI Deal & Subprocessor Gates (CI/CD & CRM Automation)

```bash
# Exit 0 on PASS, Exit 2 on BLOCKED
node bin/dpaforge.js deal-gate --url http://127.0.0.1:4050 --key "$DPAFORGE_API_KEY" --customer nordicbank-eu --jurisdictions EU,UK

# Check 30-day statutory notice & zero-objection readiness before Terraform/vendor rollout
node bin/dpaforge.js subprocessor-gate --url http://127.0.0.1:4050 --key "$DPAFORGE_API_KEY" --id subp_...

# Verify any Ed25519 certificate offline against JWKS
node bin/dpaforge.js verify-cert --token "<DPAC1_JWT>" --jwks http://127.0.0.1:4050/.well-known/jwks.json --type DPAC1
```
