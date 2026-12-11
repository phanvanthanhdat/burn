# COIForge — Self-Hosted ACORD 25 Vendor Insurance Compliance & AP Payment Gate Studio

**Replace myCOI ($10k–$40k/yr), TrustLayer ($15k–$50k/yr), Jones & Billy with a zero-dependency, self-hosted COI compliance engine, Umbrella Tower gap analyzer, AP payment release gate, and zero-leakage broker renewal portal.**

- **Target Buyers:** B2B SaaS Procurement/Legal/Finance Teams, Enterprise Vendors, General Contractors, Property Managers & Logistics Platforms
- **Monetization:** `$49–$159/mo` Flat Team SaaS | `$279` One-Time Self-Hosted Pro License (unlimited vendors & certificates, `$0` per-COI overage fees)
- **Operating Cost (OpEx):** `$0–$5/mo` (Single-container Zero-Dependency Node.js 18+ with atomic JSON disk persistence)

---

## Key Commercial Capabilities

1. **Deterministic Multi-Line ACORD 25 Policy Gap Analyzer & Umbrella Tower Stacking**
   - Exact integer-cent USD limit validation across 7 commercial lines (`CGL`, `CYBER`, `TECH_EO`, `AUTO`, `WC`, `UMBRELLA`, `CRIME`).
   - Authentic **Umbrella / Excess Stacking Math**: automatically stacks active `UMBRELLA` per-occurrence and aggregate limits onto eligible underlying lines (`CGL`, `AUTO`, `WC`) while strictly refusing to stack commercial umbrella onto `CYBER` or `TECH_EO`.
   - Enforces **Max Deductible / SIR Ceilings**, **Statutory Workers' Compensation**, **Claims-Made Retroactive Date Continuity** (`retroactiveDate <= contractStartDate`), **Mandatory ISO Endorsements** (`CG_20_10`, `CG_20_37`, `CG_20_01`, `CG_24_04`, `WC_00_03_13`, `NOC_30`), and **Exact Certificate Holder Legal Name Match**.
2. **AM Best Financial Strength Rating (FSR) & NAIC Insurer Directory**
   - Pre-loaded with major NAIC insurers (Chubb `A++`, Travelers `A++`, Hartford `A+`, Zurich `A+`, Coalition/Swiss Re `A+`, Beazley `A`, Hiscox `A`, Allianz `A+`, etc.) plus custom NAIC upsert.
   - Blocks under-rated (`B-`), unrated (`NR`), and non-admitted / surplus lines carriers when required by the vendor's risk tier.
3. **AP Payment Release Gate (`HTTP 451` & CLI Exit `0`/`2`) + Dual-Control SoD Waivers**
   - Drop-in Express middleware (`requireVendorCoiCompliant`) and CLI (`coiforge coi-gate`) halt ERP/AP disbursements whenever a vendor has lapsed coverage, unresolved critical gaps, manual AP hold, or global AP freeze (`HTTP 423`).
   - Issues offline-verifiable Ed25519 certificates (`CIVR1` COI verification, `CIGT1` AP payment clearance, `CIWA1` time-boxed SoD exception waivers, `CIPS1` 24h-cooldown radar posture) backed by dual-key zero-downtime JWKS rotation (`/.well-known/coiforge-keys.json`).
   - Strict Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) prevents submitters/requesters from self-verifying COIs or self-approving waivers.
4. **Zero-Leakage Salted-Scrypt PIN-Gated Broker Renewal Portal (`/portal`)**
   - External brokers authenticate with `inviteId + PIN` (`CIBP1` HS256 token with instant `jti` revocation) to inspect exact coverage gaps and upload renewal ACORD 25 certificates directly — with zero leakage of internal spend, risk notes, or other vendors.
5. **AES-256-GCM AAD-Bound ACORD 25 Document Vault**
   - Per-entity 256-bit DEKs wrapped by rotatable KEK (`POST /api/vault/rotate-kek`), AAD integrity binding (`422 VAULT_TAMPER_DETECTED`), **7-year statutory liability legal hold** (`409 LEGAL_HOLD_ACTIVE`), and irreversible crypto-shredding (`410 ARTIFACT_SHREDDED`).
6. **Enterprise Integrations & Compliance Exports**
   - 6-role entity-scoped RBAC (`admin`, `risk_manager`, `procurement`, `ap_finance`, `auditor`, `observer`), hardened protocol-first/obfuscated-IP/IPv4-mapped-IPv6 SSRF guard, dual-secret HMAC-SHA256 webhooks with replay, live SSE (`/api/events`), 1-line Shadow-DOM posture widget (`/widget.js`), wire-verified UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, XSS-safe printable A4 Compliance Pack HTML, Prometheus `/metrics`, and tamper-evident SHA-256 hash-chained audit log.

---

## Quick Start

```bash
cd products/74-coiforge
npm start
# Studio UI:     http://localhost:4740
# Broker Portal: http://localhost:4740/portal
# Demo Admin Key: ci_adm_demo_master_key_0001
# Demo Broker Invite: inv_broker_demo_01 | PIN: 739204
```

## Run Automated Verification Suite

```bash
node --test products/74-coiforge/tests/coiforge.test.js
```

## Official SDK & Express AP Payment Gate

```js
const { COIForgeClient, requireVendorCoiCompliant, verifyCoiComplianceCert } = require('./sdk');

const client = new COIForgeClient({
  baseUrl: 'http://localhost:4740',
  apiKey: process.env.COIFORGE_API_KEY,
});

// Halt vendor invoice disbursement with HTTP 451 if COI is non-compliant or lapsed
app.post('/erp/pay/:vendorId', requireVendorCoiCompliant({ client, requireVerifiedSeal: true }), (req, res) => {
  res.json({ paid: true, clearanceCert: req.coiGate.cert.token });
});
```

## Official CLI

```bash
node bin/coiforge.js status --url http://localhost:4740 --api-key ci_adm_demo_master_key_0001
node bin/coiforge.js gap-check --url http://localhost:4740 --vendor vnd_buildright
node bin/coiforge.js coi-gate --url http://localhost:4740 --vendor vnd_cloudscale --require-seal
node bin/coiforge.js verify-cert --url http://localhost:4740 --token <CIVR1_TOKEN> --prefix CIVR1
```
