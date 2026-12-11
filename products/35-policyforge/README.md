# PolicyForge

**Self-Hosted Employee Security & HR Policy Hub, Versioned Acknowledgement Tracker, Annual Re-Attestation Radar, Exception Waiver Ledger & Zero-Leakage Staff Sign-Off Portal**

> **Zero External Dependencies · Pure Node.js 18+ · Native Ed25519 `PFPA1`/`PFEX1`/`PFCP1` Receipts · AES-256-GCM Annex Vault · ~$0–$5/mo OpEx**

---

## Why PolicyForge?

B2B SaaS teams, remote startups, and digital agencies preparing for **SOC 2 Type II (CC1.4)**, **ISO 27001:2022 (A.5.1)**, **HIPAA**, or **EU AI Act** audits typically face a costly choice:
- Pay **$10,000–$25,000/yr** to Vanta, Drata, or PowerDMS just to track annual policy acknowledgements and exceptions, **or**
- Chase signatures across Notion, Google Docs, and spreadsheets — failing audits over missing version proofs, stale policies, rubber-stamped sign-offs, and undocumented policy exceptions.

**PolicyForge** replaces bloated GRC policy suites with a single self-hosted Node.js container priced at **$29–$99/mo Flat SaaS** or **$229 Self-Hosted Pro License** (unlimited employees, zero per-seat tax).

---

## Core Capabilities

1. **Semantic Policy Studio & Line-Level Version Diffs**
   - Full lifecycle (`DRAFT` → `PUBLISHED` → `RETIRED`) with semantic versioning (`major` / `minor` / `patch`).
   - Material (`major`) releases automatically require staff re-attestation; `minor`/`patch` edits preserve active acknowledgements unless `forceReattest: true`.
   - Built-in LCS line-level diff engine highlights exact policy additions/removals for staff and auditors.
2. **Comprehension Quiz Gate & Anti-Rubber-Stamp Timer**
   - Attach multiple-choice comprehension checks with configurable `passScorePct` (e.g. 100%).
   - Server-side grading rejects under-threshold attempts (`422 QUIZ_FAILED`) while stripping `correctIndex` from Staff Portal responses.
   - Configurable `minReadSeconds` flags rapid rubber-stamping (or hard-blocks with `strictReadTimer: true`).
3. **Campaign Engine & Annual Policy Review Radar**
   - Launch `ANNUAL_REATTESTATION`, `ONBOARDING`, `POLICY_UPDATE`, or `AD_HOC` campaigns with department/employment-type audience scoping and automatic exclusion of `TERMINATED` staff.
   - Tracks 365-day annual management review due dates (`HEALTHY`, `REVIEW_DUE_SOON`, `OVERDUE_REVIEW`) and runs an idempotent 24h-cooldown Governance Sweep.
   - Close campaigns with a signed Ed25519 `PFCP1` Campaign Compliance Certificate.
4. **Native Ed25519 Cryptographic Receipts (`PFPA1`) & Dual-Key JWKS Rotation**
   - Every employee sign-off mints an offline-verifiable Ed25519 `PFPA1` token binding `employeeEmail`, `policySlug`, `policyVersion`, `contentSha256`, `quizScorePct`, and timestamp.
   - Zero-downtime signing key rotation keeps legacy public keys in `/.well-known/jwks.json`.
5. **Time-Boxed Policy Exception Waiver Ledger (`PFEX1`) with Strict SoD & Dual-Control**
   - Enforces bounded exception TTL caps (`CRITICAL` ≤ 90d, `HIGH` ≤ 180d, `LOW`/`MEDIUM` ≤ 365d) and mandatory compensating controls.
   - **Segregation of Duties**: Requesters cannot approve their own exceptions (`409 SELF_APPROVAL_FORBIDDEN`).
   - **Dual-Control**: `HIGH` and `CRITICAL` waivers require two distinct approvers (`409 DUPLICATE_APPROVER_FORBIDDEN`) before minting an Ed25519 `PFEX1` Waiver Certificate.
6. **Zero-Leakage PIN-Gated Staff Sign-Off Portal (`PFSP1`)**
   - HMAC-SHA256 magic links with optional `scrypt` PIN protection and instant JTI revocation.
   - Strictly isolates each employee to their own assignments, receipts, and waivers — zero leakage of other staff, quiz answer keys, or internal risk notes.
7. **AES-256-GCM AAD-Bound Confidential Annex Vault**
   - Encrypts board ratification minutes, legal addenda, and HR annexes with per-document AAD binding and zero-downtime vault key re-wrap rotation.
8. **Auditor-Ready Exports & Integrations**
   - Printable A4 SOC2 CC1.4 / ISO 27001 A.5.1 Evidence Pack HTML, individual `PFPA1` Receipt HTML, formula-safe UTF-8 BOM CSVs, Forensic JSON Bundle, Prometheus `/metrics`, real-time SSE, SSRF-guarded dual-secret HMAC webhooks, 1-line Shadow-DOM compliance badge widget, Official Node.js SDK + Express Middlewares, and Async CLI.

---

## Quickstart

```bash
cd products/35-policyforge
npm start
# Studio UI:  http://127.0.0.1:3535
# Staff Portal: http://127.0.0.1:3535/portal?token=<PFSP1_TOKEN>
# Default Admin Key: pf_adm_demo_policyforge_master_key_2026
```

Run the 30-test automated verification suite:

```bash
node --test tests/policyforge.test.js
```

---

## Official SDK & Express Middleware

```js
const {
  PolicyForgeClient,
  verifyPolicyReceiptOffline,
  requirePolicyAcknowledged
} = require('./sdk');

const client = new PolicyForgeClient({
  baseUrl: 'http://127.0.0.1:3535',
  apiKey: process.env.POLICYFORGE_API_KEY
});

const jwks = await client.getJwks();
// Gate internal GenAI tools until employee signs acceptable-use-genai-policy v2.0.0
app.use('/internal-ai', requirePolicyAcknowledged({
  policySlug: 'acceptable-use-genai-policy',
  minVersion: '2.0.0',
  jwks
}));
```

---

## Commercial Packaging

| Tier | Pricing | Included |
|---|---|---|
| **Starter Cloud** | $29/mo flat | Up to 100 employees, unlimited policies, Ed25519 receipts, Staff Portal |
| **Growth Cloud** | $99/mo flat | Unlimited employees, Dual-Control Waivers, Annex Vault, Webhooks & SOC2 Exports |
| **Self-Hosted Pro License** | $229 one-time | Full source/container, offline JWKS verification, air-gapped deployment, white-label widget |
