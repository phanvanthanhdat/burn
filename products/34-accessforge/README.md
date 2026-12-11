# AccessForge

**Self-Hosted SOC2 CC6.2 User Access Review (UAR), Just-In-Time (JIT) Privileged Access Elevation, Auto-Revoke TTL Grants & Zero-Leakage Manager Certification Portal**

AccessForge replaces $15,000–$40,000/yr enterprise IGA platforms (Opal, ConductorOne, Lumos) with a zero-dependency Node.js 18+ single-container governance studio costing **$0–$5/mo** to operate.

---

## Commercial Positioning & Pricing

- **Target Buyers:** B2B SaaS InfoSec, IT, Compliance & Engineering leaders pursuing SOC 2 Type II (`CC6.1` / `CC6.2` / `CC6.3`), ISO/IEC 27001:2022 (`A.5.15` / `A.5.18`), or SOX readiness.
- **Pricing Model:**
  - **Managed Cloud SaaS:** `$49–$149/mo` flat workspace pricing (zero per-employee seat tax).
  - **Self-Hosted Pro License:** `$279` one-time commercial license (unlimited identities, applications, UAR campaigns, and JIT grants).
- **Operating Cost:** `$0–$5/mo` (Zero npm dependencies, native Node.js `crypto` Ed25519 + AES-256-GCM + `scrypt`, atomic local JSON persistence).

---

## Key Capabilities

1. **SOC2 CC6.2 Quarterly UAR Campaign Engine (`src/uar-engine.js`)**
   - Snapshots active entitlements scoped by application, criticality tier, or privileged/orphaned status.
   - **Strict Self-Review Prohibition (`409 SELF_REVIEW_FORBIDDEN`):** Reviewers cannot certify their own access.
   - **Orphaned Account Keep Hard-Block (`409 ORPHANED_ACCOUNT_MUST_REVOKE`):** Terminated/departed employees cannot be certified "KEEP".
   - **Anti-Rubber-Stamp Velocity Detector:** Flags rapid bulk `KEEP` approvals without substantive business rationale and deducts from the Campaign Integrity Score.
   - **Mandatory Justification Policy:** Keeping high/critical or SoD-conflicted access requires `>= 15` chars of rationale.
   - **Auto-Generated Revocation SLA Tickets:** Marking `REVOKE` or `DOWNGRADE` automatically queues an IT Operations revocation ticket (24h SLA for critical/orphaned, 72h for standard).
   - **Cryptographic Ed25519 `AFUR1` UAR Attestation Certificates:** Seals completed campaigns with offline-verifiable Ed25519 certificates + Dual-Key JWKS zero-downtime rotation.

2. **Just-In-Time (JIT) Privileged Access & Auto-Revoke TTL Reaper (`src/jit-engine.js`)**
   - Eliminates standing production admin privileges with time-boxed TTL grants (`5m` to app-configured max TTL).
   - **SoD Pre-Flight Hard-Block (`409 SOD_TOXIC_COMBO_BLOCKED`):** Blocks elevation requests that would create a Separation-of-Duties toxic combination unless an explicit admin/security waiver is logged.
   - **Dual-Control Quorum & Self-Approval Block (`409 SELF_APPROVAL_FORBIDDEN`):** Tier-1 apps enforce 2 distinct approvers before activating.
   - **Ed25519 `AFJG1` Elevation Certificates + Offline Express Middleware:** Downstream APIs verify active time-boxed JIT access offline via `/api/jwks.json` using `requireActiveJitGrant()`.
   - **Auto-Revoke TTL Reaper & Idempotent 24h-Cooldown Governance Sweep:** Automatically revokes expired JIT grants and surfaces overdue campaigns, overdue revocations, orphaned accounts, and dormant privileges.

3. **Separation-of-Duties (SoD) Matrix & Risk Scoring (`src/sod-engine.js`)**
   - Deterministic `0–100` risk scoring across app criticality, privilege level, HRIS termination status, inactivity dormancy, standing admin age, and MFA gaps.
   - Configurable toxic-combination rules (`SOD-001` Code Merge + Prod Deploy, `SOD-002` Payout Initiator + DB Superuser, `SOD-003` IdP Super Admin + DB Superuser).

4. **Zero-Leakage PIN-Gated Manager Certification Portal (`/portal`)**
   - Signed `AFMC1` HMAC tokens + `scrypt` PIN verification + instant JTI revocation.
   - Managers see **only** their own assigned direct-report review items — zero leakage of other managers' reviews, vault keys, or admin secrets.

5. **AES-256-GCM AAD-Bound Evidence Vault & Auditor Exports (`src/exporters.js`)**
   - Encrypts IdP exports, HR termination feeds, and deprovisioning proofs with AAD context binding + zero-downtime KEK re-wrap rotation.
   - Exports Printable **A4 SOC2 CC6.2 Evidence Pack HTML** (XSS-safe), **Formula-Safe UTF-8 BOM CSVs**, **Forensic JSON Bundle**, and **Prometheus `/metrics`**.
   - **Tamper-Evident SHA-256 Hash-Chained Audit Ledger** + **1-Line Shadow-DOM Compliance Badge Widget** (`/widget.js`).

---

## Quick Start

```bash
# Start AccessForge (Node.js 18+, zero dependencies)
node products/34-accessforge/src/server.js

# Run full 30-test verification suite
node --test products/34-accessforge/tests/accessforge.test.js
```

- **Studio UI:** `http://127.0.0.1:3434/`
- **Manager Certification Portal:** `http://127.0.0.1:3434/portal`
- **Public JWKS:** `http://127.0.0.1:3434/api/jwks.json`
- **Prometheus Metrics:** `http://127.0.0.1:3434/metrics`
- **Default Demo Admin Key:** `acf_adm_demo_accessforge_admin_key_2026_v1`

---

## SDK & Express JIT Guard Example

```js
const { AccessForgeClient, requireActiveJitGrant } = require('./sdk');

const af = new AccessForgeClient({
  baseUrl: 'http://127.0.0.1:3434',
  apiKey: process.env.ACCESSFORGE_API_KEY
});

const jwks = await af.getJwks();

// Protect sensitive admin routes offline using Ed25519 AFJG1 JIT certificates
app.post(
  '/internal/prod-db/migrate',
  requireActiveJitGrant({ jwks, expectedAppId: 'app_pg_ledger', expectedRole: 'db_migrator' }),
  (req, res) => {
    res.json({ ok: true, elevatedActor: req.jitGrant.sub });
  }
);
```
