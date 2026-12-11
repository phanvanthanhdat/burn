# BCPForge

**Self-Hosted Business Continuity & Disaster Recovery (BCDR) Tabletop Drill Studio, RTO/RPO SLA Tracker, Backup Restore Evidence Vault & SOC2 A1.3 / ISO27001 A.5.30 / DORA Audit Pack**

> Built for B2B SaaS Engineering, SRE, InfoSec & Compliance teams targeting **SOC 2 A1.2 / A1.3**, **ISO/IEC 27001:2022 A.5.30**, **EU DORA Art. 11 & 24**, and **HIPAA §164.308(a)(7)** — replacing Cutover, Castellan & Fusion Risk Management ($15k–$40k/yr contracts) with a zero-dependency Node.js 18+ single-container server ($0–$5/mo OpEx).

---

## Commercial Positioning & Pricing

- **Managed SaaS**: `$39–$129/mo` Flat Team Pricing (unlimited critical services, unlimited DR drills & restore proofs, zero per-seat tax)
- **Self-Hosted Pro License**: `$249` one-time commercial license (full source, Docker-ready, air-gapped sovereign compliance)
- **Operating Cost**: `~$0–$5/mo` (zero external database or npm dependencies — atomic JSON persistence + Node.js native `crypto`)

---

## Core Capabilities

1. **Critical Services BIA Registry, Dependency Cycle Guard & RTO/RPO Propagation**
   - Tiered Business Impact Analysis (`TIER_0_MISSION_CRITICAL` through `TIER_3_NON_CRITICAL`) with target RTO/RPO SLAs, drill/restore cadence windows, and integer-cent hourly downtime impact (`downtimeCostPerHourCents`).
   - DFS dependency cycle detection (`400 DEPENDENCY_CYCLE_DETECTED`) plus automatic **RTO/RPO Mismatch Risk detection** when a Tier-0 service depends on a slower-RTO upstream service.
   - Semantic versioned Recovery Runbooks (`SCENARIO_REGION_OUTAGE`, `SCENARIO_RANSOMWARE`, `SCENARIO_DB_CORRUPTION`, `SCENARIO_CLOUD_IAM_LOCKOUT`, `SCENARIO_THIRD_PARTY_OUTAGE`, `SCENARIO_KEY_PERSON_LOSS`).

2. **Tabletop & Live Failover Drill Orchestrator with Exact RTO/RPO Stopwatch**
   - Full lifecycle state machine: `SCHEDULED → IN_PROGRESS → PENDING_SIGNOFF → COMPLETED_PASS | COMPLETED_BREACH`.
   - Quantifies measured RTO/RPO against service targets, delta minutes, and exact integer-cent projected downtime exposure.
   - **Hard SOC 2 A1.3 / DORA Remediation Gate**: any drill with an RTO/RPO breach or failed runbook step **cannot be certified** (`409 REMEDIATION_ACTION_REQUIRED`) until at least one remediation action item is linked.
   - **Hard Segregation of Duties (SoD)**: independent approver email must never equal drill facilitator (`409 SELF_APPROVAL_FORBIDDEN`).
   - Issues offline-verifiable **Ed25519 Drill Completion Certificates (`BCFD1`)** via `/.well-known/jwks.json`.

3. **Backup Restore Verification Ledger & AES-256-GCM AAD-Bound Evidence Vault**
   - Tracks isolated sandbox restores (`FULL_DB_RESTORE`, `PITR_WAL_REPLAY`, `SNAPSHOT_VOLUME_MOUNT`, `OBJECT_STORAGE_SYNC`, `CONFIG_IAC_REBUILD`, `KMS_KEY_RECOVERY`).
   - Validates cryptographic SHA-256 checksum parity, row counts, restore duration vs. target RTO, and backup age vs. target RPO.
   - Dual-control certification (`409 SELF_VERIFICATION_FORBIDDEN`) issuing **Ed25519 Backup Restore Certificates (`BCFR1`)**.
   - Automatically encrypts sensitive restore transcripts inside the **AES-256-GCM AAD-Bound Vault** with zero-downtime KEK rotation (`POST /api/vault/rotate-key`).

4. **BCDR Readiness Engine, Cadence Radar, Waivers & 24h-Cooldown Governance Sweep**
   - Weighted 0–100 Readiness Score across runbooks, drill currency, restore currency, dependency alignment, and overdue remediation actions.
   - Control alignment matrix for **SOC 2 A1.3**, **ISO 27001 A.5.30**, **EU DORA Art. 11/24**, and **HIPAA §164.308(a)(7)**.
   - Time-boxed compliance waivers with auto-expiration during governance sweeps and Ed25519 **Organization Posture Snapshot Certificates (`BCFS1`)**.

5. **Zero-Leakage PIN-Gated Participant Portal (`BCFP1`) & 1-Line Shadow-DOM Trust Badge**
   - Signed HMAC-SHA256 participant links with optional `scrypt` PIN protection and instant JTI revocation.
   - Strict zero-leakage projection: responders see only their assigned drill steps and can check in, update steps, and log findings — never exposing downtime cost figures, encrypted vault logs, API keys, or other drills.
   - Embeddable Shadow-DOM Resilience Badge (`/widget/bcpforge.js`) powered by zero-leakage `/api/public/posture`.

6. **Enterprise Audit Exports, Webhooks, Prometheus, Official SDK & CI/CD Gate CLI**
   - Formula-injection-safe UTF-8 BOM CSV exports (`services.csv`, `drills.csv`, `restores.csv`, `actions.csv`, `audit.csv`), XSS-safe A4 SOC2 A1.3/DORA Evidence Pack HTML, Printable Certificate HTML, Cryptographic Forensic Bundle JSON, SHA-256 tamper-evident audit chain, SSRF-guarded dual-secret HMAC webhooks, SSE live feed, Prometheus `/metrics`, Official SDK (`requireServiceReadiness`, `bcpForgeWebhookMiddleware`, offline Ed25519 verifiers), and Async CLI (`readiness-gate` exit-code CI/CD check).

---

## Quick Start

```bash
node src/server.js
# Studio UI: http://127.0.0.1:3737
# Demo Admin Key: bf_adm_demo_00000000000000000000000000000001
```

### Run Automated Test Suite

```bash
node --test tests/bcpforge.test.js
```

### CI/CD Readiness Gate (SDK & CLI)

```js
const { BCPForgeClient, requireServiceReadiness } = require('./sdk');

const client = new BCPForgeClient({
  baseUrl: 'http://127.0.0.1:3737',
  apiKey: process.env.BCPFORGE_API_KEY
});

// Block production release routes if Tier-0 service lacks a fresh certified DR drill & backup restore
app.post('/deploy/payments', requireServiceReadiness(client, {
  serviceId: 'svc_pg_primary',
  minScore: 85
}), deployHandler);
```

```bash
node bin/bcpforge.js health
node bin/bcpforge.js dashboard --key bf_adm_demo_00000000000000000000000000000001
node bin/bcpforge.js readiness-gate --service svc_pg_primary --min-score 85 --key bf_adm_demo_00000000000000000000000000000001
node bin/bcpforge.js sweep --key bf_adm_demo_00000000000000000000000000000001
node bin/bcpforge.js audit-verify --key bf_adm_demo_00000000000000000000000000000001
```
