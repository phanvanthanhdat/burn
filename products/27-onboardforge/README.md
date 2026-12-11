# OnboardForge

> **Self-Hosted B2B Client Onboarding Portal, Mutual Action Plan (MAP), Milestone Approval Checklists, Task Collector & Zero-Leakage Implementation Hub**

Eliminate $500–$1,250/mo per-workspace onboarding SaaS fees (Arrows, Dock, GuideCX) with a zero-dependency Node.js 18+ self-hosted implementation hub you own completely.

---

## Commercial Positioning & Pricing Model

- **Target Buyers:** B2B SaaS Customer Success teams, Digital Agencies, Implementation Consultancies, Managed Service Providers.
- **Monetization:** `$29–$99/mo` Flat Team SaaS or `$229` One-Time Self-Hosted Pro License (unlimited workspaces, plans, and external client collaborators).
- **Operating Cost (OpEx):** `~$0–$5/mo` (single zero-dependency Node.js 18+ container + atomic JSON store, zero Redis/DB required).

---

## Core Capabilities

1. **Business-Day Calendar, Kahn DAG & Due-Date Cascade Engine**
   - Skips weekends and workspace holidays deterministically.
   - Enforces acyclic task dependencies (`400 CYCLIC_DEPENDENCY`) and computes Critical Path Method (CPM) slack & projected Go-Live slip days.
   - Automatically cascades downstream task & milestone due dates (`push_only` or `shift_all`) when an upstream dependency slips.
2. **Reusable Playbook Studio & 1-Click MAP Instantiation**
   - Versioned onboarding playbooks with phases, owner roles (`vendor`/`client`/`shared`), dependency chains, client-visibility toggles, and structured intake form schemas.
   - Editing or versioning a playbook never mutates running client plans.
3. **Structured Client Task Collector & Dependency Lock Guard**
   - Typed intake forms (`text`, `email`, `url`, `select`, `checkbox`, `date`, `json`) validated atomically on client submission.
   - Prevents completing downstream tasks while upstream dependencies are incomplete (`409 DEPENDENCY_BLOCKED`), with audited CSM override support.
4. **Native Ed25519 Milestone Sign-Off Certificates (`OFM1`) & Dual-Key JWKS Rotation**
   - Formal client milestone approvals seal an asymmetric Ed25519 certificate verifiable offline via `/.well-known/onboardforge-keys.json` and the official SDK.
   - Zero-downtime signing key rotation preserves offline verification of historical sign-offs.
5. **Zero-Leakage PIN-Gated Client Implementation Hub (`/portal`)**
   - HMAC-SHA256 signed magic links (`OB1`) with optional Salted Scrypt PIN unlock gate and instant `jti` token revocation (`401 TOKEN_REVOKED`).
   - Strictly strips internal-only tasks, internal CSM whisper comments, contract ARR, and internal risk notes from all client portal responses and printable client packs.
6. **Go-Live Health Score (0–100), Overdue SLA Nudge Engine & Portfolio Analytics**
   - Deterministic health scoring (`on_track`, `watch`, `at_risk`, `critical`) factoring overdue critical-path tasks, blockers, slip days, and client inactivity.
   - Idempotent `POST /api/nudges/tick` sweep with cooldown deduplication.
   - Portfolio Time-to-Value (TTV), On-Time Go-Live %, Onboarding/At-Risk ARR, Client vs. Vendor Bottleneck Attribution, and CSM Workload **Jain Fairness Index**.
7. **Enterprise Security, Webhooks, Exports & Embeddable Widget**
   - Scoped workspace-pinned RBAC API keys (`ob_adm_`, `ob_csm_`, `ob_pub_`, `ob_obs_`).
   - SSRF-guarded dual-secret HMAC-SHA256 webhooks (JSON / Slack Block Kit / Discord Embed) with 24h rotation grace & 1-click delivery replay.
   - 1-Line Shadow-DOM Embeddable In-App Onboarding Checklist Widget (`/widget/:workspaceKey.js`).
   - Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, XSS-safe Printable A4 Kickoff & Sign-Off Packs, Prometheus `/metrics`, Forensic JSON Bundles, and SHA-256 tamper-evident audit chain.

---

## Quickstart

```bash
cd products/27-onboardforge
node src/server.js
# Studio UI: http://127.0.0.1:3027/
# Client Hub: http://127.0.0.1:3027/portal?token=<SIGNED_TOKEN>
```

Run automated tests:

```bash
node --test tests/onboardforge.test.js
```

## Official SDK & CLI

```js
const { OnboardForgeClient, verifySignOffCertificateOffline } = require('./sdk');

const client = new OnboardForgeClient({
  baseUrl: 'http://127.0.0.1:3027',
  apiKey: 'ob_adm_demo_admin_key_onboardforge_2026'
});

const { analytics } = await client.getAnalytics();
const jwks = await client.fetchJwks();
const check = verifySignOffCertificateOffline(certificateString, jwks);
```

```bash
node bin/onboardforge.js status
node bin/onboardforge.js plans
node bin/onboardforge.js analytics
node bin/onboardforge.js nudge
node bin/onboardforge.js verify-audit
```
