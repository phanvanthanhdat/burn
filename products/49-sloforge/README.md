# SLOForge — Self-Hosted SRE Error Budget Engine, MWMBR Alerting, Release Freeze Gate & Enterprise Customer SLA Portal

> **Zero-Dependency Node.js 18+ Single-Container Reliability Governance Platform**  
> Replace **Nobl9 ($1,000–$3,000+/mo)**, **Datadog SLOs ($15–$35/host + custom metric overages)**, and **Blameless ($18k–$50k/yr)** at **~$0–$5/mo OpEx** with flat team pricing (**$39–$149/mo SaaS** or **$259 Self-Hosted Pro License**).

---

## Why Platform Engineering, SRE & Enterprise SaaS Teams Buy SLOForge

1. **Exact Integer-Safe SLI/SLO Error Budget Engine + OpenSLO v1 Interop**: Supports both **Occurrences** (good/total events) and **Time-Slices** budgeting across `availability`, `latency`, `freshness`, and `throughput` SLIs, complete with transparent **Scheduled Maintenance Exclusions**, rolling windows, **Time-to-Exhaustion (TTE)** projections, and 1-click **OpenSLO YAML/JSON** import & export.
2. **Authentic Google SRE Multi-Window Multi-Burn-Rate (MWMBR) Alerting**: Ships with the canonical 4-tier dual-window matrix (**1h/5m @ 14.4x CRITICAL PAGE**, **6h/30m @ 6.0x HIGH PAGE**, **24h/2h @ 3.0x MEDIUM TICKET**, **72h/6h @ 1.0x LOW TICKET**) — firing *only* when both long and short windows breach threshold to eliminate stale-tail alert fatigue, plus 1-click **Prometheus Alerting Rules YAML** export.
3. **CI/CD Error-Budget Release Freeze Gate & SHA-Bound Dual-Control Waivers (SoD)**: Automatically blocks feature deploys (`409 RELEASE_GATE_BLOCKED` / CLI exit `2`) when error budgets are exhausted or CRITICAL/HIGH burn alerts are firing, supports a configurable **`reliability_fix`/`rollback` carve-out**, and enforces strict Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) to mint offline-verifiable Ed25519 **`SLOF1`** waivers cryptographically bound to the exact `deploySha`.
4. **Exact Integer-Cent Enterprise SLA Credit Exposure Calculator & `SLOC1` Certificates**: Tracks real-time weakest-link or event-weighted SLA attainment across enterprise customer contracts, calculates exact integer-cent credit liability (`creditCents`) and headroom minutes, and issues offline-verifiable Ed25519 **`SLOC1`** Customer SLA Attainment Certificates.
5. **Zero-Leakage Enterprise Customer SLA Portal (`SLCP1`) & Postmortem RCA Vault**: Give enterprise buyers a salted-`scrypt` PIN-gated live SLA transparency portal with instant JTI revocation (zero cross-customer or internal ARR leakage), store sensitive RCAs in an **AES-256-GCM AAD-bound Vault** with zero-downtime KEK rotation, and verify every action via a tamper-evident **SHA-256 hash-chained audit ledger**.

---

## Quick Start

```bash
cd products/49-sloforge
node src/server.js
```

Open **http://127.0.0.1:4949** and paste the printed bootstrap `sf_adm_...` API key into the sidebar.

### Run Automated Verification Suite (34 Tests)

```bash
node --test tests/sloforge.test.js
```

---

## CI/CD Release Freeze Gate Integration (GitHub Actions / GitLab CI)

```bash
# Exits 0 on ALLOW / ALLOW_WITH_WAIVER / ALLOW_RELIABILITY_FIX, exits 2 on BLOCK
node bin/sloforge.js release-gate \
  --service payments-api \
  --sha "$GITHUB_SHA" \
  --change-type feature \
  --url https://sloforge.internal \
  --key "$SLOFORGE_API_KEY"
```

---

## Official Zero-Dependency SDK & Express Middlewares

```js
const {
  SLOForgeClient,
  verifyCertificateOffline,
  sloForgeWebhookMiddleware,
  requireHealthyErrorBudget
} = require('./sdk');

const client = new SLOForgeClient({
  baseUrl: 'http://127.0.0.1:4949',
  apiKey: process.env.SLOFORGE_API_KEY,
  actorEmail: 'sre-lead@company.com'
});

// Evaluate error budget release gate before deploy
const { gate } = await client.evaluateReleaseGate({
  serviceSlug: 'payments-api',
  deploySha: process.env.GITHUB_SHA,
  changeType: 'feature'
});
if (gate.blocked) {
  throw new Error(`Deploy frozen: ${gate.blockingReasons.map((r) => r.code).join(', ')}`);
}

// Offline Ed25519 verification against /.well-known/sloforge-keys.json
const jwks = await client.getJwks();
const check = verifyCertificateOffline(slaCertToken, jwks, 'SLOC1');
```

---

## Cryptographic & Security Architecture

| Control | Implementation |
|---|---|
| **Offline Attestation Certificates** | Native Node.js **Ed25519 (`EdDSA`)** `SLOC1` (Customer SLA Attainment), `SLOF1` (Dual-Control Freeze Waiver), `SLBR1` (Error Budget Baseline Reset), `SLPS1` (Workspace Posture) with zero-downtime dual-key JWKS rotation (`/.well-known/sloforge-keys.json`) |
| **Postmortem / RCA Vault** | **AES-256-GCM** with strict AAD binding (`sloforge:vault:<docId>:<serviceSlug>:<docType>`) and zero-downtime KEK re-encryption rotation |
| **Zero-Leakage Customer Portal** | HS256 `SLCP1` tokens + salted **`scrypt`** PINs + instant JTI revocation + strict single-contract projection (hides internal ARR/other tenants) |
| **RBAC & Service Isolation** | 6 scoped key roles (`sf_adm_`, `sf_sre_`, `sf_vpe_`, `sf_eng_`, `sf_csm_`, `sf_obs_`) with optional `allowedServiceSlugs` isolation |
| **SSRF Hardening** | Blocks cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`, `[::ffff:127.0.0.1]`), decimal/hex/octal numeric IPs, private RFC1918 ranges, embedded credentials, and non-HTTP(S) schemes |
| **Strict Browser CSP** | `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` — zero inline scripts, zero inline event handlers, zero inline styles |
| **Audit Immutability** | Tamper-evident **SHA-256 hash chain** (`seq`, `prevHash`, `hash`) with atomic tmp+rename disk persistence |

---

## Commercial Licensing & Packaging

- **Team Self-Hosted Pro License**: **$259 one-time** (unlimited services, SLOs, customer SLA portals, full source, Docker-ready zero-dependency runtime)
- **Managed SaaS Tiers**: **$39/mo** (Starter, 10 SLOs) · **$89/mo** (Growth, 50 SLOs + CI/CD Release Gates) · **$149/mo** (Enterprise, unlimited SLOs + Customer SLA Portals + PagerDuty/Slack MWMBR Webhooks)
