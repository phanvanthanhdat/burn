# ChaosForge

**Self-Hosted Resilience GameDay Orchestrator, Blast-Radius Guardrail & Abort Kill-Switch Engine, Fault Injection Runbook Studio & EU DORA / SOC 2 / ISO 22301 Resilience Evidence Ledger**

> Replace Gremlin ($25k–$75k/yr) and Harness Chaos Engineering Enterprise with a single-container, zero-dependency Node.js 18+ commercial resilience governance platform ($0–$5/mo OpEx).

---

## Commercial Positioning & Pricing

- **Target Buyers:** SRE / Platform Engineering Leaders, FinTech / Banking ICT Risk Teams (EU DORA Art. 24–26 TLPT), Regulated B2B SaaS Teams (SOC 2 Type II A1.2–A1.3, ISO 22301 §8.5), and Enterprise Cloud Agencies.
- **Suggested Monetization:**
  - **Flat Team SaaS:** `$49 – $149/mo` (unlimited services, GameDays, waivers, and external auditor portals)
  - **Self-Hosted Pro License:** `$269 one-time` (air-gapped Docker/Node deployment + full SDK/CLI + offline Ed25519 JWKS verification)
- **Operating Cost:** `~$0 – $5/mo` (zero external runtime dependencies, native `node:crypto` Ed25519 & AES-256-GCM, atomic JSON persistence).

---

## Core Capabilities

1. **Cycle-Safe Service Dependency Topology & Blast-Radius Simulator (`src/topology-engine.js`)**
   - Computes direct and transitive downstream impact via cycle-safe BFS traversal even across cyclic dependency graphs.
   - Scores `effectiveBlastRadiusPct` and `riskLevel` (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) considering `tier-0` exposure and `production` vs `staging` environments.
   - Enforces scheduled operational change freeze windows (`production`, `staging`, `all`) during pre-flight evaluation.

2. **Controlled GameDay Lifecycle, Telemetry Auto-Abort Guardrails & Global Panic Kill-Switch (`src/gameday-engine.js`)**
   - Supports 8 fault classes (`latency_injection`, `packet_loss`, `pod_kill`, `az_failover`, `db_failover`, `dependency_blackhole`, `cpu_stress`, `dns_timeout`) with deterministic `planSha256` fingerprinting.
   - **Pre-Flight Safety Gate (`409 GAMEDAY_SAFETY_GATE_BLOCKED`):** Blocks launches when the Global Panic Kill-Switch is engaged, a freeze window is active, rollback runbook is missing, or a high-risk/Tier-0 exercise lacks a `planSha256`-bound Dual-Control waiver (Global Kill-Switch is strictly non-overridable even by break-glass admins).
   - **Real-Time Auto-Abort Guardrails:** Ingesting telemetry that breaches `maxErrorRatePct`, `maxP99LatencyMs`, or `minAvailabilityPct` instantaneously aborts the GameDay, seals an Ed25519 `CFAB1` abort certificate, and opens a `high`-severity remediation finding.
   - **Global Panic Kill-Switch (`POST /api/v1/kill-switch`):** Immediately aborts every running GameDay across the workspace, seals `CFAB1` certificates for each, and blocks all new launches until explicitly released.

3. **Dual-Control SoD Blast-Radius Waivers & CI/CD Resilience Compliance Gate (`src/gate-engine.js`)**
   - Enforces strict Separation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) so the engineer requesting a high-blast-radius waiver cannot approve their own request.
   - Approved waivers are cryptographically bound to `planSha256` and sealed with Ed25519 `CFWA1` certificates.
   - CI/CD & Release Gate (`POST /api/v1/gates/resilience` / Express middleware `451 Unavailable For Legal Reasons`) verifies that a service has a rollback-verified `CFGD1` GameDay within its tier cadence (90d Tier-0 / 180d Tier-1 / 365d Tier-2) and zero open critical/high resilience findings.

4. **EU DORA Art. 24–26 / SOC 2 A1.2–A1.3 / ISO 22301 Radar & Offline-Verifiable Ed25519 Seals (`src/radar-engine.js`, `src/security.js`)**
   - `CFGD1`: Completed Resilience GameDay & Recovery Evidence Certificate
   - `CFAB1`: Guardrail Auto-Abort / Emergency Kill-Switch Execution Certificate
   - `CFWA1`: Dual-Control SoD Blast-Radius Waiver Certificate
   - `CFPS1`: Workspace Resilience Posture & DORA Control Matrix Certificate
   - Zero-downtime dual-key Ed25519 JWKS rotation (`/.well-known/jwks.json`).

5. **AES-256-GCM AAD-Bound Evidence Vault, Zero-Leakage PIN Auditor Portal & 1-Line Shadow-DOM Widget**
   - Encrypts sensitive TLPT logs and runbooks with per-document AAD binding (`chaosforge:v1:<id>:<docType>:<scopeRef>`) and zero-downtime KEK re-wrap rotation (`POST /api/v1/vault/rotate-key`).
   - Salted-scrypt PIN-gated `CFEP1` External Auditor Portal (`/portal?token=...`) with instant JTI revocation, printable A4 evidence reports, and formal auditor observation intake.
   - SSRF-hardened dual-secret HMAC-SHA256 webhooks blocking private IPs, AWS/GCP metadata, IPv4-mapped IPv6 hex bypasses, numeric/octal/hex hosts, and embedded credentials.

---

## Quick Start

```bash
node src/server.js
```

ChaosForge starts on `http://127.0.0.1:4051`, seeds the *AegisPay Core Infrastructure* workspace, prints the 6 RBAC API keys (`admin`, `sre_lead`, `security_lead`, `chaos_engineer`, `auditor`, `observer`), and outputs a live PIN-gated External Auditor Portal URL (`PIN: 405199`).

### Run Automated Verification Suite

```bash
node --test tests/chaosforge.test.js
```

### SDK & Express Middleware Usage

```js
const {
  ChaosForgeClient,
  requireResilienceCompliance,
  chaosForgeWebhookMiddleware,
  verifyChaosCertificate,
} = require('./sdk');

const client = new ChaosForgeClient({
  baseUrl: 'http://127.0.0.1:4051',
  apiKey: process.env.CHAOSFORGE_API_KEY,
});

// Gate production deployments with HTTP 451 until DORA/SOC2 resilience cadence passes
app.post('/api/deploy/:serviceSlug', requireResilienceCompliance(client, {
  requireZeroCriticalFindings: true,
}), handler);

// Verify dual-secret HMAC-SHA256 ChaosForge webhooks
app.post('/webhooks/chaosforge', chaosForgeWebhookMiddleware({
  secret: process.env.CHAOSFORGE_WEBHOOK_SECRET,
  previousSecret: process.env.CHAOSFORGE_WEBHOOK_PREV_SECRET,
}), handler);
```

### CLI Automation Gates (CI/CD & Incident Response)

```bash
# Exit 0 on PASS, Exit 2 on BLOCKED
node bin/chaosforge.js resilience-gate --url http://127.0.0.1:4051 --key "$CHAOSFORGE_API_KEY" --service payments-ledger

# Pre-flight safety gate check before injecting faults
node bin/chaosforge.js preflight-gate --url http://127.0.0.1:4051 --key "$CHAOSFORGE_API_KEY" --id gd_...

# Engage or release the Global Panic Kill-Switch
node bin/chaosforge.js kill-switch --url http://127.0.0.1:4051 --key "$CHAOSFORGE_API_KEY" --action activate --reason "SEV-1 incident"

# Export declarative ResilienceGameDay YAML runbook
node bin/chaosforge.js export-runbook --url http://127.0.0.1:4051 --key "$CHAOSFORGE_API_KEY" --id gd_...

# Verify any Ed25519 certificate offline against JWKS
node bin/chaosforge.js verify-cert --token "<CFGD1_JWT>" --jwks http://127.0.0.1:4051/.well-known/jwks.json --type CFGD1
```
