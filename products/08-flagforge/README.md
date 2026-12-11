# FlagForge — Self-Hosted Feature Flag, Canary Kill-Switch & A/B Experimentation Engine

> **Zero-Dependency Node.js 18+ Single-Container Feature Management Platform**  
> Replace $500–$2,000+/mo LaunchDarkly/Split seat + MAU bills with deterministic MurmurHash3 rollouts, <10ms SSE kill-switches, sub-millisecond local SDK evaluation, and frequentist A/B testing + SRM detection at **$0–$5/mo OpEx**.

---

## Commercial Positioning & Monetization

- **Target Buyers**: B2B SaaS Engineering Teams (5–50 devs), Digital Agencies, Fintech/E-Commerce Startups, Self-Hosted Compliance Teams.
- **Pricing Model**:
  - **Managed Flat Team SaaS**: **$29–$99/month** (unlimited seats, zero MAU overage surprise).
  - **Self-Hosted Pro License**: **$229 one-time** (single Node.js container, air-gapped capable, zero external DB required).
- **Operating Cost**: **~$0–$5/month** (zero npm runtime dependencies; runs on any 256MB VPS/Fly.io/Railway/Docker instance).

---

## Key Capabilities

1. **Deterministic MurmurHash3 (`x86_32`) & FNV-1a Sticky Bucketing** (`src/evaluator.js`)
   - Exact canonical MurmurHash3 implementation (`[0, 10000)` basis points) shared identically between server and local SDK.
   - Supports `boolean`, `string`, `number`, and `json` remote-config variations.
   - Configurable `bucketBy` attribute (`key` for user-sticky or `org.id` for B2B tenant-sticky canary releases).
2. **Zero-Eval Targeting Rules AST, Segments, Prerequisites & Schedules**
   - Operators: `eq`, `neq`, `in`, `not_in`, `contains`, `not_contains`, `starts_with`, `ends_with`, `gt`, `gte`, `lt`, `lte`, `semver_eq/gt/gte/lt/lte`, `regex` (with ReDoS safety guard), `exists`, `not_exists`, `segment_match`, `segment_not_match`.
   - Nested dot-path extraction (`org.plan`, `device.appVersion`) with prototype-pollution protection.
   - Reusable **User Segments** (explicit allowlist/denylist + compound rules).
   - **Prerequisite Flag Chains** with automatic cycle detection (`PREREQUISITE_CYCLE_DETECTED`).
   - **Progressive Canary Ramp Schedules** (`enableAt`, `disableAt`, timed ramp steps).
3. **1-Click Canary & Global Emergency Kill-Switches**
   - Per-flag kill-switch (`POST /api/v1/flags/:key/killswitch`) or environment-wide emergency kill-switch (`POST /api/v1/environments/:env/killswitch`).
   - Broadcasts instant SSE invalidation events to all connected SDKs in **<10ms** and triggers HMAC-SHA256 alert webhooks.
4. **Built-in A/B Experimentation & Frequentist Statistics Engine** (`src/experiments.js`)
   - Pure-JS Two-Proportion Z-test, Pearson Chi-Squared (`χ²`), high-precision Abramowitz & Stegun `erfc` two-tailed p-values, and 95% confidence intervals.
   - **Sample Ratio Mismatch (SRM) Detector** (Chi-Squared goodness-of-fit, alerts at `p < 0.001` and blocks invalid auto-winner recommendations).
   - **1-Click Promote Winner**: Automatically shifts target flag fallthrough to 100% of the winning variation, concludes the experiment, and broadcasts via SSE.
5. **Real-Time SSE Streaming & Sub-Millisecond Local-Evaluation SDK + CLI**
   - `FlagForgeClient` (`sdk/index.js`) caches environment snapshots with ETag (`304 Not Modified`), stays synced via live Server-Sent Events, evaluates flags locally in **<0.1ms**, batches exposure/conversion analytics, and ships with Express/HTTP middleware (`createFlagMiddleware`).
   - Official zero-dependency CLI (`bin/flagforge.js`) for CI/CD pipelines and incident response (`flagforge kill`, `flagforge eval`, `flagforge export`).
6. **Enterprise Security, Governance & Exports**
   - **Least-Privilege Scoped Keys**: Environment-scoped Server SDK keys (`ff_sdk_...`) vs Browser-Safe Public keys (`ff_pub_...`) that strictly hide `clientSideAvailable: false` internal backend flags.
   - **SSRF Protection Guard** blocking cloud metadata (`169.254.169.254`) and RFC1918/loopback webhook targets.
   - **Tamper-Evident SHA-256 Hash-Chained Audit Ledger** (`/api/v1/audit/verify`) + **Flag Revision Rollback** + **Stale Flag Hygiene Detector**.
   - **Exports**: Formula-safe UTF-8 BOM Excel CSV, XSS-safe Printable A4 Release Governance HTML, Prometheus `/metrics`, and Forensic Audit Bundle JSON.

---

## Quickstart

```bash
cd products/08-flagforge
npm start
```

Open the **FlagForge Operations Studio** at `http://127.0.0.1:4080` (default dev admin key: `ff_admin_dev_key_2026`, override with `FLAGFORGE_API_KEY`).

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `4080` | HTTP server port |
| `HOST` | `127.0.0.1` | Bind host |
| `FLAGFORGE_API_KEY` | `ff_admin_dev_key_2026` | Master Admin API Key |
| `FLAGFORGE_ALLOW_PRIVATE_WEBHOOKS` | `false` | Set `true` only in local dev/test to allow localhost webhooks |
| `FLAGFORGE_PUBLIC_METRICS` | `false` | Set `true` to expose `/metrics` without Admin API Key |

---

## Official Node.js SDK Usage

```js
import { FlagForgeClient, createFlagMiddleware, verifyWebhookSignature } from './sdk/index.js';

const flags = new FlagForgeClient({
  baseUrl: 'http://127.0.0.1:4080',
  sdkKey: 'ff_sdk_your_production_key',
  environment: 'production',
  streaming: true // Live SSE push updates (<10ms kill-switch propagation)
});

await flags.init();

// Sub-millisecond local evaluation (zero network hops)
const showCopilot = flags.variation('ai-copilot-sidebar', {
  key: 'user-42',
  attributes: { org: { id: 'org-acme', plan: 'enterprise' }, device: { appVersion: '2.6.0' } }
}, false);

// Track conversion for active A/B experiments
flags.trackConversion('checkout_completed', 'user-42', { value: 99 });
await flags.flushEvents();

// Express / HTTP middleware
app.use(createFlagMiddleware(flags));
```

---

## Official CLI Usage

```bash
node bin/flagforge.js status
node bin/flagforge.js flags --env production
node bin/flagforge.js eval ai-copilot-sidebar --user user-qa-01 --attr org.plan=enterprise
node bin/flagforge.js kill ai-copilot-sidebar --env production --reason "5xx spike"
node bin/flagforge.js experiments
node bin/flagforge.js export --format csv --env production
```

---

## Automated Verification

```bash
node --test tests/flagforge.test.js
```

Verified **16/16 automated tests PASS** (0 failures, exit code 0) covering MurmurHash3 canonical vectors, uniformity, targeting AST/SemVer/ReDoS guard, prerequisite cycle detection, scheduled ramps, A/B Z-test/Chi-Squared/SRM + winner promotion, per-flag & global kill-switches, `ff_sdk_`/`ff_pub_` RBAC zero-leakage, live SSE push to local sub-ms SDK + ETag 304, Express middleware, SSRF guard + live HMAC webhooks, revision rollback, stale flag detector, SHA-256 audit tamper detection, BOM CSV/XSS-safe HTML/Prometheus/Forensic exports, atomic disk reload, and live CLI execution.
