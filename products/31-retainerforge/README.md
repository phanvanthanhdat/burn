# RetainerForge

> **Self-Hosted Agency Retainer Hours Ledger, Burn-Rate & Rollover Cap Engine, Overage Pre-Approval Guardrails & Zero-Leakage Client Burn Portal**

Replace **Harvest ($12/seat/mo)** and **Productive.io ($20–$32/seat/mo)** with a single-container, zero-dependency Node.js 18+ retainer financial engine built for **digital agencies, dev shops, fractional CTOs, design studios, law/accounting firms & MSPs**.

- **Zero External Dependencies:** Pure Node.js 18+ stdlib (`node:http`, `node:crypto`, `node:fs`, `node:net`).
- **Near-Zero Operating Cost:** `$0–$5/mo` on any single VPS, container, or internal server.
- **Commercial Licensing Target:** `$29–$89/mo` Flat Agency SaaS or `$219` One-Time Self-Hosted Pro License.

---

## Core Commercial Capabilities

1. **Exact Integer-Minute Retainer Ledger & FEFO Rollover Engine**
   - Stores every entry, rollover bucket, and capacity cap in **exact integer minutes** and **exact integer cents** (zero floating-point billing drift).
   - **FEFO (First-Expiring, First-Out) Rollover Consumption:** Expiring rollover buckets from prior months are automatically burned *before* current-month base hours, then approved overages.
   - Configurable rollover policies (`none`, `capped`, `unlimited`), rollover caps, and multi-period rollover expiry (`1–12` cycles).
   - Period Close locks historical periods (`409 PERIOD_LOCKED`), computes exact forfeited/expired/carried hours, opens the next period automatically, and seals a cryptographic **Ed25519 `RFMSC1` Monthly Retainer Statement Certificate**.
2. **Real-Time Overage Pre-Approval Guardrails & Ed25519 `RFOAC1` Receipts**
   - Enforce `hard_stop`, `require_preapproval`, or `auto_bill` per retainer.
   - Blocks unapproved excess billable time with `409 OVERAGE_APPROVAL_REQUIRED` (returning exact shortage minutes & projected cost) while still permitting internal non-billable time logging.
   - Generate 1-click client magic links (`RFOA1`): clients review scope justification, enter optional PO #, accept billing consent, and immediately receive a signed **Ed25519 `RFOAC1` Overage Pre-Approval Certificate** — atomically unlocking extra retainer hours.
3. **Burn-Rate Velocity, Pacing & Under-Utilization Churn Watch**
   - Real-time calendar elapsed vs. hours burn delta (`on_pace`, `hot_burn`, `exhausted`, `under_burning`).
   - Projects exact exhaustion date and end-of-period overage revenue.
   - Surfaces **Under-Utilization Churn Risk** (retainers below 40% burn past mid-cycle) so account managers proactively deliver value before renewal.
4. **Agency Profitability, Effective Hourly Rate (EHR) & Jain Workload Fairness**
   - Separate billable role rate cards vs. internal delivery cost rates.
   - Client-by-client Gross Profit, Gross Margin %, Effective Hourly Rate (EHR), and Team **Jain Fairness Index** (`0–1`).
5. **Zero-Leakage PIN-Gated Client Burn Portal & 1-Line Shadow-DOM Widget**
   - Salted `scrypt` PIN protection, signed `RFCP1` links, and instant JTI revocation (`401 TOKEN_REVOKED`).
   - **Strictly Zero Internal Leakage:** Strips internal cost rates, gross margins, non-billable internal entries, `pinHash`, and internal whisper notes from Client Portals, Observer keys, and printable Client Statements.
   - Embed live burn-rate cards anywhere via `<script src=".../widget/<slug>.js" async></script>` isolated in Shadow DOM.
6. **Enterprise Security, Compliance & Operations**
   - Scoped RBAC API Keys (`rfg_adm_`, `rfg_pm_`, `rfg_tm_`, `rfg_pub_`, `rfg_obs_`) with per-retainer pinning.
   - Zero-downtime dual-key Ed25519 JWKS rotation (`/.well-known/retainerforge-keys.json`).
   - SSRF-guarded dual-secret HMAC-SHA256 outbound webhooks (JSON / Slack / Discord) with 24h rotation grace & 1-click replay.
   - Tamper-evident SHA-256 audit chain, raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, XSS-safe printable A4 HTML statements, Prometheus `/metrics`, and Forensic JSON Bundles.

---

## Quick Start

```bash
cd products/31-retainerforge
npm start
# RetainerForge listening on http://127.0.0.1:3131
```

Open:
- **Agency Command Studio:** `http://127.0.0.1:3131/`
- **Sample PIN-Protected Client Portal (PIN: `4829`):** `http://127.0.0.1:3131/portal?slug=acme-fintech-platform`
- **Public JWKS Discovery:** `http://127.0.0.1:3131/.well-known/retainerforge-keys.json`
- **Prometheus Metrics:** `http://127.0.0.1:3131/metrics`

Run the full 30-test automated suite:

```bash
node --test tests/retainerforge.test.js
```

---

## Official Zero-Dependency SDK & Offline Verification

```js
const {
  RetainerForgeClient,
  verifyCertificateOffline,
  webhookVerifierMiddleware
} = require('./sdk');

const client = new RetainerForgeClient({
  baseUrl: 'http://127.0.0.1:3131',
  apiKey: process.env.RETAINERFORGE_API_KEY
});

const { retainers } = await client.listRetainers();
const jwks = await client.getJwks();

// Verify RFOAC1 (Overage Pre-Approval) or RFMSC1 (Period Statement) completely offline
const check = verifyCertificateOffline(certificateToken, jwks, 'RFOAC1');
console.log(check.valid, check.claims);
```

## Official CLI

```bash
node bin/retainerforge.js health
node bin/retainerforge.js retainers --key rfg_adm_...
node bin/retainerforge.js log --key rfg_adm_... --retainer ret_acme_platform --minutes 90 --desc "API hardening"
node bin/retainerforge.js verify-audit --key rfg_adm_...
node bin/retainerforge.js verify-cert --cert "<RFOAC1_OR_RFMSC1_TOKEN>"
node bin/retainerforge.js export-csv --key rfg_adm_... --type profitability --out profitability.csv
```

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` / `RETAINERFORGE_PORT` | `3131` | HTTP listen port |
| `HOST` | `127.0.0.1` | Bind interface |
| `RETAINERFORGE_DATA_FILE` | `./data/retainerforge.json` | Atomic JSON persistence path |
| `RETAINERFORGE_ADMIN_KEY` | Auto-generated | Custom bootstrap admin API key |
| `RETAINERFORGE_TOKEN_SECRET` | Auto-generated | HMAC-SHA256 portal/magic-link signing secret |
| `RETAINERFORGE_ALLOW_LOOPBACK` | `0` | Set to `1` only for local dev webhook testing |
