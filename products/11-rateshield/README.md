# RateShield — Self-Hosted API Rate Limiter, Usage Metering & Double-Entry Prepaid Credit Wallet Ledger

> **Protect every API & AI endpoint. Meter every token. Account for every micro-credit with cryptographic proof.**  
> Zero-dependency Node.js 18+ single-container commercial product ($0–$5/mo OpEx).

---

## Commercial Positioning & Revenue Model

AI SaaS startups and API-first B2B teams lose weeks reinventing sliding-window rate limits, LLM token metering, prepaid credit wallets, two-phase streaming credit holds, and customer usage dashboards—or pay **$99–$500+/month** for Lago, Orb, or Unkey.

**RateShield** replaces three fragile services with one self-hosted, zero-dependency engine:
- **Managed SaaS:** `$39/mo` (Starter) / `$99/mo` (Growth) / `$149/mo` (Scale)
- **Self-Hosted Pro License:** `$249` one-time (unlimited tenants, white-label customer usage portal, commercial source license)
- **Operating Cost (OpEx):** `~$0–$5/mo` (single Node.js 18+ container, zero external DB required)

---

## Key Capabilities

1. **Multi-Algorithm Rate Limiting Engine (`src/limiter-engine.js`)**
   - **Token Bucket** (burst capacity + fractional continuous refill)
   - **Sliding Window Counter** (weighted two-bucket interpolation preventing boundary spikes)
   - **Fixed Window Counter** (calendar/interval aligned)
   - **Concurrency Semaphore** (in-flight lease cap with TTL auto-expiry for streaming AI endpoints)
   - **Atomic All-or-Nothing Evaluation**: Evaluates global + plan + tenant policies together; if any policy rejects, sibling counters roll back automatically.
   - **IETF `RateLimit-*` + `Retry-After` Headers**: Standard headers returned on every `/api/check` response.

2. **Double-Entry Prepaid Credit Wallet & Tamper-Evident Ledger (`src/wallet-ledger.js`)**
   - **Integer Micro-Credit Precision** (`1 credit = 1,000,000 micro-credits`, zero IEEE-754 drift).
   - **True Double-Entry Postings** (`treasury:paid`, `treasury:promo`, `wallet:<tid>:avail`, `wallet:<tid>:reserved`, `revenue:consumed`, `breakage:expired`) with automated global trial-balance verification (`net === 0`).
   - **SHA-256 Hash Chain** across all ledger entries with instant tamper detection (`GET /api/ledger/verify`).
   - **FEFO Credit Lot Consumption**: First-Expiring First-Out automatically burns expiring monthly/promotional grants before non-expiring paid top-ups.
   - **Two-Phase AI Reservations (`reserve` → `settle` / `release`)**: Hold estimated max tokens before calling an LLM, settle exact actual usage (auto-refunding the unused delta), or release 100% on upstream error.
   - **Overage Policies**: Per-plan `hard_block` (`402 Payment Required`) or `soft_overage` (up to `overageCapCredits`).

3. **Usage Metering & Graduated Pricing Engine (`src/metering-engine.js`)**
   - Unit and graduated tiered pricing across custom metrics (`llm_input_tokens`, `llm_output_tokens`, `api_requests`, `image_generations`, etc.).
   - Idempotent single & batch ingestion (`POST /api/meter`, `POST /api/meter/batch`).
   - Watermark monthly quota alerts (`50%`, `80%`, `95%`, `100%`) firing once per billing period.

4. **Security, Scoped RBAC & White-Label Customer Usage Portal (`src/security.js`, `public/portal.html`)**
   - Timing-safe Admin API key + Tenant-Pinned Scoped API Tokens (`rs_tok_...`, SHA-256 hashed at rest, revocable).
   - HMAC-SHA256 Signed Embeddable Customer Portal (`/portal?token=rs_portal_...`) strictly isolated to one tenant with zero admin leakage.
   - SSRF Guard blocking cloud metadata (`169.254.169.254`), `localhost`, RFC1918 private networks, and private IPv6/DNS targets.
   - Signed HMAC-SHA256 Alert Webhooks (`X-RateShield-Signature`) with dual-secret zero-downtime rotation.

5. **Exports, Observability & Operations Studio**
   - 7-View Commercial Operations Studio (`http://127.0.0.1:4110/`) with live SSE decision stream.
   - Formula-safe UTF-8 BOM Excel CSV exports (`/api/export/ledger.csv`, `/api/export/usage.csv`).
   - XSS-safe Printable A4 Customer Usage & Credit Statement HTML (`/api/export/statement/:tenantId.html`).
   - Prometheus `/metrics` & Forensic Financial Reconciliation Bundle (`/api/export/forensic.json`).

---

## Quick Start

```bash
# Start RateShield Operations Studio & API Server (zero npm install needed!)
node src/server.js

# Run full automated test suite
node --test tests/rateshield.test.js
```

Default local credentials:
- **Operations Studio UI:** `http://127.0.0.1:4110/`
- **Admin API Key:** `rs_admin_demo_key_2026` (override via `RATESHIELD_API_KEY`)
- **Port:** `4110` (override via `PORT`)

---

## SDK & Middleware Usage

```js
import { RateShieldClient, rateShieldMiddleware } from './sdk/index.js';

const rs = new RateShieldClient({
  baseUrl: 'http://127.0.0.1:4110',
  apiKey: process.env.RATESHIELD_API_KEY
});

// 1. Express / HTTP Rate-Limit & Credit Gate Middleware
app.use('/v1/chat', rateShieldMiddleware({
  client: rs,
  getTenantId: (req) => req.user.tenantId,
  getRequiredCredits: () => 5,
  failOpen: true
}));

// 2. Two-Phase AI Streaming Reservation Wrapper
const { result, wallet } = await rs.withCreditReservation(
  { tenantId: 'acme-ai', estimatedCredits: 40, reference: 'chat_req_881' },
  async () => {
    const completion = await callLlm();
    return { result: completion, actualCredits: completion.usage.totalTokens * 0.002 };
  }
);
```

## CLI Usage

```bash
node bin/rateshield.js status
node bin/rateshield.js check --tenant acme-ai --resource /v1/chat/completions --cost 2
node bin/rateshield.js meter --tenant acme-ai --metric llm_output_tokens --qty 12000
node bin/rateshield.js wallet --tenant acme-ai
node bin/rateshield.js verify-ledger
node bin/rateshield.js portal-link --tenant acme-ai --brand "Acme AI Cloud"
```
