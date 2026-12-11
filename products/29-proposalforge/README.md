# ProposalForge — Self-Hosted B2B Interactive Sales Proposal, CPQ & 1-Click Deal Room

> **Zero-Dependency Node.js 18+ Commercial Revenue Platform**  
> Replace **PandaDoc ($35–$65/seat/mo)**, **Proposify ($49–$65/seat/mo)**, and **Qwilr ($35–$59/seat/mo)** with a single self-hosted container costing **$0–$5/mo** to run.

---

## Commercial Positioning & Revenue Model

| Segment | Pain Point Solved | Pricing Model |
|---|---|---|
| **Digital Agencies & Consulting Firms** | Per-seat proposal SaaS taxes, uncontrolled rep discounting eroding gross margin, blind follow-ups after emailing static PDFs | **$29–$99/mo Flat Team SaaS** (unlimited reps) |
| **B2B SaaS Sales & RevOps Teams** | Enterprise CPQ tools cost $10k+/yr; buyers want interactive tier comparison, optional add-on toggles, and instant legal acceptance proof | **$239 One-Time Self-Hosted Pro License** (full source, zero vendor lock-in) |

**Operating Cost (OpEx):** ~$0–$5/month on any single Node.js 18+ VPS or container (zero database servers, zero external npm dependencies).

---

## Core Capabilities

1. **Exact Integer-Cent CPQ Quote Engine (`src/cpq-engine.js`)**
   - Multi-tier interactive pricing packages (e.g. *Growth* vs. *Enterprise*), buyer-toggleable optional add-ons, bounded quantity steppers (`minQty`..`maxQty`), and automatic volume-tier discounting (basis-point integer math — zero floating-point drift).
   - Automatic computation of **One-Time Setup, MRR, ARR, ACV, TCV, Tax, and Total Savings**.
2. **Deal Desk Gross Margin Guardrails (`src/proposal-engine.js`)**
   - Tracks internal `unitCostCents` per SKU and calculates real-time gross profit & gross margin (`marginBps`).
   - Enforces configurable workspace `marginFloorBps` (default 35%) and `maxRepDiscountBps` (default 15%). Proposals breaching guardrails are automatically blocked from sending (`409 APPROVAL_REQUIRED`) until an Admin approves the exception.
3. **Zero-Leakage Interactive Buyer Deal Room (`/portal`)**
   - Signed HMAC-SHA256 magic links (`PFDR1`) with optional `scrypt`-hashed PIN protection (`PFDU1`) and instant link revocation (`410 Gone`).
   - Strictly strips internal unit costs, gross profit, margin percentages, Deal Desk approval notes, `pinHash`, and `internal` rep whisper comments from every buyer-facing API response and printable HTML document.
   - Anti-tampering server-side enforcement: buyers cannot alter unit prices, disable required items, or push quantities outside `[minQty, maxQty]`.
4. **Native Ed25519 Quote Acceptance Certificates (`PFAC1`)**
   - 1-click acceptance locks the exact accepted tier, add-ons, quantities, totals, PO number, and SHA-256 proposal digest into an asymmetric **Ed25519** signed certificate verifiable offline via `/.well-known/proposalforge-keys.json` (JWKS) with zero-downtime key rotation.
5. **Buyer Engagement Telemetry & Intent Scoring (`src/telemetry-engine.js`)**
   - Tracks Deal Room opens, unique stakeholder shares, section-by-section dwell time, pricing table focus, tier switches, add-on toggles, and PDF exports.
   - Computes a deterministic **Buying Intent Score (0–100)** (`cold`, `warm`, `hot`, `closing_now`) and triggers real-time SSE & `proposal.hot_intent` webhooks.
6. **Enterprise Security & Compliance**
   - Scoped RBAC API keys (`pfg_adm_`, `pfg_rep_`, `pfg_pub_`, `pfg_obs_`), SSRF-guarded HMAC-SHA256 webhooks with dual-secret rotation, SHA-256 tamper-evident hash-chained audit ledger, formula-safe UTF-8 BOM CSV exports, XSS-safe Printable A4 HTML, Prometheus `/metrics`, and Forensic Compliance JSON bundles.
7. **7-View Revenue Command Studio + 1-Line Shadow-DOM Widget + Official SDK & CLI**

---

## Quick Start

```bash
# 1. Start the server (Node.js 18+ — zero npm install required!)
node src/server.js

# 2. Open Revenue Command Studio
#    http://127.0.0.1:3029/
#    Demo Admin Key: pfg_adm_demo_master_key_2026_proposalforge
#    Demo Sales Rep Key: pfg_rep_demo_sales_key_2026_proposalforge
#    Demo Observer Key: pfg_obs_demo_readonly_key_2026_proposalforge

# 3. Run the 30-test automated verification suite
node --test tests/proposalforge.test.js
```

---

## Official SDK & CLI Examples

### Node.js SDK (`sdk/index.js`)
```js
const { ProposalForgeClient, verifyAcceptanceCertificateOffline } = require('./sdk/index');

const pf = new ProposalForgeClient({
  baseUrl: 'http://127.0.0.1:3029',
  apiKey: 'pfg_adm_demo_master_key_2026_proposalforge'
});

const { analytics } = await pf.getAnalytics();
const jwks = await pf.getJwks();
const check = verifyAcceptanceCertificateOffline(certificateToken, jwks);
```

### CLI (`bin/proposalforge.js`)
```bash
node bin/proposalforge.js health
node bin/proposalforge.js proposals --status viewed
node bin/proposalforge.js verify-audit
```

### 1-Line Embeddable Deal Card Widget
```html
<div data-proposalforge-widget data-base-url="https://deals.yourdomain.com" data-proposal="vanguard-fintech-..." data-portal-url="https://deals.yourdomain.com/portal?token=..."></div>
<script src="https://deals.yourdomain.com/widget.js" async></script>
```
