# SearchForge

**Self-Hosted Instant Site/Docs/Catalog BM25F Full-Text Search, Typo-Tolerant Autocomplete, Facets & Merchandising Rules Engine**

> Zero external npm dependencies (pure Node.js 18+). Single-container deployment ($0–$5/mo OpEx). Eliminate Algolia's unpredictable per-1k-search overages ($100–$1,000+/mo) and Elasticsearch's heavy JVM RAM & DevOps overhead with a fast, typo-tolerant, merchandising-ready search engine you own completely.

---

## Why SaaS, Docs & Headless E-Commerce Teams Buy SearchForge

| Capability | Algolia / Elasticsearch | SearchForge |
|---|---|---|
| **Pricing** | Algolia per-1k-search overages ($100–$1,000+/mo); Elasticsearch high RAM clusters | **$29–$99/mo Flat SaaS** or **$229 Self-Hosted Pro** (unlimited searches & documents) |
| **BM25F + Typo Tolerance** | Proprietary / heavy JVM | Pure-JS **multi-field BM25F inverted index** with **Damerau-Levenshtein typo tolerance** (transpositions, insertions, deletions), **Unicode/Vietnamese NFD diacritic folding**, prefix search-as-you-type, and lightweight stemming |
| **Safe Facets & Filters** | Complex query DSL | **Zero-Eval Filter AST** (`category = "Laptops" AND price <= 1700 AND brand IN ["Apple", "Dell"]`), dynamic facet counts, numeric min/max/avg stats, and custom sort/tie-breakers |
| **Merchandising & Synonyms** | Paid enterprise add-on | Two-way & one-way **Synonym Graph** + **Merchandising Query Rules** (`pin`, `hide`, `boostFilters`, `banner`, `redirect`, `replaceQuery`, scheduled campaign windows & context tags) |
| **Multi-Tenant Zero-Leakage** | Complex secured key proxy | **Scoped RBAC API Keys** (`sf_adm_`, `sf_idx_`, `sf_pub_`, `sf_obs_`), server-locked `restrictFilter`, `unretrievableAttributes` stripping, per-key rate limiting (`429`), and **HMAC-Signed Multi-Tenant Search Portal** (`/portal?token=...`) with instant JTI revocation |
| **1-Line Search Widget & Analytics** | Extra JS bundle setup | Drop-in `<script src="/widget/catalog.js" data-key="sf_pub_..."></script>` `Cmd+K` modal + **Zero-Result Gap Intelligence**, Click/Conversion CTR tracking, raw UTF-8 BOM formula-safe CSVs, A4 Executive HTML reports, Prometheus `/metrics` & SHA-256 Audit Chain |

---

## Quick Start (30 Seconds)

```bash
cd products/19-searchforge
node src/server.js
```

Open **http://127.0.0.1:3019** for the **7-View Search Operations Studio** (and `/portal?token=...` for the Zero-Leakage Tenant Search Portal).  
Default Demo Admin Key: `sf_adm_demo_admin_token_2026` (override via `SEARCHFORGE_ADMIN_TOKEN`).  
Default Demo Public Search Key (catalog only): `sf_pub_demo_public_search_key_2026`.

Run the full automated verification suite (24 tests):

```bash
node --test tests/searchforge.test.js
```

---

## Core Architecture

- `src/search-engine.js` — Multi-index pure-JS BM25F inverted index, Damerau-Levenshtein typo tolerance, Unicode/Vietnamese NFD diacritic folding, lightweight stemmer, prefix autocomplete (`suggest`), dynamic facets & numeric range stats, XSS-safe `<mark>` highlight & snippet cropping, `unretrievableAttributes` protection, and batch/patch/filter-delete operations.
- `src/filter-parser.js` — Zero-eval recursive-descent filter expression AST (`=`, `!=`, `>`, `>=`, `<`, `<=`, `IN`, `NOT IN`, `EXISTS`, `IS NULL`, `AND`, `OR`, `NOT`, parentheses, dotted paths with prototype-pollution blocking).
- `src/merchandising-engine.js` — Two-way & one-way synonym expansion + merchandising query rules (`pin`, `hide`, `boostFilters`, `banner`, `redirect`, `replaceQuery`, active schedule windows & context matching).
- `src/analytics-engine.js` — Query telemetry, click & conversion CTR/CVR attribution, p50/p95/p99 latency percentiles, no-click queries, and actionable zero-result gap recommendations.
- `src/security.js` & `src/webhook-engine.js` — Scoped RBAC API keys, per-key token-bucket rate limiter, HMAC-signed multi-tenant secured portal tokens with JTI revocation, AES-256-GCM AAD webhook secret envelopes, SSRF guard, dual-secret HMAC-SHA256 webhooks, and SHA-256 tamper-evident audit chain.
- `src/exporters.js` — Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSV exports (Analytics & Catalog), XSS-safe Printable A4 Executive Report HTML, Prometheus `/metrics`, and Forensic Bundle JSON.
- `public/widget.js` — Embeddable 1-line `Cmd+K` / `Ctrl+K` instant search modal served dynamically at `/widget/:index.js`.
- `sdk/index.js` — Official Zero-Dependency Node.js SDK (`SearchForgeClient`, `verifyWebhookSignature`, `webhookVerifierMiddleware`, `searchProxyMiddleware`).
- `bin/searchforge.js` — Official CLI (`health`, `indices`, `search`, `suggest`, `index-docs`, `analytics`, `zero-results`, `audit-verify`).

---

## 1-Line Embeddable Search Widget

```html
<script src="http://127.0.0.1:3019/widget/catalog.js" data-key="sf_pub_demo_public_search_key_2026"></script>
```

---

## Official SDK Usage

```js
import {
  SearchForgeClient,
  searchProxyMiddleware,
  webhookVerifierMiddleware
} from './sdk/index.js';

const sf = new SearchForgeClient({
  baseUrl: 'http://127.0.0.1:3019',
  apiKey: process.env.SEARCHFORGE_API_KEY
});

// Typo-tolerant BM25F search with dynamic facets & merchandising rules
const res = await sf.search('catalog', {
  q: 'macbok',
  filter: 'price <= 2200 AND inStock = true',
  facets: ['category', 'brand', 'price']
});

// Express middleware: safely proxy tenant searches with server-locked tenant filter
app.post('/api/app-search', searchProxyMiddleware({
  client: sf,
  index: 'docs',
  resolveTenantFilter: (req) => `tenantId = "${req.user.tenantId}"`
}));

// Verify SearchForge dual-secret HMAC-SHA256 webhooks
app.post('/webhooks/searchforge', webhookVerifierMiddleware({
  secrets: [process.env.SF_WH_PRIMARY, process.env.SF_WH_SECONDARY]
}), (req, res) => res.json({ ok: true }));
```

---

## Commercial Licensing & Environment Variables

- **Self-Hosted Pro License ($229 one-time):** Unlimited searches, indices, documents, merchandising rules, and team seats inside your own VPC/Docker/Kubernetes infrastructure.
- **Managed SaaS ($29–$99/mo):** Predictable flat tiers with zero per-1k-search overage bills.
- **Environment Variables:**
  - `PORT` (default `3019`) & `HOST` (default `127.0.0.1`)
  - `SEARCHFORGE_ADMIN_TOKEN` (master admin bearer token)
  - `SEARCHFORGE_MASTER_SECRET` (AES-256-GCM encryption KEK for webhook secrets)
  - `SEARCHFORGE_PORTAL_SECRET` (HMAC secret for multi-tenant secured portal tokens)
  - `SEARCHFORGE_DATA_FILE` (path to atomic JSON persistence file)
  - `SEARCHFORGE_ALLOW_PRIVATE_WEBHOOKS` (`false` by default — SSRF guard blocks private/metadata IPs)
