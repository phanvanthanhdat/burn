# SurveyForge — Self-Hosted B2B SaaS NPS, CSAT, CES & Churn-Exit Micro-Survey Engine

> **Zero-Dependency Node.js 18+ Commercial Voice-of-Customer (VoC) Platform**  
> Replace **Delighted ($224+/mo)**, **Refiner ($99–$399/mo)**, and **Survicate ($99–$299/mo)** with a single self-hosted container costing **$0–$5/mo** to run.

---

## Commercial Positioning & Revenue Model

| Segment | Pain Point Solved | Pricing Model |
|---|---|---|
| **B2B SaaS Product & Customer Success Teams** | Per-response/per-MAU survey SaaS taxes, multi-employee ARR inflation skewing NPS, unactioned detractors churning silently | **$29–$99/mo Flat SaaS** (unlimited responses & seats) |
| **Digital Agencies, Enterprise SaaS & Privacy-First Vendors** | Need 100% data sovereignty (GDPR/PDPD), 1-line Shadow-DOM in-app micro-surveys with fatigue guard, and zero-leakage executive QBR portals | **$229 One-Time Self-Hosted Pro License** (full source, zero vendor lock-in) |

**Operating Cost (OpEx):** ~$0–$5/month on any single Node.js 18+ VPS or container (zero database servers, zero external npm dependencies, zero third-party LLM API fees).

---

## Core Capabilities

1. **Multi-Format B2B Micro-Survey Engine (`src/survey-engine.js`)**
   - Supports **NPS (0–10)**, **CSAT (1–5)**, **CES (1–7)**, **Churn-Exit with Dynamic Retention Save Offers**, **PMF (Sean Ellis 40% benchmark)**, and **Custom** schemas with conditional follow-up branching, schema versioning, cloning, optional salted `scrypt` PIN gates, and idempotent anti-tampering validation.
   - Mints single-use signed personalized invite links (`SFSV1`) and 1-click signed opt-out tokens (`SFUN1`).
2. **In-App Targeting & Anti-Fatigue Guard (`src/targeting-engine.js`)**
   - Zero-eval 14-operator targeting engine with ReDoS & prototype-traversal defense, deterministic percentage sampling (`sampleRateBps`), and active schedule windows.
   - Enforces **Global Workspace Cooldowns**, **Per-Survey Cooldowns**, **Dismiss Snooze Backoffs**, **Already-Completed Suppression**, and **Global Opt-Out** compliance, plus a zero-mutation Dry-Run Eligibility Simulator.
3. **Pure-JS Sentiment, Theme Extraction & Churn-Risk Engine (`src/sentiment-engine.js`)**
   - Deterministic zero-cost lexicon sentiment analyzer with negation flipping, intensifiers, contrastive `"but"` clause weighting (1.5x), 8 built-in B2B SaaS theme pillars + custom workspace keyword themes, and 0–100 Churn-Risk scoring.
4. **ARR-Weighted VoC Analytics & Native Ed25519 Attestation (`src/analytics-engine.js`)**
   - Computes Standard NPS alongside **ARR-Weighted NPS with strict Per-Account Deduplication** (preventing multiple seats from one enterprise account from inflating ARR weight), CSAT %, CES Score, PMF %, Theme Driver Impact Matrix with At-Risk ARR, Segment Cross-Tabs, and Response Funnel metrics.
   - Issues **Native Ed25519 Signed Period Attestation Certificates (`SFAC1`)** verifiable offline via `/.well-known/surveyforge-keys.json` (JWKS) with zero-downtime dual-key rotation.
5. **Close-the-Loop Detractor Recovery & Save-Offer Engine (`src/workflow-engine.js`)**
   - Auto-triages detractors, low CSAT, high CES, and churn-exit responses into SLA-backed follow-up cases with internal CSM whisper notes (strictly hidden from observers/portals), cooldown-deduped SLA breach sweeps, and Saved ARR attribution.
6. **Zero-Leakage Feedback Portal, 1-Line Shadow-DOM Widget & Enterprise Security**
   - Salted `scrypt` PIN-gated zero-leakage Feedback Portals (`SFPT1`) with instant JTI revocation (`401 TOKEN_REVOKED`), GDPR Right-to-Erasure PII shredding, scoped RBAC API keys (`sfg_adm_`/`sfg_cs_`/`sfg_pub_`/`sfg_obs_` with observer PII auto-masking), SSRF-guarded dual-secret HMAC-SHA256 webhooks, Live SSE stream, formula-safe UTF-8 BOM CSVs, XSS-safe Printable A4 HTML, Prometheus `/metrics`, Forensic Bundle, and tamper-evident SHA-256 audit hash chain.

---

## Quick Start

```bash
# 1. Start the server (Node.js 18+ — zero npm install required!)
node src/server.js

# 2. Open VoC Command Studio
#    http://127.0.0.1:3030/
#    Demo Admin Key:    sfg_adm_demo_master_key_2026_surveyforge
#    Demo CS/PM Key:    sfg_cs_demo_csm_key_2026_surveyforge
#    Demo Widget Key:   sfg_pub_demo_widget_key_2026_surveyforge
#    Demo Observer Key: sfg_obs_demo_readonly_key_2026_surveyforge

# 3. Run the 30-test automated verification suite
node --test tests/surveyforge.test.js
```

---

## Official SDK, CLI & 1-Line Shadow-DOM Widget

### Node.js SDK (`sdk/index.js`)
```js
const { SurveyForgeClient, verifyAttestationCertificateOffline } = require('./sdk/index');

const sf = new SurveyForgeClient({
  baseUrl: 'http://127.0.0.1:3030',
  apiKey: 'sfg_adm_demo_master_key_2026_surveyforge'
});

const { analytics } = await sf.getAnalytics();
const { attestation } = await sf.issueAttestation({ periodLabel: 'Q4 2026 Board Pack' });
const jwks = await sf.getJwks();
const proof = verifyAttestationCertificateOffline(attestation.token, jwks);
```

### CLI (`bin/surveyforge.js`)
```bash
node bin/surveyforge.js health
node bin/surveyforge.js analytics
node bin/surveyforge.js attest --period "Q4 2026"
node bin/surveyforge.js verify-audit
```

### 1-Line Shadow-DOM In-App Micro-Survey Widget
```html
<script
  src="https://voc.yourdomain.com/widget.js"
  data-surveyforge-base="https://voc.yourdomain.com"
  data-user-id="u_customer_123"
  data-plan="enterprise"
  data-days-since-signup="45"
  async>
</script>
```
