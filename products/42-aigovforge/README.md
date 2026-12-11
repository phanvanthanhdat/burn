# AIGovForge — Self-Hosted EU AI Act & ISO/IEC 42001 AI Governance Platform

> **Replace Credo AI ($25k–$75k/yr), Holistic AI & OneTrust AI Governance with a zero-dependency, single-container Node.js 18+ AI Governance Studio (~$0–$5/mo OpEx).**

## Commercial Overview
- **Target Market:** B2B SaaS Engineering, Legal, DPO, InfoSec & AI Teams deploying LLMs/ML models into EU and Enterprise buyers (EU AI Act Regulation (EU) 2024/1689, ISO/IEC 42001:2023, NIST AI RMF 1.0).
- **Monetization:** `$49–$169/mo` Flat Managed SaaS · `$289` One-Time Self-Hosted Pro License.
- **Operating Cost:** `~$0–$5/mo` (Zero npm dependencies, pure Node.js 18+ built-in `crypto`, `http`, `fs`, atomic JSON storage).

---

## Core Capabilities

1. **Deterministic EU AI Act Risk-Tier Classifier (`src/classifier-engine.js`)**
   - Automatically flags **Article 5 Prohibited Practices** (`PROHIBITED` — hard legal deployment ban).
   - Evaluates **Article 6 / Annex III** High-Risk domains (8 domains), **Annex I** safety components, **Article 51 GPAI Systemic Risk** (`>= 10^25 FLOPs`), and enforces **Article 6(3)** non-derogation whenever profiling of natural persons occurs.
   - Evaluates **Article 50 Limited-Risk** transparency obligations and maps every AI system to exact **EU AI Act + ISO/IEC 42001 + NIST AI RMF** controls.
2. **AI System Registry & Annex IV Technical Documentation (`src/governance-engine.js`)**
   - Complete AI system inventory, model versions, foundation model/provider lineage, Annex IV model cards, Article 14 human oversight stop-button documentation, and EU Database IDs.
3. **Dual-Control Art. 27 FRIA & Annex V Conformity Studio (`AIFR1` & `AIGF1`)**
   - 6-dimension Fundamental Rights Impact Assessment (FRIA) with inherent-to-residual risk scoring and strict **Segregation of Duties** (`409 SELF_APPROVAL_FORBIDDEN`).
   - Prerequisite-gated **Annex V Declaration of Conformity (`AIGF1`)** requiring Annex IV docs, approved FRIA (`AIFR1`), non-expired passing Red-Team eval (`AIRT1`), and zero open critical Art. 73 incidents.
4. **AES-256-GCM AAD-Bound Encrypted Red-Team & Safety Evidence Vault (`src/evidence-vault.js`)**
   - Stores sensitive jailbreak transcripts, bias evaluations, and evaluation datasets encrypted at rest with AAD binding (`aigovforge:evidence:<systemId>:<evidenceId>`).
   - Deterministic threshold evaluator (jailbreak resistance %, hallucination rate %, bias disparity %, PII leakage count) issuing Ed25519 `AIRT1` certificates + zero-downtime Vault KEK re-wrap rotation.
5. **Shadow-AI Discovery & Art. 73 Post-Market Incident Clocks**
   - Triage employee/third-party AI tools with automated data-egress risk scoring (model training, ZDR, DPA, customer PII), policy guardrails, and `AISA1` decision certificates.
   - Track EU AI Act Art. 73 serious AI safety incidents with exact statutory deadlines (**2 days** widespread/critical infrastructure, **10 days** critical health harm, **15 days** serious incident).
6. **CI/CD AI Deploy Gate & Express `451` Middleware (`sdk/index.js`, `bin/aigovforge.js`)**
   - Block non-compliant, prohibited, or uncertified AI models in CI/CD pipelines (`aigovforge deploy-gate <systemId>` exits `0` on `ALLOW`, `2` on `BLOCK`) or at HTTP runtime (`requireAiDeployGate` returns `HTTP 451 Unavailable For Legal Reasons`).
7. **Zero-Leakage Customer AI Transparency Portal (`AITP1`) & 1-Line Trust Widget**
   - Share scrypt PIN-gated, JTI-revocable AI Transparency Portals with enterprise buyers showing ONLY approved disclosures, Art. 50 notices, model cards, and verifiable `AIGF1` certificates — zero leakage of Shadow-AI violations, prohibited drafts, or vault ciphertexts.
8. **Regulator-Ready Exports & Cryptographic Audit Chain**
   - Printable A4 EU AI Act Annex IV & ISO/IEC 42001 Dossier HTML, ISO/IEC 42001 Statement of Applicability (SoA) JSON, UTF-8 BOM formula-safe CSV exports, SHA-256 tamper-evident audit chain, Dual-Key Ed25519 JWKS rotation, SSRF-guarded dual-secret HMAC webhooks, SSE live stream, and Prometheus `/metrics`.

---

## Quickstart

```bash
# Start server (zero npm install required, Node.js >= 18)
node products/42-aigovforge/src/server.js

# Run full 30-test verification suite
node --test products/42-aigovforge/tests/aigovforge.test.js
```

Open the **7-View AI Governance Command Studio** at `http://127.0.0.1:4242`.

### Default Demo API Keys (RBAC)
| Role | Prefix | Demo Key |
|---|---|---|
| Admin | `ag_adm_` | `ag_adm_demo_admin_key_aigovforge_2026` |
| Chief AI Officer | `ag_aio_` | `ag_aio_demo_officer_key_aigovforge_2026` |
| Legal / DPO | `ag_leg_` | `ag_leg_demo_legal_key_aigovforge_2026` |
| ML Engineering Lead | `ag_ml__` | `ag_ml__demo_mllead_key_aigovforge_2026` |
| Auditor | `ag_aud_` | `ag_aud_demo_auditor_key_aigovforge_2026` |
| Observer | `ag_obs_` | `ag_obs_demo_observer_key_aigovforge_2026` |

---

## SDK & CI/CD Integration

```js
const {
  AIGovForgeClient,
  requireAiDeployGate,
  verifyConformityCertificate
} = require('./sdk');

const client = new AIGovForgeClient({
  baseUrl: 'http://127.0.0.1:4242',
  apiKey: process.env.AIGOVFORGE_API_KEY
});

// Express middleware: responds HTTP 451 if AI system is prohibited or lacks valid AIGF1 conformity
app.post('/v1/hr/score-cv', requireAiDeployGate(client, 'ais_hr_screener'), handler);

// Offline Ed25519 verification against public JWKS
const jwks = await client.getJwks();
const check = verifyConformityCertificate(certString, jwks);
```

### CLI Examples

```bash
# Enforce EU AI Act release gate in GitHub Actions / GitLab CI (exit 0=ALLOW, 2=BLOCK)
node bin/aigovforge.js deploy-gate ais_hr_screener --url http://127.0.0.1:4242 --key $AIGOVFORGE_API_KEY

# Verify SHA-256 tamper-evident audit ledger
node bin/aigovforge.js verify-audit --url http://127.0.0.1:4242 --key $AIGOVFORGE_API_KEY

# Export printable A4 EU AI Act Dossier
node bin/aigovforge.js dossier --out eu-ai-act-dossier.html --url http://127.0.0.1:4242 --key $AIGOVFORGE_API_KEY
```

### 1-Line Embeddable AI Trust Badge Widget

```html
<script src="https://gov.yourcompany.com/widget.js" data-server="https://gov.yourcompany.com" data-theme="dark"></script>
```
