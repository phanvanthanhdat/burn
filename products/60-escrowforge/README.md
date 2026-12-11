# EscrowForge — Self-Hosted SaaS Source-Code & Data Escrow Vault

> **Commercial Positioning:** Replace Iron Mountain Tech Escrow ($3k–$15k/yr/app), Codekeeper ($200–$1,000+/mo), and EscrowTech per-beneficiary taxes with a zero-dependency Node.js 18+ source-code & data continuity vault you own and control.  
> **Target Pricing:** $49–$159/mo Flat SaaS · **$279 One-Time Self-Hosted Pro License** · ~$0–$5/mo OpEx.

## Why Enterprise & Banking Procurement Demands EscrowForge

When B2B SaaS vendors sell mission-critical platforms to banks, regulated fintechs, healthcare networks, or government agencies (EU DORA ICT Exit Strategy / SOC 2 A1.2–A1.3 / FFIEC), procurement stalls until the vendor proves:

1. **Automated, Fresh Release Deposits:** Source code, lockfiles, database schemas, and recovery runbooks are deposited on a strict cadence with deterministic SHA-256 manifests and diff tracking against prior releases.
2. **True Split-Custody Cryptography:** Deposits are sealed inside an **AES-256-GCM AAD-bound Vault** paired with **Pure-JS GF(256) Shamir's Secret Sharing (2-of-3 Custodian Quorum)** — preventing unilateral decryption by any single party.
3. **Independent Level 1 / Level 2 / Level 3 Verification:** Strict Segregation of Duties (`409 SELF_VERIFICATION_FORBIDDEN`) verifies manifest integrity (L1), clean-room reproducible build SHA-256 (L2), and full usability smoke tests + Recovery Time Objective SLA (L3), sealing offline-verifiable **Ed25519 `ESVR1` Certificates**.
4. **Statutory Release Trigger & Dispute Window Governance:** Beneficiaries file contractual release triggers (`bankruptcy_insolvency`, `cessation_of_business`, `sla_material_breach`, etc.) which automatically activate **Agreement Legal Hold** (blocking vault shredding) and open a statutory notice/objection window, escalating objections to independent dual-control arbitration before sealing **`ESRL1`** release determinations and burn-after-N watermarked continuity packages.
5. **Zero-Leakage Beneficiary Continuity Portal (`ESBP1`):** Salted-Scrypt PIN-gated portal lets enterprise buyers inspect verified deposits, verify Ed25519 certificates offline via `/.well-known/jwks.json`, and file release notices with zero leakage of depositor internal notes, pricing, or sibling beneficiaries.

---

## Architecture & Zero-Dependency Stack

- **Runtime:** Pure Node.js 18+ (`node:http`, `node:crypto`, `node:fs`, `node:net`) — **0 external npm packages**.
- **Backend (`src/` — 13 modules):**
  - `security.js`: 6-role RBAC (`es_adm_`, `es_agt_`, `es_dep_`, `es_ver_`, `es_leg_`, `es_obs_`), Ed25519 signing/verify, Dual-Key JWKS, Salted-Scrypt PINs, `ESBP1` portal tokens, Hardened SSRF Guard, Zero-ReDoS Secret Scanner, Raw UTF-8 BOM CSV, XSS-safe HTML.
  - `vault-engine.js`: AES-256-GCM AAD Vault + Pure-JS GF(2^8) Shamir's Secret Sharing (`splitSecretShamir` / `combineSecretShamir`), KEK rotation, tamper detection (`422`), legal-hold-aware shredding (`409`/`410`).
  - `agreement-engine.js`: 2-Party / 3-Party / Multi-Beneficiary Master Agreements + Static Policy Linter + Beneficiary Registry.
  - `deposit-engine.js`: Canonical SHA-256 manifest builder, release-to-release file differ, secret leak blocker/auto-scrubber, `ESDP1` sealing.
  - `verification-engine.js`: L1 Manifest / L2 Reproducible Build / L3 Full Usability & RTO verifier with Strict SoD + `ESVR1` sealing.
  - `release-engine.js`: Contractual trigger filing, auto Legal Hold, statutory dispute window, depositor objection, independent arbitration, Shamir quorum release, `ESRL1` sealing, burn-after-N continuity package downloads.
  - `waiver-engine.js`: Dual-Control SoD waivers (`ESWA1`) + CI/CD & Procurement Continuity Readiness Gate.
  - `radar-engine.js`: 24h-cooldown cadence & dispute-window radar sweep + `ESPS1` posture certificates.
  - `exporters.js`, `webhook-engine.js`, `sse-hub.js`, `store.js`, `seed.js`, `server.js`.
- **Frontend (`public/`):** 7-View Command Studio (`index.html`, `app.js`, `styles.css`), Zero-Leakage PIN-Gated Beneficiary Portal (`portal.html`, `portal.js`), 1-Line Shadow-DOM Trust Badge Widget (`widget.js`) — strict CSP (`script-src 'self'; style-src 'self'`, zero inline scripts/handlers/styles/`innerHTML`).
- **SDK (`sdk/index.js`) & CLI (`bin/escrowforge.js`):** Official `EscrowForgeClient`, offline Ed25519 verifiers, `requireEscrowReadiness` (`HTTP 451`) & `escrowForgeWebhookMiddleware` Express middlewares, and async CI/CD CLI.

---

## Quick Start

```bash
# 1. Start the server (default http://127.0.0.1:4060 with seeded enterprise demo data)
node products/60-escrowforge/src/server.js

# 2. Run the full 36-test automated verification suite
node --test products/60-escrowforge/tests/escrowforge.test.js
```

### CI/CD CLI Usage

```bash
# Static lint an escrow agreement specification (exit 0 pass / exit 2 fail)
node products/60-escrowforge/bin/escrowforge.js lint-agreement agreement.json

# Enforce escrow deposit freshness & verification level in CI/CD (exit 0 / exit 2)
node products/60-escrowforge/bin/escrowforge.js escrow-gate \
  --server http://127.0.0.1:4060 \
  --api-key es_adm_... \
  --agreement agr-finledger-banking-master

# Verify an Ed25519 ESDP1 / ESVR1 / ESRL1 / ESPS1 certificate offline
node products/60-escrowforge/bin/escrowforge.js verify-cert cert.json \
  --jwks http://127.0.0.1:4060/.well-known/jwks.json
```

### Trust Center 1-Line Embeddable Badge

```html
<script src="https://escrow.yourdomain.com/widget/finledger-banking-master.js" async></script>
```
