# KeyForge — Self-Hosted Non-Human Identity (NHI), Secret Lifecycle Radar & Zero-Leakage Partner Credential Rotation Portal

> **Zero-Dependency Node.js 18+ Commercial B2B Security & Compliance Product**  
> **Target Compliance:** SOC 2 CC6.1 · PCI-DSS 4.0 (Req 3.6 & 8.3) · ISO/IEC 27001 A.8.5 · NIST SP 800-57  
> **Commercial Positioning:** Replaces Oasis Security ($30k–$80k/yr), Astrix Security & GitGuardian NHI Governance  
> **Monetization:** $49–$159/mo Flat Team SaaS · $279 Self-Hosted Pro License · ~$0–$5/mo OpEx

---

## Why KeyForge?

Non-Human Identities (API keys, service accounts, OAuth client secrets, CI/CD PATs, webhook signing secrets, and partner tokens) outnumber human employees **20:1 to 50:1** and are the #1 root cause of modern SaaS breaches. KeyForge delivers enterprise NHI lifecycle governance in a single zero-dependency container without storing raw customer secrets.

## Key Capabilities

1. **Zero-Knowledge Secret Fingerprinting & Shannon Entropy Engine (`src/scanner-engine.js`)**
   - Ingests candidate secrets strictly in memory, computing workspace-salted HMAC-SHA256 fingerprints (`zkfp_...`), redacted prefix hints, and exact Shannon entropy (bits/char + total effective bits). **Raw secrets are never written to memory state or disk.**
   - 14+ zero-ReDoS provider leak detectors (AWS `AKIA`/`ASIA`, Stripe `sk_live_`/`rk_live_`, GitHub/GitLab PATs, Slack OAuth, OpenAI/Anthropic, Google Cloud, SendGrid, PEM private keys, JWTs, embedded database URIs, generic secret assignments) with cross-registry duplicate detection.
2. **NHI Inventory, HR Offboarding Cascade & Blast-Radius Risk Engine (`src/nhi-engine.js`)**
   - Deterministic 0–100 Risk Score and Blast-Radius Dependency Graph mapping every NHI to dependent services and co-located credentials.
   - Instant HR Offboarding Cascade (`POST /api/owners/:id/offboard`) flags all NHIs owned by departed staff as `ORPHANED_OWNER`, supports automatic quarantine, and opens critical security findings.
   - **Per-NHI Emergency Kill-Switch** (`POST /api/identities/:id/revoke`) neutralizes compromised keys, aborts in-flight rotations, and mints an Ed25519 **`KFRE1`** Revocation Certificate.
   - **Global Panic Kill-Switch** (`POST /api/kill-switch`) locks down workspace rotations (`423 GLOBAL_KILL_SWITCH_ACTIVE`) and blocks CI/CD deployment gates.
3. **Dual-Stage Grace-Window Rotation & Dual-Control SoD Waivers (`src/rotation-engine.js`)**
   - Zero-downtime rotation state machine (`dual_active` → `pending_cutover` → `completed` / `aborted`) enforcing entropy floors (`422 WEAK_SECRET_ENTROPY`), anti-reuse across active & historical fingerprints (`409 SECRET_REUSE_FORBIDDEN`), and mandatory dependent-service cutover verification (`409 CUTOVER_VERIFICATION_REQUIRED`) before minting Ed25519 **`KFRO1`** Rotation Certificates.
   - Strict Segregation of Duties on exception waivers (`409 SELF_APPROVAL_FORBIDDEN`): requester cannot self-approve; second security approver mints policy-SHA-bound Ed25519 **`KFEX1`** Waiver Certificates.
4. **CI/CD NHI Compliance Gate & Posture Attestation (`src/gate-engine.js`)**
   - Evaluates service, environment, or team scopes against SOC 2 CC6.1 / PCI-DSS 4.0 / ISO 27001 A.8.5 / NIST 800-57 rules (`409 NHI_GATE_BLOCKED` when enforced).
   - Issues Ed25519 **`KFPS1`** Workspace Posture Certificates with zero-downtime dual-key JWKS rotation (`/.well-known/keyforge-keys.json`).
5. **Lifecycle Radar Sweep (`src/radar-engine.js`)**
   - Idempotent 24h-cooldown sweep detecting overdue rotations, 7d/14d expiry tiers, orphaned owners, dormant tokens, cross-NHI secret reuse, weak entropy, expired rotation grace windows, and expired waivers.
6. **AES-256-GCM AAD-Bound Evidence Vault (`src/vault-engine.js`)**
   - Versioned encrypted storage for rotation runbooks and key-ceremony proofs bound to workspace/doc/version/classification AAD, with zero-downtime Vault KEK rotation (`POST /api/vault/rotate-key`).
7. **Zero-Leakage Salted-Scrypt PIN-Gated Partner Credential Rotation Portal (`public/portal.html`)**
   - External integration partners authenticate via `KFPP1` HMAC tokens with instant JTI revocation (`401 TOKEN_REVOKED`), view only their scoped credentials (zero internal notes, zero fingerprints, zero cross-org visibility), submit zero-knowledge replacement secrets into dual-stage grace windows, and download printable partner compliance statements.
8. **1-Line Shadow-DOM NHI Posture Badge Widget (`public/widget.js`)**
   - Drop-in `<script src="https://your-keyforge/widget/<slug>.js" async></script>` displaying live posture score and zero-orphaned status in an isolated Shadow DOM.
9. **SSRF-Guarded Dual-Secret Webhooks, RBAC, Exporters & Tamper-Evident Audit Chain**
   - Scoped RBAC API keys (`kf_adm_`, `kf_sec_`, `kf_plt_`, `kf_dev_`, `kf_aud_`, `kf_obs_`) with team/environment pinning and observer masking.
   - SSRF guard blocking cloud metadata, RFC 1918 private networks, decimal/hex/octal obfuscated hosts, and IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`).
   - Dual-secret HMAC-SHA256 webhooks (JSON/Slack/Discord) with 24h rotation grace & 1-click replay.
   - Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, XSS-safe printable A4 HTML Governance Pack, Prometheus `/metrics`, Forensic Bundle JSON, Live SSE stream, and SHA-256 hash-chained audit ledger.

---

## Quick Start

```bash
# Start KeyForge server (Node.js 18+, zero dependencies)
node products/52-keyforge/src/server.js

# Run full 34-test automated verification suite
node --test products/52-keyforge/tests/keyforge.test.js
```

### Official Async CLI (`bin/keyforge.js`)

```bash
# Workspace NHI posture & audit chain check
node products/52-keyforge/bin/keyforge.js status --url http://127.0.0.1:4052 --api-key kf_adm_...

# CI/CD deployment gate (exit 0 on PASS, exit 2 on BLOCK)
node products/52-keyforge/bin/keyforge.js nhi-gate --service billing-worker --env production --url http://127.0.0.1:4052 --api-key kf_adm_...

# Zero-knowledge secret & entropy scan
node products/52-keyforge/bin/keyforge.js scan --file .env.sample --url http://127.0.0.1:4052 --api-key kf_adm_...

# Offline Ed25519 certificate verification (KFRO1 / KFRE1 / KFEX1 / KFPS1)
node products/52-keyforge/bin/keyforge.js verify-cert --file cert.json --jwks jwks.json
```

### Official Zero-Dependency SDK & Express Middlewares (`sdk/index.js`)

```js
const {
  KeyForgeClient,
  verifyCertificateOffline,
  requireNhiHygieneGate,
  keyForgeWebhookMiddleware,
} = require('./sdk');

const client = new KeyForgeClient({
  baseUrl: 'http://127.0.0.1:4052',
  apiKey: process.env.KEYFORGE_API_KEY,
});

// Express deployment / API gate returning 451 when NHI policy is violated
app.post('/deploy', requireNhiHygieneGate(client, { service: 'billing-worker', environment: 'production' }), handler);

// Timing-safe dual-secret HMAC-SHA256 webhook receiver middleware
app.post('/hooks/keyforge', keyForgeWebhookMiddleware([process.env.KF_WH_SECRET, process.env.KF_WH_PREV_SECRET]), handler);
```
