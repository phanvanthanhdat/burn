# MiCAForge — Self-Hosted EU MiCA (2023/1114) & TFR Travel Rule (2023/1113) Command Studio

> **Zero-Dependency Node.js 18+ Commercial Software** · **OpEx: $0–$5/mo**  
> **Commercial Model:** **$49–$169/mo** Flat Team SaaS · **$289 Self-Hosted Pro License** (Zero Per-CASP, Per-Transfer, or Seat Tax)  
> **Replaces:** Notabene, Elliptic, Fireblocks Compliance & TRM Labs (**$30,000–$120,000+/yr**)

---

## 1. Executive Positioning

Under **Regulation (EU) 2023/1114 (MiCA)** and **Regulation (EU) 2023/1113 (EU Transfer of Funds Regulation / TFR)**, European Crypto-Asset Service Providers (CASPs), E-Money Token (EMT) issuers, and Asset-Referenced Token (ART) issuers face strict statutory rules enforced by ESMA, EBA, and national NCAs (BaFin, AMF/ACPR, DNB, CSSF, FMA):

- **Art. 67 & Annex IV Prudential Own-Funds:** Exact `BigInt` EUR-cent calculation of Class 1 (€50k), Class 2 (€125k), and Class 3 (€150k) floors vs. 25% of preceding-year fixed overheads, plus Art. 111 administrative fine exposure (`max(€5M, 5% turnover)` and `max(€15M, 12.5% turnover)`).
- **Title III / IV EMT & ART 1:1 Reserve Segregation:** Mandatory 100% eligible backing, 30% standard / 60% significant EU credit-institution cash liquidity floor (Art. 36/54), single-bank concentration caps (50% standard / 35% significant), Art. 40/50 interest-granting prohibition, Art. 43/56 significance triggers, and Art. 23 non-EUR ART daily caps (`1M tx/day` or `€200M/day`).
- **Art. 6, 19, 51 & Annex I–III Whitepapers:** Mandatory section validation across `OTHER_CRYPTO`, `ART`, and `EMT`, ISO 24165 9-char Digital Token Identifier (DTI) check-char validation, ISO 17442 Mod-97-10 LEI validation, Art. 13 14-day retail withdrawal rights, sustainability energy disclosures, and ESMA iXBRL/JSON export packaging.
- **EU TFR (2023/1113) Travel Rule & IVMS-101 Ledger:** Zero *de minimis* threshold for CASP-to-CASP transfers, mandatory `>€1,000` self-hosted wallet ownership proof (`AOPP_SIGNED_MESSAGE`, `EIP191_SIGNED_CHALLENGE`, `SATOSHI_TEST_VERIFIED`), non-overridable EU sanctions blocking, and IVMS-101 JSON payload export.

**MiCAForge** ships as a single self-hosted Node.js 18+ studio with zero external npm dependencies, offline-verifiable Ed25519 certificates, Express supervisory gate middleware, a 5-year AES-256-GCM statutory vault, and a zero-leakage external NCA / Reserve-Auditor / Counterparty portal.

---

## 2. EU MiCA 2023/1114 & EU TFR 2023/1113 Feature Matrix

| Pillar | Statutory Reference | MiCAForge Capability | Enforcement / Certificate |
| :--- | :--- | :--- | :--- |
| **CASP Authorization & Own-Funds** | MiCA Art. 3(1)(16), Art. 67, Art. 70, Annex IV, Art. 111 | 10 CASP services, Class 1/2/3 floors, 25% fixed overheads (`BigInt` cents), ISO 17442 Mod-97-10 LEI, Art. 70 segregation check | Blocks certification (`409`) on shortfall/unsegregated assets; issues Ed25519 `MCAC1` |
| **EMT / ART Reserve Engine** | MiCA Art. 23, 36, 40, 43, 50, 54, 56 | 1:1 backing ratio, 30%/60% EU bank cash floor, 50%/35% single-bank cap, interest ban, Art. 23 non-EUR daily cap, Art. 43/56 significance | Dual-Control Segregation of Duties (`409` on self-attest); issues `MCAR1` |
| **Crypto-Asset Whitepapers** | MiCA Art. 6, 13, 19, 51 & Annex I/II/III | Section completeness (`OTHER_CRYPTO`/10, `ART`/8, `EMT`/7), ISO 24165 DTI, sustainability kWh, ESMA iXBRL JSON package | Dual-Control approval (`409` on self-approve or gaps); issues `MCAW1` |
| **TFR Travel Rule & IVMS-101** | EU TFR 2023/1113 Art. 14, 16, 23 | Zero *de minimis* CASP-to-CASP, `>€1,000` self-hosted ownership proof, non-overridable sanctions block, IVMS-101 export | Auto-issues `MCAT1` on `RELEASE`; holds `HOLD_SELF_HOSTED_PROOF` / `HOLD_MISSING_IVMS101` |
| **Statutory Waivers & Governance** | MiCA Title VI & VII Supervisory Powers | 5 non-waivable statutory prohibitions (`409`), Dual-Control bounded waivers (1–90d TTL), Global Supervisory Freeze (`423`), 24h Posture Radar (`429`) | Issues `MCAV1` (waiver) & `MCAP1` (posture radar) |
| **5-Year Statutory Vault** | MiCA Art. 68(9) & EU TFR Art. 26 | Per-CASP AES-256-GCM AAD envelope encryption, rotatable KEK, tamper detection (`422`), NCA legal hold (`409`), crypto-shredding (`410`) | 5-year retention lock (`409`) + SHA-256 digest verification |
| **External Zero-Leakage Portal** | NCA / Reserve Auditor / Counterparty Access | Salted-scrypt PIN login, `MCAX1` HMAC-SHA256 bearer tokens, strict single-CASP isolation (`403`), instant JTI/invite revocation (`401`) | Roles: `NCA_SUPERVISOR`, `RESERVE_AUDITOR`, `COUNTERPARTY_CASP` |

---

## 3. Quickstart

### Start Server & Run Tests
```bash
# Launch Studio UI, API, External Portal, Prometheus Metrics & JWKS (default 127.0.0.1:3098)
npm start

# Run full automated compliance & security test suite
npm test
```

Key endpoints:
- **Command Studio UI:** `http://127.0.0.1:3098/`
- **Zero-Leakage External Portal:** `http://127.0.0.1:3098/portal`
- **Public Posture Snapshot:** `http://127.0.0.1:3098/api/public/posture`
- **Ed25519 JWKS Public Keys:** `http://127.0.0.1:3098/.well-known/micaforge-keys.json`
- **Prometheus Metrics:** `http://127.0.0.1:3098/metrics`
- **Live SSE Feed:** `http://127.0.0.1:3098/api/events`

### Official CLI (`bin/micaforge.js`)
```bash
# Check server health
node bin/micaforge.js status --url http://127.0.0.1:3098

# Validate ISO 17442 LEI (Mod-97-10) and ISO 24165 DTI (9-char check character)
node bin/micaforge.js validate-lei 529900RHINECASP00191
node bin/micaforge.js validate-dti 4H95J0R2N

# Evaluate Art. 67 / Annex IV CASP prudential own-funds (exit 0 compliant, 2 shortfall)
node bin/micaforge.js eval-prudential \
  --services TRADING_PLATFORM,CUSTODY_ADMINISTRATION \
  --overheads-cents 480000000 \
  --own-funds-cents 165000000 \
  --turnover-cents 2400000000

# Evaluate EU TFR (2023/1113) Travel Rule transfer (exit 0 RELEASE, 2 HOLD/BLOCK)
node bin/micaforge.js eval-tfr \
  --amount-cents 250000 \
  --counterparty-type SELF_HOSTED \
  --originator-name "Hansa Industrial GmbH" \
  --originator-dlt 0x71C7656EC7ab88b098defB751B7401B5f6d8976F \
  --originator-lei 529900RHINECASP00191 \
  --beneficiary-name "Self Custody Wallet" \
  --beneficiary-dlt 0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF \
  --proof-method AOPP_SIGNED_MESSAGE \
  --proof-verified true

# CI/CD Supervisory MiCA Gate check (exit 0 PASS, 2 FAIL/FROZEN)
node bin/micaforge.js mica-gate --casp casp_de_rhine --url http://127.0.0.1:3098 --api-key mica_adm_demo_001

# Offline Ed25519 certificate verification against saved JWKS
node bin/micaforge.js verify-cert --cert "<MCAC1_TOKEN>" --jwks ./jwks.json --prefix MCAC1
```

---

## 4. Demo RBAC API Keys

Pass via `X-API-Key: <key>` (or `Authorization: Bearer <key>`):

| API Key | Role | Member State Scope | Capabilities |
| :--- | :--- | :---: | :--- |
| `mica_adm_demo_001` | `ADMIN` | `ALL` | Full wildcard access across all CASPs, governance, vault, webhooks & key rotation |
| `mica_mlro_demo_001` | `MLRO` | `ALL` | Certify CASPs, attest reserves, approve whitepapers/waivers, freeze, vault shred/rotate, portal & webhooks |
| `mica_off_demo_001` | `MICA_OFFICER` | `ALL` | CASP/Reserve/Whitepaper/TFR operations, certifications, radar, vault decrypt & portal invites |
| `mica_trs_demo_001` | `TREASURY_OFFICER` | `ALL` | Manage reserves, transfers, waivers & vault uploads (cannot self-attest `MCAR1`) |
| `mica_de_demo_001` | `DE_BAFIN_LIAISON` | `DE` | Strictly Member-State-isolated to German (`DE`) CASPs, reserves, whitepapers, transfers & vault (`403` on `FR`) |
| `mica_aud_demo_001` | `AUDITOR` | `ALL` | Read-only oversight across ledgers, exports, vault metadata & SHA-256 audit chain verification |

---

## 5. Ed25519 Offline Certificate Verification

MiCAForge signs all compliance attestations with rotatable **Ed25519** keys published at `GET /.well-known/micaforge-keys.json` (key rotation via `POST /api/security/rotate-keys` keeps prior keys in `VERIFY_ONLY` status).

| Prefix | Domain Attestation | Trigger |
| :---: | :--- | :--- |
| `MCAC1` | CASP Authorization & Art. 67 Own-Funds Compliance | `POST /api/casps/:id/certify` |
| `MCAR1` | EMT / ART 1:1 Reserve Segregation & Liquidity Attestation (Dual-Control) | `POST /api/reserves/:id/attest` |
| `MCAW1` | ESMA MiCA Crypto-Asset Whitepaper Approval (Dual-Control) | `POST /api/whitepapers/:id/approve` |
| `MCAT1` | EU TFR (2023/1113) IVMS-101 Travel Rule Release Certificate | `POST /api/transfers` / `POST /api/transfers/:id/verify-proof` |
| `MCAV1` | Bounded Remediation Waiver Approval (Dual-Control) | `POST /api/waivers/:id/approve` |
| `MCAP1` | Portfolio Supervisory Posture Radar Snapshot (24h Cooldown) | `POST /api/radar/run` |

```js
const {
  MiCAForgeClient,
  verifyCaspCertificate,
  verifyReserveCertificate,
  verifyWhitepaperCertificate,
  verifyTransferCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
} = require('./sdk');

const client = new MiCAForgeClient({ baseUrl: 'http://127.0.0.1:3098', apiKey: 'mica_adm_demo_001' });
const jwks = await client.getJwks();
const { casps } = await client.listCasps();

const check = verifyCaspCertificate(casps[0].certificate, jwks);
// => { valid: true, prefix: 'MCAC1', kid: 'mica-ed25519-...', payload: { ... } }
```

---

## 6. Express Gate & Dual-Secret Webhook Middlewares

Protect order-matching engines, mint/burn endpoints, and withdrawal pipelines directly in Express/Connect:

```js
const { requireMicaCompliant, micaForgeWebhookMiddleware } = require('./sdk');

// Blocks non-compliant CASPs with HTTP 451 (MICA_GATE_BLOCKED) and supervisory freezes with HTTP 423 (MICA_SUPERVISORY_FREEZE)
app.post(
  '/v1/casps/:caspId/withdrawals',
  requireMicaCompliant({
    baseUrl: 'http://127.0.0.1:3098',
    apiKey: process.env.MICAFORGE_API_KEY,
    resolveCaspId: (req) => req.params.caspId,
  }),
  (req, res) => {
    res.json({ ok: true, gate: req.micaGate });
  }
);

// Verifies X-MiCAForge-Signature (t=...,v1=...,v1_prev=...) using crypto.timingSafeEqual with dual-secret grace rotation
app.post(
  '/webhooks/micaforge',
  micaForgeWebhookMiddleware({
    secrets: [process.env.WH_SECRET_CURRENT, process.env.WH_SECRET_PREVIOUS],
    toleranceSec: 300,
  }),
  (req, res) => res.json({ received: true, verifiedAt: req.micaWebhook.timestamp })
);
```

---

## 7. Zero-Leakage External Portal (`MCAX1`)

Issue scoped, PIN-protected external access without exposing other CASPs or internal admin controls:
1. Admin/MLRO creates an invite (`POST /api/portal/invites`) for `NCA_SUPERVISOR`, `RESERVE_AUDITOR`, or `COUNTERPARTY_CASP`. PINs are stored exclusively as **salted `crypto.scryptSync` hashes**.
2. External partner authenticates (`POST /api/portal/login` or `/portal` UI) to receive a signed 8-hour `MCAX1` HMAC-SHA256 bearer token.
3. `GET /api/portal/workspace` strictly locks visibility to the invited `caspId` (cross-CASP requests return `403`).
4. Instant revocation (`POST /api/portal/revoke`) invalidates the token JTI or invite immediately (`401`).

---

## 8. 5-Year Statutory AES-256-GCM Vault

Built for **MiCA Art. 68(9)** and **EU TFR Art. 26** mandatory 5-year recordkeeping:
- **Envelope Encryption:** Each CASP receives an isolated 256-bit DEK wrapped by a versioned KEK (`AES-256-GCM` with authenticated AAD `mica-dek:<caspId>:v<ver>`).
- **Document Integrity:** Payloads are encrypted with `AES-256-GCM` (`AAD = mica-doc:<id>:<caspId>:<docType>`) plus a SHA-256 digest; any ciphertext or tag mutation triggers `422 VAULT_TAMPER_DETECTED`.
- **Zero-Downtime KEK Rotation:** `POST /api/vault/rotate-kek` re-wraps all CASP DEKs under a new KEK version without decrypting documents.
- **Retention & Legal Hold:** Documents remain locked for 5 years (`409 VAULT_RETENTION_LOCKED`), support NCA/ESMA legal holds (`409 VAULT_LEGAL_HOLD_ACTIVE`), and support irreversible cryptographic shredding (`410 VAULT_DOCUMENT_SHREDDED`).

---

## 9. Security Architecture

- **Zero External Dependencies:** Pure Node.js 18+ stdlib (`node:crypto`, `node:http`, `node:https`, `node:fs`, `node:net`) — zero supply-chain attack surface.
- **HTTP Hardening & Strict CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **Prototype Pollution Defense:** Deep recursive rejection of `__proto__`, `constructor`, and `prototype` keys (`400 PROTOTYPE_POLLUTION_BLOCKED`).
- **SSRF Protection:** Outbound webhooks block non-HTTP(S) schemes, embedded credentials, obfuscated decimal/hex/octal IPs, loopback, link-local/cloud metadata (`169.254.169.254`, `metadata.google.internal`), and private IPv4/IPv6 ranges.
- **Safe Exports & Audit Integrity:** UTF-8 BOM formula-injection-safe CSVs (`=`, `+`, `-`, `@` prefixed), XSS-escaped A4 HTML NCA Supervisory Dossiers, atomic JSON persistence, and a tamper-evident SHA-256 hash-chained audit ledger (`GET /api/audit/verify`).
