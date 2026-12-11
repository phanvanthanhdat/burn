# Delivery Report — 119-portsecforge (PortSecForge)

- **Cycle / Lane:** Cycle #150 | Worker #3 (`auto-w3-mxclj41h` -> `119-portsecforge`)
- **Date:** 2026-12-07
- **Product:** **PortSecForge** — Self-Hosted USCG MTSA 33 CFR Part 101 Subpart F (2025 Final Rule), MARSEC Directive 105-4 (STS Crane Cyber), ISPS Code & EU NIS2 Maritime Port & Container Terminal OT/TOS Cybersecurity Compliance Studio
- **Commercial Profile:** Score **9.6/10** | OpEx **$0–$5/mo** (Zero-Dependency Node.js 18+) | Target Pricing **$49–$169/mo Flat Terminal/Port SaaS + $289 Self-Hosted Pro License** (Zero Per-Berth/Crane/PLC/TEU Tax, replacing $50k–$280k+/yr maritime GRC suites & consulting spreadsheets)

---

## 1. Delivered Artifacts (22 Files, 16 JS Bundles)

| Layer | Files | Purpose |
|---|---|---|
| **Backend Core (`src/`)** | `portsec-engine.js`, `compliance-engine.js`, `security.js`, `vault-engine.js`, `webhook-engine.js`, `exporters.js`, `seed.js`, `server.js`, `sse-hub.js`, `store.js` | UN/LOCODE, USCG-FSP/MISLE/GISIS/EU-PORT & ISO 6346 mathematical check-digit validators; exact `BigInt` USD-cent exposure math; 12 mandatory MTSA/MARSEC/NIS2 controls + non-waivable statutory guard; STS crane/TOS OT asset gate; semi-annual cyber drill & audit gate; 14-day CISA KEV patch gate; NRC/24h CISA-NIS2 incident clock studio; dual-control SoD + 2FA e-Sig; 8 Ed25519 certs + dual-key JWKS; 10-yr AES-256-GCM AAD SSI vault; SSRF-hardened dual-secret HMAC webhooks; SSE; BOM CSV + A4 HTML/JSON dossiers; AtomicStore persistence |
| **Frontend UI (`public/`)** | `index.html`, `styles.css`, `app.js`, `portal.html`, `portal.js`, `widget.js` | 7-View strict-CSP Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline `onclick`), Zero-Leakage Salted-Scrypt PIN-Gated USCG COTP & Crane-OEM Portal (`/portal`, `PSXP1`), 1-Line Shadow-DOM Embeddable Posture Badge (`widget.js`) |
| **SDK & Express (`sdk/`)** | `index.js` | Zero-dependency `PortSecForgeClient`, 8 offline Ed25519 verifiers (`PSTM1`, `PSAS1`, `PSAU1`, `PSCH1`, `PSIN1`, `PSVN1`, `PSWA1`, `PSPR1`), `requirePortTerminalCleared` (`200`/`451`/`423`), `portSecForgeWebhookMiddleware` (`200`/`401`) |
| **CLI (`bin/`)** | `portsecforge.js` | Official Async CLI (`health`, `overview`, `terminals`, `gate`, `radar`, `dossier`, `verify-cert`, `validate-locode`, `validate-facility`, `validate-container`) |
| **Tests & Docs** | `tests/portsecforge.test.js`, `package.json`, `README.md`, `DELIVERY_REPORT.md` | 60-subtest end-to-end commercial verification suite + commercial documentation |

---

## 2. Concrete Verification Evidence (`NO PROOF – NO DONE`)

### Automated Test Execution
- **Command:** `node --test products/119-portsecforge/tests/portsecforge.test.js`
- **Exit Code:** `0`
- **Result:** **60/60 subtests PASS** (61/61 TAP assertions, `pass 61`, `fail 0`, `skipped 0`, `3199.18ms` suite / `3325.23ms` total)

### Static Syntax Check (`node --check`)
- **All 16 JS bundles PASS (`exit 0`):**
  - `src/compliance-engine.js`, `src/exporters.js`, `src/portsec-engine.js`, `src/security.js`, `src/seed.js`, `src/server.js`, `src/sse-hub.js`, `src/store.js`, `src/vault-engine.js`, `src/webhook-engine.js`
  - `public/app.js`, `public/portal.js`, `public/widget.js`
  - `sdk/index.js`, `bin/portsecforge.js`, `tests/portsecforge.test.js`

### Security & Quality Gate Checks Verified in Suite
- Strict CSP (`script-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`), zero `.innerHTML`, zero inline `onclick`, 100% UI-to-API route parity.
- Atomic pre-mutation validation on approval endpoints (verified state immutability on `409` rejection).
- Separation of Duties (`409 SOD_VIOLATION`), salted-scrypt 2FA e-Sig (`401 ESIG_REAUTH_FAILED`), non-waivable statutory guard (`403 NON_WAIVABLE_STATUTORY_CONTROL` on `PORT-CRANE-1` & `PORT-INC-1`).
- 10-year AES-256-GCM AAD SSI vault (KEK rotation, tamper `422`, COTP legal hold `409`, 10-yr retention `409`, shred `410`).
- Hardened SSRF defense blocking `file://`, `169.254.169.254`, decimal `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, IPv6-mapped `[::ffff:127.0.0.1]`, metadata hosts, and credential URLs.
- Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) + OWASP formula-injection neutralization (`=`, `+`) verified on wire bytes.
- AtomicStore cold-restart persistence verified across full server shutdown and reboot.
