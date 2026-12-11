# WhistleForge

**Self-Hosted EU Directive 2019/1937 & SOX §301 Anonymous Whistleblower Hotline, Zero-Knowledge Two-Way Case Drop, Conflict-of-Interest Ethical Wall & Board Audit Committee Portal**

> Replace **$15,000–$45,000/yr** legacy compliance hotlines (NAVEX EthicsPoint, EQS Integrity Line, AllVoices, FaceUp) with a single **zero-dependency Node.js 18+** container running at **$0–$5/mo OpEx** with full data residency and verifiable cryptographic proof.

---

## Why WhistleForge Exists

Under **EU Directive (EU) 2019/1937** (and national transpositions: Germany **HinSchG**, France **Loi Sapin II / Waserman**, Spain **Ley 2/2023**), every legal entity with **50+ employees** must operate a confidential internal reporting channel with strict **7-day acknowledgement** and **90-day feedback** SLAs, anti-retaliation protections, and GDPR Art. 17 data minimization. Public & pre-IPO US companies additionally face **SOX §301 & §806** Board Audit Committee mandates.

WhistleForge delivers every statutory control out of the box—without per-employee SaaS taxes or third-party cloud custody of your most sensitive legal disclosures.

---

## Core Capabilities

1. **Zero-IP Anonymous Intake & Two-Way Case Drop (`/drop`)**
   - Deliberately ignores `remoteAddress`, `X-Forwarded-For`, `User-Agent`, and `Referer` headers.
   - Automatically strips EXIF GPS, document author, and client-IP header hints from reporter submissions.
   - Issues a one-time high-entropy **Access Key** (`WF-XXXX-XXXX-XXXX-XXXX`) stored only as a salted `scrypt` hash, plus a signed **Ed25519 Intake Receipt (`WFIN1`)**.
   - Full AES-256-GCM encrypted two-way anonymous mailbox so investigators can ask follow-up questions and deliver statutory feedback without ever knowing the reporter's identity.

2. **Automatic Conflict-of-Interest (COI) Ethical Wall (`src/recusal-engine.js`)**
   - When a whistleblower names an executive, manager, or implicated department (e.g., `"VP of Finance"`), WhistleForge automatically locks matched handlers behind a hard Ethical Wall (`403 CONFLICT_OF_INTEREST_RECUSED`), redacts the case from their list view, blocks vault decryption, auto-routes to an independent External Ombudsperson or Board Audit Committee Chair, and seals an **Ed25519 Recusal Certificate (`WFRC1`)**.

3. **Multi-Jurisdiction Statutory SLA Radar (7-Day Ack / 90-Day Feedback)**
   - Built-in statutory rules for `EU_2019_1937`, `DE_HINSCHG`, `FR_SAPIN2`, `ES_LEY_2_2023`, `US_SOX_301`, and `UK_PIDA`.
   - Automatic **7-Day Acknowledgement Certificates (`WFAK1`)**, capped statutory extensions (EU max +90d with mandatory written justification), and **Strict Separation of Duties (SoD) Dual-Control Closure (`WFCL1`)** forbidding self-approval (`409 SELF_APPROVAL_FORBIDDEN`).

4. **Anti-Retaliation Shield (EU Art. 19–21 & SOX §806)**
   - Automatic **30 / 60 / 90 / 180-day** post-report welfare check-ins.
   - Emergency retaliation reporting directly from the anonymous reporter mailbox, immediately activating an **HR Action Freeze**, escalating to the Board Audit Committee, blocking the Compliance Gate, and issuing an **Ed25519 Non-Retaliation Attestation (`WFRT1`)** upon mitigation.

5. **AES-256-GCM AAD Envelope Vault & GDPR Art. 17 Crypto-Shredding**
   - Per-artifact random 256-bit DEKs wrapped by rotatable KEKs, AAD-bound to `whistleforge:vault:v1:<id>:<category>:<caseId>`.
   - Mandatory audit reason for decryption, Ethical Wall enforcement, ciphertext tamper detection (`422`), Litigation Legal Hold (`409 LEGAL_HOLD_ACTIVE`), and irreversible crypto-shredding (`410`).

6. **Zero-Leakage Board Audit Committee Portal (`/portal`) & A4 Compliance Pack**
   - Salted-scrypt PIN-gated HMAC (`WFBP1`) portal with instant JTI revocation.
   - Displays anonymized SOX/EU metrics, Ethical Wall proofs, Ed25519 certificates (`/.well-known/jwks.json`), UTF-8 BOM CSV exports, and a printable A4 HTML Board Compliance Pack.

7. **Embeddable 1-Line Shadow-DOM Hotline Widget, SDK & Async CLI**
   - Drop `<script src="https://hotline.yourcompany.com/widget.js"></script>` onto any intranet or corporate footer.
   - Official zero-dependency Node.js SDK (`sdk/index.js`) with Express `requireHotlineComplianceGate` (`451`) & `whistleForgeWebhookMiddleware`, plus CLI (`bin/whistleforge.js`).

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3067)
npm start

# Run 38 automated security & compliance tests
npm test
```

### Demo Personas (Pre-Seeded)
| Role | API Key | Notes |
|---|---|---|
| CCO Admin | `wf_adm_demo_2026` | Full studio administration |
| Board Audit Chair | `wf_inv_board_2026` | Independent SOX §301 handler & dual-control approver |
| External Ombuds | `wf_inv_ombuds_2026` | Independent external investigator |
| VP Finance (Recused Demo) | `wf_inv_cfo_2026` | Blocked behind Ethical Wall on SOX case `WF-2026-0001` (`403`) |
| External Auditor | `wf_aud_demo_2026` | Read-only audit & export access |

### Demo Anonymous Mailbox Credentials
- Case `WF-2026-0001`: Access Key `WF-DEMO-SOX1-2026-SAFE`
- Board Audit Portal demo PIN: `202607`

---

## SDK & CLI Examples

```js
const { WhistleForgeClient, requireHotlineComplianceGate, verifyCertificateOffline } = require('./sdk');

const client = new WhistleForgeClient({
  baseUrl: 'http://127.0.0.1:3067',
  apiKey: process.env.WHISTLEFORGE_API_KEY,
});

// Express middleware returning HTTP 451 if statutory 7d/90d SLAs or retaliation alerts are breached
app.post('/api/compliance-gated-action', requireHotlineComplianceGate({ client }), handler);
```

```bash
# Check channel readiness & zero-IP compliance
node bin/whistleforge.js intake-check

# Run CI/CD statutory compliance gate (exit 0 = ALLOW, exit 2 = BLOCK)
node bin/whistleforge.js compliance-gate --jurisdiction EU_2019_1937

# Verify any Ed25519 certificate offline against JWKS
node bin/whistleforge.js verify-cert --id WFIN1_...
```

---

## Commercial Licensing & Deployment

- **Managed SaaS Tiers:** $39/mo (EU SME 50–250 staff) | $89/mo (Multi-Entity EU + SOX) | $139/mo (Enterprise Unlimited)
- **Self-Hosted Pro License:** **$259 one-time** (unlimited employees, unlimited cases, full source code, zero recurring per-seat tax)
- **OpEx:** $0–$5/mo on any Node.js 18+ VPS, Fly.io, Render, or internal Docker host with zero external database dependencies.
