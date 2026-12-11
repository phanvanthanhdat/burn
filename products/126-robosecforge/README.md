# RoboSecForge v1.2.0

**Self-Hosted EU Machinery Regulation (EU 2023/1230 — Mandatory Jan 20, 2027), ISO 10218-1/2:2025 & ISO/TS 15066 Industrial Robotics, Cobot & Warehouse AMR Safety-PLC Cybersecurity Compliance Studio**

Zero-dependency Node.js 18+ single-container platform purpose-built for **Industrial Robotics & Cobot OEMs**, **Warehouse AMR/AGV Fleet Vendors**, **Automated Manufacturing Cell Integrators**, and **Factory EHS/OT Security Teams** replacing `$40k–$220k+/yr` legacy machinery safety & OT GRC suites.

---

## Key Capabilities (v1.2.0 Enterprise Security-Hardened)

- **EU Machinery Regulation (EU 2023/1230) & ISO 10218-1/2:2025 Gate Engine:**
  - Authoritative validators for **Robot Cell / AMR Fleet IDs** (`CELL-DE-KUK-1042`, `AMR-US-MIR-3020`), **EU NANDO Notified Bodies / OSHA NRTLs** (`NB-0123`, `NRTL-UL-104`), and **Safety-PLC Hardware IDs** (`SPLC-SIEMENS-PLE-1518`).
  - **12 Mandatory Controls** across 6 pillars with a hard non-waivable statutory guard (`EMR-COR-1`, `ISO-STO-1`, `FW-CRC-1` -> HTTP `403`) and strict 1–90 day statutory waiver cap.
  - **Annex III §1.1.9 Corruption Guard & STO/SLS Air-Gap Gate:** Enforces locked Safety-PLC F-signature checksums, physical key-switch in `RUN` mode, `>=5`-year intervention logging, ISO 13849-1 `PL c/d/e`, IEC 62061 `SIL 1/2/3`, IEC 62443 `SL-2/3`, PROFIsafe / CIP Safety / FSoE / openSAFETY protocols, dual-channel E-Stop, locked USB/SD maintenance ports, and strict NaN/negative/out-of-range gate rejection.
  - **Annex I Part A AI/ML Machinery Gate:** Enforces mandatory Notified-Body Module B validation, deterministic Safety-PLC hard-stop independence from AI inference, ISO/TS 15066 `<=140N` quasi-static force ceiling, and ISO 10218-1:2025 `<=250mm/s` reduced speed limit.
  - **ISO/TS 15066 (SSM + PFL) & ISO 13855 / ISO 13849-1 Engineering Calculator (`POST /api/engineering/safety-envelope`):** Computes protective separation distance `S_min`, Table A.2 biomechanical quasi-static & transient contact force/pressure limits across 12 human body regions (enforcing Table A.2 prohibition on transient contact to Skull/Forehead, Face, and Neck), collaborative reduced-speed compliance, and strict `PFHd -> PL a–e / SIL 1–3` functional-safety integrity checks.
  - **Audit Regression & Finalization Immutability:** Commissioning gate immediately blocks (`HTTP 451 LATEST_SAFETY_AUDIT_FAILED`) if any subsequent validation audit fails or carries open critical findings; finalized CE-DoC certifications, Safety-PLC/audit/firmware/vendor/waiver approvals, and closed incidents are immutable (`HTTP 409 ALREADY_FINALIZED`).
  - **24h EU CRA / Market Surveillance Authority (MSA) & 72h Formal Incident Clock:** Instant commissioning gate halt (`HTTP 451`) until dual-control closure (`RBIN1`).
  - **Exact `BigInt` Exposure Engine:** Computes EU 2023/1230 Art. 50 recall/penalty reserve (`max($500k, 3% revenue)`), US OSHA 29 CFR §1910.212 willful fine (`$161,323/violation`), and automated factory line downtime loss in exact integer cents.
- **Enterprise Cryptographic Trust, Security Hardening & Operations:**
  - Dual-control SoD + salted-scrypt 2FA e-Signature re-authentication with **5-failure brute-force lockout (`HTTP 429` + `Retry-After`)** for both internal operators and external portal invites.
  - **8 Offline-Verifiable Rotating Ed25519 Certificates** (`RBCE1`, `RBPL1`, `RBAU1`, `RBFW1`, `RBIN1`, `RBVN1`, `RBWA1`, `RBPR1`) with strict `header.typ === prefix` & `header.alg === 'EdDSA'` anti-type-confusion enforcement and dual-key `/.well-known/jwks.json`.
  - **True Calendar 10-Year (120-Month) Annex IV Technical File AES-256-GCM AAD Vault** with live-metadata recomputed AAD (`id|cellId|robotRegion|artifactType`), anti-backdate statutory retention floor (`>=3,652` calendar days), KEK rotation, tamper detection (`422`), MSA Legal Hold (`409`), and 2FA e-Signed statutory shred override (`ANNEX_IV_STATUTORY_SHRED_OVERRIDE`).
  - **Pinned-IP SSRF Defense (DNS-Rebinding TOCTOU Eliminated):** Blocks private IPv4/IPv6, expanded IPv4-mapped IPv6, NAT64 (`64:ff9b::/96` & RFC 8215 `64:ff9b:1::/48`), Discard (`100::/64`), Benchmarking (`2001:2::/48`), 6to4 (`2002::`), Teredo (`2001:0::`), pins outbound sockets directly to the single DNS-validated IP, blocks `3xx` redirects, and redacts webhook secrets on `GET /api/webhooks`.
  - **RBAC Privilege-Escalation & Cross-Region Isolation:** Blocks non-`ADMIN` from minting/revoking `ADMIN` keys or expanding `regionScope`; enforces strict regional scoping across vault operations, portal invites, and audit logs; restricts `?apiKey=` strictly to SSE `/api/events`.
  - **Transactional `AtomicStore.mutate()` Rollback**, strict non-coercing numeric/boolean validation, SHA-256 CSP style hash for printable A4 HTML dossiers (zero `'unsafe-inline'`), and clean `HTTP 413 PAYLOAD_TOO_LARGE` / `400 INVALID_JSON_OBJECT` / `400 INVALID_URI` handling.
  - **Admin API Key Lifecycle (`/api/admin/api-keys`)**, **OpenAPI 3.1.0 (`/api/openapi.json`)**, **Kubernetes Probes (`/livez`, `/readyz`)**, and **CORS/OPTIONS support** for cross-origin widget & JWKS consumers.
  - **6-Section Print-Ready A4 HTML Annex IV Technical File Dossier**, formula-safe UTF-8 BOM CSV exports, **7-View Strict-CSP Command Studio (`/`)** (zero `.innerHTML`, zero inline handlers, zero URL API-key leakage, live SSE UI auto-refresh), and **1-Line Shadow-DOM Posture Widget (`/widget.js`)**.
  - **Full SDK (`sdk/index.js` + TypeScript `sdk/index.d.ts`)**, **Async CLI v1.1 (`bin/robosecforge.js`)**, and **Non-Root Read-Only Docker Packaging (`Dockerfile` + `docker-compose.yml`)**.

---

## Quick Start

```bash
# Run locally (Zero dependencies, Node.js 18+)
node src/server.js
# Studio:  http://127.0.0.1:4126/
# Portal:  http://127.0.0.1:4126/portal
# OpenAPI: http://127.0.0.1:4126/api/openapi.json

# Or deploy via non-root hardened Docker Compose
docker compose up -d
```

## Run Automated Verification Suite (125 Subtests)

```bash
node --test tests/robosecforge.test.js
```

## Commercial Licensing

- **Flat Plant / OEM SaaS:** `$49–$169/month` (zero per-robot, per-AMR, or per-Safety-PLC tax)
- **Self-Hosted Pro License:** `$289` one-time (air-gapped factory OT deployment, `~$0–$5/mo` OpEx)
