# PQCForge v1.0.0

**Self-Hosted Post-Quantum Cryptography (PQC) Migration, CycloneDX 1.6 CBOM Inventory, NSA CNSA 2.0 / NIST FIPS 203-204-205 / NIST IR 8547 / EU PQC Roadmap Compliance Studio, Mosca HNDL Risk Engine, TLS/PKI/HSM Quantum-Readiness Gate & Zero-Leakage Auditor Portal.**

Zero external npm dependencies. Runs on Node.js 18.17+ with native `node:crypto` (Ed25519, AES-256-GCM, SHA-256, X.509 inspector, RFC 6238 TOTP).

## Key Capabilities

- **Authentic Domain Validators**:
  - ITU-T X.660 ASN.1 OID validator + NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), CNSA 2.0 symmetric/hash registry
  - NIST CMVP FIPS 140-3 (`CMVP-NNNN`) & ACVTS/CAVP (`CAVP-ANNNN`) module validator
  - ISO 17442 LEI (`Mod-97-10`) validator & generator
  - CycloneDX 1.6 CBOM reference validator (`cbom:...` and `urn:cdx:...`)
  - Native Node.js `X.509` PEM certificate quantum-vulnerability & CA/B lifespan inspector
- **Mosca's Theorem (`X + Y > Z`) HNDL Risk & BigInt Statutory Exposure Engine**: Computes Harvest-Now-Decrypt-Later urgency, Shor/Grover effective post-quantum security bits, and exact `BigInt` NIS2/DORA statutory penalty + per-record breach exposure.
- **5-Hard-Block PQC & Crypto-Agility Release Gate (`HB-PQC-01..05`)** + **Signed PQC Firmware/Software Artifact Gate** + **Emergency PQC Release Freeze Kill-Switch**.
- **18-Control PQC Compliance Matrix**: Covers Discovery/CBOM, TLS 1.3 & ML-KEM KEX, Symmetric/Grover hardening, PKI/ML-DSA, FIPS 140-3 HSM & SP 800-90B entropy, Crypto-Agility (<24h swap drill), Vendor/HSM readiness, Incident Response, and Governance — with **5 non-waivable safety invariants**, **Dual-Control 2FA TOTP risk waivers (`PQWV1`)**, and **Audit Regression Gate**.
- **10-Year (`>= 3,653-Day`) AES-256-GCM Live-Metadata AAD Evidence Vault**: Protects CBOMs, PKI root ceremony logs, and HSM attestations with live-metadata AAD tamper detection, zero-downtime KEK rotation, Legal Hold re-encryption (`HTTP 423`), and Dual-Control 2FA TOTP shred.
- **9 Offline JWKS-Verifiable Ed25519 Certificates**: `PQSC1`, `PQGT1`, `PQFW1`, `PQCB1`, `PQIN1`, `PQVN1`, `PQWV1`, `PQPA1`, `PQPT1` with zero-downtime key rotation (`/.well-known/jwks.json`).
- **Zero-Leakage Auditor / Regulator / Customer CISO Portal**: Read-only `PQPT1` token + optional PIN + JTI revocation, strictly stripping API keys, TOTP secrets, KEKs, vault ciphertext, webhook secrets, and internal notes.
- **Enterprise Exports & Security Hardening**: Printable A4 HTML Executive Dossier with strict SHA-256 CSP style hash (zero `unsafe-inline`), OWASP formula-neutralized CSV, OpenAPI 3.1 with Host-header sanitization, SSRF-hardened HMAC-SHA256 webhooks with secret redaction, SHA-256 hash-chained audit log, Shadow-DOM Trust Widget, TypeScript SDK, and CLI.

## Quick Start

```bash
npm start
# Open Operator Studio: http://127.0.0.1:4135
# Run full automated test suite:
npm test
```

## Commercial Model

- **Flat Team/Enterprise SaaS**: `$49–$169/mo` (zero per-endpoint, per-certificate, or per-HSM tax)
- **Self-Hosted Pro Commercial License**: `$289` one-time (single container, ~$0–$5/mo OpEx, replacing $40k–$200k+/yr enterprise crypto discovery & PQC GRC platforms)
