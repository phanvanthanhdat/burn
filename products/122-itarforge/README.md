# ITARForge — US ITAR (22 CFR 120–130) & EAR (15 CFR 730–774) Defense Technical Data & Deemed-Export Compliance Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for Aerospace/Defense Contractors, Space/Satellite OEMs, Dual-Use Semiconductor Firms & Sub-Tier Machine Shops**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Program SaaS or **$289 Self-Hosted Pro License** (Zero Per-Enclave, User, or TAA Tax)

## Why ITARForge?

Defense contractors, NewSpace/satellite builders, and dual-use semiconductor companies face strict **US ITAR (22 CFR Parts 120–130)** and **EAR (15 CFR Parts 730–774)** technical-data controls with **$1,238,892 per-violation ITAR civil penalties** (22 CFR §127.10), **$364,992 / 2× transaction value EAR penalties** (15 CFR §764.3), and mandatory **22 CFR §126.1** proscribed-country prohibitions. Enterprise trade-compliance platforms (Descartes Visual Compliance, SAP GTS, OCR Global) charge **$40,000–$250,000+/yr**. **ITARForge** delivers the complete Technology Control Plan (TCP), US-sovereign enclave gate, deemed-export/TAA engine, DDTC 5-day VSD clock, 10-year AES-256-GCM technical-data vault, and zero-leakage DDTC/Prime-Contractor portal in one zero-dependency Node.js 18+ package.

## Quickstart

```bash
node src/server.js
node --test tests/itarforge.test.js
```

### Demo Credentials
- **Empowered Official (`EMPOWERED_OFFICIAL`, ALL):** Key `itf_eo_demo_key_2026` | e-Sig PIN `332201`
- **Export Compliance Director (`EXPORT_COMPLIANCE_DIRECTOR`, ALL):** Key `itf_ecd_demo_key_2026` | e-Sig PIN `682202`
- **TCP Security Engineer (`TCP_SECURITY_ENGINEER`, ALL):** Key `itf_eng_demo_key_2026`
- **Defense Aerospace Liaison (`DIVISION_EXPORT_LIAISON`, `US_DEFENSE_AEROSPACE`):** Key `itf_aero_demo_key_2026`
- **External DDTC/Prime Portal (`/portal`):** Invite `DDTC-PRIME-2026` | PIN `332209`
- **External Sub-Tier Supplier Portal (`/portal`):** Invite `SUBTIER-DEF-2026` | PIN `442208`
