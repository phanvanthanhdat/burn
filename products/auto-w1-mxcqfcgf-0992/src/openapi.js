'use strict';

const { sanitizeHostHeader } = require('./security');

function buildOpenApiSpec(rawHost, port = 4292) {
  const safeHost = sanitizeHostHeader(rawHost, port);
  return {
    openapi: '3.1.0',
    info: {
      title: 'SolarSecForge — Utility Solar PV, IBR & DER Aggregator OT Cybersecurity API',
      version: '1.0.0',
      description:
        'Self-hosted IEEE 1547-2018 / 1547.3-2023, IEEE 2030.5 CSIP PKI, UL 2941, NERC CIP-003-9/015 IBR & EU NCCS (2024/1366) compliance studio, inverter/PPC hard-block gate, firmware OTA gate, incident exposure studio, AES-256-GCM 10-year vault, and Ed25519 JWKS certificate authority.',
    },
    servers: [{ url: `http://${safeHost}` }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'x-api-key' },
      },
    },
    security: [{ ApiKeyAuth: [] }],
    paths: {
      '/health': { get: { summary: 'Health & cryptographic subsystem status' } },
      '/.well-known/jwks.json': { get: { summary: 'Ed25519 JWKS public keys for offline certificate verification' } },
      '/api/v1/overview': { get: { summary: 'Fleet overview, readiness scores, hard-block & incident summary' } },
      '/api/v1/validators/solar-ids': { post: { summary: 'Validate EIA-860, NERC NCR, ENTSO-E EIC Mod-37, IEEE 2030.5 LFDI->SFDI & SunSpec models' } },
      '/api/v1/plants': { get: { summary: 'List solar PV plants & VPP DER fleets' }, post: { summary: 'Register solar PV plant / DER fleet' } },
      '/api/v1/plants/{id}/readiness': { get: { summary: 'Compute readiness score & PKI blast-radius metrics' } },
      '/api/v1/plants/{id}/audit-regression': { post: { summary: 'Run audit regression gate against 4 non-waivable invariants & hard blocks' } },
      '/api/v1/plants/{id}/certify': { post: { summary: 'Issue Ed25519 PVSC1 or PVPA1 certificate (requires 2FA e-Sig)' } },
      '/api/v1/inverters': { get: { summary: 'List inverters, PPCs & fleet gateways' }, post: { summary: 'Register inverter/PPC & evaluate HB-PV-01..HB-PV-05 gate' } },
      '/api/v1/inverters/{id}/evaluate': { post: { summary: 'Re-evaluate inverter/PPC OT isolation gate & optionally issue PVIG1 cert' } },
      '/api/v1/pki/endpoints': { get: { summary: 'List IEEE 2030.5 / SunSpec CSIP PKI endpoints' }, post: { summary: 'Register & verify IEEE 2030.5 LFDI/SFDI endpoint' } },
      '/api/v1/pki/certify': { post: { summary: 'Issue Ed25519 PVPK1 PKI attestation certificate' } },
      '/api/v1/firmware/ota': { get: { summary: 'List firmware/grid-code OTA packages' }, post: { summary: 'Submit & evaluate signed firmware OTA gate' } },
      '/api/v1/firmware/ota/{id}/approve': { post: { summary: 'Dual-control 2FA e-Sig approval & PVFW1 certificate issuance' } },
      '/api/v1/governance/freeze': { post: { summary: 'Toggle Global Emergency Grid Freeze Kill-Switch' } },
      '/api/v1/incidents': { get: { summary: 'List grid-impact cyber incidents' }, post: { summary: 'Open incident with 1h/4h/24h/72h clocks & BigInt financial exposure' } },
      '/api/v1/incidents/{id}/certify': { post: { summary: 'Issue PVIN1 regulator incident certificate' } },
      '/api/v1/controls': { get: { summary: 'List 18-control compliance catalog' } },
      '/api/v1/controls/{plantId}/{controlId}': { patch: { summary: 'Update control implementation status & evidence reference' } },
      '/api/v1/waivers': { get: { summary: 'List compensating control waivers' }, post: { summary: 'Request waiver (blocks non-waivable PV-01..PV-04)' } },
      '/api/v1/waivers/{id}/approve': { post: { summary: 'Dual-control 2FA approve waiver & issue PVWV1 cert' } },
      '/api/v1/vendors': { get: { summary: 'List inverter/PPC OEM supply-chain vendors' }, post: { summary: 'Register OEM vendor & optionally issue PVVN1 cert' } },
      '/api/v1/radar/sweep': { post: { summary: 'Run fleet-wide expiry, hard-block & incident SLA radar sweep' } },
      '/api/v1/vault/documents': { get: { summary: 'List 10-year AES-256-GCM vault metadata' }, post: { summary: 'Encrypt & store evidence with live-metadata AAD' } },
      '/api/v1/vault/documents/{id}/decrypt': { post: { summary: 'Decrypt & verify AAD integrity of vault evidence' } },
      '/api/v1/vault/documents/{id}/legal-hold': { post: { summary: 'Toggle legal hold (re-encrypts with updated live AAD)' } },
      '/api/v1/vault/documents/{id}/shred': { post: { summary: 'Dual-control 2FA cryptographic shred override' } },
      '/api/v1/vault/rotate-kek': { post: { summary: 'Rotate vault KEK and atomically re-wrap all evidence records' } },
      '/api/v1/certificates': { get: { summary: 'List issued Ed25519 certificates' } },
      '/api/v1/certificates/verify': { post: { summary: 'Verify Ed25519 certificate token offline against JWKS' } },
      '/api/v1/keys/rotate': { post: { summary: 'Rotate active Ed25519 signing key while preserving historical JWKS' } },
      '/api/v1/portal/tokens': { get: { summary: 'List Zero-Leakage Utility/TSO/OEM portal tokens' }, post: { summary: 'Mint HMAC-signed PIN-gated portal token' } },
      '/api/v1/portal/tokens/{jti}/revoke': { post: { summary: 'Revoke portal token immediately by JTI' } },
      '/api/v1/portal/view': { get: { summary: 'Zero-Leakage external portal view (token + optional PIN)' } },
      '/api/v1/webhooks': { get: { summary: 'List SSRF-hardened webhooks (secrets redacted)' }, post: { summary: 'Create SSRF-validated HMAC-SHA256 webhook' } },
      '/api/v1/webhooks/{id}/rotate-secret': { post: { summary: 'Rotate webhook secret with dual-secret grace window' } },
      '/api/v1/webhooks/deliveries/{id}/replay': { post: { summary: 'Replay webhook delivery' } },
      '/api/v1/audit/verify': { get: { summary: 'Verify SHA-256 tamper-evident audit hash chain' } },
      '/api/v1/exports/dossier/{plantId}.html': { get: { summary: 'Printable A4 HTML regulatory dossier with SHA-256 CSP style hash' } },
      '/api/v1/exports/controls.csv': { get: { summary: 'OWASP formula-neutralized UTF-8 BOM CSV of controls' } },
      '/api/v1/exports/inverters.csv': { get: { summary: 'OWASP formula-neutralized UTF-8 BOM CSV of inverter/PPC OT gates' } },
      '/api/v1/exports/incidents.csv': { get: { summary: 'OWASP formula-neutralized UTF-8 BOM CSV of grid incidents' } },
      '/api/v1/events/stream': { get: { summary: 'Real-time Server-Sent Events (SSE) compliance & alert stream' } },
    },
  };
}

module.exports = { buildOpenApiSpec };
