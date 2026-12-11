'use strict';

const { sanitizeHostHeader } = require('./security');

function buildOpenApiSpec(rawHost, protocol = 'http') {
  const host = sanitizeHostHeader(rawHost, 'localhost:4158');
  const proto = protocol === 'https' ? 'https' : 'http';
  return {
    openapi: '3.1.0',
    info: {
      title: 'DCSecForge API',
      version: '1.0.0',
      description:
        'Self-Hosted EU NIS2 Digital Infrastructure, EU EED (EU 2024/1364), EN 50600, ANSI/TIA-942 & IEC 62443 Hyperscale & Colocation AI Data Center BMS/EPMS/Liquid-Cooling CDU OT Cybersecurity Compliance Studio',
    },
    servers: [{ url: `${proto}://${host}` }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
        BearerAuth: { type: 'http', scheme: 'bearer' },
      },
    },
    security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
    paths: {
      '/api/health': { get: { summary: 'Health & cryptographic status probe', security: [] } },
      '/.well-known/jwks.json': { get: { summary: 'Offline Ed25519 JWKS public keys', security: [] } },
      '/api/overview': { get: { summary: 'Portfolio readiness, EED sustainability KPIs & BigInt risk summary' } },
      '/api/facilities': {
        get: { summary: 'List registered data center facilities' },
        post: { summary: 'Register data center facility with EU EED Mod-36 & PeeringDB validation' },
      },
      '/api/facilities/{id}/certify': { post: { summary: 'Issue DCSC1 & DCPA1 Ed25519 certificates' } },
      '/api/eed': {
        get: { summary: 'List EU EED 2024/1364 sustainability reports' },
        post: { summary: 'Compute & record exact-integer PUE/WUE/REF/ERF report + issue DCEE1 cert' },
      },
      '/api/subsystems': {
        get: { summary: 'List BMS/EPMS/CDU/UPS/EPO OT subsystems' },
        post: { summary: 'Register OT subsystem & evaluate 5-hard-block air-gap/interlock gate' },
      },
      '/api/subsystems/{id}/certify': { post: { summary: 'Issue DCOT1 Ed25519 OT air-gap clearance certificate' } },
      '/api/firmware': {
        get: { summary: 'List BMS/EPMS/CDU controller firmware change-window releases' },
        post: { summary: 'Evaluate signed firmware change gate (incl. Dual-Feed A+B lock & canary <=10%)' },
      },
      '/api/firmware/{id}/approve': { post: { summary: 'Approve gated firmware & issue DCFW1 Ed25519 certificate' } },
      '/api/governance/change-freeze': { post: { summary: 'Toggle global Emergency OT Change Freeze Kill-Switch' } },
      '/api/controls': { get: { summary: 'List 18-control EN 50600 / IEC 62443 / NIS2 / EED matrix' } },
      '/api/controls/{facilityId}/{controlId}': { patch: { summary: 'Update control status & evidence' } },
      '/api/audits': {
        get: { summary: 'List facility compliance audits' },
        post: { summary: 'Create & run audit regression gate (blocks on failed non-waivable invariants)' },
      },
      '/api/incidents': {
        get: { summary: 'List OT/thermal/cyber incidents with statutory clocks & BigInt exposure' },
        post: { summary: 'Log incident with 1h Tenant / 24h NIS2 / 72h CSIRT clocks & issue DCIN1' },
      },
      '/api/incidents/{id}/notify': { post: { summary: 'Record Tenant P1 / NIS2 Early Warning / CSIRT filing timestamp' } },
      '/api/vendors': {
        get: { summary: 'List MEP/BMS/CDU vendor JIT sessions' },
        post: { summary: 'Create dual-control vendor JIT session & issue DCVN1 certificate' },
      },
      '/api/waivers': {
        get: { summary: 'List time-bounded compensating control waivers' },
        post: { summary: 'Request/approve waiver (rejects non-waivable safety invariants) & issue DCWV1' },
      },
      '/api/radar/sweep': { post: { summary: 'Execute continuous compliance radar sweep' } },
      '/api/vault': {
        get: { summary: 'List 10-year AES-256-GCM evidence vault metadata' },
        post: { summary: 'Encrypt & store evidence with live-metadata AAD & 120-month retention floor' },
      },
      '/api/vault/{id}/decrypt': { post: { summary: 'Decrypt & verify AES-256-GCM AAD integrity' } },
      '/api/vault/rotate-kek': { post: { summary: 'Rotate Vault KEK and re-wrap all active DEKs' } },
      '/api/vault/{id}/legal-hold': { post: { summary: 'Toggle regulatory legal hold on vault artifact' } },
      '/api/vault/{id}/shred': { post: { summary: 'Cryptographically shred vault artifact (2FA e-Sig required within 10y floor)' } },
      '/api/certificates': { get: { summary: 'List issued Ed25519 certificates' } },
      '/api/certificates/verify': { post: { summary: 'Verify Ed25519 certificate token against JWKS', security: [] } },
      '/api/keys/rotate': { post: { summary: 'Rotate active Ed25519 signing key while keeping previous keys in JWKS' } },
      '/api/portal/tokens': {
        get: { summary: 'List Zero-Leakage Tenant/Regulator portal tokens' },
        post: { summary: 'Create scoped Zero-Leakage portal token' },
      },
      '/api/portal/{token}/summary': { get: { summary: 'Zero-Leakage Tenant/Regulator Portal view (no internal IPs/KEKs)', security: [] } },
      '/api/webhooks': {
        get: { summary: 'List SSRF-hardened webhooks (secrets redacted)' },
        post: { summary: 'Create SSRF-hardened HMAC-SHA256 webhook' },
      },
      '/api/webhooks/{id}/rotate-secret': { post: { summary: 'Rotate webhook secret with 24h dual-signature grace window' } },
      '/api/webhooks/deliveries': { get: { summary: 'List webhook delivery attempts' } },
      '/api/webhooks/deliveries/{id}/replay': { post: { summary: 'Replay failed/historical webhook delivery' } },
      '/api/exports/dossier/{facilityId}': { get: { summary: 'Printable A4 HTML regulatory compliance dossier (SHA-256 CSP)' } },
      '/api/exports/controls.csv': { get: { summary: 'OWASP formula-neutralized CSV export of 18-control matrix' } },
      '/api/exports/eed.csv': { get: { summary: 'OWASP formula-neutralized CSV export of EU EED 2024/1364 reports' } },
      '/api/audit-log': { get: { summary: 'Inspect SHA-256 hash-chained audit ledger & chain integrity proof' } },
      '/api/events/stream': { get: { summary: 'Real-time Server-Sent Events (SSE) compliance stream' } },
    },
  };
}

module.exports = { buildOpenApiSpec };
