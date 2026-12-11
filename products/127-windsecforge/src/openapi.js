'use strict';

function sanitizeHostHeader(rawHost) {
  const host = String(rawHost || '127.0.0.1:4127').trim();
  if (/^[a-z0-9.-]+(?::\d{1,5})?$/i.test(host) || /^\[[0-9a-f:]+\](?::\d{1,5})?$/i.test(host)) {
    return host;
  }
  return '127.0.0.1:4127';
}

function buildOpenApiSpec(rawHost) {
  const safeHost = sanitizeHostHeader(rawHost);
  return {
    openapi: '3.1.0',
    info: {
      title: 'WindSecForge API',
      version: '1.0.0',
      description:
        'Self-Hosted IEC 61400-25, EU NIS2 / CER, ENTSO-E NCCS (EU 2024/1366) & NERC CIP Offshore & Onshore Wind Farm SCADA, Turbine Safety-PLC & HVDC Substation OT Cybersecurity Compliance Studio.',
    },
    servers: [{ url: `http://${safeHost}` }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
        PortalBearer: { type: 'http', scheme: 'bearer', bearerFormat: 'WSXP1' },
      },
    },
    security: [{ ApiKeyAuth: [] }],
    paths: {
      '/api/health': { get: { summary: 'Health check', security: [], responses: { 200: { description: 'OK' } } } },
      '/.well-known/jwks.json': { get: { summary: 'Ed25519 JWKS for offline certificate verification', security: [], responses: { 200: { description: 'JWKS' } } } },
      '/api/overview': { get: { summary: 'Fleet-wide wind OT posture & BigInt exposure telemetry', responses: { 200: { description: 'Overview' } } } },
      '/api/validators/eic': { post: { summary: 'Validate 16-char ENTSO-E EIC check character', responses: { 200: { description: 'Validation result' } } } },
      '/api/validators/iec61400': { post: { summary: 'Validate IEC 61400-25 WPP/WTG/OSS ID', responses: { 200: { description: 'Validation result' } } } },
      '/api/farms': {
        get: { summary: 'List wind farms in caller grid zone', responses: { 200: { description: 'Wind farms' } } },
        post: { summary: 'Register offshore/onshore wind farm', responses: { 201: { description: 'Created' } } },
      },
      '/api/farms/{id}/certify': { post: { summary: 'e-Sign & issue WSFC1 Grid-Clearance Certificate', responses: { 200: { description: 'Certified' } } } },
      '/api/controls': { get: { summary: 'List 18-control IEC 61400-25/NIS2/NERC catalog', responses: { 200: { description: 'Controls' } } } },
      '/api/controls/{id}': { patch: { summary: 'Update compliance control status/evidence', responses: { 200: { description: 'Updated' } } } },
      '/api/nodes': {
        get: { summary: 'List Pitch/Yaw Safety-PLC & HVDC Substation OT nodes', responses: { 200: { description: 'Nodes' } } },
        post: { summary: 'Register & gate-evaluate turbine/HVDC OT node', responses: { 201: { description: 'Created' } } },
      },
      '/api/nodes/{id}/approve': { post: { summary: 'e-Sign & issue WSND1 Safety-PLC Node Certificate', responses: { 200: { description: 'Approved' } } } },
      '/api/audits': {
        get: { summary: 'List HVDC substation / IEC 62443 audits', responses: { 200: { description: 'Audits' } } },
        post: { summary: 'Record HVDC substation / IEC 62443 audit', responses: { 201: { description: 'Created' } } },
      },
      '/api/audits/{id}/approve': { post: { summary: 'e-Sign & issue WSAU1 Audit Certificate', responses: { 200: { description: 'Approved' } } } },
      '/api/ota': {
        get: { summary: 'List signed rotor-controller/PLC firmware OTA releases', responses: { 200: { description: 'OTA list' } } },
        post: { summary: 'Stage & gate-check firmware OTA release', responses: { 201: { description: 'Staged' } } },
      },
      '/api/ota/{id}/approve': { post: { summary: 'e-Sign & issue WSOT1 OTA Release Certificate', responses: { 200: { description: 'Approved' } } } },
      '/api/ota/{id}/deploy': { post: { summary: 'Deploy approved OTA to canary turbine cohort', responses: { 200: { description: 'Deployed' } } } },
      '/api/ota/{id}/abort': { post: { summary: 'Abort & trigger rollback to known-good SHA-256 image', responses: { 200: { description: 'Aborted' } } } },
      '/api/incidents': {
        get: { summary: 'List 1h TSO / 24h NIS2 / 72h CSIRT grid cyber incidents', responses: { 200: { description: 'Incidents' } } },
        post: { summary: 'Open wind grid cyber incident', responses: { 201: { description: 'Opened' } } },
      },
      '/api/incidents/{id}': { patch: { summary: 'Log TSO/NIS2/NERC statutory notifications', responses: { 200: { description: 'Updated' } } } },
      '/api/incidents/{id}/close': { post: { summary: 'e-Sign & close incident (WSIN1)', responses: { 200: { description: 'Closed' } } } },
      '/api/vendors': {
        get: { summary: 'List Turbine OEM & SCADA integrator vendors', responses: { 200: { description: 'Vendors' } } },
        post: { summary: 'Register Turbine OEM / HVDC vendor', responses: { 201: { description: 'Created' } } },
      },
      '/api/vendors/{id}/approve': { post: { summary: 'e-Sign & approve vendor (WSVN1)', responses: { 200: { description: 'Approved' } } } },
      '/api/waivers': {
        get: { summary: 'List compensating-control OT waivers', responses: { 200: { description: 'Waivers' } } },
        post: { summary: 'Request time-bound compensating waiver (blocks safety invariants)', responses: { 201: { description: 'Requested' } } },
      },
      '/api/waivers/{id}/approve': { post: { summary: 'e-Sign & approve compensating waiver (WSWV1)', responses: { 200: { description: 'Approved' } } } },
      '/api/governance/freeze': { post: { summary: 'Activate or lift Emergency OTA Freeze Kill-Switch', responses: { 200: { description: 'Updated' } } } },
      '/api/radar/run': { post: { summary: 'Run automated wind OT compliance radar', responses: { 200: { description: 'Radar report' } } } },
      '/api/vault': {
        get: { summary: 'List 10-year AES-256-GCM AAD vault artifacts', responses: { 200: { description: 'Vault list' } } },
        post: { summary: 'Store encrypted wind OT evidence artifact', responses: { 201: { description: 'Stored' } } },
      },
      '/api/vault/{id}/decrypt': { post: { summary: 'Decrypt & verify AES-256-GCM AAD vault document', responses: { 200: { description: 'Decrypted' } } } },
      '/api/vault/rotate-kek': { post: { summary: 'Rotate master KEK & re-wrap all active DEKs', responses: { 200: { description: 'Rotated' } } } },
      '/api/vault/{id}/legal-hold': { post: { summary: 'Toggle regulatory legal hold', responses: { 200: { description: 'Updated' } } } },
      '/api/vault/{id}/shred': { post: { summary: 'Cryptographically shred artifact (enforces 10-yr floor & e-Sig override)', responses: { 200: { description: 'Shredded' } } } },
      '/api/portal/invites': {
        get: { summary: 'List Zero-Leakage TSO/OEM portal invites', responses: { 200: { description: 'Invites' } } },
        post: { summary: 'Create farm-scoped TSO/OEM portal invite', responses: { 201: { description: 'Created' } } },
      },
      '/api/portal/verify-pin': { post: { summary: 'Verify portal PIN & issue WSXP1 token', security: [], responses: { 200: { description: 'Token' } } } },
      '/api/portal/dossier': { get: { summary: 'Read Zero-Leakage farm-scoped dossier', security: [{ PortalBearer: [] }], responses: { 200: { description: 'Dossier' } } } },
      '/api/portal/acknowledge': { post: { summary: 'Issue Ed25519 WSPA1 dossier acknowledgment receipt', security: [{ PortalBearer: [] }], responses: { 200: { description: 'Receipt' } } } },
      '/api/webhooks': {
        get: { summary: 'List webhooks (secrets redacted)', responses: { 200: { description: 'Webhooks' } } },
        post: { summary: 'Register SSRF-shielded signed webhook', responses: { 201: { description: 'Created' } } },
      },
      '/api/audit': { get: { summary: 'Read hash-chained audit ledger (zone-scoped)', responses: { 200: { description: 'Audit log' } } } },
      '/api/audit/verify': { get: { summary: 'Verify SHA-256 audit hash chain integrity', responses: { 200: { description: 'Verification result' } } } },
      '/api/certificates/verify': { post: { summary: 'Verify any Ed25519 WindSecForge certificate against JWKS', security: [], responses: { 200: { description: 'Result' } } } },
      '/api/events': { get: { summary: 'Server-Sent Events real-time OT compliance stream', responses: { 200: { description: 'SSE stream' } } } },
    },
  };
}

module.exports = { sanitizeHostHeader, buildOpenApiSpec };
