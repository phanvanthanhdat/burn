import { sanitizeHostHeader } from './security.js';

export function buildOpenApiSpec(hostHeader = 'localhost:4128', protocol = 'http') {
  const safeHost = sanitizeHostHeader(hostHeader, 'localhost:4128');
  const safeProto = protocol === 'https' ? 'https' : 'http';
  return {
    openapi: '3.1.0',
    info: {
      title: 'SubseaSecForge API',
      version: '1.0.0',
      description:
        'Self-Hosted Subsea Telecom Fiber, HVDC Power Interconnector & Cable Landing Station (CLS) OT Cybersecurity, EU 2024/779, NIS2/CER, FCC 47 CFR 1.767, UK TSA & ICPC Compliance Studio.'
    },
    servers: [{ url: `${safeProto}://${safeHost}` }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
        BearerAuth: { type: 'http', scheme: 'bearer' }
      }
    },
    security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
    paths: {
      '/api/health': { get: { summary: 'Service health check', security: [], responses: { 200: { description: 'OK' } } } },
      '/.well-known/jwks.json': { get: { summary: 'Public Ed25519 JWKS keyring', security: [], responses: { 200: { description: 'JWKS' } } } },
      '/api/openapi.json': { get: { summary: 'OpenAPI 3.1 specification (Host-sanitized)', security: [], responses: { 200: { description: 'OpenAPI JSON' } } } },
      '/api/dashboard': { get: { summary: 'Fleet KPI & compliance overview', responses: { 200: { description: 'Dashboard summary' } } } },
      '/api/events': { get: { summary: 'Server-Sent Events live stream', responses: { 200: { description: 'SSE stream' } } } },
      '/api/validators/check': { post: { summary: 'Validate ICPC, UN/LOCODE, FCC SCL, IMO Mod-10, MMSI, ENTSO-E EIC Mod-37, Subsea Asset ID', responses: { 200: { description: 'Validation result' } } } },
      '/api/cables': {
        get: { summary: 'List registered subsea cable systems', responses: { 200: { description: 'Cable list' } } },
        post: { summary: 'Register subsea telecom or HVDC cable system', responses: { 201: { description: 'Created' } } }
      },
      '/api/gates/evaluate': { post: { summary: 'Evaluate 5-rule Subsea Hard-Block Gate (SSCG1 cert on PASS, 423 on BLOCKED)', responses: { 200: { description: 'PASS' }, 423: { description: 'BLOCKED' } } } },
      '/api/firmware/evaluate': { post: { summary: 'Evaluate Wet/Dry-Plant Firmware OTA Gate (SSFW1 cert on APPROVED, 423 BLOCKED, 451 FROZEN)', responses: { 201: { description: 'APPROVED' }, 423: { description: 'BLOCKED' }, 451: { description: 'FROZEN' } } } },
      '/api/emergency-freeze': { post: { summary: 'Engage or release Global Subsea OT Emergency Freeze Kill-Switch (Dual-Control + TOTP)', responses: { 200: { description: 'Updated' } } } },
      '/api/telemetry': {
        get: { summary: 'List OTDR/PFE/DAS telemetry samples', responses: { 200: { description: 'Samples' } } },
        post: { summary: 'Ingest OTDR/PFE/DAS telemetry with BigInt physics & replay-freeze detection', responses: { 201: { description: 'Evaluated' } } }
      },
      '/api/maritime/intrusions': {
        get: { summary: 'List AIS maritime corridor intrusion alerts', responses: { 200: { description: 'Alerts' } } },
        post: { summary: 'Evaluate AIS vessel intrusion, anchor-drag signature & blast-radius (SSMR1)', responses: { 201: { description: 'Evaluated' } } }
      },
      '/api/incidents': {
        get: { summary: 'List cyber-physical & sabotage incidents', responses: { 200: { description: 'Incidents' } } },
        post: { summary: 'Create incident with statutory clocks & exact BigInt exposure (SSIN1)', responses: { 201: { description: 'Created' } } }
      },
      '/api/controls': { get: { summary: 'List 18 subsea security controls', responses: { 200: { description: 'Controls' } } } },
      '/api/controls/{controlId}': { patch: { summary: 'Update control status', responses: { 200: { description: 'Updated' }, 403: { description: 'Non-waivable invariant' } } } },
      '/api/compliance/posture': { get: { summary: 'Compute compliance posture & regression gate (optional SSAU1 cert)', responses: { 200: { description: 'Posture' } } } },
      '/api/waivers': {
        get: { summary: 'List control waivers', responses: { 200: { description: 'Waivers' } } },
        post: { summary: 'Approve dual-control TOTP waiver (SSWV1; blocks SUB-01..SUB-04 with 403)', responses: { 201: { description: 'Approved' }, 403: { description: 'Non-waivable' } } }
      },
      '/api/vendors': {
        get: { summary: 'List wet-plant & cable-ship supply-chain vendors', responses: { 200: { description: 'Vendors' } } },
        post: { summary: 'Screen vendor against EU 2024/779 & Team Telecom HRV list (SSVN1)', responses: { 201: { description: 'Screened' } } }
      },
      '/api/vault': {
        get: { summary: 'List 15-year AES-256-GCM AAD vault metadata', responses: { 200: { description: 'Vault records' } } },
        post: { summary: 'Store encrypted regulatory evidence (>=5,479-day retention)', responses: { 201: { description: 'Stored' } } }
      },
      '/api/vault/{recordId}': { get: { summary: 'Decrypt and retrieve vault evidence', responses: { 200: { description: 'Decrypted record' } } } },
      '/api/vault/{recordId}/legal-hold': { patch: { summary: 'Toggle legal hold and re-bind AES-GCM AAD', responses: { 200: { description: 'Updated' } } } },
      '/api/vault/rotate-kek': { post: { summary: 'Rotate vault KEK and re-encrypt all active records', responses: { 200: { description: 'Rotated' } } } },
      '/api/vault/{recordId}/shred': { post: { summary: 'Crypto-shred evidence (423 if legal hold; requires dual-control + TOTP)', responses: { 200: { description: 'Shredded' }, 423: { description: 'Legal hold active' } } } },
      '/api/vault/audit': { get: { summary: 'Audit all vault ciphertexts and AAD tags', responses: { 200: { description: 'Integrity result' } } } },
      '/api/certificates': { get: { summary: 'List issued Ed25519 certificates', responses: { 200: { description: 'Certificates' } } } },
      '/api/verify': { post: { summary: 'Verify Ed25519 certificate & revocation status', security: [], responses: { 200: { description: 'Verification result' } } } },
      '/api/keys/rotate': { post: { summary: 'Rotate active Ed25519 signing key while keeping historical JWKS', responses: { 200: { description: 'Rotated' } } } },
      '/api/portal/tokens': { post: { summary: 'Mint scoped Zero-Leakage Regulator/Consortium Portal token (SSPA1)', responses: { 201: { description: 'Minted' } } } },
      '/api/portal/tokens/{jti}/revoke': { post: { summary: 'Revoke portal token JTI immediately', responses: { 200: { description: 'Revoked' } } } },
      '/api/portal/view': { get: { summary: 'Zero-Leakage Regulator/Consortium Portal view (SSPA1 token gated)', security: [], responses: { 200: { description: 'Scoped projection' } } } },
      '/api/webhooks': {
        get: { summary: 'List SSRF-hardened webhooks (secrets redacted)', responses: { 200: { description: 'Webhooks' } } },
        post: { summary: 'Register webhook with SSRF defense', responses: { 201: { description: 'Created' } } }
      },
      '/api/webhooks/{webhookId}/rotate-secret': { post: { summary: 'Rotate webhook HMAC secret (dual-header transition)', responses: { 200: { description: 'Rotated' } } } },
      '/api/webhooks/test': { post: { summary: 'Dispatch test webhook event', responses: { 200: { description: 'Dispatched' } } } },
      '/api/exports/dossier.html': { get: { summary: 'Printable A4 HTML dossier with SHA-256 CSP style hash', responses: { 200: { description: 'HTML dossier' } } } },
      '/api/exports/csv': { get: { summary: 'OWASP formula-neutralized CSV export', responses: { 200: { description: 'CSV file' } } } },
      '/api/exports/bundle.json': { get: { summary: 'Offline-verifiable JWKS + audit chain + Ed25519 certificate bundle', responses: { 200: { description: 'Offline audit bundle JSON' } } } },
      '/api/audit-ledger/verify': { get: { summary: 'Verify SHA-256 tamper-evident audit hash chain', responses: { 200: { description: 'Chain status' } } } },
      '/api/widget/summary': { get: { summary: 'Public Zero-Leakage Trust Badge summary', security: [], responses: { 200: { description: 'Public summary' } } } }
    }
  };
}
