import { sanitizeHostHeader } from './security.js';

/**
 * OpenAPI 3.1 Specification Generator for H2SecForge with Host Header Sanitization.
 */
export function buildOpenApiSpec(hostHeader, protocol = 'http') {
  const safeHost = sanitizeHostHeader(hostHeader, 'localhost:4160');
  const safeProto = protocol === 'https' ? 'https' : 'http';

  return {
    openapi: '3.1.0',
    info: {
      title: 'H2SecForge API',
      version: '1.0.0',
      description:
        'Self-Hosted Green Hydrogen Electrolyzer, Storage & H35/H70 Refueling Station OT Cybersecurity, Safety-PLC Air-Gap, ATEX Group IIC & RFNBO/IRA §45V Telemetry Compliance Studio.',
    },
    servers: [{ url: `${safeProto}://${safeHost}` }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'x-api-key' },
      },
    },
    security: [{ ApiKeyAuth: [] }],
    paths: {
      '/health': { get: { summary: 'Health & runtime readiness check', security: [] } },
      '/.well-known/jwks.json': { get: { summary: 'Public Ed25519 JWKS for offline certificate verification', security: [] } },
      '/api/v1/openapi.json': { get: { summary: 'OpenAPI 3.1 specification', security: [] } },
      '/api/v1/overview': { get: { summary: 'Portfolio KPIs, freeze status, audit chain integrity & compliance rollup' } },
      '/api/v1/validators/inspect': { post: { summary: 'Validate EIC Mod-37, HRS ID, DOE H2Hub/EPA FRS, Electrolyzer ID, ATEX IIC cert & SAE J2601 profile' } },
      '/api/v1/facilities': {
        get: { summary: 'List registered Hydrogen facilities' },
        post: { summary: 'Register Hydrogen facility, classify regulatory scope & issue H2SC1 certificate' },
      },
      '/api/v1/facilities/{id}/safety-gate': { post: { summary: 'Run 5-Hard-Block Electrolyzer/Safety-PLC/ATEX/SAE-J2601 Gate & issue H2SG1 certificate' } },
      '/api/v1/facilities/{id}/firmware-gate': { post: { summary: 'Run Signed Firmware OTA Gate (SBOM, HIL ESD, N2-inerted state, 2FA dual-control) & issue H2FW1 certificate' } },
      '/api/v1/facilities/{id}/rfnbo-batches': {
        get: { summary: 'List RFNBO / IRA 45V telemetry batches' },
        post: { summary: 'Verify hourly RFNBO / IRA 45V batch with exact BigInt math & issue H2RF1 certificate' },
      },
      '/api/v1/facilities/{id}/incidents': {
        get: { summary: 'List Hydrogen cyber-physical incidents' },
        post: { summary: 'Declare Hydrogen incident with 15m/24h/72h clocks & exact BigInt exposure, issue H2IN1 certificate' },
      },
      '/api/v1/facilities/{id}/controls': { get: { summary: 'List 18 Hydrogen OT controls (H2-01..H2-18) & compliance score' } },
      '/api/v1/facilities/{id}/controls/{controlId}': { patch: { summary: 'Assess control status with non-waivable & regression guards' } },
      '/api/v1/facilities/{id}/waivers': { post: { summary: 'Issue time-bound waiver (blocked on H2-01..H2-04 safety invariants) & H2WV1 certificate' } },
      '/api/v1/facilities/{id}/vendors': { post: { summary: 'Register electrolyzer/compressor/dispenser OEM attestation & issue H2VN1 certificate' } },
      '/api/v1/facilities/{id}/audit-pack': { post: { summary: 'Generate signed H2PA1 compliance audit pack certificate' } },
      '/api/v1/facilities/{id}/dossier.html': { get: { summary: 'Render printable A4 HTML compliance dossier (SHA-256 CSP)' } },
      '/api/v1/exports/controls.csv': { get: { summary: 'Export OWASP formula-neutralized UTF-8 BOM controls CSV' } },
      '/api/v1/exports/rfnbo.csv': { get: { summary: 'Export OWASP formula-neutralized UTF-8 BOM RFNBO/45V CSV' } },
      '/api/v1/vault/evidence': {
        get: { summary: 'List encrypted 10-year vault evidence items' },
        post: { summary: 'Store AES-256-GCM AAD evidence item (>=3,652-day retention)' },
      },
      '/api/v1/vault/evidence/{id}': { get: { summary: 'Decrypt & verify SHA-256 of vault evidence item' } },
      '/api/v1/vault/evidence/{id}/legal-hold': { patch: { summary: 'Toggle Legal Hold with AAD re-encryption' } },
      '/api/v1/vault/evidence/{id}/shred': { post: { summary: 'Cryptographically shred evidence (Dual-Control + 2FA required during retention)' } },
      '/api/v1/vault/rotate-kek': { post: { summary: 'Rotate vault master KEK & re-wrap all active evidence' } },
      '/api/v1/certificates/verify': { post: { summary: 'Offline-verify any H2SecForge Ed25519 certificate against JWKS', security: [] } },
      '/api/v1/keys/rotate': { post: { summary: 'Rotate Ed25519 signing key while keeping retired keys in JWKS' } },
      '/api/v1/emergency-freeze': { post: { summary: 'Toggle Global Emergency Plant Change Freeze Kill-Switch' } },
      '/api/v1/portal/tokens': { post: { summary: 'Issue PIN-gated zero-leakage Regulator/Notified-Body H2PT1 portal token' } },
      '/api/v1/portal/tokens/{jti}/revoke': { post: { summary: 'Revoke portal token JTI immediately' } },
      '/api/v1/portal/view': { post: { summary: 'Authenticate with H2PT1 token + PIN for zero-leakage regulator snapshot', security: [] } },
      '/api/v1/webhooks': {
        get: { summary: 'List SSRF-hardened webhooks (secrets redacted)' },
        post: { summary: 'Register SSRF-hardened HMAC-SHA256 webhook' },
      },
      '/api/v1/webhooks/{id}/rotate': { post: { summary: 'Rotate webhook secret with dual-secret grace window' } },
      '/api/v1/audit/verify': { get: { summary: 'Verify tamper-evident SHA-256 audit hash chain' } },
      '/api/v1/stream': { get: { summary: 'Real-time Server-Sent Events (SSE) compliance telemetry stream' } },
      '/api/v1/widget/{facilityId}': { get: { summary: 'Public zero-leakage facility trust badge status JSON', security: [] } },
    },
  };
}
