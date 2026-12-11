import { sanitizeHostHeader } from './security.js';

/**
 * HydroSecForge Dynamic OpenAPI 3.1 Specification Generator
 * Sanitizes untrusted Host headers to prevent Host Header Injection.
 */
export function buildOpenApiSpec(hostHeader) {
  const safeHost = sanitizeHostHeader(hostHeader, 'localhost:4135');
  return {
    openapi: '3.1.0',
    info: {
      title: 'HydroSecForge API',
      version: '1.0.0',
      description:
        'Self-Hosted Hydroelectric Dam, Pumped-Storage Hydropower (PSH) & Spillway Gate OT Cybersecurity, Safety-PLC Air-Gap, FERC Part 12D / ICOLD / NERC CIP & Reservoir Instrumentation Integrity Compliance Studio.',
    },
    servers: [{ url: `http://${safeHost}`, description: 'HydroSecForge Instance' }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'x-api-key' },
      },
    },
    security: [{ ApiKeyAuth: [] }],
    paths: {
      '/api/health': { get: { summary: 'System health, emergency freeze state & audit chain status' } },
      '/.well-known/jwks.json': { get: { summary: 'Public Ed25519 JWKS for offline certificate verification' } },
      '/api/validators/check': { post: { summary: 'Validate USACE NIDID, FERC P-Number, ICOLD ID, ENTSO-E Mod-37 EIC, EIA Plant Code & Hydro Asset ID' } },
      '/api/dams': {
        get: { summary: 'List registered hydroelectric dams & pumped-storage facilities' },
        post: { summary: 'Register a hydroelectric dam & issue HYSC1 regulatory scope certificate' },
      },
      '/api/dams/{id}/safety-gate': { post: { summary: 'Evaluate 5-Hard-Block Spillway Gate, Governor & Penstock Safety-PLC Air-Gap Gate (issues HYSG1)' } },
      '/api/dams/{id}/telemetry': { post: { summary: 'Evaluate BigInt hydraulic power physics & piezometer/seepage/spillway integrity (issues HYTI1)' } },
      '/api/dams/{id}/controls/{controlId}': { put: { summary: 'Assess compliance control HY-01..HY-18 with automatic regression detection' } },
      '/api/dams/{id}/waivers': { post: { summary: 'Request time-bounded compensating waiver (HY-01..HY-04 non-waivable HTTP 403; issues HYWV1)' } },
      '/api/dams/{id}/posture': { get: { summary: 'Get 18-control compliance posture, audit regression gate & HYPA1 attestation' } },
      '/api/dams/{id}/dossier': { get: { summary: 'Printable A4 HTML regulatory dossier (SHA-256 CSP style hash)' } },
      '/api/firmware/releases': {
        get: { summary: 'List firmware/PLC-logic OTA releases' },
        post: { summary: 'Evaluate Signed Hydro PLC/Governor Firmware OTA Release Gate (HTTP 423/451; issues HYFW1)' },
      },
      '/api/emergency-freeze': { post: { summary: 'Toggle Global Hydro OT Emergency Freeze Kill-Switch (HTTP 451 gate)' } },
      '/api/incidents': {
        get: { summary: 'List hydro cyber-physical & EAP incidents' },
        post: { summary: 'Create cyber-physical / EAP incident with 15m/1h/24h/72h/30d clocks & BigInt financial exposure (issues HYIN1)' },
      },
      '/api/vault/evidence': {
        get: { summary: 'List 15-year AES-256-GCM sealed evidence metadata' },
        post: { summary: 'Seal evidence with >=5,479-day retention & live-metadata AAD (issues HYVN1)' },
      },
      '/api/vault/evidence/{id}/unseal': { post: { summary: 'Decrypt & verify AES-256-GCM live-metadata AAD evidence payload' } },
      '/api/vault/evidence/{id}/legal-hold': { post: { summary: 'Toggle Legal Hold with live AAD re-sealing' } },
      '/api/vault/evidence/{id}/shred': { post: { summary: '2FA-verified cryptographic shred (only after retention expiry & legalHold=false)' } },
      '/api/vault/rotate-kek': { post: { summary: 'Rotate AES-256-GCM master KEK and transparently re-wrap all DEKs' } },
      '/api/keys/rotate': { post: { summary: 'Rotate Ed25519 JWKS signing key while preserving retired public keys for offline verification' } },
      '/api/certificates/verify': { post: { summary: 'Verify any Ed25519 certificate (HYSC1..HYPA1/HYPT1) against JWKS & revocation list' } },
      '/api/portal/sessions': { post: { summary: 'Create PIN-gated Zero-Leakage Regulator / FERC Independent Consultant Portal session' } },
      '/api/portal/login': { post: { summary: 'Exchange portal session ID + PIN for HYPT1 scoped regulator token' } },
      '/api/portal/sessions/{jti}/revoke': { post: { summary: 'Instantly revoke a HYPT1 portal token by JTI' } },
      '/api/portal/view': { get: { summary: 'Read Zero-Leakage regulator view using x-portal-token' } },
      '/api/webhooks': {
        get: { summary: 'List SSRF-hardened webhooks (secrets redacted)' },
        post: { summary: 'Register SSRF-hardened HMAC-SHA256 webhook' },
      },
      '/api/webhooks/{id}/rotate': { post: { summary: 'Rotate webhook secret with zero-downtime dual-secret signing' } },
      '/api/audit/verify': { get: { summary: 'Verify SHA-256 hash-chained tamper-evident audit ledger' } },
      '/api/exports/dams.csv': { get: { summary: 'OWASP formula-neutralized UTF-8 BOM CSV export of hydro facilities' } },
      '/api/exports/incidents.csv': { get: { summary: 'OWASP formula-neutralized UTF-8 BOM CSV export of incidents' } },
      '/api/exports/controls/{damId}.csv': { get: { summary: 'OWASP formula-neutralized UTF-8 BOM CSV export of 18-control posture' } },
      '/api/events/stream': { get: { summary: 'Real-time Server-Sent Events (SSE) stream' } },
    },
  };
}
