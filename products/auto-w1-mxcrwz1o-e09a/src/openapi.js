import { sanitizeHostHeader } from './security.js';

/**
 * CCUSSecForge OpenAPI 3.1.0 Specification Builder (with Host Header Sanitization)
 */

export function buildOpenApiSpec(hostHeader) {
  const safeHost = sanitizeHostHeader(hostHeader, 'localhost:4136');
  return {
    openapi: '3.1.0',
    info: {
      title: 'CCUSSecForge API',
      version: '1.0.0',
      description:
        'Self-Hosted Carbon Capture, Utilization & Geological Storage (CCUS) EPA UIC Class VI, IRS 45Q / EU ETS MRV, Supercritical CO2 Pipeline & Induced-Seismicity OT Cybersecurity Compliance Studio.',
    },
    servers: [{ url: `http://${safeHost}` }],
    components: {
      securitySchemes: {
        BearerAuth: { type: 'http', scheme: 'bearer' },
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'x-api-key' },
      },
    },
    security: [{ BearerAuth: [] }, { ApiKeyAuth: [] }],
    paths: {
      '/health': { get: { summary: 'Health & runtime status', responses: { '200': { description: 'OK' } } } },
      '/.well-known/jwks.json': { get: { summary: 'Public Ed25519 JWKS keyset for offline certificate verification', responses: { '200': { description: 'JWKS' } } } },
      '/api/v1/dashboard': { get: { summary: 'Aggregated CCUS operator studio KPIs and live posture', responses: { '200': { description: 'Dashboard snapshot' } } } },
      '/api/v1/validators/check': { post: { summary: 'Validate US API Well Number, EPA GHGRP ID, EPA Class VI Permit, EU ETS ID & CCUS OT Asset ID', responses: { '200': { description: 'Validation result' } } } },
      '/api/v1/facilities': {
        get: { summary: 'List registered CCUS sequestration facilities', responses: { '200': { description: 'Facilities list' } } },
        post: { summary: 'Register CCUS storage hub & issue CCSC1 scope certificate', responses: { '201': { description: 'Created' } } },
      },
      '/api/v1/safety-gate/evaluate': {
        post: { summary: 'Evaluate 5-Hard-Block Wellhead/Safety-PLC/Supercritical CO2/Microseismic TLP Gate (HB-CC-01..05) & issue CCSG1', responses: { '200': { description: 'Approved' }, '423': { description: 'Hard-blocked' } } },
      },
      '/api/v1/firmware/evaluate': {
        post: { summary: 'Evaluate Signed Wellhead/SIS Firmware OTA Gate with 2FA Dual-Control & Well Shut-In Lockout (CCFW1)', responses: { '200': { description: 'Approved' }, '423': { description: 'Blocked' }, '451': { description: 'Emergency freeze active' } } },
      },
      '/api/v1/emergency-freeze': {
        post: { summary: 'Toggle Global Emergency Injection & OTA Freeze Kill-Switch (2FA TOTP protected)', responses: { '200': { description: 'Updated freeze state' } } },
      },
      '/api/v1/mrv/evaluate': {
        post: { summary: 'Evaluate Exact BigInt Subpart RR / 45Q / EU ETS Mass-Balance, Supercritical Density Spoof & Microseismic TLP Batch (CCMV1)', responses: { '200': { description: 'MRV batch result' } } },
      },
      '/api/v1/incidents': {
        get: { summary: 'List cyber-physical & CO2 release incidents', responses: { '200': { description: 'Incidents' } } },
        post: { summary: 'Log CCUS incident with 15m/1h/24h/72h/30d statutory clocks & exact BigInt exposure (CCIN1)', responses: { '201': { description: 'Created' } } },
      },
      '/api/v1/controls/{facilityId}': {
        get: { summary: 'Compute 18-control readiness posture & audit regression status', responses: { '200': { description: 'Posture' } } },
      },
      '/api/v1/controls/{facilityId}/{controlId}': {
        put: { summary: 'Update control status (CC-01..CC-18)', responses: { '200': { description: 'Updated' } } },
      },
      '/api/v1/waivers': {
        post: { summary: 'Issue time-bound 2FA waiver (CC-01..CC-04 non-waivable -> 403) & sign CCWV1', responses: { '201': { description: 'Waiver created' }, '403': { description: 'Non-waivable invariant' } } },
      },
      '/api/v1/attestations/{facilityId}': {
        post: { summary: 'Issue signed CCPA1 Compliance Posture Attestation (blocked on audit regression)', responses: { '201': { description: 'Attestation issued' }, '423': { description: 'Audit regression block' } } },
      },
      '/api/v1/vault': {
        get: { summary: 'List sanitized 20-year AES-256-GCM evidence vault records', responses: { '200': { description: 'Vault metadata list' } } },
        post: { summary: 'Seal evidence in 20-year (>=7,305d) Live-Metadata AAD AES-256-GCM vault & sign CCVN1', responses: { '201': { description: 'Sealed' } } },
      },
      '/api/v1/vault/{id}/unseal': { post: { summary: 'Unseal and verify AES-256-GCM live-AAD evidence payload', responses: { '200': { description: 'Decrypted payload' } } } },
      '/api/v1/vault/{id}/legal-hold': { post: { summary: 'Update Legal Hold flag with live-AAD re-encryption', responses: { '200': { description: 'Updated' } } } },
      '/api/v1/vault/{id}/shred': { post: { summary: '2FA cryptographic shred (blocked if legalHold=true or retention active)', responses: { '200': { description: 'Shredded' }, '423': { description: 'Locked' } } } },
      '/api/v1/vault/rotate-kek': { post: { summary: 'Zero-downtime Vault KEK rotation', responses: { '200': { description: 'Rotated' } } } },
      '/api/v1/keys/rotate': { post: { summary: 'Rotate active Ed25519 signing key while keeping retired keys in JWKS', responses: { '200': { description: 'Rotated' } } } },
      '/api/v1/certificates/verify': { post: { summary: 'Offline-style Ed25519 certificate verification against JWKS & revocation list', responses: { '200': { description: 'Verification verdict' } } } },
      '/api/v1/portal/sessions': { post: { summary: 'Create PIN-gated Zero-Leakage EPA/45Q/EU Regulator Portal Session', responses: { '201': { description: 'Session created' } } } },
      '/api/v1/portal/auth': { post: { summary: 'Authenticate regulator PIN & issue short-lived CCPT1 session token', responses: { '200': { description: 'Token issued' } } } },
      '/api/v1/portal/view': { get: { summary: 'Zero-leakage read-only regulator view (requires CCPT1 bearer token)', responses: { '200': { description: 'Regulator snapshot' } } } },
      '/api/v1/portal/sessions/{id}/revoke': { post: { summary: 'Instantly revoke regulator portal session JTI', responses: { '200': { description: 'Revoked' } } } },
      '/api/v1/webhooks': {
        get: { summary: 'List redacted webhooks', responses: { '200': { description: 'Webhooks' } } },
        post: { summary: 'Register SSRF-hardened HMAC-SHA256 webhook', responses: { '201': { description: 'Registered' } } },
      },
      '/api/v1/webhooks/{id}/rotate': { post: { summary: 'Zero-downtime dual-secret webhook rotation', responses: { '200': { description: 'Rotated' } } } },
      '/api/v1/webhooks/dispatch-test': { post: { summary: 'Dispatch signed test event with dual HMAC headers', responses: { '200': { description: 'Dispatched' } } } },
      '/api/v1/exports/{type}.csv': { get: { summary: 'Download OWASP formula-neutralized UTF-8 BOM CSV (facilities|mrv|incidents|audit)', responses: { '200': { description: 'CSV' } } } },
      '/api/v1/dossier/{facilityId}': { get: { summary: 'Render printable A4 HTML regulatory dossier with SHA-256 CSP style hash', responses: { '200': { description: 'HTML' } } } },
      '/api/v1/audit/verify': { get: { summary: 'Verify tamper-evident SHA-256 audit hash chain integrity', responses: { '200': { description: 'Audit verification' } } } },
      '/api/v1/events': { get: { summary: 'Subscribe to real-time SSE telemetry stream', responses: { '200': { description: 'text/event-stream' } } } },
    },
  };
}
