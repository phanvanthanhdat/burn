import { sanitizeHostHeader } from './security.js';

export function buildOpenApiSpec(hostHeader) {
  const safeHost = sanitizeHostHeader(hostHeader, '127.0.0.1:4134');
  return {
    openapi: '3.1.0',
    info: {
      title: 'RigSecForge Offshore Drilling, FPSO & Subsea OT Compliance API',
      version: '1.0.0',
      description:
        'Self-Hosted BSEE 30 CFR 250 SEMS, USCG MODU, Norway Havtil/NOROG 104, UK HSE OSCR 2015, API STD 53 BOP & IEC 62443 OT Compliance API.',
    },
    servers: [{ url: `http://${safeHost}` }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
      },
    },
    security: [{ ApiKeyAuth: [] }],
    paths: {
      '/api/v1/health': { get: { summary: 'Health & Emergency Freeze status', security: [] } },
      '/.well-known/jwks.json': { get: { summary: 'Public Ed25519 JWKS verification keyset', security: [] } },
      '/api/v1/openapi.json': { get: { summary: 'OpenAPI 3.1 specification', security: [] } },
      '/api/v1/certs/verify': { post: { summary: 'Verify Ed25519 RigSecForge certificate token', security: [] } },
      '/api/v1/widget/{facilityId}': { get: { summary: 'Public zero-leakage trust badge telemetry', security: [] } },
      '/api/v1/portal/inspect': { post: { summary: 'Zero-Leakage Regulator Portal inspection (RGPT1 + PIN)', security: [] } },
      '/api/v1/events': { get: { summary: 'Real-time Server-Sent Events (SSE) telemetry stream' } },
      '/api/v1/facilities': {
        get: { summary: 'List offshore drilling rigs, FPSOs & platforms' },
        post: { summary: 'Register offshore unit with validated identifiers & RGSC1 cert' },
      },
      '/api/v1/facilities/{facilityId}': { get: { summary: 'Get single offshore facility and posture' } },
      '/api/v1/gates/safety-plc': { post: { summary: 'Evaluate 5-Hard-Block BOP/Safety-PLC Gate & sign RGSG1' } },
      '/api/v1/gates/firmware-ota': { post: { summary: 'Evaluate Signed BOP/ESD Firmware OTA Gate & sign RGFW1' } },
      '/api/v1/emergency-freeze': { post: { summary: 'Toggle Global Offshore Emergency Freeze (2FA TOTP, HTTP 451)' } },
      '/api/v1/telemetry/offshore': { post: { summary: 'Exact BigInt BOP Accumulator, Kick & H2S/IGS telemetry' } },
      '/api/v1/incidents': {
        get: { summary: 'List recorded offshore cyber-physical incidents' },
        post: { summary: 'Log offshore cyber-physical incident & compute SLA/Exposure' },
      },
      '/api/v1/controls/{facilityId}': { get: { summary: 'Get 18-control compliance posture' } },
      '/api/v1/controls/{facilityId}/{controlId}': { patch: { summary: 'Update individual control compliance state' } },
      '/api/v1/waivers': {
        get: { summary: 'List risk waivers' },
        post: { summary: 'Issue 2FA TOTP waiver (HTTP 403 on RIG-01..RIG-04)' },
      },
      '/api/v1/vendors': {
        get: { summary: 'List drilling contractor & BOP OEM attestations' },
        post: { summary: 'Attest contractor/OEM & sign RGVN1 certificate' },
      },
      '/api/v1/vault/evidence': {
        get: { summary: 'List 15-year AES-256-GCM vault evidence summaries' },
        post: { summary: 'Seal new evidence with Live-Metadata AAD' },
      },
      '/api/v1/vault/evidence/{evidenceId}/unseal': { get: { summary: 'Unseal & verify AES-256-GCM Live-Metadata AAD' } },
      '/api/v1/vault/evidence/{evidenceId}/legal-hold': { post: { summary: 'Toggle Legal Hold with AAD re-encryption' } },
      '/api/v1/vault/evidence/{evidenceId}/shred': { post: { summary: 'Dual-Control 2FA shred (HTTP 423 if Legal Hold)' } },
      '/api/v1/vault/rotate-kek': { post: { summary: 'Zero-downtime Vault KEK rotation & re-encryption' } },
      '/api/v1/keys/rotate': { post: { summary: 'Rotate Ed25519 JWKS signing key' } },
      '/api/v1/portal/tokens': {
        get: { summary: 'List regulator portal tokens' },
        post: { summary: 'Issue RGPT1 regulator portal token with PBKDF2 PIN' },
      },
      '/api/v1/portal/tokens/{portalId}/revoke': { post: { summary: 'Revoke regulator portal token & JTI' } },
      '/api/v1/audit-pack/{facilityId}': { post: { summary: 'Sign executive RGPA1 audit pack certificate' } },
      '/api/v1/dossier/{facilityId}': { get: { summary: 'Printable A4 HTML regulatory dossier (SHA-256 CSP)' } },
      '/api/v1/exports/csv': { get: { summary: 'OWASP formula-neutralized UTF-8 BOM CSV exports' } },
      '/api/v1/audit-chain': { get: { summary: 'Verify & retrieve SHA-256 tamper-evident audit chain' } },
      '/api/v1/webhooks': {
        get: { summary: 'List SSRF-hardened webhooks (secrets redacted)' },
        post: { summary: 'Register SSRF-hardened HMAC-SHA256 webhook' },
      },
      '/api/v1/webhooks/{webhookId}/rotate-secret': { post: { summary: 'Dual-secret webhook rotation' } },
      '/api/v1/webhooks/test-dispatch': { post: { summary: 'Simulate signed webhook dispatch' } },
    },
  };
}
