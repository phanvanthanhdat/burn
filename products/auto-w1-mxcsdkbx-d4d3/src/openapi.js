import { sanitizeHostHeader } from './security.js';

/**
 * LNGSecForge OpenAPI 3.1.0 Specification Generator (with Host header sanitization).
 */

export function buildOpenApiSpec(hostHeader) {
  const safeHost = sanitizeHostHeader(hostHeader, 'localhost:4132');
  return {
    openapi: '3.1.0',
    info: {
      title: 'LNGSecForge API',
      version: '1.0.0',
      description:
        'Self-Hosted LNG Liquefaction, FSRU Regasification & Cryogenic Marine Terminal OT Cybersecurity Compliance Studio (PHMSA 49 CFR 193, USCG 33 CFR 127, NFPA 59A, EN 1473, SIGTTO SSL, EU NIS2/CER/Methane Reg).',
    },
    servers: [{ url: `http://${safeHost}`, description: 'Self-Hosted LNGSecForge Instance' }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
        PortalBearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'LNPT1' },
      },
    },
    security: [{ ApiKeyAuth: [] }],
    paths: {
      '/api/v1/health': { get: { summary: 'System health, audit chain status & emergency freeze state', security: [] } },
      '/.well-known/jwks.json': { get: { summary: 'Ed25519 JWKS public keyset for offline verification', security: [] } },
      '/api/v1/validators/check': { post: { summary: 'Validate PHMSA LNG ID, FERC Docket, USCG 127 ID, IMO Mod-10, ENTSO-G EIC Mod-37 & Asset ID' } },
      '/api/v1/facilities': { get: { summary: 'List LNG terminals & FSRUs' }, post: { summary: 'Register LNG facility with deterministic scope classification & LNSC1 cert' } },
      '/api/v1/gates/safety-plc': { post: { summary: 'Evaluate 5-Hard-Block Safety-PLC / SIGTTO SSL / Tank Rollover Gate & issue LNSG1 cert' } },
      '/api/v1/gates/firmware-ota': { post: { summary: 'Evaluate Signed Cryogenic Firmware OTA Gate (423 Blocked / 451 Frozen) & issue LNFW1 cert' } },
      '/api/v1/emergency-freeze': { get: { summary: 'Get Global Emergency Freeze Kill-Switch state' }, post: { summary: 'Toggle Global Emergency Freeze Kill-Switch (Dual-Control 2FA TOTP)' } },
      '/api/v1/telemetry/cryogenic': { post: { summary: 'Evaluate Cryogenic Physics, Tank Rollover, Replay-Freeze Tamper & EU Methane Reg & issue LNCR1 cert' } },
      '/api/v1/incidents': { get: { summary: 'List cyber-physical & LNG release incidents' }, post: { summary: 'Record LNG incident with statutory 15m/1h/24h/72h/30d clocks, BigInt penalties & LNIN1 cert' } },
      '/api/v1/controls/{facilityId}': { get: { summary: 'Get 18-control compliance posture & Audit Regression Gate' }, patch: { summary: 'Update control status' } },
      '/api/v1/waivers': { get: { summary: 'List waivers' }, post: { summary: 'Issue Dual-Control 2FA Waiver (LNG-01..LNG-04 non-waivable -> HTTP 403) & LNWV1 cert' } },
      '/api/v1/vendors': { get: { summary: 'List cryogenic EPC / Loading-Arm OEM vendor attestations' }, post: { summary: 'Record vendor attestation & issue LNVN1 cert' } },
      '/api/v1/audit-pack/{facilityId}': { post: { summary: 'Issue Executive Audit Pack LNPA1 certificate (gated by Audit Regression Gate)' } },
      '/api/v1/vault/evidence': { get: { summary: 'List 15-year AES-256-GCM vault entries' }, post: { summary: 'Seal new evidence with Live-Metadata AAD' } },
      '/api/v1/vault/evidence/{id}/unseal': { get: { summary: 'Unseal & verify Live-Metadata AAD' } },
      '/api/v1/vault/evidence/{id}/legal-hold': { post: { summary: 'Toggle Legal Hold with AAD re-encryption' } },
      '/api/v1/vault/evidence/{id}/shred': { post: { summary: 'Dual-Control 2FA cryptographic shred (blocked if Legal Hold active)' } },
      '/api/v1/vault/rotate-kek': { post: { summary: 'Zero-downtime KEK rotation re-encrypting all live vault entries' } },
      '/api/v1/certs/verify': { post: { summary: 'Verify any LNGSecForge Ed25519 certificate offline against JWKS', security: [] } },
      '/api/v1/certs/rotate-key': { post: { summary: 'Rotate active Ed25519 signing key while keeping historical keys in JWKS' } },
      '/api/v1/portal/tokens': { get: { summary: 'List Regulator Portal grants' }, post: { summary: 'Issue Zero-Leakage PIN-gated Regulator Portal token (LNPT1)' } },
      '/api/v1/portal/tokens/{jti}/revoke': { post: { summary: 'Instant JTI revocation of Regulator Portal token' } },
      '/api/v1/portal/view': { post: { summary: 'PIN-verified Regulator Portal scoped view (zero cross-facility leakage)', security: [{ PortalBearerAuth: [] }] } },
      '/api/v1/webhooks': { get: { summary: 'List SSRF-hardened webhooks (secrets redacted)' }, post: { summary: 'Register SSRF-hardened HMAC-SHA256 webhook' } },
      '/api/v1/webhooks/{id}/rotate-secret': { post: { summary: 'Rotate webhook secret into dual-secret transition mode' } },
      '/api/v1/export/dossier/{facilityId}': { get: { summary: 'Printable A4 HTML Regulatory Dossier (dynamic SHA-256 CSP style hash)' } },
      '/api/v1/export/csv/{type}': { get: { summary: 'OWASP formula-neutralized UTF-8 BOM CSV export (facilities|controls|incidents|audit)' } },
      '/api/v1/events': { get: { summary: 'Real-time Server-Sent Events (SSE) stream' } },
    },
  };
}
