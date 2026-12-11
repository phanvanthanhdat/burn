import { sanitizeHostHeader } from './security.js';

/**
 * OpenAPI 3.1.0 Specification Generator for PQCForge with Host Header Sanitization.
 */
export function buildOpenApiSpec(hostHeader, protocol = 'http') {
  const safeHost = sanitizeHostHeader(hostHeader, '127.0.0.1:4135');
  const safeProto = protocol === 'https' ? 'https' : 'http';

  return {
    openapi: '3.1.0',
    info: {
      title: 'PQCForge — Post-Quantum Cryptography (PQC) Migration & CBOM Compliance API',
      version: '1.0.0',
      description:
        'Self-Hosted Post-Quantum Cryptography (PQC) Migration, CycloneDX 1.6 CBOM Inventory, NSA CNSA 2.0 / NIST FIPS 203-204-205 / NIST IR 8547 / EU PQC Roadmap Compliance Studio, Mosca HNDL Risk Engine, TLS/PKI/HSM Quantum-Readiness Gate & Zero-Leakage Auditor Portal.',
    },
    servers: [
      {
        url: `${safeProto}://${safeHost}`,
        description: 'Active PQCForge Node Instance',
      },
    ],
    components: {
      securitySchemes: {
        ApiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-API-Key',
        },
        BearerAuth: {
          type: 'http',
          scheme: 'bearer',
        },
      },
    },
    paths: {
      '/health': {
        get: { summary: 'Health & runtime readiness probe', responses: { 200: { description: 'OK' } } },
      },
      '/.well-known/jwks.json': {
        get: { summary: 'Public Ed25519 JWKS keyset for offline certificate verification', responses: { 200: { description: 'JWKS' } } },
      },
      '/api/v1/summary': {
        get: { summary: 'Portfolio-wide PQC readiness KPIs & telemetry', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Summary' } } },
      },
      '/api/v1/certs/verify': {
        post: { summary: 'Verify any PQCForge Ed25519 certificate token (PQSC1..PQPT1)', responses: { 200: { description: 'Verification result' } } },
      },
      '/api/v1/keys/rotate': {
        post: { summary: 'Rotate active Ed25519 signing key while retaining retired public keys in JWKS', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Rotated' } } },
      },
      '/api/v1/validate/oid': {
        post: { summary: 'Validate ITU-T X.660 ASN.1 OID and resolve NIST FIPS 203/204/205 & CNSA 2.0 classification', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'OID validation' } } },
      },
      '/api/v1/validate/fips140': {
        post: { summary: 'Validate NIST CMVP FIPS 140-3 or CAVP module certificate identifier', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'FIPS validation' } } },
      },
      '/api/v1/validate/lei': {
        post: { summary: 'Validate ISO 17442 LEI Mod-97-10 check digits', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'LEI validation' } } },
      },
      '/api/v1/validate/cbom-ref': {
        post: { summary: 'Validate CycloneDX 1.6 CBOM asset reference', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'CBOM ref validation' } } },
      },
      '/api/v1/inspect/x509': {
        post: { summary: 'Inspect X.509 PEM certificate for Shor quantum vulnerability & CA/B lifespan compliance', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'X.509 inspection' } } },
      },
      '/api/v1/profiles': {
        get: { summary: 'List PQC migration profiles', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Profiles list' } } },
        post: { summary: 'Create PQC profile, classify CNSA 2.0 / NIST IR 8547 / EU PQC tier, and issue PQSC1 cert', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Created' } } },
      },
      '/api/v1/profiles/{id}/cbom': {
        get: { summary: 'Compile CycloneDX 1.6 CBOM JSON document with readiness metrics', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'CycloneDX 1.6 CBOM' } } },
      },
      '/api/v1/profiles/{id}/cbom/assets': {
        post: { summary: 'Register cryptographic asset into profile CBOM', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Asset added' } } },
      },
      '/api/v1/cbom/analyze': {
        post: { summary: 'Analyze an external CycloneDX 1.6 CBOM JSON payload for Shor/Grover vulnerabilities', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Analysis' } } },
      },
      '/api/v1/profiles/{id}/mosca': {
        post: { summary: 'Run Mosca Theorem (X+Y>Z) HNDL risk & BigInt exposure analysis and issue PQCB1 cert', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Mosca result' } } },
      },
      '/api/v1/profiles/{id}/gates/release': {
        post: { summary: 'Evaluate 5-Hard-Block PQC & Crypto-Agility Release Gate and issue PQGT1 cert', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Gate verdict' } } },
      },
      '/api/v1/profiles/{id}/gates/artifact': {
        post: { summary: 'Evaluate Signed PQC Firmware/Software Artifact Gate (ML-DSA/SLH-DSA/LMS) and issue PQFW1 cert', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Artifact verdict' } } },
      },
      '/api/v1/profiles/{id}/gates/freeze': {
        post: { summary: 'Toggle Emergency PQC Release Freeze Kill-Switch', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Freeze updated' } } },
      },
      '/api/v1/profiles/{id}/controls': {
        get: { summary: 'Get 18-control PQC compliance matrix and regression gate state', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Controls' } } },
      },
      '/api/v1/profiles/{id}/controls/{controlId}': {
        put: { summary: 'Update control status/evidence and optionally lock regression baseline', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Control updated' } } },
      },
      '/api/v1/profiles/{id}/waivers': {
        post: { summary: 'Issue Dual-Control 2FA TOTP PQC risk waiver (PQWV1); blocks non-waivable invariants', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Waiver issued' } } },
      },
      '/api/v1/profiles/{id}/vendors': {
        get: { summary: 'List vendor / HSM / subprocessor PQC readiness records', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Vendors' } } },
        post: { summary: 'Assess vendor / HSM PQC readiness and issue PQVN1 cert', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Vendor assessed' } } },
      },
      '/api/v1/profiles/{id}/incidents': {
        get: { summary: 'List cryptographic incidents', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Incidents' } } },
        post: { summary: 'Log cryptographic incident (1h/24h/72h deadlines + BigInt exposure) and issue PQIN1 cert', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Incident logged' } } },
      },
      '/api/v1/vault': {
        get: { summary: 'List 10-year AES-256-GCM AAD Evidence Vault artifact metadata', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Vault list' } } },
        post: { summary: 'Seal cryptographic evidence in 10-year AES-256-GCM live-metadata AAD vault', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Sealed' } } },
      },
      '/api/v1/vault/{id}/decrypt': {
        get: { summary: 'Decrypt and verify live-metadata AAD integrity of a vaulted artifact', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Decrypted payload' } } },
      },
      '/api/v1/vault/{id}/legal-hold': {
        patch: { summary: 'Toggle Legal Hold with full AAD re-encryption', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Updated' } } },
      },
      '/api/v1/vault/rotate-kek': {
        post: { summary: 'Zero-downtime Vault KEK rotation re-encrypting all sealed artifacts', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'KEK rotated' } } },
      },
      '/api/v1/vault/{id}': {
        delete: { summary: 'Dual-Control 2FA TOTP shred (blocked with HTTP 423 if Legal Hold active)', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Shredded' }, 423: { description: 'Legal Hold active' } } },
      },
      '/api/v1/profiles/{id}/audit-pack': {
        post: { summary: 'Generate Executive PQC Audit Pack and issue PQPA1 cert', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Audit pack' } } },
      },
      '/api/v1/profiles/{id}/dossier.html': {
        get: { summary: 'Printable A4 HTML Executive Dossier with strict SHA-256 CSP style hash', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'HTML Dossier' } } },
      },
      '/api/v1/profiles/{id}/export.csv': {
        get: { summary: 'OWASP formula-neutralized CSV export (cbom|controls|vendors|incidents)', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'CSV' } } },
      },
      '/api/v1/webhooks': {
        get: { summary: 'List registered webhooks (secrets redacted)', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Webhooks' } } },
        post: { summary: 'Register SSRF-hardened HMAC-SHA256 signed webhook', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Webhook created' } } },
      },
      '/api/v1/profiles/{id}/portal-tokens': {
        post: { summary: 'Issue Zero-Leakage Auditor / CISO Portal token (PQPT1)', security: [{ ApiKeyAuth: [] }], responses: { 201: { description: 'Portal token' } } },
      },
      '/api/v1/portal-tokens/{jti}/revoke': {
        post: { summary: 'Revoke a Zero-Leakage Portal token by JTI', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Revoked' } } },
      },
      '/api/v1/portal/view': {
        get: { summary: 'Read-only Zero-Leakage Auditor/CISO Portal data endpoint', responses: { 200: { description: 'Redacted portal payload' } } },
      },
      '/api/v1/audit': {
        get: { summary: 'Read tamper-evident SHA-256 hash-chained audit log', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Audit log' } } },
      },
      '/api/v1/audit/verify': {
        get: { summary: 'Cryptographically verify entire SHA-256 audit chain integrity', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'Chain verification' } } },
      },
      '/api/v1/events': {
        get: { summary: 'Real-time Server-Sent Events (SSE) telemetry stream', security: [{ ApiKeyAuth: [] }], responses: { 200: { description: 'SSE stream' } } },
      },
    },
  };
}
