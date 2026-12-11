import { sanitizeHostHeader } from './security.js';

export function buildOpenApiSpec(hostHeader) {
  const safeHost = sanitizeHostHeader(hostHeader, 'localhost:4186');
  return {
    openapi: '3.1.0',
    info: {
      title: 'DroneSecForge Commercial UAS, BVLOS & eVTOL Cybersecurity Compliance API',
      version: '1.1.0',
      description: 'Self-Hosted FAA Part 89/107/108/135, NDAA §848/ASDA, EASA SORA 2.5 / U-Space EU 2021/664 & DO-326A Compliance Studio API.',
    },
    servers: [{ url: `http://${safeHost}` }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'x-api-key' },
        RoleHeader: { type: 'apiKey', in: 'header', name: 'x-role' },
      },
    },
    security: [{ ApiKeyAuth: [] }],
    paths: {
      '/api/v1/health': { get: { summary: 'Service health & readiness probe', responses: { '200': { description: 'Healthy' } } } },
      '/.well-known/jwks.json': { get: { summary: 'Public Ed25519 JWKS for offline certificate verification', responses: { '200': { description: 'JWKS' } } } },
      '/api/v1/overview': { get: { summary: 'Fleet compliance KPI overview & readiness summary', responses: { '200': { description: 'Overview payload' } } } },
      '/api/v1/validators/check': { post: { summary: 'Validate ANSI/CTA-2063-A Serial, FAA FA/N-Number, EASA Operator ID, ICAO 24-bit Hex & FCC ID', responses: { '200': { description: 'Validation results' } } } },
      '/api/v1/sora/classify': { post: { summary: 'Compute JARUS SORA 2.5 iGRC/fGRC/ARC -> SAIL I-VI & applicable regimes', responses: { '200': { description: 'SORA classification' } } } },
      '/api/v1/fleets': {
        get: { summary: 'List registered UAS fleets', responses: { '200': { description: 'Fleets list' } } },
        post: { summary: 'Register a new UAS fleet with domain ID validation & SORA classification', responses: { '201': { description: 'Created fleet' } } },
      },
      '/api/v1/fleets/{id}/certify': { post: { summary: 'Issue Ed25519 Fleet Scope Certificate (UASC1)', responses: { '201': { description: 'UASC1 certificate' } } } },
      '/api/v1/missions': { get: { summary: 'List evaluated BVLOS flight corridor & NFZ mission authorizations', responses: { '200': { description: 'Missions list' } } } },
      '/api/v1/missions/authorize': { post: { summary: 'Evaluate exact BigInt NFZ geofence, 400ft ceiling & battery reserve corridor gate (issues UAFP1)', responses: { '201': { description: 'Corridor authorized' }, '423': { description: 'NFZ or ceiling hard block' }, '451': { description: 'Global freeze active' } } } },
      '/api/v1/gates/evaluate': { post: { summary: 'Run 5-Hard-Block Pre-Flight & NDAA/ASDA Supply-Chain Gate (issues UASG1)', responses: { '200': { description: 'Gate verdict' } } } },
      '/api/v1/firmware/evaluate': { post: { summary: 'Evaluate & approve Signed Avionics Firmware OTA Gate (451 on global freeze, issues UAFW1)', responses: { '201': { description: 'Firmware OTA approved' }, '422': { description: 'OTA gate rejected' }, '451': { description: 'Global freeze active' } } } },
      '/api/v1/telemetry/analyze': { post: { summary: 'Run exact BigInt Geodesic Anti-Spoof, Flatline Replay & C2 Jamming analysis (issues UATL1)', responses: { '200': { description: 'Telemetry verdict' } } } },
      '/api/v1/incidents': {
        get: { summary: 'List UAS cyber-physical incidents', responses: { '200': { description: 'Incidents' } } },
        post: { summary: 'Create UAS incident with 15m/24h/72h/10d/30d statutory clocks & BigInt penalty math (issues UAIN1)', responses: { '201': { description: 'Incident created' } } },
      },
      '/api/v1/vendors': {
        get: { summary: 'List avionics/BOM vendors', responses: { '200': { description: 'Vendors' } } },
        post: { summary: 'Register vendor for NDAA/ASDA screening', responses: { '201': { description: 'Vendor created' } } },
      },
      '/api/v1/vendors/{id}/attest': { post: { summary: 'Issue Ed25519 NDAA/ASDA Vendor Supply-Chain Attestation (UAVN1)', responses: { '201': { description: 'UAVN1 certificate' } } } },
      '/api/v1/controls': { get: { summary: 'List 18-control UAS compliance matrix', responses: { '200': { description: 'Controls' } } } },
      '/api/v1/waivers': { post: { summary: 'Request dual-control 2FA waiver (403 on UAS-01..UAS-04 safety invariants, issues UAWV1)', responses: { '201': { description: 'Waiver approved' }, '403': { description: 'Non-waivable safety invariant' } } } },
      '/api/v1/governance/freeze': { post: { summary: 'Toggle Global Fleet Grounding / OTA Freeze Kill-Switch (requires 2FA TOTP)', responses: { '200': { description: 'Freeze state updated' } } } },
      '/api/v1/governance/audit-pack': { post: { summary: 'Run Audit Regression Gate & issue UAPA1 Audit Pack Certificate', responses: { '201': { description: 'UAPA1 issued' }, '422': { description: 'Audit regression gate blocked' } } } },
      '/api/v1/vault': {
        get: { summary: 'List 10-year AES-256-GCM encrypted evidence records', responses: { '200': { description: 'Vault list' } } },
        post: { summary: 'Store encrypted compliance evidence under live-metadata AAD', responses: { '201': { description: 'Stored' } } },
      },
      '/api/v1/vault/rotate-kek': { post: { summary: 'Zero-downtime KEK rotation re-encrypting all vault records', responses: { '200': { description: 'KEK rotated' } } } },
      '/api/v1/certificates/crl': { get: { summary: 'Fetch public Certificate Revocation List (CRL) of revoked Ed25519 JTIs', responses: { '200': { description: 'Revoked JTI list' } } } },
      '/api/v1/certificates/{jti}/revoke': { post: { summary: 'Revoke an issued Ed25519 certificate JTI with Dual-Control 2FA TOTP', responses: { '200': { description: 'Certificate revoked' } } } },
      '/api/v1/portal/access': { post: { summary: 'PIN-gated Zero-Leakage Regulator/Auditor Portal access (UAPT1)', responses: { '200': { description: 'Scoped compliance view' } } } },
      '/api/v1/webhooks': {
        get: { summary: 'List redacted webhooks', responses: { '200': { description: 'Webhooks' } } },
        post: { summary: 'Register SSRF-hardened dual-secret HMAC-SHA256 webhook', responses: { '201': { description: 'Webhook created' } } },
      },
      '/api/v1/exports/csv/{dataset}': { get: { summary: 'Download OWASP formula-neutralized UTF-8 BOM CSV', responses: { '200': { description: 'CSV file' } } } },
      '/api/v1/exports/dossier': { get: { summary: 'Render printable A4 HTML compliance dossier (SHA-256 CSP style hash)', responses: { '200': { description: 'HTML dossier' } } } },
      '/api/v1/audit/verify': { get: { summary: 'Verify SHA-256 tamper-evident audit chain', responses: { '200': { description: 'Chain verification' } } } },
    },
  };
}
