'use strict';

function buildOpenApiSpec(serverUrl = 'http://127.0.0.1:4126') {
  return {
    openapi: '3.1.0',
    info: {
      title: 'RoboSecForge API',
      version: '1.2.0',
      summary: 'EU Machinery Regulation (EU 2023/1230), ISO 10218-1/2:2025 & ISO/TS 15066 Robotics Safety-PLC Cybersecurity Compliance Studio',
      description:
        'Self-hosted compliance gate, Safety-PLC STO/SLS air-gap verifier, ISO/TS 15066 & ISO 13855 engineering calculator, 10-year Annex IV Technical File AES-256-GCM vault, dual-control Ed25519 attestation studio, and zero-leakage Notified-Body portal.',
      license: { name: 'Proprietary Commercial License' },
    },
    servers: [{ url: serverUrl }],
    components: {
      securitySchemes: {
        ApiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-API-Key',
        },
        PortalBearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'RBXP1',
        },
        PortalHeaderAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-Portal-Token',
        },
      },
      schemas: {
        ErrorResponse: {
          type: 'object',
          properties: {
            error: { type: 'string' },
            message: { type: 'string' },
          },
          required: ['error', 'message'],
        },
        SafetyEnvelopeRequest: {
          type: 'object',
          properties: {
            bodyRegion: { type: 'string', example: 'HANDS_FINGERS' },
            contactMode: { type: 'string', enum: ['QUASI_STATIC', 'TRANSIENT'] },
            safetyTier: { type: 'string', enum: ['PL_E_SIL_3', 'PL_D_SIL_2', 'PL_C_SIL_1', 'ANNEX_I_PART_A_AI_ML'] },
            humanApproachSpeedMmSec: { type: 'number', example: 1600 },
            robotSpeedMmSec: { type: 'number', example: 250 },
            systemReactionTimeMs: { type: 'number', example: 45 },
            robotStoppingTimeMs: { type: 'number', example: 120 },
            robotBrakingDistanceMm: { type: 'number', example: 65 },
            intrusionDistanceMm: { type: 'number', example: 850 },
            sensorUncertaintyMm: { type: 'number', example: 40 },
            robotPositionUncertaintyMm: { type: 'number', example: 15 },
            actualSeparationMm: { type: 'number', example: 1600 },
            measuredContactForceN: { type: 'number', example: 110 },
            measuredContactPressureNcm2: { type: 'number', example: 120 },
            collaborativeReducedSpeedMode: { type: 'boolean', example: true },
            safetyPlcPfhd: { type: 'number', example: 4.5e-8 },
          },
        },
      },
    },
    paths: {
      '/health': { get: { summary: 'Service health & standard metadata', responses: { '200': { description: 'Healthy' } } } },
      '/livez': { get: { summary: 'Kubernetes liveness probe', responses: { '200': { description: 'Alive' } } } },
      '/readyz': {
        get: {
          summary: 'Kubernetes readiness probe (verifies store & SHA-256 audit chain)',
          responses: { '200': { description: 'Ready' }, '503': { description: 'Audit chain or store not ready' } },
        },
      },
      '/.well-known/jwks.json': { get: { summary: 'Active & Previous Ed25519 OKP public keys', responses: { '200': { description: 'JWKS' } } } },
      '/metrics': { get: { summary: 'Prometheus text exposition gauges', responses: { '200': { description: 'Metrics' } } } },
      '/api/openapi.json': { get: { summary: 'OpenAPI 3.1.0 specification', responses: { '200': { description: 'OpenAPI JSON' } } } },
      '/api/widget/posture': { get: { summary: 'Public CORS-enabled posture summary for Shadow-DOM widget', responses: { '200': { description: 'Posture' } } } },
      '/api/validators/cell-id': { get: { summary: 'Validate Robot Cell / AMR Fleet ID', responses: { '200': { description: 'Valid' }, '400': { description: 'Invalid' } } } },
      '/api/validators/notified-body': { get: { summary: 'Validate EU NANDO Notified Body / US OSHA NRTL ID', responses: { '200': { description: 'Valid' }, '400': { description: 'Invalid' } } } },
      '/api/validators/safety-plc': { get: { summary: 'Validate Safety-PLC Hardware ID', responses: { '200': { description: 'Valid' }, '400': { description: 'Invalid' } } } },
      '/api/engineering/safety-envelope': {
        post: {
          summary: 'Calculate ISO/TS 15066 (SSM + PFL), ISO 13855 protective distance & ISO 13849-1 PFHd compliance',
          security: [{ ApiKeyAuth: [] }],
          requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/SafetyEnvelopeRequest' } } } },
          responses: { '200': { description: 'Engineering calculation' }, '400': { description: 'Invalid parameters' } },
        },
      },
      '/api/overview': { get: { summary: 'Portfolio posture summary & metadata', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Overview' } } } },
      '/api/cells': {
        get: { summary: 'List robot cells & AMR fleets', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Cells list' } } },
        post: { summary: 'Register robot cell / AMR fleet', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Created' }, '400': { description: 'Validation error' } } },
      },
      '/api/cells/{cellId}/certify': {
        post: {
          summary: 'Dual-control 2FA e-Sig CE-DoC certification (issues Ed25519 RBCE1)',
          security: [{ ApiKeyAuth: [] }],
          responses: { '200': { description: 'Certified' }, '401': { description: 'Bad e-Sig PIN' }, '409': { description: 'SoD violation' }, '429': { description: 'PIN locked' } },
        },
      },
      '/api/cells/{cellId}/gate': {
        get: {
          summary: 'Evaluate live commissioning gate (200 PASS, 451 BLOCKED, 423 FROZEN)',
          security: [{ ApiKeyAuth: [] }],
          responses: { '200': { description: 'PASS' }, '423': { description: 'FROZEN' }, '451': { description: 'BLOCKED' } },
        },
      },
      '/api/controls': { get: { summary: 'List 12 mandatory EU 2023/1230 & ISO 10218 controls', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Controls' } } } },
      '/api/controls/{controlId}': { patch: { summary: 'Update control status & evidence', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Updated' } } } },
      '/api/safety-assets': {
        get: { summary: 'List Safety-PLC & STO/SLS assets', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Assets' } } },
        post: { summary: 'Register Safety-PLC asset', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Created' } } },
      },
      '/api/safety-assets/{assetId}/approve': {
        post: { summary: 'Atomic pre-mutation Safety-PLC approval (issues RBPL1)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Approved' }, '409': { description: 'Gate rejected' } } },
      },
      '/api/audits': {
        get: { summary: 'List ISO 10218 / Notified-Body validation audits', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Audits' } } },
        post: { summary: 'Log safety-cyber validation audit', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Logged' } } },
      },
      '/api/audits/{auditId}/approve': {
        post: { summary: 'Approve safety validation audit (issues RBAU1)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Approved' }, '409': { description: 'Gate rejected' } } },
      },
      '/api/firmware-releases': {
        get: { summary: 'List signed Safety-PLC firmware & AI safety-envelope releases', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Releases' } } },
        post: { summary: 'Register firmware or AI safety-envelope update', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Created' } } },
      },
      '/api/firmware-releases/{releaseId}/approve': {
        post: { summary: 'Approve firmware or AI safety-envelope release (issues RBFW1)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Approved' }, '409': { description: 'Gate rejected' } } },
      },
      '/api/incidents': {
        get: { summary: 'List 24h MSA/CRA & OSHA safety-cyber incidents', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Incidents' } } },
        post: { summary: 'Open safety-cyber incident (immediately blocks gate)', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Opened' } } },
      },
      '/api/incidents/{incidentId}/close': {
        post: { summary: 'Dual-control close incident (issues RBIN1)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Closed' }, '409': { description: 'Incomplete' } } },
      },
      '/api/vendors': {
        get: { summary: 'List Robot OEMs, System Integrators & Notified Bodies', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Vendors' } } },
        post: { summary: 'Register robotics partner', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Created' } } },
      },
      '/api/vendors/{vendorId}/approve': {
        post: { summary: 'Dual-control partner approval (issues RBVN1)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Approved' } } },
      },
      '/api/waivers': {
        get: { summary: 'List compensating-control waivers', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Waivers' } } },
        post: { summary: 'Request time-bounded waiver (hard-blocks statutory EMR-COR-1, ISO-STO-1, FW-CRC-1)', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Requested' }, '403': { description: 'Non-waivable statutory control' } } },
      },
      '/api/waivers/{waiverId}/approve': {
        post: { summary: 'Dual-control waiver approval (issues RBWA1)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Approved' } } },
      },
      '/api/governance/freeze': { post: { summary: 'Activate/release global plant safety freeze (HTTP 423)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Updated' } } } },
      '/api/radar/run': { post: { summary: 'Run 24h portfolio posture radar (issues RBPR1)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Completed' } } } },
      '/api/keys/rotate': { post: { summary: 'Rotate active Ed25519 signing key (dual-key JWKS)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Rotated' } } } },
      '/api/admin/api-keys': {
        get: { summary: 'List API key identities (redacted)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Keys' } } },
        post: { summary: 'Create scoped API key identity', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Created' } } },
      },
      '/api/admin/api-keys/{keyId}/revoke': {
        post: { summary: 'Revoke API key immediately', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Revoked' }, '409': { description: 'Cannot self-revoke' } } },
      },
      '/api/vault': {
        get: { summary: 'List 10-year Annex IV Technical File vault metadata', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Vault records' } } },
        post: { summary: 'Seal Annex IV Technical File in AES-256-GCM AAD vault (120-month statutory floor)', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Sealed' } } },
      },
      '/api/vault/rotate-kek': { post: { summary: 'Rotate Vault KEK and rewrap all DEKs', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Rotated' } } } },
      '/api/vault/{recordId}/decrypt': { post: { summary: 'Decrypt Annex IV document (422 tamper, 410 shredded)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Decrypted' }, '410': { description: 'Shredded' }, '422': { description: 'Tamper detected' } } } },
      '/api/vault/{recordId}/legal-hold': { post: { summary: 'Toggle Market Surveillance legal hold', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Updated' } } } },
      '/api/vault/{recordId}/shred': { post: { summary: 'Cryptographically shred expired document (409 hold/retention)', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Shredded' }, '409': { description: 'Blocked' } } } },
      '/api/portal/invites': {
        get: { summary: 'List Notified-Body / OEM portal invites', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Invites' } } },
        post: { summary: 'Create salted-scrypt PIN-gated portal invite', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Created' } } },
      },
      '/api/portal/auth': { post: { summary: 'Authenticate external partner invite + PIN (issues RBXP1)', responses: { '200': { description: 'Authenticated' }, '401': { description: 'Invalid credentials' }, '429': { description: 'PIN locked' } } } },
      '/api/portal/summary': { get: { summary: 'Zero-leakage scoped cell summary for external partner', security: [{ PortalBearerAuth: [] }], responses: { '200': { description: 'Summary' } } } },
      '/api/portal/vendor-submission': { post: { summary: 'External OEM attestation submission (atomically pauses gate)', security: [{ PortalBearerAuth: [] }], responses: { '201': { description: 'Submitted' } } } },
      '/api/portal/revoke-jti': { post: { summary: 'Revoke portal session JTI immediately', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Revoked' } } } },
      '/api/webhooks': {
        get: { summary: 'List SSRF-hardened webhooks & delivery logs', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Webhooks' } } },
        post: { summary: 'Register SSRF-hardened HMAC webhook', security: [{ ApiKeyAuth: [] }], responses: { '201': { description: 'Created' }, '400': { description: 'SSRF blocked' } } },
      },
      '/api/webhooks/{webhookId}/rotate': { post: { summary: 'Rotate dual-secret HMAC webhook key', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Rotated' } } } },
      '/api/webhooks/deliveries/{deliveryId}/replay': { post: { summary: 'Replay webhook delivery', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Replayed' } } } },
      '/api/exports/dossier.json': { get: { summary: 'Export EU 2023/1230 Annex IV Regulatory Dossier JSON', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'JSON dossier' } } } },
      '/api/exports/dossier.html': { get: { summary: 'Export 6-Section Print-Ready A4 HTML Dossier', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'HTML dossier' } } } },
      '/api/exports/cells.csv': { get: { summary: 'Formula-safe UTF-8 BOM CSV export of robot cells', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'CSV' } } } },
      '/api/exports/safety-assets.csv': { get: { summary: 'Formula-safe UTF-8 BOM CSV export of Safety-PLCs', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'CSV' } } } },
      '/api/exports/firmware-releases.csv': { get: { summary: 'Formula-safe UTF-8 BOM CSV export of firmware releases', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'CSV' } } } },
      '/api/exports/incidents.csv': { get: { summary: 'Formula-safe UTF-8 BOM CSV export of incidents', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'CSV' } } } },
      '/api/audit-log': { get: { summary: 'Tamper-evident SHA-256 audit chain & integrity verification', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'Audit log' } } } },
      '/api/events': { get: { summary: 'Live Server-Sent Events (SSE) telemetry stream', security: [{ ApiKeyAuth: [] }], responses: { '200': { description: 'SSE stream' } } } },
    },
  };
}

module.exports = { buildOpenApiSpec };
