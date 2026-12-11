'use strict';

const crypto = require('node:crypto');
const {
  generateApiKey,
  generateEd25519Keypair,
  generateVaultKey,
  sha256Hex
} = require('./security');
const { DEFAULT_LICENSE_POLICY } = require('./policy-engine');
const {
  createProduct,
  ingestSbom,
  attestSbom,
  requestLicenseWaiver,
  decideLicenseWaiver,
  ingestVulnerability,
  createVexStatement,
  sealVexStatement,
  storeEvidenceBlob,
  createBuyerPortalGrant
} = require('./vault-engine');

function createSeedState() {
  const adminKey = generateApiKey('admin');
  const appsecKey = generateApiKey('appsec');
  const legalKey = generateApiKey('legal');
  const devKey = generateApiKey('developer');
  const auditorKey = generateApiKey('auditor');
  const observerKey = generateApiKey('observer');

  const signingKey = generateEd25519Keypair('sbk_primary_01');
  const vaultKey = generateVaultKey('sbv_primary_01');

  const state = {
    org: {
      name: 'AegisCloud Systems Inc.',
      slug: 'aegiscloud',
      securityEmail: 'appsec@aegiscloud.io',
      legalEmail: 'oss-legal@aegiscloud.io',
      euCraAuthorizedRep: 'AegisCloud EU GmbH (Berlin)'
    },
    apiKeys: [
      { id: 'key_adm', label: 'Platform Admin', role: 'admin', prefix: adminKey.prefix, hash: adminKey.hash, active: true, createdAt: new Date().toISOString() },
      { id: 'key_sec', label: 'AppSec Lead', role: 'appsec', prefix: appsecKey.prefix, hash: appsecKey.hash, active: true, createdAt: new Date().toISOString() },
      { id: 'key_leg', label: 'OSS Legal Counsel', role: 'legal', prefix: legalKey.prefix, hash: legalKey.hash, active: true, createdAt: new Date().toISOString() },
      { id: 'key_dev', label: 'CI/CD Pipeline Bot', role: 'developer', prefix: devKey.prefix, hash: devKey.hash, active: true, createdAt: new Date().toISOString() },
      { id: 'key_aud', label: 'External SOC2/CRA Auditor', role: 'auditor', prefix: auditorKey.prefix, hash: auditorKey.hash, active: true, createdAt: new Date().toISOString() },
      { id: 'key_obs', label: 'Executive Observer', role: 'observer', prefix: observerKey.prefix, hash: observerKey.hash, active: true, createdAt: new Date().toISOString() }
    ],
    // Demo keys exposed ONLY at bootstrap for local sandbox/CLI convenience
    bootstrapKeys: {
      admin: adminKey.raw,
      appsec: appsecKey.raw,
      legal: legalKey.raw,
      developer: devKey.raw,
      auditor: auditorKey.raw,
      observer: observerKey.raw
    },
    crypto: {
      activeSigningKid: signingKey.kid,
      signingKeys: [signingKey],
      activeVaultKid: vaultKey.kid,
      vaultKeys: [vaultKey],
      portalHmacSecret: crypto.randomBytes(32).toString('hex')
    },
    licensePolicy: JSON.parse(JSON.stringify(DEFAULT_LICENSE_POLICY)),
    products: [],
    sboms: [],
    licenseWaivers: [],
    vulnerabilities: [],
    vexStatements: [],
    evidenceVault: [],
    portalGrants: [],
    revokedJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    lastPostureCertificate: null,
    auditLog: []
  };

  // 1. Seed 3 Commercial Products across SaaS, On-Prem Binary, and Browser SDK
  const pCore = createProduct(state, {
    id: 'PROD-001',
    slug: 'aegiscore-api',
    name: 'AegisCore API Gateway',
    description: 'High-throughput multi-tenant zero-trust API gateway & billing router',
    distributionModel: 'saas_hosted',
    criticality: 'tier0',
    ownerEmail: 'elena.rostova@aegiscloud.io',
    repositoryUrl: 'https://github.com/aegiscloud/aegiscore-api',
    euCraInScope: true,
    gatePolicy: {
      minNtiaScore: 80,
      blockOnLicenseDeny: true,
      blockOnCriticalVuln: true,
      blockOnCisaKev: true,
      requireAttestation: true
    }
  }, 'admin@aegiscloud.io');

  const pEdge = createProduct(state, {
    id: 'PROD-002',
    slug: 'aegisedge-agent',
    name: 'AegisEdge On-Prem Collector',
    description: 'Self-hosted Linux/Windows telemetry binary deployed in enterprise VPCs',
    distributionModel: 'on_prem_binary',
    criticality: 'tier0',
    ownerEmail: 'marcus.chen@aegiscloud.io',
    repositoryUrl: 'https://github.com/aegiscloud/aegisedge-agent',
    euCraInScope: true,
    gatePolicy: {
      minNtiaScore: 80,
      blockOnLicenseDeny: true,
      blockOnCriticalVuln: true,
      blockOnCisaKev: true,
      requireAttestation: false
    }
  }, 'admin@aegiscloud.io');

  const pSdk = createProduct(state, {
    id: 'PROD-003',
    slug: 'aegisjs-sdk',
    name: 'AegisJS Client SDK',
    description: 'Zero-dependency browser & Node.js customer integration SDK',
    distributionModel: 'sdk_library',
    criticality: 'tier1',
    ownerEmail: 'priya.nair@aegiscloud.io',
    repositoryUrl: 'https://github.com/aegiscloud/aegisjs-sdk',
    euCraInScope: true,
    gatePolicy: {
      minNtiaScore: 80,
      blockOnLicenseDeny: true,
      blockOnCriticalVuln: true,
      blockOnCisaKev: true,
      requireAttestation: false
    }
  }, 'admin@aegiscloud.io');

  // 2. Seed two releases for AegisCore API (v2.3.0 & v2.4.0) to enable live SBOM Diffing
  const cdxCore23 = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: new Date(Date.now() - 15 * 86400 * 1000).toISOString(),
      authors: [{ name: 'AegisCloud Release CI' }],
      tools: [{ name: 'syft', version: '1.12.0' }],
      component: { 'bom-ref': 'pkg:npm/aegiscore-api@2.3.0', name: 'aegiscore-api', version: '2.3.0' }
    },
    components: [
      { 'bom-ref': 'pkg:npm/fastify@4.26.0', name: 'fastify', version: '4.26.0', purl: 'pkg:npm/fastify@4.26.0', supplier: { name: 'Fastify Contributors' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('fastify@4.26.0') }] },
      { 'bom-ref': 'pkg:npm/pg@8.11.5', name: 'pg', version: '8.11.5', purl: 'pkg:npm/pg@8.11.5', supplier: { name: 'Brian Carlson' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('pg@8.11.5') }] },
      { 'bom-ref': 'pkg:npm/jsonwebtoken@9.0.1', name: 'jsonwebtoken', version: '9.0.1', purl: 'pkg:npm/jsonwebtoken@9.0.1', supplier: { name: 'Auth0 Inc.' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('jsonwebtoken@9.0.1') }] },
      { 'bom-ref': 'pkg:npm/lodash@4.17.21', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', supplier: { name: 'OpenJS Foundation' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('lodash@4.17.21') }] },
      { 'bom-ref': 'pkg:npm/pino@8.19.0', name: 'pino', version: '8.19.0', purl: 'pkg:npm/pino@8.19.0', supplier: { name: 'Matteo Collina' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('pino@8.19.0') }] }
    ],
    dependencies: [
      { ref: 'pkg:npm/aegiscore-api@2.3.0', dependsOn: ['pkg:npm/fastify@4.26.0', 'pkg:npm/pg@8.11.5', 'pkg:npm/jsonwebtoken@9.0.1', 'pkg:npm/pino@8.19.0'] }
    ]
  };
  ingestSbom(state, {
    id: 'SBOM-0001',
    productId: pCore.id,
    releaseVersion: '2.3.0',
    gitCommitSha: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678',
    buildPipelineRef: 'gh-actions/runs/88101',
    document: cdxCore23,
    createdAt: new Date(Date.now() - 15 * 86400 * 1000).toISOString()
  }, 'ci-bot@aegiscloud.io');

  const cdxCore24 = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: new Date(Date.now() - 2 * 86400 * 1000).toISOString(),
      authors: [{ name: 'AegisCloud Release CI' }],
      tools: [{ name: 'syft', version: '1.14.0' }],
      component: { 'bom-ref': 'pkg:npm/aegiscore-api@2.4.0', name: 'aegiscore-api', version: '2.4.0' }
    },
    components: [
      { 'bom-ref': 'pkg:npm/fastify@4.28.1', name: 'fastify', version: '4.28.1', purl: 'pkg:npm/fastify@4.28.1', supplier: { name: 'Fastify Contributors' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('fastify@4.28.1') }] },
      { 'bom-ref': 'pkg:npm/pg@8.12.0', name: 'pg', version: '8.12.0', purl: 'pkg:npm/pg@8.12.0', supplier: { name: 'Brian Carlson' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('pg@8.12.0') }] },
      { 'bom-ref': 'pkg:npm/jsonwebtoken@9.0.2', name: 'jsonwebtoken', version: '9.0.2', purl: 'pkg:npm/jsonwebtoken@9.0.2', supplier: { name: 'Auth0 Inc.' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('jsonwebtoken@9.0.2') }] },
      { 'bom-ref': 'pkg:npm/pino@9.2.0', name: 'pino', version: '9.2.0', purl: 'pkg:npm/pino@9.2.0', supplier: { name: 'Matteo Collina' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('pino@9.2.0') }] },
      { 'bom-ref': 'pkg:npm/undici@6.19.8', name: 'undici', version: '6.19.8', purl: 'pkg:npm/undici@6.19.8', supplier: { name: 'Node.js Foundation' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('undici@6.19.8') }] },
      { 'bom-ref': 'pkg:npm/jose@5.6.3', name: 'jose', version: '5.6.3', purl: 'pkg:npm/jose@5.6.3', supplier: { name: 'Filip Skokan' }, licenses: [{ expression: 'MIT OR Apache-2.0' }], hashes: [{ alg: 'SHA-256', content: sha256Hex('jose@5.6.3') }] }
    ],
    dependencies: [
      { ref: 'pkg:npm/aegiscore-api@2.4.0', dependsOn: ['pkg:npm/fastify@4.28.1', 'pkg:npm/pg@8.12.0', 'pkg:npm/jsonwebtoken@9.0.2', 'pkg:npm/pino@9.2.0', 'pkg:npm/undici@6.19.8', 'pkg:npm/jose@5.6.3'] }
    ]
  };
  ingestSbom(state, {
    id: 'SBOM-0002',
    productId: pCore.id,
    releaseVersion: '2.4.0',
    gitCommitSha: 'f9e8d7c6b5a43210987654321fedcba012345678',
    buildPipelineRef: 'gh-actions/runs/90422',
    internalNotes: 'INTERNAL ONLY: Dropped lodash; migrated JWT verification to jose.',
    document: cdxCore24,
    createdAt: new Date(Date.now() - 2 * 86400 * 1000).toISOString()
  }, 'ci-bot@aegiscloud.io');

  // Dual-control attest SBOM-0002 cleanly
  attestSbom(state, 'SBOM-0002', { reviewer: 'appsec.lead@aegiscloud.io' }, 'appsec.lead@aegiscloud.io', 'appsec');

  // 3. Seed SPDX 2.3 SBOM for AegisEdge On-Prem Collector (contains AGPL-3.0 copyleft violation + weak copyleft MPL-2.0 + CISA KEV CVE!)
  const spdxEdge = {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: 'aegisedge-agent-1.8.2',
    documentNamespace: 'https://aegiscloud.io/spdx/aegisedge-1.8.2',
    creationInfo: {
      created: new Date(Date.now() - 1 * 86400 * 1000).toISOString(),
      creators: ['Organization: AegisCloud Systems Inc.', 'Tool: syft-1.14.0']
    },
    packages: [
      {
        SPDXID: 'SPDXRef-App',
        name: 'aegisedge-agent',
        versionInfo: '1.8.2',
        supplier: 'Organization: AegisCloud Systems Inc.',
        licenseConcluded: 'Proprietary'
      },
      {
        SPDXID: 'SPDXRef-OpenSSL',
        name: 'openssl',
        versionInfo: '3.2.1',
        supplier: 'Organization: OpenSSL Software Foundation',
        licenseConcluded: 'Apache-2.0',
        checksums: [{ algorithm: 'SHA256', checksumValue: sha256Hex('openssl@3.2.1') }],
        externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:generic/openssl@3.2.1' }]
      },
      {
        SPDXID: 'SPDXRef-HashiCorp',
        name: 'hashicorp-hcl',
        versionInfo: '2.20.1',
        supplier: 'Organization: HashiCorp Inc.',
        licenseConcluded: 'MPL-2.0',
        checksums: [{ algorithm: 'SHA256', checksumValue: sha256Hex('hashicorp-hcl@2.20.1') }],
        externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:golang/github.com/hashicorp/hcl@2.20.1' }]
      },
      {
        SPDXID: 'SPDXRef-IText',
        name: 'itextpdf-core',
        versionInfo: '7.2.5',
        supplier: 'Organization: Apryse / iText Group NV',
        licenseConcluded: 'AGPL-3.0-only',
        checksums: [{ algorithm: 'SHA256', checksumValue: sha256Hex('itextpdf-core@7.2.5') }],
        externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:maven/com.itextpdf/itext7-core@7.2.5' }]
      },
      {
        SPDXID: 'SPDXRef-LibXml2',
        name: 'libxml2',
        versionInfo: '2.11.5',
        supplier: 'Organization: GNOME Project',
        licenseConcluded: 'MIT',
        checksums: [{ algorithm: 'SHA256', checksumValue: sha256Hex('libxml2@2.11.5') }],
        externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:generic/libxml2@2.11.5' }]
      }
    ],
    relationships: [
      { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-App' },
      { spdxElementId: 'SPDXRef-App', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-OpenSSL' },
      { spdxElementId: 'SPDXRef-App', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-HashiCorp' },
      { spdxElementId: 'SPDXRef-App', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-IText' },
      { spdxElementId: 'SPDXRef-App', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-LibXml2' }
    ]
  };
  ingestSbom(state, {
    id: 'SBOM-0003',
    productId: pEdge.id,
    releaseVersion: '1.8.2',
    gitCommitSha: '00112233445566778899aabbccddeeff00112233',
    buildPipelineRef: 'gitlab-ci/pipelines/44120',
    internalNotes: 'INTERNAL ONLY: Needs legal replacement of itextpdf-core before enterprise GA.',
    document: spdxEdge,
    createdAt: new Date(Date.now() - 1 * 86400 * 1000).toISOString()
  }, 'marcus.chen@aegiscloud.io');

  // 4. Seed CycloneDX SBOM for AegisJS SDK (clean permissive MIT/Apache-2.0)
  const cdxSdk = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: new Date(Date.now() - 3 * 86400 * 1000).toISOString(),
      authors: [{ name: 'AegisCloud SDK Release Bot' }],
      component: { 'bom-ref': 'pkg:npm/aegisjs-sdk@3.1.0', name: 'aegisjs-sdk', version: '3.1.0' }
    },
    components: [
      { 'bom-ref': 'pkg:npm/zod@3.23.8', name: 'zod', version: '3.23.8', purl: 'pkg:npm/zod@3.23.8', supplier: { name: 'Colin McDonnell' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('zod@3.23.8') }] },
      { 'bom-ref': 'pkg:npm/nanoid@5.0.7', name: 'nanoid', version: '5.0.7', purl: 'pkg:npm/nanoid@5.0.7', supplier: { name: 'Andrey Sitnik' }, licenses: [{ license: { id: 'MIT' } }], hashes: [{ alg: 'SHA-256', content: sha256Hex('nanoid@5.0.7') }] }
    ],
    dependencies: [
      { ref: 'pkg:npm/aegisjs-sdk@3.1.0', dependsOn: ['pkg:npm/zod@3.23.8', 'pkg:npm/nanoid@5.0.7'] }
    ]
  };
  ingestSbom(state, {
    id: 'SBOM-0004',
    productId: pSdk.id,
    releaseVersion: '3.1.0',
    gitCommitSha: 'abcdef0123456789abcdef0123456789abcdef01',
    document: cdxSdk,
    createdAt: new Date(Date.now() - 3 * 86400 * 1000).toISOString()
  }, 'priya.nair@aegiscloud.io');
  attestSbom(state, 'SBOM-0004', { reviewer: 'appsec.lead@aegiscloud.io' }, 'appsec.lead@aegiscloud.io', 'appsec');

  // 5. Seed Vulnerabilities & Sealed VEX Statement
  // On AegisCore: CVE-2025-11042 on undici -> Sealed VEX `not_affected` (`vulnerable_code_not_in_execute_path`)
  ingestVulnerability(state, {
    id: 'VULN-001',
    productId: pCore.id,
    cveId: 'CVE-2025-11042',
    ghsaId: 'GHSA-xxxx-1104-2222',
    severity: 'high',
    cvssScore: 8.1,
    epssScore: 0.42,
    cisaKev: false,
    affectedPurls: ['pkg:npm/undici@6.19.8'],
    fixedVersion: '6.20.1',
    summary: 'Proxy-Authorization header leak on cross-origin redirect in undici HTTP client'
  }, 'scanner@aegiscloud.io');

  const vex1 = createVexStatement(state, {
    productId: pCore.id,
    releaseVersion: '2.4.0',
    cveId: 'CVE-2025-11042',
    affectedPurl: 'pkg:npm/undici@6.19.8',
    status: 'not_affected',
    justification: 'vulnerable_code_not_in_execute_path',
    impactStatement: 'AegisCore disables HTTP redirect following (maxRedirections: 0) and never sets Proxy-Authorization headers.',
    internalTriageNotes: 'INTERNAL: Verified in gateway/http-client.js line 44; unit test added.'
  }, 'elena.rostova@aegiscloud.io');
  sealVexStatement(state, vex1.id, { reviewer: 'appsec.lead@aegiscloud.io' }, 'appsec.lead@aegiscloud.io', 'appsec');

  // On AegisEdge: Active CISA KEV Critical CVE on libxml2 (unresolved, within EU CRA 24h early-warning window!)
  ingestVulnerability(state, {
    id: 'VULN-002',
    productId: pEdge.id,
    cveId: 'CVE-2026-20419',
    ghsaId: 'GHSA-yyyy-2041-9999',
    severity: 'critical',
    cvssScore: 9.8,
    epssScore: 0.91,
    cisaKev: true,
    affectedPurls: ['pkg:generic/libxml2@2.11.5'],
    fixedVersion: '2.13.4',
    summary: 'Heap buffer overflow in XML external entity parser (Actively exploited - CISA KEV)',
    detectedAt: new Date(Date.now() - 6 * 3600 * 1000).toISOString()
  }, 'scanner@aegiscloud.io');

  // 6. Seed a Legal License Waiver (pending legal review for itextpdf-core on AegisEdge, plus an approved waiver example on AegisCore if needed)
  requestLicenseWaiver(state, {
    productId: pEdge.id,
    componentName: 'itextpdf-core',
    purl: 'pkg:maven/com.itextpdf/itext7-core@7.2.5',
    licenseId: 'AGPL-3.0-only',
    justification: 'Temporary 60-day transition waiver while migrating PDF export worker to MIT pdf-lib.',
    conditions: 'Must not ship in new customer deployments without commercial iText license key.',
    internalLegalMemo: 'PRIVILEGED ATTORNEY-CLIENT MEMO: Commercial migration target Q1.',
    expiresInDays: 60
  }, 'marcus.chen@aegiscloud.io');

  // 7. Seed an encrypted SLSA Build Provenance artifact
  storeEvidenceBlob(state, {
    entityType: 'sbom',
    entityId: 'SBOM-0002',
    title: 'SLSA v1.0 GitHub Actions Build Provenance (AegisCore 2.4.0)',
    category: 'slsa_provenance',
    content: JSON.stringify({
      _type: 'https://in-toto.io/Statement/v1',
      predicateType: 'https://slsa.dev/provenance/v1',
      subject: [{ name: 'aegiscore-api:2.4.0', digest: { sha256: sha256Hex('aegiscore-api:2.4.0') } }],
      predicate: { buildDefinition: { buildType: 'https://actions.github.io/buildtypes/workflow/v1' } }
    }, null, 2),
    internalOnly: false
  }, 'ci-bot@aegiscloud.io');

  // 8. Seed a Zero-Leakage Enterprise Buyer Portal Grant scoped ONLY to PROD-001 (AegisCore API)
  const portalResult = createBuyerPortalGrant(state, {
    buyerOrg: 'FinTrust Global Bank (Procurement)',
    buyerEmail: 'tprm@fintrustbank.example',
    productIds: [pCore.id],
    pin: '739104',
    ttlDays: 60
  }, 'admin@aegiscloud.io');

  state.bootstrapPortalDemo = {
    buyerOrg: 'FinTrust Global Bank (Procurement)',
    productIds: [pCore.id],
    pin: '739104',
    token: portalResult.token
  };

  return state;
}

module.exports = { createSeedState };
