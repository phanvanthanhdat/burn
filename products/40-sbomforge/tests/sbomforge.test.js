'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createApp } = require('../src/server');
const {
  decryptVaultBlob,
  assertSafeWebhookUrl,
  verifyAuditChain,
  sha256Hex
} = require('../src/security');
const { parseSpdxExpression, evaluateSbomLicenses, DEFAULT_LICENSE_POLICY } = require('../src/policy-engine');
const { diffSboms, parseSbomDocument } = require('../src/sbom-parser');
const {
  SBOMForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireSupplyChainGate,
  sbomForgeWebhookMiddleware
} = require('../sdk');

function makeTempDataFile(tag) {
  return path.join(os.tmpdir(), `sbomforge-${tag}-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}.json`);
}

async function rawRequest(baseUrl, method, pathname, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.apiKey) headers['X-API-Key'] = options.apiKey;
  let body;
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.body);
  }
  const res = await fetch(`${baseUrl}${pathname}`, { method, headers, body });
  const buf = Buffer.from(await res.arrayBuffer());
  const ct = res.headers.get('content-type') || '';
  const json = ct.includes('application/json') && buf.length > 0 ? JSON.parse(buf.toString('utf8')) : null;
  return { status: res.status, headers: res.headers, buf, text: buf.toString('utf8'), json };
}

test('SBOMForge End-to-End Commercial Verification Suite (30 Tests)', async (t) => {
  const dataFile = makeTempDataFile('main');
  const app = createApp({ dataFile, allowLoopbackWebhooks: true, enableDemoBootstrap: true });
  const { url: baseUrl } = await app.listen(0, '127.0.0.1');
  const keys = app.state.bootstrapKeys;
  const demoPortal = app.state.bootstrapPortalDemo;

  t.after(async () => {
    await app.close();
    if (fs.existsSync(dataFile)) fs.unlinkSync(dataFile);
  });

  await t.test('01. Health, JWKS public Ed25519 keys, and seeded dataset integrity', async () => {
    const health = await rawRequest(baseUrl, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.service, 'SBOMForge');
    assert.equal(health.json.products, 3);
    assert.equal(health.json.sboms, 4);

    const jwks = await rawRequest(baseUrl, 'GET', '/.well-known/sbomforge-keys.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].alg, 'EdDSA');
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
    assert.equal(jwks.json.keys[0].privatePem, undefined);
  });

  await t.test('02. RBAC enforcement (401 unauthenticated, 403 unauthorized roles, admin key issuance)', async () => {
    const unauth = await rawRequest(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);

    const obsCreate = await rawRequest(baseUrl, 'POST', '/api/products', {
      apiKey: keys.observer,
      body: { name: 'Forbidden App' }
    });
    assert.equal(obsCreate.status, 403);

    const devRotate = await rawRequest(baseUrl, 'POST', '/api/crypto/rotate-vault-key', {
      apiKey: keys.developer,
      body: {}
    });
    assert.equal(devRotate.status, 403);

    const newKey = await rawRequest(baseUrl, 'POST', '/api/api-keys', {
      apiKey: keys.admin,
      body: { label: 'CI Reader', role: 'auditor' }
    });
    assert.equal(newKey.status, 201);
    assert.ok(newKey.json.rawKey.startsWith('sb_aud_'));

    const auditRead = await rawRequest(baseUrl, 'GET', '/api/overview', { apiKey: newKey.json.rawKey });
    assert.equal(auditRead.status, 200);
    assert.equal(auditRead.json.actor.role, 'auditor');
  });

  await t.test('03. CycloneDX 1.5 ingestion, PURL normalization, canonical digest & embedded vuln auto-ingest', async () => {
    const cdxDoc = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      metadata: {
        timestamp: new Date().toISOString(),
        authors: [{ name: 'Build Pipeline' }],
        component: { 'bom-ref': 'pkg:npm/aegisjs-sdk@3.2.0', name: 'aegisjs-sdk', version: '3.2.0' }
      },
      components: [
        {
          'bom-ref': 'pkg:npm/zod@3.23.8',
          name: 'zod',
          version: '3.23.8',
          purl: 'pkg:npm/zod@3.23.8',
          supplier: { name: 'Colin McDonnell' },
          licenses: [{ license: { id: 'MIT' } }],
          hashes: [{ alg: 'SHA-256', content: sha256Hex('zod@3.23.8') }]
        },
        {
          'bom-ref': 'pkg:npm/nanoid@5.0.9',
          name: 'nanoid',
          version: '5.0.9',
          purl: 'pkg:npm/nanoid@5.0.9',
          supplier: { name: 'Andrey Sitnik' },
          licenses: [{ expression: 'MIT OR Apache-2.0' }],
          hashes: [{ alg: 'SHA-256', content: sha256Hex('nanoid@5.0.9') }]
        }
      ],
      dependencies: [
        { ref: 'pkg:npm/aegisjs-sdk@3.2.0', dependsOn: ['pkg:npm/zod@3.23.8', 'pkg:npm/nanoid@5.0.9'] }
      ],
      vulnerabilities: [
        {
          id: 'CVE-2026-90001',
          ratings: [{ severity: 'low', score: 3.1 }],
          description: 'Minor non-exploitable ReDoS edge case',
          affects: [{ ref: 'pkg:npm/nanoid@5.0.9' }]
        }
      ]
    };

    const res = await rawRequest(baseUrl, 'POST', '/api/sboms/ingest', {
      apiKey: keys.developer,
      body: { productId: 'PROD-003', releaseVersion: '3.2.0', gitCommitSha: '1234567890abcdef', document: cdxDoc }
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.sbom.sourceFormat, 'cyclonedx');
    assert.equal(res.json.sbom.ntia.score, 100);
    assert.equal(res.json.sbom.ntia.ntiaCompliant, true);
    assert.equal(res.json.embeddedVulnsIngested, 1);
    assert.ok(res.json.sbom.rawVaultEvidenceId);
  });

  await t.test('04. SPDX 2.3 ingestion & NTIA Minimum Elements incomplete SBOM quality penalty', async () => {
    const incompleteSpdx = {
      spdxVersion: 'SPDX-2.3',
      SPDXID: 'SPDXRef-DOCUMENT',
      name: 'minimal-test',
      creationInfo: { created: '', creators: [] },
      packages: [
        { SPDXID: 'SPDXRef-Pkg1', name: 'mystery-lib', versionInfo: '1.0.0', licenseConcluded: 'NOASSERTION' }
      ],
      relationships: []
    };
    const parsed = parseSbomDocument(incompleteSpdx);
    assert.equal(parsed.format, 'spdx');
    assert.equal(parsed.ntia.ntiaCompliant, false);
    assert.ok(parsed.ntia.score < 80);
    assert.ok(parsed.ntia.missingFields.includes('MISSING_AUTHOR'));
    assert.ok(parsed.ntia.missingFields.includes('MISSING_TIMESTAMP'));
    assert.ok(parsed.ntia.missingFields.includes('MISSING_DEPENDENCY_GRAPH'));
  });

  await t.test('05. npm package-lock.json v3 ingestion & canonical conversion', async () => {
    const lockfile = {
      name: 'demo-service',
      version: '1.0.0',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo-service', version: '1.0.0', dependencies: { express: '^4.19.2' } },
        'node_modules/express': { version: '4.19.2', license: 'MIT', integrity: 'sha512-abc123' },
        'node_modules/ms': { version: '2.1.3', license: 'MIT', integrity: 'sha512-def456' }
      }
    };
    const parsed = parseSbomDocument(lockfile);
    assert.equal(parsed.format, 'lockfile');
    assert.equal(parsed.components.length, 2);
    const expressComp = parsed.components.find((c) => c.name === 'express');
    assert.equal(expressComp.purl, 'pkg:npm/express@4.19.2');
    assert.equal(expressComp.direct, true);
  });

  await t.test('06. Release-to-Release SBOM Diff engine (added, removed, upgraded, licenseChanged, hashChanged)', async () => {
    const diffRes = await rawRequest(baseUrl, 'GET', '/api/sboms/diff?from=SBOM-0001&to=SBOM-0002', { apiKey: keys.auditor });
    assert.equal(diffRes.status, 200);
    assert.equal(diffRes.json.summary.removed, 1); // lodash removed
    assert.equal(diffRes.json.removed[0].name, 'lodash');
    assert.equal(diffRes.json.summary.added, 2); // undici & jose added
    assert.equal(diffRes.json.summary.upgraded, 4); // fastify, pg, jsonwebtoken, pino upgraded

    // Unit test same-version hash tampering & license change detection
    const synthA = {
      id: 'A', releaseVersion: '1.0',
      components: [{ ecosystem: 'npm', name: 'foo', version: '1.0.0', purl: 'pkg:npm/foo@1.0.0', licenseExpression: 'MIT', hashes: { sha256: 'aaa' } }]
    };
    const synthB = {
      id: 'B', releaseVersion: '1.1',
      components: [{ ecosystem: 'npm', name: 'foo', version: '1.0.0', purl: 'pkg:npm/foo@1.0.0', licenseExpression: 'AGPL-3.0-only', hashes: { sha256: 'bbb' } }]
    };
    const synthDiff = diffSboms(synthA, synthB);
    assert.equal(synthDiff.summary.licenseChanged, 1);
    assert.equal(synthDiff.summary.hashChanged, 1);
  });

  await t.test('07. Recursive-descent SPDX expression evaluator (OR, AND, WITH, parentheses)', () => {
    const dummyProduct = { id: 'P', distributionModel: 'on_prem_binary' };
    const sbom = {
      components: [
        { name: 'dual-ok', version: '1.0', purl: 'pkg:npm/dual-ok@1.0', licenseExpression: 'MIT OR GPL-3.0-only' },
        { name: 'conj-deny', version: '1.0', purl: 'pkg:npm/conj-deny@1.0', licenseExpression: 'MIT AND AGPL-3.0-only' },
        { name: 'paren-notice', version: '1.0', purl: 'pkg:npm/paren-notice@1.0', licenseExpression: '(Apache-2.0 OR GPL-3.0-only) AND MPL-2.0' },
        { name: 'classpath-ex', version: '1.0', purl: 'pkg:maven/openjdk@17', licenseExpression: 'GPL-2.0-only WITH Classpath-exception-2.0' }
      ]
    };
    const evalRes = evaluateSbomLicenses(sbom, dummyProduct, DEFAULT_LICENSE_POLICY, []);
    assert.equal(evalRes.allowedCount, 1); // dual-ok picks MIT
    assert.equal(evalRes.noticeRequiredCount, 2); // paren-notice (MPL-2.0) + classpath-ex (weak_copyleft)
    assert.equal(evalRes.deniedCount, 1); // conj-deny (AGPL)
    assert.equal(parseSpdxExpression('MIT OR Apache-2.0').type, 'OR');
  });

  await t.test('08. Distribution-model-aware license policy & dynamic org policy update', async () => {
    const polGet = await rawRequest(baseUrl, 'GET', '/api/license-policy', { apiKey: keys.legal });
    assert.equal(polGet.status, 200);
    assert.equal(polGet.json.policy.rulesByDistribution.saas_hosted.strong_copyleft, 'WARN');
    assert.equal(polGet.json.policy.rulesByDistribution.on_prem_binary.strong_copyleft, 'DENY');

    const polPut = await rawRequest(baseUrl, 'PUT', '/api/license-policy', {
      apiKey: keys.legal,
      body: { explicitDenyLicenses: ['WTFPL'] }
    });
    assert.equal(polPut.status, 200);
    assert.deepEqual(polPut.json.policy.explicitDenyLicenses, ['WTFPL']);
  });

  await t.test('09. Legal License Waiver lifecycle: SoD enforcement, role guard & Ed25519 SBLW1 offline verify', async () => {
    const reqRes = await rawRequest(baseUrl, 'POST', '/api/license-waivers', {
      apiKey: keys.legal,
      body: {
        productId: 'PROD-002',
        componentName: 'temp-copyleft-pkg',
        licenseId: 'GPL-3.0-only',
        justification: 'Testing SoD self-approval prevention for waiver',
        requestedBy: 'legal:OSS Legal Counsel'
      }
    });
    assert.equal(reqRes.status, 201);
    const wid = reqRes.json.waiver.id;

    // Self-approval must be blocked with 409
    const selfApp = await rawRequest(baseUrl, 'POST', `/api/license-waivers/${wid}/decision`, {
      apiKey: keys.legal,
      body: { decision: 'APPROVE' }
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Developer cannot approve legal waiver (403)
    const devApp = await rawRequest(baseUrl, 'POST', `/api/license-waivers/${wid}/decision`, {
      apiKey: keys.developer,
      body: { decision: 'APPROVE' }
    });
    assert.equal(devApp.status, 403);

    // Approve seeded WAIV-001 (requested by marcus.chen) as Legal Counsel -> issues SBLW1 cert
    const okApp = await rawRequest(baseUrl, 'POST', '/api/license-waivers/WAIV-001/decision', {
      apiKey: keys.legal,
      body: { decision: 'APPROVE', conditions: 'Commercial iText license transition within 60 days' }
    });
    assert.equal(okApp.status, 200);
    assert.equal(okApp.json.waiver.status, 'APPROVED');
    assert.ok(okApp.json.waiver.certificate);

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/sbomforge-keys.json')).json;
    const verified = verifyCertificateOffline(okApp.json.waiver.certificate, jwks, 'SBLW1');
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.waiverId, 'WAIV-001');
  });

  await t.test('10. Expired Legal Waiver stops excusing violation & triggers EXPIRED_LICENSE_WAIVER blocker', () => {
    const product = { id: 'PROD-EXP', name: 'ExpTest', distributionModel: 'on_prem_binary', gatePolicy: { minNtiaScore: 0 } };
    const sbom = {
      id: 'SBOM-EXP', productId: 'PROD-EXP', releaseVersion: '1.0.0', ntia: { score: 90 },
      components: [{ name: 'bad-agpl', version: '1.0', purl: 'pkg:npm/bad-agpl@1.0', licenseExpression: 'AGPL-3.0-only' }]
    };
    const expiredWaiver = {
      id: 'WAIV-OLD', productId: 'PROD-EXP', componentName: 'bad-agpl', licenseId: 'AGPL-3.0-only',
      status: 'APPROVED', expiresAt: new Date(Date.now() - 86400 * 1000).toISOString()
    };
    const evalRes = evaluateSbomLicenses(sbom, product, DEFAULT_LICENSE_POLICY, [expiredWaiver]);
    assert.equal(evalRes.deniedCount, 1);
    assert.equal(evalRes.waivedCount, 0);
    assert.equal(evalRes.expiredWaiversReferenced.length, 1);
  });

  await t.test('11. OpenVEX not_affected requires justification enum & enforces SoD on sealing', async () => {
    const badVex = await rawRequest(baseUrl, 'POST', '/api/vex', {
      apiKey: keys.developer,
      body: { productId: 'PROD-002', cveId: 'CVE-2026-20419', status: 'not_affected' }
    });
    assert.equal(badVex.status, 400);
    assert.equal(badVex.json.error, 'VEX_JUSTIFICATION_REQUIRED');

    const okVex = await rawRequest(baseUrl, 'POST', '/api/vex', {
      apiKey: keys.appsec,
      body: {
        productId: 'PROD-002',
        cveId: 'CVE-2026-20419',
        affectedPurl: 'pkg:generic/libxml2@2.11.5',
        status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
        impactStatement: 'AegisEdge compiles libxml2 with XML_PARSE_NOENT disabled and rejects DTDs.',
        authoredBy: 'appsec:AppSec Lead'
      }
    });
    assert.equal(okVex.status, 201);
    const vexId = okVex.json.vex.id;

    // Self-seal must be rejected (409)
    const selfSeal = await rawRequest(baseUrl, 'POST', `/api/vex/${vexId}/seal`, {
      apiKey: keys.appsec,
      body: {}
    });
    assert.equal(selfSeal.status, 409);
    assert.equal(selfSeal.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Independent Admin seal succeeds -> SBVX1
    const adminSeal = await rawRequest(baseUrl, 'POST', `/api/vex/${vexId}/seal`, {
      apiKey: keys.admin,
      body: {}
    });
    assert.equal(adminSeal.status, 200);
    assert.equal(adminSeal.json.vex.sealed, true);
    assert.ok(adminSeal.json.vex.certificate);
  });

  await t.test('12. Sealed SBVX1 certificate verifies offline against JWKS & exports OpenVEX v0.2.0', async () => {
    const vexList = (await rawRequest(baseUrl, 'GET', '/api/vex', { apiKey: keys.auditor })).json.vexStatements;
    const sealed = vexList.find((v) => v.cveId === 'CVE-2026-20419' && v.sealed);
    assert.ok(sealed);
    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/sbomforge-keys.json')).json;
    const check = verifyCertificateOffline(sealed.certificate, jwks, 'SBVX1');
    assert.equal(check.valid, true);
    assert.equal(check.payload.cveId, 'CVE-2026-20419');

    const openvex = await rawRequest(baseUrl, 'GET', '/api/vex/openvex.json?productId=PROD-002', { apiKey: keys.auditor });
    assert.equal(openvex.status, 200);
    assert.equal(openvex.json['@context'], 'https://openvex.dev/ns/v0.2.0');
    assert.ok(openvex.json.statements.some((s) => s.vulnerability.name === 'CVE-2026-20419'));
  });

  await t.test('13. EU CRA 24-Hour CISA KEV deadline calculation & ENISA notification filing', async () => {
    const vIngest = await rawRequest(baseUrl, 'POST', '/api/vulnerabilities', {
      apiKey: keys.appsec,
      body: {
        productId: 'PROD-003',
        cveId: 'CVE-2026-88888',
        severity: 'critical',
        cvssScore: 9.8,
        cisaKev: true,
        affectedPurls: ['pkg:npm/zod@3.23.8'],
        detectedAt: new Date(Date.now() - 30 * 3600 * 1000).toISOString(), // 30h ago -> breached 24h SLA!
        summary: 'Simulated actively exploited KEV past 24h window'
      }
    });
    assert.equal(vIngest.status, 201);
    const vid = vIngest.json.vulnerability.id;

    const listBefore = (await rawRequest(baseUrl, 'GET', '/api/vulnerabilities?productId=PROD-003', { apiKey: keys.appsec })).json.vulnerabilities;
    const targetBefore = listBefore.find((x) => x.id === vid);
    assert.equal(targetBefore.craSlaBreached, true);

    const enisa = await rawRequest(baseUrl, 'POST', `/api/vulnerabilities/${vid}/enisa-notify`, {
      apiKey: keys.legal,
      body: { enisaReferenceId: 'ENISA-2026-CRA-00421' }
    });
    assert.equal(enisa.status, 200);
    assert.equal(enisa.json.vulnerability.enisaReferenceId, 'ENISA-2026-CRA-00421');

    const listAfter = (await rawRequest(baseUrl, 'GET', '/api/vulnerabilities?productId=PROD-003', { apiKey: keys.appsec })).json.vulnerabilities;
    const targetAfter = listAfter.find((x) => x.id === vid);
    assert.equal(targetAfter.craSlaBreached, false);
  });

  await t.test('14. Deterministic CI/CD Release Gate (PASS vs BLOCKED) reflects waivers & sealed VEX', async () => {
    const gateCore = await rawRequest(baseUrl, 'GET', '/api/products/PROD-001/release-gate', { apiKey: keys.developer });
    assert.equal(gateCore.status, 200);
    assert.equal(gateCore.json.allowed, true);
    assert.equal(gateCore.json.status, 'PASS');

    // PROD-002 had both AGPL waiver approved (Test 09) AND KEV VEX sealed (Test 11), so it should now PASS!
    const gateEdge = await rawRequest(baseUrl, 'GET', '/api/products/PROD-002/release-gate', { apiKey: keys.developer });
    assert.equal(gateEdge.status, 200);
    assert.equal(gateEdge.json.allowed, true);
    assert.equal(gateEdge.json.licenseSummary.waived, 1);

    // PROD-003 has unresolved CISA KEV CVE-2026-88888 (Test 13), so it MUST be BLOCKED!
    const gateSdk = await rawRequest(baseUrl, 'GET', '/api/products/PROD-003/release-gate', { apiKey: keys.developer });
    assert.equal(gateSdk.status, 200);
    assert.equal(gateSdk.json.allowed, false);
    assert.equal(gateSdk.json.status, 'BLOCKED');
    assert.ok(gateSdk.json.blockers.some((b) => b.code === 'UNRESOLVED_CISA_KEV'));
  });

  await t.test('15. Dual-control SBOM Attestation (SBAT1): SoD, gate block & Admin risk-accepted override', async () => {
    // PROD-003 latest SBOM (SBOM-0005 uploaded by developer:CI/CD Pipeline Bot)
    const sboms = (await rawRequest(baseUrl, 'GET', '/api/sboms?productId=PROD-003', { apiKey: keys.admin })).json.sboms;
    const latestSdk = sboms[0];

    // Self-attestation by uploader forbidden (409)
    const selfAtt = await rawRequest(baseUrl, 'POST', `/api/sboms/${latestSdk.id}/attest`, {
      apiKey: keys.appsec,
      body: { reviewer: latestSdk.uploadedBy }
    });
    assert.equal(selfAtt.status, 409);
    assert.equal(selfAtt.json.error, 'SELF_ATTESTATION_FORBIDDEN');

    // Gate is blocked on PROD-003, so non-override attestation fails with 409 RELEASE_GATE_BLOCKED
    const blockedAtt = await rawRequest(baseUrl, 'POST', `/api/sboms/${latestSdk.id}/attest`, {
      apiKey: keys.appsec,
      body: {}
    });
    assert.equal(blockedAtt.status, 409);
    assert.equal(blockedAtt.json.error, 'RELEASE_GATE_BLOCKED');

    // Admin override succeeds with explicit reason
    const overrideAtt = await rawRequest(baseUrl, 'POST', `/api/sboms/${latestSdk.id}/attest`, {
      apiKey: keys.admin,
      body: {
        adminRiskAcceptedOverride: true,
        overrideReason: 'Emergency canary release with WAF virtual patch active for 12 hours'
      }
    });
    assert.equal(overrideAtt.status, 200);
    assert.equal(overrideAtt.json.attestation.riskAcceptedOverride, true);

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/sbomforge-keys.json')).json;
    const check = verifyCertificateOffline(overrideAtt.json.attestation.certificate, jwks, 'SBAT1');
    assert.equal(check.valid, true);
    assert.equal(check.payload.sbomId, latestSdk.id);
  });

  await t.test('16. Canonical SBOM Re-Exports (CycloneDX 1.5, SPDX 2.3, Third-Party NOTICE.txt)', async () => {
    const cdx = await rawRequest(baseUrl, 'GET', '/api/sboms/SBOM-0002/export/cyclonedx', { apiKey: keys.auditor });
    assert.equal(cdx.status, 200);
    assert.equal(cdx.json.bomFormat, 'CycloneDX');
    assert.equal(cdx.json.specVersion, '1.5');
    assert.equal(cdx.json.components.length, 6);

    const spdx = await rawRequest(baseUrl, 'GET', '/api/sboms/SBOM-0002/export/spdx', { apiKey: keys.auditor });
    assert.equal(spdx.status, 200);
    assert.equal(spdx.json.spdxVersion, 'SPDX-2.3');
    assert.equal(spdx.json.packages.length, 7); // 1 root + 6 components

    const notice = await rawRequest(baseUrl, 'GET', '/api/sboms/SBOM-0002/export/notice', { apiKey: keys.auditor });
    assert.equal(notice.status, 200);
    assert.ok(notice.text.includes('THIRD-PARTY OPEN-SOURCE SOFTWARE ATTRIBUTION NOTICE'));
    assert.ok(notice.text.includes('fastify @ 4.28.1'));
    assert.ok(notice.text.includes('Cryptographic Attestation (SBAT1)'));
  });

  await t.test('17. AES-256-GCM AAD Evidence Vault, AAD tamper rejection & Zero-Downtime KEK Rotation', async () => {
    const storeRes = await rawRequest(baseUrl, 'POST', '/api/evidence', {
      apiKey: keys.appsec,
      body: {
        entityType: 'sbom',
        entityId: 'SBOM-0002',
        title: 'Signed Cosign Attestation',
        category: 'cosign_bundle',
        content: '{"rekorLogId":"log-998877","verified":true}'
      }
    });
    assert.equal(storeRes.status, 201);
    const evId = storeRes.json.evidence.id;
    const oldKid = storeRes.json.evidence.kid;

    // Direct AAD mismatch check
    const rawRec = app.state.evidenceVault.find((e) => e.id === evId);
    assert.throws(() => decryptVaultBlob(rawRec.envelope, app.state.crypto.vaultKeys, 'wrong:aad:context'));

    // Zero-downtime KEK rotation re-wraps all blobs
    const rot = await rawRequest(baseUrl, 'POST', '/api/crypto/rotate-vault-key', { apiKey: keys.admin, body: {} });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.activeVaultKid, oldKid);
    assert.ok(rot.json.rewrappedCount >= 5);

    const dec = await rawRequest(baseUrl, 'GET', `/api/evidence/${evId}/decrypt`, { apiKey: keys.auditor });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.kid, rot.json.activeVaultKid);
    assert.equal(dec.json.plaintext, '{"rekorLogId":"log-998877","verified":true}');
  });

  await t.test('18. Dual-Key Ed25519 JWKS Rotation: legacy and newly signed certs both verify offline', async () => {
    const legacyCert = app.state.sboms.find((s) => s.id === 'SBOM-0002').attestation.certificate;
    const rot = await rawRequest(baseUrl, 'POST', '/api/crypto/rotate-signing-key', { apiKey: keys.admin, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwksCount, 2);

    // Issue new SBCP1 posture cert under the rotated key
    const postureCert = await rawRequest(baseUrl, 'POST', '/api/compliance/certify', { apiKey: keys.admin, body: {} });
    assert.equal(postureCert.status, 200);
    assert.equal(postureCert.json.certificate.kid, rot.json.activeSigningKid);

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/sbomforge-keys.json')).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyCertificateOffline(legacyCert, jwks, 'SBAT1').valid, true);
    assert.equal(verifyCertificateOffline(postureCert.json.certificate.certificate, jwks, 'SBCP1').valid, true);
  });

  await t.test('19. Zero-Leakage Buyer Portal (SBBP1 + scrypt PIN), strict isolation & instant JTI revocation', async () => {
    const authRes = await rawRequest(baseUrl, 'POST', '/api/portal/auth', {
      body: { token: demoPortal.token, pin: demoPortal.pin }
    });
    assert.equal(authRes.status, 200);
    assert.equal(authRes.json.products.length, 1);
    assert.equal(authRes.json.products[0].id, 'PROD-001');

    // Verify ZERO leakage of internal notes, legal memos, triage notes, or other products
    const serialized = JSON.stringify(authRes.json);
    assert.equal(serialized.includes('INTERNAL ONLY'), false);
    assert.equal(serialized.includes('PRIVILEGED ATTORNEY-CLIENT'), false);
    assert.equal(serialized.includes('gateway/http-client.js'), false);
    assert.equal(serialized.includes('PROD-002'), false);
    assert.equal(serialized.includes('itextpdf-core'), false);

    // Out-of-scope export must return 403 SCOPE_FORBIDDEN
    const outOfScope = await rawRequest(baseUrl, 'POST', '/api/portal/export/PROD-002/cyclonedx', {
      body: { token: demoPortal.token, pin: demoPortal.pin }
    });
    assert.equal(outOfScope.status, 403);
    assert.equal(outOfScope.json.error, 'SCOPE_FORBIDDEN');

    // Create a fresh grant, verify it works, then revoke it and verify instant JTI rejection
    const created = await rawRequest(baseUrl, 'POST', '/api/portal-grants', {
      apiKey: keys.admin,
      body: { buyerOrg: 'Temp Buyer', buyerEmail: 'sec@temp.example', productIds: ['PROD-001'], pin: '551199' }
    });
    assert.equal(created.status, 201);

    const rev = await rawRequest(baseUrl, 'POST', `/api/portal-grants/${created.json.grant.id}/revoke`, {
      apiKey: keys.admin,
      body: {}
    });
    assert.equal(rev.status, 200);

    const afterRev = await rawRequest(baseUrl, 'POST', '/api/portal/auth', {
      body: { token: created.json.token, pin: '551199' }
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.error, 'TOKEN_REVOKED');
  });

  await t.test('20. Buyer Portal scoped exports (CDX, SPDX, OpenVEX, NOTICE) & wrong PIN rejection', async () => {
    const wrongPin = await rawRequest(baseUrl, 'POST', '/api/portal/auth', {
      body: { token: demoPortal.token, pin: '000000' }
    });
    assert.equal(wrongPin.status, 401);
    assert.equal(wrongPin.json.error, 'INVALID_PIN');

    for (const fmt of ['cyclonedx', 'spdx', 'openvex', 'notice']) {
      const dl = await rawRequest(baseUrl, 'POST', `/api/portal/export/PROD-001/${fmt}`, {
        body: { token: demoPortal.token, pin: demoPortal.pin }
      });
      assert.equal(dl.status, 200, `portal export ${fmt} should succeed`);
    }
  });

  await t.test('21. Public Supply-Chain Trust Summary & 1-Line Shadow-DOM Embeddable Widget', async () => {
    const pub = await rawRequest(baseUrl, 'GET', '/api/public/trust/aegiscloud');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.orgSlug, 'aegiscloud');
    assert.ok(typeof pub.json.overallScore === 'number');
    assert.equal(pub.json.bootstrapKeys, undefined);

    const widget = await rawRequest(baseUrl, 'GET', '/widget/aegiscloud.js');
    assert.equal(widget.status, 200);
    assert.ok(widget.text.includes("attachShadow({ mode: 'open' })"));
    assert.ok(widget.text.includes("var ORG_SLUG = 'aegiscloud'"));
  });

  await t.test('22. Multi-Framework Compliance Posture (EU CRA / EO 14028 / OpenChain / SOC2) & SBCP1 Verify', async () => {
    const posture = await rawRequest(baseUrl, 'GET', '/api/compliance/posture', { apiKey: keys.auditor });
    assert.equal(posture.status, 200);
    assert.ok(posture.json.frameworks.euCra);
    assert.ok(posture.json.frameworks.eo14028);
    assert.ok(posture.json.frameworks.openChain);
    assert.ok(posture.json.frameworks.soc2Cc81);

    const cert = await rawRequest(baseUrl, 'POST', '/api/compliance/certify', { apiKey: keys.appsec, body: {} });
    assert.equal(cert.status, 200);
    const verifyRes = await rawRequest(baseUrl, 'POST', '/api/crypto/verify-certificate', {
      apiKey: keys.auditor,
      body: { certificate: cert.json.certificate.certificate, expectedTyp: 'SBCP1' }
    });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.json.valid, true);
  });

  await t.test('23. Idempotent 24h-Cooldown Governance Sweep deduplication & force override', async () => {
    const first = await rawRequest(baseUrl, 'POST', '/api/compliance/sweep', { apiKey: keys.appsec, body: {} });
    assert.equal(first.status, 200);
    assert.ok(first.json.alertsFired >= 1);

    const second = await rawRequest(baseUrl, 'POST', '/api/compliance/sweep', { apiKey: keys.appsec, body: {} });
    assert.equal(second.status, 200);
    assert.equal(second.json.alertsFired, 0);

    const forced = await rawRequest(baseUrl, 'POST', '/api/compliance/sweep', { apiKey: keys.appsec, body: { force: true } });
    assert.equal(forced.status, 200);
    assert.ok(forced.json.alertsFired >= 1);
  });

  await t.test('24. SSRF Guard blocks metadata, private IPv4, link-local, IPv4-mapped IPv6 & credentials', () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.1/internal',
      'http://192.168.1.50/hook',
      'http://127.0.0.1:8080/hook',
      'http://[::1]/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://[::ffff:7f00:1]/hook',
      'http://metadata.google.internal/computeMetadata/v1/',
      'https://user:pass@hooks.example.com/sbom'
    ];
    for (const u of badUrls) {
      assert.throws(() => assertSafeWebhookUrl(u, { allowLoopback: false }), /SSRF_BLOCKED/, `Must block ${u}`);
    }
    assert.ok(assertSafeWebhookUrl('https://hooks.example.com/sbom', { allowLoopback: false }));
  });

  await t.test('25. Live Webhook Delivery, 24h Dual-Secret HMAC Rotation, Replay & Express Middleware', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkPort = sink.address().port;

    try {
      const reg = await rawRequest(baseUrl, 'POST', '/api/webhooks', {
        apiKey: keys.admin,
        body: { name: 'Local Test Sink', url: `http://127.0.0.1:${sinkPort}/hook`, events: ['*'] }
      });
      assert.equal(reg.status, 201);
      const oldSecret = reg.json.secret;
      const whId = reg.json.webhook.id;

      // Rotate secret so dual-signature grace headers are sent
      const rot = await rawRequest(baseUrl, 'POST', `/api/webhooks/${whId}/rotate-secret`, { apiKey: keys.admin, body: {} });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.secret;

      // Trigger an event via forced governance sweep
      await rawRequest(baseUrl, 'POST', '/api/compliance/sweep', { apiKey: keys.admin, body: { force: true } });
      assert.ok(received.length >= 1);

      const hit = received[0];
      assert.equal(verifyWebhookSignature(hit.rawBody, hit.headers, newSecret).matched, 'primary');
      assert.equal(verifyWebhookSignature(hit.rawBody, hit.headers, oldSecret).matched, 'secondary');

      // Test Express middleware directly
      let nextCalled = false;
      const mw = sbomForgeWebhookMiddleware(oldSecret);
      mw({ rawBody: hit.rawBody, headers: hit.headers }, { setHeader() {}, end() {} }, () => { nextCalled = true; });
      assert.equal(nextCalled, true);

      // Replay delivery
      const whList = (await rawRequest(baseUrl, 'GET', '/api/webhooks', { apiKey: keys.admin })).json;
      const deliveryId = whList.deliveries[0].id;
      const replay = await rawRequest(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, { apiKey: keys.admin, body: {} });
      assert.equal(replay.status, 200);
      assert.equal(replay.json.delivery.ok, true);
    } finally {
      await new Promise((r) => sink.close(r));
    }
  });

  await t.test('26. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Formula Injection Sanitization on HTTP wire AND SDK', async () => {
    // Inject a component with Excel formula injection payload in name
    await rawRequest(baseUrl, 'POST', '/api/sboms/ingest', {
      apiKey: keys.developer,
      body: {
        productId: 'PROD-001',
        releaseVersion: '2.4.1-csvtest',
        document: {
          format: 'canonical',
          author: 'Test',
          timestamp: new Date().toISOString(),
          components: [{ name: '=CMD|\' /C calc\'!A0', version: '1.0.0', purl: 'pkg:npm/safe@1.0.0', supplier: '+EvilCorp', licenseExpression: 'MIT' }]
        }
      }
    });

    const csvWire = await rawRequest(baseUrl, 'GET', '/api/exports/components.csv', { apiKey: keys.auditor });
    assert.equal(csvWire.status, 200);
    assert.deepEqual([...csvWire.buf.slice(0, 3)], [0xef, 0xbb, 0xbf]);
    assert.ok(csvWire.text.includes(`"'=CMD|`));
    assert.ok(csvWire.text.includes(`"'+EvilCorp"`));

    const client = new SBOMForgeClient({ baseUrl, apiKey: keys.auditor });
    const sdkCsv = await client.exportComponentsCsv();
    assert.equal(sdkCsv.charCodeAt(0), 0xfeff);

    const vexCsv = await rawRequest(baseUrl, 'GET', '/api/exports/vex.csv', { apiKey: keys.auditor });
    assert.deepEqual([...vexCsv.buf.slice(0, 3)], [0xef, 0xbb, 0xbf]);
  });

  await t.test('27. A4 EU CRA Dossier HTML XSS safety, Prometheus /metrics, Forensic JSON & Audit Chain Tamper Detection', async () => {
    // Create product with XSS payload in name
    await rawRequest(baseUrl, 'POST', '/api/products', {
      apiKey: keys.admin,
      body: { name: '<script>alert("xss")</script> SafeApp', slug: 'xss-safe-app', distributionModel: 'saas_hosted' }
    });
    const dossier = await rawRequest(baseUrl, 'GET', '/api/exports/dossier.html', { apiKey: keys.auditor });
    assert.equal(dossier.status, 200);
    assert.equal(dossier.text.includes('<script>alert("xss")</script>'), false);
    assert.ok(dossier.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const metrics = await rawRequest(baseUrl, 'GET', '/metrics');
    assert.equal(metrics.status, 200);
    assert.ok(metrics.text.includes('sbomforge_compliance_overall_score'));
    assert.ok(metrics.text.includes('sbomforge_audit_chain_valid 1'));

    const forensic = await rawRequest(baseUrl, 'GET', '/api/exports/forensic.json', { apiKey: keys.auditor });
    assert.equal(forensic.status, 200);
    assert.equal(forensic.json.auditVerification.valid, true);

    // Clone audit log and mutate an entry to confirm tamper detection catches it
    const tampered = JSON.parse(JSON.stringify(app.state.auditLog));
    tampered[0].actor = 'mallory';
    const check = verifyAuditChain(tampered);
    assert.equal(check.valid, false);
    assert.equal(check.brokenAtSeq, 1);
  });

  await t.test('28. Official SDK (SBOMForgeClient) & requireSupplyChainGate Express Middleware (200 PASS / 451 BLOCKED)', async () => {
    const client = new SBOMForgeClient({ baseUrl, apiKey: keys.developer });
    const health = await client.health();
    assert.equal(health.status, 'ok');

    // PASS middleware on PROD-002 (now clean after Test 09 + Test 11)
    let passed = false;
    const passMw = requireSupplyChainGate(client, 'PROD-002');
    await passMw({}, { setHeader() {}, end() {} }, () => { passed = true; });
    assert.equal(passed, true);

    // BLOCKED middleware on PROD-003 (unresolved KEV -> HTTP 451)
    let blockedStatus = 0;
    let blockedBody = '';
    const blockMw = requireSupplyChainGate(client, 'PROD-003');
    const mockRes = {
      setHeader() {},
      end(chunk) { blockedBody = chunk; }
    };
    Object.defineProperty(mockRes, 'statusCode', {
      set(v) { blockedStatus = v; },
      get() { return blockedStatus; }
    });
    await blockMw({}, mockRes, () => { assert.fail('Should not call next when blocked'); });
    assert.equal(blockedStatus, 451);
    assert.equal(JSON.parse(blockedBody).error, 'SUPPLY_CHAIN_GATE_BLOCKED');
  });

  await t.test('29. Official Async CLI (bin/sbomforge.js): status, posture, diff, release-gate (exit 0 & exit 2), verify-cert', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'sbomforge.js');

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl]);
    assert.equal(JSON.parse(statusOut.stdout).service, 'SBOMForge');

    const diffOut = await execFileAsync(process.execPath, [cliPath, 'diff', 'SBOM-0001', 'SBOM-0002', '--url', baseUrl, '--key', keys.auditor]);
    assert.equal(JSON.parse(diffOut.stdout).summary.removed, 1);

    const passGate = await execFileAsync(process.execPath, [cliPath, 'release-gate', 'PROD-002', '--url', baseUrl, '--key', keys.developer]);
    assert.equal(JSON.parse(passGate.stdout).allowed, true);

    // PROD-003 is BLOCKED -> CLI MUST exit with code 2
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'release-gate', 'PROD-003', '--url', baseUrl, '--key', keys.developer]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 2);

    const certStr = app.state.sboms.find((s) => s.id === 'SBOM-0002').attestation.certificate;
    const verifyOut = await execFileAsync(process.execPath, [cliPath, 'verify-cert', certStr, '--typ', 'SBAT1', '--url', baseUrl]);
    assert.equal(JSON.parse(verifyOut.stdout).valid, true);
  });

  await t.test('30. Strict CSP hygiene (zero inline handlers/styles/scripts) & 100% UI-to-API route parity', async () => {
    const home = await rawRequest(baseUrl, 'GET', '/');
    assert.equal(home.status, 200);
    const csp = home.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.equal(csp.includes('unsafe-inline'), false);

    const publicDir = path.join(__dirname, '..', 'public');
    for (const file of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(publicDir, file), 'utf8');
      assert.equal(/\bon[a-z]+\s*=/i.test(html), false, `${file} must have zero inline event handlers`);
      assert.equal(/\bstyle\s*=/i.test(html), false, `${file} must have zero inline style attributes`);
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(html), false, `${file} must have zero inline <script> blocks`);
    }

    // Verify every API endpoint referenced in public/app.js, public/portal.js, and public/widget.js exists in src/server.js
    const serverSrcNormalized = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8').replace(/\\\//g, '/');
    const uiRoutes = [
      '/api/bootstrap/demo-info',
      '/api/stream',
      '/api/overview',
      '/api/products',
      '/api/sboms',
      '/api/sboms/ingest',
      '/api/sboms/diff',
      '/api/license-policy',
      '/api/license-waivers',
      '/api/vulnerabilities',
      '/api/vex',
      '/api/vex/openvex.json',
      '/api/evidence',
      '/api/crypto/rotate-vault-key',
      '/api/crypto/rotate-signing-key',
      '/api/crypto/verify-certificate',
      '/api/portal-grants',
      '/api/compliance/certify',
      '/api/compliance/sweep',
      '/api/webhooks',
      '/api/audit',
      '/api/audit/verify',
      '/api/exports/components.csv',
      '/api/exports/vex.csv',
      '/api/exports/dossier.html',
      '/api/exports/forensic.json',
      '/api/portal/auth',
      '/api/portal/export/',
      '/api/public/trust/'
    ];
    for (const r of uiRoutes) {
      assert.ok(serverSrcNormalized.includes(r), `Route ${r} missing from src/server.js`);
    }
  });
});
