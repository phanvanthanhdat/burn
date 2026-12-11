'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createServer } = require('../src/server');
const {
  validateFedRampPackageId,
  validate3paoAccreditation,
  categorizeFips199,
  evaluatePoamSla,
  evaluateFipsModule,
  NIST_800_53_FAMILIES,
  NIST_800_53_CATALOG,
} = require('../src/fedramp-engine');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  FedRAMPForgeClient,
  verifyAtoCertificate,
  verifyConMonCertificate,
  verifyPoamCertificate,
  verifyDeviationCertificate,
  verifyScrCertificate,
  verifyCryptoCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireFedRampAuthorized,
  fedRampForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_ROOT, 'bin', 'fedrampforge.js');

function startHttpServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function stopHttpServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function reqJson(baseUrl, method, route, { apiKey = 'fedramp_adm_demo_001', body = undefined, headers = {} } = {}) {
  const hdrs = { ...headers };
  if (apiKey) hdrs['X-API-Key'] = apiKey;
  let payload;
  if (body !== undefined) {
    hdrs['Content-Type'] = 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, { method, headers: hdrs, body: payload });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('FedRAMPForge Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fedrampforge-test-'));
  const stateFile = path.join(tmpDir, 'state.json');

  const app = createServer({ dataFile: stateFile, allowLoopbackWebhooks: true });
  const baseUrl = await startHttpServer(app.server);

  // Local webhook sink for live delivery + replay verification
  const receivedWebhooks = [];
  const sinkServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({ headers: req.headers, rawBody, body: JSON.parse(rawBody) });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"received":true}');
    });
  });
  const sinkUrl = await startHttpServer(sinkServer);

  t.after(async () => {
    await stopHttpServer(app.server);
    await stopHttpServer(sinkServer);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let createdPkgId = null;
  let createdPoamId = null;
  let createdKevPoamId = null;
  let createdDeviationId = null;
  let createdScrId = null;
  let createdCryptoId = null;
  let createdWaiverId = null;
  let createdVaultDocId = null;
  let createdWebhookId = null;
  let createdWebhookSecret = null;
  let createdWebhookPrevSecret = null;
  let createdDeliveryId = null;
  let createdInviteId = null;
  let portalToken = null;
  let oldAtoCert = null;

  await t.test('01. Health endpoint & strict security headers', async () => {
    const res = await reqJson(baseUrl, 'GET', '/health', { apiKey: null });
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'FedRAMPForge');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
  });

  await t.test('02. FedRAMP Package ID (FR#########) validator accepts valid & rejects malformed/all-zero', () => {
    assert.equal(validateFedRampPackageId('FR230481920').valid, true);
    assert.equal(validateFedRampPackageId('FR000000000').valid, false);
    assert.equal(validateFedRampPackageId('FR12345').valid, false);
    assert.equal(validateFedRampPackageId('XX230481920').valid, false);
  });

  await t.test('03. 3PAO Accreditation format validator (A2LA / 3PAO)', () => {
    assert.equal(validate3paoAccreditation('A2LA-3041-01').valid, true);
    assert.equal(validate3paoAccreditation('3PAO-9012').valid, true);
    assert.equal(validate3paoAccreditation('INVALID-123').valid, false);
  });

  await t.test('04. FIPS 199 High-Water Mark categorizer computes exact baseline totals', () => {
    const low = categorizeFips199({ confidentiality: 'LOW', integrity: 'LOW', availability: 'LOW' });
    assert.equal(low.highWaterMark, 'LOW');
    assert.equal(low.baselineTotalControls, 156);
    const mod = categorizeFips199({ confidentiality: 'LOW', integrity: 'MODERATE', availability: 'LOW' });
    assert.equal(mod.highWaterMark, 'MODERATE');
    assert.equal(mod.baselineTotalControls, 323);
    const high = categorizeFips199({ confidentiality: 'LOW', integrity: 'MODERATE', availability: 'HIGH' });
    assert.equal(high.highWaterMark, 'HIGH');
    assert.equal(high.baselineTotalControls, 410);
  });

  await t.test('05. NIST SP 800-53 Rev. 5 catalog spans all 20 control families & FedRAMP 20x KSIs', () => {
    assert.equal(NIST_800_53_FAMILIES.length, 20);
    const coveredFamilies = new Set(NIST_800_53_CATALOG.map((c) => c.family));
    assert.equal(coveredFamilies.size, 20);
    assert.ok(NIST_800_53_CATALOG.every((c) => typeof c.ksi === 'string' && c.ksi.startsWith('KSI-')));
  });

  await t.test('06. Unauthenticated API call returns 401 UNAUTHORIZED', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: null });
    assert.equal(res.status, 401);
    assert.equal(res.json.code, 'UNAUTHORIZED');
  });

  await t.test('07. Overview returns seeded GSA Moderate & DoD High CSO packages', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(res.status, 200);
    assert.equal(res.json.metrics.totalPackages, 2);
    assert.equal(res.json.metrics.passingGates, 2);
  });

  await t.test('08. Catalog endpoint exposes baselines, 20 families & controls', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/catalog');
    assert.equal(res.status, 200);
    assert.equal(res.json.baselines.MODERATE.totalControls, 323);
    assert.equal(res.json.families.length, 20);
  });

  await t.test('09. Tools validate endpoint verifies FedRAMP ID, FIPS 199, POA&M SLA & FIPS 140-3', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/tools/validate', {
      body: {
        fedrampId: 'FR260555999',
        threePaoAccreditation: 'A2LA-5501-01',
        fips199: { confidentiality: 'HIGH', integrity: 'MODERATE', availability: 'LOW' },
        poamSla: { severity: 'HIGH', detectedAt: new Date().toISOString(), isCisaKev: true },
        fipsModule: { cmvpNumber: '#4759', standard: 'FIPS_140_3', securityLevel: 1, fipsModeEnforced: true, algorithms: ['AES-256-GCM'] },
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.fedrampId.valid, true);
    assert.equal(res.json.fips199.highWaterMark, 'HIGH');
    assert.equal(res.json.poamSla.slaDays, 14);
    assert.equal(res.json.fipsModule.compliant, true);
  });

  await t.test('10. Boundary linter rejects non-US cloud regions (US_SOVEREIGN_BOUNDARY 409)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/packages', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        fedrampId: 'FR260999001',
        name: 'BadEUCloud',
        csoOrgName: 'BadEU Inc.',
        agencyCode: 'GSA_FEDRAMP',
        impactLevel: 'MODERATE',
        regions: ['EU_WEST_1'],
        threePaoOrgName: 'Independent 3PAO LLC',
        threePaoAccreditation: 'A2LA-4001-01',
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'US_SOVEREIGN_BOUNDARY');
  });

  await t.test('11. Boundary linter enforces FedRAMP High dedicated GovCloud & US-Person ops', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/packages', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        fedrampId: 'FR260999002',
        name: 'CommercialHighCloud',
        csoOrgName: 'CommercialHigh Inc.',
        agencyCode: 'GSA_FEDRAMP',
        impactLevel: 'HIGH',
        regions: ['US_EAST_1'],
        usPersonOnly: false,
        threePaoOrgName: 'Independent 3PAO LLC',
        threePaoAccreditation: 'A2LA-4001-01',
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'FEDRAMP_HIGH_GOVCLOUD_REQUIRED');
  });

  await t.test('12. Boundary linter rejects self-assessed 3PAO conflict of interest (3PAO_INDEPENDENCE)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/packages', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        fedrampId: 'FR260999003',
        name: 'SelfAssessedCloud',
        csoOrgName: 'SameOrg Corp',
        agencyCode: 'GSA_FEDRAMP',
        impactLevel: 'MODERATE',
        regions: ['US_GOV_WEST_1'],
        threePaoOrgName: 'SameOrg Corp',
        threePaoAccreditation: 'A2LA-4001-01',
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, '3PAO_INDEPENDENCE');
  });

  await t.test('13. Boundary linter rejects FIPS 199 under-categorization (HIGH data in LOW baseline)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/packages', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        fedrampId: 'FR260999004',
        name: 'UnderCatCloud',
        csoOrgName: 'UnderCat Inc.',
        agencyCode: 'GSA_FEDRAMP',
        impactLevel: 'LOW',
        fips199: { confidentiality: 'HIGH', integrity: 'LOW', availability: 'LOW' },
        regions: ['US_GOV_WEST_1'],
        threePaoOrgName: 'Independent 3PAO LLC',
        threePaoAccreditation: 'A2LA-4001-01',
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'BASELINE_UNDER_CATEGORIZED');
  });

  await t.test('14. Register valid FedRAMP Moderate + 20x CSO package (by CLOUD_SEC_ENGINEER)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/packages', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        fedrampId: 'FR260777888',
        name: 'CivicVault Federal CRM',
        csoOrgName: 'CivicVault GovTech Inc.',
        sponsoringAgency: 'Department of Veterans Affairs (VA)',
        agencyCode: 'VA_OIT',
        impactLevel: 'MODERATE',
        regions: ['US_GOV_WEST_1', 'US_GOV_EAST_1'],
        usPersonOnly: true,
        threePaoOrgName: 'Kratos Federal 3PAO LLC',
        threePaoAccreditation: 'A2LA-4188-01',
        fedramp20xEnabled: true,
        ksiAutomatedFeedUrl: 'https://ksi.civicvault.example.gov/feed',
      },
    });
    assert.equal(res.status, 201);
    createdPkgId = res.json.package.id;
    assert.equal(res.json.package.status, 'IN_PROCESS');
  });

  await t.test('15. Control state update recalculates NIST 800-53 readiness & 20x KSI score', async () => {
    const upd = await reqJson(baseUrl, 'PUT', `/api/packages/${createdPkgId}/controls/AC-2`, {
      apiKey: 'fedramp_eng_demo_004',
      body: { status: 'PARTIALLY_IMPLEMENTED', ksiAutomatedPass: false },
    });
    assert.equal(upd.status, 200);
    assert.ok(upd.json.readinessBps < 10000);

    const restore = await reqJson(baseUrl, 'PUT', `/api/packages/${createdPkgId}/controls/AC-2`, {
      apiKey: 'fedramp_eng_demo_004',
      body: { status: 'IMPLEMENTED', ksiAutomatedPass: true },
    });
    assert.equal(restore.status, 200);
    assert.equal(restore.json.readinessBps, 10000);
  });

  await t.test('16. Dual-Control SoD blocks author from certifying own ATO; AO Liaison certifies FRAT1', async () => {
    // Engineer lacks packages:certify (403)
    const forb = await reqJson(baseUrl, 'POST', `/api/packages/${createdPkgId}/certify-ato`, {
      apiKey: 'fedramp_eng_demo_004',
      body: { aoMemoRef: 'VA-ATO-2026-888' },
    });
    assert.equal(forb.status, 403);

    // AO Liaison certifies FRAT1
    const ok = await reqJson(baseUrl, 'POST', `/api/packages/${createdPkgId}/certify-ato`, {
      apiKey: 'fedramp_ao_demo_003',
      body: { aoMemoRef: 'VA-ATO-2026-888' },
    });
    assert.equal(ok.status, 200);
    oldAtoCert = ok.json.certificate.certificate;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const verified = verifyAtoCertificate(oldAtoCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.fedrampId, 'FR260777888');
  });

  await t.test('17. Monthly ConMon attestation blocked when 4 scan types incomplete (409 CONMON_SCAN_INCOMPLETE)', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/packages/${createdPkgId}/attest-conmon`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { conmonPeriod: '2026-12' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'CONMON_SCAN_INCOMPLETE');
  });

  await t.test('18. Record all 4 monthly ConMon scan types (>=95% coverage) & attest FRCM1', async () => {
    for (const scanType of ['OS_INFRA', 'WEB_APP_DAST', 'CONTAINER_IMAGE', 'DATABASE']) {
      const r = await reqJson(baseUrl, 'POST', '/api/scans', {
        apiKey: 'fedramp_eng_demo_004',
        body: { packageId: createdPkgId, scanType, assetsScanned: 99, totalAssets: 100 },
      });
      assert.equal(r.status, 201);
      assert.equal(r.json.assetCoverageBps, 9900);
    }
    const att = await reqJson(baseUrl, 'POST', `/api/packages/${createdPkgId}/attest-conmon`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { conmonPeriod: '2026-12' },
    });
    assert.equal(att.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const verified = verifyConMonCertificate(att.json.certificate.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.conmonPeriod, '2026-12');
  });

  await t.test('19. POA&M statutory 30/90/180-day SLA math & 14-day CISA KEV override', () => {
    const now = '2026-12-01T00:00:00.000Z';
    assert.equal(evaluatePoamSla({ severity: 'HIGH', detectedAt: now }).slaDays, 30);
    assert.equal(evaluatePoamSla({ severity: 'MODERATE', detectedAt: now }).slaDays, 90);
    assert.equal(evaluatePoamSla({ severity: 'LOW', detectedAt: now }).slaDays, 180);
    assert.equal(evaluatePoamSla({ severity: 'HIGH', detectedAt: now, isCisaKev: true }).slaDays, 14);
  });

  await t.test('20. POA&M intake rejects scheduled completion exceeding 30-day HIGH SLA (409 POAM_EXCEEDS_SLA_WINDOW)', async () => {
    const detectedAt = new Date().toISOString();
    const tooLate = new Date(Date.now() + 45 * 24 * 3600 * 1000).toISOString();
    const res = await reqJson(baseUrl, 'POST', '/api/poams', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: createdPkgId,
        controlId: 'SI-2',
        severity: 'HIGH',
        detectedAt,
        scheduledCompletionDate: tooLate,
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'POAM_EXCEEDS_SLA_WINDOW');
  });

  await t.test('21. Create valid HIGH POA&M & verify Dual-Control closeout requires clean rescan hash (FRPO1)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/poams', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: createdPkgId,
        controlId: 'SI-2',
        cveId: 'CVE-2026-99102',
        title: 'Patch OpenSSL TLS Parser',
        severity: 'HIGH',
        remediationBudgetCents: '125000',
      },
    });
    assert.equal(created.status, 201);
    createdPoamId = created.json.id;

    // Missing rescanEvidenceHash -> 400
    const noHash = await reqJson(baseUrl, 'POST', `/api/poams/${createdPoamId}/close`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { rescanEvidenceHash: 'short' },
    });
    assert.equal(noHash.status, 400);
    assert.equal(noHash.json.code, 'RESCAN_EVIDENCE_REQUIRED');

    // Close by CISO (Dual-Control SoD satisfied)
    const closed = await reqJson(baseUrl, 'POST', `/api/poams/${createdPoamId}/close`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { rescanEvidenceHash: 'sha256_clean_tenable_rescan_20261207_001' },
    });
    assert.equal(closed.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const verified = verifyPoamCertificate(closed.json.certificate.certificate, jwks);
    assert.equal(verified.valid, true);
  });

  await t.test('22. CISA KEV POA&M forbids RISK_ADJUSTMENT deviation (409 KEV_DEVIATION_FORBIDDEN)', async () => {
    const kev = await reqJson(baseUrl, 'POST', '/api/poams', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: createdPkgId,
        controlId: 'SI-2',
        cveId: 'CVE-2026-0001',
        title: 'CISA KEV Zero-Day Mitigation',
        severity: 'HIGH',
        isCisaKev: true,
      },
    });
    assert.equal(kev.status, 201);
    assert.equal(kev.json.slaDays, 14);
    createdKevPoamId = kev.json.id;

    const badDr = await reqJson(baseUrl, 'POST', '/api/deviations', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        poamId: createdKevPoamId,
        requestType: 'RISK_ADJUSTMENT',
        justification: 'Want to downgrade KEV',
        compensatingControls: 'WAF rule',
      },
    });
    assert.equal(badDr.status, 409);
    assert.equal(badDr.json.code, 'KEV_DEVIATION_FORBIDDEN');

    // Close the KEV POA&M cleanly so package can pass gate later
    const closed = await reqJson(baseUrl, 'POST', `/api/poams/${createdKevPoamId}/close`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { rescanEvidenceHash: 'sha256_kev_verified_patched_20261207' },
    });
    assert.equal(closed.status, 200);
  });

  await t.test('23. Overdue POA&M blocks FedRAMP Gate until Dual-Control Deviation Request (FRDR1) approved', async () => {
    const overdueDetected = new Date(Date.now() - 100 * 24 * 3600 * 1000).toISOString();
    const overdue = await reqJson(baseUrl, 'POST', '/api/poams', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: createdPkgId,
        controlId: 'CM-2',
        title: 'Legacy Vendor Driver Patch',
        severity: 'MODERATE',
        detectedAt: overdueDetected,
        allowOverdueIntake: true,
      },
    });
    assert.equal(overdue.status, 201);
    const overdueId = overdue.json.id;

    // Gate must now show POAM_SLA_BREACHED
    const gateBefore = await reqJson(baseUrl, 'GET', `/api/packages/${createdPkgId}/fedramp-gate`);
    assert.equal(gateBefore.json.decision, 'BLOCKED');
    assert.ok(gateBefore.json.blockers.some((b) => b.code === 'POAM_SLA_BREACHED'));

    // Submit VENDOR_DEPENDENCY deviation request
    const dr = await reqJson(baseUrl, 'POST', '/api/deviations', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        poamId: overdueId,
        requestType: 'VENDOR_DEPENDENCY',
        vendorEtaDate: new Date(Date.now() + 20 * 24 * 3600 * 1000).toISOString(),
        justification: 'Upstream OEM FIPS kernel driver pending release',
        compensatingControls: 'Strict VPC micro-segmentation + eBPF syscall deny-list',
      },
    });
    assert.equal(dr.status, 201);
    createdDeviationId = dr.json.id;

    // Approve by Agency AO Liaison -> FRDR1
    const appDr = await reqJson(baseUrl, 'POST', `/api/deviations/${createdDeviationId}/approve`, {
      apiKey: 'fedramp_ao_demo_003',
      body: { notes: 'Approved pending vendor ETA' },
    });
    assert.equal(appDr.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyDeviationCertificate(appDr.json.certificate.certificate, jwks).valid, true);

    // POAM_SLA_BREACHED cleared!
    const gateAfter = await reqJson(baseUrl, 'GET', `/api/packages/${createdPkgId}/fedramp-gate`);
    assert.equal(gateAfter.json.blockers.some((b) => b.code === 'POAM_SLA_BREACHED'), false);
  });

  await t.test('24. Transformative Significant Change Request (SCR) blocks gate & requires 3PAO SIA + AO approval (FRSC1)', async () => {
    const scr = await reqJson(baseUrl, 'POST', '/api/scrs', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: createdPkgId,
        title: 'Expand Boundary to Second GovCloud Region',
        description: 'Add US_GOV_EAST_1 disaster recovery enclave with cross-region KMS replication',
        changeType: 'BOUNDARY_EXPANSION',
        expandsBoundary: true,
        modifiesCrypto: true,
      },
    });
    assert.equal(scr.status, 201);
    assert.equal(scr.json.requiresAoPreApproval, true);
    assert.equal(scr.json.requires3paoSia, true);
    createdScrId = scr.json.id;

    // Gate blocked by SCR_APPROVAL_REQUIRED
    const gateBlocked = await reqJson(baseUrl, 'GET', `/api/packages/${createdPkgId}/fedramp-gate`);
    assert.ok(gateBlocked.json.blockers.some((b) => b.code === 'SCR_APPROVAL_REQUIRED'));

    // Approval without 3PAO SIA reference fails 409
    const noSia = await reqJson(baseUrl, 'POST', `/api/scrs/${createdScrId}/approve`, {
      apiKey: 'fedramp_ao_demo_003',
      body: {},
    });
    assert.equal(noSia.status, 409);
    assert.equal(noSia.json.code, 'THREE_PAO_SIA_REQUIRED');

    // Approve with 3PAO SIA reference -> FRSC1
    const okScr = await reqJson(baseUrl, 'POST', `/api/scrs/${createdScrId}/approve`, {
      apiKey: 'fedramp_ao_demo_003',
      body: { threePaoSiaRef: 'KRATOS-SIA-2026-099' },
    });
    assert.equal(okScr.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyScrCertificate(okScr.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('25. FIPS 140-3 validator flags deprecated MD5/SHA1/TLS-1.0 & expired FIPS 140-2 sunset', () => {
    const badAlg = evaluateFipsModule({
      cmvpNumber: '#4759',
      standard: 'FIPS_140_3',
      securityLevel: 1,
      fipsModeEnforced: true,
      algorithms: ['AES-256-GCM', 'MD5', 'TLS-1.0'],
    });
    assert.equal(badAlg.compliant, false);
    assert.ok(badAlg.errors.some((e) => e.code === 'PROHIBITED_CRYPTO_ALGORITHM'));

    const sunset = evaluateFipsModule(
      {
        cmvpNumber: '#3899',
        standard: 'FIPS_140_2',
        securityLevel: 1,
        fipsModeEnforced: true,
        algorithms: ['AES-256-GCM'],
      },
      '2026-12-07T00:00:00.000Z'
    );
    assert.equal(sunset.compliant, false);
    assert.ok(sunset.errors.some((e) => e.code === 'FIPS_140_2_SUNSET_EXPIRED'));
  });

  await t.test('26. Register FIPS 140-3 module & Dual-Control attest (FRCR1) clears package FedRAMP Gate to PASS', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/crypto', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: createdPkgId,
        moduleName: 'OpenSSL FIPS Provider 3.1.2',
        vendor: 'OpenSSL Software Foundation',
        cmvpNumber: '#4985',
        standard: 'FIPS_140_3',
        securityLevel: 1,
        fipsModeEnforced: true,
        algorithms: ['AES-256-GCM', 'TLS-1.3', 'SHA-384'],
      },
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.json.compliant, true);
    createdCryptoId = reg.json.id;

    // Dual-Control attestation by CISO -> FRCR1
    const att = await reqJson(baseUrl, 'POST', `/api/crypto/${createdCryptoId}/attest`, {
      apiKey: 'fedramp_ciso_demo_002',
    });
    assert.equal(att.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyCryptoCertificate(att.json.certificate.certificate, jwks).valid, true);

    // Entire package gate now PASSES!
    const gatePass = await reqJson(baseUrl, 'GET', `/api/packages/${createdPkgId}/fedramp-gate`);
    assert.equal(gatePass.status, 200);
    assert.equal(gatePass.json.decision, 'PASS');
  });

  await t.test('27. Non-compliant FIPS crypto module cannot be attested (409 CRYPTO_MODULE_NON_COMPLIANT)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/crypto', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: 'pkg_dod_high_002',
        moduleName: 'Legacy RC4 Shim',
        cmvpNumber: '#4999',
        standard: 'FIPS_140_3',
        securityLevel: 1,
        fipsModeEnforced: false,
        algorithms: ['RC4'],
      },
    });
    assert.equal(bad.status, 201);
    assert.equal(bad.json.compliant, false);
    const att = await reqJson(baseUrl, 'POST', `/api/crypto/${bad.json.id}/attest`, {
      apiKey: 'fedramp_ciso_demo_002',
    });
    assert.equal(att.status, 409);
    assert.equal(att.json.code, 'CRYPTO_MODULE_NON_COMPLIANT');

    // Clean up bad module from dod package so seeded dod gate stays clean for later tests
    app.store.mutate((st) => {
      st.cryptoModules = st.cryptoModules.filter((c) => c.id !== bad.json.id);
    });
  });

  await t.test('28. NIST OSCAL 1.1.2 ConMon / POA&M JSON compiler emits authentic schema & SHA-256 digest', async () => {
    const res = await reqJson(baseUrl, 'GET', `/api/packages/${createdPkgId}/oscal-conmon`);
    assert.equal(res.status, 200);
    assert.equal(res.json.oscalVersion, '1.1.2');
    assert.match(res.json.sha256, /^[0-9a-f]{64}$/);
    const poamDoc = res.json.document['plan-of-action-and-milestones'];
    assert.equal(poamDoc.metadata['oscal-version'], '1.1.2');
    assert.ok(poamDoc.observations.length >= 4);
    assert.ok(poamDoc.risks.length >= 3);
  });

  await t.test('29. Non-Waivable Statutory Guard blocks waiving US_SOVEREIGN_BOUNDARY & CISA_KEV_14D_MANDATE (403)', async () => {
    for (const ruleCode of ['US_SOVEREIGN_BOUNDARY', 'CISA_KEV_14D_MANDATE', 'FIPS_140_CRYPTO_DISABLE']) {
      const r = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: 'fedramp_eng_demo_004',
        body: { packageId: createdPkgId, ruleCode, justification: 'Attempt statutory bypass' },
      });
      assert.equal(r.status, 403);
      assert.equal(r.json.code, 'NON_WAIVABLE_STATUTORY_VIOLATION');
    }
  });

  await t.test('30. Controlled Non-Statutory Waiver follows Dual-Control SoD & issues FRWA1', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: createdPkgId,
        ruleCode: 'MONTHLY_SCAN_GRACE',
        justification: 'Planned GovCloud maintenance window 48h scan grace',
      },
    });
    assert.equal(w.status, 201);
    createdWaiverId = w.json.id;

    // Self-approval blocked (engineer lacks permission -> 403)
    const selfTry = await reqJson(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      apiKey: 'fedramp_eng_demo_004',
    });
    assert.equal(selfTry.status, 403);

    // AO Liaison approves -> FRWA1
    const ok = await reqJson(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      apiKey: 'fedramp_ao_demo_003',
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyWaiverCertificate(ok.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('31. Posture Radar runs portfolio evaluation (FRPR1) & enforces 24-hour cooldown (429)', async () => {
    const run1 = await reqJson(baseUrl, 'POST', '/api/radar/run', {
      apiKey: 'fedramp_ciso_demo_002',
      body: {},
    });
    assert.equal(run1.status, 200);
    assert.equal(run1.json.passing, 3);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyPostureCertificate(run1.json.certificate.certificate, jwks).valid, true);

    // Second run within 24h blocked -> 429
    const run2 = await reqJson(baseUrl, 'POST', '/api/radar/run', {
      apiKey: 'fedramp_ciso_demo_002',
      body: {},
    });
    assert.equal(run2.status, 429);
    assert.equal(run2.json.code, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('32. Global FedRAMP PMO / Agency AO Freeze locks mutations (423) & blocks FedRAMP Gate', async () => {
    const on = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'fedramp_ciso_demo_002',
      body: { active: true, reason: 'FedRAMP PMO Emergency Directive Audit' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.active, true);

    const blockedMut = await reqJson(baseUrl, 'POST', '/api/poams', {
      apiKey: 'fedramp_eng_demo_004',
      body: { packageId: createdPkgId, controlId: 'SI-2', severity: 'LOW' },
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.json.code, 'GLOBAL_PMO_FREEZE_ACTIVE');

    const gate = await reqJson(baseUrl, 'GET', `/api/packages/${createdPkgId}/fedramp-gate`);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.equal(gate.json.frozen, true);

    // Clear freeze
    const off = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'fedramp_ciso_demo_002',
      body: { active: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.active, false);
  });

  await t.test('33. Dual-Key Rotating Ed25519 JWKS keeps previously issued FRAT1 certificate valid', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: 'fedramp_ciso_demo_002' });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeys, 2);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyAtoCertificate(oldAtoCert, jwks).valid, true);
  });

  await t.test('34. Public certificate verifier endpoint validates & rejects tampered signatures', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/verify-certificate', {
      apiKey: null,
      body: { certificate: oldAtoCert, expectedPrefix: 'FRAT1' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);

    const bad = await reqJson(baseUrl, 'POST', '/api/verify-certificate', {
      apiKey: null,
      body: { certificate: oldAtoCert.slice(0, -4) + 'AAAA', expectedPrefix: 'FRAT1' },
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.valid, false);
  });

  await t.test('35. 7-Year AES-256-GCM AAD Vault stores & decrypts ConMon artifact cleanly', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: 'fedramp_ciso_demo_002',
      body: {
        packageId: createdPkgId,
        docType: '3PAO_SAR_PACKAGE',
        title: 'Security Assessment Report (SAR) 2026',
        content: 'TOP-SENSITIVE-CONMON-SAR-PAYLOAD-2026',
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.retentionYears, 7);
    createdVaultDocId = stored.json.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, {
      apiKey: 'fedramp_ciso_demo_002',
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'TOP-SENSITIVE-CONMON-SAR-PAYLOAD-2026');
  });

  await t.test('36. Vault KEK rotation re-wraps DEKs & preserves transparent decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: 'fedramp_ciso_demo_002' });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);
    assert.ok(rot.json.rewrappedDeks >= 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, {
      apiKey: 'fedramp_ciso_demo_002',
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'TOP-SENSITIVE-CONMON-SAR-PAYLOAD-2026');
  });

  await t.test('37. Vault Legal Hold (409) & 7-Year Statutory Retention Lock (409) protect evidence', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/hold`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { legalHold: true, reason: 'IG Audit Investigation' },
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.legalHold, true);

    const blockedHold = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { bypassRetention: true },
    });
    assert.equal(blockedHold.status, 409);
    assert.equal(blockedHold.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    // Release hold -> statutory 7-yr retention still blocks default shred (409)
    await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/hold`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { legalHold: false },
    });
    const blockedRet = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: {},
    });
    assert.equal(blockedRet.status, 409);
    assert.equal(blockedRet.json.code, 'VAULT_RETENTION_LOCKED');
  });

  await t.test('38. Vault tamper detection returns 422 VAULT_TAMPER_DETECTED on ciphertext bit-flip', async () => {
    const doc = app.store.getState().vault.documents.find((d) => d.id === createdVaultDocId);
    const origCipher = doc.ciphertext;
    doc.ciphertext = (origCipher[0] === 'a' ? 'b' : 'a') + origCipher.slice(1);
    const tampered = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, {
      apiKey: 'fedramp_ciso_demo_002',
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    doc.ciphertext = origCipher;
  });

  await t.test('39. Vault crypto-shred transitions document to SHREDDED & subsequent decrypt returns 410 GONE', async () => {
    const shred = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { bypassRetention: true },
    });
    assert.equal(shred.status, 200);
    assert.equal(shred.json.status, 'SHREDDED');

    const gone = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, {
      apiKey: 'fedramp_ciso_demo_002',
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('40. External Zero-Leakage 3PAO/AO Portal invite creation & Salted-Scrypt PIN auth (FRXP1)', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: 'fedramp_ciso_demo_002',
      body: {
        packageId: createdPkgId,
        portalRole: 'AGENCY_AO',
        recipientOrg: 'VA Office of Information & Technology',
        recipientEmail: 'ao@va.example.gov',
        pin: 'VA-AO-2026!',
      },
    });
    assert.equal(inv.status, 201);
    createdInviteId = inv.json.id;

    // Wrong PIN -> 401
    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: createdInviteId, pin: 'WRONG-PIN' },
    });
    assert.equal(badPin.status, 401);

    // Valid PIN -> FRXP1 token
    const goodPin = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: createdInviteId, pin: 'VA-AO-2026!' },
    });
    assert.equal(goodPin.status, 200);
    assert.ok(goodPin.json.token.startsWith('FRXP1.'));
    portalToken = goodPin.json.token;
  });

  await t.test('41. Scoped External Portal summary enforces Zero-Leakage & allows scoped RFI submission', async () => {
    const sum = await reqJson(baseUrl, 'GET', '/api/portal/summary', {
      apiKey: null,
      headers: { 'X-Portal-Token': portalToken },
    });
    assert.equal(sum.status, 200);
    assert.equal(sum.json.package.id, createdPkgId);
    assert.equal(sum.json.apiKeys, undefined);
    assert.equal(sum.json.vault, undefined);
    assert.equal(sum.json.waivers, undefined);

    const rfi = await reqJson(baseUrl, 'POST', '/api/portal/rfis', {
      apiKey: null,
      headers: { 'X-Portal-Token': portalToken },
      body: {
        controlId: 'SC-13',
        subject: 'Confirm OpenSSL FIPS 140-3 CMVP #4985 Scope',
        question: 'Does the FIPS provider cover inter-service mTLS traffic?',
      },
    });
    assert.equal(rfi.status, 201);
    assert.equal(rfi.json.packageId, createdPkgId);
  });

  await t.test('42. Revoking portal invite immediately invalidates active FRXP1 session via JTI revocation (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${createdInviteId}/revoke`, {
      apiKey: 'fedramp_ciso_demo_002',
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');

    const denied = await reqJson(baseUrl, 'GET', '/api/portal/summary', {
      apiKey: null,
      headers: { 'X-Portal-Token': portalToken },
    });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('43. 6-Role Agency-Scoped RBAC isolates DOD_DISA_LIAISON from GSA/VA packages, vault & exports', async () => {
    // DOD Liaison can only see DOD_DISA package
    const pkgs = await reqJson(baseUrl, 'GET', '/api/packages', { apiKey: 'fedramp_dod_demo_005' });
    assert.equal(pkgs.status, 200);
    assert.equal(pkgs.json.packages.length, 1);
    assert.equal(pkgs.json.packages[0].agencyCode, 'DOD_DISA');

    // Direct access to GSA package -> 403
    const forb = await reqJson(baseUrl, 'GET', '/api/packages/pkg_gsa_mod_001/fedramp-gate', {
      apiKey: 'fedramp_dod_demo_005',
    });
    assert.equal(forb.status, 403);
    assert.equal(forb.json.code, 'AGENCY_SCOPE_FORBIDDEN');

    // Auditor cannot write (403)
    const audWrite = await reqJson(baseUrl, 'POST', '/api/poams', {
      apiKey: 'fedramp_aud_demo_006',
      body: { packageId: 'pkg_gsa_mod_001', controlId: 'SI-2', severity: 'LOW' },
    });
    assert.equal(audWrite.status, 403);
  });

  await t.test('44. Prototype-pollution defense blocks __proto__ / constructor / prototype keys (400)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/poams', {
      body: '{"packageId":"pkg_gsa_mod_001","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('45. Hardened SSRF guard blocks file://, metadata IP, obfuscated numeric/octal/hex IP & IPv4-mapped IPv6', () => {
    const blocked = [
      'file:///etc/passwd',
      'http://169.254.169.254/latest/meta-data',
      'http://2130706433/admin',
      'http://0177.0.0.1/admin',
      'http://0x7f000001/admin',
      'http://[::ffff:7f00:0001]/admin',
      'http://user:pass@example.com/hook',
      'http://10.0.0.5/internal',
      'http://metadata.google.internal/computeMetadata',
    ];
    for (const u of blocked) {
      const check = validateOutboundUrl(u, { allowLoopback: false });
      assert.equal(check.valid, false, `Expected SSRF guard to block ${u}`);
    }
    assert.equal(validateOutboundUrl('https://siem.agency.example.gov/webhook', { allowLoopback: false }).valid, true);
  });

  await t.test('46. Live Dual-Secret HMAC Webhook delivery, secret rotation grace window & delivery replay', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: 'fedramp_ciso_demo_002',
      body: { name: 'Local Test Sink', url: `${sinkUrl}/hook`, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    createdWebhookId = wh.json.id;
    createdWebhookSecret = wh.json.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${createdWebhookId}/rotate`, {
      apiKey: 'fedramp_ciso_demo_002',
      body: { graceSeconds: 3600 },
    });
    assert.equal(rot.status, 200);
    createdWebhookPrevSecret = createdWebhookSecret;
    createdWebhookSecret = rot.json.secret;

    // Trigger event
    await reqJson(baseUrl, 'POST', '/api/scans', {
      apiKey: 'fedramp_eng_demo_004',
      body: { packageId: 'pkg_gsa_mod_001', scanType: 'OS_INFRA', assetsScanned: 250, totalAssets: 250 },
    });
    assert.ok(receivedWebhooks.length >= 1);
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    assert.equal(last.headers['x-fedrampforge-event'], 'conmon.scan_recorded');
    assert.match(last.headers['x-fedrampforge-signature'], /v1=/);
    assert.match(last.headers['x-fedrampforge-signature'], /v1_prev=/);

    const list = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: 'fedramp_ciso_demo_002' });
    createdDeliveryId = list.json.deliveries[list.json.deliveries.length - 1].id;
    const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${createdDeliveryId}/replay`, {
      apiKey: 'fedramp_ciso_demo_002',
    });
    assert.equal(replayed.status, 200);
    assert.equal(replayed.json.ok, true);
  });

  await t.test('47. Express fedRampForgeWebhookMiddleware accepts valid current/previous HMAC & rejects forged (401)', () => {
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    const mw = fedRampForgeWebhookMiddleware({
      secret: createdWebhookSecret,
      previousSecret: createdWebhookPrevSecret,
    });
    let passed = false;
    mw(
      { headers: last.headers, rawBody: last.rawBody },
      { status() { return { json() {} }; } },
      () => { passed = true; }
    );
    assert.equal(passed, true);

    let rejectedStatus = 0;
    mw(
      { headers: { 'x-fedrampforge-signature': 't=1700000000,v1=deadbeef' }, rawBody: last.rawBody },
      { status(s) { rejectedStatus = s; return { json() {} }; } },
      () => { throw new Error('Should not pass'); }
    );
    assert.equal(rejectedStatus, 401);
  });

  await t.test('48. Live SSE event stream connects & streams real-time ConMon events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': 'fedramp_adm_demo_001' },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const firstChunk = await reader.read();
    const text = new TextDecoder().decode(firstChunk.value);
    assert.match(text, /event: connected/);
    controller.abort();
  });

  await t.test('49. Wire-verified UTF-8 BOM (0xEF 0xBB 0xBF) CSV exports neutralize Excel formulas & enforce agency scope', async () => {
    // Inject formula-bearing POA&M title on GSA package
    await reqJson(baseUrl, 'POST', '/api/poams', {
      apiKey: 'fedramp_eng_demo_004',
      body: { packageId: 'pkg_gsa_mod_001', controlId: 'SI-2', title: '=CMD("calc") Formula Test', severity: 'LOW' },
    });

    const rawRes = await fetch(`${baseUrl}/api/exports/poams.csv`, {
      headers: { 'X-API-Key': 'fedramp_adm_demo_001' },
    });
    assert.equal(rawRes.status, 200);
    const buf = Buffer.from(await rawRes.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const csvText = buf.toString('utf8');
    assert.ok(csvText.includes("'=CMD("));

    // Agency-scoped CSV for DOD_DISA must exclude GSA formula POA&M
    const dodCsv = await fetch(`${baseUrl}/api/exports/poams.csv`, {
      headers: { 'X-API-Key': 'fedramp_dod_demo_005' },
    });
    const dodText = await dodCsv.text();
    assert.equal(dodText.includes('pkg_gsa_mod_001'), false);
    assert.equal(dodText.includes('pkg_dod_high_002'), true);

    // Crypto & Audit CSV BOM checks
    const cryptoRes = await fetch(`${baseUrl}/api/exports/crypto.csv`, {
      headers: { 'X-API-Key': 'fedramp_adm_demo_001' },
    });
    const cBuf = Buffer.from(await cryptoRes.arrayBuffer());
    assert.deepEqual([...cBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);

    const auditRes = await fetch(`${baseUrl}/api/exports/audit.csv`, {
      headers: { 'X-API-Key': 'fedramp_adm_demo_001' },
    });
    const aBuf = Buffer.from(await auditRes.arrayBuffer());
    assert.deepEqual([...aBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
  });

  await t.test('50. XSS-safe printable A4 ConMon Executive Pack HTML escapes hostile payloads', async () => {
    await reqJson(baseUrl, 'POST', '/api/poams', {
      apiKey: 'fedramp_eng_demo_004',
      body: { packageId: 'pkg_gsa_mod_001', controlId: 'SI-2', title: '<script>alert(1)</script>', severity: 'LOW' },
    });
    const htmlRes = await reqJson(baseUrl, 'GET', '/api/exports/conmon-pack.html');
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert(1)</script>'), false);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });

  await t.test('51. Prometheus /metrics endpoint exposes FedRAMP ConMon gauges & counters', async () => {
    const m = await reqJson(baseUrl, 'GET', '/metrics', { apiKey: null });
    assert.equal(m.status, 200);
    assert.match(m.text, /fedrampforge_packages_total 3/);
    assert.match(m.text, /fedrampforge_audit_events_total \d+/);
  });

  await t.test('52. Public posture endpoint & 1-line Shadow-DOM widget.js serve with CORS header', async () => {
    const pub = await reqJson(baseUrl, 'GET', `/api/public/posture/${createdPkgId}`, { apiKey: null });
    assert.equal(pub.status, 200);
    assert.equal(pub.json.decision, 'PASS');
    assert.equal(pub.headers.get('access-control-allow-origin'), '*');

    const widget = await reqJson(baseUrl, 'GET', '/widget.js', { apiKey: null });
    assert.equal(widget.status, 200);
    assert.match(widget.text, /attachShadow/);
  });

  await t.test('53. Official Zero-Dependency SDK FedRAMPForgeClient end-to-end calls', async () => {
    const client = new FedRAMPForgeClient({ baseUrl, apiKey: 'fedramp_adm_demo_001' });
    const health = await client.getHealth();
    assert.equal(health.ok, true);
    const gate = await client.getFedRampGate(createdPkgId);
    assert.equal(gate.decision, 'PASS');
    const oscal = await client.getOscalConMon(createdPkgId);
    assert.equal(oscal.oscalVersion, '1.1.2');
  });

  await t.test('54. Express requireFedRampAuthorized middleware passes PASS, returns 451 when BLOCKED & 423 on Freeze', async () => {
    const mwPass = requireFedRampAuthorized({ baseUrl, apiKey: 'fedramp_adm_demo_001', packageId: createdPkgId });
    let nextCalled = false;
    await mwPass({}, { status() { return { json() {} }; } }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    // Freeze -> 423
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'fedramp_ciso_demo_002',
      body: { active: true, reason: 'Express Middleware Freeze Test' },
    });
    let freezeCode = 0;
    await mwPass({}, { status(s) { freezeCode = s; return { json() {} }; } }, () => {});
    assert.equal(freezeCode, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'fedramp_ciso_demo_002',
      body: { active: false },
    });

    // Add unapproved transformative SCR -> 451
    const blockerScr = await reqJson(baseUrl, 'POST', '/api/scrs', {
      apiKey: 'fedramp_eng_demo_004',
      body: {
        packageId: createdPkgId,
        title: 'Unapproved Interconnection',
        description: 'Direct federal interconnection test',
        changeType: 'NEW_INTERCONNECTION',
        addsInterconnection: true,
      },
    });
    let blockedCode = 0;
    await mwPass({}, { status(s) { blockedCode = s; return { json() {} }; } }, () => {});
    assert.equal(blockedCode, 451);

    // Approve SCR so package returns to PASS
    await reqJson(baseUrl, 'POST', `/api/scrs/${blockerScr.json.id}/approve`, {
      apiKey: 'fedramp_ao_demo_003',
      body: { threePaoSiaRef: 'SIA-CLEAR-451' },
    });
  });

  await t.test('55. Async CLI offline commands: validate-id, fips199, check-poam-sla, check-fips-module', async () => {
    const r1 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-id', 'FR230481920']);
    assert.equal(JSON.parse(r1.stdout).valid, true);

    const r2 = await execFileAsync(process.execPath, [CLI_PATH, 'fips199', '--c', 'LOW', '--i', 'HIGH', '--a', 'MODERATE']);
    assert.equal(JSON.parse(r2.stdout).highWaterMark, 'HIGH');

    const r3 = await execFileAsync(process.execPath, [CLI_PATH, 'check-poam-sla', '--severity', 'HIGH', '--kev']);
    assert.equal(JSON.parse(r3.stdout).slaDays, 14);

    const r4 = await execFileAsync(process.execPath, [CLI_PATH, 'check-fips-module', '--cmvp', '#4759', '--standard', 'FIPS_140_3']);
    assert.equal(JSON.parse(r4.stdout).compliant, true);
  });

  await t.test('56. Async CLI live commands: fedramp-gate (exit 0 PASS / exit 2 BLOCKED) & oscal-conmon', async () => {
    const passRes = await execFileAsync(process.execPath, [
      CLI_PATH,
      'fedramp-gate',
      '--package',
      createdPkgId,
      '--url',
      baseUrl,
      '--api-key',
      'fedramp_adm_demo_001',
    ]);
    assert.equal(JSON.parse(passRes.stdout).decision, 'PASS');

    const oscalRes = await execFileAsync(process.execPath, [
      CLI_PATH,
      'oscal-conmon',
      '--package',
      createdPkgId,
      '--url',
      baseUrl,
      '--api-key',
      'fedramp_adm_demo_001',
    ]);
    assert.equal(JSON.parse(oscalRes.stdout).oscalVersion, '1.1.2');

    // Trigger freeze -> CLI fedramp-gate must exit with code 2
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'fedramp_ciso_demo_002',
      body: { active: true, reason: 'CLI Exit 2 Test' },
    });
    await assert.rejects(
      execFileAsync(process.execPath, [
        CLI_PATH,
        'fedramp-gate',
        '--package',
        createdPkgId,
        '--url',
        baseUrl,
        '--api-key',
        'fedramp_adm_demo_001',
      ]),
      (err) => err.code === 2
    );
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'fedramp_ciso_demo_002',
      body: { active: false },
    });
  });

  await t.test('57. Strict CSP Hygiene: zero inline scripts, zero inline styles, zero on*= handlers, zero innerHTML', () => {
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', htmlFile), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `Inline <script> found in ${htmlFile}`);
      assert.equal(/<style\b/i.test(content), false, `Inline <style> found in ${htmlFile}`);
      assert.equal(/\bon[a-z]+\s*=/i.test(content), false, `Inline event handler found in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', jsFile), 'utf8');
      assert.equal(/\.innerHTML\b/.test(content), false, `innerHTML found in ${jsFile}`);
    }
  });

  await t.test('58. 100% UI-to-API Route Parity between public/app.js + public/portal.js and src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiSrc =
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'app.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'portal.js'), 'utf8');

    const routeMatches = [...uiSrc.matchAll(/['"`](\/api\/[^'"`?]+)/g)].map((m) => m[1]);
    assert.ok(routeMatches.length >= 15, 'Expected >= 15 UI API route calls');

    for (const rawRoute of routeMatches) {
      const normalized = rawRoute.replace(/\$\{[^}]+\}/g, ':param');
      const staticPrefix = normalized.split('/:param')[0];
      const escapedPrefix = staticPrefix.replace(/\//g, '\\/');
      const foundDirect = serverSrc.includes(staticPrefix);
      const foundRegex = serverSrc.includes(escapedPrefix);
      assert.ok(foundDirect || foundRegex, `UI route "${rawRoute}" has no matching handler in src/server.js`);
    }
  });

  await t.test('59. Tamper-evident SHA-256 audit chain verifies 100% intact & detects single-field tampering', async () => {
    const auditRes = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.json.verification.valid, true);
    assert.ok(auditRes.json.verification.count >= 15);

    const copy = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    copy[1].action = 'TAMPERED_ACTION';
    assert.equal(verifyAuditChain(copy).valid, false);
  });

  await t.test('60. AtomicStore cold-restart persistence preserves packages, certificates, vault & audit chain', async () => {
    const reloaded = createServer({ dataFile: stateFile, allowLoopbackWebhooks: true });
    const reloadedUrl = await startHttpServer(reloaded.server);
    try {
      const ov = await reqJson(reloadedUrl, 'GET', '/api/overview');
      assert.equal(ov.status, 200);
      assert.equal(ov.json.metrics.totalPackages, 3);
      const gate = await reqJson(reloadedUrl, 'GET', `/api/packages/${createdPkgId}/fedramp-gate`);
      assert.equal(gate.json.decision, 'PASS');
      const aud = await reqJson(reloadedUrl, 'GET', '/api/audit');
      assert.equal(aud.json.verification.valid, true);
    } finally {
      await stopHttpServer(reloaded.server);
    }
  });
});
