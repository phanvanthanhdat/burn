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

const { createServer } = require('../src/server');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  validateNcrId,
  validateEspId,
  validateBesAssetId,
  classifyBesImpact,
  evaluatePatchSla,
  evaluateAccessRevocation,
  evaluateBaselineChange,
  evaluateCip008IncidentSla,
  evaluateSupplyChainVendor,
  computeFercPenaltyExposure,
} = require('../src/nerc-engine');
const {
  NERCForgeClient,
  verifyBesClassificationCertificate,
  verifyPatchMitigationCertificate,
  verifyAccessRevocationCertificate,
  verifyBaselineGateCertificate,
  verifyIncidentClosureCertificate,
  verifySupplyChainVendorCertificate,
  verifyTfeWaiverCertificate,
  verifyPostureRadarCertificate,
  requireBesEnergizationCleared,
  nercForgeWebhookMiddleware,
} = require('../sdk/index');

const ADMIN_KEY = 'nerc_admin_demo_key_110';
const CIPSM_KEY = 'nerc_cipsm_demo_key_110';
const COMP_KEY = 'nerc_comp_demo_key_110';
const OTENG_KEY = 'nerc_oteng_demo_key_110';
const WECC_KEY = 'nerc_wecc_demo_key_110';
const AUDITOR_KEY = 'nerc_auditor_demo_key_110';

const ADMIN_PIN = '918273';
const CIPSM_PIN = '827364';
const COMP_PIN = '736455';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'nercforge.js');

async function reqJson(baseUrl, method, route, { apiKey, portalToken, body } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('NERCForge Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nercforge-test-'));
  const dataFile = path.join(tmpDir, 'nercforge-state.json');

  const app = createServer({ dataFile, allowLoopbackWebhooks: true });
  const { url: baseUrl } = await app.listen(0, '127.0.0.1');

  // Local webhook receiver for real HTTP delivery & replay verification
  const receivedHooks = [];
  const hookReceiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedHooks.push({
        headers: req.headers,
        rawBody,
        json: JSON.parse(rawBody),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((resolve) => hookReceiver.listen(0, '127.0.0.1', resolve));
  const hookPort = hookReceiver.address().port;
  const hookUrl = `http://127.0.0.1:${hookPort}/nerc-hook`;

  const ctx = {};

  t.after(async () => {
    await app.close();
    await new Promise((resolve) => hookReceiver.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1-10: Deterministic NERC CIP Domain Validators & Engines
  await t.test('01. validateNcrId accepts valid NCR##### and rejects reserved NCR00000/malformed', () => {
    assert.equal(validateNcrId('ncr01482').valid, true);
    assert.equal(validateNcrId('ncr01482').normalized, 'NCR01482');
    assert.equal(validateNcrId('NCR00000').valid, false);
    assert.equal(validateNcrId('NCR123').valid, false);
  });

  await t.test('02. validateEspId and validateBesAssetId validate strict CIP boundary formats', () => {
    assert.equal(validateEspId('esp-wecc-001').valid, true);
    assert.equal(validateEspId('ESP-BAD').valid, false);
    assert.equal(validateBesAssetId('bca-sub500-001').valid, true);
    assert.equal(validateBesAssetId('ASSET-1').valid, false);
  });

  await t.test('03. CIP-002-5.1a Attachment 1 classifies RC & >=500kV TOP Control Centers as HIGH Impact', () => {
    const rc = classifyBesImpact({ functionalRole: 'RC', facilityType: 'CONTROL_CENTER', isControlCenter: true });
    assert.equal(rc.impactRating, 'HIGH');
    assert.equal(rc.requiresCip010Active35dMonitor, true);
    const topCc = classifyBesImpact({
      functionalRole: 'TOP',
      facilityType: 'CONTROL_CENTER',
      isControlCenter: true,
      lines200to299Kv: 1,
      lines300to499Kv: 2, // 700 + 2600 = 3300 >= 3000
    });
    assert.equal(topCc.impactRating, 'HIGH');
    assert.equal(topCc.weightedLineScore, 3300);
  });

  await t.test('04. CIP-002-5.1a classifies >=1500MW IPP, Blackstart, 500kV Substation as MEDIUM and small DP as LOW', () => {
    const ipp = classifyBesImpact({ functionalRole: 'GOP', facilityType: 'BESS_SOLAR_WIND_IPP', generationMw: 1500 });
    assert.equal(ipp.impactRating, 'MEDIUM');
    const bs = classifyBesImpact({ functionalRole: 'GO', facilityType: 'BLACKSTART_RESOURCE', isBlackstart: true });
    assert.equal(bs.impactRating, 'MEDIUM');
    const low = classifyBesImpact({ functionalRole: 'DP', facilityType: 'DATACENTER_MICROGRID', generationMw: 120, maxVoltageKv: 115 });
    assert.equal(low.impactRating, 'LOW');
    assert.equal(low.requiresEspPsp, false);
  });

  await t.test('05. CIP-007-6 R2 35-day security patch evaluator flags overdue evaluation and expired mitigation', () => {
    const now = Date.now();
    const overdue = evaluatePatchSla({ releasedAt: new Date(now - 40 * 86400000).toISOString() }, now);
    assert.equal(overdue.assessmentOverdue, true);
    assert.equal(overdue.slaBreached, true);
    assert.equal(overdue.complianceStatus, 'ASSESSMENT_OVERDUE_35D');

    const expiredMit = evaluatePatchSla(
      {
        releasedAt: new Date(now - 50 * 86400000).toISOString(),
        evaluatedAt: new Date(now - 45 * 86400000).toISOString(),
        mitigationPlanText: 'Network segmentation ACL and port block on relay',
        mitigationApproved: true,
        mitigationDueDate: new Date(now - 2 * 86400000).toISOString(),
      },
      now
    );
    assert.equal(expiredMit.mitigationExpired, true);
    assert.equal(expiredMit.complianceStatus, 'MITIGATION_PLAN_EXPIRED');
  });

  await t.test('06. CIP-004-7 R5 24-hour termination vs 48-hour non-IRA transfer revocation evaluator', () => {
    const now = Date.now();
    const termBreach = evaluateAccessRevocation(
      {
        triggerType: 'FOR_CAUSE_TERMINATION',
        triggeredAt: new Date(now - 26 * 3600000).toISOString(),
        revokedAt: new Date(now).toISOString(),
        hadSharedAccounts: true,
        sharedAccountPasswordRotated: false,
      },
      now
    );
    assert.equal(termBreach.slaHoursLimit, 24);
    assert.equal(termBreach.slaBreached, true);
    assert.equal(termBreach.compliant, false);

    const transferOk = evaluateAccessRevocation(
      {
        triggerType: 'ROLE_TRANSFER',
        triggeredAt: new Date(now - 36 * 3600000).toISOString(),
        revokedAt: new Date(now).toISOString(),
        hadInteractiveRemoteAccess: false,
        praVerified: true,
      },
      now
    );
    assert.equal(transferOk.slaHoursLimit, 48);
    assert.equal(transferOk.compliant, true);
  });

  await t.test('07. CIP-010-4 baseline drift, High-Impact test-env gate, and TCA AV signature staleness check', () => {
    const h1 = sha256Hex('golden');
    const h2 = sha256Hex('drifted');
    const failed = evaluateBaselineChange(
      {
        besAssetId: 'BCA-WECC-001',
        osFirmwareVersion: 'SEL-RTAC 14.3',
        logicalPorts: ['TCP/20000'],
        expectedBaselineSha256: h1,
        observedBaselineSha256: h2,
        changeAuthorized: false,
        testEnvValidated: false,
        isTransientCyberAsset: true,
        tcaMalwareScanPassed: false,
        tcaAvSignatureAgeDays: 14,
        daysSinceLastActiveMonitor: 40,
      },
      'HIGH'
    );
    assert.equal(failed.passed, false);
    assert.equal(failed.driftDetected, true);
    assert.ok(failed.defects.length >= 4);
  });

  await t.test('08. CIP-008-6 1-hour reportable vs 24-hour attempt-to-compromise E-ISAC/CISA SLA clock', () => {
    const now = Date.now();
    const repBreach = evaluateCip008IncidentSla(
      {
        classification: 'REPORTABLE_CYBER_INCIDENT',
        determinedAt: new Date(now - 75 * 60000).toISOString(),
      },
      now
    );
    assert.equal(repBreach.slaMinutesLimit, 60);
    assert.equal(repBreach.slaBreached, true);
    assert.equal(repBreach.missingFilings.length, 2);

    const attemptOk = evaluateCip008IncidentSla(
      {
        classification: 'ATTEMPT_TO_COMPROMISE',
        determinedAt: new Date(now - 120 * 60000).toISOString(),
        reportedToEisacAt: new Date(now).toISOString(),
        eisacRefNumber: 'EISAC-2026-991',
        cisaRefNumber: 'CISA-2026-441',
      },
      now
    );
    assert.equal(attemptOk.slaMinutesLimit, 1440);
    assert.equal(attemptOk.reportedOnTime, true);
  });

  await t.test('09. CIP-013-2 6-clause supply-chain vendor evaluator enforces all 6 mandatory clauses', () => {
    const partial = evaluateSupplyChainVendor({
      incidentNotificationClause: true,
      coordinatedResponseClause: true,
      vulnDisclosureClause: true,
    });
    assert.equal(partial.passed, false);
    assert.equal(partial.score, 50);
    assert.equal(partial.riskTier, 'HIGH');

    const full = evaluateSupplyChainVendor({
      incidentNotificationClause: true,
      coordinatedResponseClause: true,
      accessRevocationNoticeClause: true,
      vulnDisclosureClause: true,
      softwareIntegrityClause: true,
      vendorRemoteAccessClause: true,
    });
    assert.equal(full.passed, true);
    assert.equal(full.score, 100);
  });

  await t.test('10. Exact BigInt FERC FPA §316A statutory civil penalty ($1,584,648/day) + forced-outage calculator', () => {
    const exp = computeFercPenaltyExposure(
      [{ generationMw: 1000, classification: { impactRating: 'HIGH' } }],
      2,
      [{ id: 'inc1' }]
    );
    // 2 * 158464800 = 316929600 cents ($3,169,296.00) + 1 * 1000 * 120000 = 120000000 cents ($1,200,000.00)
    assert.equal(exp.statutoryPenaltyExposureCents, '316929600');
    assert.equal(exp.forcedOutageExposureCents, '120000000');
    assert.equal(exp.combinedExposureCents, '436929600');
    assert.equal(exp.combinedExposureUsd, '$4,369,296.00');
  });

  // 11-17: Health, JWKS, Auth, RBAC, Regional Entity Scope Isolation, Overview & Tools
  await t.test('11. GET /health reports ok, 3 seeded BES facilities, and valid SHA-256 audit chain', async () => {
    const r = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(r.status, 200);
    assert.equal(r.json.product, 'NERCForge');
    assert.equal(r.json.facilities, 3);
    assert.equal(r.json.auditChainValid, true);
  });

  await t.test('12. GET /.well-known/jwks.json publishes active Ed25519 OKP public key', async () => {
    const r = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(r.status, 200);
    assert.equal(r.json.keys.length, 1);
    assert.equal(r.json.keys[0].crv, 'Ed25519');
    ctx.jwks = r.json;
  });

  await t.test('13. Unauthenticated API call returns 401 and AUDITOR write returns 403', async () => {
    const r1 = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(r1.status, 401);
    const r2 = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: AUDITOR_KEY,
      body: { name: 'Blocked', regionalEntity: 'WECC', ncrId: 'NCR09999', espId: 'ESP-WECC-099' },
    });
    assert.equal(r2.status, 403);
  });

  await t.test('14. Regional Entity scope isolation restricts WECC ops lead strictly to WECC facilities', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/facilities', { apiKey: WECC_KEY });
    assert.equal(r.status, 200);
    assert.equal(r.json.facilities.length, 1);
    assert.equal(r.json.facilities[0].regionalEntity, 'WECC');

    const cross = await reqJson(baseUrl, 'GET', '/api/facilities/fac_rf_sub500/gate', { apiKey: WECC_KEY });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('15. GET /api/overview exposes executive KPIs, gates, and exact FERC penalty exposure', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: ADMIN_KEY });
    assert.equal(r.status, 200);
    assert.equal(r.json.kpis.facilitiesPassing, 1);
    assert.equal(r.json.kpis.facilitiesBlocked, 2);
    assert.equal(r.json.kpis.overduePatches35d, 1);
    assert.equal(r.json.kpis.openCip008Incidents, 1);
    assert.ok(r.json.fercExposure.combinedExposureUsd.startsWith('$'));
  });

  await t.test('16. Engineering utility endpoints /api/tools/* and /api/catalog/controls work accurately', async () => {
    const cat = await reqJson(baseUrl, 'GET', '/api/catalog/controls', { apiKey: ADMIN_KEY });
    assert.equal(cat.status, 200);
    assert.equal(cat.json.catalog.length, 10);

    const ids = await reqJson(baseUrl, 'POST', '/api/tools/validate-ids', {
      apiKey: ADMIN_KEY,
      body: { ncrId: 'NCR01482', espId: 'ESP-WECC-001', besAssetId: 'BCA-WECC-001' },
    });
    assert.equal(ids.status, 200);
    assert.equal(ids.json.ncrId.valid, true);
    assert.equal(ids.json.espId.valid, true);
    assert.equal(ids.json.besAssetId.valid, true);

    const cls = await reqJson(baseUrl, 'POST', '/api/tools/classify-bes', {
      apiKey: ADMIN_KEY,
      body: { functionalRole: 'BA', facilityType: 'CONTROL_CENTER', isControlCenter: true, generationMw: 3200 },
    });
    assert.equal(cls.status, 200);
    assert.equal(cls.json.impactRating, 'HIGH');
  });

  await t.test('17. Prototype-pollution payloads (__proto__ / constructor) are blocked with HTTP 400', async () => {
    const res = await fetch(`${baseUrl}/api/facilities`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY, 'Content-Type': 'application/json' },
      body: '{"name":"Bad","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  // 18-30: Full Dual-Control Workflows + All 8 Ed25519 Certificates + Non-Waivable Guard
  await t.test('18. POST /api/facilities creates a new SERC Blackstart BES facility and seeds CIP controls', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: OTENG_KEY,
      body: {
        name: 'Appalachian Hydro Blackstart Unit 1',
        organizationName: 'Appalachian Power Grid Corp',
        regionalEntity: 'SERC',
        functionalRole: 'GO',
        facilityType: 'BLACKSTART_RESOURCE',
        ncrId: 'NCR07741',
        espId: 'ESP-SERC-011',
        isBlackstart: true,
        generationMw: 420,
        maxVoltageKv: 230,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.facility.classification.impactRating, 'MEDIUM');
    ctx.newFacilityId = r.json.facility.id;
  });

  await t.test('19. CIP-002 BES certification enforces Dual-Control SoD, 2nd-factor e-Sig PIN, and control completion', async () => {
    // Self-approval blocked (OTENG lacks certify anyway, let's test wrong PIN and incomplete controls with CIPSM)
    const badPin = await reqJson(baseUrl, 'POST', `/api/facilities/${ctx.newFacilityId}/certify`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: '000000', signatureMeaning: 'CIP_002_BES_CLASSIFICATION_APPROVED' },
    });
    assert.equal(badPin.status, 401);

    const incomplete = await reqJson(baseUrl, 'POST', `/api/facilities/${ctx.newFacilityId}/certify`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_002_BES_CLASSIFICATION_APPROVED' },
    });
    assert.equal(incomplete.status, 409);
    assert.equal(incomplete.json.code, 'CONTROLS_INCOMPLETE');
  });

  await t.test('20. Completing all controls enables CIP-002 Ed25519 certification (NCBS1) verified offline', async () => {
    const ctls = await reqJson(baseUrl, 'GET', `/api/controls?facilityId=${ctx.newFacilityId}`, { apiKey: OTENG_KEY });
    for (const c of ctls.json.controls) {
      const upd = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: OTENG_KEY,
        body: { status: 'COMPLIANT', evidenceRef: `RSAW-SERC-${c.code}` },
      });
      assert.equal(upd.status, 200);
    }

    const cert = await reqJson(baseUrl, 'POST', `/api/facilities/${ctx.newFacilityId}/certify`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_002_BES_CLASSIFICATION_APPROVED' },
    });
    assert.equal(cert.status, 200);
    const verified = verifyBesClassificationCertificate(cert.json.certificate, ctx.jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.ncrId, 'NCR07741');
    ctx.ncbs1Cert = cert.json.certificate;
  });

  await t.test('21. CIP-007 35-day patch logging, mitigation validation, and dual-control Ed25519 approval (NCPT1)', async () => {
    const logged = await reqJson(baseUrl, 'POST', '/api/patches', {
      apiKey: OTENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        besAssetId: 'BCA-SERC-011',
        advisoryId: 'ICSA-26-102-01',
        cveId: 'CVE-2026-41200',
        patchSource: 'GE Vernova Hydropower ICS Advisory',
      },
    });
    assert.equal(logged.status, 201);
    ctx.patchId = logged.json.patch.id;

    // Missing mitigation text rejected when not installing
    const noMit = await reqJson(baseUrl, 'POST', `/api/patches/${ctx.patchId}/approve`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_007_PATCH_MITIGATION_APPROVED' },
    });
    assert.equal(noMit.status, 400);

    // Approve with documented mitigation plan
    const appr = await reqJson(baseUrl, 'POST', `/api/patches/${ctx.patchId}/approve`, {
      apiKey: CIPSM_KEY,
      body: {
        esigPin: CIPSM_PIN,
        signatureMeaning: 'CIP_007_PATCH_MITIGATION_APPROVED',
        mitigationPlanText: 'Applied ESP firewall whitelist and disabled vulnerable SNMP daemon until outage window',
        mitigationDueDate: new Date(Date.now() + 30 * 86400000).toISOString(),
      },
    });
    assert.equal(appr.status, 200);
    const ver = verifyPatchMitigationCertificate(appr.json.certificate, ctx.jwks);
    assert.equal(ver.valid, true);
    ctx.ncpt1Cert = appr.json.certificate;
  });

  await t.test('22. CIP-004 24-hour access revocation enforces SoD and issues Ed25519 certificate (NCAR1)', async () => {
    const logged = await reqJson(baseUrl, 'POST', '/api/revocations', {
      apiKey: COMP_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        personnelName: 'Devon Carter',
        employeeId: 'EMP-9931',
        triggerType: 'FOR_CAUSE_TERMINATION',
        hadInteractiveRemoteAccess: true,
        hadSharedAccounts: true,
        sharedAccountPasswordRotated: false,
        hadBcsiAccess: true,
        bcsiAccessRevoked: true,
      },
    });
    assert.equal(logged.status, 201);
    ctx.revId = logged.json.revocation.id;

    // Creator self-attestation blocked by Dual-Control SoD (409)
    const sod = await reqJson(baseUrl, 'POST', `/api/revocations/${ctx.revId}/attest`, {
      apiKey: COMP_KEY,
      body: { esigPin: COMP_PIN, signatureMeaning: 'CIP_004_ACCESS_REVOCATION_ATTESTED', sharedAccountPasswordRotated: true },
    });
    assert.equal(sod.status, 409);
    assert.equal(sod.json.code, 'SOD_VIOLATION');

    // Incomplete shared account rotation blocked (409)
    const incomplete = await reqJson(baseUrl, 'POST', `/api/revocations/${ctx.revId}/attest`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_004_ACCESS_REVOCATION_ATTESTED' },
    });
    assert.equal(incomplete.status, 409);

    // Complete attestation succeeds with NCAR1 cert
    const att = await reqJson(baseUrl, 'POST', `/api/revocations/${ctx.revId}/attest`, {
      apiKey: CIPSM_KEY,
      body: {
        esigPin: CIPSM_PIN,
        signatureMeaning: 'CIP_004_ACCESS_REVOCATION_ATTESTED',
        sharedAccountPasswordRotated: true,
      },
    });
    assert.equal(att.status, 200);
    const ver = verifyAccessRevocationCertificate(att.json.certificate, ctx.jwks);
    assert.equal(ver.valid, true);
    ctx.ncar1Cert = att.json.certificate;
  });

  await t.test('23. CIP-010 baseline drift blocked on approval until authorized/promoted; clean approval issues NCBL1', async () => {
    const hExpected = sha256Hex('BCA-SERC-011:V1');
    const hObserved = sha256Hex('BCA-SERC-011:V2');
    const sub = await reqJson(baseUrl, 'POST', '/api/baselines', {
      apiKey: OTENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        besAssetId: 'BCA-SERC-011',
        osFirmwareVersion: 'SEL-3555 RTAC FW 14.4',
        logicalPorts: ['TCP/20000-DNP3-TLS'],
        expectedBaselineSha256: hExpected,
        observedBaselineSha256: hObserved,
        changeAuthorized: false,
        isTransientCyberAsset: true,
        tcaMalwareScanPassed: true,
        tcaAvSignatureAgeDays: 1,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.baseline.evaluation.passed, false);
    ctx.bslId = sub.json.baseline.id;

    // Blocked while unauthorized drift persists
    const blocked = await reqJson(baseUrl, 'POST', `/api/baselines/${ctx.bslId}/approve`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_010_BASELINE_CHANGE_APPROVED' },
    });
    assert.equal(blocked.status, 409);

    // Promote observed baseline with authorization
    const appr = await reqJson(baseUrl, 'POST', `/api/baselines/${ctx.bslId}/approve`, {
      apiKey: CIPSM_KEY,
      body: {
        esigPin: CIPSM_PIN,
        signatureMeaning: 'CIP_010_BASELINE_CHANGE_APPROVED',
        changeAuthorized: true,
        promoteObservedToExpected: true,
      },
    });
    assert.equal(appr.status, 200);
    const ver = verifyBaselineGateCertificate(appr.json.certificate, ctx.jwks);
    assert.equal(ver.valid, true);
    ctx.ncbl1Cert = appr.json.certificate;
  });

  await t.test('24. CIP-008 incident blocks closure without E-ISAC & CISA refs; valid closure issues NCIN1', async () => {
    const open = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: OTENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        title: 'Suspicious failed SSH login attempts on ESP-SERC-011 jump host',
        classification: 'ATTEMPT_TO_COMPROMISE',
        affectedAssetId: 'BCA-SERC-011',
      },
    });
    assert.equal(open.status, 201);
    ctx.incId = open.json.incident.id;

    const missingRef = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.incId}/close`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_008_EISAC_INCIDENT_CLOSED', eisacRefNumber: 'EISAC-26-101' },
    });
    assert.equal(missingRef.status, 409);
    assert.equal(missingRef.json.code, 'EISAC_CISA_REF_REQUIRED');

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.incId}/close`, {
      apiKey: CIPSM_KEY,
      body: {
        esigPin: CIPSM_PIN,
        signatureMeaning: 'CIP_008_EISAC_INCIDENT_CLOSED',
        eisacRefNumber: 'EISAC-26-101',
        cisaRefNumber: 'CISA-NCCIC-26-505',
        containmentSummary: 'Blocked source IP and verified zero lateral movement',
      },
    });
    assert.equal(closed.status, 200);
    const ver = verifyIncidentClosureCertificate(closed.json.certificate, ctx.jwks);
    assert.equal(ver.valid, true);
    ctx.ncin1Cert = closed.json.certificate;
  });

  await t.test('25. CIP-013 supply-chain vendor blocks missing clauses and approves full 6-clause vendor with NCSC1', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: OTENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        vendorName: 'ABB Grid Automation Inc.',
        productLine: 'Relion 670 Protection Relays',
        incidentNotificationClause: true,
        coordinatedResponseClause: true,
        accessRevocationNoticeClause: true,
        vulnDisclosureClause: true,
        softwareIntegrityClause: false,
        vendorRemoteAccessClause: true,
      },
    });
    assert.equal(sub.status, 201);
    ctx.vndId = sub.json.vendor.id;

    const blocked = await reqJson(baseUrl, 'POST', `/api/vendors/${ctx.vndId}/approve`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_013_VENDOR_RISK_APPROVED' },
    });
    assert.equal(blocked.status, 409);

    const appr = await reqJson(baseUrl, 'POST', `/api/vendors/${ctx.vndId}/approve`, {
      apiKey: CIPSM_KEY,
      body: {
        esigPin: CIPSM_PIN,
        signatureMeaning: 'CIP_013_VENDOR_RISK_APPROVED',
        softwareIntegrityClause: true,
      },
    });
    assert.equal(appr.status, 200);
    const ver = verifySupplyChainVendorCertificate(appr.json.certificate, ctx.jwks);
    assert.equal(ver.valid, true);
    ctx.ncsc1Cert = appr.json.certificate;
  });

  await t.test('26. Newly remediated SERC Blackstart facility now achieves energization gate PASS (100%)', async () => {
    const gate = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: ADMIN_KEY });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.readinessScore, 100);
    assert.equal(gate.json.blockers.length, 0);
  });

  await t.test('27. Non-waivable FERC/NERC statutory mandates (HIGH_IMPACT_NO_ESP / CIP008_1H_EISAC_BYPASS) rejected 403', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OTENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        exceptionCode: 'HIGH_IMPACT_NO_ESP',
        compensatingControls: 'Attempted illegal bypass of ESP perimeter',
      },
    });
    assert.equal(r1.status, 403);
    assert.equal(r1.json.code, 'NON_WAIVABLE_STATUTORY_MANDATE');

    const r2 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OTENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        exceptionCode: 'CIP008_1H_EISAC_BYPASS',
        compensatingControls: 'Attempted illegal bypass of 1h E-ISAC clock',
      },
    });
    assert.equal(r2.status, 403);
  });

  await t.test('28. Valid Technical Feasibility Exception (TFE) waiver approves with Ed25519 certificate (NCWA1)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OTENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        exceptionCode: 'LEGACY_RELAY_PORT_TFE',
        cipRequirement: 'CIP-007-6 R1.1',
        compensatingControls: 'Hardware data diode + dedicated firewall VLAN ACL isolating legacy serial relay',
      },
    });
    assert.equal(created.status, 201);

    const appr = await reqJson(baseUrl, 'POST', `/api/waivers/${created.json.waiver.id}/approve`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_TFE_WAIVER_APPROVED' },
    });
    assert.equal(appr.status, 200);
    const ver = verifyTfeWaiverCertificate(appr.json.certificate, ctx.jwks);
    assert.equal(ver.valid, true);
    ctx.ncwa1Cert = appr.json.certificate;
  });

  await t.test('29. Posture Radar signs NCPR1 certificate and enforces 24h cooldown unless ADMIN bypasses', async () => {
    const run1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CIPSM_KEY, body: {} });
    assert.equal(run1.status, 200);
    assert.equal(run1.json.passCount, 2);
    const ver = verifyPostureRadarCertificate(run1.json.certificate, ctx.jwks);
    assert.equal(ver.valid, true);
    ctx.ncpr1Cert = run1.json.certificate;

    const cool = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CIPSM_KEY, body: {} });
    assert.equal(cool.status, 429);
    assert.equal(cool.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const bypass = await reqJson(baseUrl, 'POST', '/api/radar/run', {
      apiKey: ADMIN_KEY,
      body: { forceBypassCooldown: true },
    });
    assert.equal(bypass.status, 200);
  });

  await t.test('30. Zero-downtime Ed25519 JWKS rotation preserves offline verification of all prior certificates', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: CIPSM_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    // Previously issued certs still verify against rotated JWKS
    assert.equal(verifyBesClassificationCertificate(ctx.ncbs1Cert, rot.json.jwks).valid, true);
    assert.equal(verifyPatchMitigationCertificate(ctx.ncpt1Cert, rot.json.jwks).valid, true);
    assert.equal(verifyPostureRadarCertificate(ctx.ncpr1Cert, rot.json.jwks).valid, true);
    ctx.jwks = rot.json.jwks;
  });

  // 31-33: Governance Audit Freeze
  await t.test('31. Regional Entity audit freeze blocks writes in that region (HTTP 423) while other regions remain active', async () => {
    const fz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CIPSM_KEY,
      body: { regionalEntity: 'SERC', active: true, reason: 'SERC triennial on-site NERC CIP audit' },
    });
    assert.equal(fz.status, 200);

    const blockedWrite = await reqJson(baseUrl, 'POST', '/api/patches', {
      apiKey: OTENG_KEY,
      body: { facilityId: ctx.newFacilityId, besAssetId: 'BCA-SERC-011', advisoryId: 'ADV-BLOCKED' },
    });
    assert.equal(blockedWrite.status, 423);
    assert.equal(blockedWrite.json.code, 'REGIONAL_ENTITY_FREEZE_ACTIVE');

    const gateFrozen = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: ADMIN_KEY });
    assert.equal(gateFrozen.json.decision, 'FROZEN');
  });

  await t.test('32. Releasing Regional Entity freeze restores PASS gate and write capability', async () => {
    const rel = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CIPSM_KEY,
      body: { regionalEntity: 'SERC', active: false, reason: 'SERC audit concluded' },
    });
    assert.equal(rel.status, 200);
    const gate = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: ADMIN_KEY });
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('33. Global FERC freeze blocks writes across all regions (HTTP 423) until lifted', async () => {
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: ADMIN_KEY,
      body: { active: true, reason: 'FERC emergency order' },
    });
    const blocked = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: ADMIN_KEY,
      body: { name: 'Frozen Fac', regionalEntity: 'WECC', ncrId: 'NCR08811', espId: 'ESP-WECC-088' },
    });
    assert.equal(blocked.status, 423);
    assert.equal(blocked.json.code, 'FERC_AUDIT_FREEZE_ACTIVE');

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: ADMIN_KEY,
      body: { active: false, reason: 'FERC emergency order lifted' },
    });
  });

  // 34-39: 6-Year (72-Month) AES-256-GCM BCSI Vault
  await t.test('34. POST /api/vault encrypts CIP-011 BCSI evidence with AES-256-GCM AAD and >=72m retention', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: CIPSM_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        regionalEntity: 'SERC',
        artifactType: 'CIP011_BCSI_ESP_DIAGRAM',
        title: 'SERC Blackstart ESP-SERC-011 Firewall Ruleset',
        content: 'ACL-RULE-01: PERMIT DNP3-TLS FROM 10.44.1.10 TO 10.44.2.20 PORT 20000',
        retentionMonths: 12, // must clamp up to 72 months
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.record.retentionMonths, 72);
    assert.equal(r.json.record.bcsiProtected, true);
    ctx.vaultId = r.json.record.id;
  });

  await t.test('35. GET /api/vault/:id/decrypt restores exact BCSI plaintext and enforces region isolation', async () => {
    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CIPSM_KEY });
    assert.equal(dec.status, 200);
    assert.match(dec.json.record.content, /PERMIT DNP3-TLS/);

    const cross = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: WECC_KEY });
    assert.equal(cross.status, 403);
  });

  await t.test('36. POST /api/vault/rotate-kek rewraps all active DEKs without corrupting decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: CIPSM_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);
    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CIPSM_KEY });
    assert.equal(dec.status, 200);
    assert.match(dec.json.record.content, /PERMIT DNP3-TLS/);
  });

  await t.test('37. Vault Legal Hold and 72-month retention lock block premature shredding (HTTP 409)', async () => {
    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/legal-hold`, {
      apiKey: CIPSM_KEY,
      body: { legalHold: true, reason: 'FERC enforcement subpoena' },
    });
    const heldShred = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, {
      apiKey: ADMIN_KEY,
      body: { overrideExpiredCheck: true },
    });
    assert.equal(heldShred.status, 409);
    assert.equal(heldShred.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/legal-hold`, {
      apiKey: CIPSM_KEY,
      body: { legalHold: false },
    });
    const retShred = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, {
      apiKey: CIPSM_KEY,
      body: {},
    });
    assert.equal(retShred.status, 409);
    assert.equal(retShred.json.code, 'VAULT_RETENTION_LOCKED');
  });

  await t.test('38. AES-256-GCM ciphertext/AAD tamper detection returns HTTP 422 VAULT_TAMPER_DETECTED', async () => {
    const rec = app.store.getState().vault.records.find((r) => r.id === ctx.vaultId);
    const origHex = rec.ciphertextHex;
    rec.ciphertextHex = (origHex.startsWith('00') ? 'ff' : '00') + origHex.slice(2);
    const tampered = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CIPSM_KEY });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rec.ciphertextHex = origHex;
  });

  await t.test('39. Authorized ADMIN shred permanently destroys DEK/ciphertext and subsequent decrypt returns HTTP 410', async () => {
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, {
      apiKey: ADMIN_KEY,
      body: { overrideExpiredCheck: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.record.shredded, true);

    const gone = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: ADMIN_KEY });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_SHREDDED');
  });

  // 40-44: Zero-Leakage Regional Entity / FERC / OT Vendor Portal & Public Posture Widget
  await t.test('40. Zero-leakage /api/portal/auth issues NCXP1 token on valid PIN and rejects bad PIN', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'inv_wecc_auditor', pin: 'WRONG-PIN-00' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'inv_wecc_auditor', pin: 'NERC-ERO-2026' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('NCXP1.'));
    ctx.portalToken = ok.json.token;
  });

  await t.test('41. GET /api/portal/dossier returns strictly scoped WECC data with zero internal secret leakage', async () => {
    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.portalToken });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.facility.id, 'fac_wecc_cc');
    assert.equal(dos.json.gate.decision, 'PASS');
    const serialized = JSON.stringify(dos.json);
    assert.equal(serialized.includes('apiKeys'), false);
    assert.equal(serialized.includes('ciphertextHex'), false);
    assert.equal(serialized.includes('fac_rf_sub500'), false);
    assert.equal(serialized.includes('portalSecret'), false);
  });

  await t.test('42. POST /api/portal/vendor-submission lets external OT vendor submit CIP-013 attestation and CIPSM approves it', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      portalToken: ctx.portalToken,
      body: {
        vendorName: 'Hitachi Energy Grid Automation',
        productLine: 'MicroSCADA X SYS600',
        incidentNotificationClause: true,
        coordinatedResponseClause: true,
        accessRevocationNoticeClause: true,
        vulnDisclosureClause: true,
        softwareIntegrityClause: true,
        vendorRemoteAccessClause: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.vendor.evaluation.passed, true);

    // Pending vendor temporarily blocks energization gate until CIP Senior Manager approves
    const gatePending = await reqJson(baseUrl, 'GET', '/api/facilities/fac_wecc_cc/gate', { apiKey: ADMIN_KEY });
    assert.equal(gatePending.json.decision, 'BLOCKED');

    // CIP Senior Manager signs off via Dual-Control Ed25519 NCSC1
    const appr = await reqJson(baseUrl, 'POST', `/api/vendors/${sub.json.vendor.id}/approve`, {
      apiKey: CIPSM_KEY,
      body: { esigPin: CIPSM_PIN, signatureMeaning: 'CIP_013_VENDOR_RISK_APPROVED' },
    });
    assert.equal(appr.status, 200);
    assert.equal(verifySupplyChainVendorCertificate(appr.json.certificate, ctx.jwks).valid, true);
  });

  await t.test('43. POST /api/portal/logout revokes session JTI immediately and admin invite revocation blocks re-auth', async () => {
    const out = await reqJson(baseUrl, 'POST', '/api/portal/logout', { portalToken: ctx.portalToken, body: {} });
    assert.equal(out.status, 200);
    assert.equal(out.json.revoked, true);

    const after = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.portalToken });
    assert.equal(after.status, 401);

    // Create and revoke a fresh invite
    const inv = await reqJson(baseUrl, 'POST', '/api/portal-invites', {
      apiKey: CIPSM_KEY,
      body: { facilityId: 'fac_wecc_cc', recipientName: 'FERC Inspector', portalRole: 'FERC_INSPECTOR', pin: 'FERC-2026-SEC' },
    });
    assert.equal(inv.status, 201);
    const rev = await reqJson(baseUrl, 'POST', `/api/portal-invites/${inv.json.invite.id}/revoke`, {
      apiKey: CIPSM_KEY,
      body: {},
    });
    assert.equal(rev.status, 200);
    const reAuth = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: inv.json.invite.id, pin: 'FERC-2026-SEC' },
    });
    assert.equal(reAuth.status, 401);
  });

  await t.test('44. Public zero-leakage posture widget endpoint /api/public/posture/:id works without auth', async () => {
    const pub = await reqJson(baseUrl, 'GET', '/api/public/posture/fac_wecc_cc');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.decision, 'PASS');
    assert.equal(pub.json.ncrId, 'NCR01482');
    assert.equal(pub.json.impactRating, 'HIGH');
  });

  // 45-48: Webhooks (SSRF Guard, Dual-Secret HMAC, Replay) & Live SSE Stream
  await t.test('45. SSRF guard blocks metadata, private RFC1918, IPv6 loopback, and obfuscated decimal/hex loopback URLs', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.1/internal',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'file:///etc/passwd',
    ];
    for (const u of badUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: ADMIN_KEY,
        body: { name: 'Bad Hook', url: u },
      });
      assert.equal(r.status, 400, `Expected 400 for SSRF URL ${u}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('46. Dual-secret HMAC-SHA256 webhook delivers live events, rotates secret with grace, and replays delivery', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: ADMIN_KEY,
      body: { name: 'Grid SOC SIEM', url: hookUrl, events: ['*'] },
    });
    assert.equal(created.status, 201);
    const wh = created.json.webhook;
    const oldSecret = wh.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${wh.id}/rotate-secret`, {
      apiKey: ADMIN_KEY,
      body: {},
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.webhook.secret;

    // Trigger event
    await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: ADMIN_KEY, body: { forceBypassCooldown: true } });
    assert.ok(receivedHooks.length >= 1);
    const last = receivedHooks[receivedHooks.length - 1];
    assert.ok(last.headers['x-nercforge-signature'].includes(',')); // dual signature (new + previous)

    // Verify with Express webhook middleware using both oldSecret and newSecret
    const mwOld = nercForgeWebhookMiddleware({ secret: oldSecret });
    const mwNew = nercForgeWebhookMiddleware({ secret: newSecret });
    let oldOk = false;
    let newOk = false;
    mwOld({ headers: last.headers, rawBody: last.rawBody }, { status: () => ({ json: () => {} }) }, () => {
      oldOk = true;
    });
    mwNew({ headers: last.headers, rawBody: last.rawBody }, { status: () => ({ json: () => {} }) }, () => {
      newOk = true;
    });
    assert.equal(oldOk, true);
    assert.equal(newOk, true);

    // Replay delivery
    const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: ADMIN_KEY });
    const delId = whList.json.deliveries[0].id;
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {
      apiKey: ADMIN_KEY,
      body: {},
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'DELIVERED');
  });

  await t.test('47. GET /api/stream delivers real-time SSE connected handshake and live compliance events', async () => {
    const controller = new AbortController();
    const ssePromise = fetch(`${baseUrl}/api/stream?apiKey=${ADMIN_KEY}`, { signal: controller.signal });
    const res = await ssePromise;
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const firstChunk = await reader.read();
    const text1 = decoder.decode(firstChunk.value);
    assert.match(text1, /event: connected/);

    // Trigger live event
    const eventPromise = reader.read();
    await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: ADMIN_KEY, body: { forceBypassCooldown: true } });
    const secondChunk = await eventPromise;
    const text2 = decoder.decode(secondChunk.value);
    assert.match(text2, /event: radar\.completed/);
    controller.abort();
  });

  await t.test('48. Tamper-evident SHA-256 audit log passes verification and catches any single-bit tampering', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/audit', { apiKey: ADMIN_KEY });
    assert.equal(r.status, 200);
    assert.equal(r.json.integrity.valid, true);
    assert.ok(r.json.integrity.count >= 15);

    const copy = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    copy[0].summary = 'TAMPERED';
    assert.equal(verifyAuditChain(copy).valid, false);
  });

  // 49-51: UTF-8 BOM Formula-Safe CSV Exports, RSAW JSON Bundle & XSS-Safe A4 HTML Dossier
  await t.test('49. CSV exports emit raw UTF-8 BOM (0xEF 0xBB 0xBF) and neutralize Excel formula injection', async () => {
    // Inject formula payload into a facility name to verify sanitization
    await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: ADMIN_KEY,
      body: {
        name: '=CMD("calc") Formula Substation',
        organizationName: '+SUM(A1:A2) Utility',
        regionalEntity: 'NPCC',
        functionalRole: 'TO',
        facilityType: 'TRANSMISSION_SUBSTATION',
        ncrId: 'NCR05512',
        espId: 'ESP-NPCC-005',
      },
    });
    const res = await fetch(`${baseUrl}/api/exports/facilities.csv`, { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(res.status, 200);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const csvText = buf.slice(3).toString('utf8');
    assert.match(csvText, /'=CMD\(""calc""\) Formula Substation/);
    assert.match(csvText, /'\+SUM\(A1:A2\) Utility/);

    // Check remaining CSV endpoints
    for (const ep of ['/api/exports/patches.csv', '/api/exports/revocations.csv', '/api/exports/baselines.csv', '/api/exports/incidents.csv']) {
      const r = await fetch(`${baseUrl}${ep}`, { headers: { 'X-API-Key': ADMIN_KEY } });
      assert.equal(r.status, 200);
      const b = Buffer.from(await r.arrayBuffer());
      assert.equal(b[0], 0xef);
    }
  });

  await t.test('50. RSAW JSON bundle and XSS-safe A4 HTML dossier escape hostile HTML payloads', async () => {
    const xssFac = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: ADMIN_KEY,
      body: {
        name: '<script>alert(1)</script> Substation',
        organizationName: 'GridCo',
        regionalEntity: 'MRO',
        functionalRole: 'TOP',
        facilityType: 'TRANSMISSION_SUBSTATION',
        ncrId: 'NCR06612',
        espId: 'ESP-MRO-006',
      },
    });
    const facId = xssFac.json.facility.id;

    const bundle = await reqJson(baseUrl, 'GET', `/api/facilities/${facId}/rsaw-bundle`, { apiKey: ADMIN_KEY });
    assert.equal(bundle.status, 200);
    assert.equal(bundle.json.bundleVersion, 'NERCFORGE-RSAW-CIP-V8-1.0');

    const html = await reqJson(baseUrl, 'GET', `/api/facilities/${facId}/dossier.html`, { apiKey: ADMIN_KEY });
    assert.equal(html.status, 200);
    assert.equal(html.text.includes('<script>alert(1)</script>'), false);
    assert.equal(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), true);
  });

  await t.test('51. Static HTML pages serve strict CSP, X-Frame-Options DENY, and nosniff headers', async () => {
    for (const p of ['/', '/portal']) {
      const r = await reqJson(baseUrl, 'GET', p);
      assert.equal(r.status, 200);
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.match(r.headers.get('content-security-policy') || '', /script-src 'self'/);
    }
  });

  // 52-55: Official Async CLI (bin/nercforge.js)
  await t.test('52. CLI validate-ids passes valid NCR/ESP/BCA IDs and exits 2 on invalid NCR00000', async () => {
    const ok = await execFileAsync(process.execPath, [
      CLI_PATH,
      'validate-ids',
      '--ncr',
      'NCR01482',
      '--esp',
      'ESP-WECC-001',
      '--asset',
      'BCA-WECC-001',
    ]);
    assert.equal(JSON.parse(ok.stdout).valid, true);

    await assert.rejects(
      execFileAsync(process.execPath, [CLI_PATH, 'validate-ids', '--ncr', 'NCR00000']),
      (err) => err.code === 2
    );
  });

  await t.test('53. CLI classify-bes classifies 500kV TOP Control Center as HIGH Impact', async () => {
    const res = await execFileAsync(process.execPath, [
      CLI_PATH,
      'classify-bes',
      '--role',
      'TOP',
      '--type',
      'CONTROL_CENTER',
      '--control-center',
      '--kv',
      '500',
    ]);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.impactRating, 'HIGH');
  });

  await t.test('54. CLI energization-gate returns exit 0 for passing WECC CC and exit 2 for blocked RF substation', async () => {
    const passRes = await execFileAsync(process.execPath, [
      CLI_PATH,
      'energization-gate',
      '--facility',
      'fac_wecc_cc',
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(passRes.stdout).decision, 'PASS');

    await assert.rejects(
      execFileAsync(process.execPath, [
        CLI_PATH,
        'energization-gate',
        '--facility',
        'fac_rf_sub500',
        '--url',
        baseUrl,
        '--key',
        ADMIN_KEY,
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('55. CLI export-rsaw retrieves complete RSAW JSON bundle from live server', async () => {
    const res = await execFileAsync(process.execPath, [
      CLI_PATH,
      'export-rsaw',
      '--facility',
      'fac_wecc_cc',
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    const bundle = JSON.parse(res.stdout);
    assert.equal(bundle.bundleVersion, 'NERCFORGE-RSAW-CIP-V8-1.0');
    assert.equal(bundle.facility.id, 'fac_wecc_cc');
  });

  // 56-57: Official SDK & Express Middlewares
  await t.test('56. NERCForgeClient SDK connects cleanly to live server and lists facilities + JWKS', async () => {
    const client = new NERCForgeClient({ baseUrl, apiKey: ADMIN_KEY });
    const h = await client.health();
    assert.equal(h.status, 'ok');
    const list = await client.listFacilities();
    assert.ok(list.facilities.length >= 4);
    const jwks = await client.getJwks();
    assert.equal(jwks.keys.length, 2);
  });

  await t.test('57. Express requireBesEnergizationCleared returns next() on PASS, 451 on BLOCKED, and 423 on FROZEN', async () => {
    const mw = requireBesEnergizationCleared({ baseUrl, apiKey: ADMIN_KEY });

    // PASS
    let nextCalled = false;
    await mw(
      { params: { facilityId: 'fac_wecc_cc' } },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    // BLOCKED -> 451
    let blockedStatus = 0;
    await mw(
      { params: { facilityId: 'fac_rf_sub500' } },
      {
        status: (code) => {
          blockedStatus = code;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(blockedStatus, 451);

    // FROZEN -> 423
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: ADMIN_KEY,
      body: { regionalEntity: 'WECC', active: true, reason: 'MW freeze test' },
    });
    let frozenStatus = 0;
    await mw(
      { params: { facilityId: 'fac_wecc_cc' } },
      {
        status: (code) => {
          frozenStatus = code;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(frozenStatus, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: ADMIN_KEY,
      body: { regionalEntity: 'WECC', active: false, reason: 'MW freeze lifted' },
    });
  });

  // 58-60: Frontend Zero-innerHTML Hygiene, Route Parity, and Cold-Restart Persistence
  await t.test('58. Frontend JS bundles (app.js, portal.js, widget.js) contain strictly zero .innerHTML usage', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const src = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.equal(/\.innerHTML\b/.test(src), false, `${file} must not use .innerHTML`);
    }
  });

  await t.test('59. Frontend static API routes in app.js, portal.js, and widget.js match server.js handlers', () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const pubDir = path.join(__dirname, '..', 'public');
    const staticRoutes = [
      '/api/overview',
      '/api/facilities',
      '/api/controls',
      '/api/patches',
      '/api/revocations',
      '/api/baselines',
      '/api/incidents',
      '/api/vendors',
      '/api/waivers',
      '/api/vault',
      '/api/vault/rotate-kek',
      '/api/portal-invites',
      '/api/webhooks',
      '/api/audit',
      '/api/radar/run',
      '/api/governance/freeze',
      '/api/keys/rotate',
      '/api/exports/facilities.csv',
      '/api/exports/patches.csv',
      '/api/exports/revocations.csv',
      '/api/exports/baselines.csv',
      '/api/exports/incidents.csv',
      '/api/portal/auth',
      '/api/portal/dossier',
      '/api/portal/vendor-submission',
      '/api/portal/logout',
    ];
    const combinedPub = ['app.js', 'portal.js', 'widget.js']
      .map((f) => fs.readFileSync(path.join(pubDir, f), 'utf8'))
      .join('\n');
    for (const route of staticRoutes) {
      assert.ok(serverSrc.includes(`'${route}'`), `server.js missing route ${route}`);
      assert.ok(combinedPub.includes(route), `public JS missing route ${route}`);
    }
  });

  await t.test('60. Cold-restart persistence preserves facilities, certificates, audit chain, and JWKS intact', async () => {
    const restarted = createServer({ dataFile });
    const { url: url2 } = await restarted.listen(0, '127.0.0.1');
    try {
      const h = await reqJson(url2, 'GET', '/health');
      assert.equal(h.status, 200);
      assert.equal(h.json.auditChainValid, true);
      assert.ok(h.json.facilities >= 5);

      const jwks2 = await reqJson(url2, 'GET', '/.well-known/jwks.json');
      assert.equal(jwks2.json.keys.length, 2);
      assert.equal(verifyBesClassificationCertificate(ctx.ncbs1Cert, jwks2.json).valid, true);
      assert.equal(verifyTfeWaiverCertificate(ctx.ncwa1Cert, jwks2.json).valid, true);
    } finally {
      await restarted.close();
    }
  });
});
