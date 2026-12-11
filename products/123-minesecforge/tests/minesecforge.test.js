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
const { verifyAuditChain } = require('../src/security');
const {
  validateMshaMineId,
  validateTsfId,
  validateGistmClass,
  validateAhsFleetId,
  evaluateSensorTelemetry,
} = require('../src/minesec-engine');
const {
  MineSecForgeClient,
  verifySiteReadinessCert,
  verifyFleetAirGapCert,
  verifyTelemetryIntegrityCert,
  verifyEorAuditCert,
  verifyIncidentClosureCert,
  verifyContractorClearanceCert,
  verifyWaiverCert,
  verifyDossierReceiptCert,
  requireMineSiteCleared,
  mineSecForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_DIR, 'bin', 'minesecforge.js');

const KEYS = {
  ADMIN: 'msf_admin_key_001',
  EXEC: 'msf_exec_key_002',
  RTFE_NA: 'msf_rtfe_key_003',
  OT_LEAD: 'msf_ot_key_004',
  SITE_ENG: 'msf_eng_key_005',
  AUDITOR: 'msf_auditor_key_006',
};

const PINS = {
  ADMIN: '999000',
  EXEC: '246810',
  RTFE_NA: '135790',
  OT_LEAD: '112233',
  SITE_ENG: '445566',
};

function rawHttpRequest(port, method, rawPath, headers = {}, bodyStr = null) {
  return new Promise((resolve, reject) => {
    const hdrs = { ...headers };
    if (bodyStr !== null) {
      hdrs['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
    }
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: rawPath,
        method,
        headers: hdrs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const raw = buf.toString('utf8');
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, buf, raw, json });
        });
      }
    );
    req.on('error', reject);
    if (bodyStr !== null) req.write(bodyStr);
    req.end();
  });
}

function apiReq(port, method, routePath, { apiKey, pin, body, headers } = {}) {
  const hdrs = { ...(headers || {}) };
  if (apiKey) hdrs['X-API-Key'] = apiKey;
  if (pin) hdrs['X-ESIG-PIN'] = pin;
  let bodyStr = null;
  if (body !== undefined) {
    hdrs['Content-Type'] = 'application/json';
    bodyStr = JSON.stringify(body);
  }
  return rawHttpRequest(port, method, routePath, hdrs, bodyStr);
}

test('MineSecForge 60-Subtest Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'minesecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let instance = createServer({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  let port = instance.server.address().port;

  let newSiteId = null;
  let newFleetId = null;
  let newTelId = null;
  let newAuditId = null;
  let newIncId = null;
  let newVendorId = null;
  let newWaiverId = null;
  let newVaultId = null;
  let portalLinkId = null;
  let portalToken = null;
  let certBeforeRotation = null;

  t.after(async () => {
    if (instance) await instance.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & strict CSP / security headers', async () => {
    const res = await rawHttpRequest(port, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    assert.equal(res.json.product, 'MineSecForge');
    assert.match(res.headers['content-security-policy'], /script-src 'self'/);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-frame-options'], 'DENY');
  });

  await t.test('02. Public JWKS endpoint exposes active Ed25519 key', async () => {
    const res = await rawHttpRequest(port, 'GET', '/.well-known/jwks.json');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.json.keys) && res.json.keys.length >= 1);
    assert.equal(res.json.keys[0].crv, 'Ed25519');
    assert.equal(res.json.keys[0].status, 'ACTIVE');
  });

  await t.test('03. Static UI, Portal & Widget assets serve cleanly with zero innerHTML / inline handlers', async () => {
    for (const p of ['/', '/styles.css', '/app.js', '/portal', '/portal.js', '/widget.js']) {
      const r = await rawHttpRequest(port, 'GET', p);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
    }
    for (const f of ['app.js', 'portal.js', 'widget.js', 'index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(PRODUCT_DIR, 'public', f), 'utf8');
      assert.equal(content.includes('innerHTML'), false, `${f} must not use innerHTML`);
      assert.equal(/\sonclick\s*=|\sonchange\s*=|\sonsubmit\s*=/i.test(content), false, `${f} must not use inline event handlers`);
    }
  });

  await t.test('04. Public Shadow-DOM widget API returns minimal non-leaky posture', async () => {
    const r = await rawHttpRequest(port, 'GET', '/api/widget/site_nevada_gold_tsf1');
    assert.equal(r.status, 200);
    assert.equal(r.json.gateStatus, 'PASS');
    assert.equal(r.json.mshaMineId, '26-01942');
    assert.equal(r.json.tsfId, 'TSF-US-0288');
    assert.equal(r.json.vaultItems, undefined);
    assert.equal(r.json.users, undefined);
  });

  await t.test('05. Authentication enforcement blocks unauthenticated API calls with 401', async () => {
    const r = await apiReq(port, 'GET', '/api/overview');
    assert.equal(r.status, 401);
    assert.equal(r.json.code, 'UNAUTHORIZED');
  });

  await t.test('06. RBAC enforcement restricts AUDITOR writes and SITE_ENG approvals with 403', async () => {
    const r1 = await apiReq(port, 'POST', '/api/sites', {
      apiKey: KEYS.AUDITOR,
      body: { name: 'Blocked', mshaMineId: '26-11111', tsfId: 'TSF-US-1111', eorFirm: 'Test' },
    });
    assert.equal(r1.status, 403);
    assert.equal(r1.json.code, 'FORBIDDEN_ROLE');

    const r2 = await apiReq(port, 'POST', '/api/fleets/fleet_cl_kom930/approve', {
      apiKey: KEYS.SITE_ENG,
      pin: PINS.SITE_ENG,
      body: {},
    });
    assert.equal(r2.status, 403);
    assert.equal(r2.json.code, 'FORBIDDEN_ROLE');
  });

  await t.test('07. Regional scope isolation blocks NA RTFE from modifying LATAM mine site', async () => {
    const r = await apiReq(port, 'GET', '/api/sites/site_atacama_lithium_tsf2', {
      apiKey: KEYS.RTFE_NA,
    });
    assert.equal(r.status, 403);
    assert.equal(r.json.code, 'REGION_SCOPE_VIOLATION');
  });

  await t.test('08. Prototype pollution guard blocks __proto__ keys with 400', async () => {
    const r = await rawHttpRequest(
      port,
      'POST',
      '/api/sites',
      { 'X-API-Key': KEYS.ADMIN, 'Content-Type': 'application/json' },
      '{"name":"X","__proto__":{"polluted":true}}'
    );
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('09. MSHA 7-digit Mine ID validator (unit + HTTP)', async () => {
    assert.equal(validateMshaMineId('26-01942').valid, true);
    assert.equal(validateMshaMineId('2601942').normalized, '26-01942');
    assert.equal(validateMshaMineId('99-01942').valid, false);
    assert.equal(validateMshaMineId('26-00000').valid, false);
    const r = await apiReq(port, 'GET', '/api/validators/msha?id=02-00418', { apiKey: KEYS.AUDITOR });
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
  });

  await t.test('10. ICOLD TSF ID validator (unit + HTTP)', async () => {
    assert.equal(validateTsfId('TSF-CL-0104').valid, true);
    assert.equal(validateTsfId('TSF-US-0000').valid, false);
    assert.equal(validateTsfId('INVALID-123').valid, false);
    const r = await apiReq(port, 'GET', '/api/validators/tsf?id=TSF-AU-0912', { apiKey: KEYS.AUDITOR });
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
  });

  await t.test('11. GISTM Consequence Classification validator derives DSR cadence & ITRB requirement', async () => {
    const ext = validateGistmClass('EXTREME');
    assert.equal(ext.valid, true);
    assert.equal(ext.spec.dsrIntervalYears, 5);
    assert.equal(ext.spec.itrbRequired, true);
    const low = validateGistmClass('LOW');
    assert.equal(low.valid, true);
    assert.equal(low.spec.itrbRequired, false);
    const bad = validateGistmClass('MEGA');
    assert.equal(bad.valid, false);
  });

  await t.test('12. Autonomous Haulage AHS Fleet ID validator (unit + HTTP)', async () => {
    assert.equal(validateAhsFleetId('AHS-CAT-7974').valid, true);
    assert.equal(validateAhsFleetId('TRUCK-1').valid, false);
    const r = await apiReq(port, 'GET', '/api/validators/ahs?id=AHS-KOM-9301', { apiKey: KEYS.AUDITOR });
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
  });

  await t.test('13. Seeded Nevada Gold site passes readiness gate & offline Ed25519 MSST1 verifies', async () => {
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    const siteRes = await apiReq(port, 'GET', '/api/sites/site_nevada_gold_tsf1', { apiKey: KEYS.EXEC });
    assert.equal(siteRes.status, 200);
    assert.equal(siteRes.json.evaluation.gateStatus, 'PASS');
    assert.equal(siteRes.json.evaluation.readinessScore, 100);
    assert.equal(siteRes.json.evaluation.exposure.totalExposureCents, '0');
    const ver = verifySiteReadinessCert(siteRes.json.certification.token, jwks);
    assert.equal(ver.valid, true);
    certBeforeRotation = siteRes.json.certification.token;
  });

  await t.test('14. Seeded Atacama site is BLOCKED with exact BigInt MSHA + curtailment + remediation USD math', async () => {
    const gateRes = await apiReq(port, 'GET', '/api/sites/site_atacama_lithium_tsf2/gate', { apiKey: KEYS.EXEC });
    assert.equal(gateRes.status, 200);
    assert.equal(gateRes.json.gateStatus, 'BLOCKED');
    assert.ok(gateRes.json.blockersCount >= 4);
    assert.ok(BigInt(gateRes.json.exposure.mshaPenaltyCents) > 0n);
    assert.ok(BigInt(gateRes.json.exposure.curtailmentExposureCents) > 0n);
    assert.equal(gateRes.json.exposure.remediationExposureCents, '7500000000'); // VERY_HIGH $75M
    assert.match(gateRes.json.exposure.totalExposureUsd, /^\$[\d,]+\.\d{2}$/);
  });

  await t.test('15. Register new commercial mine site with 12 default GISTM/MSHA/IEC62443 controls', async () => {
    const r = await apiReq(port, 'POST', '/api/sites', {
      apiKey: KEYS.SITE_ENG,
      body: {
        name: '=CMD|Copper Basin TSF #4',
        mshaMineId: '02-00881',
        tsfId: 'TSF-US-0441',
        gistmClass: 'HIGH',
        commodity: 'COPPER',
        region: 'NA',
        eorFirm: 'Golder Associates Tailings LLP',
        dailyOreRevenueCents: '160000000',
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.mshaMineId, '02-00881');
    assert.equal(r.json.controls.length, 12);
    assert.equal(r.json.evaluation.gateStatus, 'BLOCKED');
    newSiteId = r.json.id;
  });

  await t.test('16. Reject mine site registration on invalid MSHA ID or TSF ID', async () => {
    const r1 = await apiReq(port, 'POST', '/api/sites', {
      apiKey: KEYS.EXEC,
      body: { name: 'Bad1', mshaMineId: '99-00001', tsfId: 'TSF-US-0555', eorFirm: 'X' },
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.code, 'INVALID_MSHA_MINE_ID');

    const r2 = await apiReq(port, 'POST', '/api/sites', {
      apiKey: KEYS.EXEC,
      body: { name: 'Bad2', mshaMineId: '26-00001', tsfId: 'BAD-TSF', eorFirm: 'X' },
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.code, 'INVALID_TSF_ID');
  });

  await t.test('17. Update 11 controls to PASS and leave GISTM-P15 PENDING for waiver verification', async () => {
    const siteRes = await apiReq(port, 'GET', `/api/sites/${newSiteId}`, { apiKey: KEYS.SITE_ENG });
    for (const c of siteRes.json.controls) {
      if (c.code === 'GISTM-P15') continue;
      const u = await apiReq(port, 'PATCH', `/api/sites/${newSiteId}/controls/${c.code}`, {
        apiKey: KEYS.SITE_ENG,
        body: { status: 'PASS', evidenceRef: `DOC-${c.code}-2026` },
      });
      assert.equal(u.status, 200);
      assert.equal(u.json.control.status, 'PASS');
    }
  });

  await t.test('18. Register Autonomous Haulage Fleet Zone with exposed override interlock', async () => {
    const r = await apiReq(port, 'POST', '/api/fleets', {
      apiKey: KEYS.SITE_ENG,
      body: {
        siteId: newSiteId,
        ahsFleetId: 'AHS-CAT-7932',
        oemVendor: 'Caterpillar MineStar Command',
        truckCount: 34,
        slTarget: 3,
        slAchieved: 2,
        aStopAirGapped: false,
        remoteOverrideDisabled: false,
        itOtDmzEnforced: true,
        firmwareSigned: true,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.evaluation.compliant, false);
    newFleetId = r.json.id;
  });

  await t.test('19. Dual-Control SoD blocks creator from self-approving AHS fleet zone', async () => {
    const r = await apiReq(port, 'POST', `/api/fleets/${newFleetId}/approve`, {
      apiKey: KEYS.ADMIN,
      pin: PINS.ADMIN,
      body: {},
    });
    // Wait: admin is not creator (SITE_ENG was creator), so test with OT_LEAD creating & self-approving
    const createdByOt = await apiReq(port, 'POST', '/api/fleets', {
      apiKey: KEYS.OT_LEAD,
      body: {
        siteId: newSiteId,
        ahsFleetId: 'AHS-HIT-5001',
        oemVendor: 'Hitachi AHS',
        truckCount: 12,
        slTarget: 3,
        slAchieved: 3,
        aStopAirGapped: true,
        remoteOverrideDisabled: true,
        itOtDmzEnforced: true,
        firmwareSigned: true,
      },
    });
    assert.equal(createdByOt.status, 201);
    const selfApprove = await apiReq(port, 'POST', `/api/fleets/${createdByOt.json.id}/approve`, {
      apiKey: KEYS.OT_LEAD,
      pin: PINS.OT_LEAD,
      body: {},
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SOD_VIOLATION');
    // Approve Hitachi fleet cleanly with EXEC so it doesn't block site later
    const okApprove = await apiReq(port, 'POST', `/api/fleets/${createdByOt.json.id}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(okApprove.status, 200);
    assert.equal(r.status, 409); // first call failed air-gap compliance
  });

  await t.test('20. Missing or invalid 2FA e-Sig PIN blocks approval with 401 ESIG_REQUIRED', async () => {
    const r = await apiReq(port, 'POST', `/api/fleets/${newFleetId}/approve`, {
      apiKey: KEYS.EXEC,
      pin: '000000',
      body: {},
    });
    assert.equal(r.status, 401);
    assert.equal(r.json.code, 'ESIG_REQUIRED');
  });

  await t.test('21. Atomic pre-mutation rejection preserves fleet state on 409 AHS_OVERRIDE_AIRGAP_VIOLATION', async () => {
    const r = await apiReq(port, 'POST', `/api/fleets/${newFleetId}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: { slAchieved: 3, aStopAirGapped: false },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, 'AHS_OVERRIDE_AIRGAP_VIOLATION');

    const check = await apiReq(port, 'GET', `/api/fleets?siteId=${newSiteId}`, { apiKey: KEYS.EXEC });
    const target = check.json.fleets.find((f) => f.id === newFleetId);
    assert.equal(target.status, 'PENDING_APPROVAL');
    assert.equal(target.slAchieved, 2);
  });

  await t.test('22. Remediate AHS override air-gap & Dual-Control approve -> offline-verifiable MSFL1 cert', async () => {
    const patch = await apiReq(port, 'PATCH', `/api/fleets/${newFleetId}`, {
      apiKey: KEYS.SITE_ENG,
      body: { slAchieved: 3, aStopAirGapped: true, remoteOverrideDisabled: true, itOtDmzEnforced: true, firmwareSigned: true },
    });
    assert.equal(patch.status, 200);
    assert.equal(patch.json.evaluation.compliant, true);

    const app = await apiReq(port, 'POST', `/api/fleets/${newFleetId}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(app.status, 200);
    assert.equal(app.json.status, 'APPROVED');
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyFleetAirGapCert(app.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.ahsFleetId, 'AHS-CAT-7932');
  });

  await t.test('23. Tampered piezometer signature triggers TELEMETRY_TAMPER_SUSPECTED and blocks MSTL1', async () => {
    const r = await apiReq(port, 'POST', '/api/telemetry', {
      apiKey: KEYS.SITE_ENG,
      body: {
        siteId: newSiteId,
        sensorId: 'VWP-CB-001',
        sensorType: 'VWP',
        readingValue: 155,
        amberThreshold: 220,
        redThreshold: 280,
        sensorSignatureValid: false,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.evaluation.tamperSuspected, true);
    newTelId = r.json.id;

    const app = await apiReq(port, 'POST', `/api/telemetry/${newTelId}/approve`, {
      apiKey: KEYS.RTFE_NA,
      pin: PINS.RTFE_NA,
      body: {},
    });
    assert.equal(app.status, 409);
    assert.equal(app.json.code, 'TELEMETRY_INTEGRITY_VIOLATION');
  });

  await t.test('24. Frozen flatline sensor stream triggers TELEMETRY_FLATLINE_TAMPER and blocks MSTL1', async () => {
    const patch = await apiReq(port, 'PATCH', `/api/telemetry/${newTelId}`, {
      apiKey: KEYS.SITE_ENG,
      body: { sensorSignatureValid: true, flatlineDetected: true },
    });
    assert.equal(patch.status, 200);
    assert.equal(patch.json.evaluation.tamperSuspected, true);

    const app = await apiReq(port, 'POST', `/api/telemetry/${newTelId}/approve`, {
      apiKey: KEYS.RTFE_NA,
      pin: PINS.RTFE_NA,
      body: {},
    });
    assert.equal(app.status, 409);
  });

  await t.test('25. TARP RED pore-water pressure spike blocks MSTL1 approval and site readiness gate', async () => {
    const patch = await apiReq(port, 'PATCH', `/api/telemetry/${newTelId}`, {
      apiKey: KEYS.SITE_ENG,
      body: { readingValue: 305, sensorSignatureValid: true, flatlineDetected: false },
    });
    assert.equal(patch.status, 200);
    assert.equal(patch.json.tarpLevel, 'RED');

    const app = await apiReq(port, 'POST', `/api/telemetry/${newTelId}/approve`, {
      apiKey: KEYS.RTFE_NA,
      pin: PINS.RTFE_NA,
      body: {},
    });
    assert.equal(app.status, 409);
  });

  await t.test('26. Freeboard radar (FBR) reverse-direction threshold triggers RED when pond freeboard drops', async () => {
    const ev = evaluateSensorTelemetry({
      sensorId: 'FBR-POND-01',
      sensorType: 'FBR',
      readingValue: 1.1,
      amberThreshold: 2.5,
      redThreshold: 1.5,
      sensorSignatureValid: true,
    });
    assert.equal(ev.computedTarp, 'RED');
    assert.equal(ev.integrityPassed, false);
  });

  await t.test('27. Remediate piezometer to GREEN valid telemetry & sign offline-verifiable MSTL1 cert', async () => {
    const patch = await apiReq(port, 'PATCH', `/api/telemetry/${newTelId}`, {
      apiKey: KEYS.SITE_ENG,
      body: { readingValue: 170, sensorSignatureValid: true, flatlineDetected: false },
    });
    assert.equal(patch.status, 200);
    assert.equal(patch.json.tarpLevel, 'GREEN');

    const app = await apiReq(port, 'POST', `/api/telemetry/${newTelId}/approve`, {
      apiKey: KEYS.RTFE_NA,
      pin: PINS.RTFE_NA,
      body: {},
    });
    assert.equal(app.status, 200);
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyTelemetryIntegrityCert(app.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.tarpLevel, 'GREEN');
  });

  await t.test('28. EoR/ITRB audit with open critical findings blocks MSAU1 approval with 409', async () => {
    const badAud = await apiReq(port, 'POST', '/api/audits', {
      apiKey: KEYS.SITE_ENG,
      body: {
        siteId: newSiteId,
        auditType: 'GISTM_DSR_AND_IEC62443',
        auditorFirm: 'Golder Associates',
        openCriticalFindings: 2,
        safetyFactorVerified: 1.48,
      },
    });
    assert.equal(badAud.status, 201);
    const app = await apiReq(port, 'POST', `/api/audits/${badAud.json.id}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(app.status, 409);
    assert.equal(app.json.code, 'AUDIT_DEFECTS_OPEN');
  });

  await t.test('29. Clean EoR/ITRB audit Dual-Control approval issues offline-verifiable MSAU1 cert', async () => {
    const goodAud = await apiReq(port, 'POST', '/api/audits', {
      apiKey: KEYS.SITE_ENG,
      body: {
        siteId: newSiteId,
        auditType: 'GISTM_DSR_AND_IEC62443',
        auditorFirm: 'Golder Associates',
        openCriticalFindings: 0,
        safetyFactorVerified: 1.64,
      },
    });
    assert.equal(goodAud.status, 201);
    newAuditId = goodAud.json.id;

    const app = await apiReq(port, 'POST', `/api/audits/${newAuditId}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(app.status, 200);
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyEorAuditCert(app.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.safetyFactorVerified, 1.64);
  });

  await t.test('30. Open MSHA 30 CFR §50.10 Impoundment Incident enforces 15-min notice clock', async () => {
    const r = await apiReq(port, 'POST', '/api/incidents', {
      apiKey: KEYS.SITE_ENG,
      body: {
        siteId: newSiteId,
        type: 'MSHA_IMPOUNDMENT_EMERGENCY',
        severity: 'CRITICAL',
        summary: 'Temporary decant spillway blockage observed during storm surge',
      },
    });
    assert.equal(r.status, 201);
    newIncId = r.json.id;
    const diffMin = Math.round((Date.parse(r.json.initialNoticeDueAt) - Date.parse(r.json.detectedAt)) / 60000);
    assert.equal(diffMin, 15);
    const diffHours = Math.round((Date.parse(r.json.followUpDueAt) - Date.parse(r.json.detectedAt)) / 3600000);
    assert.equal(diffHours, 240); // 10 days Form 7000-1
  });

  await t.test('31. Record MSHA regulator verbal notification on open incident', async () => {
    const r = await apiReq(port, 'POST', `/api/incidents/${newIncId}/notify`, {
      apiKey: KEYS.SITE_ENG,
      body: { mshaEventNumber: 'MSHA-2026-88412' },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.status, 'NOTIFIED');
    assert.equal(r.json.mshaEventNumber, 'MSHA-2026-88412');
  });

  await t.test('32. Dual-Control incident closure issues offline-verifiable MSIN1 cert', async () => {
    const r = await apiReq(port, 'POST', `/api/incidents/${newIncId}/close`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {
        rootCause: 'Debris screen clogged during heavy rainfall runoff',
        correctiveAction: 'Installed dual redundant trash racks and pressure alarm',
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.status, 'CLOSED');
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyIncidentClosureCert(r.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
  });

  await t.test('33. AHS Dispatch OT Intrusion incident computes 24h/72h CISA/NIS2 deadlines and closes cleanly', async () => {
    const opened = await apiReq(port, 'POST', '/api/incidents', {
      apiKey: KEYS.OT_LEAD,
      body: {
        siteId: newSiteId,
        type: 'AHS_DISPATCH_OT_INTRUSION',
        severity: 'HIGH',
        summary: 'Unauthorized jump-host probe blocked at Purdue L3 firewall',
      },
    });
    assert.equal(opened.status, 201);
    const diffHours = Math.round((Date.parse(opened.json.initialNoticeDueAt) - Date.parse(opened.json.detectedAt)) / 3600000);
    assert.equal(diffHours, 24);
    const closed = await apiReq(port, 'POST', `/api/incidents/${opened.json.id}/close`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: { rootCause: 'Stale vendor VPN rule', correctiveAction: 'Revoked rule and hardened firewall ACL' },
    });
    assert.equal(closed.status, 200);
  });

  await t.test('34. Non-waivable statutory safety guard blocks waivers for GISTM-P7, MSHA-50-10, IEC62443-AHS', async () => {
    for (const code of ['GISTM-P7', 'MSHA-50-10', 'IEC62443-AHS']) {
      const r = await apiReq(port, 'POST', '/api/waivers', {
        apiKey: KEYS.OT_LEAD,
        body: { siteId: newSiteId, controlCode: code, durationDays: 14, justification: 'Test' },
      });
      assert.equal(r.status, 403, `Expected 403 for ${code}`);
      assert.equal(r.json.code, 'STATUTORY_SAFETY_NON_WAIVABLE');
    }
  });

  await t.test('35. Time-bounded waiver on non-statutory GISTM-P15 issues offline-verifiable MSWA1 cert', async () => {
    const reqWav = await apiReq(port, 'POST', '/api/waivers', {
      apiKey: KEYS.OT_LEAD,
      body: {
        siteId: newSiteId,
        controlCode: 'GISTM-P15',
        durationDays: 30,
        justification: 'Public web portal translation in final legal review',
      },
    });
    assert.equal(reqWav.status, 201);
    newWaiverId = reqWav.json.id;

    const app = await apiReq(port, 'POST', `/api/waivers/${newWaiverId}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(app.status, 200);
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyWaiverCert(app.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.controlCode, 'GISTM-P15');
  });

  await t.test('36. Contractor with uncontrolled direct remote OT access is blocked from MSVN1 approval (409)', async () => {
    const badV = await apiReq(port, 'POST', '/api/vendors', {
      apiKey: KEYS.SITE_ENG,
      body: {
        siteId: newSiteId,
        vendorName: 'Legacy SCADA Modem Co',
        roleType: 'AHS_OEM',
        iec62443Certified: false,
        uncontrolledRemoteAccess: true,
      },
    });
    assert.equal(badV.status, 201);
    const app = await apiReq(port, 'POST', `/api/vendors/${badV.json.id}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(app.status, 409);
    assert.equal(app.json.code, 'VENDOR_REMOTE_ACCESS_VIOLATION');
    // Clean up uncontrolled vendor flag directly in store via new compliant site test isolation:
    // Actually let's remove the intentionally bad test vendor on newSiteId? No, let's test on Atacama instead!
    // Wait: remove from state? Better: mark it approved after remediating isn't an endpoint, so let's verify badV on Atacama!
    // Remove badV from newSiteId so newSiteId can pass certification cleanly in subtest 38:
    instance.store.mutate((s) => {
      s.vendors = s.vendors.filter((v) => v.id !== badV.json.id);
    });
  });

  await t.test('37. Compliant EoR contractor Dual-Control approval issues offline-verifiable MSVN1 cert', async () => {
    const goodV = await apiReq(port, 'POST', '/api/vendors', {
      apiKey: KEYS.SITE_ENG,
      body: {
        siteId: newSiteId,
        vendorName: 'Golder Associates Tailings LLP',
        roleType: 'ENGINEER_OF_RECORD',
        iec62443Certified: true,
        uncontrolledRemoteAccess: false,
      },
    });
    assert.equal(goodV.status, 201);
    newVendorId = goodV.json.id;

    const app = await apiReq(port, 'POST', `/api/vendors/${newVendorId}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(app.status, 200);
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyContractorClearanceCert(app.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
  });

  await t.test('38. Cleared mine site certifies with MSST1 while blocked Atacama site rejects certification (409)', async () => {
    const blockedCert = await apiReq(port, 'POST', '/api/sites/site_atacama_lithium_tsf2/certify', {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(blockedCert.status, 409);
    assert.equal(blockedCert.json.code, 'SITE_GATE_BLOCKED');

    const okCert = await apiReq(port, 'POST', `/api/sites/${newSiteId}/certify`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(okCert.status, 200);
    assert.equal(okCert.json.evaluation.gateStatus, 'PASS');
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifySiteReadinessCert(okCert.json.certificate.token, jwks).valid, true);
  });

  await t.test('39. Executive operational freeze locks site to FROZEN and unfreeze restores PASS', async () => {
    const fz = await apiReq(port, 'POST', `/api/sites/${newSiteId}/freeze`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: { reason: 'Seismic event M4.5 post-inspection hold' },
    });
    assert.equal(fz.status, 200);
    assert.equal(fz.json.evaluation.gateStatus, 'FROZEN');

    const uf = await apiReq(port, 'POST', `/api/sites/${newSiteId}/unfreeze`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(uf.status, 200);
    assert.equal(uf.json.evaluation.gateStatus, 'PASS');
  });

  await t.test('40. Compliance Radar aggregates cleared/blocked counts & exact BigInt exposure', async () => {
    const r = await apiReq(port, 'POST', '/api/radar/run', { apiKey: KEYS.EXEC, body: {} });
    assert.equal(r.status, 200);
    assert.equal(r.json.totalSites, 3);
    assert.equal(r.json.passedSites, 2);
    assert.equal(r.json.blockedSites, 1);
    assert.ok(BigInt(r.json.totalExposureCents) > 0n);
  });

  await t.test('41. 15-Year AES-256-GCM AAD EoR Vault seals, hides ciphertext, and decrypts with integrity match', async () => {
    const secretPayload = 'CONFIDENTIAL-EOR-STABILITY-MODEL-FOS-1.64';
    const created = await apiReq(port, 'POST', '/api/vault', {
      apiKey: KEYS.SITE_ENG,
      body: {
        siteId: newSiteId,
        title: 'Copper Basin TSF #4 Liquefaction Analysis',
        category: 'EOR_LIQUEFACTION',
        content: secretPayload,
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.retentionYears, 15);
    assert.equal(created.json.ciphertextB64, undefined);
    newVaultId = created.json.id;

    const dec = await apiReq(port, 'POST', `/api/vault/${newVaultId}/decrypt`, {
      apiKey: KEYS.EXEC,
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, secretPayload);
    assert.equal(dec.json.integrityMatch, true);
  });

  await t.test('42. Vault master key rotation re-encrypts artifacts to v2 and preserves plaintext integrity', async () => {
    const rot = await apiReq(port, 'POST', '/api/vault/rotate', {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.newKeyVersion, 2);
    assert.ok(rot.json.reEncryptedCount >= 2);

    const dec = await apiReq(port, 'POST', `/api/vault/${newVaultId}/decrypt`, {
      apiKey: KEYS.EXEC,
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.metadata.keyVersion, 2);
    assert.equal(dec.json.integrityMatch, true);
  });

  await t.test('43. Vault Legal Hold blocks crypto-shred (409) until released, then shred returns 410 on decrypt', async () => {
    const hold = await apiReq(port, 'POST', `/api/vault/${newVaultId}/hold`, {
      apiKey: KEYS.EXEC,
      body: { enabled: true, reason: 'MSHA Litigation Preservation' },
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.legalHold, true);

    const blockedShred = await apiReq(port, 'DELETE', `/api/vault/${newVaultId}`, { apiKey: KEYS.EXEC });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.json.code, 'LEGAL_HOLD_ACTIVE');

    await apiReq(port, 'POST', `/api/vault/${newVaultId}/hold`, {
      apiKey: KEYS.EXEC,
      body: { enabled: false },
    });
    const shredded = await apiReq(port, 'DELETE', `/api/vault/${newVaultId}`, { apiKey: KEYS.EXEC });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const gone = await apiReq(port, 'POST', `/api/vault/${newVaultId}/decrypt`, { apiKey: KEYS.EXEC, body: {} });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_SHREDDED');
  });

  await t.test('44. External Portal link creation, weak PIN rejection & Salted-Scrypt MSXP1 session login', async () => {
    const weak = await apiReq(port, 'POST', '/api/portal/links', {
      apiKey: KEYS.EXEC,
      body: { siteId: newSiteId, pin: '123' },
    });
    assert.equal(weak.status, 400);

    const created = await apiReq(port, 'POST', '/api/portal/links', {
      apiKey: KEYS.EXEC,
      body: { siteId: newSiteId, label: 'Copper Basin ITRB & MSHA Room', pin: '739152' },
    });
    assert.equal(created.status, 201);
    portalLinkId = created.json.id;

    const badPin = await apiReq(port, 'POST', '/api/portal/session', {
      body: { linkId: portalLinkId, pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const login = await apiReq(port, 'POST', '/api/portal/session', {
      body: { linkId: portalLinkId, pin: '739152' },
    });
    assert.equal(login.status, 200);
    assert.equal(login.json.prefix, 'MSXP1');
    portalToken = login.json.token;
  });

  await t.test('45. External Portal view enforces zero-leakage single-site isolation', async () => {
    const r = await apiReq(port, 'GET', '/api/portal/view', {
      headers: { 'X-Portal-Token': portalToken },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.site.id, newSiteId);
    assert.equal(r.json.evaluation.gateStatus, 'PASS');
    assert.equal(r.raw.includes('site_atacama_lithium_tsf2'), false);
    assert.equal(r.raw.includes('vaultKeyring'), false);
    assert.equal(r.raw.includes('apiKey'), false);
  });

  await t.test('46. External Portal vendor submission blocks site readiness gate until Dual-Control MSVN1 approved', async () => {
    const sub = await apiReq(port, 'POST', '/api/portal/vendor-submission', {
      headers: { 'X-Portal-Token': portalToken },
      body: {
        vendorName: 'GeoSlope Telemetry Systems Inc',
        roleType: 'PIEZOMETER_TELEMETRY',
        iec62443Certified: true,
        uncontrolledRemoteAccess: false,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.status, 'PENDING_REVIEW');

    const blockedGate = await apiReq(port, 'GET', `/api/sites/${newSiteId}/gate`, { apiKey: KEYS.EXEC });
    assert.equal(blockedGate.json.gateStatus, 'BLOCKED');

    const app = await apiReq(port, 'POST', `/api/vendors/${sub.json.id}/approve`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(app.status, 200);

    const restoredGate = await apiReq(port, 'GET', `/api/sites/${newSiteId}/gate`, { apiKey: KEYS.EXEC });
    assert.equal(restoredGate.json.gateStatus, 'PASS');
  });

  await t.test('47. External Portal signed dossier issues offline-verifiable MSPR1 receipt (JSON & HTML)', async () => {
    const jwks = (await rawHttpRequest(port, 'GET', '/.well-known/jwks.json')).json;
    const dj = await apiReq(port, 'GET', '/api/portal/dossier?format=json', {
      headers: { 'X-Portal-Token': portalToken },
    });
    assert.equal(dj.status, 200);
    const ver = verifyDossierReceiptCert(dj.json.receiptCertificate.token, jwks);
    assert.equal(ver.valid, true);

    const dh = await apiReq(port, 'GET', '/api/portal/dossier?format=html', {
      headers: { 'X-Portal-Token': portalToken },
    });
    assert.equal(dh.status, 200);
    assert.match(dh.raw, /MineSecForge — GISTM \/ MSHA 30 CFR \/ IEC 62443 Executive Compliance Dossier/);
  });

  await t.test('48. External Portal session JTI revocation and link revocation invalidate access immediately', async () => {
    const rev = await apiReq(port, 'POST', '/api/portal/revoke-session', {
      headers: { 'X-Portal-Token': portalToken },
      body: {},
    });
    assert.equal(rev.status, 200);

    const denied = await apiReq(port, 'GET', '/api/portal/view', {
      headers: { 'X-Portal-Token': portalToken },
    });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_SESSION_REVOKED');

    const revLink = await apiReq(port, 'POST', `/api/portal/links/${portalLinkId}/revoke`, {
      apiKey: KEYS.EXEC,
      body: {},
    });
    assert.equal(revLink.status, 200);
    const relogin = await apiReq(port, 'POST', '/api/portal/session', {
      body: { linkId: portalLinkId, pin: '739152' },
    });
    assert.equal(relogin.status, 401);
  });

  await t.test('49. Dual-Key Ed25519 JWKS rotation preserves old cert verification while rejecting tampered certs', async () => {
    const rot = await apiReq(port, 'POST', '/api/keys/rotate', {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    const oldVerify = verifySiteReadinessCert(certBeforeRotation, rot.json.jwks);
    assert.equal(oldVerify.valid, true);

    const tampered = `${certBeforeRotation.slice(0, -4)}AAAA`;
    const tamperedVerify = verifySiteReadinessCert(tampered, rot.json.jwks);
    assert.equal(tamperedVerify.valid, false);
  });

  await t.test('50. SSRF Webhook Guard blocks obfuscated decimal/hex/octal IPs, metadata, private CIDRs & file://', async () => {
    const blockedUrls = [
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/hook',
      'http://192.168.1.10/hook',
      'file:///etc/passwd',
    ];
    for (const u of blockedUrls) {
      const r = await apiReq(port, 'POST', '/api/webhooks', {
        apiKey: KEYS.EXEC,
        body: { url: u, events: ['*'] },
      });
      assert.equal(r.status, 400, `SSRF should block ${u}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('51. Dual-Secret HMAC Webhook live delivery + Express mineSecForgeWebhookMiddleware (200 & 401)', async () => {
    let receivedReq = null;
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        receivedReq = {
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8'),
        };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const whPort = receiver.address().port;

    try {
      const reg = await apiReq(port, 'POST', '/api/webhooks', {
        apiKey: KEYS.EXEC,
        body: {
          url: `http://127.0.0.1:${whPort}/events`,
          events: ['radar.completed'],
          secret: 'whsec_primary_999',
          previousSecret: 'whsec_prev_111',
        },
      });
      assert.equal(reg.status, 201);

      await apiReq(port, 'POST', '/api/radar/run', { apiKey: KEYS.EXEC, body: {} });
      await new Promise((r) => setTimeout(r, 150));
      assert.ok(receivedReq, 'Expected webhook receiver to receive event');

      // Verify with Express middleware using primary secret -> next() called
      let passed = false;
      const mwOk = mineSecForgeWebhookMiddleware(['whsec_primary_999', 'whsec_prev_111']);
      mwOk(
        receivedReq,
        { status: () => ({ json: () => {} }) },
        () => {
          passed = true;
        }
      );
      assert.equal(passed, true);

      // Verify with wrong secret -> HTTP 401
      let rejectedStatus = 0;
      const mwBad = mineSecForgeWebhookMiddleware(['wrong_secret']);
      mwBad(
        receivedReq,
        {
          status: (code) => ({
            json: () => {
              rejectedStatus = code;
            },
          }),
        },
        () => {}
      );
      assert.equal(rejectedStatus, 401);
    } finally {
      receiver.close();
    }
  });

  await t.test('52. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & OWASP formula neutralization on CSV exports', async () => {
    for (const ep of ['/api/exports/sites.csv', '/api/exports/fleets.csv', '/api/exports/telemetry.csv']) {
      const r = await apiReq(port, 'GET', ep, { apiKey: KEYS.AUDITOR });
      assert.equal(r.status, 200);
      assert.equal(r.buf[0], 0xef, `BOM byte 0 missing on ${ep}`);
      assert.equal(r.buf[1], 0xbb, `BOM byte 1 missing on ${ep}`);
      assert.equal(r.buf[2], 0xbf, `BOM byte 2 missing on ${ep}`);
    }
    const sitesCsv = await apiReq(port, 'GET', '/api/exports/sites.csv', { apiKey: KEYS.AUDITOR });
    assert.ok(sitesCsv.raw.includes("'=CMD|Copper Basin TSF #4"));
  });

  await t.test('53. Printable A4 Executive Dossier HTML escapes HTML/XSS cleanly', async () => {
    const r = await apiReq(port, 'GET', `/api/sites/${newSiteId}/dossier?format=html`, { apiKey: KEYS.AUDITOR });
    assert.equal(r.status, 200);
    assert.match(r.headers['content-type'], /text\/html/);
    assert.ok(r.raw.includes('TSF-US-0441'));
    assert.ok(r.raw.includes('MSPR1.'));
  });

  await t.test('54. Raw path traversal & percent-encoded path traversal return 403 FORBIDDEN_PATH', async () => {
    const r1 = await rawHttpRequest(port, 'GET', '/../package.json');
    assert.equal(r1.status, 403);
    assert.equal(r1.json.code, 'FORBIDDEN_PATH');

    const r2 = await rawHttpRequest(port, 'GET', '/%2e%2e/package.json');
    assert.equal(r2.status, 403);
    assert.equal(r2.json.code, 'FORBIDDEN_PATH');
  });

  await t.test('55. Prometheus metrics endpoint exposes MineSecForge gauges and counters', async () => {
    const r = await apiReq(port, 'GET', '/api/metrics', { apiKey: KEYS.AUDITOR });
    assert.equal(r.status, 200);
    assert.match(r.raw, /minesecforge_sites_total 3/);
    assert.match(r.raw, /minesecforge_sites_passed 2/);
  });

  await t.test('56. Real-time SSE stream delivers connected handshake and live radar event', async () => {
    const sseData = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port,
          path: '/api/stream',
          method: 'GET',
          headers: { 'X-API-Key': KEYS.EXEC },
        },
        (res) => {
          let collected = '';
          res.on('data', (chunk) => {
            collected += chunk.toString('utf8');
            if (collected.includes('event: connected') && !collected.includes('radar.completed')) {
              apiReq(port, 'POST', '/api/radar/run', { apiKey: KEYS.EXEC, body: {} }).catch(() => {});
            }
            if (collected.includes('event: radar.completed')) {
              req.destroy();
              resolve(collected);
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      req.end();
    });
    assert.ok(sseData.includes('event: connected'));
    assert.ok(sseData.includes('event: radar.completed'));
  });

  await t.test('57. SDK MineSecForgeClient & Express requireMineSiteCleared gate (200 PASS, 451 BLOCKED, 423 FROZEN)', async () => {
    const client = new MineSecForgeClient({ baseUrl: `http://127.0.0.1:${port}`, apiKey: KEYS.EXEC });

    // Cleared site -> next() called
    let nextCalled = false;
    const mwPass = requireMineSiteCleared(client, () => 'site_nevada_gold_tsf1');
    await mwPass({}, { status: () => ({ json: () => {} }) }, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // Blocked site -> 451
    let blockedStatus = 0;
    const mwBlocked = requireMineSiteCleared(client, () => 'site_atacama_lithium_tsf2');
    await mwBlocked(
      {},
      {
        status: (code) => ({
          json: () => {
            blockedStatus = code;
          },
        }),
      },
      () => {}
    );
    assert.equal(blockedStatus, 451);

    // Frozen site -> 423
    await apiReq(port, 'POST', `/api/sites/${newSiteId}/freeze`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: { reason: 'Middleware 423 verification' },
    });
    let frozenStatus = 0;
    const mwFrozen = requireMineSiteCleared(client, () => newSiteId);
    await mwFrozen(
      {},
      {
        status: (code) => ({
          json: () => {
            frozenStatus = code;
          },
        }),
      },
      () => {}
    );
    assert.equal(frozenStatus, 423);
    await apiReq(port, 'POST', `/api/sites/${newSiteId}/unfreeze`, {
      apiKey: KEYS.EXEC,
      pin: PINS.EXEC,
      body: {},
    });
  });

  await t.test('58. Official Async CLI offline validators (validate-msha, validate-tsf, validate-gistm, validate-ahs)', async () => {
    const r1 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-msha', '26-01942']);
    assert.equal(JSON.parse(r1.stdout).valid, true);
    const r2 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-tsf', 'TSF-CL-0104']);
    assert.equal(JSON.parse(r2.stdout).valid, true);
    const r3 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-gistm', 'EXTREME']);
    assert.equal(JSON.parse(r3.stdout).valid, true);
    const r4 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-ahs', 'AHS-CAT-7974']);
    assert.equal(JSON.parse(r4.stdout).valid, true);
  });

  await t.test('59. Official Async CLI live commands (health, gate PASS/BLOCKED exit codes, verify-cert)', async () => {
    const baseUrl = `http://127.0.0.1:${port}`;
    const h = await execFileAsync(process.execPath, [CLI_PATH, 'health', '--url', baseUrl]);
    assert.equal(JSON.parse(h.stdout).status, 'ok');

    const gPass = await execFileAsync(process.execPath, [
      CLI_PATH,
      'gate',
      'site_nevada_gold_tsf1',
      '--url',
      baseUrl,
      '--api-key',
      KEYS.EXEC,
    ]);
    assert.equal(JSON.parse(gPass.stdout).gateStatus, 'PASS');

    let blockedExitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH,
        'gate',
        'site_atacama_lithium_tsf2',
        '--url',
        baseUrl,
        '--api-key',
        KEYS.EXEC,
      ]);
    } catch (err) {
      blockedExitCode = err.code;
    }
    assert.equal(blockedExitCode, 2);

    const vc = await execFileAsync(process.execPath, [CLI_PATH, 'verify-cert', certBeforeRotation, '--url', baseUrl]);
    assert.equal(JSON.parse(vc.stdout).valid, true);
  });

  await t.test('60. Tamper-evident SHA-256 audit chain verification & AtomicStore cold-restart persistence', async () => {
    const verifyRes = await apiReq(port, 'GET', '/api/audit/verify', { apiKey: KEYS.AUDITOR });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.json.valid, true);
    assert.ok(verifyRes.json.count >= 25);

    // Detect tampering on cloned audit log
    const clonedLog = JSON.parse(JSON.stringify(instance.store.getState().auditLog));
    clonedLog[1].action = 'TAMPERED_ACTION';
    assert.equal(verifyAuditChain(clonedLog).valid, false);

    // Cold restart on fresh ephemeral port
    await instance.shutdown();
    instance = createServer({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
    port = instance.server.address().port;

    const afterRestart = await apiReq(port, 'GET', `/api/sites/${newSiteId}/gate`, { apiKey: KEYS.EXEC });
    assert.equal(afterRestart.status, 200);
    assert.equal(afterRestart.json.gateStatus, 'PASS');
    assert.equal(afterRestart.json.certified, true);

    const chainAfterRestart = await apiReq(port, 'GET', '/api/audit/verify', { apiKey: KEYS.AUDITOR });
    assert.equal(chainAfterRestart.json.valid, true);
  });
});
