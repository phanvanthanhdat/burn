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

const { createWaterSecForgeServer } = require('../src/server');
const { sha256Hex } = require('../src/security');
const { classifyWaterUtilityScope } = require('../src/watersec-engine');
const {
  WaterSecForgeClient,
  validateEpaPwsid,
  validateNpdesPermitId,
  verifyUtilityReadinessCertificate,
  verifyChemDosingAssetCertificate,
  verifySanitarySurveyCertificate,
  verifyOtAccessPatchCertificate,
  verifyIncidentClosureCertificate,
  verifyScadaIntegratorCertificate,
  verifyComplianceScheduleCertificate,
  verifyUtilityRadarCertificate,
  requireWaterUtilityCleared,
  waterSecForgeWebhookMiddleware,
} = require('../sdk/index');

const CISO_KEY = 'wsf_ciso_demo_key_2026';
const CISO_PIN = '201301';
const ADMIN_KEY = 'wsf_admin_demo_key_2026';
const DIRECTOR_KEY = 'wsf_director_demo_key_2026';
const DIRECTOR_PIN = '300203';
const OT_ENG_KEY = 'wsf_ot_eng_demo_key_2026';
const EPA_R4_KEY = 'wsf_epa_r4_demo_key_2026';
const AUDITOR_KEY = 'wsf_auditor_demo_key_2026';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'watersecforge.js');

async function reqJson(baseUrl, method, route, { apiKey, portalToken, body, rawBody } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  if (body !== undefined || rawBody !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined,
  });
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, buf, json };
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 15000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('WaterSecForge — Full Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'watersecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createWaterSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  const { url: baseUrl } = await app.listen(0);

  const ctx = {};

  t.after(async () => {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & strict CSP / security response headers', async () => {
    const res = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'WaterSecForge');
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. JWKS public key discovery (/.well-known/jwks.json)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.json.keys) && res.json.keys.length >= 1);
    assert.equal(res.json.keys[0].crv, 'Ed25519');
    ctx.initialJwks = res.json;
  });

  await t.test('03. Public zero-leakage posture summary & static Studio/Portal/Widget assets', async () => {
    const posture = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(posture.status, 200);
    assert.equal(posture.json.totalUtilities, 2);
    assert.equal(posture.json.utilitiesPassed, 1);
    assert.equal(posture.json.utilitiesBlocked, 1);

    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await reqJson(baseUrl, 'GET', asset);
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    }
  });

  await t.test('04. Unauthenticated API request rejected with 401 UNAUTHORIZED', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(res.status, 401);
    assert.equal(res.json.code, 'UNAUTHORIZED');
  });

  await t.test('05. US EPA 9-char PWSID validator accepts valid & rejects invalid PWSIDs', () => {
    assert.equal(validateEpaPwsid('FL6521315').valid, true);
    assert.equal(validateEpaPwsid('CA1910067').valid, true);
    assert.equal(validateEpaPwsid('TX-1010013').normalized, 'TX1010013');
    assert.equal(validateEpaPwsid('ZZ1234567').valid, false);
    assert.equal(validateEpaPwsid('FL0000000').valid, false);
    assert.equal(validateEpaPwsid('FL123').valid, false);
  });

  await t.test('06. EPA NPDES & EU Water facility Permit ID validator accepts valid & rejects malformed IDs', () => {
    assert.equal(validateNpdesPermitId('CA0109991').valid, true);
    assert.equal(validateNpdesPermitId('TX0026417').valid, true);
    assert.equal(validateNpdesPermitId('EU-WTP-DE-4012').valid, true);
    assert.equal(validateNpdesPermitId('EU-WWTP-NL-0000').valid, false);
    assert.equal(validateNpdesPermitId('ZZ0000001').valid, false);
    assert.equal(validateNpdesPermitId('BAD-ID').valid, false);
  });

  await t.test('07. AWIA §2013 population-tier scope classifier derives Tier 1/2/3, Exempt & EU NIS2 regimes', () => {
    const t1 = classifyWaterUtilityScope({ populationServed: 350000, utilityDomain: 'SURFACE_WATER_TREATMENT_PLANT' });
    assert.equal(t1.awiaTier, 'AWIA_TIER_1_LARGE');
    assert.equal(t1.awiaMandatory, true);
    assert.ok(t1.requiredRegimes.includes('US_EPA_AWIA_2013_TIER1'));

    const t3 = classifyWaterUtilityScope({ populationServed: 12000, utilityDomain: 'SMALL_MUNICIPAL_CWS_SYSTEM' });
    assert.equal(t3.awiaTier, 'AWIA_TIER_3_SMALL');

    const exempt = classifyWaterUtilityScope({ populationServed: 1800, utilityDomain: 'SMALL_MUNICIPAL_CWS_SYSTEM' });
    assert.equal(exempt.awiaTier, 'EXEMPT_VOLUNTARY_SMALL');
    assert.equal(exempt.awiaMandatory, false);

    const eu = classifyWaterUtilityScope({ populationServed: 85000, epaRegion: 'EU_NIS2_CER_WATER' });
    assert.equal(eu.awiaTier, 'EU_NIS2_ESSENTIAL_WATER');
    assert.ok(eu.requiredRegimes.includes('EU_NIS2_DIRECTIVE_2022_2555'));
  });

  await t.test('08. Seeded district overview reports Tampa WTP PASS, Pacific POTW BLOCKED & exact BigInt USD exposure', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: CISO_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.utilitiesPassed, 1);
    assert.equal(res.json.utilitiesBlocked, 1);
    assert.ok(BigInt(res.json.totalExposureUsdCents) > 0n);
    assert.match(res.json.totalExposureFormatted, /^\$[\d,]+\.\d{2}$/);
  });

  await t.test('09. EPA-Region RBAC scoping: Region 4 Liaison sees Tampa only & gets 403 on Region 9 Pacific', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: EPA_R4_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalUtilities, 1);
    assert.equal(ov.json.utilityGates[0].utilityId, 'util_tampa_wtp_01');

    const denied = await reqJson(baseUrl, 'GET', '/api/utilities/util_pacific_potw_02/gate', { apiKey: EPA_R4_KEY });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('10. Read-only AUDITOR role rejected with 403 on write routes', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/utilities', {
      apiKey: AUDITOR_KEY,
      body: { name: 'Blocked Write', pwsid: 'TX1010013' },
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.code, 'FORBIDDEN');
  });

  await t.test('11. Register new Water Utility (Houston Surface WTP) generates 12 EPA AWIA/Sanitary Survey controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/utilities', {
      apiKey: OT_ENG_KEY,
      body: {
        name: 'Houston East Water Purification Plant',
        operatorName: 'Houston Public Works Water Authority',
        pwsid: 'TX1010013',
        npdesPermitId: 'TX0026417',
        populationServed: 620000,
        utilityDomain: 'SURFACE_WATER_TREATMENT_PLANT',
        epaRegion: 'EPA_REGION_6_SOUTH_CENTRAL',
        leadRegulator: 'US_EPA_OW',
        dailyBwaCostUsd: 260000,
        dailyFlowMgd: 145.0,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.controls.length, 12);
    assert.equal(res.json.utility.awiaTier, 'AWIA_TIER_1_LARGE');
    ctx.newUtilityId = res.json.utility.id;
    ctx.newUtilityControls = res.json.controls;
  });

  await t.test('12. Invalid EPA PWSID (400), invalid NPDES Permit ID (400), and duplicate PWSID (409) rejected', async () => {
    const badPwsid = await reqJson(baseUrl, 'POST', '/api/utilities', {
      apiKey: OT_ENG_KEY,
      body: { name: 'Bad', pwsid: 'ZZ9999999' },
    });
    assert.equal(badPwsid.status, 400);
    assert.equal(badPwsid.json.code, 'INVALID_EPA_PWSID');

    const badNpdes = await reqJson(baseUrl, 'POST', '/api/utilities', {
      apiKey: OT_ENG_KEY,
      body: { name: 'Bad NPDES', pwsid: 'OH1801212', npdesPermitId: 'INVALID99' },
    });
    assert.equal(badNpdes.status, 400);
    assert.equal(badNpdes.json.code, 'INVALID_NPDES_PERMIT_ID');

    const dup = await reqJson(baseUrl, 'POST', '/api/utilities', {
      apiKey: OT_ENG_KEY,
      body: { name: 'Dup Houston', pwsid: 'TX1010013' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_PWSID');
  });

  await t.test('13. Prototype pollution payload (__proto__) rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/utilities', {
      apiKey: OT_ENG_KEY,
      rawBody: '{"name":"Evil","pwsid":"NY7003493","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('14. Update all 12 EPA AWIA §2013 & Sanitary Survey controls on new utility from PENDING to VERIFIED', async () => {
    for (const ctrl of ctx.newUtilityControls) {
      const res = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrl.id}`, {
        apiKey: OT_ENG_KEY,
        body: { status: 'VERIFIED', evidenceSummary: `Verified for Houston WTP (${ctrl.code})` },
      });
      assert.equal(res.status, 200);
      assert.equal(res.json.control.status, 'VERIFIED');
    }
  });

  await t.test('15. Chemical-Dosing PLC registration detects direct internet exposure, default creds & missing hardwired interlock', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/assets', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        name: 'Houston Fluoride & Chlorine Dosing PLC #3',
        assetType: 'CHEMICAL_DOSING_PLC',
        vendorName: 'Schneider Electric Modicon Water',
        purdueLevel: 1,
        controlsChemicalDosing: true,
        noDirectInternetExposure: false,
        defaultCredentialsEliminated: false,
        itOtSegmentedDmz: false,
        phishingResistantMfa: false,
        hardwareDosingInterlockVerified: false,
        passiveOtMonitoringActive: false,
        firmwareSha256: 'badhash',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.evaluation.compliant, false);
    assert.ok(res.json.evaluation.blockers.some((b) => b.includes('hardwired max-feed safety interlock')));
    ctx.newAssetId = res.json.asset.id;
  });

  await t.test('16. Separation of Duties (SoD): OT asset creator cannot self-approve (409 SOD_VIOLATION)', async () => {
    const createdByCiso = await reqJson(baseUrl, 'POST', '/api/assets', {
      apiKey: CISO_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        name: 'Self-Created Filter PLC',
        assetType: 'FILTER_BACKWASH_PLC',
        controlsChemicalDosing: false,
        noDirectInternetExposure: true,
        defaultCredentialsEliminated: true,
        itOtSegmentedDmz: true,
        phishingResistantMfa: true,
        hardwareDosingInterlockVerified: true,
        passiveOtMonitoringActive: true,
        firmwareSha256: sha256Hex('filter-plc-v1'),
      },
    });
    const selfApp = await reqJson(baseUrl, 'POST', `/api/assets/${createdByCiso.json.asset.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CHEM_DOSING_PLC_INTERLOCK_APPROVED' },
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SOD_VIOLATION');

    // Director approves so this asset doesn't block Houston later
    const dirApp = await reqJson(baseUrl, 'POST', `/api/assets/${createdByCiso.json.asset.id}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'CHEM_DOSING_PLC_INTERLOCK_APPROVED' },
    });
    assert.equal(dirApp.status, 200);
  });

  await t.test('17. Electronic signature second-factor PIN mismatch (401) & invalid signatureMeaning (400) rejected', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/assets/${ctx.newAssetId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: '999999', signatureMeaning: 'CHEM_DOSING_PLC_INTERLOCK_APPROVED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

    const badMeaning = await reqJson(baseUrl, 'POST', `/api/assets/${ctx.newAssetId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'BOGUS_MEANING' },
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('18. Dual-control Utility CISO approves hardened Chemical-Dosing PLC -> Ed25519 WSOT1', async () => {
    const patched = await reqJson(baseUrl, 'PATCH', `/api/assets/${ctx.newAssetId}`, {
      apiKey: OT_ENG_KEY,
      body: {
        noDirectInternetExposure: true,
        defaultCredentialsEliminated: true,
        itOtSegmentedDmz: true,
        phishingResistantMfa: true,
        hardwareDosingInterlockVerified: true,
        passiveOtMonitoringActive: true,
        firmwareSha256: sha256Hex('schneider-modicon-houston-cl2-golden-2026'),
      },
    });
    assert.equal(patched.status, 200);

    const approved = await reqJson(baseUrl, 'POST', `/api/assets/${ctx.newAssetId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CHEM_DOSING_PLC_INTERLOCK_APPROVED' },
    });
    assert.equal(approved.status, 200);
    const ver = verifyChemDosingAssetCertificate(approved.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'WSOT1');
  });

  await t.test('19. Sanitary Survey / AWIA 5-Yr RRA gate rejects approval when significantDeficiencies > 0 or rraAge > 1825d (409)', async () => {
    const badSurvey = await reqJson(baseUrl, 'POST', '/api/surveys', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        stage: 'AWIA_RRA_5YR_CERT',
        title: 'Houston Expired RRA Draft',
        rraAgeDays: 1900,
        erpCertifiedWithin6Months: false,
        significantDeficienciesCount: 1,
        manualChemicalAndValveOpVerified: false,
        manualSwitchoverMinutes: 48,
        offlineGoldenPlcBackupVerified: false,
        goldenPlcBackupSha256: sha256Hex('draft'),
      },
    });
    assert.equal(badSurvey.status, 201);

    const denied = await reqJson(baseUrl, 'POST', `/api/surveys/${badSurvey.json.survey.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'EPA_SANITARY_SURVEY_RRA_APPROVED' },
    });
    assert.equal(denied.status, 409);
    assert.equal(denied.json.code, 'SURVEY_NOT_READY');

    // Remove the draft survey from Houston via state clean-up? Wait: instead create a separate clean test on Pacific or clean Houston survey!
    // Actually let's waive the draft survey ID? Better: test the 409 rejection against Pacific's seeded overdue survey!
    app.store.mutate((st) => {
      st.surveys = st.surveys.filter((s) => s.id !== badSurvey.json.survey.id);
    });
  });

  await t.test('20. Dual-control Utility CISO approves clean 5-Yr RRA & EPA 8-Cat Sanitary Survey -> Ed25519 WSSV1', async () => {
    const cleanSurvey = await reqJson(baseUrl, 'POST', '/api/surveys', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        stage: 'EPA_SANITARY_SURVEY_8CAT',
        title: 'Houston East WTP 2026 EPA Sanitary Survey & AWIA RRA/ERP Recertification',
        rraAgeDays: 120,
        erpCertifiedWithin6Months: true,
        significantDeficienciesCount: 0,
        minorFindingsCount: 0,
        manualChemicalAndValveOpVerified: true,
        manualSwitchoverMinutes: 12,
        offlineGoldenPlcBackupVerified: true,
        goldenPlcBackupSha256: sha256Hex('houston-airgapped-plc-golden-2026'),
      },
    });
    assert.equal(cleanSurvey.status, 201);

    const appRes = await reqJson(baseUrl, 'POST', `/api/surveys/${cleanSurvey.json.survey.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'EPA_SANITARY_SURVEY_RRA_APPROVED' },
    });
    assert.equal(appRes.status, 200);
    const ver = verifySanitarySurveyCertificate(appRes.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'WSSV1');
  });

  await t.test('21. Integrator remote SCADA session requires Chief Operator auth, MFA & zero TeamViewer/direct PLC -> WSAC1', async () => {
    const badSess = await reqJson(baseUrl, 'POST', '/api/access', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        kind: 'INTEGRATOR_REMOTE_SESSION',
        title: 'Unsecured TeamViewer Session',
        vendorName: 'Shadow Vendor',
        chiefOperatorAuthorized: false,
        mfaAndJumpHostRecorded: false,
        noSharedTeamviewerOrDirectPlc: false,
      },
    });
    assert.equal(badSess.status, 201);
    const badApp = await reqJson(baseUrl, 'POST', `/api/access/${badSess.json.item.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'WATER_OT_ACCESS_PATCH_APPROVED' },
    });
    assert.equal(badApp.status, 409);
    app.store.mutate((st) => {
      st.otAccessItems = st.otAccessItems.filter((i) => i.id !== badSess.json.item.id);
    });

    const goodSess = await reqJson(baseUrl, 'POST', '/api/access', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        kind: 'INTEGRATOR_REMOTE_SESSION',
        title: 'Schneider Modicon Filter Valve Tuning Window',
        vendorName: 'Schneider Electric Water',
        chiefOperatorAuthorized: true,
        mfaAndJumpHostRecorded: true,
        noSharedTeamviewerOrDirectPlc: true,
      },
    });
    const goodApp = await reqJson(baseUrl, 'POST', `/api/access/${goodSess.json.item.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'WATER_OT_ACCESS_PATCH_APPROVED' },
    });
    assert.equal(goodApp.status, 200);
    assert.equal(verifyOtAccessPatchCertificate(goodApp.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('22. Legacy unpatchable water PLC mitigation requires compensating controls -> WSAC1', async () => {
    const patch = await reqJson(baseUrl, 'POST', '/api/access', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        kind: 'WATER_OT_PATCH',
        title: 'Legacy Lift-Station RTU Modbus Stack Advisory',
        cveId: 'CVE-2026-41102',
        severity: 'CRITICAL',
      },
    });
    assert.equal(patch.status, 201);

    const noComp = await reqJson(baseUrl, 'POST', `/api/access/${patch.json.item.id}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'WATER_OT_ACCESS_PATCH_APPROVED',
        resolutionStatus: 'MITIGATED_UNPATCHABLE_PLC',
        compensatingControls: '',
      },
    });
    assert.equal(noComp.status, 409);

    const withComp = await reqJson(baseUrl, 'POST', `/api/access/${patch.json.item.id}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'WATER_OT_ACCESS_PATCH_APPROVED',
        resolutionStatus: 'MITIGATED_UNPATCHABLE_PLC',
        compensatingControls: 'Hardware serial-to-IP protocol diode + physical hardwired dosing relay + passive Modbus DPI',
      },
    });
    assert.equal(withComp.status, 200);
    assert.equal(verifyOtAccessPatchCertificate(withComp.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('23. 24h CISA/WaterISAC & EPA Primacy incident studio detects breached 24h clock on Pacific Valley POTW', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/incidents?utilityId=util_pacific_potw_02', { apiKey: CISO_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.incidents.length, 1);
    assert.equal(res.json.incidents[0].evaluation.cisaWaterIsacOverdue, true);
    assert.equal(res.json.incidents[0].evaluation.epaPrimacyOverdue, true);
  });

  await t.test('24. Open incident -> file 24h CISA/WaterISAC & EPA Primacy notifications -> dual-control closure issues Ed25519 WSIN1', async () => {
    const opened = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        category: 'WATER_QUALITY_SENSOR_SPOOFING',
        severity: 'HIGH',
        summary: 'Transient anomalous turbidity reading flagged on intake analyzer #4',
      },
    });
    assert.equal(opened.status, 201);
    const incId = opened.json.incident.id;

    // Closing before notifying CISA/EPA -> 409
    const prem = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'WATERISAC_CISA_24H_INCIDENT_CLOSED' },
    });
    assert.equal(prem.status, 409);

    const notif = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/notify`, {
      apiKey: OT_ENG_KEY,
      body: { cisaWaterIsacNotified: true, epaPrimacyNotified: true, manualFallbackSafeWaterVerified: true },
    });
    assert.equal(notif.status, 200);
    assert.ok(notif.json.incident.cisaWaterIsacNotifiedAt);

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'WATERISAC_CISA_24H_INCIDENT_CLOSED',
        resolutionNotes: 'Sensor recalibrated, lab grab-sample confirmed potable water compliance',
      },
    });
    assert.equal(closed.status, 200);
    assert.equal(verifyIncidentClosureCertificate(closed.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('25. Water SCADA Integrator registration & dual-control approval issues Ed25519 WSVN1', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/integrators', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        vendorName: 'Schneider Electric Water & Wastewater',
        productLine: 'EcoStruxure Geo SCADA & Modicon PLCs',
        awwaG430Compliant: true,
        signedFirmwarePolicy: true,
        waterIsac24hSla: true,
      },
    });
    assert.equal(reg.status, 201);

    const appRes = await reqJson(baseUrl, 'POST', `/api/integrators/${reg.json.integrator.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'WATER_SCADA_INTEGRATOR_APPROVED' },
    });
    assert.equal(appRes.status, 200);
    assert.equal(verifyScadaIntegratorCertificate(appRes.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('26. Non-waivable statutory guard rejects waiver for EPA-INC-1 & EPA-INC-2 (403)', async () => {
    for (const code of ['EPA-INC-1', 'EPA-INC-2']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: OT_ENG_KEY,
        body: { utilityId: ctx.newUtilityId, waivedRef: code, justification: 'Attempted statutory bypass' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_CONTROL');
    }
  });

  await t.test('27. Operational EPA compliance schedule creation & dual-control approval issues Ed25519 WSWA1', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        waivedRef: 'EPA-DOS-2',
        justification: 'Interim encrypted LTE APN migration for outer lift-station #12',
        compensatingControls: 'Dual stateful firewall + passive Modbus DPI + manual high-level float switch',
      },
    });
    assert.equal(created.status, 201);

    const approved = await reqJson(baseUrl, 'POST', `/api/waivers/${created.json.waiver.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'EPA_COMPLIANCE_SCHEDULE_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.equal(verifyComplianceScheduleCertificate(approved.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('28. Expired EPA compliance schedule triggers EXPIRED_EPA_COMPLIANCE_SCHEDULE blocker automatically', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: 'util_pacific_potw_02',
        waivedRef: 'EPA-MON-1',
        expiresAt: new Date(Date.now() - 86400 * 1000).toISOString(),
        justification: 'Expired State Primacy compliance schedule',
      },
    });
    await reqJson(baseUrl, 'POST', `/api/waivers/${created.json.waiver.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'EPA_COMPLIANCE_SCHEDULE_APPROVED' },
    });
    const gate = await reqJson(baseUrl, 'GET', '/api/utilities/util_pacific_potw_02/gate', { apiKey: CISO_KEY });
    assert.ok(gate.json.blockers.some((b) => b.code === 'EXPIRED_EPA_COMPLIANCE_SCHEDULE'));
  });

  await t.test('29. Certify clean Houston East WTP issues Ed25519 WSUT1 verified offline', async () => {
    const gate = await reqJson(baseUrl, 'GET', `/api/utilities/${ctx.newUtilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gate.json.decision, 'PASS');

    const cert = await reqJson(baseUrl, 'POST', `/api/utilities/${ctx.newUtilityId}/certify`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'AWIA_SDWA_UTILITY_CERTIFIED' },
    });
    assert.equal(cert.status, 200);
    ctx.preRotationWsut1 = cert.json.certificate;
    const ver = verifyUtilityReadinessCertificate(cert.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'WSUT1');
  });

  await t.test('30. Certifying a BLOCKED utility (Pacific POTW) rejected with 409 UTILITY_GATE_NOT_PASS', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/utilities/util_pacific_potw_02/certify', {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'AWIA_SDWA_UTILITY_CERTIFIED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'UTILITY_GATE_NOT_PASS');
  });

  await t.test('31. Governance utility freeze switches PASS utility to FROZEN and lift restores PASS', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/freezes', {
      apiKey: CISO_KEY,
      body: { utilityId: ctx.newUtilityId, reason: 'CISA/EPA Emergency Water Sector Advisory Hold' },
    });
    assert.equal(frz.status, 201);
    const frozenGate = await reqJson(baseUrl, 'GET', `/api/utilities/${ctx.newUtilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(frozenGate.json.decision, 'FROZEN');

    const lift = await reqJson(baseUrl, 'POST', `/api/freezes/${frz.json.freeze.id}/lift`, { apiKey: CISO_KEY });
    assert.equal(lift.status, 200);
    const restoredGate = await reqJson(baseUrl, 'GET', `/api/utilities/${ctx.newUtilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(restoredGate.json.decision, 'PASS');
  });

  await t.test('32. Utility Posture Radar (POST /api/radar/run) emits alerts & signed Ed25519 WSPR1', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
    assert.equal(res.status, 200);
    assert.ok(res.json.alertsCount >= 1);
    const ver = verifyUtilityRadarCertificate(res.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'WSPR1');
  });

  await t.test('33. 10-Year AES-256-GCM EPA AWIA/SDWA Vault encrypts, decrypts & enforces 120-month minimum retention', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: CISO_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        artifactType: 'AWIA_RRA_ERP_DOSSIER',
        title: 'Houston East WTP Hardwired NaOH Interlock & Manual Valve Chart',
        content: 'CVI-PROTECTED: Hardwired 4-20mA high-pH relay trip at 8.8 pH verified',
        retentionMonths: 18, // below 120m floor -> clamped to 120
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.record.retentionMonths, 120);
    ctx.vaultDocId = stored.json.record.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /high-pH relay trip/);
  });

  await t.test('34. Vault KEK rotation rewraps active DEKs and preserves full decryption integrity', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: CISO_KEY });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /high-pH relay trip/);
  });

  await t.test('35. Vault AES-256-GCM tamper detection catches modified ciphertext (422 VAULT_TAMPER_DETECTED)', async () => {
    const rec = app.store.getState().vault.records.find((r) => r.id === ctx.vaultDocId);
    const orig = rec.ciphertextHex;
    rec.ciphertextHex = (orig.startsWith('0') ? 'f' : '0') + orig.slice(1);
    const tampered = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rec.ciphertextHex = orig;
  });

  await t.test('36. Vault EPA legal hold (409 LEGAL_HOLD_ACTIVE) & 10-yr retention (409 RETENTION_ACTIVE) block shredding', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, {
      apiKey: CISO_KEY,
      body: { legalHold: true, reason: 'EPA Sanitary Survey Follow-Up Hold' },
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.record.legalHold, true);

    const shredHeld = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(shredHeld.status, 409);
    assert.equal(shredHeld.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, {
      apiKey: CISO_KEY,
      body: { legalHold: false },
    });
    const shredRet = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: false },
    });
    assert.equal(shredRet.status, 409);
    assert.equal(shredRet.json.code, 'RETENTION_ACTIVE');
  });

  await t.test('37. Vault cryptographic shredding succeeds with retention override & subsequent decrypt returns 410', async () => {
    const shred = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(shred.status, 200);
    assert.equal(shred.json.record.shredded, true);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 410);
    assert.equal(dec.json.code, 'VAULT_SHREDDED');
  });

  await t.test('38. External Primacy Portal login with seeded EPA-FL-2026 + salted-scrypt PIN returns WSXP1; wrong PIN 401', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'EPA-FL-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'EPA-FL-2026', pin: '652131' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('WSXP1.'));
    ctx.portalToken = ok.json.token;
    ctx.portalJti = ok.json.jti;
  });

  await t.test('39. External Primacy Portal dossier enforces zero-leakage (assigned utility only, zero secrets/other utilities)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.portalToken });
    assert.equal(res.status, 200);
    assert.equal(res.json.utility.id, 'util_tampa_wtp_01');
    assert.ok(!res.text.includes('util_pacific_potw_02'));
    assert.ok(!res.text.includes('esigPinHash'));
    assert.ok(!res.text.includes('keyHash'));
  });

  await t.test('40. External Portal SCADA integrator submission blocks utility gate until Utility CISO approves with WSVN1', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/integrators', {
      portalToken: ctx.portalToken,
      body: {
        vendorName: 'AquaTelemetry Field Services LLC',
        productLine: 'Cellular Lift-Station RTU Maintenance',
        awwaG430Compliant: true,
        signedFirmwarePolicy: true,
        waterIsac24hSla: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.integrator.status, 'PENDING_CISO');

    const blockedGate = await reqJson(baseUrl, 'GET', '/api/utilities/util_tampa_wtp_01/gate', { apiKey: CISO_KEY });
    assert.equal(blockedGate.json.decision, 'BLOCKED');

    const approved = await reqJson(baseUrl, 'POST', `/api/integrators/${sub.json.integrator.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'WATER_SCADA_INTEGRATOR_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.equal(verifyScadaIntegratorCertificate(approved.json.certificate, ctx.initialJwks).valid, true);

    const restoredGate = await reqJson(baseUrl, 'GET', '/api/utilities/util_tampa_wtp_01/gate', { apiKey: CISO_KEY });
    assert.equal(restoredGate.json.decision, 'PASS');
  });

  await t.test('41. External Portal JTI token revocation immediately invalidates active WSXP1 session (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/tokens/revoke', {
      apiKey: CISO_KEY,
      body: { jti: ctx.portalJti },
    });
    assert.equal(rev.status, 200);

    const denied = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.portalToken });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_UNAUTHORIZED');
  });

  await t.test('42. Admin creates & revokes scoped external portal invite; revoked invite rejected at login (401)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: ADMIN_KEY,
      body: {
        utilityId: ctx.newUtilityId,
        inviteCode: 'TCEQ-TX-2026',
        pin: '512900',
        portalRole: 'STATE_PRIMACY_INSPECTOR',
        organization: 'Texas Commission on Environmental Quality (TCEQ)',
      },
    });
    assert.equal(created.status, 201);

    const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${created.json.invite.id}/revoke`, {
      apiKey: ADMIN_KEY,
    });
    assert.equal(rev.status, 200);

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'TCEQ-TX-2026', pin: '512900' },
    });
    assert.equal(login.status, 401);
  });

  await t.test('43. SSRF defense blocks private IPs, metadata, obfuscated decimal/hex loopback & credentials-in-URL', async () => {
    const ssrfServer = createWaterSecForgeServer({
      dataFile: path.join(tmpDir, 'ssrf-state.json'),
      allowLoopbackWebhooks: false,
    });
    const { url: ssrfUrl } = await ssrfServer.listen(0);
    try {
      const evilUrls = [
        'http://127.0.0.1:8080/hook',
        'http://169.254.169.254/latest/meta-data/',
        'http://2130706433/hook',
        'http://0x7f000001/hook',
        'http://[::1]:8080/hook',
        'http://[::ffff:127.0.0.1]/hook',
        'https://user:pass@example.com/hook',
        'file:///etc/passwd',
      ];
      for (const u of evilUrls) {
        const res = await reqJson(ssrfUrl, 'POST', '/api/webhooks', {
          apiKey: CISO_KEY,
          body: { name: 'Evil', url: u },
        });
        assert.equal(res.status, 400, `Expected SSRF block for ${u}`);
        assert.equal(res.json.code, 'SSRF_BLOCKED');
      }
    } finally {
      await ssrfServer.close();
    }
  });

  await t.test('44. Live dual-secret HMAC-SHA256 webhook creation, rotation, delivery & replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const recPort = receiver.address().port;

    try {
      const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: CISO_KEY,
        body: { name: 'Water SOC Hook', url: `http://127.0.0.1:${recPort}/wh`, events: ['*'] },
      });
      assert.equal(created.status, 201);
      const oldSecret = created.json.webhook.secret;

      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${created.json.webhook.id}/rotate`, {
        apiKey: CISO_KEY,
        body: { graceSeconds: 3600 },
      });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.webhook.secret;
      assert.notEqual(newSecret, oldSecret);
      ctx.whSecrets = { oldSecret, newSecret };

      await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
      assert.ok(received.length >= 1);
      const latest = received[received.length - 1];
      assert.ok(latest.headers['x-watersecforge-signature'].includes(','));
      ctx.sampleWebhook = latest;

      const list = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: CISO_KEY });
      const delId = list.json.deliveries[0].id;
      const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, { apiKey: CISO_KEY });
      assert.equal(rep.status, 200);
      assert.equal(rep.json.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((r) => receiver.close(r));
    }
  });

  await t.test('45. Express waterSecForgeWebhookMiddleware verifies rotated & active secrets and rejects forged signatures', () => {
    const mwOld = waterSecForgeWebhookMiddleware({ secrets: [ctx.whSecrets.oldSecret] });
    const mwNew = waterSecForgeWebhookMiddleware({ secrets: [ctx.whSecrets.newSecret] });
    const mwWrong = waterSecForgeWebhookMiddleware({ secrets: ['whsec_wrong'] });

    let passedOld = false;
    mwOld({ headers: ctx.sampleWebhook.headers, rawBody: ctx.sampleWebhook.rawBody }, {}, () => {
      passedOld = true;
    });
    assert.equal(passedOld, true);

    let passedNew = false;
    mwNew({ headers: ctx.sampleWebhook.headers, rawBody: ctx.sampleWebhook.rawBody }, {}, () => {
      passedNew = true;
    });
    assert.equal(passedNew, true);

    let rejectedStatus = null;
    mwWrong(
      { headers: ctx.sampleWebhook.headers, rawBody: ctx.sampleWebhook.rawBody },
      { status: (s) => ({ json: () => { rejectedStatus = s; } }) },
      () => {}
    );
    assert.equal(rejectedStatus, 401);
  });

  await t.test('46. Ed25519 JWKS key rotation preserves offline verification of pre-rotation WSUT1 certificate', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: CISO_KEY });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    const ver = verifyUtilityReadinessCertificate(ctx.preRotationWsut1, rot.json.jwks);
    assert.equal(ver.valid, true);
  });

  await t.test('47. Tampered Ed25519 certificate payload rejected offline', () => {
    const parts = ctx.preRotationWsut1.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${Buffer.from('{"hacked":true}').toString('base64url')}.${parts[3]}`;
    const ver = verifyUtilityReadinessCertificate(tampered, ctx.initialJwks);
    assert.equal(ver.valid, false);
  });

  await t.test('48. EPA Sanitary Survey Dossier JSON exporter includes utility, gate, controls, OT assets, surveys, audit & JWKS', async () => {
    const res = await reqJson(baseUrl, 'GET', `/api/utilities/${ctx.newUtilityId}/epa-dossier`, { apiKey: CISO_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.schema, 'watersecforge.epa-awia-sanitary-dossier/v1');
    assert.equal(res.json.controls.length, 12);
    assert.equal(res.json.auditChainVerification.valid, true);
    assert.ok(res.json.jwks.keys.length >= 2);
  });

  await t.test('49. A4 HTML EPA Sanitary Survey Dossier escapes XSS payloads safely', async () => {
    const xssUtil = await reqJson(baseUrl, 'POST', '/api/utilities', {
      apiKey: OT_ENG_KEY,
      body: {
        name: '<script>alert("xss")</script> Water Plant',
        operatorName: '<b>Authority</b>',
        pwsid: 'WA5377050',
        populationServed: 62000,
        epaRegion: 'EPA_REGION_9_PACIFIC',
      },
    });
    assert.equal(xssUtil.status, 201);
    const html = await reqJson(baseUrl, 'GET', `/api/utilities/${xssUtil.json.utility.id}/epa-dossier.html`, {
      apiKey: CISO_KEY,
    });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('50. CSV OT Assets & Incidents exports emit raw UTF-8 BOM (EF BB BF) & neutralize OWASP formula injection', async () => {
    await reqJson(baseUrl, 'POST', '/api/assets', {
      apiKey: OT_ENG_KEY,
      body: {
        utilityId: 'util_pacific_potw_02',
        name: '=CMD|\' /C calc\'!A0',
        vendorName: '+HYPERLINK("http://evil")',
        assetType: 'LIFT_STATION_RTU',
      },
    });

    const csvAssets = await reqJson(baseUrl, 'GET', '/api/exports/assets.csv', { apiKey: CISO_KEY });
    assert.equal(csvAssets.status, 200);
    assert.equal(csvAssets.buf[0], 0xef);
    assert.equal(csvAssets.buf[1], 0xbb);
    assert.equal(csvAssets.buf[2], 0xbf);
    assert.ok(csvAssets.text.includes("'=CMD|"));
    assert.ok(csvAssets.text.includes("'+HYPERLINK"));
    assert.ok(csvAssets.text.includes('VENDOR_NAME'));

    const csvInc = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: CISO_KEY });
    assert.equal(csvInc.status, 200);
    assert.equal(csvInc.buf[0], 0xef);
  });

  await t.test('51. Official SDK WaterSecForgeClient executes end-to-end health, overview, gate & radar calls', async () => {
    const sdk = new WaterSecForgeClient({ baseUrl, apiKey: CISO_KEY });
    const h = await sdk.health();
    assert.equal(h.ok, true);
    const ov = await sdk.getOverview();
    assert.ok(ov.totalUtilities >= 3);
    const gate = await sdk.evaluateGate(ctx.newUtilityId);
    assert.equal(gate.decision, 'PASS');
    const radar = await sdk.runRadar();
    assert.ok(radar.certificate.startsWith('WSPR1.'));
  });

  await t.test('52. Express requireWaterUtilityCleared middleware returns 200 PASS, 451 BLOCKED, 423 FROZEN', async () => {
    const mw = requireWaterUtilityCleared({ baseUrl, apiKey: CISO_KEY });

    let nextCalled = false;
    await mw({ params: { utilityId: ctx.newUtilityId } }, {}, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    let blockedStatus = null;
    await mw(
      { params: { utilityId: 'util_pacific_potw_02' } },
      { status: (s) => ({ json: () => { blockedStatus = s; } }) },
      () => {}
    );
    assert.equal(blockedStatus, 451);

    const frz = await reqJson(baseUrl, 'POST', '/api/freezes', {
      apiKey: CISO_KEY,
      body: { utilityId: ctx.newUtilityId, reason: 'Middleware 423 test' },
    });
    let frozenStatus = null;
    await mw(
      { params: { utilityId: ctx.newUtilityId } },
      { status: (s) => ({ json: () => { frozenStatus = s; } }) },
      () => {}
    );
    assert.equal(frozenStatus, 423);
    await reqJson(baseUrl, 'POST', `/api/freezes/${frz.json.freeze.id}/lift`, { apiKey: CISO_KEY });
  });

  await t.test('53. Official Async CLI: validate-pwsid & validate-npdes exit 0 for valid and 1 for invalid', async () => {
    assert.equal((await runCli(['validate-pwsid', 'FL6521315'])).code, 0);
    assert.equal((await runCli(['validate-pwsid', 'ZZ0000000'])).code, 1);
    assert.equal((await runCli(['validate-npdes', 'CA0109991'])).code, 0);
    assert.equal((await runCli(['validate-npdes', 'BAD'])).code, 1);
  });

  await t.test('54. Official Async CLI: gate exits 0 for PASS utility and exit 2 for BLOCKED utility', async () => {
    const pass = await runCli(['gate', ctx.newUtilityId, '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(pass.code, 0);
    const blocked = await runCli(['gate', 'util_pacific_potw_02', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(blocked.code, 2);
  });

  await t.test('55. Official Async CLI: radar & verify-cert verify live WSPR1 certificate end-to-end', async () => {
    const rad = await runCli(['radar', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(rad.code, 0);
    const parsed = JSON.parse(rad.stdout);
    const ver = await runCli(['verify-cert', '--token', parsed.certificate, '--prefix', 'WSPR1', '--url', baseUrl]);
    assert.equal(ver.code, 0);
    assert.equal(JSON.parse(ver.stdout).valid, true);
  });

  await t.test('56. Real-Time SSE stream connects and delivers live water utility events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': CISO_KEY },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const { value } = await reader.read();
    const chunk = Buffer.from(value).toString('utf8');
    assert.match(chunk, /event: connected/);
    controller.abort();
  });

  await t.test('57. Zero-.innerHTML CSP hygiene audit & 100% UI-to-API route parity', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const src = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.ok(!src.includes('.innerHTML'), `Forbidden .innerHTML in ${file}`);
      const apiCalls = [...src.matchAll(/['"`](\/api\/[a-z0-9\-/]+)/gi)].map((m) => m[1]);
      for (const route of apiCalls) {
        const prefix = route.split('/').slice(0, 3).join('/');
        assert.ok(serverSrc.includes(prefix), `UI route ${route} missing in server.js`);
      }
    }
    for (const htmlFile of ['index.html', 'portal.html']) {
      const h = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.ok(!/\sonclick\s*=|\sonsubmit\s*=/i.test(h), `Inline event handler found in ${htmlFile}`);
    }
  });

  await t.test('58. Tamper-evident SHA-256 hash-chained audit log passes verification & detects history tampering', async () => {
    const ok = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: CISO_KEY });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.ok(ok.json.count >= 20);

    const log = app.store.getState().auditLog;
    const origSummary = log[0].summary;
    log[0].summary = 'TAMPERED_HISTORY';
    const broken = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: CISO_KEY });
    assert.equal(broken.json.valid, false);
    log[0].summary = origSummary;
  });

  await t.test('59. Atomic state persistence survives cold server restart without data loss', async () => {
    await app.close();
    const restarted = createWaterSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
    const { url: restartedUrl } = await restarted.listen(0);
    try {
      const gate = await reqJson(restartedUrl, 'GET', `/api/utilities/${ctx.newUtilityId}/gate`, { apiKey: CISO_KEY });
      assert.equal(gate.status, 200);
      assert.equal(gate.json.decision, 'PASS');
      assert.equal(gate.json.pwsid, 'TX1010013');
    } finally {
      await restarted.close();
    }
  });

  await t.test('60. Unknown API route returns clean JSON 404 NOT_FOUND', async () => {
    const reopened = createWaterSecForgeServer({ dataFile });
    const { url: u } = await reopened.listen(0);
    try {
      const res = await reqJson(u, 'GET', '/api/nonexistent-water-route', { apiKey: CISO_KEY });
      assert.equal(res.status, 404);
      assert.equal(res.json.code, 'NOT_FOUND');
    } finally {
      await reopened.close();
    }
  });
});
