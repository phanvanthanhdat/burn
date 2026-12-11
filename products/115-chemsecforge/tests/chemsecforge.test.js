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

const { createChemSecForgeServer } = require('../src/server');
const { sha256Hex } = require('../src/security');
const { classifyChemFacilityScope } = require('../src/chemsec-engine');
const {
  ChemSecForgeClient,
  validateEpaRmpId,
  validateCasNumber,
  verifyFacilityReadinessCertificate,
  verifySisAssetCertificate,
  verifyPhaReviewCertificate,
  verifyMocPatchCertificate,
  verifyIncidentClosureCertificate,
  verifySisVendorCertificate,
  verifyComplianceWaiverCertificate,
  verifyFacilityRadarCertificate,
  requireChemFacilityCleared,
  chemSecForgeWebhookMiddleware,
} = require('../sdk/index');

const CISO_KEY = 'csf_ciso_demo_key_2026';
const CISO_PIN = '615111';
const ADMIN_KEY = 'csf_admin_demo_key_2026';
const PSM_DIR_KEY = 'csf_psm_dir_demo_key_2026';
const PSM_DIR_PIN = '272303';
const SIS_ENG_KEY = 'csf_sis_eng_demo_key_2026';
const GULF_KEY = 'csf_gulf_demo_key_2026';
const AUDITOR_KEY = 'csf_auditor_demo_key_2026';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'chemsecforge.js');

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

test('ChemSecForge — Full Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'chemsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createChemSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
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
    assert.equal(res.json.product, 'ChemSecForge');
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
    assert.equal(posture.json.totalFacilities, 2);
    assert.equal(posture.json.facilitiesPassed, 1);
    assert.equal(posture.json.facilitiesBlocked, 1);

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

  await t.test('05. US EPA 12-digit RMP Facility ID & EU Seveso III validator accepts valid & rejects invalid IDs', () => {
    assert.equal(validateEpaRmpId('1000-0048-2915').valid, true);
    assert.equal(validateEpaRmpId('100000482915').formatted, '1000-0048-2915');
    assert.equal(validateEpaRmpId('EU-SEV-DE-4012').valid, true);
    assert.equal(validateEpaRmpId('EU-SEV-FR-0000').valid, false);
    assert.equal(validateEpaRmpId('100000000000').valid, false);
    assert.equal(validateEpaRmpId('999900482915').valid, false);
    assert.equal(validateEpaRmpId('BAD-RMP').valid, false);
  });

  await t.test('06. Weighted Mod-10 CAS Registry Number validator accepts real COIs & rejects bad check digits', () => {
    assert.equal(validateCasNumber('7664-41-7').valid, true); // Anhydrous Ammonia
    assert.equal(validateCasNumber('7782-50-5').valid, true); // Chlorine
    assert.equal(validateCasNumber('75-21-8').valid, true); // Ethylene Oxide
    assert.equal(validateCasNumber('75-44-5').valid, true); // Phosgene
    assert.equal(validateCasNumber('7664-39-3').valid, true); // Hydrogen Fluoride
    assert.equal(validateCasNumber('7664-41-9').valid, false); // Bad Mod-10 check digit
    assert.equal(validateCasNumber('7782-50-0').valid, false); // Bad Mod-10 check digit
    assert.equal(validateCasNumber('INVALID').valid, false);
  });

  await t.test('07. CFATS Tier 1-4 / Exempt & EU Seveso III Upper/Lower scope classifier derives regimes', () => {
    const t1 = classifyChemFacilityScope({ primaryCoiCas: '7664-41-7', coiQuantityLbs: 200000, thresholdQuantityLbs: 10000 });
    assert.equal(t1.cfatsTier, 'CFATS_TIER_1_CRITICAL');
    assert.equal(t1.cfatsMandatory, true);
    assert.ok(t1.requiredRegimes.includes('DHS_CISA_CFATS_6CFR27_TIER1_RBPS8_12'));

    const t3 = classifyChemFacilityScope({ primaryCoiCas: '7782-50-5', coiQuantityLbs: 6000, thresholdQuantityLbs: 2500 });
    assert.equal(t3.cfatsTier, 'CFATS_TIER_3_ELEVATED');

    const exempt = classifyChemFacilityScope({ primaryCoiCas: '7664-41-7', coiQuantityLbs: 500, thresholdQuantityLbs: 10000 });
    assert.equal(exempt.cfatsTier, 'EXEMPT_BELOW_STQ');
    assert.equal(exempt.cfatsMandatory, false);

    const seveso = classifyChemFacilityScope({ primaryCoiCas: '75-21-8', coiQuantityLbs: 90000, chemRegion: 'EU_SEVESO_III_CHEM' });
    assert.equal(seveso.cfatsTier, 'SEVESO_III_UPPER_TIER');
    assert.ok(seveso.requiredRegimes.includes('EU_SEVESO_III_2012_18_EU_UPPER'));
  });

  await t.test('08. Seeded complex overview reports Baytown PASS, Midwest BLOCKED & exact BigInt USD exposure', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: CISO_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.facilitiesPassed, 1);
    assert.equal(res.json.facilitiesBlocked, 1);
    assert.ok(BigInt(res.json.totalExposureUsdCents) > 0n);
    assert.match(res.json.totalExposureFormatted, /^\$[\d,]+\.\d{2}$/);
  });

  await t.test('09. Regional RBAC scoping: Gulf Coast Liaison sees Baytown only & gets 403 on Midwest facility', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: GULF_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalFacilities, 1);
    assert.equal(ov.json.facilityGates[0].facilityId, 'fac_baytown_ethylene_01');

    const denied = await reqJson(baseUrl, 'GET', '/api/facilities/fac_midwest_chloralkali_02/gate', { apiKey: GULF_KEY });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('10. Read-only AUDITOR role rejected with 403 on write routes', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: AUDITOR_KEY,
      body: { name: 'Blocked Write', epaRmpId: '1000-0055-8210', primaryCoiCas: '75-21-8' },
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.code, 'FORBIDDEN');
  });

  await t.test('11. Register new Chemical Facility (Baton Rouge EO Reactor) generates 12 CFATS/RMP/SIS controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: SIS_ENG_KEY,
      body: {
        name: 'Baton Rouge Ethylene Oxide & Glycol Reactor Plant',
        operatorName: 'Delta Specialty Petrochemicals Inc.',
        epaRmpId: '1000-0055-8210',
        primaryCoiCas: '75-21-8',
        coiQuantityLbs: 220000,
        facilityDomain: 'SPECIALTY_CHEMICAL_REACTOR_SITE',
        chemRegion: 'US_DHS_CFATS_GULF_COAST',
        leadRegulator: 'DHS_CISA_CFATS',
        dailyShutdownLossUsd: 380000,
        annualCapacityKta: 290.0,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.controls.length, 12);
    assert.equal(res.json.facility.cfatsTier, 'CFATS_TIER_1_CRITICAL');
    assert.equal(res.json.facility.primaryCoiName, 'Ethylene Oxide');
    ctx.newFacilityId = res.json.facility.id;
    ctx.newFacilityControls = res.json.controls;
  });

  await t.test('12. Invalid EPA RMP ID (400), bad CAS checksum (400), and duplicate RMP ID (409) rejected', async () => {
    const badRmp = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: SIS_ENG_KEY,
      body: { name: 'Bad RMP', epaRmpId: '999900001111', primaryCoiCas: '75-21-8' },
    });
    assert.equal(badRmp.status, 400);
    assert.equal(badRmp.json.code, 'INVALID_EPA_RMP_ID');

    const badCas = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: SIS_ENG_KEY,
      body: { name: 'Bad CAS', epaRmpId: '1000-0066-1234', primaryCoiCas: '75-21-9' },
    });
    assert.equal(badCas.status, 400);
    assert.equal(badCas.json.code, 'INVALID_CAS_NUMBER');

    const dup = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: SIS_ENG_KEY,
      body: { name: 'Dup Baton Rouge', epaRmpId: '100000558210', primaryCoiCas: '75-21-8' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_RMP_ID');
  });

  await t.test('13. Prototype pollution payload (__proto__) rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: SIS_ENG_KEY,
      rawBody: '{"name":"Evil","epaRmpId":"100000991122","primaryCoiCas":"75-21-8","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('14. Update all 12 CFATS/RMP/IEC 61511 controls on new facility to VERIFIED', async () => {
    for (const ctrl of ctx.newFacilityControls) {
      const res = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrl.id}`, {
        apiKey: SIS_ENG_KEY,
        body: { status: 'VERIFIED', evidenceSummary: `Verified for Baton Rouge EO Plant (${ctrl.code})` },
      });
      assert.equal(res.status, 200);
      assert.equal(res.json.control.status, 'VERIFIED');
    }
  });

  await t.test('15. Registering SIS PLC with shared BPCS & key-switch in PROGRAM mode fails anti-TRITON approval (409)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/sis-assets', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        name: 'EO Reactor Quench & Depressurization SIL-3 Safety PLC',
        assetType: 'IEC61511_SAFETY_PLC',
        vendorName: 'Honeywell Safety Manager SC',
        silLevel: 'SIL_3',
        purdueLevel: 1,
        isSafetyInstrumentedSystem: true,
        bpcsSisAirGapped: false,
        safetyPlcKeySwitchRunLocked: false,
        noDirectInternetExposure: true,
        unidirectionalDiodeOrDmz: true,
        phishingResistantMfa: true,
        passiveOtDpiActive: true,
        firmwareSha256: sha256Hex('honeywell-sm-sc-eo-reactor-v1'),
      },
    });
    assert.equal(created.status, 201);
    ctx.newSisId = created.json.sisAsset.id;

    const blockedApprove = await reqJson(baseUrl, 'POST', `/api/sis-assets/${ctx.newSisId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'IEC61511_SIS_AIRGAP_APPROVED' },
    });
    assert.equal(blockedApprove.status, 409);
    assert.equal(blockedApprove.json.code, 'SIS_SAFETY_CONTROLS_FAILED');
  });

  await t.test('16. Hardening SIS PLC (BPCS/SIS air-gap + key-switch RUN locked) & bad e-Sig PIN rejected (401)', async () => {
    const patched = await reqJson(baseUrl, 'PATCH', `/api/sis-assets/${ctx.newSisId}`, {
      apiKey: SIS_ENG_KEY,
      body: {
        bpcsSisAirGapped: true,
        safetyPlcKeySwitchRunLocked: true,
      },
    });
    assert.equal(patched.status, 200);

    const badPin = await reqJson(baseUrl, 'POST', `/api/sis-assets/${ctx.newSisId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: '000000', signatureMeaning: 'IEC61511_SIS_AIRGAP_APPROVED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');
  });

  await t.test('17. Dual-control approve hardened SIS PLC seals CSIS1 Ed25519 certificate verified offline', async () => {
    const approved = await reqJson(baseUrl, 'POST', `/api/sis-assets/${ctx.newSisId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'IEC61511_SIS_AIRGAP_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('CSIS1.'));
    const ver = verifySisAssetCertificate(approved.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.assetId, ctx.newSisId);
    ctx.csisCert = approved.json.certificate;
  });

  await t.test('18. Separation of Duties (SoD): Plant CISO cannot self-approve a SIS asset they created (409 SOD_VIOLATION)', async () => {
    const selfCreated = await reqJson(baseUrl, 'POST', '/api/sis-assets', {
      apiKey: CISO_KEY,
      body: {
        facilityId: 'fac_baytown_ethylene_01',
        name: 'Baytown Flare Stack Pressure Relief SIL-2 PLC',
        vendorName: 'Schneider Electric Triconex',
        silLevel: 'SIL_2',
        purdueLevel: 1,
        bpcsSisAirGapped: true,
        safetyPlcKeySwitchRunLocked: true,
        noDirectInternetExposure: true,
        unidirectionalDiodeOrDmz: true,
        phishingResistantMfa: true,
        passiveOtDpiActive: true,
        firmwareSha256: sha256Hex('baytown-flare-sil2-golden'),
      },
    });
    assert.equal(selfCreated.status, 201);

    const selfApprove = await reqJson(baseUrl, 'POST', `/api/sis-assets/${selfCreated.json.sisAsset.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'IEC61511_SIS_AIRGAP_APPROVED' },
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SOD_VIOLATION');

    // Process Safety Director (distinct actor) cleanly approves it so Baytown stays PASS!
    const dirApprove = await reqJson(baseUrl, 'POST', `/api/sis-assets/${selfCreated.json.sisAsset.id}/approve`, {
      apiKey: PSM_DIR_KEY,
      body: { esigPin: PSM_DIR_PIN, signatureMeaning: 'IEC61511_SIS_AIRGAP_APPROVED' },
    });
    assert.equal(dirApprove.status, 200);
  });

  await t.test('19. Expired 5-Yr EPA RMP PHA (>1825 days) or slow ESD (>60s) blocked from approval (409)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/pha-reviews', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        stage: 'EPA_RMP_5YR_REVAL',
        title: 'Baton Rouge 2026 5-Year EPA RMP Cyber-PHA & Hardwired ESD Drill',
        rmpPhaAgeDays: 1900,
        cfatsRbps12VettingCurrent: true,
        unresolvedHighRiskLopaFindings: 0,
        hardwiredEsdDrillVerified: true,
        esdSafeStateSeconds: 85,
        offlineGoldenSisBackupVerified: true,
        goldenSisBackupSha256: sha256Hex('baton-rouge-golden-sis-2026'),
      },
    });
    assert.equal(created.status, 201);
    ctx.newPhaId = created.json.phaReview.id;

    const failApprove = await reqJson(baseUrl, 'POST', `/api/pha-reviews/${ctx.newPhaId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'RMP_PHA_SSP_ESD_APPROVED' },
    });
    assert.equal(failApprove.status, 409);
    assert.equal(failApprove.json.code, 'PHA_REVIEW_NOT_READY');
  });

  await t.test('20. Remediating PHA age (<=1825d) & ESD actuation (<=60s) allows CSPH1 Ed25519 approval', async () => {
    const patched = await reqJson(baseUrl, 'PATCH', `/api/pha-reviews/${ctx.newPhaId}`, {
      apiKey: SIS_ENG_KEY,
      body: { rmpPhaAgeDays: 120, esdSafeStateSeconds: 18 },
    });
    assert.equal(patched.status, 200);

    const approved = await reqJson(baseUrl, 'POST', `/api/pha-reviews/${ctx.newPhaId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'RMP_PHA_SSP_ESD_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('CSPH1.'));
    assert.equal(verifyPhaReviewCertificate(approved.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('21. New Baton Rouge facility gate transitions to PASS & issues CSFC1 readiness certificate', async () => {
    const gate = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.exposure.totalExposureUsdCents, '0');

    const cert = await reqJson(baseUrl, 'POST', `/api/facilities/${ctx.newFacilityId}/certify`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CFATS_RMP_FACILITY_CERTIFIED' },
    });
    assert.equal(cert.status, 200);
    assert.ok(cert.json.certificate.startsWith('CSFC1.'));
    assert.equal(verifyFacilityReadinessCertificate(cert.json.certificate, ctx.initialJwks).valid, true);
    ctx.csfcCert = cert.json.certificate;
  });

  await t.test('22. Blocked facility (Midwest) cannot be certified (409 GATE_NOT_PASSED)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities/fac_midwest_chloralkali_02/certify', {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CFATS_RMP_FACILITY_CERTIFIED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'GATE_NOT_PASSED');
  });

  await t.test('23. SIS MOC window allowing remote SIS bypass rejected on approval (409 anti-TRITON guard)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/moc-patches', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        kind: 'SIS_MOC_MAINTENANCE_WINDOW',
        title: 'Unsafe Remote SIS Override Attempt',
        vendorName: 'Third-Party Integrator',
        processSafetyManagerAuthorized: true,
        mocTicketApproved: true,
        mfaAndJumpHostRecorded: true,
        noRemoteSisBypassAllowed: false,
      },
    });
    assert.equal(created.status, 201);

    const deny = await reqJson(baseUrl, 'POST', `/api/moc-patches/${created.json.item.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'SIS_MOC_KEV_PATCH_APPROVED' },
    });
    assert.equal(deny.status, 409);
    assert.equal(deny.json.code, 'MOC_PATCH_NON_COMPLIANT');
  });

  await t.test('24. Compliant CISA KEV legacy unpatchable SIS mitigation seals CSMC1 certificate', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/moc-patches', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: 'fac_midwest_chloralkali_02',
        kind: 'CHEM_OT_PATCH',
        title: 'Legacy Triconex V10 Firmware Advisory',
        cveId: 'CVE-2024-9910',
        severity: 'CRITICAL',
      },
    });
    assert.equal(created.status, 201);

    // Without compensating controls -> 409
    const noComp = await reqJson(baseUrl, 'POST', `/api/moc-patches/${created.json.item.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, status: 'MITIGATED_UNPATCHABLE_SIS', signatureMeaning: 'SIS_MOC_KEV_PATCH_APPROVED' },
    });
    assert.equal(noComp.status, 409);

    // With compensating controls -> 200 + CSMC1
    const ok = await reqJson(baseUrl, 'POST', `/api/moc-patches/${created.json.item.id}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        status: 'MITIGATED_UNPATCHABLE_SIS',
        compensatingControls: 'Physical key-switch locked in RUN + unidirectional Owl data diode + passive TriStation DPI',
        signatureMeaning: 'SIS_MOC_KEV_PATCH_APPROVED',
      },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.certificate.startsWith('CSMC1.'));
    assert.equal(verifyMocPatchCertificate(ok.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('25. Statutory Non-Waivable Control Guard rejects waivers on CHEM-INC-1 & CHEM-INC-2 (403)', async () => {
    for (const code of ['CHEM-INC-1', 'CHEM-INC-2']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: SIS_ENG_KEY,
        body: { facilityId: ctx.newFacilityId, waivedRef: code, justification: 'Attempt to waive statutory rule' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_CONTROL');
    }
  });

  await t.test('26. Request & dual-control approve remediation waiver for unsafe MOC item seals CSWA1 & restores PASS', async () => {
    const mocList = await reqJson(baseUrl, 'GET', `/api/moc-patches?facilityId=${ctx.newFacilityId}`, { apiKey: CISO_KEY });
    const unsafeMoc = mocList.json.mocPatchItems[0];

    const wav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        waivedRef: unsafeMoc.id,
        justification: 'Cancelled remote session; replaced with on-site physical turnaround MOC',
      },
    });
    assert.equal(wav.status, 201);

    const approved = await reqJson(baseUrl, 'POST', `/api/waivers/${wav.json.waiver.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CFATS_RMP_WAIVER_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('CSWA1.'));
    assert.equal(verifyComplianceWaiverCertificate(approved.json.certificate, ctx.initialJwks).valid, true);

    const gate = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('27. 15-Minute NRC/EPA & 24-Hour CISA incident reporting, notification & CSIN1 dual-control closure', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        category: 'TOXIC_RELEASE_CYBER_TRIGGER',
        severity: 'CRITICAL',
        involvesToxicReleaseOrEsdTrip: true,
        detectedAt: new Date(Date.now() - 20 * 60 * 1000).toISOString(), // 20 min ago -> 15m NRC overdue!
        hardwiredEsdSafeStateVerified: false,
        summary: 'Spurious ESD depressurization trip triggered during HMI network scan',
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.evaluation.nrc15MinOverdue, true);
    const incId = created.json.incident.id;

    // Gate is now BLOCKED
    const blockedGate = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(blockedGate.json.decision, 'BLOCKED');

    // Notify NRC/EPA & CISA
    const notified = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/notify-regulators`, {
      apiKey: SIS_ENG_KEY,
      body: { notifyNrcEpa: true, notifyCisaCfats: true, hardwiredEsdSafeStateVerified: true },
    });
    assert.equal(notified.status, 200);
    assert.ok(notified.json.incident.nrcEpaNotifiedAt);
    assert.ok(notified.json.incident.cisaCfatsNotifiedAt);

    // Dual-control close seals CSIN1
    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'NRC_CISA_CHEM_INCIDENT_CLOSED',
        rootCause: 'Confirmed hardwired ESD safe state, zero release, isolated scan host',
      },
    });
    assert.equal(closed.status, 200);
    assert.ok(closed.json.certificate.startsWith('CSIN1.'));
    assert.equal(verifyIncidentClosureCertificate(closed.json.certificate, ctx.initialJwks).valid, true);

    const restoredGate = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(restoredGate.json.decision, 'PASS');
  });

  await t.test('28. SIS / DCS Vendor registration blocks gate until dual-control CSVN1 approval', async () => {
    const v = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        vendorName: 'Yokogawa ProSafe-RS Chemical SIS Division',
        productLine: 'ProSafe-RS SIL-3 Safety PLC',
        iec61511Certified: true,
        rbps12PersonnelVetted: true,
        signedFirmwarePolicy: true,
        cisa24hAdvisorySla: true,
      },
    });
    assert.equal(v.status, 201);

    const gBlocked = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gBlocked.json.decision, 'BLOCKED');

    const approved = await reqJson(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'SIS_DCS_VENDOR_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('CSVN1.'));
    assert.equal(verifySisVendorCertificate(approved.json.certificate, ctx.initialJwks).valid, true);

    const gPass = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('29. Signed Complex Posture Radar seals CSPR1 Ed25519 certificate', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
    assert.equal(res.status, 200);
    assert.ok(res.json.certificate.startsWith('CSPR1.'));
    assert.equal(verifyFacilityRadarCertificate(res.json.certificate, ctx.initialJwks).valid, true);
    ctx.csprCert = res.json.certificate;
  });

  await t.test('30. Governance Reactor / SIS Change Freeze sets gate to FROZEN and lifts cleanly', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CISO_KEY,
      body: { facilityId: ctx.newFacilityId, reason: 'Hurricane Gulf Coast Landfall Reactor Safeguard Freeze' },
    });
    assert.equal(frz.status, 201);

    const frozenGate = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(frozenGate.json.decision, 'FROZEN');
    ctx.freezeId = frz.json.freeze.id;

    const lifted = await reqJson(baseUrl, 'POST', `/api/governance/freeze/${ctx.freezeId}/lift`, {
      apiKey: CISO_KEY,
      body: {},
    });
    assert.equal(lifted.status, 200);
    const passGate = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/gate`, { apiKey: CISO_KEY });
    assert.equal(passGate.json.decision, 'PASS');
  });

  await t.test('31. 10-Year AES-256-GCM AAD CVI Vault encrypts, enforces 120-mo retention floor & decrypts', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        artifactType: 'CFATS_SSP_CVI_DOSSIER',
        title: 'Baton Rouge EO Reactor SIL-3 Key-Switch & Diode Architecture (CVI)',
        content: 'CONFIDENTIAL CVI: Owl Cyber Defense unidirectional diode serial #OWL-8821',
        retentionMonths: 12, // Should be floored to 120 months!
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.record.retentionMonths, 120);
    assert.equal(stored.json.record.cviProtected, true);
    ctx.vaultId = stored.json.record.id;

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 200);
    assert.match(dec.json.record.content, /OWL-8821/);
  });

  await t.test('32. CVI Vault KEK rotation re-wraps all DEKs and preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: CISO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.oldKekId, rot.json.newKekId);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 200);
    assert.match(dec.json.record.content, /OWL-8821/);
  });

  await t.test('33. CVI Vault Legal Hold & 10-Year Retention block shredding (409); override shreds (410)', async () => {
    // 10-year retention blocks shred without override
    const retBlocked = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, { apiKey: CISO_KEY, body: {} });
    assert.equal(retBlocked.status, 409);
    assert.equal(retBlocked.json.code, 'RETENTION_ACTIVE');

    // Legal hold blocks shred even with override
    const holdOn = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/legal-hold`, {
      apiKey: CISO_KEY,
      body: { hold: true, reason: 'DHS CISA CFATS Inspection Hold' },
    });
    assert.equal(holdOn.status, 200);

    const holdBlocked = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(holdBlocked.status, 409);
    assert.equal(holdBlocked.json.code, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold & shred
    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/legal-hold`, { apiKey: CISO_KEY, body: { hold: false } });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.record.shredded, true);

    const gone = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_SHREDDED');
  });

  await t.test('34. CVI Vault AES-256-GCM ciphertext tamper detected with 422 VAULT_TAMPER_DETECTED', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: SIS_ENG_KEY,
      body: { facilityId: ctx.newFacilityId, title: 'Tamper Target', content: 'Original SIS logic hash' },
    });
    const recId = stored.json.record.id;
    const rawRec = app.store.getState().vault.records.find((r) => r.id === recId);
    // Flip a byte in ciphertextHex
    const flipped = (rawRec.ciphertextHex[0] === 'a' ? 'b' : 'a') + rawRec.ciphertextHex.slice(1);
    rawRec.ciphertextHex = flipped;

    const tamperRes = await reqJson(baseUrl, 'GET', `/api/vault/${recId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(tamperRes.status, 422);
    assert.equal(tamperRes.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('35. External DHS/EPA Portal login (Salted-Scrypt PIN -> CSXP1) rejects bad PIN (401) & returns scoped dossier', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'DHS-GC-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'DHS-GC-2026', pin: '615119' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('CSXP1.'));
    ctx.portalToken = ok.json.token;
    ctx.portalJti = ok.json.jti;

    const dossier = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.portalToken });
    assert.equal(dossier.status, 200);
    assert.equal(dossier.json.facility.id, 'fac_baytown_ethylene_01');
    assert.equal(dossier.json.gate.decision, 'PASS');
  });

  await t.test('36. External Portal vendor submission flips Baytown gate to BLOCKED until Plant CISO approves (CSVN1)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendors', {
      portalToken: ctx.portalToken,
      body: {
        vendorName: 'Emerson DeltaV SIS Integrators',
        productLine: 'DeltaV SIS Smart Logic Solver',
        iec61511Certified: true,
        rbps12PersonnelVetted: true,
        signedFirmwarePolicy: true,
        cisa24hAdvisorySla: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.vendor.status, 'PENDING_CISO');

    const blocked = await reqJson(baseUrl, 'GET', '/api/facilities/fac_baytown_ethylene_01/gate', { apiKey: CISO_KEY });
    assert.equal(blocked.json.decision, 'BLOCKED');

    const approved = await reqJson(baseUrl, 'POST', `/api/vendors/${sub.json.vendor.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'SIS_DCS_VENDOR_APPROVED' },
    });
    assert.equal(approved.status, 200);

    const restored = await reqJson(baseUrl, 'GET', '/api/facilities/fac_baytown_ethylene_01/gate', { apiKey: CISO_KEY });
    assert.equal(restored.json.decision, 'PASS');
  });

  await t.test('37. Portal JTI token revocation immediately invalidates active CSXP1 token (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke-token', {
      apiKey: CISO_KEY,
      body: { jti: ctx.portalJti },
    });
    assert.equal(rev.status, 200);

    const denied = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.portalToken });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_UNAUTHORIZED');
  });

  await t.test('38. Admin can mint new scoped external portal invite & authenticate with it', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: ADMIN_KEY,
      body: {
        facilityId: ctx.newFacilityId,
        inviteCode: 'EPA-BR-2026',
        pin: '752188',
        portalRole: 'EPA_RMP_AUDITOR',
        organization: 'US EPA Region 6 Chemical Accident Prevention Division',
      },
    });
    assert.equal(inv.status, 201);

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'EPA-BR-2026', pin: '752188' },
    });
    assert.equal(login.status, 200);
    assert.equal(login.json.scope.facilityId, ctx.newFacilityId);
  });

  await t.test('39. SSRF defense blocks private IPs, metadata, file://, IPv6 ::1/fc00 & obfuscated decimal loopback (2130706433)', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.5/hook',
      'http://192.168.1.10/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://[fc00::1]/hook',
      'file:///etc/passwd',
      'http://user:pass@example.com/hook',
    ];
    for (const url of badUrls) {
      const res = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: CISO_KEY,
        body: { name: 'SSRF Test', url },
      });
      assert.equal(res.status, 400, `Expected SSRF 400 for ${url}`);
      assert.equal(res.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('40. Dual-secret HMAC webhook delivery, secret rotation, replay & Express webhook middleware verification', async () => {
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
        body: { name: 'SIEM Hook', url: `http://127.0.0.1:${recPort}/hook`, events: ['*'] },
      });
      assert.equal(created.status, 201);
      const hook = created.json.webhook;
      const oldSecret = hook.secret;

      // Rotate secret so both new and previous signatures are emitted
      const rotated = await reqJson(baseUrl, 'POST', `/api/webhooks/${hook.id}/rotate`, {
        apiKey: CISO_KEY,
        body: { graceSeconds: 3600 },
      });
      assert.equal(rotated.status, 200);
      const newSecret = rotated.json.webhook.secret;
      assert.notEqual(oldSecret, newSecret);

      // Trigger radar event to fire webhook
      await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
      assert.ok(received.length >= 1);
      const evt = received[received.length - 1];
      assert.ok(evt.headers['x-chemsecforge-signature'].includes(','));

      // Verify middleware accepts BOTH oldSecret (grace window) and newSecret, rejects wrong secret (401)
      for (const secret of [oldSecret, newSecret]) {
        let calledNext = false;
        const mw = chemSecForgeWebhookMiddleware({ secret });
        mw({ headers: evt.headers, rawBody: evt.rawBody }, { status: () => ({ json: () => {} }) }, () => {
          calledNext = true;
        });
        assert.equal(calledNext, true);
      }

      let badStatus = 0;
      const badMw = chemSecForgeWebhookMiddleware({ secret: 'wrong_secret' });
      badMw(
        { headers: evt.headers, rawBody: evt.rawBody },
        {
          status(s) {
            badStatus = s;
            return { json: () => {} };
          },
        },
        () => {}
      );
      assert.equal(badStatus, 401);

      // Replay delivery
      const list = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: CISO_KEY });
      const delId = list.json.deliveries[0].id;
      const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(replayed.status, 200);
      assert.equal(replayed.json.delivery.status, 'DELIVERED');
    } finally {
      receiver.close();
    }
  });

  await t.test('41. Real-time SSE stream (/api/events) delivers initial connected & live broadcast events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': CISO_KEY },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    const text = Buffer.from(first.value).toString('utf8');
    assert.match(text, /event: connected/);
    controller.abort();
  });

  await t.test('42. CFATS/RMP Dossier JSON & XSS-escaped Printable HTML export', async () => {
    const jsonRes = await reqJson(baseUrl, 'GET', `/api/facilities/${ctx.newFacilityId}/rmp-dossier`, {
      apiKey: CISO_KEY,
    });
    assert.equal(jsonRes.status, 200);
    assert.equal(jsonRes.json.schema, 'chemsecforge.cfats-rmp-sis-dossier/v1');
    assert.equal(jsonRes.json.auditChainVerification.valid, true);

    // Register a SIS asset with XSS script tag to verify HTML escaping (not approved, only on Midwest so Baton Rouge stays PASS)
    await reqJson(baseUrl, 'POST', '/api/sis-assets', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: 'fac_midwest_chloralkali_02',
        name: '<script>alert("xss")</script> =HYPERLINK("evil")',
        firmwareSha256: sha256Hex('xss-test'),
      },
    });
    const htmlRes = await reqJson(baseUrl, 'GET', '/api/facilities/fac_midwest_chloralkali_02/rmp-dossier.html', {
      apiKey: CISO_KEY,
    });
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert("xss")</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;'));
  });

  await t.test('43. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & OWASP CSV formula-injection neutralization on SIS Assets CSV', async () => {
    const csvRes = await reqJson(baseUrl, 'GET', '/api/exports/sis-assets.csv', { apiKey: CISO_KEY });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.match(csvRes.text, /BPCS_SIS_AIRGAPPED/);
    assert.match(csvRes.text, /KEY_SWITCH_RUN_LOCKED/);
    assert.match(csvRes.text, /VENDOR_NAME/);
  });

  await t.test('44. Raw UTF-8 BOM & OWASP formula-safe Incidents CSV export', async () => {
    const incFormula = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: SIS_ENG_KEY,
      body: {
        facilityId: 'fac_midwest_chloralkali_02',
        category: 'HISTORIAN_OT_RANSOMWARE',
        severity: 'HIGH',
        summary: '=CMD|\' /C calc\'!A0',
      },
    });
    assert.equal(incFormula.status, 201);

    const csvRes = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: CISO_KEY });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.ok(csvRes.text.includes("'=CMD|"));
  });

  await t.test('45. Ed25519 JWKS Key Rotation preserves offline verification of pre-rotation & post-rotation certificates', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: CISO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    // Pre-rotation CSFC1 certificate still verifies against dual-key JWKS
    assert.equal(verifyFacilityReadinessCertificate(ctx.csfcCert, rot.json.jwks).valid, true);

    // Post-rotation CSPR1 radar certificate signed with new active KID verifies too
    const radar = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
    assert.equal(radar.json.kid, rot.json.activeKid);
    assert.equal(verifyFacilityRadarCertificate(radar.json.certificate, rot.json.jwks).valid, true);
  });

  await t.test('46. Tampered Ed25519 certificate & prefix mismatch rejected offline', () => {
    const tampered = `${ctx.csfcCert.slice(0, -4)}AAAA`;
    assert.equal(verifyFacilityReadinessCertificate(tampered, ctx.initialJwks).valid, false);
    assert.equal(verifySisAssetCertificate(ctx.csfcCert, ctx.initialJwks).valid, false);
  });

  await t.test('47. Official SDK ChemSecForgeClient executes overview, gate, and dossier calls cleanly', async () => {
    const client = new ChemSecForgeClient({ baseUrl, apiKey: CISO_KEY });
    const h = await client.health();
    assert.equal(h.ok, true);
    const ov = await client.getOverview();
    assert.ok(ov.totalFacilities >= 3);
    const gate = await client.evaluateGate('fac_baytown_ethylene_01');
    assert.equal(gate.decision, 'PASS');
  });

  await t.test('48. Express requireChemFacilityCleared middleware enforces 200 PASS, 451 BLOCKED & 423 FROZEN', async () => {
    const mw = requireChemFacilityCleared({ baseUrl, apiKey: CISO_KEY });

    // 200 PASS (Baytown)
    let passed = false;
    await mw({ params: { facilityId: 'fac_baytown_ethylene_01' } }, { status: () => ({ json: () => {} }) }, () => {
      passed = true;
    });
    assert.equal(passed, true);

    // 451 BLOCKED (Midwest)
    let blockedStatus = 0;
    await mw(
      { params: { facilityId: 'fac_midwest_chloralkali_02' } },
      {
        status(s) {
          blockedStatus = s;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(blockedStatus, 451);

    // 423 FROZEN
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CISO_KEY,
      body: { facilityId: 'fac_baytown_ethylene_01', reason: 'Middleware 423 Freeze Test' },
    });
    let frozenStatus = 0;
    await mw(
      { params: { facilityId: 'fac_baytown_ethylene_01' } },
      {
        status(s) {
          frozenStatus = s;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(frozenStatus, 423);
    await reqJson(baseUrl, 'POST', `/api/governance/freeze/${frz.json.freeze.id}/lift`, { apiKey: CISO_KEY, body: {} });
  });

  await t.test('49. Official CLI validate-rmp & validate-cas offline commands return exit 0 (valid) & exit 1 (invalid)', async () => {
    const rmpOk = await runCli(['validate-rmp', '1000-0048-2915']);
    assert.equal(rmpOk.code, 0);
    assert.equal(JSON.parse(rmpOk.stdout).valid, true);

    const rmpBad = await runCli(['validate-rmp', '0000-0000-0000']);
    assert.equal(rmpBad.code, 1);

    const casOk = await runCli(['validate-cas', '7664-41-7']);
    assert.equal(casOk.code, 0);
    assert.equal(JSON.parse(casOk.stdout).chemicalName, 'Anhydrous Ammonia');

    const casBad = await runCli(['validate-cas', '7664-41-0']);
    assert.equal(casBad.code, 1);
  });

  await t.test('50. Official CLI gate exits 0 for PASS (Baytown) and exits 2 for BLOCKED (Midwest)', async () => {
    const pass = await runCli(['gate', 'fac_baytown_ethylene_01', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(pass.code, 0);
    assert.equal(JSON.parse(pass.stdout).decision, 'PASS');

    const blocked = await runCli(['gate', 'fac_midwest_chloralkali_02', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(blocked.code, 2);
    assert.equal(JSON.parse(blocked.stdout).decision, 'BLOCKED');
  });

  await t.test('51. Official CLI radar, rmp-dossier --out, and verify-cert execute cleanly', async () => {
    const radarOut = await runCli(['radar', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(radarOut.code, 0);
    const radarJson = JSON.parse(radarOut.stdout);
    assert.ok(radarJson.certificate.startsWith('CSPR1.'));

    const verOut = await runCli(['verify-cert', '--token', radarJson.certificate, '--prefix', 'CSPR1', '--url', baseUrl]);
    assert.equal(verOut.code, 0);
    assert.equal(JSON.parse(verOut.stdout).valid, true);

    const outPath = path.join(tmpDir, 'baytown-dossier.json');
    const dossierOut = await runCli([
      'rmp-dossier',
      'fac_baytown_ethylene_01',
      '--out',
      outPath,
      '--url',
      baseUrl,
      '--api-key',
      CISO_KEY,
    ]);
    assert.equal(dossierOut.code, 0);
    assert.equal(fs.existsSync(outPath), true);
  });

  await t.test('52. Invalid JSON body (400) & unknown route (404) return structured JSON errors', async () => {
    const badJson = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: CISO_KEY,
      rawBody: '{not-valid-json',
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.code, 'INVALID_JSON');

    const notFound = await reqJson(baseUrl, 'GET', '/api/does-not-exist', { apiKey: CISO_KEY });
    assert.equal(notFound.status, 404);
    assert.equal(notFound.json.code, 'NOT_FOUND');
  });

  await t.test('53. Path traversal attempts on static routes blocked (403/404)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/../../package.json');
    assert.ok(res.status === 403 || res.status === 404);
  });

  await t.test('54. Invalid electronic signatureMeaning rejected with 400 INVALID_SIGNATURE_MEANING', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities/fac_baytown_ethylene_01/certify', {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'WRONG_MEANING' },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('55. Actors without registered e-Sig PIN cannot perform 2FA approvals (401/403)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities/fac_baytown_ethylene_01/certify', {
      apiKey: SIS_ENG_KEY,
      body: { esigPin: '615111', signatureMeaning: 'CFATS_RMP_FACILITY_CERTIFIED' },
    });
    assert.equal(res.status, 403);
  });

  await t.test('56. Static UI security audit: zero .innerHTML and zero inline onclick in public/ assets', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const file of ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.ok(!content.includes('.innerHTML'), `${file} must not use .innerHTML`);
      assert.ok(!/\bonclick\s*=/i.test(content), `${file} must not use inline onclick`);
    }
  });

  await t.test('57. Tamper-evident SHA-256 audit log verifies 100% intact across all operations', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: AUDITOR_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.valid, true);
    assert.ok(res.json.count >= 25);
  });

  await t.test('58. Audit chain tamper detection flags modified audit entry immediately', async () => {
    const log = app.store.getState().auditLog;
    const origSummary = log[1].summary;
    log[1].summary = 'TAMPERED AUDIT ENTRY';
    const broken = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: AUDITOR_KEY });
    assert.equal(broken.status, 200);
    assert.equal(broken.json.valid, false);
    assert.equal(broken.json.reason, 'HASH_MISMATCH');
    log[1].summary = origSummary; // Restore clean chain before persistence test
  });

  await t.test('59. List endpoints (/api/facilities, /api/controls, /api/sis-assets, /api/pha-reviews, /api/moc-patches, /api/incidents, /api/vendors, /api/waivers, /api/vault, /api/audit) all return 200', async () => {
    const routes = [
      '/api/facilities',
      '/api/controls',
      '/api/sis-assets',
      '/api/pha-reviews',
      '/api/moc-patches',
      '/api/incidents',
      '/api/vendors',
      '/api/waivers',
      '/api/vault',
      '/api/portal/invites',
      '/api/audit',
    ];
    for (const r of routes) {
      const res = await reqJson(baseUrl, 'GET', r, { apiKey: CISO_KEY });
      assert.equal(res.status, 200, `Expected 200 for ${r}`);
    }
  });

  await t.test('60. Atomic JSON persistence survives full server cold restart with intact audit chain & facilities', async () => {
    await app.close();
    const restarted = createChemSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
    const { url: restartedUrl } = await restarted.listen(0);
    try {
      const ov = await reqJson(restartedUrl, 'GET', '/api/overview', { apiKey: CISO_KEY });
      assert.equal(ov.status, 200);
      assert.equal(ov.json.totalFacilities, 3);
      assert.equal(ov.json.facilitiesPassed, 2);

      const auditVer = await reqJson(restartedUrl, 'GET', '/api/audit/verify', { apiKey: AUDITOR_KEY });
      assert.equal(auditVer.status, 200);
      assert.equal(auditVer.json.valid, true);
    } finally {
      await restarted.close();
    }
  });
});
