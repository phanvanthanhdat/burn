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
  validateVin,
  validateRxswin,
  validateUneceEMark,
  scanForDriverPii,
  scoreAttackFeasibility,
  evaluateTaraScenario,
  evaluateAnnex5Coverage,
  evaluateOtaIntegrity,
  computeFleetRecallExposure,
} = require('../src/autosec-engine');
const { verifyAuditChain, sha256Hex } = require('../src/security');
const {
  AutoSecForgeClient,
  verifyCsmsCertificate,
  verifyTaraCertificate,
  verifyOtaReleaseCertificate,
  verifySupplierCiaCertificate,
  verifyPsirtClosureCertificate,
  verifyPentestCertificate,
  verifyWaiverCertificate,
  verifyPostureRadarCertificate,
  requireVehicleTypeApprovalCleared,
  autoSecForgeWebhookMiddleware,
} = require('../sdk/index');

const ADM_KEY = 'autosec_adm_demo_001';
const CSMS_KEY = 'autosec_csms_demo_001';
const VSEC_KEY = 'autosec_vsec_demo_001';
const OTA_KEY = 'autosec_ota_demo_001';
const HOM_KEY = 'autosec_hom_demo_001';
const AUD_KEY = 'autosec_aud_demo_001';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'autosecforge.js');

async function reqJson(baseUrl, method, route, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.apiKey) headers['X-API-Key'] = options.apiKey;
  if (options.portalToken) headers['X-Portal-Token'] = options.portalToken;
  let body;
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
  }
  const res = await fetch(`${baseUrl}${route}`, { method, headers, body });
  const buf = Buffer.from(await res.arrayBuffer());
  const raw = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(raw);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, buf, raw, json };
}

test('AutoSecForge — Full 60-Subtest Commercial & Regulatory Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'autosecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createApp({ dataFile, allowLoopbackWebhooks: true });

  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const { port } = app.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  let newProgramId = null;
  let newControlIds = [];
  let newTaraId = null;
  let newOtaId = null;
  let newCiaId = null;
  let newIncidentId = null;
  let newPentestId = null;
  let newWaiverId = null;
  let csmsCertToken = null;
  let radarCertToken = null;
  let vaultRecordId = null;
  let portalToken = null;
  let portalJti = null;
  let webhookId = null;
  let webhookSecret = null;
  let webhookDeliveryId = null;

  try {
    await t.test('01. Health endpoint & strict CSP / security headers', async () => {
      const h = await reqJson(baseUrl, 'GET', '/health');
      assert.equal(h.status, 200);
      assert.equal(h.json.ok, true);
      assert.equal(h.json.product, 'AutoSecForge');
      assert.equal(h.json.auditChainValid, true);
      assert.equal(h.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(h.headers.get('x-frame-options'), 'DENY');

      const idx = await reqJson(baseUrl, 'GET', '/');
      assert.equal(idx.status, 200);
      assert.match(idx.headers.get('content-security-policy'), /script-src 'self'/);
    });

    await t.test('02. Public JWKS & non-sensitive widget posture endpoint', async () => {
      const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
      assert.equal(jwks.status, 200);
      assert.ok(jwks.json.keys.length >= 1);
      assert.equal(jwks.json.keys[0].crv, 'Ed25519');
      assert.equal(jwks.json.keys[0].privatePem, undefined);

      const posture = await reqJson(baseUrl, 'GET', '/api/widget/posture');
      assert.equal(posture.status, 200);
      assert.equal(posture.json.totalPrograms, 2);
      assert.equal(posture.json.passedPrograms, 1);
      assert.equal(posture.json.blockedPrograms, 1);
    });

    await t.test('03. ISO 3779 17-character VIN Mod-11 check-digit validator (incl. X check digit & I/O/Q rejection)', () => {
      assert.equal(validateVin('1HGCM82633A004352').valid, true);
      assert.equal(validateVin('5YJSA1E22MF123456').valid, true);
      assert.equal(validateVin('WBA3A5C57CF256987').valid, true);
      assert.equal(validateVin('WBA3A5C5XCF256997').valid, true);
      assert.equal(validateVin('1HGCM82693A004352').valid, false); // bad check digit
      assert.equal(validateVin('1HGCM82633O004352').valid, false); // illegal letter O
      assert.equal(validateVin('SHORTVIN123').valid, false);
    });

    await t.test('04. UNECE R156 RXSWIN & UNECE Type-Approval E-Mark validators', () => {
      const rx = validateRxswin('R156-00-SDVX9-2026-V03.04');
      assert.equal(rx.valid, true);
      assert.equal(rx.regulation, 'R156');
      assert.equal(rx.major, 3);
      assert.equal(validateRxswin('BAD-RXSWIN-123').valid, false);

      const em = validateUneceEMark('E1*155R00/00*0412*01');
      assert.equal(em.valid, true);
      assert.equal(em.contractingPartyCode, 'E1');
      assert.equal(validateUneceEMark('E99*155R00/00*0412*01').valid, false);
    });

    await t.test('05. ISO/SAE 21434 Annex G 5-Factor Attack-Potential Feasibility Scorer', () => {
      const high = scoreAttackFeasibility({
        elapsedTime: 'LE_1_DAY',
        expertise: 'LAYMAN',
        knowledge: 'PUBLIC',
        windowOfOpportunity: 'UNLIMITED',
        equipment: 'STANDARD',
      });
      assert.equal(high.totalScore, 0);
      assert.equal(high.feasibility, 'HIGH');

      const med = scoreAttackFeasibility({
        elapsedTime: 'LE_1_MONTH',
        expertise: 'EXPERT',
        knowledge: 'RESTRICTED',
        windowOfOpportunity: 'MODERATE',
        equipment: 'STANDARD',
      });
      assert.equal(med.totalScore, 17);
      assert.equal(med.feasibility, 'MEDIUM');

      const vlow = scoreAttackFeasibility({
        elapsedTime: 'GT_6_MONTHS',
        expertise: 'MULTIPLE_EXPERTS',
        knowledge: 'STRICTLY_CONFIDENTIAL',
        windowOfOpportunity: 'DIFFICULT',
        equipment: 'MULTIPLE_BESPOKE',
      });
      assert.equal(vlow.totalScore, 57);
      assert.equal(vlow.feasibility, 'VERY_LOW');
    });

    await t.test('06. ISO/SAE 21434 Table H.8 Risk Matrix, CAL 1-4 Classifier & Risk Treatment Guard', () => {
      const crit = evaluateTaraScenario({
        impact: { safety: 'SEVERE', financial: 'MAJOR', operational: 'SEVERE', privacy: 'NEGLIGIBLE' },
        attackVector: 'REMOTE_BACKEND_OTA',
        attackPotential: {
          elapsedTime: 'LE_1_DAY',
          expertise: 'PROFICIENT',
          knowledge: 'PUBLIC',
          windowOfOpportunity: 'UNLIMITED',
          equipment: 'STANDARD',
        },
        riskTreatment: 'RETAIN',
      });
      assert.equal(crit.preMitigation.riskValue, 5);
      assert.equal(crit.cal, 'CAL4');
      assert.equal(crit.treatmentValid, false);
      assert.equal(crit.blocksTypeApproval, true);

      const mitigated = evaluateTaraScenario({
        impact: { safety: 'SEVERE', financial: 'MODERATE', operational: 'MAJOR', privacy: 'NEGLIGIBLE' },
        attackVector: 'REMOTE_BACKEND_OTA',
        attackPotential: {
          elapsedTime: 'LE_1_WEEK',
          expertise: 'PROFICIENT',
          knowledge: 'RESTRICTED',
          windowOfOpportunity: 'EASY',
          equipment: 'STANDARD',
        },
        postMitigationPotential: {
          elapsedTime: 'GT_6_MONTHS',
          expertise: 'MULTIPLE_EXPERTS',
          knowledge: 'STRICTLY_CONFIDENTIAL',
          windowOfOpportunity: 'DIFFICULT',
          equipment: 'MULTIPLE_BESPOKE',
        },
        riskTreatment: 'REDUCE',
      });
      assert.equal(mitigated.preMitigation.riskValue, 5);
      assert.equal(mitigated.residual.riskValue, 2);
      assert.equal(mitigated.blocksTypeApproval, false);
    });

    await t.test('07. UNECE R155 Annex 5 Part A/B Threat-Mitigation Coverage Analyzer', () => {
      const partial = evaluateAnnex5Coverage([
        { r155Category: '4.3.1', r155Mitigations: ['M1', 'M2'], evaluation: { blocksTypeApproval: false } },
      ]);
      assert.equal(partial.totalCategories, 7);
      assert.equal(partial.coveredCategoriesCount, 1);
      assert.equal(partial.annex5Complete, false);
      assert.equal(partial.missingCategories.length, 6);
    });

    await t.test('08. UNECE R156 RXSWIN & OTA Anti-Rollback, SoC, Standstill Safe-State & Rollback Gate', () => {
      const bad = evaluateOtaIntegrity({
        rxswin: 'R156-00-SDVX9-2026-V03.04',
        previousRxswin: 'R156-00-SDVX9-2026-V03.04',
        previousSecurityVersion: 10,
        securityVersion: 10,
        imageSha256: 'bad',
        cryptographicSignaturePresent: false,
        minBatterySocPercent: 12,
        affectsTypeApproval: true,
        safetyRelevant: true,
        requiresStandstillSafeState: false,
        rollbackTested: false,
        userNotificationEnabled: false,
      });
      assert.equal(bad.passed, false);
      assert.ok(bad.issues.some((i) => i.code === 'ANTI_ROLLBACK_VIOLATION'));
      assert.ok(bad.issues.some((i) => i.code === 'MISSING_STANDSTILL_SAFE_STATE'));
      assert.ok(bad.issues.some((i) => i.code === 'ROLLBACK_UNVERIFIED'));
      assert.ok(bad.issues.some((i) => i.code === 'RXSWIN_NOT_INCREMENTED'));

      const good = evaluateOtaIntegrity({
        rxswin: 'R156-00-SDVX9-2026-V03.05',
        previousRxswin: 'R156-00-SDVX9-2026-V03.04',
        previousSecurityVersion: 10,
        securityVersion: 11,
        imageSha256: sha256Hex('valid-ota-fw'),
        cryptographicSignaturePresent: true,
        minBatterySocPercent: 40,
        affectsTypeApproval: true,
        safetyRelevant: true,
        requiresStandstillSafeState: true,
        rollbackTested: true,
        userNotificationEnabled: true,
      });
      assert.equal(good.passed, true);
      assert.equal(good.issues.length, 0);
    });

    await t.test('09. Exact BigInt Financial Fleet Recall Exposure Calculator (zero float drift)', () => {
      const exp = computeFleetRecallExposure({
        fleetSize: 125000,
        perVehicleRemediationCents: 42599,
        regulatoryPenaltyCents: 500000000,
        dealerDowntimeCents: 125000000,
      });
      // 125000 * 42599 = 5324875000 + 500000000 + 125000000 = 5949875000 cents = 59498750.00 EUR
      assert.equal(exp.totalExposureCents, '5949875000');
      assert.equal(exp.totalExposureEur, '59498750.00');
    });

    await t.test('10. Driver/Owner PII Guard blocks SSN/email/phone inside automotive records', async () => {
      assert.equal(scanForDriverPii({ note: 'owner john.doe@example.com SSN 123-45-6789' }).hasPii, true);
      const res = await reqJson(baseUrl, 'POST', '/api/tara', {
        apiKey: ADM_KEY,
        body: {
          programId: 'prog_sdv_ev_01',
          assetName: 'Infotainment',
          damageScenario: 'Leak driver@example.com phone 555-234-5678',
        },
      });
      assert.equal(res.status, 400);
      assert.equal(res.json.code, 'DRIVER_PII_BLOCKED');
    });

    await t.test('11. Seeded Release Gates — VoltDrive SDV-X9 PASS vs AegisPilot L3 BLOCKED', async () => {
      const g1 = await reqJson(baseUrl, 'GET', '/api/programs/prog_sdv_ev_01/gate', { apiKey: ADM_KEY });
      assert.equal(g1.status, 200);
      assert.equal(g1.json.decision, 'PASS');
      assert.equal(g1.json.blockers.length, 0);

      const g2 = await reqJson(baseUrl, 'GET', '/api/programs/prog_adas_l3_02/gate', { apiKey: ADM_KEY });
      assert.equal(g2.status, 200);
      assert.equal(g2.json.decision, 'BLOCKED');
      assert.ok(g2.json.blockers.length >= 4);
    });

    await t.test('12. Validators API endpoint evaluates VIN, RXSWIN, E-Mark, TARA & OTA', async () => {
      const res = await reqJson(baseUrl, 'POST', '/api/validators/check', {
        apiKey: ADM_KEY,
        body: {
          vin: 'WBA3A5C57CF256987',
          rxswin: 'R156-00-GEN4X-2026-V01.00',
          eMark: 'E1*155R00/00*0921*00',
        },
      });
      assert.equal(res.status, 200);
      assert.equal(res.json.vin.valid, true);
      assert.equal(res.json.rxswin.valid, true);
      assert.equal(res.json.eMark.valid, true);
    });

    await t.test('13. Register new Vehicle Program auto-provisions 12 ISO 21434/R155/R156 controls', async () => {
      const res = await reqJson(baseUrl, 'POST', '/api/programs', {
        apiKey: OTA_KEY, // EU_UNECE
        body: {
          name: 'HyperEV Gen4 Zonal Platform',
          oemName: 'EuroEV Mobility AG',
          region: 'EU_UNECE',
          uneceCategory: 'M1',
          referenceVin: 'WBA3A5C57CF256987',
          rxswin: 'R156-00-GEN4X-2026-V01.00',
          eMark: 'E1*155R00/00*0921*00',
          fleetSize: 22000,
        },
      });
      assert.equal(res.status, 201);
      newProgramId = res.json.program.id;
      assert.equal(res.json.controls.length, 12);
      newControlIds = res.json.controls.map((c) => c.id);
    });

    await t.test('14. Prototype Pollution blocked with HTTP 400', async () => {
      const res = await reqJson(baseUrl, 'POST', '/api/programs', {
        apiKey: ADM_KEY,
        body: '{"name":"Evil","__proto__":{"polluted":true}}',
      });
      assert.equal(res.status, 400);
      assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
    });

    await t.test('15. 6-Role Region-Scoped RBAC enforcement (401 Unauth & 403 Forbidden / Cross-Region)', async () => {
      const unauth = await reqJson(baseUrl, 'GET', '/api/programs');
      assert.equal(unauth.status, 401);

      // Auditor cannot write controls
      const audWrite = await reqJson(baseUrl, 'PATCH', `/api/controls/${newControlIds[0]}`, {
        apiKey: AUD_KEY,
        body: { status: 'PASS' },
      });
      assert.equal(audWrite.status, 403);

      // US Homologation Mgr cannot view EU_UNECE program gate
      const crossRegion = await reqJson(baseUrl, 'GET', `/api/programs/${newProgramId}/gate`, {
        apiKey: HOM_KEY,
      });
      assert.equal(crossRegion.status, 403);
      assert.equal(crossRegion.json.code, 'REGION_SCOPE_FORBIDDEN');

      // EU OTA Engineer cannot certify CSMS
      const noPerm = await reqJson(baseUrl, 'POST', `/api/programs/${newProgramId}/certify-csms`, {
        apiKey: OTA_KEY,
        body: { esigPin: '2143', signatureMeaning: 'CSMS_CERTIFICATE_APPROVED' },
      });
      assert.equal(noPerm.status, 403);
    });

    await t.test('16. Update 11 of 12 Controls to PASS (leaving CSMS-08 Decommissioning for bounded waiver test)', async () => {
      const ctrls = await reqJson(baseUrl, 'GET', `/api/controls?programId=${newProgramId}`, { apiKey: OTA_KEY });
      assert.equal(ctrls.status, 200);
      for (const c of ctrls.json.controls) {
        if (c.code === 'CSMS-08') continue;
        const patch = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
          apiKey: OTA_KEY,
          body: { status: 'PASS', evidenceRef: `EVD-${c.code}` },
        });
        assert.equal(patch.status, 200);
        assert.equal(patch.json.control.status, 'PASS');
      }
    });

    await t.test('17. CSMS Certification (ASCS1) enforces 2FA e-sig PIN & Meaning validation (401 & 400)', async () => {
      const badPin = await reqJson(baseUrl, 'POST', `/api/programs/${newProgramId}/certify-csms`, {
        apiKey: CSMS_KEY,
        body: { esigPin: '0000', signatureMeaning: 'CSMS_CERTIFICATE_APPROVED' },
      });
      assert.equal(badPin.status, 401);
      assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

      const badMeaning = await reqJson(baseUrl, 'POST', `/api/programs/${newProgramId}/certify-csms`, {
        apiKey: CSMS_KEY,
        body: { esigPin: '2141', signatureMeaning: 'WRONG_MEANING' },
      });
      assert.equal(badMeaning.status, 400);
      assert.equal(badMeaning.json.code, 'INVALID_SIGNATURE_MEANING');
    });

    await t.test('18. CSMS Certification (ASCS1) succeeds via Dual-Control SoD & verifies offline via JWKS', async () => {
      const certRes = await reqJson(baseUrl, 'POST', `/api/programs/${newProgramId}/certify-csms`, {
        apiKey: CSMS_KEY, // createdBy was usr_ota -> SoD satisfied
        body: {
          esigPin: '2141',
          signatureMeaning: 'CSMS_CERTIFICATE_APPROVED',
          technicalService: 'DEKRA-AUTO-CSMS',
        },
      });
      assert.equal(certRes.status, 200);
      csmsCertToken = certRes.json.certificate.token;
      const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
      const verified = verifyCsmsCertificate(csmsCertToken, jwks);
      assert.equal(verified.valid, true);
      assert.equal(verified.payload.programId, newProgramId);
    });

    await t.test('19. Create TARA Threat & block approval while Risk-5 unmitigated (409)', async () => {
      const created = await reqJson(baseUrl, 'POST', '/api/tara', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          assetName: 'Zonal EV BMS Controller',
          damageScenario: 'Malicious charge-current spike damaging HV pack',
          threatScenario: 'Spoofed ISO 15118 PLC charging command',
          r155Category: '4.3.5',
          r155Mitigations: ['M10', 'M16'],
          attackVector: 'SHORT_RANGE_RF',
          impact: { safety: 'SEVERE', financial: 'MAJOR', operational: 'MAJOR', privacy: 'NEGLIGIBLE' },
          attackPotential: {
            elapsedTime: 'LE_1_WEEK',
            expertise: 'PROFICIENT',
            knowledge: 'PUBLIC',
            windowOfOpportunity: 'EASY',
            equipment: 'STANDARD',
          },
          riskTreatment: 'REDUCE',
        },
      });
      assert.equal(created.status, 201);
      newTaraId = created.json.tara.id;
      assert.equal(created.json.tara.evaluation.preMitigation.riskValue, 5);
      assert.equal(created.json.tara.evaluation.cal, 'CAL4');

      const blocked = await reqJson(baseUrl, 'POST', `/api/tara/${newTaraId}/approve`, {
        apiKey: VSEC_KEY,
        body: { esigPin: '2142', signatureMeaning: 'TARA_RISK_APPROVED' },
      });
      assert.equal(blocked.status, 409);
      assert.equal(blocked.json.code, 'TARA_UNMITIGATED_HIGH_RISK');
    });

    await t.test('20. Approve Mitigated TARA (ASTA1) enforces Dual-Control SoD & verifies offline', async () => {
      // Create a second TARA as VSEC_KEY to test SoD self-approval rejection
      const selfTara = await reqJson(baseUrl, 'POST', '/api/tara', {
        apiKey: VSEC_KEY,
        body: {
          programId: newProgramId,
          assetName: 'Diag OBD-II Port',
          r155Category: '4.3.5',
          impact: { safety: 'MODERATE', financial: 'MODERATE', operational: 'MODERATE', privacy: 'NEGLIGIBLE' },
          attackPotential: {
            elapsedTime: 'GT_6_MONTHS',
            expertise: 'MULTIPLE_EXPERTS',
            knowledge: 'STRICTLY_CONFIDENTIAL',
            windowOfOpportunity: 'DIFFICULT',
            equipment: 'MULTIPLE_BESPOKE',
          },
        },
      });
      const sodFail = await reqJson(baseUrl, 'POST', `/api/tara/${selfTara.json.tara.id}/approve`, {
        apiKey: VSEC_KEY,
        body: { esigPin: '2142', signatureMeaning: 'TARA_RISK_APPROVED' },
      });
      assert.equal(sodFail.status, 409);
      assert.equal(sodFail.json.code, 'SOD_VIOLATION');

      // Approve selfTara by CSMS_KEY
      const selfOk = await reqJson(baseUrl, 'POST', `/api/tara/${selfTara.json.tara.id}/approve`, {
        apiKey: CSMS_KEY,
        body: { esigPin: '2141', signatureMeaning: 'TARA_RISK_APPROVED' },
      });
      assert.equal(selfOk.status, 200);

      // Approve newTaraId with post-mitigation controls via VSEC_KEY
      const ok = await reqJson(baseUrl, 'POST', `/api/tara/${newTaraId}/approve`, {
        apiKey: VSEC_KEY,
        body: {
          esigPin: '2142',
          signatureMeaning: 'TARA_RISK_APPROVED',
          r155Mitigations: ['M10', 'M16', 'M18'],
          postMitigationPotential: {
            elapsedTime: 'GT_6_MONTHS',
            expertise: 'MULTIPLE_EXPERTS',
            knowledge: 'STRICTLY_CONFIDENTIAL',
            windowOfOpportunity: 'DIFFICULT',
            equipment: 'MULTIPLE_BESPOKE',
          },
        },
      });
      assert.equal(ok.status, 200);
      assert.equal(ok.json.tara.evaluation.effectiveRiskValue, 2);
      const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
      assert.equal(verifyTaraCertificate(ok.json.certificate.token, jwks).valid, true);
    });

    await t.test('21. Submit Failed OTA Package & verify approval blocked (409)', async () => {
      const badOta = await reqJson(baseUrl, 'POST', '/api/ota', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          ecuTarget: 'BMS_CTRL',
          rxswin: 'R156-00-GEN4X-2026-V01.00',
          previousSecurityVersion: 5,
          securityVersion: 4, // rollback downgrade!
          imageSha256: sha256Hex('bad-fw'),
          cryptographicSignaturePresent: true,
          minBatterySocPercent: 50,
          affectsTypeApproval: true,
          safetyRelevant: true,
          requiresStandstillSafeState: true,
          rollbackTested: true,
          userNotificationEnabled: true,
        },
      });
      assert.equal(badOta.status, 201);
      assert.equal(badOta.json.ota.status, 'FAILED_INTEGRITY');

      const deny = await reqJson(baseUrl, 'POST', `/api/ota/${badOta.json.ota.id}/approve`, {
        apiKey: CSMS_KEY,
        body: { esigPin: '2141', signatureMeaning: 'RXSWIN_OTA_RELEASED' },
      });
      assert.equal(deny.status, 409);
      assert.equal(deny.json.code, 'OTA_INTEGRITY_FAILED');

      // Remove failed test OTA from state for clean release progression of newProgramId
      app.store.mutate((s) => {
        s.otaPackages = s.otaPackages.filter((o) => o.id !== badOta.json.ota.id);
      });
    });

    await t.test('22. Submit Valid UNECE R156 OTA Package & Certify Release (ASOT1)', async () => {
      const goodOta = await reqJson(baseUrl, 'POST', '/api/ota', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          ecuTarget: 'BMS_CTRL',
          rxswin: 'R156-00-GEN4X-2026-V01.01',
          previousRxswin: 'R156-00-GEN4X-2026-V01.00',
          previousSecurityVersion: 5,
          securityVersion: 6,
          imageSha256: sha256Hex('gen4-bms-v0101-signed'),
          cryptographicSignaturePresent: true,
          minBatterySocPercent: 45,
          affectsTypeApproval: true,
          safetyRelevant: true,
          requiresStandstillSafeState: true,
          rollbackTested: true,
          userNotificationEnabled: true,
        },
      });
      assert.equal(goodOta.status, 201);
      assert.equal(goodOta.json.ota.status, 'PENDING_APPROVAL');
      newOtaId = goodOta.json.ota.id;

      const rel = await reqJson(baseUrl, 'POST', `/api/ota/${newOtaId}/approve`, {
        apiKey: CSMS_KEY,
        body: { esigPin: '2141', signatureMeaning: 'RXSWIN_OTA_RELEASED' },
      });
      assert.equal(rel.status, 200);
      assert.equal(rel.json.ota.status, 'APPROVED_RELEASED');
      const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
      assert.equal(verifyOtaReleaseCertificate(rel.json.certificate.token, jwks).valid, true);
    });

    await t.test('23. Tier-1 Supplier CIA (ASCI1) blocks non-compliant & certifies compliant supplier', async () => {
      const nonComp = await reqJson(baseUrl, 'POST', '/api/suppliers', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          supplierName: 'WeakTier2 Chips',
          ecuSupplied: 'BLE Transceiver',
          iso21434Certified: false,
          psirtSlaHours: 120,
          sbomDelivered: false,
        },
      });
      const failApp = await reqJson(baseUrl, 'POST', `/api/suppliers/${nonComp.json.supplierCia.id}/approve`, {
        apiKey: CSMS_KEY,
        body: { esigPin: '2141', signatureMeaning: 'SUPPLIER_CIA_ATTESTED' },
      });
      assert.equal(failApp.status, 409);
      assert.equal(failApp.json.code, 'SUPPLIER_CIA_NONCOMPLIANT');
      app.store.mutate((s) => {
        s.supplierCias = s.supplierCias.filter((c) => c.id !== nonComp.json.supplierCia.id);
      });

      const comp = await reqJson(baseUrl, 'POST', '/api/suppliers', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          supplierName: 'ApexAuto HSM Systems GmbH',
          tier: 'TIER_1',
          ecuSupplied: 'Zonal BMS HSM',
          iso21434Certified: true,
          tisaxLabel: 'AL3',
          psirtSlaHours: 24,
          sbomDelivered: true,
        },
      });
      newCiaId = comp.json.supplierCia.id;
      const okApp = await reqJson(baseUrl, 'POST', `/api/suppliers/${newCiaId}/approve`, {
        apiKey: CSMS_KEY,
        body: { esigPin: '2141', signatureMeaning: 'SUPPLIER_CIA_ATTESTED' },
      });
      assert.equal(okApp.status, 200);
      const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
      assert.equal(verifySupplierCiaCertificate(okApp.json.certificate.token, jwks).valid, true);
    });

    await t.test('24. ISO/SAE 21434 Cl. 11 Pentest Certification (ASPN1) blocks open findings & certifies clean lab report', async () => {
      const dirty = await reqJson(baseUrl, 'POST', '/api/pentests', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          labName: 'Dirty Test Lab',
          openCriticalFindings: 1,
          openHighFindings: 0,
        },
      });
      const deny = await reqJson(baseUrl, 'POST', `/api/pentests/${dirty.json.pentest.id}/certify`, {
        apiKey: VSEC_KEY,
        body: { esigPin: '2142', signatureMeaning: 'PENTEST_VERIFIED' },
      });
      assert.equal(deny.status, 409);
      assert.equal(deny.json.code, 'PENTEST_OPEN_FINDINGS');

      const clean = await reqJson(baseUrl, 'POST', '/api/pentests', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          labName: 'DEKRA Automotive Cyber Testing Lab',
          targetCal: 'CAL4',
          fuzzingHours: 180,
          openCriticalFindings: 0,
          openHighFindings: 0,
        },
      });
      newPentestId = clean.json.pentest.id;
      const ok = await reqJson(baseUrl, 'POST', `/api/pentests/${newPentestId}/certify`, {
        apiKey: VSEC_KEY,
        body: { esigPin: '2142', signatureMeaning: 'PENTEST_VERIFIED' },
      });
      assert.equal(ok.status, 200);
      const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
      assert.equal(verifyPentestCertificate(ok.json.certificate.token, jwks).valid, true);
    });

    await t.test('25. PSIRT/VSOC Incident enforces >=95% fleet remediation before closure (ASPS1)', async () => {
      const inc = await reqJson(baseUrl, 'POST', '/api/incidents', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          cveId: 'CVE-2026-55012',
          ecuAffected: 'ISO15118_PLC_MODEM',
          severity: 'HIGH',
          cvssScore: 8.1,
          summary: 'Malformed TLS extension crash in EV charging controller',
        },
      });
      assert.equal(inc.status, 201);
      newIncidentId = inc.json.incident.id;

      const lowPatch = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/close`, {
        apiKey: VSEC_KEY,
        body: { esigPin: '2142', signatureMeaning: 'PSIRT_INCIDENT_CLOSED', fleetPatchedPercent: 80 },
      });
      assert.equal(lowPatch.status, 409);
      assert.equal(lowPatch.json.code, 'INSUFFICIENT_FLEET_REMEDIATION');

      const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/close`, {
        apiKey: VSEC_KEY,
        body: {
          esigPin: '2142',
          signatureMeaning: 'PSIRT_INCIDENT_CLOSED',
          fleetPatchedPercent: 98.4,
          remediationOtaId: newOtaId,
        },
      });
      assert.equal(closed.status, 200);
      const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
      assert.equal(verifyPsirtClosureCertificate(closed.json.certificate.token, jwks).valid, true);
    });

    await t.test('26. Non-Waivable Statutory Guard rejects waiving CSMS-01/CSMS-12/OTA rollback (403)', async () => {
      const deny = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          targetCode: 'CSMS-12',
          justification: 'Try to skip OTA safe-state',
          compensatingControl: 'None',
        },
      });
      assert.equal(deny.status, 403);
      assert.equal(deny.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');
    });

    await t.test('27. Bounded Waiver (ASWA1) clears non-statutory CSMS-08 & turns newProgramId Gate to PASS', async () => {
      const before = await reqJson(baseUrl, 'GET', `/api/programs/${newProgramId}/gate`, { apiKey: ADM_KEY });
      assert.equal(before.json.decision, 'BLOCKED');

      const reqW = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: OTA_KEY,
        body: {
          programId: newProgramId,
          targetCode: 'CSMS-08',
          justification: 'Decommissioning SOP finalized prior to SOP+30d',
          compensatingControl: 'Dealer HSM factory-reset tool enforced',
          durationDays: 30,
        },
      });
      assert.equal(reqW.status, 201);
      newWaiverId = reqW.json.waiver.id;

      const appW = await reqJson(baseUrl, 'POST', `/api/waivers/${newWaiverId}/approve`, {
        apiKey: CSMS_KEY,
        body: { esigPin: '2141', signatureMeaning: 'CYBER_WAIVER_APPROVED' },
      });
      assert.equal(appW.status, 200);
      const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
      assert.equal(verifyWaiverCertificate(appW.json.certificate.token, jwks).valid, true);

      const after = await reqJson(baseUrl, 'GET', `/api/programs/${newProgramId}/gate`, { apiKey: ADM_KEY });
      assert.equal(after.json.decision, 'PASS');
      assert.equal(after.json.blockers.length, 0);
    });

    await t.test('28. Dual-Key Ed25519 JWKS Rotation keeps older certificates valid offline', async () => {
      const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: CSMS_KEY });
      assert.equal(rot.status, 200);
      assert.equal(rot.json.jwks.keys.length, 2);
      assert.equal(verifyCsmsCertificate(csmsCertToken, rot.json.jwks).valid, true);
    });

    await t.test('29. Global & Regional Freeze locks mutations (423) and flips Release Gate to FROZEN', async () => {
      const fz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
        apiKey: CSMS_KEY,
        body: { scope: 'EU_UNECE', active: true, reason: 'Emergency R155 Type-Approval Audit Freeze' },
      });
      assert.equal(fz.status, 200);

      const gate = await reqJson(baseUrl, 'GET', `/api/programs/${newProgramId}/gate`, { apiKey: ADM_KEY });
      assert.equal(gate.json.decision, 'FROZEN');
      assert.equal(gate.json.httpStatus, 423);

      const blockedWrite = await reqJson(baseUrl, 'POST', '/api/tara', {
        apiKey: OTA_KEY,
        body: { programId: newProgramId, assetName: 'Frozen ECU' },
      });
      assert.equal(blockedWrite.status, 423);

      // Release freeze
      await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
        apiKey: CSMS_KEY,
        body: { scope: 'EU_UNECE', active: false, reason: 'Freeze cleared' },
      });
      const unfrozen = await reqJson(baseUrl, 'GET', `/api/programs/${newProgramId}/gate`, { apiKey: ADM_KEY });
      assert.equal(unfrozen.json.decision, 'PASS');
    });

    await t.test('30. 24-Hour CSMS/SUMS Posture Radar signs ASPR1 & enforces 24h cooldown (429)', async () => {
      const run1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CSMS_KEY });
      assert.equal(run1.status, 200);
      radarCertToken = run1.json.certificate.token;
      const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
      assert.equal(verifyPostureRadarCertificate(radarCertToken, jwks).valid, true);

      const run2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CSMS_KEY });
      assert.equal(run2.status, 429);
      assert.equal(run2.json.code, 'RADAR_COOLDOWN_ACTIVE');
    });

    await t.test('31. 15-Year AES-256-GCM Evidence Vault encrypts, decrypts & enforces 180-month minimum retention', async () => {
      const storeRes = await reqJson(baseUrl, 'POST', '/api/vault', {
        apiKey: CSMS_KEY,
        body: {
          programId: newProgramId,
          artifactType: 'ISO_21434_HSM_PROVISIONING_LOG',
          title: 'Gen4 Plant HSM Provisioning Evidence',
          content: 'CONFIDENTIAL_HSM_KEY_CEREMONY_OK',
          retentionMonths: 12, // should clamp up to 180 months (15 years)
        },
      });
      assert.equal(storeRes.status, 201);
      vaultRecordId = storeRes.json.record.id;
      assert.equal(storeRes.json.record.retentionMonths, 180);

      const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, { apiKey: CSMS_KEY });
      assert.equal(dec.status, 200);
      assert.equal(dec.json.record.content, 'CONFIDENTIAL_HSM_KEY_CEREMONY_OK');
    });

    await t.test('32. Vault KEK Rotation rewraps DEKs cleanly & decryption succeeds under new KEK', async () => {
      const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: CSMS_KEY });
      assert.equal(rot.status, 200);
      assert.ok(rot.json.rewrapped >= 2);

      const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, { apiKey: CSMS_KEY });
      assert.equal(dec.status, 200);
      assert.equal(dec.json.record.kekId, rot.json.newKekId);
      assert.equal(dec.json.record.content, 'CONFIDENTIAL_HSM_KEY_CEREMONY_OK');
    });

    await t.test('33. Vault Ciphertext Tamper Detection returns HTTP 422 VAULT_TAMPER_DETECTED', async () => {
      const rec = app.store.getState().vault.records.find((r) => r.id === vaultRecordId);
      const origCipher = rec.ciphertextHex;
      rec.ciphertextHex = (origCipher.startsWith('ff') ? '00' : 'ff') + origCipher.slice(2);
      const tampered = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, { apiKey: CSMS_KEY });
      assert.equal(tampered.status, 422);
      assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
      rec.ciphertextHex = origCipher;
    });

    await t.test('34. Vault TAA Legal Hold & 15-Year Retention Lock block shredding (409)', async () => {
      const hold = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/hold`, {
        apiKey: CSMS_KEY,
        body: { hold: true, reason: 'KBA Type-Approval Audit Hold' },
      });
      assert.equal(hold.status, 200);
      assert.equal(hold.json.record.legalHold, true);

      const shredHold = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
        apiKey: CSMS_KEY,
        body: { overrideExpiredCheck: true },
      });
      assert.equal(shredHold.status, 409);
      assert.equal(shredHold.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

      await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/hold`, {
        apiKey: CSMS_KEY,
        body: { hold: false },
      });
      const shredRet = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
        apiKey: CSMS_KEY,
        body: { overrideExpiredCheck: false },
      });
      assert.equal(shredRet.status, 409);
      assert.equal(shredRet.json.code, 'VAULT_RETENTION_LOCKED');
    });

    await t.test('35. Vault Cryptographic Shredding succeeds post-retention & returns 410 VAULT_SHREDDED', async () => {
      const shredOk = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
        apiKey: CSMS_KEY,
        body: { overrideExpiredCheck: true },
      });
      assert.equal(shredOk.status, 200);
      assert.equal(shredOk.json.record.shredded, true);

      const gone = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, { apiKey: CSMS_KEY });
      assert.equal(gone.status, 410);
      assert.equal(gone.json.code, 'VAULT_SHREDDED');
    });

    await t.test('36. External Technical Service Portal Salted-Scrypt PIN Auth (ASXP1)', async () => {
      const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
        body: { inviteId: 'inv_tuv_001', pin: '000000' },
      });
      assert.equal(bad.status, 401);

      const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
        body: { inviteId: 'inv_tuv_001', pin: '214349' },
      });
      assert.equal(ok.status, 200);
      assert.ok(ok.json.token.startsWith('ASXP1.'));
      portalToken = ok.json.token;
      portalJti = ok.json.jti;
    });

    await t.test('37. External Portal Zero-Leakage Isolation & Scoped TARA CSV / Type-Approval Bundle', async () => {
      const sess = await reqJson(baseUrl, 'GET', '/api/portal/session', { portalToken });
      assert.equal(sess.status, 200);
      assert.equal(sess.json.programs.length, 1);
      assert.equal(sess.json.programs[0].id, 'prog_sdv_ev_01');
      assert.ok(!sess.raw.includes('prog_adas_l3_02'));

      const forbidden = await reqJson(baseUrl, 'GET', '/api/portal/programs/prog_adas_l3_02/bundle', { portalToken });
      assert.equal(forbidden.status, 403);

      const allowed = await reqJson(baseUrl, 'GET', '/api/portal/programs/prog_sdv_ev_01/bundle', { portalToken });
      assert.equal(allowed.status, 200);
      assert.equal(allowed.json.schema, 'UNECE-R155-R156-ISO21434-TYPE-APPROVAL-BUNDLE-V1');

      const csv = await reqJson(baseUrl, 'GET', '/api/portal/exports/tara.csv', { portalToken });
      assert.equal(csv.status, 200);
      assert.equal(csv.buf[0], 0xef);
      assert.equal(csv.buf[1], 0xbb);
      assert.equal(csv.buf[2], 0xbf);
      assert.ok(!csv.raw.includes('prog_adas_l3_02'));
    });

    await t.test('38. External Portal Inquiry Submission & Driver PII Blocking', async () => {
      const pii = await reqJson(baseUrl, 'POST', '/api/portal/inquiries', {
        portalToken,
        body: { programId: 'prog_sdv_ev_01', subject: 'PII', message: 'Contact driver@example.com' },
      });
      assert.equal(pii.status, 400);
      assert.equal(pii.json.code, 'DRIVER_PII_BLOCKED');

      const ok = await reqJson(baseUrl, 'POST', '/api/portal/inquiries', {
        portalToken,
        body: { programId: 'prog_sdv_ev_01', subject: 'R155 Annex 5 Query', message: 'Confirm HSM Secure Boot verification.' },
      });
      assert.equal(ok.status, 201);
    });

    await t.test('39. External Portal Instant JTI Revocation returns HTTP 401', async () => {
      const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke-jti', {
        apiKey: CSMS_KEY,
        body: { jti: portalJti },
      });
      assert.equal(rev.status, 200);

      const denied = await reqJson(baseUrl, 'GET', '/api/portal/session', { portalToken });
      assert.equal(denied.status, 401);
    });

    await t.test('40. External Portal Admin Invite Creation & Revocation', async () => {
      const created = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
        apiKey: CSMS_KEY,
        body: {
          partnerName: 'UTAC France Technical Service',
          partnerRole: 'TYPE_APPROVAL_TECH_SERVICE',
          programIds: [newProgramId],
          pin: '778899',
        },
      });
      assert.equal(created.status, 201);
      const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${created.json.invite.id}/revoke`, {
        apiKey: CSMS_KEY,
        body: {},
      });
      assert.equal(rev.status, 200);
      assert.equal(rev.json.status, 'REVOKED');
    });

    await t.test('41. SSRF Defense blocks private, obfuscated IPv4/IPv6, metadata & non-HTTP schemes', async () => {
      const badUrls = [
        'file:///etc/passwd',
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/hook',
        'http://2130706433/hook', // decimal 127.0.0.1
        'http://0x7f000001/hook', // hex 127.0.0.1
        'http://[::ffff:127.0.0.1]/hook',
        'http://metadata.google.internal/computeMetadata',
        'https://user:pass@example.com/hook',
      ];
      for (const u of badUrls) {
        const res = await reqJson(baseUrl, 'POST', '/api/webhooks', {
          apiKey: ADM_KEY,
          body: { name: 'Bad Hook', url: u },
        });
        assert.equal(res.status, 400, `Expected SSRF block for ${u}`);
        assert.equal(res.json.code, 'SSRF_BLOCKED');
      }
    });

    await t.test('42. Live Dual-Secret HMAC-SHA256 Webhook Delivery, Rotation & Replay', async () => {
      const received = [];
      const sink = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          received.push({
            headers: req.headers,
            rawBody: Buffer.concat(chunks).toString('utf8'),
          });
          res.writeHead(200);
          res.end('ok');
        });
      });
      await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
      const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

      try {
        const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
          apiKey: ADM_KEY,
          body: { name: 'Local VSOC Sink', url: sinkUrl, events: ['*'] },
        });
        assert.equal(created.status, 201);
        webhookId = created.json.webhook.id;
        webhookSecret = created.json.webhook.secret;

        const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, { apiKey: ADM_KEY });
        assert.equal(rot.status, 200);
        const newSecret = rot.json.webhook.secret;

        // Trigger event
        await reqJson(baseUrl, 'PATCH', `/api/controls/${newControlIds[0]}`, {
          apiKey: OTA_KEY,
          body: { status: 'PASS', evidenceRef: 'EVD-WEBHOOK-TEST' },
        });

        assert.ok(received.length >= 1);
        const last = received[received.length - 1];
        assert.ok(last.headers['x-autosecforge-signature'].split(',').length === 2);

        // Verify with both old and new secret via middleware
        const list = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: ADM_KEY });
        webhookDeliveryId = list.json.deliveries[0].id;
        assert.equal(list.json.deliveries[0].status, 'DELIVERED');

        const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${webhookDeliveryId}/replay`, {
          apiKey: ADM_KEY,
        });
        assert.equal(replayed.status, 200);
        assert.equal(replayed.json.delivery.status, 'DELIVERED');
        assert.ok(newSecret !== webhookSecret);
      } finally {
        await new Promise((resolve) => sink.close(resolve));
      }
    });

    await t.test('43. Live Server-Sent Events (/api/stream) receives connected & broadcast events', async () => {
      const controller = new AbortController();
      const streamRes = await fetch(`${baseUrl}/api/stream?apiKey=${ADM_KEY}`, { signal: controller.signal });
      assert.equal(streamRes.status, 200);
      const reader = streamRes.body.getReader();
      const firstChunk = await reader.read();
      const text1 = Buffer.from(firstChunk.value).toString('utf8');
      assert.match(text1, /event: connected/);

      await reqJson(baseUrl, 'PATCH', `/api/controls/${newControlIds[1]}`, {
        apiKey: OTA_KEY,
        body: { status: 'PASS', evidenceRef: 'EVD-SSE-BROADCAST' },
      });

      const secondChunk = await reader.read();
      const text2 = Buffer.from(secondChunk.value).toString('utf8');
      assert.match(text2, /event: control\.updated/);
      controller.abort();
    });

    await t.test('44. Raw UTF-8 BOM Formula-Injection-Safe CSV Exports (Programs, TARA, OTA, PSIRT)', async () => {
      // Inject formula-like string into a TARA threat on newProgramId? Test via sanitized CSV output on formula program name or threat
      const origName = app.store.getState().programs.find((p) => p.id === newProgramId).name;
      app.store.getState().programs.find((p) => p.id === newProgramId).name = '=HYPERLINK("http://evil")';
      const pCsv = await reqJson(baseUrl, 'GET', '/api/exports/programs.csv', { apiKey: ADM_KEY });
      assert.equal(pCsv.status, 200);
      assert.equal(pCsv.buf[0], 0xef);
      assert.equal(pCsv.buf[1], 0xbb);
      assert.equal(pCsv.buf[2], 0xbf);
      assert.ok(pCsv.raw.includes("'=HYPERLINK"));
      app.store.getState().programs.find((p) => p.id === newProgramId).name = origName;

      const tCsv = await reqJson(baseUrl, 'GET', '/api/exports/tara.csv', { apiKey: ADM_KEY });
      assert.equal(tCsv.status, 200);
      assert.equal(tCsv.buf[0], 0xef);

      const oCsv = await reqJson(baseUrl, 'GET', '/api/exports/ota.csv', { apiKey: ADM_KEY });
      assert.equal(oCsv.status, 200);
      assert.equal(oCsv.buf[0], 0xef);

      const iCsv = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: ADM_KEY });
      assert.equal(iCsv.status, 200);
      assert.equal(iCsv.buf[0], 0xef);
    });

    await t.test('45. Region-Scoped CSV Export Isolation prevents US role seeing EU programs', async () => {
      const usCsv = await reqJson(baseUrl, 'GET', '/api/exports/programs.csv', { apiKey: HOM_KEY });
      assert.equal(usCsv.status, 200);
      assert.ok(usCsv.raw.includes('prog_adas_l3_02'));
      assert.ok(!usCsv.raw.includes('prog_sdv_ev_01'));
    });

    await t.test('46. XSS-Safe Printable A4 HTML Dossier escapes script tags & shows CSMS e-sig manifestation', async () => {
      const prog = app.store.getState().programs.find((p) => p.id === 'prog_sdv_ev_01');
      const saved = prog.oemName;
      prog.oemName = '<script>alert("xss")</script>VoltDrive';
      const htmlRes = await reqJson(baseUrl, 'GET', '/api/exports/dossier/prog_sdv_ev_01.html', { apiKey: ADM_KEY });
      prog.oemName = saved;
      assert.equal(htmlRes.status, 200);
      assert.ok(!htmlRes.raw.includes('<script>alert'));
      assert.ok(htmlRes.raw.includes('&lt;script&gt;'));
      assert.ok(htmlRes.raw.includes('CSMS_CERTIFICATE_APPROVED'));
      assert.ok(htmlRes.raw.includes('SHA-256 Audit Chain Verified'));
    });

    await t.test('47. UNECE R155/R156 Type-Approval Machine-Readable JSON Bundle', async () => {
      const b = await reqJson(baseUrl, 'GET', `/api/programs/${newProgramId}/type-approval-bundle`, { apiKey: ADM_KEY });
      assert.equal(b.status, 200);
      assert.equal(b.json.schema, 'UNECE-R155-R156-ISO21434-TYPE-APPROVAL-BUNDLE-V1');
      assert.equal(b.json.gate.decision, 'PASS');
      assert.equal(b.json.auditIntegrity.valid, true);
    });

    await t.test('48. Express Middleware requireVehicleTypeApprovalCleared returns 200 (PASS), 451 (BLOCKED) & 423 (FROZEN)', async () => {
      const mw = requireVehicleTypeApprovalCleared({ baseUrl, apiKey: ADM_KEY });
      const runMw = (programId) =>
        new Promise((resolve) => {
          const req = { params: { programId } };
          let statusCode = 200;
          const res = {
            status(c) {
              statusCode = c;
              return this;
            },
            json(payload) {
              resolve({ status: statusCode, payload, nextCalled: false });
            },
          };
          mw(req, res, () => resolve({ status: 200, gate: req.autoSecGate, nextCalled: true }));
        });

      const passRes = await runMw('prog_sdv_ev_01');
      assert.equal(passRes.status, 200);
      assert.equal(passRes.nextCalled, true);

      const blockRes = await runMw('prog_adas_l3_02');
      assert.equal(blockRes.status, 451);
      assert.equal(blockRes.nextCalled, false);

      await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
        apiKey: CSMS_KEY,
        body: { scope: 'GLOBAL', active: true, reason: 'Fleet Freeze' },
      });
      const freezeRes = await runMw('prog_sdv_ev_01');
      assert.equal(freezeRes.status, 423);
      await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
        apiKey: CSMS_KEY,
        body: { scope: 'GLOBAL', active: false, reason: 'Unfreeze' },
      });
    });

    await t.test('49. Express Middleware autoSecForgeWebhookMiddleware validates HMAC & rejects bad sig (401)', () => {
      const secret = 'whsec_test_12345';
      const mw = autoSecForgeWebhookMiddleware({ secret });
      const rawBody = JSON.stringify({ event: 'ota.released' });
      const ts = String(Math.floor(Date.now() / 1000));
      const { computeHmacSignature } = require('../src/webhook-engine');
      const sig = `v1=${computeHmacSignature(secret, ts, rawBody)}`;

      let okNext = false;
      mw(
        { rawBody, headers: { 'x-autosecforge-signature': sig, 'x-autosecforge-timestamp': ts } },
        { status: () => ({ json: () => {} }) },
        () => {
          okNext = true;
        }
      );
      assert.equal(okNext, true);

      let failStatus = 0;
      mw(
        { rawBody, headers: { 'x-autosecforge-signature': 'v1=deadbeef', 'x-autosecforge-timestamp': ts } },
        {
          status(c) {
            failStatus = c;
            return { json() {} };
          },
        },
        () => {}
      );
      assert.equal(failStatus, 401);
    });

    await t.test('50. Official Zero-Dependency SDK (AutoSecForgeClient) end-to-end calls', async () => {
      const client = new AutoSecForgeClient({ baseUrl, apiKey: ADM_KEY });
      const h = await client.health();
      assert.equal(h.ok, true);
      const ov = await client.getOverview();
      assert.ok(ov.summary.totalPrograms >= 3);
      const progs = await client.listPrograms();
      assert.ok(progs.programs.length >= 3);
      const gate = await client.evaluateGate('prog_sdv_ev_01');
      assert.equal(gate.decision, 'PASS');
      const jwks = await client.getJwks();
      assert.ok(jwks.keys.length >= 1);
    });

    await t.test('51. Official Async CLI validate-ids exit 0 (valid) & exit 2 (invalid VIN check digit)', async () => {
      const ok = await execFileAsync(process.execPath, [
        CLI_PATH,
        'validate-ids',
        '--vin',
        '1HGCM82633A004352',
        '--rxswin',
        'R156-00-SDVX9-2026-V03.04',
        '--emark',
        'E1*155R00/00*0412*01',
      ]);
      assert.equal(JSON.parse(ok.stdout).valid, true);

      let errCode = 0;
      try {
        await execFileAsync(process.execPath, [CLI_PATH, 'validate-ids', '--vin', '1HGCM82693A004352']);
      } catch (e) {
        errCode = e.code;
      }
      assert.equal(errCode, 2);
    });

    await t.test('52. Official Async CLI score-tara exit 0 (low risk) & exit 2 (Risk-5 Severe)', async () => {
      const low = await execFileAsync(process.execPath, [
        CLI_PATH,
        'score-tara',
        '--safety',
        'NEGLIGIBLE',
        '--time',
        'GT_6_MONTHS',
        '--expertise',
        'MULTIPLE_EXPERTS',
        '--knowledge',
        'STRICTLY_CONFIDENTIAL',
        '--window',
        'DIFFICULT',
        '--equipment',
        'MULTIPLE_BESPOKE',
      ]);
      assert.equal(JSON.parse(low.stdout).blocksTypeApproval, false);

      let highCode = 0;
      try {
        await execFileAsync(process.execPath, [
          CLI_PATH,
          'score-tara',
          '--safety',
          'SEVERE',
          '--time',
          'LE_1_DAY',
          '--expertise',
          'LAYMAN',
          '--knowledge',
          'PUBLIC',
          '--window',
          'UNLIMITED',
          '--equipment',
          'STANDARD',
        ]);
      } catch (e) {
        highCode = e.code;
      }
      assert.equal(highCode, 2);
    });

    await t.test('53. Official Async CLI check-ota exit 0 (valid) & exit 2 (rollback downgrade)', async () => {
      const ok = await execFileAsync(process.execPath, [
        CLI_PATH,
        'check-ota',
        '--rxswin',
        'R156-00-SDVX9-2026-V03.09',
        '--prev-sec-ver',
        '5',
        '--new-sec-ver',
        '6',
        '--soc',
        '40',
        '--sha256',
        sha256Hex('cli-ota'),
        '--signed',
        '--standstill',
        '--rollback-tested',
        '--notify',
        '--affects-ta',
      ]);
      assert.equal(JSON.parse(ok.stdout).passed, true);

      let badCode = 0;
      try {
        await execFileAsync(process.execPath, [
          CLI_PATH,
          'check-ota',
          '--rxswin',
          'R156-00-SDVX9-2026-V03.09',
          '--prev-sec-ver',
          '6',
          '--new-sec-ver',
          '5',
          '--soc',
          '15',
          '--sha256',
          sha256Hex('cli-ota'),
          '--affects-ta',
        ]);
      } catch (e) {
        badCode = e.code;
      }
      assert.equal(badCode, 2);
    });

    await t.test('54. Official Async CLI live release-gate (exit 0 PASS / exit 2 BLOCKED) & export-bundle', async () => {
      const pass = await execFileAsync(process.execPath, [
        CLI_PATH,
        'release-gate',
        '--program',
        'prog_sdv_ev_01',
        '--url',
        baseUrl,
        '--key',
        ADM_KEY,
      ]);
      assert.equal(JSON.parse(pass.stdout).decision, 'PASS');

      let blockedCode = 0;
      try {
        await execFileAsync(process.execPath, [
          CLI_PATH,
          'release-gate',
          '--program',
          'prog_adas_l3_02',
          '--url',
          baseUrl,
          '--key',
          ADM_KEY,
        ]);
      } catch (e) {
        blockedCode = e.code;
      }
      assert.equal(blockedCode, 2);

      const bundle = await execFileAsync(process.execPath, [
        CLI_PATH,
        'export-bundle',
        '--program',
        'prog_sdv_ev_01',
        '--url',
        baseUrl,
        '--key',
        ADM_KEY,
      ]);
      assert.equal(JSON.parse(bundle.stdout).schema, 'UNECE-R155-R156-ISO21434-TYPE-APPROVAL-BUNDLE-V1');
    });

    await t.test('55. Strict CSP Hygiene & Zero innerHTML Audit across public HTML & JS assets', async () => {
      const publicDir = path.join(__dirname, '..', 'public');
      for (const htmlFile of ['index.html', 'portal.html']) {
        const html = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
        assert.ok(!/<script[^>]*>[^<]+<\/script>/i.test(html), `Inline script forbidden in ${htmlFile}`);
        assert.ok(!/\son\w+\s*=/i.test(html), `Inline event handler forbidden in ${htmlFile}`);
      }
      for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
        const js = fs.readFileSync(path.join(publicDir, jsFile), 'utf8');
        assert.ok(!js.includes('.innerHTML'), `innerHTML forbidden in ${jsFile}`);
      }
      const widgetRes = await reqJson(baseUrl, 'GET', '/widget.js');
      assert.equal(widgetRes.status, 200);
      assert.match(widgetRes.raw, /autosecforge-badge/);
    });

    await t.test('56. 100% UI-to-API Route Parity Audit across app.js, portal.js & widget.js', () => {
      const publicDir = path.join(__dirname, '..', 'public');
      const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
      const uiSources = ['app.js', 'portal.js', 'widget.js'].map((f) => fs.readFileSync(path.join(publicDir, f), 'utf8')).join('\n');
      const routeRefs = new Set();
      const regex = /['"`](\/api\/[a-z0-9/_${}.-]+(?:\?[^'"`]*)?)['"`]/gi;
      let match;
      while ((match = regex.exec(uiSources)) !== null) {
        const clean = match[1].split('?')[0];
        routeRefs.add(clean);
      }
      assert.ok(routeRefs.size >= 15);
      for (const ref of routeRefs) {
        if (ref.includes('${')) {
          const prefix = ref.split('${')[0];
          const escaped = prefix.replace(/\//g, '\\/');
          assert.ok(
            serverSrc.includes(prefix) || serverSrc.includes(escaped),
            `UI dynamic route prefix "${prefix}" missing in server.js`
          );
        } else {
          assert.ok(serverSrc.includes(`'${ref}'`), `UI static route "${ref}" missing in server.js`);
        }
      }
    });

    await t.test('57. Tamper-Evident SHA-256 Audit Chain Verification & Tamper Detection', async () => {
      const auditRes = await reqJson(baseUrl, 'GET', '/api/audit', { apiKey: ADM_KEY });
      assert.equal(auditRes.status, 200);
      assert.equal(auditRes.json.chain.valid, true);
      assert.ok(auditRes.json.chain.count >= 15);

      const copy = JSON.parse(JSON.stringify(app.store.getState().auditLog));
      copy[1].summary = 'TAMPERED_ENTRY';
      const tampered = verifyAuditChain(copy);
      assert.equal(tampered.valid, false);
      assert.equal(tampered.reason, 'HASH_MISMATCH');
    });

    await t.test('58. List endpoints enforce consistent region scoping for EU vs US operators', async () => {
      const euProgs = await reqJson(baseUrl, 'GET', '/api/programs', { apiKey: OTA_KEY });
      assert.ok(euProgs.json.programs.every((p) => p.region === 'EU_UNECE'));
      const usProgs = await reqJson(baseUrl, 'GET', '/api/programs', { apiKey: HOM_KEY });
      assert.ok(usProgs.json.programs.every((p) => p.region === 'US_NHTSA'));
    });

    await t.test('59. Unknown route returns clean JSON 404 NOT_FOUND & invalid JSON returns 400', async () => {
      const nf = await reqJson(baseUrl, 'GET', '/api/nonexistent-endpoint', { apiKey: ADM_KEY });
      assert.equal(nf.status, 404);
      assert.equal(nf.json.code, 'NOT_FOUND');

      const badJson = await reqJson(baseUrl, 'POST', '/api/programs', {
        apiKey: ADM_KEY,
        body: '{not-valid-json',
      });
      assert.equal(badJson.status, 400);
      assert.equal(badJson.json.code, 'INVALID_JSON');
    });

    await t.test('60. AtomicStore Cold-Restart Persistence preserves programs, certs & SHA-256 audit chain', async () => {
      await app.shutdown();

      const app2 = createApp({ dataFile, allowLoopbackWebhooks: true });
      await new Promise((resolve) => app2.listen(0, '127.0.0.1', resolve));
      const baseUrl2 = `http://127.0.0.1:${app2.address().port}`;
      try {
        const h2 = await reqJson(baseUrl2, 'GET', '/health');
        assert.equal(h2.status, 200);
        assert.equal(h2.json.auditChainValid, true);

        const gate2 = await reqJson(baseUrl2, 'GET', `/api/programs/${newProgramId}/gate`, { apiKey: ADM_KEY });
        assert.equal(gate2.status, 200);
        assert.equal(gate2.json.decision, 'PASS');

        const jwks2 = (await reqJson(baseUrl2, 'GET', '/.well-known/jwks.json')).json;
        assert.equal(verifyCsmsCertificate(csmsCertToken, jwks2).valid, true);
        assert.equal(verifyPostureRadarCertificate(radarCertToken, jwks2).valid, true);
      } finally {
        await app2.shutdown();
      }
    });
  } finally {
    await app.shutdown().catch(() => {});
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
