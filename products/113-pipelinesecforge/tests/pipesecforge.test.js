'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createPipeSecForgeServer } = require('../src/server');
const {
  validatePhmsaOpid,
  validateApi1164ZoneId,
  classifyPipelineCorridorScope,
} = require('../src/pipesec-engine');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  PipeSecForgeClient,
  verifyCorridorReadinessCertificate,
  verifyCcsSegmentationCertificate,
  verifyCapAssessmentCertificate,
  verifyOtAccessPatchCertificate,
  verifyIncidentClosureCertificate,
  verifyScadaVendorCertificate,
  verifyAlternativeMeasureCertificate,
  verifyCorridorRadarCertificate,
  requirePipelineCleared,
  pipeSecForgeWebhookMiddleware,
} = require('../sdk/index');

const CISO_KEY = 'psf_ciso_demo_key_2026';
const CISO_PIN = '116401';
const ADMIN_KEY = 'psf_admin_demo_key_2026';
const ADMIN_PIN = '158602';
const SCADA_LEAD_KEY = 'psf_scada_lead_demo_key_2026';
const SCADA_LEAD_PIN = '202103';
const OT_ENG_KEY = 'psf_ot_eng_demo_key_2026';
const TSA_SOUTH_KEY = 'psf_tsa_south_demo_key_2026';
const AUDITOR_KEY = 'psf_auditor_demo_key_2026';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'pipesecforge.js');

async function reqJson(baseUrl, method, route, { apiKey, headers = {}, body } = {}) {
  const hdrs = { ...headers };
  if (apiKey) hdrs['X-API-Key'] = apiKey;
  if (body !== undefined) hdrs['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: hdrs,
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

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 10000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: err.code || 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('PipeSecForge — Full 60-Subtest TSA SD Pipeline-2021-02E & API 1164 Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pipesecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const app = createPipeSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const port = app.server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const ctx = {};

  t.after(async () => {
    await new Promise((resolve) => app.server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & strict CSP / security response headers', async () => {
    const res = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'PipeSecForge');
    assert.match(res.headers.get('content-security-policy') || '', /script-src 'self'/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. JWKS public key discovery (/.well-known/jwks.json)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.json.keys) && res.json.keys.length >= 1);
    assert.equal(res.json.keys[0].crv, 'Ed25519');
    assert.equal(res.json.keys[0].status, 'ACTIVE');
    ctx.initialJwks = res.json;
  });

  await t.test('03. Public zero-leakage posture summary & static Studio/Portal/Widget assets', async () => {
    const posture = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(posture.status, 200);
    assert.equal(posture.json.product, 'PipeSecForge');
    assert.equal(posture.json.totalCorridors, 2);
    assert.equal(posture.headers.get('access-control-allow-origin'), '*');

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

  await t.test('05. PHMSA 5-digit OPID validator accepts valid & rejects invalid OPIDs', () => {
    assert.equal(validatePhmsaOpid('31452').valid, true);
    assert.equal(validatePhmsaOpid('OPID-31452').normalized, 'OPID-31452');
    assert.equal(validatePhmsaOpid('00000').valid, false);
    assert.equal(validatePhmsaOpid('1234').valid, false);
    assert.equal(validatePhmsaOpid('123456').valid, false);
    assert.equal(validatePhmsaOpid('OPID-ABCDE').valid, false);
  });

  await t.test('06. API 1164 Pipeline SCADA Zone validator accepts valid & rejects malformed zones', () => {
    const ok = validateApi1164ZoneId('US-LNG-Z2-TERM09');
    assert.equal(ok.valid, true);
    assert.equal(ok.purdueLevel, 2);
    assert.equal(ok.commodity, 'LNG');
    assert.equal(validateApi1164ZoneId('US-LNG-Z9-TERM09').valid, false);
    assert.equal(validateApi1164ZoneId('BAD-ZONE').valid, false);
  });

  await t.test('07. Pipeline corridor scope classifier derives TSA SD-02E, PHMSA HCA & CISA 24h regimes', () => {
    const res = classifyPipelineCorridorScope({
      pipelineDomain: 'LNG_LIQUEFACTION_EXPORT_TERMINAL',
      tsaDesignatedCritical: true,
      hcaCritical: true,
      interstateTrunkline: true,
      tsaRegion: 'TSA_REGION_SOUTH',
    });
    assert.equal(res.complianceTier, 'TSA_SD02E_CRITICAL_OWNER');
    assert.ok(res.requiredRegimes.includes('TSA_SD_PIPELINE_2021_02E'));
    assert.ok(res.requiredRegimes.includes('49_CFR_PART_1586_PROPOSED'));
    assert.ok(res.requiredRegimes.includes('CISA_CIRCIA_CRITICAL_ENERGY'));
  });

  await t.test('08. Seeded fleet overview reports Gulf Crude PASS, Midwest Gas BLOCKED & exact BigInt USD exposure', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: CISO_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.corridorsPassed, 1);
    assert.equal(res.json.corridorsBlocked, 1);
    assert.ok(BigInt(res.json.totalExposureUsdCents) > 0n);
    assert.match(res.json.totalExposureFormatted, /^\$[\d,]+\.\d{2}$/);
  });

  await t.test('09. TSA-Region RBAC scoping: TSA Region South Liaison sees South only & gets 403 on Midwest', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/corridors', { apiKey: TSA_SOUTH_KEY });
    assert.equal(list.status, 200);
    assert.equal(list.json.corridors.length, 1);
    assert.equal(list.json.corridors[0].id, 'cor_gulf_crude_01');

    const forbidden = await reqJson(baseUrl, 'GET', '/api/corridors/cor_midwest_gas_02/gate', {
      apiKey: TSA_SOUTH_KEY,
    });
    assert.equal(forbidden.status, 403);
    assert.equal(forbidden.json.code, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('10. Read-only AUDITOR role rejected with 403 on write routes', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/corridors', {
      apiKey: AUDITOR_KEY,
      body: { name: 'Blocked Write', phmsaOpid: '55101', api1164ZoneId: 'US-LIQ-Z3-CTRL01' },
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.code, 'FORBIDDEN');
  });

  await t.test('11. Register new Pipeline Corridor (Sabine Pass LNG Terminal) generates 12 TSA SD-02E controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/corridors', {
      apiKey: OT_ENG_KEY,
      body: {
        id: 'cor_sabine_lng_03',
        name: 'Sabine Pass LNG Liquefaction & Export Terminal',
        operatorName: 'Sabine Coastal LNG LLC',
        phmsaOpid: '55109',
        api1164ZoneId: 'US-LNG-Z2-TERM09',
        pipelineDomain: 'LNG_LIQUEFACTION_EXPORT_TERMINAL',
        tsaRegion: 'TSA_REGION_SOUTH',
        tsaDesignatedCritical: true,
        hcaCritical: true,
        dailyCurtailmentUsd: 450000,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.corridor.phmsaOpid, 'OPID-55109');
    assert.equal(res.json.controlsGenerated, 12);
    assert.equal(res.json.gate.decision, 'BLOCKED');
    ctx.newCorridorId = res.json.corridor.id;
  });

  await t.test('12. Invalid PHMSA OPID (400), invalid API 1164 Zone (400), and duplicate OPID (409) rejected', async () => {
    const badOpid = await reqJson(baseUrl, 'POST', '/api/corridors', {
      apiKey: OT_ENG_KEY,
      body: { name: 'Bad OPID', phmsaOpid: '00000', api1164ZoneId: 'US-LIQ-Z3-CTRL01' },
    });
    assert.equal(badOpid.status, 400);
    assert.equal(badOpid.json.code, 'INVALID_PHMSA_OPID');

    const badZone = await reqJson(baseUrl, 'POST', '/api/corridors', {
      apiKey: OT_ENG_KEY,
      body: { name: 'Bad Zone', phmsaOpid: '55110', api1164ZoneId: 'INVALID-ZONE' },
    });
    assert.equal(badZone.status, 400);
    assert.equal(badZone.json.code, 'INVALID_API1164_ZONE');

    const dup = await reqJson(baseUrl, 'POST', '/api/corridors', {
      apiKey: OT_ENG_KEY,
      body: { name: 'Dup OPID', phmsaOpid: '55109', api1164ZoneId: 'US-LNG-Z2-TERM09' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_PHMSA_OPID');
  });

  await t.test('13. Prototype pollution payload (__proto__) rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const res = await fetch(`${baseUrl}/api/corridors`, {
      method: 'POST',
      headers: { 'X-API-Key': OT_ENG_KEY, 'Content-Type': 'application/json' },
      body: '{"__proto__":{"polluted":true},"phmsaOpid":"55111"}',
    });
    const json = await res.json();
    assert.equal(res.status, 400);
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('14. Update all 12 TSA SD-02E controls on new corridor from PENDING to VERIFIED', async () => {
    const list = await reqJson(baseUrl, 'GET', `/api/controls?corridorId=${ctx.newCorridorId}`, {
      apiKey: OT_ENG_KEY,
    });
    assert.equal(list.json.controls.length, 12);
    for (const c of list.json.controls) {
      const upd = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: OT_ENG_KEY,
        body: { status: 'VERIFIED', evidenceSummary: 'Commissioned per TSA SD-02E & API 1164' },
      });
      assert.equal(upd.status, 200);
      assert.equal(upd.json.control.status, 'VERIFIED');
    }
  });

  await t.test('15. CCS registration detects missing DMZ, MFA, Data Diode & Passive OT IDS', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/ccs', {
      apiKey: SCADA_LEAD_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        name: 'Sabine LNG Train-4 Cryogenic Compressor SCADA',
        assetType: 'LNG_TURBINE_SCADA',
        vendorName: 'Honeywell Experion',
        api1164ZoneId: 'US-LNG-Z2-TERM09',
        purdueLevel: 2,
        itOtSegmentedDmz: false,
        phishingResistantMfa: false,
        connectedToEnterpriseIt: true,
        unidirectionalDiodeOrBreak: false,
        passiveOtIdsActive: false,
        separateOtDirectory: false,
        firmwareSha256: sha256Hex('honeywell-experion-lng-train4'),
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.evaluation.compliant, false);
    assert.ok(res.json.evaluation.blockers.length >= 4);
    ctx.newCcsId = res.json.ccs.id;
  });

  await t.test('16. Separation of Duties (SoD): CCS creator cannot self-approve (409 SOD_VIOLATION)', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/ccs/${ctx.newCcsId}/approve`, {
      apiKey: SCADA_LEAD_KEY,
      body: {
        esigPin: SCADA_LEAD_PIN,
        signatureMeaning: 'API1164_CCS_SEGMENTATION_APPROVED',
        itOtSegmentedDmz: true,
        phishingResistantMfa: true,
        unidirectionalDiodeOrBreak: true,
        passiveOtIdsActive: true,
        separateOtDirectory: true,
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'SOD_VIOLATION');
  });

  await t.test('17. Electronic signature second-factor PIN mismatch (401) & invalid signatureMeaning (400) rejected', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/ccs/${ctx.newCcsId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: '000000', signatureMeaning: 'API1164_CCS_SEGMENTATION_APPROVED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

    const badMeaning = await reqJson(baseUrl, 'POST', `/api/ccs/${ctx.newCcsId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'WRONG_MEANING' },
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('18. Dual-control Pipeline CISO approves CCS with full API 1164 controls -> Ed25519 PSCS1', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/ccs/${ctx.newCcsId}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'API1164_CCS_SEGMENTATION_APPROVED',
        itOtSegmentedDmz: true,
        phishingResistantMfa: true,
        unidirectionalDiodeOrBreak: true,
        passiveOtIdsActive: true,
        separateOtDirectory: true,
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.ccs.approvalStatus, 'APPROVED');
    const ver = verifyCcsSegmentationCertificate(res.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'PSCS1');
  });

  await t.test('19. CAP/CCRP gate rejects approval when criticalFindings > 0 or coverage < 33% (409)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/assessments', {
      apiKey: OT_ENG_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        stage: 'CCRP_ISLAND_MODE_DRILL',
        title: 'Sabine Pass LNG Annual CCRP Island-Mode Drill & CAP Audit',
        annualCoveragePct: 20,
        criticalFindingsCount: 1,
        islandModeManualOpVerified: false,
        itOtDisconnectMinutes: 25,
        goldenBackupOfflineVerified: true,
        goldenScadaImageSha256: sha256Hex('sabine-lng-golden-image-v1'),
      },
    });
    assert.equal(sub.status, 201);
    ctx.newAssessmentId = sub.json.assessment.id;

    const fail = await reqJson(baseUrl, 'POST', `/api/assessments/${ctx.newAssessmentId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CAP_CCRP_ISLAND_DRILL_APPROVED' },
    });
    assert.equal(fail.status, 409);
    assert.equal(fail.json.code, 'CAP_CCRP_GATE_FAILED');
  });

  await t.test('20. Dual-control Pipeline CISO approves clean CAP 1/3 + CCRP Island-Mode Drill -> Ed25519 PSCP1', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/assessments/${ctx.newAssessmentId}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'CAP_CCRP_ISLAND_DRILL_APPROVED',
        criticalFindingsCount: 0,
        annualCoveragePct: 40,
        islandModeManualOpVerified: true,
        itOtDisconnectMinutes: 8,
        goldenBackupOfflineVerified: true,
      },
    });
    assert.equal(res.status, 200);
    const ver = verifyCapAssessmentCertificate(res.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'PSCP1');
  });

  await t.test('21. Vendor SCADA remote session requires Control Room auth, MFA & zero direct internet -> PSOT1', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/access', {
      apiKey: OT_ENG_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        kind: 'VENDOR_REMOTE_SESSION',
        title: 'Honeywell Cryogenic Valve Calibration',
        vendorName: 'Honeywell Experion',
        controlRoomAuthorized: false,
        mfaAndJumpHostRecorded: false,
        noDirectInternetExposure: false,
      },
    });
    assert.equal(created.status, 201);
    const id = created.json.item.id;

    const blocked = await reqJson(baseUrl, 'POST', `/api/access/${id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'SCADA_OT_ACCESS_PATCH_APPROVED' },
    });
    assert.equal(blocked.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/access/${id}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'SCADA_OT_ACCESS_PATCH_APPROVED',
        controlRoomAuthorized: true,
        mfaAndJumpHostRecorded: true,
        noDirectInternetExposure: true,
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(verifyOtAccessPatchCertificate(ok.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('22. Legacy unpatchable PLC mitigation requires compensating controls -> PSOT1', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/access', {
      apiKey: OT_ENG_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        kind: 'PIPELINE_OT_PATCH',
        title: 'Legacy Field RTU Modbus Stack Hardening',
        cveId: 'CVE-2026-31002',
        severity: 'CRITICAL',
      },
    });
    const id = created.json.item.id;

    const noComp = await reqJson(baseUrl, 'POST', `/api/access/${id}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'SCADA_OT_ACCESS_PATCH_APPROVED',
        status: 'MITIGATED_UNPATCHABLE_PLC',
        compensatingControls: '',
      },
    });
    assert.equal(noComp.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/access/${id}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'SCADA_OT_ACCESS_PATCH_APPROVED',
        status: 'MITIGATED_UNPATCHABLE_PLC',
        compensatingControls: 'Hardware serial-to-IP firewall allowlist + passive DNP3/Modbus DPI alerting',
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(verifyOtAccessPatchCertificate(ok.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('23. 24h CISA & TSA Cybersecurity Coordinator incident studio detects breached 24h clock on Midwest Gas', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/incidents?corridorId=cor_midwest_gas_02', {
      apiKey: CISO_KEY,
    });
    assert.equal(list.status, 200);
    assert.equal(list.json.incidents.length, 1);
    assert.equal(list.json.incidents[0].evaluation.cisaOverdue, true);
  });

  await t.test('24. Open incident -> file CISA & TSA notifications -> dual-control closure issues Ed25519 PSIN1', async () => {
    const opened = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: OT_ENG_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        category: 'RTU_TELEMETRY_SPOOFING',
        severity: 'HIGH',
        summary: 'Anomalous DNP3 unsolicited response detected on metering skid RTU',
      },
    });
    assert.equal(opened.status, 201);
    const incId = opened.json.incident.id;

    const closeEarly = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CISA_24H_PIPELINE_INCIDENT_CLOSED' },
    });
    assert.equal(closeEarly.status, 409);
    assert.equal(closeEarly.json.code, 'REGULATOR_NOTIFICATION_REQUIRED');

    const notified = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/notify`, {
      apiKey: OT_ENG_KEY,
      body: { cisaNotified: true, tsaCoordNotified: true, islandModeFallbackReady: true, cisaTrackingNumber: 'CISA-2026-99104' },
    });
    assert.equal(notified.status, 200);

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CISA_24H_PIPELINE_INCIDENT_CLOSED', rootCause: 'Misconfigured test RTU isolated' },
    });
    assert.equal(closed.status, 200);
    assert.equal(verifyIncidentClosureCertificate(closed.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('25. SCADA / OT vendor registration & dual-control approval issues Ed25519 PSVN1', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: OT_ENG_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        vendorName: 'Honeywell Process Solutions',
        productLine: 'Experion PKS & Safety Manager',
        iec62443Certified: true,
        signedFirmwarePolicy: true,
        cisa24hAdvisorySla: true,
      },
    });
    assert.equal(created.status, 201);

    const approved = await reqJson(baseUrl, 'POST', `/api/vendors/${created.json.vendor.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'SCADA_OT_VENDOR_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.equal(verifyScadaVendorCertificate(approved.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('26. Non-waivable statutory guard rejects TSA Alternative Measure for TSA-CCRP-1 & TSA-CCRP-2 (403)', async () => {
    for (const code of ['TSA-CCRP-1', 'TSA-CCRP-2']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: OT_ENG_KEY,
        body: { corridorId: ctx.newCorridorId, waivedRef: code, justification: 'Attempt waiver' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_CONTROL');
    }
  });

  await t.test('27. Operational TSA Alternative Measure creation & dual-control approval issues Ed25519 PSWA1', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OT_ENG_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        waivedRef: 'TSA-SEG-3',
        justification: 'Temporary protocol-break proxy pending hardware optical diode delivery',
        compensatingControls: 'Dual stateful firewall + 24/7 SOC packet inspection',
      },
    });
    assert.equal(created.status, 201);

    const approved = await reqJson(baseUrl, 'POST', `/api/waivers/${created.json.waiver.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'TSA_ALTERNATIVE_MEASURE_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.equal(verifyAlternativeMeasureCertificate(approved.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('28. Expired TSA Alternative Measure triggers EXPIRED_TSA_ALT_MEASURE blocker automatically', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OT_ENG_KEY,
      body: {
        corridorId: 'cor_midwest_gas_02',
        waivedRef: 'TSA-MON-2',
        expiresAt: new Date(Date.now() - 86400 * 1000).toISOString(),
        justification: 'Expired temporary measure',
      },
    });
    await reqJson(baseUrl, 'POST', `/api/waivers/${created.json.waiver.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'TSA_ALTERNATIVE_MEASURE_APPROVED' },
    });
    const gate = await reqJson(baseUrl, 'GET', '/api/corridors/cor_midwest_gas_02/gate', { apiKey: CISO_KEY });
    assert.ok(gate.json.blockers.some((b) => b.code === 'EXPIRED_TSA_ALT_MEASURE'));
  });

  await t.test('29. Certify clean Sabine Pass LNG corridor issues Ed25519 PSCR1 verified offline', async () => {
    const gate = await reqJson(baseUrl, 'GET', `/api/corridors/${ctx.newCorridorId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gate.json.decision, 'PASS');

    const cert = await reqJson(baseUrl, 'POST', `/api/corridors/${ctx.newCorridorId}/certify`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'TSA_SD02E_CORRIDOR_CIP_CERTIFIED' },
    });
    assert.equal(cert.status, 200);
    ctx.preRotationPscr1 = cert.json.certificate;
    const ver = verifyCorridorReadinessCertificate(cert.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'PSCR1');
  });

  await t.test('30. Certifying a BLOCKED corridor (Midwest Gas) rejected with 409 CORRIDOR_GATE_NOT_PASS', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/corridors/cor_midwest_gas_02/certify', {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'TSA_SD02E_CORRIDOR_CIP_CERTIFIED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'CORRIDOR_GATE_NOT_PASS');
  });

  await t.test('31. Governance corridor freeze switches PASS corridor to FROZEN and lift restores PASS', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/freezes', {
      apiKey: CISO_KEY,
      body: { corridorId: ctx.newCorridorId, reason: 'CISA Emergency Pipeline SCADA Directive Hold' },
    });
    assert.equal(frz.status, 201);
    const frozenGate = await reqJson(baseUrl, 'GET', `/api/corridors/${ctx.newCorridorId}/gate`, { apiKey: CISO_KEY });
    assert.equal(frozenGate.json.decision, 'FROZEN');

    const lift = await reqJson(baseUrl, 'POST', `/api/freezes/${frz.json.freeze.id}/lift`, { apiKey: CISO_KEY });
    assert.equal(lift.status, 200);
    const restoredGate = await reqJson(baseUrl, 'GET', `/api/corridors/${ctx.newCorridorId}/gate`, { apiKey: CISO_KEY });
    assert.equal(restoredGate.json.decision, 'PASS');
  });

  await t.test('32. Corridor Posture Radar (POST /api/radar/run) emits alerts & signed Ed25519 PSPR1', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
    assert.equal(res.status, 200);
    assert.ok(res.json.alertsCount >= 1);
    const ver = verifyCorridorRadarCertificate(res.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'PSPR1');
  });

  await t.test('33. 10-Year AES-256-GCM TSA/PHMSA SSI Vault encrypts, decrypts & enforces 120-month minimum retention', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: CISO_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        artifactType: 'CCRP_ISLAND_MODE_EVIDENCE_SSI',
        title: 'Sabine Pass LNG Manual Island-Mode Valve Chart (SSI)',
        content: 'SSI-CONTROLLED: Valve Isolation Sequence V-101 -> V-104 verified in 8 min',
        retentionMonths: 24, // below 120m floor -> clamped to 120
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.record.retentionMonths, 120);
    ctx.vaultDocId = stored.json.record.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /Valve Isolation Sequence/);
  });

  await t.test('34. Vault KEK rotation rewraps active DEKs and preserves full decryption integrity', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: CISO_KEY });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /Valve Isolation Sequence/);
  });

  await t.test('35. Vault AES-256-GCM tamper detection catches modified ciphertext (422 VAULT_TAMPER_DETECTED)', async () => {
    const rec = app.store.getState().vault.records.find((r) => r.id === ctx.vaultDocId);
    const origHex = rec.ciphertextHex;
    rec.ciphertextHex = (origHex[0] === 'a' ? 'b' : 'a') + origHex.slice(1);
    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');
    rec.ciphertextHex = origHex;
  });

  await t.test('36. Vault TSA/PHMSA legal hold (409 LEGAL_HOLD_ACTIVE) & 10-yr retention (409 RETENTION_ACTIVE) block shredding', async () => {
    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, {
      apiKey: CISO_KEY,
      body: { legalHold: true, reason: 'PHMSA / TSA SSI Inspection Hold' },
    });
    const held = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(held.status, 409);
    assert.equal(held.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, {
      apiKey: CISO_KEY,
      body: { legalHold: false },
    });
    const retLocked = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: false },
    });
    assert.equal(retLocked.status, 409);
    assert.equal(retLocked.json.code, 'RETENTION_ACTIVE');
  });

  await t.test('37. Vault cryptographic shredding succeeds with retention override & subsequent decrypt returns 410', async () => {
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.record.shredded, true);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CISO_KEY });
    assert.equal(dec.status, 410);
    assert.equal(dec.json.code, 'VAULT_SHREDDED');
  });

  await t.test('38. External TSA Portal login with seeded TSA-GULF-2026 + salted-scrypt PIN returns PSXP1; wrong PIN 401', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'TSA-GULF-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'TSA-GULF-2026', pin: '702104' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('PSXP1.'));
    ctx.portalToken = ok.json.token;
    ctx.portalJti = ok.json.jti;
  });

  await t.test('39. External TSA Portal dossier enforces zero-leakage (assigned corridor only, zero secrets/other corridors)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/portal/dossier', {
      headers: { Authorization: `Bearer ${ctx.portalToken}` },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.corridor.id, 'cor_gulf_crude_01');
    assert.ok(!res.text.includes('cor_midwest_gas_02'));
    assert.ok(!res.text.includes('keyHash'));
    assert.ok(!res.text.includes('privatePem'));
  });

  await t.test('40. External Portal SCADA vendor submission blocks corridor gate until Pipeline CISO approves with PSVN1', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      headers: { Authorization: `Bearer ${ctx.portalToken}` },
      body: {
        vendorName: 'Schneider Electric Telvent',
        productLine: 'OASyS Telemetry Gateway',
        iec62443Certified: true,
        signedFirmwarePolicy: true,
        cisa24hAdvisorySla: true,
      },
    });
    assert.equal(sub.status, 201);

    const blockedGate = await reqJson(baseUrl, 'GET', '/api/corridors/cor_gulf_crude_01/gate', { apiKey: CISO_KEY });
    assert.equal(blockedGate.json.decision, 'BLOCKED');
    assert.ok(blockedGate.json.blockers.some((b) => b.code === 'SCADA_VENDOR_UNAPPROVED'));

    const approved = await reqJson(baseUrl, 'POST', `/api/vendors/${sub.json.vendor.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'SCADA_OT_VENDOR_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.equal(verifyScadaVendorCertificate(approved.json.certificate, ctx.initialJwks).valid, true);

    const restored = await reqJson(baseUrl, 'GET', '/api/corridors/cor_gulf_crude_01/gate', { apiKey: CISO_KEY });
    assert.equal(restored.json.decision, 'PASS');
  });

  await t.test('41. External Portal JTI token revocation immediately invalidates active PSXP1 session (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/tokens/revoke', {
      apiKey: ADMIN_KEY,
      body: { jti: ctx.portalJti },
    });
    assert.equal(rev.status, 200);

    const denied = await reqJson(baseUrl, 'GET', '/api/portal/dossier', {
      headers: { Authorization: `Bearer ${ctx.portalToken}` },
    });
    assert.equal(denied.status, 401);
  });

  await t.test('42. Admin creates & revokes scoped external portal invite; revoked invite rejected at login (401)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: ADMIN_KEY,
      body: {
        corridorId: ctx.newCorridorId,
        inviteCode: 'CAP-LNG-2026',
        pin: '445566',
        portalRole: 'INDEPENDENT_CAP_ASSESSOR',
        organization: 'Dragos Independent CAP Team',
      },
    });
    assert.equal(created.status, 201);

    const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${created.json.invite.id}/revoke`, {
      apiKey: ADMIN_KEY,
    });
    assert.equal(rev.status, 200);

    const denied = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'CAP-LNG-2026', pin: '445566' },
    });
    assert.equal(denied.status, 401);
  });

  await t.test('43. SSRF defense blocks private IPs, metadata, obfuscated decimal/hex loopback & credentials-in-URL', async () => {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.1/internal',
      'http://2130706433/decimal-loopback',
      'http://0x7f000001/hex-loopback',
      'http://user:pass@hooks.example.com/wh',
      'ftp://hooks.example.com/wh',
    ];
    for (const url of blockedUrls) {
      const res = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: CISO_KEY,
        body: { name: 'SSRF Test', url },
      });
      assert.equal(res.status, 400, `Expected SSRF block for ${url}`);
      assert.equal(res.json.code, 'SSRF_BLOCKED');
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
    const whPort = receiver.address().port;

    try {
      const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: CISO_KEY,
        body: { name: 'SOC Webhook', url: `http://127.0.0.1:${whPort}/hook`, events: ['corridor.certified'] },
      });
      assert.equal(created.status, 201);
      const oldSecret = created.json.webhook.secret;

      const rotated = await reqJson(baseUrl, 'POST', `/api/webhooks/${created.json.webhook.id}/rotate`, {
        apiKey: CISO_KEY,
        body: { graceSeconds: 3600 },
      });
      assert.equal(rotated.status, 200);
      ctx.whOldSecret = oldSecret;
      ctx.whNewSecret = rotated.json.webhook.secret;

      const cert = await reqJson(baseUrl, 'POST', `/api/corridors/${ctx.newCorridorId}/certify`, {
        apiKey: CISO_KEY,
        body: { esigPin: CISO_PIN, signatureMeaning: 'TSA_SD02E_CORRIDOR_CIP_CERTIFIED' },
      });
      assert.equal(cert.status, 200);
      assert.equal(received.length, 1);
      ctx.lastWhEvent = received[0];

      const deliveries = await reqJson(baseUrl, 'GET', '/api/webhooks/deliveries', { apiKey: CISO_KEY });
      assert.ok(deliveries.json.deliveries.length >= 1);
      const replay = await reqJson(
        baseUrl,
        'POST',
        `/api/webhooks/deliveries/${deliveries.json.deliveries[0].id}/replay`,
        { apiKey: CISO_KEY }
      );
      assert.equal(replay.status, 200);
      assert.equal(received.length, 2);
    } finally {
      await new Promise((r) => receiver.close(r));
    }
  });

  await t.test('45. Express pipeSecForgeWebhookMiddleware verifies rotated & active secrets and rejects forged signatures', () => {
    const mwNew = pipeSecForgeWebhookMiddleware({ secret: ctx.whNewSecret });
    const mwOld = pipeSecForgeWebhookMiddleware({ secret: ctx.whOldSecret });
    const mwBad = pipeSecForgeWebhookMiddleware({ secret: 'whsec_wrong_secret' });

    const runMw = (mw, req) => {
      let status = 200;
      let calledNext = false;
      mw(
        req,
        {
          status(s) {
            status = s;
            return { json() {} };
          },
        },
        () => {
          calledNext = true;
        }
      );
      return { status, calledNext };
    };

    const req = { headers: ctx.lastWhEvent.headers, rawBody: ctx.lastWhEvent.rawBody };
    assert.equal(runMw(mwNew, req).calledNext, true);
    assert.equal(runMw(mwOld, req).calledNext, true);
    assert.equal(runMw(mwBad, req).status, 401);
  });

  await t.test('46. Ed25519 JWKS key rotation preserves offline verification of pre-rotation PSCR1 certificate', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: CISO_KEY });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    const ver = verifyCorridorReadinessCertificate(ctx.preRotationPscr1, rot.json.jwks);
    assert.equal(ver.valid, true);
    ctx.rotatedJwks = rot.json.jwks;
  });

  await t.test('47. Tampered Ed25519 certificate payload rejected offline', () => {
    const parts = ctx.preRotationPscr1.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ hacked: true })).toString('base64url');
    const forged = `${parts[0]}.${parts[1]}.${tamperedPayload}.${parts[3]}`;
    const ver = verifyCorridorReadinessCertificate(forged, ctx.rotatedJwks);
    assert.equal(ver.valid, false);
  });

  await t.test('48. TSA Inspection Dossier JSON exporter includes corridor, gate, controls, CCS, assessments, audit & JWKS', async () => {
    const res = await reqJson(baseUrl, 'GET', `/api/corridors/${ctx.newCorridorId}/tsa-dossier`, {
      apiKey: CISO_KEY,
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.schema, 'pipesecforge.tsa-sd02e-inspection-dossier/v1');
    assert.equal(res.json.controls.length, 12);
    assert.equal(res.json.auditChainVerification.valid, true);
    assert.ok(res.json.jwks.keys.length >= 1);
  });

  await t.test('49. A4 HTML TSA Inspection Dossier escapes XSS payloads safely', async () => {
    await reqJson(baseUrl, 'POST', '/api/ccs', {
      apiKey: OT_ENG_KEY,
      body: {
        corridorId: 'cor_midwest_gas_02',
        name: '<script>alert("xss")</script>Comp04',
        vendorName: '=CMD|" /C calc"!A0',
        api1164ZoneId: 'US-GAS-Z1-COMP04',
        firmwareSha256: sha256Hex('xss-test-fw'),
      },
    });
    const html = await reqJson(baseUrl, 'GET', '/api/corridors/cor_midwest_gas_02/tsa-dossier.html', {
      apiKey: CISO_KEY,
    });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert("xss")</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('50. CSV CCS & Incidents exports emit raw UTF-8 BOM (EF BB BF) & neutralize OWASP formula injection', async () => {
    const resCcs = await fetch(`${baseUrl}/api/exports/ccs.csv`, { headers: { 'X-API-Key': CISO_KEY } });
    const buf = Buffer.from(await resCcs.arrayBuffer());
    assert.equal(resCcs.status, 200);
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const csvText = buf.toString('utf8');
    assert.ok(csvText.includes('VENDOR_NAME'));
    assert.ok(csvText.includes("'=CMD|"));

    const resInc = await fetch(`${baseUrl}/api/exports/incidents.csv`, { headers: { 'X-API-Key': CISO_KEY } });
    const bufInc = Buffer.from(await resInc.arrayBuffer());
    assert.equal(resInc.status, 200);
    assert.equal(bufInc[0], 0xef);
    assert.equal(bufInc[1], 0xbb);
    assert.equal(bufInc[2], 0xbf);
  });

  await t.test('51. Official SDK PipeSecForgeClient executes end-to-end health, overview, gate & radar calls', async () => {
    const client = new PipeSecForgeClient({ baseUrl, apiKey: CISO_KEY });
    assert.equal((await client.health()).ok, true);
    assert.equal((await client.getOverview()).totalCorridors, 3);
    assert.equal((await client.evaluateGate('cor_gulf_crude_01')).decision, 'PASS');
    const radar = await client.runRadar();
    assert.ok(radar.certificate.startsWith('PSPR1.'));
  });

  await t.test('52. Express requirePipelineCleared middleware returns 200 PASS, 451 BLOCKED, 423 FROZEN', async () => {
    const mw = requirePipelineCleared({ baseUrl, apiKey: CISO_KEY });
    const runGate = async (corridorId) => {
      let status = 200;
      let nextCalled = false;
      await mw(
        { params: { corridorId } },
        {
          status(s) {
            status = s;
            return { json() {} };
          },
        },
        () => {
          nextCalled = true;
        }
      );
      return { status, nextCalled };
    };

    assert.equal((await runGate('cor_gulf_crude_01')).nextCalled, true);
    assert.equal((await runGate('cor_midwest_gas_02')).status, 451);

    const frz = await reqJson(baseUrl, 'POST', '/api/freezes', {
      apiKey: CISO_KEY,
      body: { corridorId: 'cor_gulf_crude_01', reason: 'Middleware 423 test' },
    });
    assert.equal((await runGate('cor_gulf_crude_01')).status, 423);
    await reqJson(baseUrl, 'POST', `/api/freezes/${frz.json.freeze.id}/lift`, { apiKey: CISO_KEY });
  });

  await t.test('53. Official Async CLI: validate-opid & validate-zone exit 0 for valid and 1 for invalid', async () => {
    assert.equal((await runCli(['validate-opid', '31452'])).code, 0);
    assert.equal((await runCli(['validate-opid', '00000'])).code, 1);
    assert.equal((await runCli(['validate-zone', 'US-LIQ-Z3-SCADA1'])).code, 0);
    assert.equal((await runCli(['validate-zone', 'BAD'])).code, 1);
  });

  await t.test('54. Official Async CLI: gate exits 0 for PASS corridor and exit 2 for BLOCKED corridor', async () => {
    const pass = await runCli(['gate', 'cor_gulf_crude_01', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(pass.code, 0);
    const blocked = await runCli(['gate', 'cor_midwest_gas_02', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(blocked.code, 2);
  });

  await t.test('55. Official Async CLI: radar & verify-cert verify live PSPR1 certificate end-to-end', async () => {
    const radar = await runCli(['radar', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(radar.code, 0);
    const parsed = JSON.parse(radar.stdout);
    const ver = await runCli(['verify-cert', '--token', parsed.certificate, '--prefix', 'PSPR1', '--url', baseUrl]);
    assert.equal(ver.code, 0);
    assert.equal(JSON.parse(ver.stdout).valid, true);
  });

  await t.test('56. Real-Time SSE stream connects and delivers live pipeline events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events?apiKey=${CISO_KEY}`, { signal: controller.signal });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const { value } = await reader.read();
    const chunk = Buffer.from(value).toString('utf8');
    assert.match(chunk, /event: connected/);
    controller.abort();
  });

  await t.test('57. Zero-.innerHTML CSP hygiene audit & 100% UI-to-API route parity', () => {
    const publicDir = path.join(__dirname, '..', 'public');
    for (const file of ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(publicDir, file), 'utf8');
      assert.ok(!content.includes('.innerHTML'), `${file} must not use .innerHTML`);
      assert.ok(!content.includes('insertAdjacentHTML'), `${file} must not use insertAdjacentHTML`);
      assert.ok(!/\sonclick\s*=/i.test(content), `${file} must not contain inline onclick handlers`);
    }
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const appSrc = fs.readFileSync(path.join(publicDir, 'app.js'), 'utf8');
    const portalSrc = fs.readFileSync(path.join(publicDir, 'portal.js'), 'utf8');
    const uiRoutes = [...`${appSrc}\n${portalSrc}`.matchAll(/['"`](\/api\/[a-z0-9/_-]+(?:\.csv)?)/gi)].map(
      (m) => m[1]
    );
    assert.ok(uiRoutes.length >= 12);
    for (const route of new Set(uiRoutes)) {
      const prefix = route.split('/').slice(0, 3).join('/');
      assert.ok(serverSrc.includes(prefix), `UI route ${route} missing backend handler prefix ${prefix}`);
    }
  });

  await t.test('58. Tamper-evident SHA-256 hash-chained audit log passes verification & detects history tampering', async () => {
    const ok = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: CISO_KEY });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.ok(ok.json.count >= 15);

    const copy = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    copy[1].summary = 'TAMPERED HISTORY';
    const broken = verifyAuditChain(copy);
    assert.equal(broken.valid, false);
  });

  await t.test('59. Atomic state persistence survives cold server restart without data loss', async () => {
    const app2 = createPipeSecForgeServer({ dataFile });
    await new Promise((r) => app2.server.listen(0, '127.0.0.1', r));
    const url2 = `http://127.0.0.1:${app2.server.address().port}`;
    try {
      const list = await reqJson(url2, 'GET', '/api/corridors', { apiKey: CISO_KEY });
      assert.equal(list.status, 200);
      assert.ok(list.json.corridors.some((c) => c.id === ctx.newCorridorId));
    } finally {
      await new Promise((r) => app2.server.close(r));
    }
  });

  await t.test('60. Unknown API route returns clean JSON 404 NOT_FOUND', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/non-existent-endpoint', { apiKey: CISO_KEY });
    assert.equal(res.status, 404);
    assert.equal(res.json.code, 'NOT_FOUND');
  });
});
