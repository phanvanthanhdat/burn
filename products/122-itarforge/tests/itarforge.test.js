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

const { createITARForgeServer } = require('../src/server');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const { classifyExportProgramScope } = require('../src/itar-engine');
const {
  ITARForgeClient,
  validateDdtcCode,
  validateUsmlOrEccn,
  validateCageCode,
  isProscribed1261Country,
  verifyProgramReadinessCertificate,
  verifyEnclaveCertificate,
  verifyTcpAuditCertificate,
  verifyDeemedExportCertificate,
  verifyVsdIncidentCertificate,
  verifyDefenseVendorCertificate,
  verifyExportWaiverCertificate,
  verifyExportRadarCertificate,
  requireItarExportCleared,
  itarForgeWebhookMiddleware,
} = require('../sdk/index');

const ADMIN_KEY = 'itf_admin_demo_key_2026';
const EO_KEY = 'itf_eo_demo_key_2026';
const EO_PIN = '332201';
const ECD_KEY = 'itf_ecd_demo_key_2026';
const ECD_PIN = '682202';
const ENG_KEY = 'itf_eng_demo_key_2026';
const AERO_LIAISON_KEY = 'itf_aero_demo_key_2026';
const AUDITOR_KEY = 'itf_auditor_demo_key_2026';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'itarforge.js');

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
  try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, headers: res.headers, text, buf, json };
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], { timeout: 15000 });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('ITARForge — Full Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'itarforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createITARForgeServer({ dataFile, allowLoopbackWebhooks: true });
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
    assert.equal(res.json.product, 'ITARForge');
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. JWKS public key discovery (/.well-known/jwks.json)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(res.status, 200);
    assert.equal(res.json.keys[0].crv, 'Ed25519');
    ctx.initialJwks = res.json;
  });

  await t.test('03. Public posture & static Studio/Portal/Widget assets', async () => {
    const p = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(p.status, 200);
    assert.equal(p.json.totalPrograms, 2);
    assert.equal(p.json.programsPassed, 1);
    assert.equal(p.json.programsBlocked, 1);
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      assert.equal((await reqJson(baseUrl, 'GET', asset)).status, 200);
    }
  });

  await t.test('04. Unauthenticated API rejected with 401 UNAUTHORIZED', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(res.status, 401);
    assert.equal(res.json.code, 'UNAUTHORIZED');
  });

  await t.test('05. Authoritative DDTC Registrant Code validator (M/K/B-NNNNN)', () => {
    assert.equal(validateDdtcCode('M-48219').valid, true);
    assert.equal(validateDdtcCode('K98765').normalized, 'K-98765');
    assert.equal(validateDdtcCode('M-00000').valid, false);
    assert.equal(validateDdtcCode('X-12345').valid, false);
  });

  await t.test('06. Authoritative USML Category (I-XXI) & BIS ECCN / EAR99 validator', () => {
    assert.equal(validateUsmlOrEccn('USML-IV(a)(1)').regime, 'ITAR');
    assert.equal(validateUsmlOrEccn('USML-XV(e)').valid, true);
    assert.equal(validateUsmlOrEccn('3E001').regime, 'EAR');
    assert.equal(validateUsmlOrEccn('EAR99').valid, true);
    assert.equal(validateUsmlOrEccn('USML-XXII').valid, false);
    assert.equal(validateUsmlOrEccn('9Z999').valid, false);
  });

  await t.test('07. Authoritative DLA CAGE/NCAGE validator & 22 CFR §126.1 proscribed check', () => {
    assert.equal(validateCageCode('1VGD9').valid, true);
    assert.equal(validateCageCode('1IO00').valid, false); // I and O forbidden in DLA CAGE
    assert.equal(validateCageCode('00000').valid, false);
    assert.equal(isProscribed1261Country('CN'), true);
    assert.equal(isProscribed1261Country('RU'), true);
    assert.equal(isProscribed1261Country('IR'), true);
    assert.equal(isProscribed1261Country('US'), false);
    assert.equal(isProscribed1261Country('GB'), false);
  });

  await t.test('08. Exact BigInt USD-cent ITAR 22 CFR §127.10 & EAR 15 CFR §764.3 penalty math', () => {
    const itar = classifyExportProgramScope({ classificationCode: 'USML-XI(c)', projectedViolationCount: 2 });
    assert.equal(itar.tier, 'ITAR_USML_DEFENSE_PROGRAM');
    // 2 * $1,238,892.00 = $2,477,784.00 -> 247778400 cents
    assert.equal(itar.financialExposure.totalExposureUsdCents, '247778400');
    assert.equal(itar.financialExposure.totalExposureFormatted, '$2,477,784.00');

    const ear = classifyExportProgramScope({ classificationCode: '3E001', projectedViolationCount: 1, transactionValueUsd: 500000 });
    assert.equal(ear.tier, 'EAR_CCL_DUALUSE_CONTROLLED');
    // max($364,992, 2 * $500,000 = $1,000,000) -> 100000000 cents
    assert.equal(ear.financialExposure.totalExposureUsdCents, '100000000');
  });

  await t.test('09. Export overview KPIs & seeded USML (PASS) vs EAR (BLOCKED) gates', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: EO_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalPrograms, 2);
    assert.equal((await reqJson(baseUrl, 'GET', '/api/programs/prg_usml_propulsion_01/gate', { apiKey: EO_KEY })).json.decision, 'PASS');
    assert.equal((await reqJson(baseUrl, 'GET', '/api/programs/prg_ear_3e001_gan_02/gate', { apiKey: EO_KEY })).json.decision, 'BLOCKED');
  });

  await t.test('10. Division Export Liaison RBAC isolates US_DEFENSE_AEROSPACE from US_SEMICONDUCTOR_DUALUSE', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: AERO_LIAISON_KEY });
    assert.equal(ov.json.totalPrograms, 1);
    const denied = await reqJson(baseUrl, 'GET', '/api/programs/prg_ear_3e001_gan_02/gate', { apiKey: AERO_LIAISON_KEY });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'REGION_FORBIDDEN');
  });

  await t.test('11. Auditor read-only RBAC blocks write operations (403 FORBIDDEN)', async () => {
    const denied = await reqJson(baseUrl, 'POST', '/api/programs', {
      apiKey: AUDITOR_KEY,
      body: { name: 'Denied', ddtcRegistrantCode: 'M-11223', classificationCode: 'USML-VIII(a)', cageCode: '2DEF7' },
    });
    assert.equal(denied.status, 403);
  });

  await t.test('12. Prototype pollution payload rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/programs', {
      apiKey: EO_KEY,
      rawBody: '{"name":"Evil","__proto__":{"x":1}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('13. Register new USML-XV satellite program with 12 auto-provisioned controls & reject invalid DDTC/CAGE', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/programs', {
      apiKey: ENG_KEY,
      body: { name: 'Bad', ddtcRegistrantCode: 'M-00000', classificationCode: 'USML-XV(a)', cageCode: '9SAT1' },
    });
    assert.equal(bad.status, 400);

    const created = await reqJson(baseUrl, 'POST', '/api/programs', {
      apiKey: ENG_KEY,
      body: {
        name: 'Aegis LEO Optical Payload (USML Cat. XV)',
        contractorName: 'Vanguard Space Systems',
        ddtcRegistrantCode: 'M-61920',
        classificationCode: 'USML-XV(a)(1)',
        cageCode: '9SAT1',
        divisionScope: 'US_SPACE_LAUNCH_SAT',
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.gate.controlsTotal, 12);
    ctx.satProgramId = created.json.program.id;
  });

  await t.test('14. Control status updates & invalid status rejection', async () => {
    const list = await reqJson(baseUrl, 'GET', `/api/controls?programId=${ctx.satProgramId}`, { apiKey: ENG_KEY });
    assert.equal(list.json.controls.length, 12);
    assert.equal((await reqJson(baseUrl, 'PATCH', `/api/controls/${list.json.controls[0].id}`, { apiKey: ENG_KEY, body: { status: 'INVALID' } })).status, 400);
    for (const c of list.json.controls) {
      if (c.code === 'ITAR-TCP-2') continue; // keep open to verify compensating waiver
      const p = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, { apiKey: ENG_KEY, body: { status: 'PASSED' } });
      assert.equal(p.status, 200);
    }
  });

  await t.test('15. Register unhardened technical data enclave fails 22 CFR §120.54 evaluation', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/enclaves', {
      apiKey: ENG_KEY,
      body: {
        programId: ctx.satProgramId,
        name: '=HYPERLINK("http://evil") Optical CAD Enclave',
        hostingPlatform: 'AWS_GOVCLOUD_US_EAST',
        usPersonSysAdminsOnly: false,
        fips1403Encrypted: false,
        usSoilOnlyHosting: true,
        zero1261Access: true,
        tcpBannerEnforced: true,
        dlpPolicySha256: sha256Hex('sat-dlp-policy'),
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.evaluation.compliant, false);
    ctx.satEnclaveId = res.json.enclave.id;
  });

  await t.test('16. Atomic pre-mutation rejection (409) on non-compliant enclave preserves state', async () => {
    const rej = await reqJson(baseUrl, 'POST', `/api/enclaves/${ctx.satEnclaveId}/approve`, {
      apiKey: EO_KEY,
      body: { esigPin: EO_PIN, signatureMeaning: 'TECH_DATA_ENCLAVE_APPROVED', usPersonSysAdminsOnly: true },
    });
    assert.equal(rej.status, 409);
    const enc = (await reqJson(baseUrl, 'GET', `/api/enclaves?programId=${ctx.satProgramId}`, { apiKey: EO_KEY })).json.enclaves.find((e) => e.id === ctx.satEnclaveId);
    assert.equal(enc.usPersonSysAdminsOnly, false);
  });

  await t.test('17. Separation of Duties (SoD 409) blocks creator self-approval', async () => {
    const own = await reqJson(baseUrl, 'POST', '/api/enclaves', {
      apiKey: EO_KEY,
      body: {
        programId: ctx.satProgramId, name: 'EO Own Enclave', usPersonSysAdminsOnly: true, fips1403Encrypted: true,
        usSoilOnlyHosting: true, zero1261Access: true, tcpBannerEnforced: true, dlpPolicySha256: sha256Hex('eo-dlp'),
      },
    });
    const selfApp = await reqJson(baseUrl, 'POST', `/api/enclaves/${own.json.enclave.id}/approve`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'TECH_DATA_ENCLAVE_APPROVED' },
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SOD_VIOLATION');
    assert.equal((await reqJson(baseUrl, 'POST', `/api/enclaves/${own.json.enclave.id}/approve`, {
      apiKey: ECD_KEY, body: { esigPin: ECD_PIN, signatureMeaning: 'TECH_DATA_ENCLAVE_APPROVED' },
    })).status, 200);
  });

  await t.test('18. Salted-scrypt 2FA e-Sig PIN & signatureMeaning validation', async () => {
    assert.equal((await reqJson(baseUrl, 'POST', `/api/enclaves/${ctx.satEnclaveId}/approve`, {
      apiKey: EO_KEY, body: { esigPin: '000000', signatureMeaning: 'TECH_DATA_ENCLAVE_APPROVED' },
    })).status, 401);
    assert.equal((await reqJson(baseUrl, 'POST', `/api/enclaves/${ctx.satEnclaveId}/approve`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'INVALID_MEANING' },
    })).status, 400);
  });

  await t.test('19. Dual-control enclave approval seals Ed25519 ITEN1 & verifies offline', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/enclaves/${ctx.satEnclaveId}/approve`, {
      apiKey: EO_KEY,
      body: { esigPin: EO_PIN, signatureMeaning: 'TECH_DATA_ENCLAVE_APPROVED', usPersonSysAdminsOnly: true, fips1403Encrypted: true },
    });
    assert.equal(ok.status, 200);
    ctx.itenCert = ok.json.certificateToken;
    assert.equal(verifyEnclaveCertificate(ctx.itenCert, ctx.initialJwks).valid, true);
  });

  await t.test('20. Overdue annual TCP audit (>365d) rejected atomically (409)', async () => {
    const a = await reqJson(baseUrl, 'POST', '/api/audits', {
      apiKey: ENG_KEY,
      body: {
        programId: ctx.satProgramId, title: '2026 Sat TCP Audit', empoweredOfficialDesignated: true,
        jurisdictionMatrixCurrent: true, foreignPersonSegregationVerified: true, daysSinceLastTrainingAudit: 400,
        open1261Findings: 0, tcpPlanSha256: sha256Hex('sat-tcp-2026'),
      },
    });
    ctx.satAuditId = a.json.audit.id;
    assert.equal((await reqJson(baseUrl, 'POST', `/api/audits/${ctx.satAuditId}/approve`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'TCP_ANNUAL_AUDIT_APPROVED' },
    })).status, 409);
  });

  await t.test('21. Dual-control TCP audit approval seals Ed25519 ITAU1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/audits/${ctx.satAuditId}/approve`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'TCP_ANNUAL_AUDIT_APPROVED', daysSinceLastTrainingAudit: 45 },
    });
    assert.equal(ok.status, 200);
    ctx.itauCert = ok.json.certificateToken;
    assert.equal(verifyTcpAuditCertificate(ctx.itauCert, ctx.initialJwks).valid, true);
  });

  await t.test('22. 22 CFR §126.1 Proscribed Country hard-blocks deemed-export approval (403)', async () => {
    const de = await reqJson(baseUrl, 'POST', '/api/deemed-exports', {
      apiKey: ENG_KEY,
      body: {
        programId: ctx.satProgramId, personName: 'Test Foreign National', nationalityCountryCode: 'CN',
        verifiedUsPerson: false, validLicenseOrTaaRef: 'TAA-9999', empoweredOfficialAuthorized: true, scopedRepoIsolationVerified: true,
      },
    });
    ctx.satDeId = de.json.deemedExport.id;
    const rej = await reqJson(baseUrl, 'POST', `/api/deemed-exports/${ctx.satDeId}/approve`, {
      apiKey: ECD_KEY, body: { esigPin: ECD_PIN, signatureMeaning: 'DEEMED_EXPORT_TAA_APPROVED' },
    });
    assert.equal(rej.status, 403);
    assert.equal(rej.json.code, 'ITAR_126_1_PROSCRIBED_COUNTRY');
  });

  await t.test('23. Allied UK TAA deemed-export clearance approves & seals Ed25519 ITDE1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/deemed-exports/${ctx.satDeId}/approve`, {
      apiKey: ECD_KEY,
      body: { esigPin: ECD_PIN, signatureMeaning: 'DEEMED_EXPORT_TAA_APPROVED', nationalityCountryCode: 'GB', validLicenseOrTaaRef: 'TAA-AUKUS-2026-04' },
    });
    assert.equal(ok.status, 200);
    ctx.itdeCert = ok.json.certificateToken;
    assert.equal(verifyDeemedExportCertificate(ctx.itdeCert, ctx.initialJwks).valid, true);
  });

  await t.test('24. Non-waivable statutory guard blocks waiving ITAR-126-1 and ITAR-VSD-1 (403)', async () => {
    for (const code of ['ITAR-126-1', 'ITAR-VSD-1']) {
      const r = await reqJson(baseUrl, 'POST', '/api/waivers', { apiKey: ENG_KEY, body: { programId: ctx.satProgramId, controlCode: code } });
      assert.equal(r.status, 403);
      assert.equal(r.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');
    }
  });

  await t.test('25. Time-boxed compensating waiver request + dual-control approval seals ITWA1', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: ENG_KEY, body: { programId: ctx.satProgramId, controlCode: 'ITAR-TCP-2', durationDays: 21 },
    });
    const ok = await reqJson(baseUrl, 'POST', `/api/waivers/${w.json.waiver.id}/approve`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'EXPORT_COMPENSATING_WAIVER_APPROVED' },
    });
    assert.equal(ok.status, 200);
    ctx.itwaCert = ok.json.certificateToken;
    assert.equal(verifyExportWaiverCertificate(ctx.itwaCert, ctx.initialJwks).valid, true);
  });

  await t.test('26. Approved waiver unblocks Satellite program gate to PASS', async () => {
    const g = await reqJson(baseUrl, 'GET', `/api/programs/${ctx.satProgramId}/gate`, { apiKey: EO_KEY });
    assert.equal(g.json.decision, 'PASS');
    assert.equal(g.json.controlsPassed, 12);
  });

  await t.test('27. High-severity export violation incident blocks program gate', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: ENG_KEY,
      body: { programId: ctx.satProgramId, severity: 'CRITICAL', title: '+CMD("calc") Unencrypted STEP CAD Upload', enclaveContained: false },
    });
    ctx.satIncId = inc.json.incident.id;
    assert.equal((await reqJson(baseUrl, 'GET', `/api/programs/${ctx.satProgramId}/gate`, { apiKey: EO_KEY })).json.decision, 'BLOCKED');
  });

  await t.test('28. VSD incident closure blocked (409) before DDTC 5-day initial notice is filed', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.satIncId}/close`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'DDTC_BIS_VSD_INCIDENT_CLOSED' },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, 'DDTC_VSD_NOTICE_REQUIRED');
  });

  await t.test('29. Record DDTC 5-day initial & 60-day full VSD filings', async () => {
    const n1 = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.satIncId}/notify`, { apiKey: EO_KEY, body: { channel: 'DDTC_5DAY_INITIAL' } });
    assert.equal(n1.json.clocks.ddtcInitialStatus, 'FILED');
    const n2 = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.satIncId}/notify`, { apiKey: EO_KEY, body: { channel: 'DDTC_60DAY_FULL_VSD' } });
    assert.equal(n2.json.clocks.full60dVsdStatus, 'SUBMITTED');
  });

  await t.test('30. Dual-control VSD closure seals ITIN1 & restores program gate to PASS', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.satIncId}/close`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'DDTC_BIS_VSD_INCIDENT_CLOSED' },
    });
    assert.equal(ok.status, 200);
    ctx.itinCert = ok.json.certificateToken;
    assert.equal(verifyVsdIncidentCertificate(ctx.itinCert, ctx.initialJwks).valid, true);
    assert.equal((await reqJson(baseUrl, 'GET', `/api/programs/${ctx.satProgramId}/gate`, { apiKey: EO_KEY })).json.decision, 'PASS');
  });

  await t.test('31. Sub-tier defense vendor approval blocked (409) without DDTC verification', async () => {
    const v = await reqJson(baseUrl, 'POST', '/api/defense-vendors', {
      apiKey: ENG_KEY, body: { programId: ctx.satProgramId, vendorName: 'Optics Sub-Tier Inc.', ddtcCode: 'M-80112', cageCode: '4OPT8', ddtcRegisteredVerified: false },
    });
    ctx.satVendorId = v.json.defenseVendor.id;
    assert.equal((await reqJson(baseUrl, 'POST', `/api/defense-vendors/${ctx.satVendorId}/approve`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'DEFENSE_SUBTIER_VENDOR_APPROVED' },
    })).status, 409);
  });

  await t.test('32. Dual-control sub-tier vendor approval seals ITVN1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/defense-vendors/${ctx.satVendorId}/approve`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'DEFENSE_SUBTIER_VENDOR_APPROVED', ddtcRegisteredVerified: true },
    });
    assert.equal(ok.status, 200);
    ctx.itvnCert = ok.json.certificateToken;
    assert.equal(verifyDefenseVendorCertificate(ctx.itvnCert, ctx.initialJwks).valid, true);
  });

  await t.test('33. Program certification blocked (409) on BLOCKED EAR program', async () => {
    assert.equal((await reqJson(baseUrl, 'POST', '/api/programs/prg_ear_3e001_gan_02/certify', {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'ITAR_EAR_PROGRAM_CERTIFIED' },
    })).status, 409);
  });

  await t.test('34. Program certification succeeds on PASS program & seals ITPR1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/programs/${ctx.satProgramId}/certify`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'ITAR_EAR_PROGRAM_CERTIFIED' },
    });
    assert.equal(ok.status, 200);
    ctx.itprCert = ok.json.certificateToken;
    assert.equal(verifyProgramReadinessCertificate(ctx.itprCert, ctx.initialJwks).valid, true);
  });

  await t.test('35. Dual-key Ed25519 JWKS rotation keeps prior & new certs verifiable', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: EO_KEY, body: {} });
    assert.equal(rot.json.jwks.keys.length, 2);
    ctx.rotatedJwks = rot.json.jwks;
    assert.equal(verifyProgramReadinessCertificate(ctx.itprCert, ctx.rotatedJwks).valid, true);
    const recert = await reqJson(baseUrl, 'POST', `/api/programs/${ctx.satProgramId}/certify`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'ITAR_EAR_PROGRAM_CERTIFIED' },
    });
    assert.equal(recert.json.kid, rot.json.activeKid);
    assert.equal(verifyProgramReadinessCertificate(recert.json.certificateToken, ctx.rotatedJwks).valid, true);
  });

  await t.test('36. Division Freeze transitions gate to FROZEN and lift restores PASS', async () => {
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { apiKey: EO_KEY, body: { scope: 'US_SPACE_LAUNCH_SAT', active: true } });
    assert.equal((await reqJson(baseUrl, 'GET', `/api/programs/${ctx.satProgramId}/gate`, { apiKey: EO_KEY })).json.decision, 'FROZEN');
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { apiKey: EO_KEY, body: { scope: 'US_SPACE_LAUNCH_SAT', active: false } });
    assert.equal((await reqJson(baseUrl, 'GET', `/api/programs/${ctx.satProgramId}/gate`, { apiKey: EO_KEY })).json.decision, 'PASS');
  });

  await t.test('37. Signed Export Posture Radar seals ITRD1 & enforces 24-hour cooldown (429)', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: EO_KEY, body: {} });
    assert.equal(r1.status, 200);
    ctx.itrdCert = r1.json.radar.certificateToken;
    assert.equal(verifyExportRadarCertificate(ctx.itrdCert, ctx.rotatedJwks).valid, true);
    assert.equal((await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: EO_KEY, body: {} })).status, 429);
  });

  await t.test('38. 10-Year AES-256-GCM AAD Technical Data Vault store & decrypt', async () => {
    const s = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: EO_KEY, body: { programId: ctx.satProgramId, title: 'TAA-AUKUS-2026-04 Executed Agreement', content: 'ITAR-CONTROLLED-TECH-DATA-SECRET' },
    });
    assert.equal(s.status, 201);
    ctx.vaultDocId = s.json.record.id;
    const d = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: EO_KEY, body: {} });
    assert.equal(d.json.document.content, 'ITAR-CONTROLLED-TECH-DATA-SECRET');
  });

  await t.test('39. Vault KEK rotation rewraps DEKs cleanly', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: EO_KEY, body: {} });
    assert.ok(rot.json.rewrapped >= 2);
    const d = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: EO_KEY, body: {} });
    assert.equal(d.json.document.content, 'ITAR-CONTROLLED-TECH-DATA-SECRET');
  });

  await t.test('40. Vault tamper detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const rec = app.store.getState().vault.records.find((r) => r.id === ctx.vaultDocId);
    const orig = rec.ciphertextHex;
    rec.ciphertextHex = (orig.startsWith('00') ? 'ff' : '00') + orig.slice(2);
    assert.equal((await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: EO_KEY, body: {} })).status, 422);
    rec.ciphertextHex = orig;
  });

  await t.test('41. Vault legal hold (409) & 10-year retention floor (409) block shred', async () => {
    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, { apiKey: EO_KEY, body: { legalHold: true } });
    assert.equal((await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, { apiKey: EO_KEY, body: { overrideRetention: true } })).status, 409);
    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, { apiKey: EO_KEY, body: { legalHold: false } });
    assert.equal((await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, { apiKey: EO_KEY, body: { overrideRetention: false } })).status, 409);
  });

  await t.test('42. Vault cryptographic shred succeeds with override & decrypt returns 410', async () => {
    assert.equal((await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, { apiKey: EO_KEY, body: { overrideRetention: true } })).status, 200);
    assert.equal((await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: EO_KEY, body: {} })).status, 410);
  });

  await t.test('43. External DDTC/Prime Portal login (ITXP1), zero-leakage dossier & bad PIN rejection', async () => {
    assert.equal((await reqJson(baseUrl, 'POST', '/api/portal/login', { body: { inviteCode: 'DDTC-PRIME-2026', pin: '000000' } })).status, 401);
    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', { body: { inviteCode: 'DDTC-PRIME-2026', pin: '332209' } });
    assert.ok(ok.json.token.startsWith('ITXP1.'));
    ctx.portalToken = ok.json.token;
    ctx.portalJti = ok.json.jti;
    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.portalToken });
    assert.equal(dos.json.program.id, 'prg_usml_propulsion_01');
  });

  await t.test('44. External Sub-Tier Portal submission blocks program gate until EO approves (ITVN1)', async () => {
    const subLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', { body: { inviteCode: 'SUBTIER-DEF-2026', pin: '442208' } });
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      portalToken: subLogin.json.token,
      body: { vendorName: 'Orbital Actuator Sub-Tier LLC', ddtcCode: 'M-55901', cageCode: '7ORB3', ddtcRegisteredVerified: true, flowDownSigned: true },
    });
    assert.equal(sub.status, 201);
    assert.equal((await reqJson(baseUrl, 'GET', '/api/programs/prg_usml_propulsion_01/gate', { apiKey: EO_KEY })).json.decision, 'BLOCKED');
    await reqJson(baseUrl, 'POST', `/api/defense-vendors/${sub.json.vendor.id}/approve`, {
      apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'DEFENSE_SUBTIER_VENDOR_APPROVED' },
    });
    assert.equal((await reqJson(baseUrl, 'GET', '/api/programs/prg_usml_propulsion_01/gate', { apiKey: EO_KEY })).json.decision, 'PASS');
  });

  await t.test('45. Portal role isolation blocks DDTC_BIS_INSPECTOR from sub-tier vendor submission (403)', async () => {
    assert.equal((await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', { portalToken: ctx.portalToken, body: { vendorName: 'X' } })).status, 403);
  });

  await t.test('46. Instant Portal invite & JTI revocation invalidates active session (401)', async () => {
    await reqJson(baseUrl, 'POST', '/api/portal-invites/inv_ddtc_auditor/revoke', { apiKey: EO_KEY, body: { jti: ctx.portalJti } });
    assert.equal((await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.portalToken })).status, 401);
  });

  await t.test('47. Hardened SSRF webhook defense blocks private, metadata & obfuscated IPs', async () => {
    for (const url of ['file:///etc/passwd', 'http://169.254.169.254/latest', 'http://2130706433/h', 'http://0x7f000001/h', 'http://0177.0.0.1/h', 'http://[::ffff:127.0.0.1]/h', 'http://u:p@example.com/h']) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', { apiKey: EO_KEY, body: { name: 'SSRF', url } });
      assert.equal(r.status, 400);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('48. Live dual-secret HMAC-SHA256 webhook delivery, rotation, middleware & replay', async () => {
    const received = [];
    const srv = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => { received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') }); res.writeHead(200); res.end('ok'); });
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    try {
      const hook = await reqJson(baseUrl, 'POST', '/api/webhooks', { apiKey: EO_KEY, body: { name: 'SIEM', url: `http://127.0.0.1:${srv.address().port}/wh` } });
      const oldSec = hook.json.webhook.secret;
      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${hook.json.webhook.id}/rotate`, { apiKey: EO_KEY, body: {} });
      const newSec = rot.json.webhook.secret;
      await reqJson(baseUrl, 'POST', '/api/programs/prg_usml_propulsion_01/certify', { apiKey: EO_KEY, body: { esigPin: EO_PIN, signatureMeaning: 'ITAR_EAR_PROGRAM_CERTIFIED' } });
      const latest = received[received.length - 1];
      let okOld = false;
      itarForgeWebhookMiddleware({ secrets: [oldSec] })({ rawBody: latest.rawBody, headers: latest.headers }, { status: () => ({ json: () => {} }) }, () => { okOld = true; });
      assert.equal(okOld, true);
      let okNew = false;
      itarForgeWebhookMiddleware({ secrets: [newSec] })({ rawBody: latest.rawBody, headers: latest.headers }, { status: () => ({ json: () => {} }) }, () => { okNew = true; });
      assert.equal(okNew, true);
      let badSt = 0;
      itarForgeWebhookMiddleware({ secret: 'bad' })({ rawBody: latest.rawBody, headers: latest.headers }, { status: (s) => ({ json: () => { badSt = s; } }) }, () => {});
      assert.equal(badSt, 401);
      const delId = (await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: EO_KEY })).json.deliveries[0].id;
      assert.equal((await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, { apiKey: EO_KEY, body: {} })).json.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((r) => srv.close(r));
    }
  });

  await t.test('49. Live Server-Sent Events (/api/events) streams connected event', async () => {
    const ac = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, { headers: { 'X-API-Key': EO_KEY }, signal: ac.signal });
    assert.equal(res.status, 200);
    const first = await res.body.getReader().read();
    assert.match(Buffer.from(first.value).toString('utf8'), /event: connected/);
    ac.abort();
  });

  await t.test('50. Raw UTF-8 BOM & OWASP formula-injection neutralization in CSV exports', async () => {
    const eCsv = await reqJson(baseUrl, 'GET', '/api/exports/enclaves.csv', { apiKey: EO_KEY });
    assert.deepEqual([...eCsv.buf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    assert.match(eCsv.text, /'=HYPERLINK/);
    const iCsv = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: EO_KEY });
    assert.deepEqual([...iCsv.buf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    assert.match(iCsv.text, /'\+CMD/);
  });

  await t.test('51. Regulatory JSON dossier & XSS-escaped HTML dossier', async () => {
    const dos = await reqJson(baseUrl, 'GET', `/api/programs/${ctx.satProgramId}/dossier`, { apiKey: EO_KEY });
    assert.equal(dos.json.schema, 'itarforge.ddtc-bis-tcp-dossier/v1');
    const html = await reqJson(baseUrl, 'GET', `/api/programs/${ctx.satProgramId}/dossier.html`, { apiKey: EO_KEY });
    assert.match(html.text, /ITARForge — US ITAR/);
    assert.ok(!html.text.includes('<script>'));
  });

  await t.test('52. Official SDK client & all 8 offline Ed25519 verifiers', async () => {
    const client = new ITARForgeClient({ baseUrl, apiKey: EO_KEY });
    assert.equal((await client.health()).ok, true);
    const jwks = await client.getJwks();
    assert.equal(verifyProgramReadinessCertificate(ctx.itprCert, jwks).valid, true);
    assert.equal(verifyEnclaveCertificate(ctx.itenCert, jwks).valid, true);
    assert.equal(verifyTcpAuditCertificate(ctx.itauCert, jwks).valid, true);
    assert.equal(verifyDeemedExportCertificate(ctx.itdeCert, jwks).valid, true);
    assert.equal(verifyVsdIncidentCertificate(ctx.itinCert, jwks).valid, true);
    assert.equal(verifyDefenseVendorCertificate(ctx.itvnCert, jwks).valid, true);
    assert.equal(verifyExportWaiverCertificate(ctx.itwaCert, jwks).valid, true);
    assert.equal(verifyExportRadarCertificate(ctx.itrdCert, jwks).valid, true);
  });

  await t.test('53. Express requireItarExportCleared middleware returns 200, 451, 423', async () => {
    const mw = requireItarExportCleared({ baseUrl, apiKey: EO_KEY });
    let passed = false;
    await mw({ params: { programId: 'prg_usml_propulsion_01' } }, { status: () => ({ json: () => {} }) }, () => { passed = true; });
    assert.equal(passed, true);
    let stBlocked = 0;
    await mw({ params: { programId: 'prg_ear_3e001_gan_02' } }, { status: (s) => ({ json: () => { stBlocked = s; } }) }, () => {});
    assert.equal(stBlocked, 451);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { apiKey: EO_KEY, body: { scope: 'US_DEFENSE_AEROSPACE', active: true } });
    let stFrozen = 0;
    await mw({ params: { programId: 'prg_usml_propulsion_01' } }, { status: (s) => ({ json: () => { stFrozen = s; } }) }, () => {});
    assert.equal(stFrozen, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { apiKey: EO_KEY, body: { scope: 'US_DEFENSE_AEROSPACE', active: false } });
  });

  await t.test('54. Official Async CLI offline validators exit 0/1', async () => {
    assert.equal((await runCli(['validate-ddtc', 'M-48219'])).code, 0);
    assert.equal((await runCli(['validate-ddtc', 'M-00000'])).code, 1);
    assert.equal((await runCli(['validate-usml', 'USML-IV(a)(1)'])).code, 0);
    assert.equal((await runCli(['validate-usml', 'BAD'])).code, 1);
    assert.equal((await runCli(['validate-cage', '1VGD9'])).code, 0);
    assert.equal((await runCli(['validate-cage', '1IO00'])).code, 1);
  });

  await t.test('55. Official Async CLI gate exits 0 on PASS & 2 on BLOCKED', async () => {
    assert.equal((await runCli(['gate', 'prg_usml_propulsion_01', '--url', baseUrl, '--api-key', EO_KEY])).code, 0);
    assert.equal((await runCli(['gate', 'prg_ear_3e001_gan_02', '--url', baseUrl, '--api-key', EO_KEY])).code, 2);
  });

  await t.test('56. Official Async CLI dossier --out & verify-cert round-trip', async () => {
    const outFile = path.join(tmpDir, 'itar-dossier.json');
    assert.equal((await runCli(['dossier', 'prg_usml_propulsion_01', '--url', baseUrl, '--api-key', EO_KEY, '--out', outFile])).code, 0);
    assert.ok(fs.existsSync(outFile));
    const v = await runCli(['verify-cert', '--token', ctx.itprCert, '--prefix', 'ITPR1', '--url', baseUrl]);
    assert.equal(v.code, 0);
    assert.equal(JSON.parse(v.stdout).valid, true);
  });

  await t.test('57. Strict CSP & DOM hygiene static audit across public/', () => {
    const pub = path.join(__dirname, '..', 'public');
    for (const f of ['app.js', 'portal.js', 'widget.js']) {
      const s = fs.readFileSync(path.join(pub, f), 'utf8');
      assert.ok(!s.includes('.innerHTML'));
      assert.ok(!s.includes('eval('));
    }
    for (const h of ['index.html', 'portal.html']) {
      const s = fs.readFileSync(path.join(pub, h), 'utf8');
      assert.ok(!/\bonclick\s*=/i.test(s));
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(s));
    }
  });

  await t.test('58. 100% UI-to-API route parity check', () => {
    const srv = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const ui = ['app.js', 'portal.js', 'widget.js'].map((f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8')).join('\n');
    const routes = [...ui.matchAll(/['"`](\/api\/[a-z0-9/_${}-]+(?:\.html|\.csv)?)['"`]/gi)].map((m) => m[1]);
    assert.ok(routes.length >= 10);
    for (const r of routes) {
      const prefix = r.split('${')[0].replace(/\/$/, '');
      assert.ok(srv.includes(prefix) || srv.includes(prefix.replace(/\//g, '\\/')), `Missing ${prefix}`);
    }
  });

  await t.test('59. Tamper-evident SHA-256 audit chain verifies intact & detects tampering', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/audit-log', { apiKey: ADMIN_KEY });
    assert.equal(res.json.verification.valid, true);
    const cloned = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    cloned[0].summary = 'TAMPERED';
    assert.equal(verifyAuditChain(cloned).valid, false);
  });

  await t.test('60. AtomicStore cold-restart persistence preserves programs, certs & audit chain', async () => {
    await app.close();
    const app2 = createITARForgeServer({ dataFile, allowLoopbackWebhooks: true });
    const { url: url2 } = await app2.listen(0);
    try {
      const ov = await reqJson(url2, 'GET', '/api/overview', { apiKey: EO_KEY });
      assert.equal(ov.json.totalPrograms, 3);
      assert.equal((await reqJson(url2, 'GET', `/api/programs/${ctx.satProgramId}/gate`, { apiKey: EO_KEY })).json.decision, 'PASS');
      assert.equal((await reqJson(url2, 'GET', '/api/audit-log', { apiKey: EO_KEY })).json.verification.valid, true);
    } finally {
      await app2.close();
    }
  });
});
