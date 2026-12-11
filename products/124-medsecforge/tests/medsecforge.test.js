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

const { createMedSecForgeServer } = require('../src/server');
const { DEMO_KEYS, DEMO_ESIG_PINS } = require('../src/seed');
const {
  validateFdaSubmissionId,
  validateUdiDi,
  validateMds2DocId,
  classifyDeviceLineScope,
  computeMedWatchClocks,
} = require('../src/medsec-engine');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  MedSecForgeClient,
  verifyDeviceLineCertificate,
  verifyIomtNodeCertificate,
  verifySbomPackageCertificate,
  verifyKevPatchCertificate,
  verifyMedWatchIncidentCertificate,
  verifySoupVendorCertificate,
  verifyMedSecWaiverCertificate,
  verifyMedSecRadarCertificate,
  requireMedicalDeviceCleared,
  medSecForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_DIR, 'bin', 'medsecforge.js');

async function reqJson(baseUrl, method, route, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (options.apiKey) headers['X-API-Key'] = options.apiKey;
  if (options.bearer) headers.Authorization = `Bearer ${options.bearer}`;
  if (options.body !== undefined && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: options.body !== undefined ? (typeof options.body === 'string' ? options.body : JSON.stringify(options.body)) : undefined,
  });
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, buf, text, json };
}

function rawHttpGet(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, method: 'GET', path: rawPath }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

function runCli(args, env = {}) {
  return execFileAsync(process.execPath, [CLI_PATH, ...args], {
    env: { ...process.env, ...env },
    timeout: 15000,
  }).then(
    (out) => ({ code: 0, stdout: out.stdout, stderr: out.stderr }),
    (err) => ({ code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' })
  );
}

test('MedSecForge — 60-Subtest End-to-End Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'medsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let instance = createMedSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  let port = instance.server.address().port;
  let baseUrl = `http://127.0.0.1:${port}`;

  // Shared fixtures across stateful progression
  let jwks = null;
  let createdDeviceId = null;
  let createdNodeId = null;
  let createdSbomId = null;
  let createdKevId = null;
  let createdIncidentId = null;
  let createdVendorId = null;
  let createdWaiverId = null;
  let createdRadarCert = null;
  let createdVaultId = null;
  let createdInvite = null;
  let portalToken = null;
  let portalJti = null;
  let webhookId = null;
  let webhookSecret = null;
  let webhookOldSecret = null;
  let webhookDeliveryId = null;
  let preRotationCert = null;

  t.after(async () => {
    try {
      await instance.close();
    } catch {
      // ignore
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & strict CSP / security headers', async () => {
    const res = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    assert.equal(res.json.product, 'MedSecForge');
    assert.match(res.headers.get('content-security-policy') || '', /script-src 'self'/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. Authoritative FDA CDRH Submission ID validator (510k, PMA, De Novo, HDE, IDE)', async () => {
    assert.equal(validateFdaSubmissionId('K251482').pathway, '510K');
    assert.equal(validateFdaSubmissionId('P240018/S004').pathway, 'PMA');
    assert.equal(validateFdaSubmissionId('P240018/S004').supplement, 'S004');
    assert.equal(validateFdaSubmissionId('DEN240019').pathway, 'DE_NOVO');
    assert.equal(validateFdaSubmissionId('H240008').pathway, 'HDE');
    assert.equal(validateFdaSubmissionId('G250112').pathway, 'IDE');
    assert.equal(validateFdaSubmissionId('K000000').valid, false);
    assert.equal(validateFdaSubmissionId('INVALID123').valid, false);
    const apiRes = await reqJson(baseUrl, 'POST', '/api/validators/fda', { body: { fdaSubmissionId: 'P240018' } });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.json.valid, true);
    assert.equal(apiRes.json.fdaClassDefault, 'CLASS_III');
  });

  await t.test('03. GS1 GTIN-14 Mod-10 check-digit & HIBCC UDI-DI validator', async () => {
    const g1 = validateUdiDi('00884838091238');
    assert.equal(g1.valid, true);
    assert.equal(g1.agency, 'GS1');
    const gBad = validateUdiDi('00884838091239');
    assert.equal(gBad.valid, false);
    assert.match(gBad.reason, /check-digit mismatch/i);
    assert.equal(validateUdiDi('00000000000000').valid, false);
    const h1 = validateUdiDi('+H421CARDIOICD91');
    assert.equal(h1.valid, true);
    assert.equal(h1.agency, 'HIBCC');
    const apiRes = await reqJson(baseUrl, 'POST', '/api/validators/udi', { body: { udiDi: '00884838094567' } });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.json.valid, true);
  });

  await t.test('04. HIMSS/NEMA HN 1-2019 MDS2 Document ID validator', async () => {
    assert.equal(validateMds2DocId('MDS2-2026-VITALFLOW-0014').valid, true);
    assert.equal(validateMds2DocId('MDS2-2015-OLD-0001').valid, false);
    assert.equal(validateMds2DocId('MDS2-2026-OEM-0000').valid, false);
    const apiRes = await reqJson(baseUrl, 'POST', '/api/validators/mds2', { body: { mds2DocId: 'MDS2-2026-CARDIO-0042' } });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.json.valid, true);
  });

  await t.test('05. Exact BigInt USD-cent statutory & clinical diversion exposure math', async () => {
    const c3 = classifyDeviceLineScope({ fdaSubmissionId: 'P240018', deployedHospitalUnits: 100, estimatedDowntimeHours: 24 });
    assert.equal(c3.fdaDeviceClass, 'CLASS_III');
    // 35,000,000 + (4,500,000 * 24 = 108,000,000) + (85,000 * 100 = 8,500,000) = 151,500,000 cents = $1,515,000.00
    assert.equal(c3.financialExposure.totalExposureUsdCents, '151500000');
    assert.equal(c3.financialExposure.totalExposureFormatted, '$1,515,000.00');
    const c2 = classifyDeviceLineScope({ fdaSubmissionId: 'K251482', deployedHospitalUnits: 10, estimatedDowntimeHours: 10 });
    assert.equal(c2.fdaDeviceClass, 'CLASS_II');
    // 14,000,000 + 18,000,000 + 275,000 = 32,275,000 cents = $322,750.00
    assert.equal(c2.financialExposure.totalExposureUsdCents, '32275000');
  });

  await t.test('06. Auth & RBAC enforcement (401 unauth, 403 auditor write, 403 biomed approve)', async () => {
    const unauth = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);
    const audWrite = await reqJson(baseUrl, 'POST', '/api/devices', {
      apiKey: DEMO_KEYS.AUDITOR,
      body: { name: 'Blocked', fdaSubmissionId: 'K259999', udiDi: '00884838094567', mds2DocId: 'MDS2-2026-AUD-0001' },
    });
    assert.equal(audWrite.status, 403);
    const bioApprove = await reqJson(baseUrl, 'POST', '/api/iomt-nodes/node_cardiac_hub01/approve', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: { esigPin: '524101', signatureMeaning: 'IOMT_SEGMENTATION_NODE_APPROVED' },
    });
    assert.equal(bioApprove.status, 403);
  });

  await t.test('07. Care-Domain scope isolation (ICU liaison cannot access Cardiac ICD)', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: DEMO_KEYS.CARE_DOMAIN_LIAISON });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalDeviceLines, 1);
    assert.equal(ov.json.deviceLines[0].id, 'dev_icu_pump');
    const cross = await reqJson(baseUrl, 'GET', '/api/devices/dev_cardiac_icd/gate', {
      apiKey: DEMO_KEYS.CARE_DOMAIN_LIAISON,
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'CARE_DOMAIN_FORBIDDEN');
  });

  await t.test('08. Prototype pollution guard blocks __proto__, constructor, prototype', async () => {
    const raw = '{"name":"Evil","__proto__":{"polluted":true}}';
    const res = await reqJson(baseUrl, 'POST', '/api/devices', { apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER, body: raw });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('09. Register new Connected Medical Device Line auto-provisions 12 mandatory controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/devices', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        name: 'NeuroScan 3T Connected MRI Console',
        manufacturerName: 'ClearImage MedTech',
        fdaSubmissionId: 'DEN250112',
        udiDi: '00884838094567',
        mds2DocId: 'MDS2-2026-CLEARIMG-0021',
        careDomain: 'DIAGNOSTIC_IMAGING_PACS',
        deployedHospitalUnits: 85,
      },
    });
    assert.equal(res.status, 201);
    createdDeviceId = res.json.id;
    const ctrls = await reqJson(baseUrl, 'GET', `/api/controls?deviceLineId=${createdDeviceId}`, {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
    });
    assert.equal(ctrls.json.controls.length, 12);
  });

  await t.test('10. Reject malformed FDA ID, bad GS1 check digit, invalid MDS2 & careDomain (400)', async () => {
    const badFda = await reqJson(baseUrl, 'POST', '/api/devices', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: { fdaSubmissionId: 'BAD', udiDi: '00884838094567', mds2DocId: 'MDS2-2026-OEM-0001' },
    });
    assert.equal(badFda.status, 400);
    assert.equal(badFda.json.code, 'INVALID_FDA_SUBMISSION_ID');

    const badUdi = await reqJson(baseUrl, 'POST', '/api/devices', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: { fdaSubmissionId: 'K251111', udiDi: '00884838094560', mds2DocId: 'MDS2-2026-OEM-0001' },
    });
    assert.equal(badUdi.status, 400);
    assert.equal(badUdi.json.code, 'INVALID_UDI_DI');

    const badMds2 = await reqJson(baseUrl, 'POST', '/api/devices', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: { fdaSubmissionId: 'K251111', udiDi: '00884838094567', mds2DocId: 'MDS2-1999-OEM-0001' },
    });
    assert.equal(badMds2.status, 400);
    assert.equal(badMds2.json.code, 'INVALID_MDS2_DOC_ID');

    const badDom = await reqJson(baseUrl, 'POST', '/api/devices', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: { fdaSubmissionId: 'K251111', udiDi: '00884838094567', mds2DocId: 'MDS2-2026-OEM-0001', careDomain: 'NOPE' },
    });
    assert.equal(badDom.status, 400);
    assert.equal(badDom.json.code, 'INVALID_CARE_DOMAIN');
  });

  await t.test('11. Baseline gate: seeded dev_icu_pump PASS, dev_cardiac_icd BLOCKED', async () => {
    const g1 = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(g1.status, 200);
    assert.equal(g1.json.decision, 'PASS');
    const g2 = await reqJson(baseUrl, 'GET', '/api/devices/dev_cardiac_icd/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(g2.status, 200);
    assert.equal(g2.json.decision, 'BLOCKED');
    assert.ok(g2.json.blockers.length >= 5);
  });

  await t.test('12. Verify seeded MSDL1 certificate offline via /.well-known/jwks.json', async () => {
    const jwksRes = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwksRes.status, 200);
    jwks = jwksRes.json;
    const devRes = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump', { apiKey: DEMO_KEYS.AUDITOR });
    preRotationCert = devRes.json.certificateToken;
    const verified = verifyDeviceLineCertificate(preRotationCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.deviceLineId, 'dev_icu_pump');
  });

  await t.test('13. Register Hospital IoMT Node & evaluate segmentation/hardening failures', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/iomt-nodes', {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {
        deviceLineId: createdDeviceId,
        name: 'MRI Suite-2 Console (Self-Created Test)',
        vlanSegment: 'VLAN-99-RADIOLOGY',
        dedicatedIomtVlanIsolated: true,
        zeroDirectInternetRoute: true,
        tls13ClinicalTelemetry: true,
        signedSecureBootEnabled: true,
        zeroHardcodedCredentials: true,
        sbomSha256: sha256Hex('mri-console-sbom'),
      },
    });
    assert.equal(res.status, 201);
    createdNodeId = res.json.id;
    assert.equal(res.json.evaluation.compliant, true);
  });

  await t.test('14. Dual-Control SoD violation blocks self-approval (403)', async () => {
    const selfApp = await reqJson(baseUrl, 'POST', `/api/iomt-nodes/${createdNodeId}/approve`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER, signatureMeaning: 'IOMT_SEGMENTATION_NODE_APPROVED' },
    });
    assert.equal(selfApp.status, 403);
    assert.equal(selfApp.json.code, 'DUAL_CONTROL_SOD_VIOLATION');
  });

  await t.test('15. 2FA e-Sig wrong PIN (401) & invalid signatureMeaning (400)', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/iomt-nodes/${createdNodeId}/approve`, {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { esigPin: '999999', signatureMeaning: 'IOMT_SEGMENTATION_NODE_APPROVED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

    const badMeaning = await reqJson(baseUrl, 'POST', `/api/iomt-nodes/${createdNodeId}/approve`, {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { esigPin: DEMO_ESIG_PINS.HOSPITAL_CISO, signatureMeaning: 'WRONG_MEANING' },
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('16. Atomic state preservation on 409 rejection during IoMT node approval', async () => {
    const badUpdate = await reqJson(baseUrl, 'POST', '/api/iomt-nodes/node_cardiac_hub01/approve', {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {
        esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER,
        signatureMeaning: 'IOMT_SEGMENTATION_NODE_APPROVED',
        vlanSegment: 'SHOULD-NOT-MUTATE-ON-409',
        dedicatedIomtVlanIsolated: true,
        // still missing zeroDirectInternetRoute and zeroHardcodedCredentials!
      },
    });
    assert.equal(badUpdate.status, 409);
    assert.equal(badUpdate.json.code, 'IOMT_NODE_NON_COMPLIANT');
    const listRes = await reqJson(baseUrl, 'GET', '/api/iomt-nodes?deviceLineId=dev_cardiac_icd', {
      apiKey: DEMO_KEYS.AUDITOR,
    });
    assert.equal(listRes.json.iomtNodes[0].vlanSegment, 'SHARED-CLINICAL-LAN-PENDING');
    assert.equal(listRes.json.iomtNodes[0].dedicatedIomtVlanIsolated, false);
  });

  await t.test('17. Dual-Control + 2FA e-Sig IoMT node approval issues offline-verifiable MSND1 cert', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/iomt-nodes/${createdNodeId}/approve`, {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { esigPin: DEMO_ESIG_PINS.HOSPITAL_CISO, signatureMeaning: 'IOMT_SEGMENTATION_NODE_APPROVED' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.approvalStatus, 'APPROVED');
    const v = verifyIomtNodeCertificate(ok.json.certificateToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.nodeId, createdNodeId);
  });

  await t.test('18. Premarket FDA §524B eSTAR SBOM non-compliant rejection (unmitigated KEV / bad format -> 409)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/sbom-packages', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        deviceLineId: createdDeviceId,
        title: 'MRI Console Draft SBOM',
        sbomFormat: 'CSV_LEGACY',
        mds2Current: false,
        spdfThreatModelComplete: false,
        zeroUnmitigatedCisaKev: false,
        openCriticalCves: 2,
        daysSincePenTest: 400,
        estarBundleSha256: 'not-a-sha256',
      },
    });
    assert.equal(sub.status, 201);
    createdSbomId = sub.json.id;
    assert.equal(sub.json.evaluation.compliant, false);
    const rej = await reqJson(baseUrl, 'POST', `/api/sbom-packages/${createdSbomId}/approve`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER, signatureMeaning: 'ESTAR_SBOM_MDS2_PACKAGE_APPROVED' },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'SBOM_ESTAR_NON_COMPLIANT');
  });

  await t.test('19. Dual-Control + 2FA e-Sig eSTAR SBOM approval issues offline-verifiable MSSB1 cert', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/sbom-packages/${createdSbomId}/approve`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {
        esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER,
        signatureMeaning: 'ESTAR_SBOM_MDS2_PACKAGE_APPROVED',
        sbomFormat: 'CYCLONEDX_1_6',
        mds2Current: true,
        spdfThreatModelComplete: true,
        zeroUnmitigatedCisaKev: true,
        openCriticalCves: 0,
        daysSincePenTest: 20,
        estarBundleSha256: sha256Hex('mri-estar-sbom-final-v2026'),
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.approvalStatus, 'APPROVED');
    const v = verifySbomPackageCertificate(ok.json.certificateToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.sbomPackageId, createdSbomId);
  });

  await t.test('20. FDA §524B Hard Block (403): CISA KEV with uncontrolled patient harm & no signed patch', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/kev-patches', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        deviceLineId: createdDeviceId,
        cveId: 'CVE-2026-99101',
        affectedComponent: 'DICOM TLS Stack',
        cvssScore: 9.8,
        cisaKevListed: true,
        uncontrolledPatientHarm: true,
        remediationDays: 10,
        exploitabilityAssessed: true,
        compensatingControlPublished: true,
        signedPatchVerified: false,
      },
    });
    assert.equal(sub.status, 201);
    createdKevId = sub.json.id;
    const hardBlock = await reqJson(baseUrl, 'POST', `/api/kev-patches/${createdKevId}/approve`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER, signatureMeaning: 'TPLC_KEV_PATCH_ADVISORY_APPROVED' },
    });
    assert.equal(hardBlock.status, 403);
    assert.equal(hardBlock.json.code, 'CISA_KEV_UNCONTROLLED_PATIENT_HARM');
  });

  await t.test('21. TPLC 30-day CISA KEV remediation SLA breach rejected (409)', async () => {
    const slaFail = await reqJson(baseUrl, 'POST', `/api/kev-patches/${createdKevId}/approve`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {
        esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER,
        signatureMeaning: 'TPLC_KEV_PATCH_ADVISORY_APPROVED',
        signedPatchVerified: true,
        patchArtifactSha256: sha256Hex('mri-kev-patch-signed'),
        remediationDays: 45,
      },
    });
    assert.equal(slaFail.status, 409);
    assert.equal(slaFail.json.code, 'KEV_PATCH_NON_COMPLIANT');
  });

  await t.test('22. Dual-Control + 2FA e-Sig TPLC KEV patch approval issues offline-verifiable MSKV1 cert', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/kev-patches/${createdKevId}/approve`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {
        esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER,
        signatureMeaning: 'TPLC_KEV_PATCH_ADVISORY_APPROVED',
        signedPatchVerified: true,
        patchArtifactSha256: sha256Hex('mri-kev-patch-signed-ed25519'),
        remediationDays: 12,
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.approvalStatus, 'APPROVED');
    const v = verifyKevPatchCertificate(ok.json.certificateToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.cveId, 'CVE-2026-99101');
  });

  await t.test('23. Statutory Non-Waivable Guard (403) blocks waiving MED-524B-1, MED-TPLC-1, MED-INC-1', async () => {
    for (const code of ['MED-524B-1', 'MED-TPLC-1', 'MED-INC-1']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
        body: { deviceLineId: createdDeviceId, controlCode: code, compensatingControl: 'Attempted bypass' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'STATUTORY_NON_WAIVABLE');
    }
  });

  await t.test('24. Non-statutory control waiver (MED-MDR-2) dual-control approved -> MSWA1 cert satisfies gate', async () => {
    const reqWav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        deviceLineId: createdDeviceId,
        controlCode: 'MED-MDR-2',
        compensatingControl: 'Physical MRI console smartcard + NAC jump-host isolation for 30 days',
        durationDays: 30,
      },
    });
    assert.equal(reqWav.status, 201);
    createdWaiverId = reqWav.json.id;
    const appWav = await reqJson(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { esigPin: DEMO_ESIG_PINS.HOSPITAL_CISO, signatureMeaning: 'CLINICAL_COMPENSATING_WAIVER_APPROVED' },
    });
    assert.equal(appWav.status, 200);
    const v = verifyMedSecWaiverCertificate(appWav.json.certificateToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.controlCode, 'MED-MDR-2');
  });

  await t.test('25. Passing remaining 11 controls on new device line flips gate from BLOCKED to PASS (with waiver on MED-MDR-2)', async () => {
    const ctrls = await reqJson(baseUrl, 'GET', `/api/controls?deviceLineId=${createdDeviceId}`, {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
    });
    for (const c of ctrls.json.controls) {
      if (c.code === 'MED-MDR-2') continue; // covered by active MSWA1 waiver!
      const p = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
        body: { status: 'PASSED', evidenceNote: 'Verified in SPDF audit' },
      });
      assert.equal(p.status, 200);
    }
    const gate = await reqJson(baseUrl, 'GET', `/api/devices/${createdDeviceId}/gate`, { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.controlsPassed, 12);
  });

  await t.test('26. Certify newly cleared device line (MSDL1); blocked device cannot certify (409)', async () => {
    const blockedCert = await reqJson(baseUrl, 'POST', '/api/devices/dev_cardiac_icd/certify', {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER, signatureMeaning: 'FDA_524B_DEVICE_LINE_CERTIFIED' },
    });
    assert.equal(blockedCert.status, 409);

    const cert = await reqJson(baseUrl, 'POST', `/api/devices/${createdDeviceId}/certify`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER, signatureMeaning: 'FDA_524B_DEVICE_LINE_CERTIFIED' },
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.certificationStatus, 'CERTIFIED');
    const v = verifyDeviceLineCertificate(cert.json.certificateToken, jwks);
    assert.equal(v.valid, true);
  });

  await t.test('27. Opening CRITICAL clinical cyber incident flips dev_icu_pump PASS -> BLOCKED & computes 24h/5d/30d clocks', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        deviceLineId: 'dev_icu_pump',
        category: 'WIRELESS_INFUSION_SPOOFING',
        severity: 'CRITICAL',
        title: 'Anomalous wireless infusion telemetry beacon in ICU Wing-B',
        remedialActionRequired: true,
        clinicalContainmentVerified: false,
      },
    });
    assert.equal(inc.status, 201);
    createdIncidentId = inc.json.id;
    assert.equal(inc.json.clocks.hisac24hStatus, 'PENDING');
    assert.equal(inc.json.clocks.fda5DayMdrStatus, 'PENDING');
    assert.equal(inc.json.clocks.fda30DayMedWatchStatus, 'PENDING');
    const gate = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'ACTIVE_CLINICAL_CYBER_INCIDENT'));
  });

  await t.test('28. Closing incident without clinical containment verification fails (409)', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/incidents/${createdIncidentId}/close`, {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { esigPin: DEMO_ESIG_PINS.HOSPITAL_CISO, signatureMeaning: 'MEDWATCH_HISAC_INCIDENT_CLOSED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'CLINICAL_CONTAINMENT_REQUIRED');
  });

  await t.test('29. Dual-Control + 2FA e-Sig incident closure issues MSIN1 cert & restores gate to PASS', async () => {
    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${createdIncidentId}/close`, {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: {
        esigPin: DEMO_ESIG_PINS.HOSPITAL_CISO,
        signatureMeaning: 'MEDWATCH_HISAC_INCIDENT_CLOSED',
        clinicalContainmentVerified: true,
      },
    });
    assert.equal(closed.status, 200);
    assert.equal(closed.json.status, 'CLOSED');
    assert.equal(closed.json.clocks.hisac24hStatus, 'NOTIFIED');
    assert.equal(closed.json.clocks.fda5DayMdrStatus, 'FILED');
    const v = verifyMedWatchIncidentCertificate(closed.json.certificateToken, jwks);
    assert.equal(v.valid, true);
    const gate = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('30. Overdue 24h H-ISAC & 5-day FDA MDR statutory clock math verified', async () => {
    const oldTs = new Date(Date.now() - 150 * 3600 * 1000).toISOString();
    const clocks = computeMedWatchClocks({ detectedAt: oldTs, severity: 'CRITICAL', remedialActionRequired: true });
    assert.equal(clocks.hisac24hStatus, 'OVERDUE');
    assert.equal(clocks.fda5DayMdrStatus, 'OVERDUE');
    assert.equal(clocks.anyOverdue, true);
  });

  await t.test('31. SOUP component vendor lifecycle: pending blocks gate -> dual-control approval issues MSSP1 & restores PASS', async () => {
    const vRes = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        deviceLineId: 'dev_icu_pump',
        vendorName: 'MedWifi Stack Labs LLC',
        componentCategory: 'BLE_WIFI_STACK_SOUP',
        mds2DocId: 'MDS2-2026-MEDWIFI-0007',
        sbomFlowDownVerified: true,
      },
    });
    assert.equal(vRes.status, 201);
    createdVendorId = vRes.json.id;
    const gBlocked = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gBlocked.json.decision, 'BLOCKED');

    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${createdVendorId}/approve`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER, signatureMeaning: 'SOUP_COMPONENT_VENDOR_APPROVED' },
    });
    assert.equal(app.status, 200);
    const ver = verifySoupVendorCertificate(app.json.certificateToken, jwks);
    assert.equal(ver.valid, true);
    const gPass = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('32. Governance Clinical Deployment Freeze transitions gate to FROZEN and unfreeze restores PASS', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { scope: 'ICU_INFUSION_THERAPY', reason: 'CISA Emergency Medical Telemetry Hold' },
    });
    assert.equal(frz.status, 200);
    const gFrz = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gFrz.json.decision, 'FROZEN');

    const unfrz = await reqJson(baseUrl, 'POST', '/api/governance/unfreeze', {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { scope: 'ICU_INFUSION_THERAPY' },
    });
    assert.equal(unfrz.status, 200);
    const gPass = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('33. Continuous Clinical Cyber Radar sweep emits offline-verifiable MSRD1 certificate', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER, body: {} });
    assert.equal(res.status, 200);
    createdRadarCert = res.json.certificateToken;
    const v = verifyMedSecRadarCertificate(createdRadarCert, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.totalDeviceLines, 3);
  });

  await t.test('34. Dual-Key Ed25519 JWKS rotation preserves old certs (PREVIOUS) & signs new certs with ACTIVE kid', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    jwks = rot.json.jwks;
    assert.equal(verifyDeviceLineCertificate(preRotationCert, jwks).valid, true);
    const radar2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER, body: {} });
    const v2 = verifyMedSecRadarCertificate(radar2.json.certificateToken, jwks);
    assert.equal(v2.valid, true);
    assert.equal(v2.header.kid, rot.json.activeKid);
  });

  await t.test('35. Tampered Ed25519 certificate payload rejected offline and via API', async () => {
    const parts = preRotationCert.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA.${parts[3]}`;
    assert.equal(verifyDeviceLineCertificate(tampered, jwks).valid, false);
    const apiVer = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      body: { token: tampered, expectedPrefix: 'MSDL1' },
    });
    assert.equal(apiVer.json.valid, false);
  });

  await t.test('36. 10-Year AES-256-GCM AAD Vault store (120m floor) & authenticated decryption', async () => {
    const storeRes = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {
        deviceLineId: 'dev_icu_pump',
        careDomain: 'ICU_INFUSION_THERAPY',
        artifactType: 'FDA_524B_PENTEST_REPORT',
        title: 'Independent Medical Device PenTest 2026',
        content: 'CONFIDENTIAL_FDA_524B_PENTEST_PASS_ZERO_KEV',
        retentionMonths: 24, // must be clamped up to 120-month statutory floor!
      },
    });
    assert.equal(storeRes.status, 201);
    assert.equal(storeRes.json.retentionMonths, 120);
    createdVaultId = storeRes.json.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/decrypt`, {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL_FDA_524B_PENTEST_PASS_ZERO_KEV');
  });

  await t.test('37. Vault KEK rotation rewraps DEKs & preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);
    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/decrypt`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.kekId, rot.json.newKekId);
  });

  await t.test('38. Vault AES-256-GCM ciphertext tamper detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const st = instance.store.getState();
    const rec = st.vault.records.find((r) => r.id === createdVaultId);
    const orig = rec.ciphertextHex;
    rec.ciphertextHex = (orig.startsWith('00') ? 'ff' : '00') + orig.slice(2);
    const tampered = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/decrypt`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {},
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rec.ciphertextHex = orig;
  });

  await t.test('39. Vault FDA Legal Hold (409), 10-yr retention floor (409), and crypto-shredding (410)', async () => {
    await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/legal-hold`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { legalHold: true, reason: 'FDA CDRH Inspection Hold' },
    });
    const blockedHold = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { overrideRetention: true },
    });
    assert.equal(blockedHold.status, 409);
    assert.equal(blockedHold.json.code, 'VAULT_LEGAL_HOLD');

    await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/legal-hold`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { legalHold: false },
    });
    const blockedRet = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {},
    });
    assert.equal(blockedRet.status, 409);
    assert.equal(blockedRet.json.code, 'VAULT_RETENTION_ACTIVE');

    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { overrideRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const gone = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/decrypt`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {},
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_SHREDDED');
  });

  await t.test('40. External Portal Invite creation & Salted-Scrypt PIN authentication (MSXP1)', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { deviceLineId: 'dev_icu_pump', audience: 'FDA_CDRH_REVIEWER', recipientName: 'Dr. FDA Reviewer', pin: '654321' },
    });
    assert.equal(inv.status, 201);
    createdInvite = inv.json;

    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/authenticate', {
      body: { inviteId: createdInvite.id, pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const okAuth = await reqJson(baseUrl, 'POST', '/api/portal/authenticate', {
      body: { inviteId: createdInvite.id, pin: '654321' },
    });
    assert.equal(okAuth.status, 200);
    assert.ok(okAuth.json.token.startsWith('MSXP1.'));
    portalToken = okAuth.json.token;
    portalJti = okAuth.json.jti;
  });

  await t.test('41. Zero-Leakage External Portal view exposes clinical posture with ZERO internal secrets', async () => {
    const view = await reqJson(baseUrl, 'GET', '/api/portal/view', { bearer: portalToken });
    assert.equal(view.status, 200);
    assert.equal(view.json.deviceLine.fdaSubmissionId, 'K251482');
    assert.equal(view.json.gate.decision, 'PASS');
    assert.equal(view.text.includes('keyHash'), false);
    assert.equal(view.text.includes('esigPinHash'), false);
    assert.equal(view.text.includes('ciphertextHex'), false);
    assert.equal(view.text.includes('portalSecret'), false);
  });

  await t.test('42. External Portal SOUP vendor submission blocks gate until PSIRT dual-control approves -> restores PASS', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      bearer: portalToken,
      body: { vendorName: 'External Crypto SOUP Corp', mds2DocId: 'MDS2-2026-EXTCRYP-0005', sbomFlowDownVerified: true },
    });
    assert.equal(sub.status, 201);
    const gBlocked = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gBlocked.json.decision, 'BLOCKED');

    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${sub.json.id}/approve`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { esigPin: DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER, signatureMeaning: 'SOUP_COMPONENT_VENDOR_APPROVED' },
    });
    assert.equal(app.status, 200);
    const gRestored = await reqJson(baseUrl, 'GET', '/api/devices/dev_icu_pump/gate', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(gRestored.json.decision, 'PASS');
  });

  await t.test('43. External Portal JTI revocation & invite revocation immediately return 401', async () => {
    const revJti = await reqJson(baseUrl, 'POST', '/api/portal/jti/revoke', {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: { jti: portalJti },
    });
    assert.equal(revJti.status, 200);
    const blocked = await reqJson(baseUrl, 'GET', '/api/portal/view', { bearer: portalToken });
    assert.equal(blocked.status, 401);

    const revInv = await reqJson(baseUrl, 'POST', `/api/portal/invites/${createdInvite.id}/revoke`, {
      apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
      body: {},
    });
    assert.equal(revInv.status, 200);
    const loginBlocked = await reqJson(baseUrl, 'POST', '/api/portal/authenticate', {
      body: { inviteId: createdInvite.id, pin: '654321' },
    });
    assert.equal(loginBlocked.status, 401);
  });

  await t.test('44. SSRF Webhook Hardening blocks private IPs, metadata, creds, and obfuscated decimal IP', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.5/hook',
      'http://2130706433/hook',
      'http://[fd00::1]/hook',
      'http://user:pass@example.com/hook',
      'http://metadata.google.internal/hook',
      'file:///etc/passwd',
    ];
    for (const u of badUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
        body: { name: 'SSRF Test', url: u },
      });
      assert.equal(r.status, 400, `Expected SSRF block for ${u}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('45. Real Loopback Webhook Delivery, Dual-Secret HMAC Rotation, Replay & Express Middleware', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const recvPort = receiver.address().port;
    try {
      const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
        body: { name: 'H-ISAC Receiver', url: `http://127.0.0.1:${recvPort}/hook`, events: ['*'] },
      });
      assert.equal(wh.status, 201);
      webhookId = wh.json.id;
      webhookOldSecret = wh.json.secret;

      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate-secret`, {
        apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
        body: {},
      });
      assert.equal(rot.status, 200);
      webhookSecret = rot.json.secret;

      await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER, body: {} });
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      assert.equal(last.headers['x-medsecforge-event'], 'radar.completed');

      // Verify both new AND old secret pass medSecForgeWebhookMiddleware during grace window
      for (const sec of [webhookSecret, webhookOldSecret]) {
        let nextCalled = false;
        const mw = medSecForgeWebhookMiddleware({ secret: sec });
        mw({ headers: last.headers, rawBody: last.rawBody }, { status: () => ({ json: () => {} }) }, () => { nextCalled = true; });
        assert.equal(nextCalled, true);
      }

      // Wrong secret fails with 401
      let errStatus = 0;
      const badMw = medSecForgeWebhookMiddleware({ secret: 'whsec_wrong' });
      badMw({ headers: last.headers, rawBody: last.rawBody }, { status: (s) => ({ json: () => { errStatus = s; } }) }, () => {});
      assert.equal(errStatus, 401);

      const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER });
      webhookDeliveryId = whList.json.deliveries[0].id;
      const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${webhookDeliveryId}/replay`, {
        apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER,
        body: {},
      });
      assert.equal(replayed.status, 200);
      assert.equal(replayed.json.status, 'DELIVERED');
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('46. Real-Time SSE stream receives connected & live radar.completed event', async () => {
    const controller = new AbortController();
    const ssePromise = fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': DEMO_KEYS.PRODUCT_SECURITY_OFFICER },
      signal: controller.signal,
    }).then(async (res) => {
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        if (buf.includes('event: radar.completed')) {
          controller.abort();
          return buf;
        }
      }
      return buf;
    });

    await new Promise((r) => setTimeout(r, 80));
    await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER, body: {} });
    const streamText = await ssePromise;
    assert.match(streamText, /event: connected/);
    assert.match(streamText, /event: radar\.completed/);
  });

  await t.test('47. IoMT Nodes CSV export has raw UTF-8 BOM (0xEF 0xBB 0xBF) & OWASP formula neutralization', async () => {
    await reqJson(baseUrl, 'POST', '/api/iomt-nodes', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        deviceLineId: 'dev_cardiac_icd',
        name: '=HYPERLINK("http://evil.example","Click")',
        vlanSegment: '+SUM(1,2)',
        sbomSha256: sha256Hex('formula-test'),
      },
    });
    const res = await reqJson(baseUrl, 'GET', '/api/exports/iomt-nodes.csv', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(res.status, 200);
    assert.equal(res.buf[0], 0xef);
    assert.equal(res.buf[1], 0xbb);
    assert.equal(res.buf[2], 0xbf);
    assert.ok(res.text.includes("'=HYPERLINK"));
    assert.ok(res.text.includes("'+SUM(1,2)"));
  });

  await t.test('48. Incidents CSV export has raw UTF-8 BOM (0xEF 0xBB 0xBF) & OWASP formula neutralization', async () => {
    await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        deviceLineId: 'dev_cardiac_icd',
        severity: 'LOW',
        title: '@CMD|"/C calc"!A0',
        clinicalContainmentVerified: true,
      },
    });
    const res = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(res.status, 200);
    assert.equal(res.buf[0], 0xef);
    assert.equal(res.buf[1], 0xbb);
    assert.equal(res.buf[2], 0xbf);
    assert.ok(res.text.includes("'@CMD"));
  });

  await t.test('49. JSON Dossier bundle & XSS-escaped printable A4 HTML Dossier', async () => {
    const xssDev = await reqJson(baseUrl, 'POST', '/api/devices', {
      apiKey: DEMO_KEYS.CLINICAL_BIOMED_ENGINEER,
      body: {
        name: 'Infusion <script>alert(1)</script> Pro',
        manufacturerName: 'SafeMed',
        fdaSubmissionId: 'K258881',
        udiDi: '00884838094567',
        mds2DocId: 'MDS2-2026-SAFEMED-0009',
        careDomain: 'ICU_INFUSION_THERAPY',
      },
    });
    const jsonDos = await reqJson(baseUrl, 'GET', `/api/devices/${xssDev.json.id}/dossier`, { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(jsonDos.status, 200);
    assert.equal(jsonDos.json.schema, 'medsecforge.fda-524b-mdr-dossier/v1');

    const htmlDos = await reqJson(baseUrl, 'GET', `/api/devices/${xssDev.json.id}/dossier.html`, { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(htmlDos.status, 200);
    assert.equal(htmlDos.text.includes('<script>alert(1)</script>'), false);
    assert.ok(htmlDos.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });

  await t.test('50. Public Posture telemetry endpoint & 1-Line Shadow-DOM Widget script', async () => {
    const pub = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.product, 'MedSecForge');
    const widget = await reqJson(baseUrl, 'GET', '/widget.js');
    assert.equal(widget.status, 200);
    assert.ok(widget.text.includes('attachShadow'));
  });

  await t.test('51. Official Zero-Dependency SDK (MedSecForgeClient) end-to-end calls', async () => {
    const client = new MedSecForgeClient({ baseUrl, apiKey: DEMO_KEYS.PRODUCT_SECURITY_OFFICER });
    const h = await client.health();
    assert.equal(h.product, 'MedSecForge');
    const ov = await client.getOverview();
    assert.ok(ov.totalDeviceLines >= 4);
    const gate = await client.evaluateGate('dev_icu_pump');
    assert.equal(gate.decision, 'PASS');
  });

  await t.test('52. Express Gate Middleware requireMedicalDeviceCleared returns 200 (PASS), 451 (BLOCKED), 423 (FROZEN)', async () => {
    const mw = requireMedicalDeviceCleared({ baseUrl, apiKey: DEMO_KEYS.AUDITOR });

    const runMw = (deviceLineId) =>
      new Promise((resolve) => {
        const req = { params: { deviceLineId } };
        const res = {
          status(code) {
            return { json: (body) => resolve({ status: code, body }) };
          },
        };
        mw(req, res, () => resolve({ status: 200, gate: req.medSecGate }));
      });

    assert.equal((await runMw('dev_icu_pump')).status, 200);
    assert.equal((await runMw('dev_cardiac_icd')).status, 451);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { scope: 'ICU_INFUSION_THERAPY', reason: 'Middleware 423 verification' },
    });
    assert.equal((await runMw('dev_icu_pump')).status, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/unfreeze', {
      apiKey: DEMO_KEYS.HOSPITAL_CISO,
      body: { scope: 'ICU_INFUSION_THERAPY' },
    });
  });

  await t.test('53. Official Async CLI offline validators (validate-fda, validate-udi, validate-mds2)', async () => {
    const okFda = await runCli(['validate-fda', 'K251482']);
    assert.equal(okFda.code, 0);
    const badFda = await runCli(['validate-fda', 'BAD']);
    assert.equal(badFda.code, 1);

    const okUdi = await runCli(['validate-udi', '00884838091238']);
    assert.equal(okUdi.code, 0);
    const badUdi = await runCli(['validate-udi', '00884838091230']);
    assert.equal(badUdi.code, 1);

    const okMds2 = await runCli(['validate-mds2', 'MDS2-2026-VITALFLOW-0014']);
    assert.equal(okMds2.code, 0);
  });

  await t.test('54. Official Async CLI online commands (health, gate PASS/BLOCKED, dossier --out, verify-cert)', async () => {
    const h = await runCli(['health', '--url', baseUrl]);
    assert.equal(h.code, 0);
    assert.equal(JSON.parse(h.stdout).product, 'MedSecForge');

    const gPass = await runCli(['gate', 'dev_icu_pump', '--url', baseUrl, '--api-key', DEMO_KEYS.AUDITOR]);
    assert.equal(gPass.code, 0);
    const gBlock = await runCli(['gate', 'dev_cardiac_icd', '--url', baseUrl, '--api-key', DEMO_KEYS.AUDITOR]);
    assert.equal(gBlock.code, 2);

    const outPath = path.join(tmpDir, 'dossier-out.json');
    const dos = await runCli(['dossier', 'dev_icu_pump', '--out', outPath, '--url', baseUrl, '--api-key', DEMO_KEYS.AUDITOR]);
    assert.equal(dos.code, 0);
    assert.equal(fs.existsSync(outPath), true);

    const ver = await runCli(['verify-cert', '--token', createdRadarCert, '--prefix', 'MSRD1', '--url', baseUrl]);
    assert.equal(ver.code, 0);
    assert.equal(JSON.parse(ver.stdout).valid, true);
  });

  await t.test('55. Raw & percent-encoded path traversal blocked with HTTP 403 FORBIDDEN_PATH', async () => {
    const raw1 = await rawHttpGet(port, '/../package.json');
    assert.equal(raw1.status, 403);
    const raw2 = await rawHttpGet(port, '/%2e%2e/package.json');
    assert.equal(raw2.status, 403);
  });

  await t.test('56. Tamper-evident SHA-256 audit chain integrity & tamper detection', async () => {
    const ok = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.ok(ok.json.count >= 25);

    const cloned = JSON.parse(JSON.stringify(instance.store.getState().auditLog));
    cloned[2].summary = 'TAMPERED_ENTRY';
    const broken = verifyAuditChain(cloned);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAt, 3);
  });

  await t.test('57. Static frontend assets served cleanly with strict CSP headers', async () => {
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await reqJson(baseUrl, 'GET', p);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      assert.match(r.headers.get('content-security-policy') || '', /script-src 'self'/);
    }
  });

  await t.test('58. Static Security Hygiene Audit: ZERO .innerHTML and ZERO inline on*= handlers across public/*', async () => {
    const pubFiles = fs.readdirSync(path.join(PRODUCT_DIR, 'public'));
    for (const f of pubFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_DIR, 'public', f), 'utf8');
      assert.equal(/\.innerHTML\s*=/.test(src), false, `Found forbidden .innerHTML in public/${f}`);
      assert.equal(/\son[a-z]+\s*=/i.test(src), false, `Found forbidden inline event handler in public/${f}`);
    }
  });

  await t.test('59. 100% UI-to-API Route Parity Audit across public/app.js, public/portal.js & public/widget.js', async () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const routes = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_DIR, 'public', f), 'utf8');
      const matches = src.matchAll(/['"`](?:[^'"`]*?)(\/api\/[a-z0-9/_${}().-]+)['"`]/gi);
      for (const m of matches) {
        routes.add(m[1].replace(/\$\{[^}]+\}/g, ':param'));
      }
    }
    assert.ok(routes.size >= 10);
    for (const r of routes) {
      const literalFound = serverSrc.includes(`'${r}'`) || serverSrc.includes(`"${r}"`);
      const escapedRegex = r.replace(/\//g, '\\/').replace(/:param/g, '([^/]+)');
      const regexFound = serverSrc.includes(escapedRegex);
      assert.equal(literalFound || regexFound, true, `UI route "${r}" missing in src/server.js`);
    }
  });

  await t.test('60. Cold-Restart Persistence Verification via AtomicStore on fresh ephemeral port', async () => {
    await instance.close();
    instance = createMedSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
    port = instance.server.address().port;
    baseUrl = `http://127.0.0.1:${port}`;

    const dev = await reqJson(baseUrl, 'GET', `/api/devices/${createdDeviceId}`, { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(dev.status, 200);
    assert.equal(dev.json.certificationStatus, 'CERTIFIED');
    const audit = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: DEMO_KEYS.AUDITOR });
    assert.equal(audit.status, 200);
    assert.equal(audit.json.valid, true);
  });
});
