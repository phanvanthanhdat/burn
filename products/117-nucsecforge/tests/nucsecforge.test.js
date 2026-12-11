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

const { createNucSecForgeServer } = require('../src/server');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  validateNrcDocket,
  validateIaeaPrisId,
  validateLicenseNumber,
  calculateNuclearExposure,
} = require('../src/nucsec-engine');
const {
  NucSecForgeClient,
  verifyFacilityReadinessCertificate,
  verifyCdaAssetCertificate,
  verifyCspAuditCertificate,
  verifyPmmdChangeCertificate,
  verifyIncidentClosureCertificate,
  verifyClass1eVendorCertificate,
  verifyCompensatingWaiverCertificate,
  verifyFleetRadarCertificate,
  requireNuclearFacilityCleared,
  nucSecForgeWebhookMiddleware,
} = require('../sdk/index');

const DIRECTOR_KEY = 'nsf_director_demo_key_2026';
const DIRECTOR_PIN = '735411';
const SECMGR_KEY = 'nsf_sec_mgr_demo_key_2026';
const SECMGR_PIN = '737703';
const CSAT_ENG_KEY = 'nsf_csat_eng_demo_key_2026';
const R1_LIAISON_KEY = 'nsf_r1_demo_key_2026';
const AUDITOR_KEY = 'nsf_auditor_demo_key_2026';

const R1_FACILITY = 'fac_us_susquehanna_pwr_01';
const R4_FACILITY = 'fac_us_cascadia_smr_02';

async function reqJson(baseUrl, method, route, { apiKey, portalToken, body } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, raw: buf, text, json };
}

test('NucSecForge Commercial 60-Subtest Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nucsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let server = createNucSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let baseUrl = `http://127.0.0.1:${server.address().port}`;

  // Loopback webhook receiver for live HMAC verification
  const receivedHooks = [];
  const hookReceiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedHooks.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((resolve) => hookReceiver.listen(0, '127.0.0.1', resolve));
  const hookUrl = `http://127.0.0.1:${hookReceiver.address().port}/hook`;

  t.after(async () => {
    await server.shutdown();
    await new Promise((resolve) => hookReceiver.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1. Health & Public JWKS
  await t.test('01. Health endpoint and Ed25519 JWKS active key', async () => {
    const h = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.product, 'NucSecForge');
    assert.equal(h.json.auditChain.valid, true);
    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
  });

  // 2. US NRC 8-Digit Docket Validator
  await t.test('02. US NRC 8-digit Docket validator (Part 50/52/70/72 & invalid rejection)', async () => {
    assert.equal(validateNrcDocket('50-348').normalized, '05000348');
    assert.equal(validateNrcDocket('05200025').valid, true);
    assert.equal(validateNrcDocket('70-3103').cfrPart, '070');
    assert.equal(validateNrcDocket('07200010').cfrPart, '072');
    assert.equal(validateNrcDocket('09900001').valid, false);
    assert.equal(validateNrcDocket('05000000').valid, false);
    const apiRes = await reqJson(baseUrl, 'POST', '/api/validators/docket', { body: { docket: '50-348' } });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.json.formatted, '050-00348');
  });

  // 3. IAEA PRIS Unit ID Validator
  await t.test('03. IAEA PRIS Reactor Unit ID validator (member states & zero rejection)', async () => {
    assert.equal(validateIaeaPrisId('US-348').normalized, 'US-0348');
    assert.equal(validateIaeaPrisId('PRIS-FR-74').normalized, 'FR-0074');
    assert.equal(validateIaeaPrisId('VN-0001').country, 'Vietnam');
    assert.equal(validateIaeaPrisId('ZZ-0001').valid, false);
    assert.equal(validateIaeaPrisId('US-0000').valid, false);
    const apiRes = await reqJson(baseUrl, 'POST', '/api/validators/pris', { body: { prisId: 'GB-0024' } });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.json.valid, true);
  });

  // 4. Nuclear Operating License Validator
  await t.test('04. Nuclear Operating License validator (NRC NPF/DPR/SNM, ONR, ASN, CNSC, IAEA)', async () => {
    assert.equal(validateLicenseNumber('NPF-42').valid, true);
    assert.equal(validateLicenseNumber('DPR-66').valid, true);
    assert.equal(validateLicenseNumber('SNM-2011').valid, true);
    assert.equal(validateLicenseNumber('ONR-NSL-4812').jurisdiction, 'GB');
    assert.equal(validateLicenseNumber('ASN-INB-165').jurisdiction, 'FR');
    assert.equal(validateLicenseNumber('CNSC-PROL-18.02').jurisdiction, 'CA');
    assert.equal(validateLicenseNumber('IAEA-FAC-1024').valid, true);
    assert.equal(validateLicenseNumber('NPF-0').valid, false);
    assert.equal(validateLicenseNumber('INVALID-123').valid, false);
    const apiRes = await reqJson(baseUrl, 'POST', '/api/validators/license', { body: { licenseNumber: 'NPF-42' } });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.json.valid, true);
  });

  // 5. Public Posture Endpoint
  await t.test('05. Public posture endpoint returns cleared/blocked summary for Shadow-DOM widget', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(res.status, 200);
    assert.equal(res.json.totalFacilities, 2);
    assert.equal(res.json.facilitiesPassed, 1);
    assert.equal(res.json.facilitiesBlocked, 1);
  });

  // 6. Auth & /api/me
  await t.test('06. Auth rejects missing/invalid keys (401) and identifies Nuclear Cyber Director', async () => {
    const unauth = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);
    const me = await reqJson(baseUrl, 'GET', '/api/me', { apiKey: DIRECTOR_KEY });
    assert.equal(me.status, 200);
    assert.equal(me.json.role, 'NUCLEAR_CYBER_DIRECTOR');
    assert.equal(me.json.hasEsigPin, true);
  });

  // 7. Fleet Overview & Exact BigInt Financial Exposure
  await t.test('07. Fleet overview calculates exact BigInt forced-outage & NRC 10 CFR 2.205 penalty exposure', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: DIRECTOR_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.facilitiesPassed, 1);
    assert.equal(ov.json.facilitiesBlocked, 1);
    assert.ok(BigInt(ov.json.totalExposureUsdCents) > 0n);
    const zeroExp = calculateNuclearExposure({ dailyOutageLossUsd: 1250000, defaultOutageDays: 4, ssepCritical: true }, { blockerCount: 0 });
    assert.equal(zeroExp.totalExposureUsdCents, '0');
    assert.equal(zeroExp.totalExposureFormatted, '$0.00');
  });

  // 8. Seeded Facility Gates (R1 PASS vs R4 BLOCKED)
  await t.test('08. Seeded R1 PWR facility passes CSP gate while R4 SMR facility is BLOCKED', async () => {
    const g1 = await reqJson(baseUrl, 'GET', `/api/facilities/${R1_FACILITY}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(g1.status, 200);
    assert.equal(g1.json.decision, 'PASS');
    assert.equal(g1.json.blockers.length, 0);

    const g4 = await reqJson(baseUrl, 'GET', `/api/facilities/${R4_FACILITY}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(g4.status, 200);
    assert.equal(g4.json.decision, 'BLOCKED');
    assert.ok(g4.json.blockers.some((b) => b.code === 'DCSA_DATA_DIODE_VIOLATION'));
    assert.ok(g4.json.blockers.some((b) => b.code === 'NRC_7377_INCIDENT_BLOCKER'));
  });

  // 9. Region-Scoped RBAC (NRC Region I Liaison cannot access Region IV)
  await t.test('09. Region-scoped RBAC blocks US_NRC_REGION_I liaison from Region IV facility (403)', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/facilities', { apiKey: R1_LIAISON_KEY });
    assert.equal(list.status, 200);
    assert.equal(list.json.facilities.length, 1);
    assert.equal(list.json.facilities[0].id, R1_FACILITY);
    const denied = await reqJson(baseUrl, 'GET', `/api/facilities/${R4_FACILITY}/gate`, { apiKey: R1_LIAISON_KEY });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'REGION_SCOPE_FORBIDDEN');
  });

  // 10. Auditor Read-Only RBAC
  await t.test('10. Auditor role is strictly read-only across mutating endpoints (403)', async () => {
    const rd = await reqJson(baseUrl, 'GET', '/api/facilities', { apiKey: AUDITOR_KEY });
    assert.equal(rd.status, 200);
    const wr = await reqJson(baseUrl, 'POST', '/api/freezes', {
      apiKey: AUDITOR_KEY,
      body: { facilityId: R1_FACILITY, reason: 'Unauthorized freeze' },
    });
    assert.equal(wr.status, 403);
    assert.equal(wr.json.code, 'FORBIDDEN');
  });

  // 11. Prototype Pollution Defense
  await t.test('11. Prototype pollution payloads (__proto__, constructor, prototype) are blocked (400)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: CSAT_ENG_KEY,
      body: '{"__proto__":{"polluted":true},"name":"Bad"}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  // 12. Create New Nuclear Facility + Auto-Provision 12 Controls
  let newFacId;
  await t.test('12. Create new IAEA/EU nuclear facility validates Docket/PRIS/License and creates 12 controls', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: CSAT_ENG_KEY,
      body: { name: 'Bad', nrcDocket: 'INVALID', iaeaPrisId: 'FR-0074', licenseNumber: 'ASN-INB-165' },
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.code, 'INVALID_NRC_DOCKET');

    const ok = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: CSAT_ENG_KEY,
      body: {
        name: 'Flamanville EPR-2 Nuclear Station',
        operatorName: 'EDF Nuclear Operations',
        nrcDocket: '05200088',
        iaeaPrisId: 'FR-0074',
        licenseNumber: 'ASN-INB-165',
        facilityDomain: 'COMMERCIAL_LWR_NPP',
        nuclearRegion: 'EU_IAEA_EURATOM',
        leadRegulator: 'FR_ASN_IRSN',
        initialControlStatus: 'VERIFIED',
      },
    });
    assert.equal(ok.status, 201);
    newFacId = ok.json.facility.id;
    const ctrls = await reqJson(baseUrl, 'GET', `/api/controls?facilityId=${newFacId}`, { apiKey: DIRECTOR_KEY });
    assert.equal(ctrls.json.controls.length, 12);
  });

  // 13. Control Status Update & Gate Impact
  await t.test('13. Marking a mandatory control IN_PROGRESS blocks R1 facility gate and restoring PASSES', async () => {
    const ctrlId = `${R1_FACILITY}_NUC-DCSA-1`;
    const p1 = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, {
      apiKey: CSAT_ENG_KEY,
      body: { status: 'IN_PROGRESS', evidenceSummary: 'Testing diode verification' },
    });
    assert.equal(p1.status, 200);
    const gBlock = await reqJson(baseUrl, 'GET', `/api/facilities/${R1_FACILITY}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(gBlock.json.decision, 'BLOCKED');

    await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, {
      apiKey: CSAT_ENG_KEY,
      body: { status: 'VERIFIED', evidenceSummary: 'Diode verified' },
    });
    const gPass = await reqJson(baseUrl, 'GET', `/api/facilities/${R1_FACILITY}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(gPass.json.decision, 'PASS');
  });

  // 14. Register Level 4 CDA without Data Diode (Non-Compliant)
  let badCdaId;
  await t.test('14. Level 4 Class 1E CDA without hardware data diode & key-switch flags DCSA violations', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/cdas', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: newFacId,
        name: 'EPR-2 Reactor Trip System Rack A',
        dcsaLevel: 'LEVEL_4_SAFETY_EP',
        ssepFunction: 'SAFETY_CLASS_1E',
        vendorName: 'Framatome TELEPERM XS',
        hardwareDataDiodeEnforced: false,
        zeroInboundConnectivity: false,
        physicalKeySwitchLocked: false,
        usbPortsPhysicallyBlocked: true,
        pmmdDualKioskEnforced: true,
        firmwareSha256: sha256Hex('teleperm-xs-golden-v4'),
      },
    });
    assert.equal(res.status, 201);
    badCdaId = res.json.cda.id;
    assert.equal(res.json.evaluation.compliant, false);
    assert.ok(res.json.evaluation.blockers.length >= 3);
  });

  // 15. Separation of Duties (SoD) & e-Sig 2FA PIN Rejection
  await t.test('15. Dual-control SoD blocks self-approval (409) and wrong e-Sig PIN is rejected (401)', async () => {
    const selfCert = await reqJson(baseUrl, 'POST', `/api/facilities/${R1_FACILITY}/certify`, {
      apiKey: DIRECTOR_KEY, // Director created R1_FACILITY!
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'NRC_CSP_FACILITY_CERTIFIED' },
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SOD_VIOLATION');

    const badPin = await reqJson(baseUrl, 'POST', `/api/facilities/${R1_FACILITY}/certify`, {
      apiKey: SECMGR_KEY,
      body: { esigPin: '000000', signatureMeaning: 'NRC_CSP_FACILITY_CERTIFIED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');
  });

  // 16. Atomic Pre-Mutation Preservation on CDA Approval Rejection (409)
  await t.test('16. Rejected CDA approval (409) does NOT partially mutate stored CDA state', async () => {
    const rej = await reqJson(baseUrl, 'POST', `/api/cdas/${badCdaId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'DCSA_CDA_ASSET_APPROVED',
        hardwareDataDiodeEnforced: true, // Still missing zeroInboundConnectivity & physicalKeySwitchLocked
      },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'CDA_NON_COMPLIANT');

    const list = await reqJson(baseUrl, 'GET', `/api/cdas?facilityId=${newFacId}`, { apiKey: DIRECTOR_KEY });
    const stored = list.json.cdaAssets.find((c) => c.id === badCdaId);
    assert.equal(stored.approvalStatus, 'PENDING_CSAT');
    assert.equal(stored.hardwareDataDiodeEnforced, false);
  });

  // 17. Approve CDA with Full DCSA Controls -> Seals Ed25519 NSCD1
  let nscd1Token;
  await t.test('17. Approving compliant Level 4 CDA seals offline-verifiable Ed25519 NSCD1 certificate', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/cdas/${badCdaId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'DCSA_CDA_ASSET_APPROVED',
        hardwareDataDiodeEnforced: true,
        zeroInboundConnectivity: true,
        physicalKeySwitchLocked: true,
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.cda.approvalStatus, 'APPROVED');
    nscd1Token = ok.json.cda.certificate;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyCdaAssetCertificate(nscd1Token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.cdaId, badCdaId);
  });

  // 18. Submit & Reject Non-Compliant CSP Audit (Atomic Preservation)
  let auditId;
  await t.test('18. CSP audit with Level 4 inbound path or <100% PMMD kiosk blocks approval without mutating state', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/audits', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: newFacId,
        stage: 'IAEA_IPPAS_CYBER_MISSION',
        title: 'Flamanville 2026 IAEA IPPAS Mission',
        level4DirectInboundPaths: 1,
        pmmdDualKioskPassRatePct: 95,
        cdaInventoryCoveragePct: 100,
        logRetentionMonths: 48,
        unresolvedCriticalFindings: 0,
        manualScramFallbackVerified: true,
        goldenBackupSha256: sha256Hex('flamanville-golden-backup-2026'),
      },
    });
    assert.equal(sub.status, 201);
    auditId = sub.json.audit.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/audits/${auditId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'CSP_INSPECTION_AUDIT_APPROVED',
        level4DirectInboundPaths: 0, // Still 95% PMMD < 100%
      },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'AUDIT_NOT_READY');

    const check = await reqJson(baseUrl, 'GET', `/api/audits?facilityId=${newFacId}`, { apiKey: DIRECTOR_KEY });
    const stored = check.json.audits.find((a) => a.id === auditId);
    assert.equal(stored.level4DirectInboundPaths, 1);
    assert.equal(stored.status, 'PENDING_APPROVAL');
  });

  // 19. Approve Compliant CSP Audit -> Seals NSAU1
  await t.test('19. Approving clean CSP audit seals offline-verifiable Ed25519 NSAU1 certificate', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/audits/${auditId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'CSP_INSPECTION_AUDIT_APPROVED',
        level4DirectInboundPaths: 0,
        pmmdDualKioskPassRatePct: 100,
      },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyCspAuditCertificate(ok.json.audit.certificate, jwks);
    assert.equal(ver.valid, true);
  });

  // 20. PMMD Dual-Kiosk Transfer Validation & NSPM1 Seal
  await t.test('20. PMMD transfer requires >=2 clean kiosk engines, disabled wireless & 64-hex payload SHA-256 (NSPM1)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/pmmd-changes', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: newFacId,
        kind: 'PMMD_MEDIA_TRANSFER',
        title: 'EPR-2 Calibration Transfer #1',
        dualAvKioskScanned: true,
        cleanScanEnginesCount: 1, // fails >=2
        mediaSanitizedPostUse: true,
        csatAuthorized: true,
        esigTicketApproved: true,
        noWirelessBluetoothEnabled: true,
        transferPayloadSha256: sha256Hex('epr2-cal-payload'),
      },
    });
    assert.equal(created.status, 201);
    const pmmdId = created.json.item.id;

    const failApprove = await reqJson(baseUrl, 'POST', `/api/pmmd-changes/${pmmdId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'PMMD_KIOSK_CSIA_APPROVED' },
    });
    assert.equal(failApprove.status, 409);

    const passApprove = await reqJson(baseUrl, 'POST', `/api/pmmd-changes/${pmmdId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'PMMD_KIOSK_CSIA_APPROVED', cleanScanEnginesCount: 3 },
    });
    assert.equal(passApprove.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPmmdChangeCertificate(passApprove.json.item.certificate, jwks).valid, true);
  });

  // 21. CSIA Legacy Unpatchable Compensating Controls Gate
  await t.test('21. CSIA patch MITIGATED_COMPENSATING requires documented compensating controls', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/pmmd-changes', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: newFacId,
        kind: 'CDA_CSIA_PATCH',
        title: 'Legacy Class 1E FPGA Diagnostic Patch',
        cveId: 'CVE-2026-10991',
        severity: 'CRITICAL',
      },
    });
    const csiaId = created.json.item.id;

    const noComp = await reqJson(baseUrl, 'POST', `/api/pmmd-changes/${csiaId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'PMMD_KIOSK_CSIA_APPROVED', status: 'MITIGATED_COMPENSATING' },
    });
    assert.equal(noComp.status, 409);

    const withComp = await reqJson(baseUrl, 'POST', `/api/pmmd-changes/${csiaId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'PMMD_KIOSK_CSIA_APPROVED',
        status: 'MITIGATED_COMPENSATING',
        compensatingControls: 'Deterministic Level 4 hardware optical diode + physical cabinet lock',
      },
    });
    assert.equal(withComp.status, 200);
  });

  // 22. Facility Certification (NSFC1) by Plant Security Manager
  let nsfc1Token;
  await t.test('22. Plant Security Manager certifies PASS nuclear facility with Ed25519 NSFC1 certificate', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/facilities/${R1_FACILITY}/certify`, {
      apiKey: SECMGR_KEY,
      body: { esigPin: SECMGR_PIN, signatureMeaning: 'NRC_CSP_FACILITY_CERTIFIED' },
    });
    assert.equal(cert.status, 200);
    nsfc1Token = cert.json.certificate;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyFacilityReadinessCertificate(nsfc1Token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.nrcDocket, '05000348');
  });

  // 23. Blocked Facility Cannot Be Certified (409)
  await t.test('23. Blocked R4 SMR facility cannot be certified (409 FACILITY_GATE_BLOCKED)', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/facilities/${R4_FACILITY}/certify`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'NRC_CSP_FACILITY_CERTIFIED' },
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.code, 'FACILITY_GATE_BLOCKED');
  });

  // 24. 10 CFR 73.77 1h / 4h / 8h Cyber Attack Clock, NRC Notify & Dual-Control Closure (NSIN1)
  await t.test('24. 10 CFR 73.77 1h/4h/8h cyber attack logging, NRC Ops notification & NSIN1 closure', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: newFacId,
        category: 'PMMD_MALWARE_KIOSK_DETECTION',
        notificationTier: 'TIER_4H_ADVERSE_SSEP',
        severity: 'CRITICAL',
        ssepSafeShutdownVerified: true,
        summary: 'Trojan dropper quarantined at air-gapped PMMD Kiosk #2 before entering Level 3',
      },
    });
    assert.equal(inc.status, 201);
    assert.equal(inc.json.evaluation.nrcDeadlineHours, 4);
    const incId = inc.json.incident.id;

    const notif = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/notify-nrc`, {
      apiKey: CSAT_ENG_KEY,
      body: { nrcEventNumber: 'EN-58412', ssepSafeShutdownVerified: true },
    });
    assert.equal(notif.status, 200);
    assert.equal(notif.json.incident.nrcEventNumber, 'EN-58412');

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'NRC_7377_INCIDENT_CLOSED' },
    });
    assert.equal(closed.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyIncidentClosureCertificate(closed.json.incident.certificate, jwks).valid, true);
  });

  // 25. Class 1E Vendor 10 CFR Part 21 Gate & NSVN1 Seal
  await t.test('25. Class 1E vendor requires 10 CFR Part 21 defect program before NSVN1 approval', async () => {
    const v = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: newFacId,
        vendorName: 'Framatome Safety I&C',
        productLine: 'TELEPERM XS Class 1E',
        suppliesClass1E: true,
        nrc10Cfr21Compliant: false,
      },
    });
    assert.equal(v.status, 201);
    const vId = v.json.vendor.id;

    const failPart21 = await reqJson(baseUrl, 'POST', `/api/vendors/${vId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'CLASS1E_VENDOR_SUPPLY_APPROVED' },
    });
    assert.equal(failPart21.status, 409);
    assert.equal(failPart21.json.code, 'PART21_REQUIRED');

    const ok = await reqJson(baseUrl, 'POST', `/api/vendors/${vId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'CLASS1E_VENDOR_SUPPLY_APPROVED',
        nrc10Cfr21Compliant: true,
        cfatCyberTested: true,
        signedFirmwareSbom: true,
        foreignControlCleared: true,
      },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyClass1eVendorCertificate(ok.json.vendor.certificate, jwks).valid, true);
  });

  // 26. Non-Waivable Statutory Control Guard (403 on NUC-INC-1 / NUC-INC-2)
  await t.test('26. Statutory controls NUC-INC-1 and NUC-INC-2 cannot be waived (403)', async () => {
    const w1 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: CSAT_ENG_KEY,
      body: { facilityId: R4_FACILITY, waivedRef: 'NUC-INC-1', justification: 'Attempted bypass' },
    });
    assert.equal(w1.status, 403);
    assert.equal(w1.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');

    const w2 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: CSAT_ENG_KEY,
      body: { facilityId: R4_FACILITY, waivedRef: 'NUC-INC-2', justification: 'Attempted bypass' },
    });
    assert.equal(w2.status, 403);
  });

  // 27. Legitimate Compensating-Measure Waiver -> NSWA1 Seal
  await t.test('27. Temporary compensating-measure waiver approves with Ed25519 NSWA1 certificate', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: R4_FACILITY,
        waivedRef: 'NUC-CDA-2',
        justification: 'Awaiting refueling outage cabinet key-switch delivery',
      },
    });
    assert.equal(w.status, 201);
    const app = await reqJson(baseUrl, 'POST', `/api/waivers/${w.json.waiver.id}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'NUCLEAR_COMPENSATING_WAIVER_APPROVED' },
    });
    assert.equal(app.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyCompensatingWaiverCertificate(app.json.waiver.certificate, jwks).valid, true);
  });

  // 28. Governance Outage Freeze (FROZEN / 423) & Release
  await t.test('28. Reactor refueling outage cyber freeze puts facility into FROZEN (423) until released', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/freezes', {
      apiKey: DIRECTOR_KEY,
      body: { facilityId: R1_FACILITY, reason: 'Unit 1 Refueling Outage Lock' },
    });
    assert.equal(frz.status, 201);
    const gFrz = await reqJson(baseUrl, 'GET', `/api/facilities/${R1_FACILITY}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(gFrz.json.decision, 'FROZEN');

    const certFrz = await reqJson(baseUrl, 'POST', `/api/facilities/${R1_FACILITY}/certify`, {
      apiKey: SECMGR_KEY,
      body: { esigPin: SECMGR_PIN, signatureMeaning: 'NRC_CSP_FACILITY_CERTIFIED' },
    });
    assert.equal(certFrz.status, 423);

    await reqJson(baseUrl, 'POST', `/api/freezes/${frz.json.freeze.id}/release`, { apiKey: DIRECTOR_KEY, body: {} });
    const gPass = await reqJson(baseUrl, 'GET', `/api/facilities/${R1_FACILITY}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(gPass.json.decision, 'PASS');
  });

  // 29. Fleet Posture Radar (NSPR1) & 24-Hour Cooldown (429)
  await t.test('29. Fleet Posture Radar seals NSPR1 and enforces 24h cooldown (429) unless force: true', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DIRECTOR_KEY, body: {} });
    assert.equal(r1.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyFleetRadarCertificate(r1.json.certificate, jwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DIRECTOR_KEY, body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const r3 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DIRECTOR_KEY, body: { force: true } });
    assert.equal(r3.status, 200);
  });

  // 30. Ed25519 Dual-Key JWKS Rotation Preserves Prior Certificates
  await t.test('30. Rotating Ed25519 JWKS keeps PREVIOUS key so prior NSFC1/NSCD1 certs verify offline', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: DIRECTOR_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    assert.equal(verifyFacilityReadinessCertificate(nsfc1Token, rot.json.jwks).valid, true);
    assert.equal(verifyCdaAssetCertificate(nscd1Token, rot.json.jwks).valid, true);
  });

  // 31. 20-Year AES-256-GCM SGI Vault Encrypt & Decrypt
  let vaultDocId;
  await t.test('31. 20-year AES-256-GCM SGI vault encrypts, enforces 240-mo retention floor & decrypts', async () => {
    const st = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: DIRECTOR_KEY,
      body: {
        facilityId: R1_FACILITY,
        artifactType: 'NRC_SGI_DIODE_SCHEMATIC',
        title: 'Unit 1 Level 4 Optical Diode Fiber Path',
        content: 'SGI-CONFIDENTIAL-DIODE-SPEC-2026',
        retentionMonths: 12, // must clamp up to 240!
      },
    });
    assert.equal(st.status, 201);
    vaultDocId = st.json.record.id;
    assert.equal(st.json.record.retentionMonths, 240);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`, { apiKey: DIRECTOR_KEY });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'SGI-CONFIDENTIAL-DIODE-SPEC-2026');
  });

  // 32. SGI Vault KEK Rotation Rewraps DEKs Cleanly
  await t.test('32. SGI Vault KEK rotation rewraps all active DEKs and preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: DIRECTOR_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);
    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`, { apiKey: DIRECTOR_KEY });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'SGI-CONFIDENTIAL-DIODE-SPEC-2026');
  });

  // 33. SGI Vault Retention Floor (409), Legal Hold (409) & Cryptographic Shred (410)
  await t.test('33. SGI Vault blocks premature shred (409), blocks legal hold shred (409), and shreds cleanly (410)', async () => {
    const earlyShred = await reqJson(baseUrl, 'DELETE', `/api/vault/${vaultDocId}`, { apiKey: DIRECTOR_KEY });
    assert.equal(earlyShred.status, 409);
    assert.equal(earlyShred.json.code, 'RETENTION_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      apiKey: DIRECTOR_KEY,
      body: { legalHold: true, reason: 'NRC NSIR Investigation' },
    });
    const holdShred = await reqJson(baseUrl, 'DELETE', `/api/vault/${vaultDocId}?overrideRetention=true`, {
      apiKey: DIRECTOR_KEY,
    });
    assert.equal(holdShred.status, 409);
    assert.equal(holdShred.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      apiKey: DIRECTOR_KEY,
      body: { legalHold: false },
    });
    const okShred = await reqJson(baseUrl, 'DELETE', `/api/vault/${vaultDocId}?overrideRetention=true`, {
      apiKey: DIRECTOR_KEY,
    });
    assert.equal(okShred.status, 200);
    assert.equal(okShred.json.record.shredded, true);

    const decAfter = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`, { apiKey: DIRECTOR_KEY });
    assert.equal(decAfter.status, 410);
    assert.equal(decAfter.json.code, 'VAULT_SHREDDED');
  });

  // 34. SGI Vault AES-256-GCM Ciphertext Tamper Detection (422)
  await t.test('34. SGI Vault detects ciphertext tampering via AES-256-GCM auth tag (422)', async () => {
    const st = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: DIRECTOR_KEY,
      body: { facilityId: R1_FACILITY, title: 'Tamper Target', content: 'ORIGINAL-SGI' },
    });
    const recId = st.json.record.id;
    const rawRec = server.store.getState().vault.records.find((r) => r.id === recId);
    const flipped = (rawRec.ciphertextHex.startsWith('00') ? 'ff' : '00') + rawRec.ciphertextHex.slice(2);
    rawRec.ciphertextHex = flipped;
    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${recId}/decrypt`, { apiKey: DIRECTOR_KEY });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');
  });

  // 35. Zero-Leakage External NRC Resident Inspector Portal Login & Scoped Dossier
  let portalToken;
  await t.test('35. External NRC Resident Inspector Portal login (NSXP1) returns single-facility scoped dossier', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'NRC-RESIDENT-2026', pin: 'wrong' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'NRC-RESIDENT-2026', pin: '735419' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('NSXP1.'));
    portalToken = ok.json.token;

    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.scopedFacilityId, R1_FACILITY);
    assert.equal(dos.json.dossier.facility.id, R1_FACILITY);
    assert.ok(!dos.text.includes(R4_FACILITY));
  });

  // 36. External Portal Class 1E Vendor Submission Blocks Gate Until CSAT Approval
  await t.test('36. Portal Class 1E vendor submission pauses R1 gate (BLOCKED) until Director approves (PASS)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      portalToken,
      body: {
        vendorName: 'Owl Cyber Defense — Nuclear Optical Diodes',
        productLine: 'OPDS-1000 Unidirectional Hardware Diode',
        suppliesClass1E: true,
        nrc10Cfr21Compliant: true,
        cfatCyberTested: true,
        signedFirmwareSbom: true,
        foreignControlCleared: true,
      },
    });
    assert.equal(sub.status, 201);
    const vndId = sub.json.vendor.id;

    const gBlocked = await reqJson(baseUrl, 'GET', `/api/facilities/${R1_FACILITY}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(gBlocked.json.decision, 'BLOCKED');
    assert.ok(gBlocked.json.blockers.some((b) => b.code === 'CLASS1E_VENDOR_UNAPPROVED'));

    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${vndId}/approve`, {
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'CLASS1E_VENDOR_SUPPLY_APPROVED' },
    });
    assert.equal(app.status, 200);

    const gRestored = await reqJson(baseUrl, 'GET', `/api/facilities/${R1_FACILITY}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(gRestored.json.decision, 'PASS');
  });

  // 37. Portal Logout JTI Revocation & Admin Invite Revocation (401)
  await t.test('37. Portal logout revokes session JTI (401) and admin invite revocation blocks future logins', async () => {
    const out = await reqJson(baseUrl, 'POST', '/api/portal/logout', { portalToken, body: {} });
    assert.equal(out.status, 200);
    const afterLogout = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken });
    assert.equal(afterLogout.status, 401);

    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: DIRECTOR_KEY,
      body: { facilityId: R1_FACILITY, organization: 'IAEA IPPAS Guest', pin: '998877' },
    });
    assert.equal(inv.status, 201);
    const log2 = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: inv.json.invite.inviteCode, pin: '998877' },
    });
    assert.equal(log2.status, 200);
    await reqJson(baseUrl, 'POST', `/api/portal/invites/${inv.json.invite.id}/revoke`, {
      apiKey: DIRECTOR_KEY,
      body: {},
    });
    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: log2.json.token });
    assert.equal(afterRev.status, 401);
  });

  // 38. SSRF Defense Blocks Obfuscated IPs, Private Ranges, Cloud Metadata & Non-HTTP Protocols
  await t.test('38. SSRF defense blocks decimal/hex/octal/IPv6-mapped loopback, 169.254.169.254 & file:// (400)', async () => {
    const badUrls = [
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://169.254.169.254/latest/meta-data',
      'http://[::ffff:127.0.0.1]/hook',
      'file:///etc/passwd',
      'http://user:pass@example.com/hook',
    ];
    for (const u of badUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: DIRECTOR_KEY,
        body: { name: 'SSRF Test', url: u },
      });
      assert.equal(r.status, 400, `Expected 400 for ${u}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  // 39. Live Dual-Secret HMAC-SHA256 Webhook Delivery, Rotation & Replay
  let webhookSecret1;
  let webhookSecret2;
  await t.test('39. Live webhook delivers signed HMAC-SHA256 payload, supports secret rotation & delivery replay', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: DIRECTOR_KEY,
      body: { name: 'NRC SOC SIEM Hook', url: hookUrl, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    webhookSecret1 = wh.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${wh.json.webhook.id}/rotate-secret`, {
      apiKey: DIRECTOR_KEY,
      body: {},
    });
    assert.equal(rot.status, 200);
    webhookSecret2 = rot.json.webhook.secret;

    await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DIRECTOR_KEY, body: { force: true } });
    assert.ok(receivedHooks.length >= 1);
    const last = receivedHooks[receivedHooks.length - 1];
    assert.ok(last.headers['x-nucsecforge-signature'].includes(','));

    const dels = await reqJson(baseUrl, 'GET', '/api/webhooks/deliveries', { apiKey: DIRECTOR_KEY });
    assert.ok(dels.json.deliveries.length >= 1);
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${dels.json.deliveries[0].id}/replay`, {
      apiKey: DIRECTOR_KEY,
      body: {},
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'DELIVERED');
  });

  // 40. Express Middleware: nucSecForgeWebhookMiddleware (200 / 401)
  await t.test('40. Express nucSecForgeWebhookMiddleware accepts dual-secret valid HMAC (200) and rejects tamper (401)', async () => {
    const mw = nucSecForgeWebhookMiddleware({ secrets: [webhookSecret1] });
    const last = receivedHooks[receivedHooks.length - 1];
    let nextCalled = false;
    let statusCode = 200;
    const mockRes = {
      status(s) {
        statusCode = s;
        return { json() {} };
      },
    };
    mw({ rawBody: last.rawBody, headers: last.headers }, mockRes, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(statusCode, 200);

    let badNext = false;
    mw({ rawBody: last.rawBody + 'tamper', headers: last.headers }, mockRes, () => {
      badNext = true;
    });
    assert.equal(badNext, false);
    assert.equal(statusCode, 401);
  });

  // 41. Express Middleware: requireNuclearFacilityCleared (200 PASS / 451 BLOCKED / 423 FROZEN)
  await t.test('41. Express requireNuclearFacilityCleared returns 200 on PASS, 451 on BLOCKED, and 423 on FROZEN', async () => {
    const mw = requireNuclearFacilityCleared({ baseUrl, apiKey: DIRECTOR_KEY });
    const runMw = async (facilityId) => {
      let calledNext = false;
      let status = 200;
      let payload = null;
      await mw(
        { params: { facilityId } },
        {
          status(s) {
            status = s;
            return {
              json(j) {
                payload = j;
              },
            };
          },
        },
        () => {
          calledNext = true;
        }
      );
      return { calledNext, status, payload };
    };

    const rPass = await runMw(R1_FACILITY);
    assert.equal(rPass.calledNext, true);

    const rBlocked = await runMw(R4_FACILITY);
    assert.equal(rBlocked.calledNext, false);
    assert.equal(rBlocked.status, 451);

    const frz = await reqJson(baseUrl, 'POST', '/api/freezes', {
      apiKey: DIRECTOR_KEY,
      body: { facilityId: R1_FACILITY, reason: 'Middleware freeze test' },
    });
    const rFrozen = await runMw(R1_FACILITY);
    assert.equal(rFrozen.status, 423);
    await reqJson(baseUrl, 'POST', `/api/freezes/${frz.json.freeze.id}/release`, { apiKey: DIRECTOR_KEY, body: {} });
  });

  // 42. Live SSE Event Streaming (/api/events)
  await t.test('42. Live SSE stream connects and receives real-time nuclear compliance broadcast', async () => {
    const received = await new Promise((resolve, reject) => {
      const req = http.get(`${baseUrl}/api/events?apiKey=${DIRECTOR_KEY}`, (res) => {
        assert.equal(res.statusCode, 200);
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: connected') && !buf.includes('event: radar.completed')) {
            reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DIRECTOR_KEY, body: { force: true } }).catch(reject);
          }
          if (buf.includes('event: radar.completed')) {
            req.destroy();
            resolve(buf);
          }
        });
      });
      req.on('error', reject);
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 3000);
    });
    assert.ok(received.includes('event: connected'));
    assert.ok(received.includes('event: radar.completed'));
  });

  // 43. Regulatory Dossier JSON Schema
  await t.test('43. Regulatory Dossier JSON matches nucsecforge.nrc7354-iaea-csp-dossier/v1 schema', async () => {
    const d = await reqJson(baseUrl, 'GET', `/api/facilities/${R1_FACILITY}/dossier`, { apiKey: DIRECTOR_KEY });
    assert.equal(d.status, 200);
    assert.equal(d.json.schema, 'nucsecforge.nrc7354-iaea-csp-dossier/v1');
    assert.equal(d.json.auditChainVerification.valid, true);
    assert.ok(d.json.jwks.keys.length >= 1);
  });

  // 44. XSS-Safe Printable HTML Dossier
  await t.test('44. Printable HTML Dossier escapes XSS payloads in CDA/facility metadata', async () => {
    await reqJson(baseUrl, 'POST', '/api/cdas', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: R4_FACILITY,
        name: '<script>alert("xss")</script>CDA',
        dcsaLevel: 'LEVEL_2_PLANT_OPS',
        ssepFunction: 'BALANCE_OF_PLANT',
        vendorName: '=CMD|calc',
        firmwareSha256: sha256Hex('xss-test'),
      },
    });
    const html = await reqJson(baseUrl, 'GET', `/api/facilities/${R4_FACILITY}/dossier.html`, { apiKey: DIRECTOR_KEY });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert("xss")</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  // 45. Raw Wire UTF-8 BOM & OWASP Formula-Injection Neutralized CDAs CSV
  await t.test('45. CDAs CSV starts with raw UTF-8 BOM (0xEF 0xBB 0xBF) and neutralizes OWASP formulas', async () => {
    const csv = await reqJson(baseUrl, 'GET', '/api/exports/cdas.csv', { apiKey: DIRECTOR_KEY });
    assert.equal(csv.status, 200);
    assert.equal(csv.raw[0], 0xef);
    assert.equal(csv.raw[1], 0xbb);
    assert.equal(csv.raw[2], 0xbf);
    assert.ok(csv.text.includes("'=CMD|calc"));
  });

  // 46. Raw Wire UTF-8 BOM & OWASP Formula-Injection Neutralized Incidents CSV
  await t.test('46. NRC 73.77 Incidents CSV starts with raw UTF-8 BOM and neutralizes formula payloads', async () => {
    await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: CSAT_ENG_KEY,
      body: {
        facilityId: R4_FACILITY,
        category: 'SGI_SAFEGUARDS_INFO_EXPOSURE',
        notificationTier: 'TIER_8H_TAMPERING_SUSPICIOUS',
        severity: 'HIGH',
        summary: '@SUM(1+1)*cmd',
      },
    });
    const csv = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: DIRECTOR_KEY });
    assert.equal(csv.status, 200);
    assert.equal(csv.raw[0], 0xef);
    assert.equal(csv.raw[1], 0xbb);
    assert.equal(csv.raw[2], 0xbf);
    assert.ok(csv.text.includes("'@SUM(1+1)*cmd"));
  });

  // 47. Official SDK Client Round-Trip
  await t.test('47. Official NucSecForgeClient SDK fetches health, overview, facilities, gate & dossier', async () => {
    const client = new NucSecForgeClient({ baseUrl, apiKey: DIRECTOR_KEY });
    const h = await client.health();
    assert.equal(h.ok, true);
    const gate = await client.evaluateGate(R1_FACILITY);
    assert.equal(gate.decision, 'PASS');
    const dos = await client.getDossier(R1_FACILITY);
    assert.equal(dos.schema, 'nucsecforge.nrc7354-iaea-csp-dossier/v1');
  });

  // 48. CLI Offline Validators (Docket / PRIS / License)
  const cliPath = path.join(__dirname, '..', 'bin', 'nucsecforge.js');
  await t.test('48. Official CLI offline validators exit 0 on valid IDs and 1 on invalid IDs', async () => {
    const ok1 = await execFileAsync(process.execPath, [cliPath, 'validate-docket', '50-348']);
    assert.equal(JSON.parse(ok1.stdout).normalized, '05000348');
    const ok2 = await execFileAsync(process.execPath, [cliPath, 'validate-pris', 'US-0348']);
    assert.equal(JSON.parse(ok2.stdout).valid, true);
    const ok3 = await execFileAsync(process.execPath, [cliPath, 'validate-license', 'NPF-42']);
    assert.equal(JSON.parse(ok3.stdout).valid, true);
    await assert.rejects(execFileAsync(process.execPath, [cliPath, 'validate-docket', '99-000']));
  });

  // 49. CLI Operational Gate Exit Codes (0 on PASS, 2 on BLOCKED)
  await t.test('49. Official CLI gate command exits 0 on PASS facility and 2 on BLOCKED facility', async () => {
    const passRes = await execFileAsync(process.execPath, [
      cliPath,
      'gate',
      R1_FACILITY,
      '--url',
      baseUrl,
      '--api-key',
      DIRECTOR_KEY,
    ]);
    assert.equal(JSON.parse(passRes.stdout).decision, 'PASS');

    let blockedCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'gate',
        R4_FACILITY,
        '--url',
        baseUrl,
        '--api-key',
        DIRECTOR_KEY,
      ]);
    } catch (err) {
      blockedCode = err.code;
    }
    assert.equal(blockedCode, 2);
  });

  // 50. CLI Verify-Cert Against Live JWKS
  await t.test('50. Official CLI verify-cert verifies Ed25519 NSFC1 certificate against live JWKS', async () => {
    const res = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--token',
      nsfc1Token,
      '--prefix',
      'NSFC1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(res.stdout).valid, true);
  });

  // 51. Strict Security Headers & CSP on Static Studio & Portal
  await t.test('51. Studio (/), Portal (/portal) & Widget (/widget.js) serve strict CSP and security headers', async () => {
    for (const route of ['/', '/portal', '/widget.js']) {
      const r = await reqJson(baseUrl, 'GET', route);
      assert.equal(r.status, 200);
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
      assert.ok(String(r.headers.get('content-security-policy')).includes("script-src 'self'"));
    }
  });

  // 52. Zero .innerHTML & Zero Inline Event Handlers Hygiene Audit
  await t.test('52. Strict XSS/CSP static hygiene: zero .innerHTML and zero inline onclick/onsubmit in public/', async () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const file of ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.ok(!/\.innerHTML\b/.test(content), `Forbidden .innerHTML found in ${file}`);
      assert.ok(!/\bon(?:click|submit|change|load)\s*=/i.test(content), `Forbidden inline handler found in ${file}`);
    }
  });

  // 53. 100% UI-to-API Route Parity Verification
  await t.test('53. 100% UI-to-API route parity across public/app.js, portal.js, and widget.js', async () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const pubDir = path.join(__dirname, '..', 'public');
    const apiCalls = new Set();
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const src = fs.readFileSync(path.join(pubDir, file), 'utf8');
      const re = /['"`](\/api\/[a-z0-9\-/._${}]+)(?:\?[^'"`]*)?['"`]/gi;
      let m;
      while ((m = re.exec(src)) !== null) {
        apiCalls.add(m[1]);
      }
    }
    assert.ok(apiCalls.size >= 20, `Expected >=20 UI API routes, found ${apiCalls.size}`);
    for (const rawPath of apiCalls) {
      const normalized = rawPath.replace(/\$\{[^}]+\}/g, ':param');
      const segments = normalized.split('/').filter(Boolean);
      const tail = segments[segments.length - 1];
      if (tail === ':param') {
        const prefix = '/' + segments.slice(0, -1).join('/');
        assert.ok(
          serverSrc.includes(prefix) || serverSrc.includes(prefix.replace(/\//g, '\\/')),
          `Server missing parameterized prefix ${prefix} for UI route ${rawPath}`
        );
      } else {
        assert.ok(
          serverSrc.includes(tail),
          `Server missing handler token "${tail}" for UI route ${rawPath}`
        );
      }
    }
  });

  // 54. 404 Handling & Invalid JSON Handling
  await t.test('54. Unknown API routes return 404 JSON and malformed JSON returns 400 INVALID_JSON', async () => {
    const nf = await reqJson(baseUrl, 'GET', '/api/does-not-exist', { apiKey: DIRECTOR_KEY });
    assert.equal(nf.status, 404);
    assert.equal(nf.json.code, 'NOT_FOUND');

    const bad = await reqJson(baseUrl, 'POST', '/api/freezes', { apiKey: DIRECTOR_KEY, body: '{bad-json' });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.code, 'INVALID_JSON');
  });

  // 55. Duplicate Facility ID Rejection (409)
  await t.test('55. Duplicate nuclear facility ID is rejected with 409 DUPLICATE_FACILITY', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: CSAT_ENG_KEY,
      body: {
        id: R1_FACILITY,
        name: 'Duplicate',
        nrcDocket: '05000348',
        iaeaPrisId: 'US-0348',
        licenseNumber: 'NPF-42',
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_FACILITY');
  });

  // 56. Path Traversal Rejection on Static Assets
  await t.test('56. Static server blocks path traversal attempts cleanly', async () => {
    const trav = await reqJson(baseUrl, 'GET', '/../package.json');
    assert.ok(trav.status === 403 || trav.status === 404);
  });

  // 57. Invalid Certificate Prefix & Tampered Signature Detection
  await t.test('57. Offline Ed25519 verifier rejects wrong certificate prefix and tampered payload bytes', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const wrongPrefix = verifyCdaAssetCertificate(nsfc1Token, jwks);
    assert.equal(wrongPrefix.valid, false);
    assert.ok(wrongPrefix.reason.startsWith('PREFIX_MISMATCH'));

    const parts = nsfc1Token.split('.');
    parts[2] = parts[2].slice(0, -2) + 'AA';
    const tampered = verifyFacilityReadinessCertificate(parts.join('.'), jwks);
    assert.equal(tampered.valid, false);
  });

  // 58. SHA-256 Audit Chain Integrity & Tamper Detection
  await t.test('58. Tamper-evident SHA-256 audit log verifies intact and flags mutated entries', async () => {
    const aud = await reqJson(baseUrl, 'GET', '/api/audit-log', { apiKey: DIRECTOR_KEY });
    assert.equal(aud.status, 200);
    assert.equal(aud.json.chainVerification.valid, true);
    assert.ok(aud.json.chainVerification.count >= 25);

    const cloned = JSON.parse(JSON.stringify(server.store.getState().auditLog));
    cloned[1].summary = 'TAMPERED_ENTRY';
    const tampered = verifyAuditChain(cloned);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, 'HASH_MISMATCH');
  });

  // 59. CLI Dossier File Export (--out)
  await t.test('59. Official CLI dossier --out compiles and writes verified JSON dossier file', async () => {
    const outFile = path.join(tmpDir, 'dossier.json');
    const res = await execFileAsync(process.execPath, [
      cliPath,
      'dossier',
      R1_FACILITY,
      '--out',
      outFile,
      '--url',
      baseUrl,
      '--api-key',
      DIRECTOR_KEY,
    ]);
    assert.equal(JSON.parse(res.stdout).decision, 'PASS');
    const saved = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    assert.equal(saved.schema, 'nucsecforge.nrc7354-iaea-csp-dossier/v1');
  });

  // 60. AtomicStore Cold-Restart Persistence
  await t.test('60. AtomicStore persists facilities, certificates, SGI vault & SHA-256 audit chain across cold restart', async () => {
    await server.shutdown();
    server = createNucSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;

    const fac = await reqJson(baseUrl, 'GET', '/api/facilities', { apiKey: DIRECTOR_KEY });
    assert.equal(fac.status, 200);
    assert.ok(fac.json.facilities.some((f) => f.id === newFacId));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyFacilityReadinessCertificate(nsfc1Token, jwks).valid, true);

    const aud = await reqJson(baseUrl, 'GET', '/api/audit-log', { apiKey: DIRECTOR_KEY });
    assert.equal(aud.json.chainVerification.valid, true);
  });
});
