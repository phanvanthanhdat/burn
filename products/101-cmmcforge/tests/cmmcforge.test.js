'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');

const { createApp } = require('../src/server');
const {
  CONTROL_CATALOG,
  MAX_SPRS_SCORE,
  MIN_SPRS_SCORE,
  TOTAL_SPRS_WEIGHT,
  validateCageCode,
  validateSamUei,
  createInitialControlStates,
  calculateSprsScore,
} = require('../src/cmmc-engine');
const { verifyAuditChain } = require('../src/security');
const {
  CmmcForgeClient,
  verifySspCertificate,
  verifySprsCertificate,
  verifyPoamCertificate,
  verifyIncidentCertificate,
  verifySubcontractorCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireCmmcCompliant,
  cmmcForgeWebhookMiddleware,
} = require('../sdk/index');

const KEY_ADMIN = 'cmmc_adm_demo_001';
const KEY_FSO = 'cmmc_fso_demo_002';
const KEY_AFFIRM = 'cmmc_aff_demo_003';
const KEY_ISSM = 'cmmc_issm_demo_004';
const KEY_NAVY = 'cmmc_navy_demo_005';
const KEY_AUDITOR = 'cmmc_aud_demo_006';

function httpRequest(baseUrl, method, routePath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(`${baseUrl}${routePath}`);
    const payload = body !== null ? (typeof body === 'string' ? body : JSON.stringify(body)) : null;
    const reqHeaders = { ...headers };
    if (payload !== null && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    if (payload !== null) {
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port,
        path: target.pathname + target.search,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const rawBuf = Buffer.concat(chunks);
          const text = rawBuf.toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, rawBuf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function runCliAsync(args) {
  return new Promise((resolve) => {
    const cliPath = path.join(__dirname, '..', 'bin', 'cmmcforge.js');
    execFile(process.execPath, [cliPath, ...args], { timeout: 8000 }, (err, stdout, stderr) => {
      resolve({
        exitCode: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        stdout: stdout || '',
        stderr: stderr || '',
      });
    });
  });
}

test('CMMCForge — Commercial 60-Subtest Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cmmcforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let app = createApp({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  let baseUrl = `http://127.0.0.1:${app.server.address().port}`;

  // Loopback webhook receiver server
  const receivedWebhooks = [];
  const whServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({ headers: req.headers, rawBody });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => whServer.listen(0, '127.0.0.1', resolve));
  const whReceiverUrl = `http://127.0.0.1:${whServer.address().port}/hook`;

  t.after(async () => {
    await app.close();
    await new Promise((resolve) => whServer.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let createdEnclaveId = '';
  let createdAssessmentId = '';
  let createdPoamId = '';
  let createdIncidentId = '';
  let createdSubId = '';
  let createdVaultDocId = '';
  let createdWaiverId = '';
  let createdInviteId = '';
  let createdPortalToken = '';
  let createdWebhookId = '';
  let webhookSecret1 = '';
  let webhookSecret2 = '';
  let firstSspCert = '';
  let rotatedSspCert = '';

  await t.test('01. Exact NIST SP 800-171 110-Control Catalog & Official SPRS -203..+110 Bounds', () => {
    assert.equal(CONTROL_CATALOG.length, 110);
    assert.equal(MAX_SPRS_SCORE, 110);
    assert.equal(TOTAL_SPRS_WEIGHT, 313);
    assert.equal(MIN_SPRS_SCORE, -203);
    const allMet = calculateSprsScore(createInitialControlStates('ALL_MET'));
    const allNotMet = calculateSprsScore(createInitialControlStates('ALL_NOT_MET'));
    assert.equal(allMet.sprsScore, 110);
    assert.equal(allMet.certificationStatus, 'FINAL_CERTIFIED');
    assert.equal(allNotMet.sprsScore, -203);
    assert.equal(allNotMet.sspMissing, true);
    assert.equal(allNotMet.certificationStatus, 'SSP_PREREQUISITE_MISSING');
  });

  await t.test('02. Official DoD CAGE Code & SAM.gov UEI Validators (Excludes I/O & Leading-Zero UEI)', () => {
    assert.equal(validateCageCode('1A2B3').valid, true);
    assert.equal(validateCageCode('1I2B3').valid, false);
    assert.equal(validateCageCode('1O2B3').valid, false);
    assert.equal(validateCageCode('1234').valid, false);
    assert.equal(validateSamUei('ZQ8M4N9P2R7T').valid, true);
    assert.equal(validateSamUei('0Q8M4N9P2R7T').valid, false);
    assert.equal(validateSamUei('ZQ8M4N9P2R7I').valid, false);
    assert.equal(validateSamUei('SHORT').valid, false);
  });

  await t.test('03. DoD Assessment Methodology Partial Credit Math (IA.L2-3.5.3 MFA -3 & SC.L2-3.13.11 FIPS -3)', () => {
    const states = createInitialControlStates('ALL_MET');
    states['IA.L2-3.5.3'].status = 'PARTIAL';
    states['SC.L2-3.13.11'].status = 'PARTIAL';
    const res = calculateSprsScore(states);
    assert.equal(res.sprsScore, 104); // 110 - 3 - 3 = 104
    assert.equal(res.partialCount, 2);
    assert.equal(res.nonPoamableGaps.length, 2);
    assert.equal(res.certificationStatus, 'NOT_CERTIFIABLE');
  });

  await t.test('04. 32 CFR §170.21 80% Conditional Certification Floor (88 MET Pass vs 87 MET Fail)', () => {
    const eligibleIds = CONTROL_CATALOG.filter((c) => c.poamEligible).map((c) => c.cmmcId);
    const states88 = createInitialControlStates('ALL_MET');
    const poams88 = [];
    const future = new Date(Date.now() + 60 * 86400 * 1000).toISOString();
    for (let i = 0; i < 22; i += 1) {
      states88[eligibleIds[i]].status = 'NOT_MET';
      poams88.push({ id: `p${i}`, controlId: eligibleIds[i], status: 'OPEN', dueDate: future });
    }
    const r88 = calculateSprsScore(states88, { poams: poams88 });
    assert.equal(r88.metCount, 88);
    assert.equal(r88.meets80PercentFloor, true);
    assert.equal(r88.certificationStatus, 'CONDITIONAL_ELIGIBLE');

    // Drop one more to 87 MET -> fails 80% floor
    states88[eligibleIds[22]].status = 'NOT_MET';
    poams88.push({ id: 'p22', controlId: eligibleIds[22], status: 'OPEN', dueDate: future });
    const r87 = calculateSprsScore(states88, { poams: poams88 });
    assert.equal(r87.metCount, 87);
    assert.equal(r87.meets80PercentFloor, false);
    assert.equal(r87.certificationStatus, 'NOT_CERTIFIABLE');
  });

  await t.test('05. Health, Catalog & Public Widget Posture Endpoints Return Security Headers', async () => {
    const h = await httpRequest(baseUrl, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.auditChainValid, true);
    assert.equal(h.headers['x-content-type-options'], 'nosniff');
    assert.equal(h.headers['x-frame-options'], 'DENY');
    assert.match(h.headers['content-security-policy'], /script-src 'self'/);

    const cat = await httpRequest(baseUrl, 'GET', '/api/catalog');
    assert.equal(cat.status, 200);
    assert.equal(cat.json.totalControls, 110);
    assert.equal(cat.json.minSprsScore, -203);

    const w = await httpRequest(baseUrl, 'GET', '/api/widget/posture?enclaveId=enc_army_001');
    assert.equal(w.status, 200);
    assert.equal(w.json.decision, 'PASS');
    assert.equal(w.json.sprsScore, 110);
  });

  await t.test('06. Unauthenticated API Calls Rejected with HTTP 401', async () => {
    const res = await httpRequest(baseUrl, 'GET', '/api/overview');
    assert.equal(res.status, 401);
    assert.equal(res.json.code, 'UNAUTHORIZED');
  });

  await t.test('07. Overview Returns Seeded Enclaves, Gates & Exact BigInt POA&M Totals', async () => {
    const res = await httpRequest(baseUrl, 'GET', '/api/overview', { headers: { 'X-API-Key': KEY_ADMIN } });
    assert.equal(res.status, 200);
    assert.equal(res.json.totals.enclaves, 3);
    assert.equal(res.json.totals.passingGates, 2); // Army FINAL + Navy CONDITIONAL
    assert.equal(res.json.totals.blockedGates, 1); // AF non-compliant
    assert.equal(res.json.totals.totalOpenPoamCostCents, '1275000'); // 450000 + 825000
  });

  await t.test('08. Prototype Pollution Payload Blocked Globally with HTTP 400', async () => {
    const res = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_ADMIN },
      body: '{"name":"Evil","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('09. Register New CUI Enclave & Verify DFARS FedRAMP Moderate Linter Gate', async () => {
    // Cloud CUI enclave without FedRAMP Moderate fails SSP certification lint
    const badCloud = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        name: 'Unapproved Cloud Enclave',
        cageCode: '5C6D7',
        samUei: 'M2N3P4Q5R6S7',
        targetLevel: 'LEVEL_2_C3PAO',
        contractBranch: 'SPACE_FORCE',
        usesExternalCsp: true,
        fedrampModerateEquivalent: false,
      },
    });
    assert.equal(badCloud.status, 201);
    assert.equal(badCloud.json.sspLint.valid, false);
    const certFail = await httpRequest(baseUrl, 'POST', `/api/enclaves/${badCloud.json.id}/certify`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: {},
    });
    assert.equal(certFail.status, 409);
    assert.equal(certFail.json.code, 'SSP_LINT_FAILED');

    // Valid enclave for full lifecycle testing
    const good = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        name: 'Orbital Guidance — Space Force CUI Enclave',
        cageCode: '3B4C5',
        samUei: 'A2B3C4D5E6F7',
        targetLevel: 'LEVEL_2_C3PAO',
        contractBranch: 'SPACE_FORCE',
        sspVersion: '2026.5',
        usesExternalCsp: true,
        fedrampModerateEquivalent: true,
        fips140ValidatedCrypto: true,
        controlOverrides: {
          'AC.L2-3.1.10': 'NOT_MET', // 1-pt POA&M eligible
        },
      },
    });
    assert.equal(good.status, 201);
    createdEnclaveId = good.json.id;
    assert.equal(good.json.score.sprsScore, 109);
  });

  await t.test('10. Dual-Control SoD Blocks Self-Certification of SSP (409) & Allows Affirming Official (CMSP1)', async () => {
    const selfCert = await httpRequest(baseUrl, 'POST', `/api/enclaves/${createdEnclaveId}/certify`, {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {},
    });
    assert.equal(selfCert.status, 403); // ISSM lacks enclaves:certify

    // Register as FSO then attempt FSO self-certify -> 409 SoD violation
    const fsoEnc = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_FSO },
      body: {
        name: 'FSO Self-Test Enclave',
        cageCode: '9Z8Y7',
        samUei: 'B2C3D4E5F6G7',
        contractBranch: 'ARMY',
        usesExternalCsp: false,
      },
    });
    assert.equal(fsoEnc.status, 201);
    const sodBlock = await httpRequest(baseUrl, 'POST', `/api/enclaves/${fsoEnc.json.id}/certify`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: {},
    });
    assert.equal(sodBlock.status, 409);
    assert.equal(sodBlock.json.code, 'SOD_DUAL_CONTROL_VIOLATION');

    // Affirming Official certifies ISSM's enclave -> 200 CMSP1
    const okCert = await httpRequest(baseUrl, 'POST', `/api/enclaves/${createdEnclaveId}/certify`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: { notes: 'Verified FedRAMP Moderate & FIPS 140-3 boundary' },
    });
    assert.equal(okCert.status, 200);
    firstSspCert = okCert.json.certificate;
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const verified = verifySspCertificate(firstSspCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.cageCode, '3B4C5');
  });

  await t.test('11. Control Update Rejects Invalid Partial Credit on Non-Eligible Controls (400)', async () => {
    const res = await httpRequest(baseUrl, 'POST', `/api/enclaves/${createdEnclaveId}/controls`, {
      headers: { 'X-API-Key': KEY_ISSM },
      body: { updates: [{ controlId: 'AC.L2-3.1.1', status: 'PARTIAL' }] },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PARTIAL_CREDIT_NOT_ALLOWED');
  });

  await t.test('12. 32 CFR §170.21 Rejects 5-Point & Prohibited 3-Point Controls on POA&M (409)', async () => {
    const fivePt = await httpRequest(baseUrl, 'POST', '/api/poams', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: createdEnclaveId,
        controlId: 'IA.L2-3.5.3',
        weaknessDescription: 'Attempt to POA&M 5-pt MFA',
      },
    });
    assert.equal(fivePt.status, 409);
    assert.equal(fivePt.json.code, 'POAM_INELIGIBLE_CONTROL');

    const prohibited3pt = await httpRequest(baseUrl, 'POST', '/api/poams', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: createdEnclaveId,
        controlId: 'AC.L2-3.1.20',
        weaknessDescription: 'Attempt to POA&M prohibited external connection control',
      },
    });
    assert.equal(prohibited3pt.status, 409);
    assert.equal(prohibited3pt.json.code, 'POAM_INELIGIBLE_CONTROL');
  });

  await t.test('13. 32 CFR §170.21(b) Enforces Hard 180-Calendar-Day POA&M Closeout Cap (409)', async () => {
    const over180 = new Date(Date.now() + 200 * 86400 * 1000).toISOString();
    const res = await httpRequest(baseUrl, 'POST', '/api/poams', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: createdEnclaveId,
        controlId: 'AC.L2-3.1.10',
        dueDate: over180,
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'POAM_EXCEEDS_180D_CAP');
  });

  await t.test('14. Create Eligible 180-Day POA&M with Exact Integer-Cent Cost & Verify Conditional Eligibility', async () => {
    const due120 = new Date(Date.now() + 120 * 86400 * 1000).toISOString();
    const res = await httpRequest(baseUrl, 'POST', '/api/poams', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: createdEnclaveId,
        controlId: 'AC.L2-3.1.10',
        estimatedCostCents: '310000',
        dueDate: due120,
        weaknessDescription: 'Session lock pattern-hiding display missing on Linux workstations',
        remediationPlan: 'Deploy GNOME dconf lock policy across all enclave workstations',
      },
    });
    assert.equal(res.status, 201);
    createdPoamId = res.json.id;
    assert.equal(res.json.estimatedCostCents, '310000');

    // Enclave now has 109/110 MET with 1 covered POA&M -> CONDITIONAL_ELIGIBLE
    const enc = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(enc.json.score.certificationStatus, 'CONDITIONAL_ELIGIBLE');
  });

  await t.test('15. Record SPRS Assessment & Enforce 32 CFR §170.22 Dual-Control Affirmation (CMSR1)', async () => {
    const asm = await httpRequest(baseUrl, 'POST', '/api/assessments', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: { enclaveId: createdEnclaveId, assessorOrg: 'OrbitSec C3PAO' },
    });
    assert.equal(asm.status, 201);
    createdAssessmentId = asm.json.id;
    assert.equal(asm.json.sprsScore, 109);

    // Gate still blocked before Affirmation
    const preGate = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}/cmmc-gate`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(preGate.json.decision, 'BLOCKED');
    assert.ok(preGate.json.blockers.includes('SPRS_AFFIRMATION_REQUIRED'));

    // Affirming Official affirms -> CMSR1
    const aff = await httpRequest(baseUrl, 'POST', `/api/assessments/${createdAssessmentId}/affirm`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: { notes: '32 CFR 170.22 senior executive affirmation complete' },
    });
    assert.equal(aff.status, 200);
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifySprsCertificate(aff.json.certificate, jwks).valid, true);

    const postGate = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}/cmmc-gate`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(postGate.json.decision, 'PASS');
  });

  await t.test('16. Dual-Control POA&M Closeout (CMPO1) Requires Evidence & Auto-Flips Control to MET (+110 SPRS)', async () => {
    // Missing evidence -> 400
    const noEv = await httpRequest(baseUrl, 'POST', `/api/poams/${createdPoamId}/close`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: {},
    });
    assert.equal(noEv.status, 400);
    assert.equal(noEv.json.code, 'CLOSEOUT_EVIDENCE_REQUIRED');

    // Valid independent closeout -> flips AC.L2-3.1.10 to MET, SPRS -> 110, FINAL_CERTIFIED
    const closed = await httpRequest(baseUrl, 'POST', `/api/poams/${createdPoamId}/close`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: { evidenceVaultDocId: 'vlt_dconf_proof_001', notes: 'Verified GNOME dconf GPO screenshots' },
    });
    assert.equal(closed.status, 200);
    assert.equal(closed.json.updatedScore.sprsScore, 110);
    assert.equal(closed.json.updatedScore.certificationStatus, 'FINAL_CERTIFIED');
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPoamCertificate(closed.json.certificate, jwks).valid, true);
  });

  await t.test('17. NIST OSCAL 1.1.2 SSP JSON Compiler Outputs All 110 Implemented Requirements', async () => {
    const res = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}/oscal-ssp`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(res.status, 200);
    const ssp = res.json['system-security-plan'];
    assert.equal(ssp.metadata['oscal-version'], '1.1.2');
    assert.equal(ssp['control-implementation']['implemented-requirements'].length, 110);
    const cageProp = ssp.metadata.props.find((p) => p.name === 'cage-code');
    assert.equal(cageProp.value, '3B4C5');
  });

  await t.test('18. DFARS 252.204-7012 72-Hour Overdue Incident Blocks Gate & Enforces Medium Assurance + 90d Forensic Preservation', async () => {
    const past80h = new Date(Date.now() - 80 * 3600 * 1000).toISOString();
    const inc = await httpRequest(baseUrl, 'POST', '/api/incidents', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: createdEnclaveId,
        contractNumber: 'FA8802-26-C-9901',
        summary: 'Unauthorized exfiltration alert on test CUI share',
        discoveredAt: past80h,
        mediumAssuranceCertVerified: false,
        forensicImagesPreserved: false,
      },
    });
    assert.equal(inc.status, 201);
    createdIncidentId = inc.json.id;
    assert.equal(inc.json.sla.overdue72h, true);

    // Enclave gate must now be BLOCKED by overdue DFARS 72h incident
    const blockedGate = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}/cmmc-gate`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(blockedGate.json.decision, 'BLOCKED');
    assert.ok(blockedGate.json.blockers.some((b) => b.startsWith('DFARS_72H_INCIDENT_OVERDUE:')));

    // Closure blocked without Medium Assurance Certificate (409)
    const noMed = await httpRequest(baseUrl, 'POST', `/api/incidents/${createdIncidentId}/close`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { dibnetCaseNumber: 'DIBNET-2026-7711', mediumAssuranceCertVerified: false, forensicImagesPreserved: true },
    });
    assert.equal(noMed.status, 409);
    assert.equal(noMed.json.code, 'MEDIUM_ASSURANCE_CERT_REQUIRED');

    // Closure blocked without 90-day forensic preservation (409)
    const noForensic = await httpRequest(baseUrl, 'POST', `/api/incidents/${createdIncidentId}/close`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { dibnetCaseNumber: 'DIBNET-2026-7711', mediumAssuranceCertVerified: true, forensicImagesPreserved: false },
    });
    assert.equal(noForensic.status, 409);
    assert.equal(noForensic.json.code, 'FORENSIC_90D_PRESERVATION_REQUIRED');

    // Valid Dual-Control closure -> CMIN1
    const closed = await httpRequest(baseUrl, 'POST', `/api/incidents/${createdIncidentId}/close`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { dibnetCaseNumber: 'DIBNET-2026-7711', mediumAssuranceCertVerified: true, forensicImagesPreserved: true },
    });
    assert.equal(closed.status, 200);
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyIncidentCertificate(closed.json.certificate, jwks).valid, true);
  });

  await t.test('19. DFARS 252.204-7021 Subcontractor Flow-Down Blocks Gate Until Dual-Control Verified (CMSC1)', async () => {
    const sub = await httpRequest(baseUrl, 'POST', '/api/subcontractors', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: createdEnclaveId,
        name: 'Titanium Propellant Assemblies Inc',
        cageCode: '6M7N8',
        samUei: 'D4E5F6G7H8J9',
        handlesCui: true,
        certifiedLevel: 'LEVEL_2_C3PAO',
        sprsScore: 106,
        dfars7012FlowdownAccepted: true,
        dfars7021FlowdownAccepted: true,
      },
    });
    assert.equal(sub.status, 201);
    createdSubId = sub.json.id;

    // Gate blocked while subcontractor is unverified
    const gateBefore = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}/cmmc-gate`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(gateBefore.json.decision, 'BLOCKED');
    assert.ok(gateBefore.json.blockers.includes('SUBCONTRACTOR_NONCOMPLIANT:6M7N8'));

    // Verify subcontractor with Affirming Official -> CMSC1 & Gate PASS
    const verified = await httpRequest(baseUrl, 'POST', `/api/subcontractors/${createdSubId}/verify`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: { notes: 'Verified SPRS & DFARS flow-down clauses' },
    });
    assert.equal(verified.status, 200);
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifySubcontractorCertificate(verified.json.certificate, jwks).valid, true);

    const gateAfter = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}/cmmc-gate`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(gateAfter.json.decision, 'PASS');
  });

  await t.test('20. Non-Waivable Statutory Guard Rejects Waiving DFARS 72h / 180d POA&M / 5-pt Controls (403)', async () => {
    for (const ruleCode of ['DFARS_72H_DIBNET_REPORT', 'POAM_180D_STATUTORY_CAP', 'NON_POAMABLE_5PT_CONTROL', 'SSP_MISSING_PREREQUISITE']) {
      const res = await httpRequest(baseUrl, 'POST', '/api/waivers', {
        headers: { 'X-API-Key': KEY_ISSM },
        body: { enclaveId: createdEnclaveId, ruleCode, justification: 'Attempt illegal waiver' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_BLOCK');
    }
  });

  await t.test('21. Operational Waiver Dual-Control Approval (CMWA1) & Revocation Lifecycle', async () => {
    const reqWav = await httpRequest(baseUrl, 'POST', '/api/waivers', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: createdEnclaveId,
        ruleCode: 'SUBCONTRACTOR_GRACE',
        durationDays: 15,
        justification: 'Awaiting C3PAO upload of tier-2 certificate',
      },
    });
    assert.equal(reqWav.status, 201);
    createdWaiverId = reqWav.json.id;

    const appWav = await httpRequest(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { notes: 'Approved 15-day operational grace window' },
    });
    assert.equal(appWav.status, 200);
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyWaiverCertificate(appWav.json.certificate, jwks).valid, true);

    const rev = await httpRequest(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/revoke`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { reason: 'Subcontractor verified ahead of schedule' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');
  });

  await t.test('22. 24-Hour Posture Radar Cooldown Enforcement (429) & Force Override (CMPR1)', async () => {
    const first = await httpRequest(baseUrl, 'POST', '/api/radar/run', {
      headers: { 'X-API-Key': KEY_FSO },
      body: {},
    });
    assert.equal(first.status, 200);
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPostureCertificate(first.json.certificate, jwks).valid, true);

    const cooldown = await httpRequest(baseUrl, 'POST', '/api/radar/run', {
      headers: { 'X-API-Key': KEY_FSO },
      body: {},
    });
    assert.equal(cooldown.status, 429);
    assert.equal(cooldown.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const forced = await httpRequest(baseUrl, 'POST', '/api/radar/run', {
      headers: { 'X-API-Key': KEY_FSO },
      body: { force: true },
    });
    assert.equal(forced.status, 200);
  });

  await t.test('23. Global DoD / DIBCAC Audit Freeze Locks Mutations (423) & Blocks Award Gate', async () => {
    const on = await httpRequest(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'X-API-Key': KEY_FSO },
      body: { active: true, reason: 'DIBCAC Onsite Assessment Freeze' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.dodAuditFreeze, true);

    const blockedMut = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_ADMIN },
      body: { name: 'Blocked', cageCode: '2B3C4', samUei: 'E2F3G4H5J6K7' },
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.json.code, 'DOD_AUDIT_FREEZE_ACTIVE');

    const frozenGate = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}/cmmc-gate`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(frozenGate.json.decision, 'BLOCKED');
    assert.equal(frozenGate.json.dodAuditFreeze, true);

    // Release freeze
    const off = await httpRequest(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'X-API-Key': KEY_FSO },
      body: { active: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.dodAuditFreeze, false);
  });

  await t.test('24. Dual-Key Ed25519 JWKS Rotation Verifies Both Legacy & New Certificates Offline', async () => {
    const rot = await httpRequest(baseUrl, 'POST', '/api/keys/rotate', {
      headers: { 'X-API-Key': KEY_FSO },
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeys, 2);

    // Issue new certificate under rotated key
    const freshEnc = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: { name: 'Post-Rotation Enclave', cageCode: '9K8L7', samUei: 'H2J3K4L5M6N7', contractBranch: 'ARMY' },
    });
    const freshCert = await httpRequest(baseUrl, 'POST', `/api/enclaves/${freshEnc.json.id}/certify`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: {},
    });
    rotatedSspCert = freshCert.json.certificate;

    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const vOld = verifySspCertificate(firstSspCert, jwks);
    const vNew = verifySspCertificate(rotatedSspCert, jwks);
    assert.equal(vOld.valid, true);
    assert.equal(vNew.valid, true);
    assert.notEqual(vOld.kid, vNew.kid);
  });

  await t.test('25. 7-Year AES-256-GCM AAD CUI Vault: Encrypt, Decrypt, KEK Rotation, Legal Hold (409), Retention Lock (409), Shred (410) & Tamper (422)', async () => {
    const stored = await httpRequest(baseUrl, 'POST', '/api/vault', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: createdEnclaveId,
        docType: 'C3PAO_ARTIFACT',
        cuiMarking: 'CUI//SP-CTI',
        title: 'FIPS 140-3 CMVP Module Evidence',
        content: 'CMVP-CERT-4991-VERIFIED-PAYLOAD',
      },
    });
    assert.equal(stored.status, 201);
    createdVaultDocId = stored.json.id;

    // Rotate KEK -> still decrypts cleanly
    const kekRot = await httpRequest(baseUrl, 'POST', '/api/vault/rotate-kek', {
      headers: { 'X-API-Key': KEY_FSO },
      body: {},
    });
    assert.equal(kekRot.status, 200);
    assert.equal(kekRot.json.kekVersion, 2);

    const dec = await httpRequest(baseUrl, 'GET', `/api/vault/${createdVaultDocId}/decrypt`, {
      headers: { 'X-API-Key': KEY_FSO },
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CMVP-CERT-4991-VERIFIED-PAYLOAD');

    // 7-year retention lock blocks normal shred (409)
    const retBlocked = await httpRequest(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: {},
    });
    assert.equal(retBlocked.status, 409);
    assert.equal(retBlocked.json.code, 'VAULT_RETENTION_LOCKED');

    // Legal hold blocks even bypassRetention shred (409)
    await httpRequest(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/legal-hold`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { hold: true, reason: 'DIBCAC Audit Inquiry' },
    });
    const holdBlocked = await httpRequest(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { bypassRetention: true },
    });
    assert.equal(holdBlocked.status, 409);
    assert.equal(holdBlocked.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    // Release hold & tamper-check a second vault doc (422)
    const doc2 = await httpRequest(baseUrl, 'POST', '/api/vault', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: { enclaveId: createdEnclaveId, title: 'Tamper Probe', content: 'ORIGINAL-DATA' },
    });
    const rawDoc2 = app.store.getState().vault.documents.find((d) => d.id === doc2.json.id);
    rawDoc2.ciphertext = 'ff' + rawDoc2.ciphertext.slice(2);
    const tampered = await httpRequest(baseUrl, 'GET', `/api/vault/${doc2.json.id}/decrypt`, {
      headers: { 'X-API-Key': KEY_FSO },
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');

    // Release hold on doc1 & shred -> 410 Gone on decrypt
    await httpRequest(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/legal-hold`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { hold: false },
    });
    const shredded = await httpRequest(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { bypassRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.status, 'SHREDDED');
    const gone = await httpRequest(baseUrl, 'GET', `/api/vault/${createdVaultDocId}/decrypt`, {
      headers: { 'X-API-Key': KEY_FSO },
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('26. Zero-Leakage External C3PAO Portal: Salted-Scrypt PIN Auth (CMXP1), Scoped RFI, Cross-Enclave 403 & Instant JTI Revocation (401)', async () => {
    const inv = await httpRequest(baseUrl, 'POST', '/api/portal-invites', {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: {
        enclaveId: createdEnclaveId,
        assessorRole: 'DIBCAC_AUDITOR',
        recipientName: 'DIBCAC Lead',
        recipientOrg: 'DCMA DIBCAC',
        pin: 'DIBCAC-7788',
      },
    });
    assert.equal(inv.status, 201);
    createdInviteId = inv.json.id;

    // Wrong PIN -> 401
    const badPin = await httpRequest(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: createdInviteId, pin: 'WRONG-PIN' },
    });
    assert.equal(badPin.status, 401);

    // Correct PIN -> CMXP1 token
    const goodAuth = await httpRequest(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: createdInviteId, pin: 'DIBCAC-7788' },
    });
    assert.equal(goodAuth.status, 200);
    assert.ok(goodAuth.json.token.startsWith('CMXP1.'));
    createdPortalToken = goodAuth.json.token;

    const ws = await httpRequest(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { 'X-Portal-Token': createdPortalToken },
    });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.enclave.id, createdEnclaveId);

    // Cross-enclave RFI blocked (403)
    const crossRfi = await httpRequest(baseUrl, 'POST', '/api/portal/rfis', {
      headers: { 'X-Portal-Token': createdPortalToken },
      body: { enclaveId: 'enc_army_001', question: 'Cross-enclave probe' },
    });
    assert.equal(crossRfi.status, 403);

    // Authorized RFI succeeds (201)
    const okRfi = await httpRequest(baseUrl, 'POST', '/api/portal/rfis', {
      headers: { 'X-Portal-Token': createdPortalToken },
      body: { controlId: 'SC.L2-3.13.11', question: 'Provide CMVP validation letter' },
    });
    assert.equal(okRfi.status, 201);

    // Revoke invite -> instant JTI invalidation (401)
    const rev = await httpRequest(baseUrl, 'POST', `/api/portal-invites/${createdInviteId}/revoke`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: {},
    });
    assert.equal(rev.status, 200);
    const afterRev = await httpRequest(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { 'X-Portal-Token': createdPortalToken },
    });
    assert.equal(afterRev.status, 401);
  });

  await t.test('27. 6-Role Branch-Scoped RBAC Isolation (NAVY Liaison Blocked from ARMY/SPACE_FORCE & Exports Scoped)', async () => {
    const navyList = await httpRequest(baseUrl, 'GET', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_NAVY },
    });
    assert.equal(navyList.status, 200);
    assert.ok(navyList.json.enclaves.every((e) => e.contractBranch === 'NAVY'));

    const crossRead = await httpRequest(baseUrl, 'GET', '/api/enclaves/enc_army_001', {
      headers: { 'X-API-Key': KEY_NAVY },
    });
    assert.equal(crossRead.status, 403);
    assert.equal(crossRead.json.code, 'BRANCH_SCOPE_FORBIDDEN');

    const navyCsv = await httpRequest(baseUrl, 'GET', '/api/exports/enclaves.csv', {
      headers: { 'X-API-Key': KEY_NAVY },
    });
    assert.equal(navyCsv.status, 200);
    assert.ok(navyCsv.text.includes('enc_navy_002'));
    assert.ok(!navyCsv.text.includes('enc_army_001'));

    // Auditor is strictly read-only (403 on write)
    const audWrite = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_AUDITOR },
      body: { name: 'Auditor Attempt', cageCode: '2C3D4', samUei: 'G2H3J4K5L6M7' },
    });
    assert.equal(audWrite.status, 403);
  });

  await t.test('28. Hardened SSRF Defense Blocks Protocols, Credentials, Obfuscated IPv4, Hex IPv4-Mapped IPv6 & Cloud Metadata', async () => {
    const ssrfUrls = [
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/_INFO',
      'http://admin:pass@example.com/hook',
      'http://2130706433/hook',          // decimal 127.0.0.1
      'http://0177.0.0.1/hook',          // octal 127.0.0.1
      'http://0x7f.0.0.1/hook',          // hex 127.0.0.1
      'http://127.1/hook',               // short IPv4
      'http://[::ffff:7f00:1]/hook',     // hex IPv4-mapped IPv6 loopback
      'http://169.254.169.254/latest/meta-data',
      'http://metadata.google.internal/computeMetadata',
      'http://10.0.0.5/internal',
      'http://192.168.1.10/router',
    ];
    for (const badUrl of ssrfUrls) {
      const res = await httpRequest(baseUrl, 'POST', '/api/webhooks', {
        headers: { 'X-API-Key': KEY_FSO },
        body: { name: 'SSRF Probe', url: badUrl },
      });
      assert.equal(res.status, 400, `Expected 400 SSRF block for ${badUrl}`);
      assert.ok(String(res.json.code).startsWith('SSRF_'));
    }
  });

  await t.test('29. Live Dual-Secret HMAC-SHA256 Webhooks, Secret Rotation Grace Window & Delivery Replay', async () => {
    const reg = await httpRequest(baseUrl, 'POST', '/api/webhooks', {
      headers: { 'X-API-Key': KEY_FSO },
      body: { name: 'Loopback SIEM Receiver', url: whReceiverUrl, events: ['*'] },
    });
    assert.equal(reg.status, 201);
    createdWebhookId = reg.json.id;
    webhookSecret1 = reg.json.secret;

    const rot = await httpRequest(baseUrl, 'POST', `/api/webhooks/${createdWebhookId}/rotate-secret`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: { graceSeconds: 3600 },
    });
    assert.equal(rot.status, 200);
    webhookSecret2 = rot.json.secret;

    // Trigger event via forced posture radar
    const prevCount = receivedWebhooks.length;
    await httpRequest(baseUrl, 'POST', '/api/radar/run', {
      headers: { 'X-API-Key': KEY_FSO },
      body: { force: true },
    });
    assert.ok(receivedWebhooks.length > prevCount);
    const latest = receivedWebhooks[receivedWebhooks.length - 1];
    const sigHeader = latest.headers['x-cmmcforge-signature'];
    assert.ok(sigHeader.includes('v1=') && sigHeader.includes('v1_prev='));
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHeader, [webhookSecret2]).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHeader, [webhookSecret1]).valid, true);

    // Replay delivery
    const whList = (await httpRequest(baseUrl, 'GET', '/api/webhooks', { headers: { 'X-API-Key': KEY_FSO } })).json;
    const delId = whList.deliveries[whList.deliveries.length - 1].id;
    const replay = await httpRequest(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {
      headers: { 'X-API-Key': KEY_FSO },
      body: {},
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.ok, true);
  });

  await t.test('30. Live SSE Real-Time Event Stream Delivers Connected Handshake & Domain Broadcast', async () => {
    const sseData = await new Promise((resolve, reject) => {
      const target = new URL(`${baseUrl}/api/events?apiKey=${KEY_ADMIN}`);
      const req = http.get(target, (res) => {
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: connected') && buf.includes('event: radar.completed')) {
            req.destroy();
            resolve(buf);
          }
        });
        setTimeout(() => {
          httpRequest(baseUrl, 'POST', '/api/radar/run', {
            headers: { 'X-API-Key': KEY_FSO },
            body: { force: true },
          }).catch(() => {});
        }, 40);
      });
      req.on('error', () => {});
      setTimeout(() => reject(new Error('SSE timeout')), 4000);
    });
    assert.ok(sseData.includes('event: connected'));
    assert.ok(sseData.includes('event: radar.completed'));
  });

  await t.test('31. Wire-Verified UTF-8 BOM (0xEF 0xBB 0xBF) CSV Exports with Excel Formula Neutralization', async () => {
    // Register enclave with Excel formula injection payload in name
    await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        name: '=CMD|\' /C calc\'!A0 <script>alert(1)</script>',
        cageCode: '5F6G7',
        samUei: 'T2V3W4X5Y6Z7',
        contractBranch: 'ARMY',
      },
    });
    for (const kind of ['enclaves', 'controls', 'poams', 'incidents', 'subcontractors', 'audit']) {
      const res = await httpRequest(baseUrl, 'GET', `/api/exports/${kind}.csv`, {
        headers: { 'X-API-Key': KEY_ADMIN },
      });
      assert.equal(res.status, 200);
      assert.equal(res.rawBuf[0], 0xef);
      assert.equal(res.rawBuf[1], 0xbb);
      assert.equal(res.rawBuf[2], 0xbf);
      if (kind === 'enclaves') {
        assert.ok(res.text.includes("'=CMD"));
      }
    }
  });

  await t.test('32. XSS-Safe Printable A4 Executive Assessment Dossier HTML Escapes Injected Script Tags', async () => {
    const res = await httpRequest(baseUrl, 'GET', '/api/exports/dossier.html', {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(res.status, 200);
    assert.ok(res.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(!res.text.includes('<script>alert(1)</script>'));
  });

  await t.test('33. Prometheus /metrics Exposes Authentic CMMC Gauges & Counters', async () => {
    const res = await httpRequest(baseUrl, 'GET', '/api/metrics');
    assert.equal(res.status, 200);
    assert.ok(res.text.includes('cmmcforge_requests_total'));
    assert.ok(res.text.includes('cmmcforge_enclaves_passing_total'));
    assert.ok(res.text.includes('cmmcforge_open_poams_total'));
  });

  await t.test('34. Official SDK Client & Express Middlewares (requireCmmcCompliant HTTP 451/423 + Webhook 401)', async () => {
    const client = new CmmcForgeClient({ baseUrl, apiKey: KEY_ADMIN });
    const ov = await client.getOverview();
    assert.ok(ov.totals.enclaves >= 3);

    // Express middleware PASS on enc_army_001
    const mwPass = requireCmmcCompliant({ baseUrl, apiKey: KEY_ADMIN, enclaveId: 'enc_army_001' });
    let nextCalled = false;
    await mwPass({ headers: {}, params: {} }, { status: () => ({ json: () => {} }) }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    // Express middleware BLOCKED (HTTP 451) on non-compliant enc_af_003
    const mwBlock = requireCmmcCompliant({ baseUrl, apiKey: KEY_ADMIN, enclaveId: 'enc_af_003' });
    let capturedStatus = 0;
    let capturedBody = null;
    await mwBlock(
      { headers: {}, params: {} },
      { status: (s) => ({ json: (b) => { capturedStatus = s; capturedBody = b; } }) },
      () => {}
    );
    assert.equal(capturedStatus, 451);
    assert.equal(capturedBody.code, 'CMMC2_COMPLIANCE_GATE_BLOCKED');

    // Webhook middleware rejects forged signature with HTTP 401
    const whMw = cmmcForgeWebhookMiddleware({ secrets: [webhookSecret2] });
    let whStatus = 0;
    whMw(
      { headers: { 'x-cmmcforge-signature': 't=1,v1=deadbeef' }, body: {} },
      { status: (s) => ({ json: () => { whStatus = s; } }) },
      () => {}
    );
    assert.equal(whStatus, 401);
  });

  await t.test('35. Official Async CLI (validate-cage, validate-uei, score-sprs, cmmc-gate exit 0/2, verify-cert)', async () => {
    const cOk = await runCliAsync(['validate-cage', '1A2B3']);
    assert.equal(cOk.exitCode, 0);
    const cBad = await runCliAsync(['validate-cage', '1O2B3']);
    assert.equal(cBad.exitCode, 2);

    const uOk = await runCliAsync(['validate-uei', 'ZQ8M4N9P2R7T']);
    assert.equal(uOk.exitCode, 0);
    const uBad = await runCliAsync(['validate-uei', '0Q8M4N9P2R7T']);
    assert.equal(uBad.exitCode, 2);

    const gPass = await runCliAsync(['cmmc-gate', '--enclave', 'enc_army_001', '--url', baseUrl, '--api-key', KEY_ADMIN]);
    assert.equal(gPass.exitCode, 0);
    const gBlock = await runCliAsync(['cmmc-gate', '--enclave', 'enc_af_003', '--url', baseUrl, '--api-key', KEY_ADMIN]);
    assert.equal(gBlock.exitCode, 2);

    const jwksFile = path.join(tmpDir, 'jwks.json');
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    fs.writeFileSync(jwksFile, JSON.stringify(jwks), 'utf8');
    const vc = await runCliAsync(['verify-cert', '--cert', firstSspCert, '--jwks', jwksFile, '--prefix', 'CMSP1']);
    assert.equal(vc.exitCode, 0);
  });

  // Additional granular statutory, security, UI, CSP, route-parity, and persistence tests (36..60)
  await t.test('36. Verify All 14 NIST SP 800-171 Control Families Present & Exact Family Totals Sum to 110', () => {
    const res = calculateSprsScore(createInitialControlStates('ALL_MET'));
    assert.equal(res.familyBreakdown.length, 14);
    const sum = res.familyBreakdown.reduce((a, f) => a + f.total, 0);
    assert.equal(sum, 110);
  });

  await t.test('37. Verify Exact Statutory Weight Distribution (44x5 + 14x3 + 51x1 + 1x0 = 313)', () => {
    const w5 = CONTROL_CATALOG.filter((c) => c.weight === 5).length;
    const w3 = CONTROL_CATALOG.filter((c) => c.weight === 3).length;
    const w1 = CONTROL_CATALOG.filter((c) => c.weight === 1).length;
    const w0 = CONTROL_CATALOG.filter((c) => c.weight === 0).length;
    assert.equal(w5, 44);
    assert.equal(w3, 14);
    assert.equal(w1, 51);
    assert.equal(w0, 1);
    assert.equal(w5 * 5 + w3 * 3 + w1 * 1 + w0 * 0, 313);
  });

  await t.test('38. Verify CMMC Level 1 FCI Enclave Uses Authentic 17 FAR 52.204-21 Practices', () => {
    const l1Count = CONTROL_CATALOG.filter((c) => c.level1).length;
    assert.equal(l1Count, 17);
    const states = createInitialControlStates('ALL_NOT_MET');
    for (const c of CONTROL_CATALOG) {
      if (c.level1) states[c.cmmcId].status = 'MET';
    }
    const r = calculateSprsScore(states, { targetLevel: 'LEVEL_1' });
    assert.equal(r.level1MetCount, 17);
    assert.equal(r.certificationStatus, 'FINAL_CERTIFIED');
  });

  await t.test('39. Verify CA.L2-3.12.4 SSP Prerequisite Blocks SPRS Assessment Submission (409)', async () => {
    const enc = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        name: 'No SSP Enclave',
        cageCode: '4D5E6',
        samUei: 'N2P3Q4R5S6T7',
        contractBranch: 'ARMY',
        controlOverrides: { 'CA.L2-3.12.4': 'NOT_MET' },
      },
    });
    const asm = await httpRequest(baseUrl, 'POST', '/api/assessments', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: { enclaveId: enc.json.id },
    });
    assert.equal(asm.status, 409);
    assert.equal(asm.json.code, 'SSP_PREREQUISITE_MISSING');
  });

  await t.test('40. Verify Overdue 180-Day POA&M Revokes Conditional Certification Status', () => {
    const states = createInitialControlStates('ALL_MET');
    states['AT.L2-3.2.3'].status = 'NOT_MET';
    const pastDue = new Date(Date.now() - 2 * 86400 * 1000).toISOString();
    const score = calculateSprsScore(states, {
      poams: [{ id: 'p_late', controlId: 'AT.L2-3.2.3', status: 'OPEN', dueDate: pastDue }],
    });
    assert.equal(score.overduePoams.length, 1);
    assert.equal(score.certificationStatus, 'NOT_CERTIFIABLE');
  });

  await t.test('41. Verify Uncovered POA&M-Eligible Gap Fails Conditional Certification Until POA&M Opened', () => {
    const states = createInitialControlStates('ALL_MET');
    states['AT.L2-3.2.3'].status = 'NOT_MET';
    const score = calculateSprsScore(states, { poams: [] });
    assert.deepEqual(score.uncoveredPoamGaps, ['AT.L2-3.2.3']);
    assert.equal(score.certificationStatus, 'NOT_CERTIFIABLE');
  });

  await t.test('42. Verify Duplicate Open POA&M on Same Control Rejected (409)', async () => {
    const dup = await httpRequest(baseUrl, 'POST', '/api/poams', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: { enclaveId: 'enc_navy_002', controlId: 'AT.L2-3.2.3' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'POAM_ALREADY_OPEN');
  });

  await t.test('43. Verify Invalid Negative or Float POA&M Cost Cents Rejected (400)', async () => {
    const bad = await httpRequest(baseUrl, 'POST', '/api/poams', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: { enclaveId: createdEnclaveId, controlId: 'AT.L2-3.2.3', estimatedCostCents: '12.50' },
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.code, 'INVALID_COST_CENTS');
  });

  await t.test('44. Verify Control Status Mutation Automatically Marks Prior SPRS Affirmation Stale', async () => {
    await httpRequest(baseUrl, 'POST', `/api/enclaves/${createdEnclaveId}/controls`, {
      headers: { 'X-API-Key': KEY_ISSM },
      body: { updates: [{ controlId: 'AC.L2-3.1.11', status: 'MET', implementationNotes: 'Re-verified' }] },
    });
    const enc = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(enc.json.sprsAttestationStale, true);
  });

  await t.test('45. Verify Subcontractor with Level 1 Handling CUI Fails DFARS 252.204-7021 Verification (409)', async () => {
    const badSub = await httpRequest(baseUrl, 'POST', '/api/subcontractors', {
      headers: { 'X-API-Key': KEY_ISSM },
      body: {
        enclaveId: 'enc_army_001',
        name: 'Under-Certified Machine Shop',
        cageCode: '2H3J4',
        samUei: 'P2Q3R4S5T6V7',
        handlesCui: true,
        certifiedLevel: 'LEVEL_1',
        sprsScore: 100,
        dfars7012FlowdownAccepted: true,
        dfars7021FlowdownAccepted: true,
      },
    });
    assert.equal(badSub.status, 201);
    const ver = await httpRequest(baseUrl, 'POST', `/api/subcontractors/${badSub.json.id}/verify`, {
      headers: { 'X-API-Key': KEY_AFFIRM },
      body: {},
    });
    assert.equal(ver.status, 409);
    assert.equal(ver.json.code, 'SUBCONTRACTOR_FLOWDOWN_NONCOMPLIANT');
    // Clean up test sub so Army enclave remains PASS
    app.store.mutate((st) => {
      st.subcontractors = st.subcontractors.filter((s) => s.id !== badSub.json.id);
    });
  });

  await t.test('46. Verify Certificate Offline Verifier Rejects Tampered Signature & Wrong Prefix', async () => {
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const wrongPrefix = verifySprsCertificate(firstSspCert, jwks);
    assert.equal(wrongPrefix.valid, false);
    const tampered = firstSspCert.slice(0, -4) + 'AAAA';
    const badSig = verifySspCertificate(tampered, jwks);
    assert.equal(badSig.valid, false);
  });

  await t.test('47. Verify Public Certificate Verification Endpoint (/api/certificates/verify)', async () => {
    const res = await httpRequest(baseUrl, 'POST', '/api/certificates/verify', {
      body: { certificate: firstSspCert, expectedPrefix: 'CMSP1' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.valid, true);
  });

  await t.test('48. Verify /api/validate/identifiers Endpoint Validates CAGE & UEI Live', async () => {
    const res = await httpRequest(baseUrl, 'POST', '/api/validate/identifiers', {
      headers: { 'X-API-Key': KEY_ADMIN },
      body: { cageCode: '1A2B3', samUei: 'ZQ8M4N9P2R7T' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.cage.valid, true);
    assert.equal(res.json.uei.valid, true);
  });

  await t.test('49. Verify /api/me Returns Exact RBAC Identity & Branch Scope', async () => {
    const res = await httpRequest(baseUrl, 'GET', '/api/me', { headers: { 'X-API-Key': KEY_NAVY } });
    assert.equal(res.status, 200);
    assert.equal(res.json.actor.role, 'NAVY_PROGRAM_LIAISON');
    assert.equal(res.json.actor.branchScope, 'NAVY');
  });

  await t.test('50. Verify Express Middleware Returns HTTP 423 When Global DoD Audit Freeze Active', async () => {
    await httpRequest(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'X-API-Key': KEY_FSO },
      body: { active: true, reason: 'MW Freeze Test' },
    });
    const mw = requireCmmcCompliant({ baseUrl, apiKey: KEY_ADMIN, enclaveId: 'enc_army_001' });
    let st = 0;
    await mw({ headers: {}, params: {} }, { status: (s) => ({ json: () => { st = s; } }) }, () => {});
    assert.equal(st, 423);
    await httpRequest(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'X-API-Key': KEY_FSO },
      body: { active: false },
    });
  });

  await t.test('51. Verify CLI score-sprs & oscal-ssp Subcommands Return Valid JSON', async () => {
    const s = await runCliAsync(['score-sprs', '--gaps', 'AT.L2-3.2.3']);
    assert.equal(s.exitCode, 2); // uncovered gap -> NOT_CERTIFIABLE
    const parsed = JSON.parse(s.stdout);
    assert.equal(parsed.sprsScore, 109);

    const osc = await runCliAsync(['oscal-ssp', '--enclave', 'enc_army_001', '--url', baseUrl, '--api-key', KEY_ADMIN]);
    assert.equal(osc.exitCode, 0);
    assert.equal(JSON.parse(osc.stdout)['system-security-plan'].metadata['oscal-version'], '1.1.2');
  });

  await t.test('52. Verify Static Assets Served Cleanly (/, /portal, /styles.css, /app.js, /portal.js, /widget.js)', async () => {
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const res = await httpRequest(baseUrl, 'GET', asset);
      assert.equal(res.status, 200, `Asset ${asset} should return 200`);
    }
  });

  await t.test('53. Verify Strict CSP Hygiene — Zero Inline Scripts, Styles, Event Handlers or innerHTML', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(content), `${htmlFile} must not have inline <script>`);
      assert.ok(!/<style\b/i.test(content), `${htmlFile} must not have inline <style>`);
      assert.ok(!/\bon[a-z]+\s*=/i.test(content), `${htmlFile} must not have inline on*= handlers`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.ok(!/\b(innerHTML|outerHTML|insertAdjacentHTML|eval\(|new Function)\b/.test(content), `${jsFile} must avoid unsafe DOM/eval sinks`);
    }
  });

  await t.test('54. Verify 100% UI-to-API Route Parity Across public/app.js, public/portal.js & public/widget.js', () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const pubFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiUrls = new Set();
    for (const file of pubFiles) {
      const code = fs.readFileSync(path.join(__dirname, '..', 'public', file), 'utf8');
      const matches = code.matchAll(/['"`](\/api\/[a-zA-Z0-9_${}\-/.]+)(?:\?[^'"`]*)?['"`]/g);
      for (const m of matches) {
        apiUrls.add(m[1]);
      }
    }
    assert.ok(apiUrls.size >= 15, `Expected >=15 UI API endpoints, found ${apiUrls.size}`);
    for (const rawRoute of apiUrls) {
      const normalized = rawRoute.replace(/\$\{[^}]+\}/g, ':param');
      const regexPattern = normalized
        .replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        .replace(/:param/g, '([^/]+|[^\\s]+)');
      const foundDirect = serverSrc.includes(`'${normalized}'`) || serverSrc.includes(`"${normalized}"`);
      const parts = normalized.split('/').filter(Boolean);
      const staticPrefix = parts.slice(0, 2).join('/');
      const foundRegex = serverSrc.includes(staticPrefix) && (foundDirect || new RegExp(parts[parts.length - 1].replace(':param', '')).test(serverSrc));
      assert.ok(foundDirect || foundRegex, `UI route ${rawRoute} (${normalized}) not backed by src/server.js`);
    }
  });

  await t.test('55. Verify Audit Endpoint & Full SHA-256 Tamper-Evident Chain Integrity', async () => {
    const res = await httpRequest(baseUrl, 'GET', '/api/audit', { headers: { 'X-API-Key': KEY_ADMIN } });
    assert.equal(res.status, 200);
    assert.equal(res.json.chain.valid, true);
    assert.ok(res.json.chain.count >= 15);
    assert.equal(verifyAuditChain(app.store.getState().auditLog).valid, true);
  });

  await t.test('56. Verify Audit Chain Detects Any Tampered Entry', () => {
    const clone = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    clone[0].action = 'TAMPERED_ACTION';
    const check = verifyAuditChain(clone);
    assert.equal(check.valid, false);
    assert.equal(check.brokenAt, 0);
  });

  await t.test('57. Verify Unknown Route Returns Clean JSON 404 & Malformed JSON Returns 400', async () => {
    const nf = await httpRequest(baseUrl, 'GET', '/api/nonexistent-route', { headers: { 'X-API-Key': KEY_ADMIN } });
    assert.equal(nf.status, 404);
    assert.equal(nf.json.code, 'NOT_FOUND');

    const badJson = await httpRequest(baseUrl, 'POST', '/api/enclaves', {
      headers: { 'X-API-Key': KEY_ADMIN },
      body: '{invalid-json',
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.code, 'INVALID_JSON');
  });

  await t.test('58. Verify Navy Enclave Conditional Gate Passes & Lists 2 Seeded POA&Ms', async () => {
    const gate = await httpRequest(baseUrl, 'GET', '/api/enclaves/enc_navy_002/cmmc-gate', {
      headers: { 'X-API-Key': KEY_NAVY },
    });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.certificationStatus, 'CONDITIONAL_ELIGIBLE');
    assert.equal(gate.json.openPoamCount, 2);
  });

  await t.test('59. Verify Seeded C3PAO Portal Invite (pinv_c3pao_001 / C3PAO-2026) Works Out-of-the-Box', async () => {
    const auth = await httpRequest(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'pinv_c3pao_001', pin: 'C3PAO-2026' },
    });
    assert.equal(auth.status, 200);
    assert.equal(auth.json.invite.assessorRole, 'C3PAO_LEAD_ASSESSOR');
  });

  await t.test('60. Verify AtomicStore Cold-Restart Persistence Across Full Server Shutdown & Reload', async () => {
    await app.close();
    app = createApp({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${app.server.address().port}`;

    const enc = await httpRequest(baseUrl, 'GET', `/api/enclaves/${createdEnclaveId}`, {
      headers: { 'X-API-Key': KEY_ADMIN },
    });
    assert.equal(enc.status, 200);
    assert.equal(enc.json.cageCode, '3B4C5');
    assert.equal(enc.json.sspCertificate, firstSspCert);

    const aud = await httpRequest(baseUrl, 'GET', '/api/audit', { headers: { 'X-API-Key': KEY_ADMIN } });
    assert.equal(aud.status, 200);
    assert.equal(aud.json.chain.valid, true);
  });
});
