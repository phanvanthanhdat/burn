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

const { createKybForgeServer } = require('../src/server');
const { verifyAuditChain, validateOutboundUrl } = require('../src/security');
const {
  validateUsEin,
  validateLei,
  computeLeiCheckDigits,
  validateVnMst,
  validateEuVat,
  validateSgUen,
  validateUkCrn,
} = require('../src/registry-engine');
const {
  KYBForgeClient,
  verifyCertificateOffline,
  requireKybCleared,
  kybForgeWebhookMiddleware,
} = require('../sdk');

const ADMIN_KEY = 'kb_adm_demo_2026';
const ANALYST_KEY = 'kb_rev_demo_2026';
const MLRO_KEY = 'kb_sec_demo_2026';
const AUDITOR_KEY = 'kb_aud_demo_2026';

function rawRequest(baseUrl, method, routePath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(`${baseUrl}${routePath}`);
    const bodyBuf = body === null ? null : Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
    const reqHeaders = { ...headers };
    if (bodyBuf !== null && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    if (bodyBuf !== null) {
      reqHeaders['Content-Length'] = bodyBuf.length;
    }
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // non-JSON response
          }
          resolve({ status: res.statusCode, headers: res.headers, buffer: buf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (bodyBuf !== null) req.write(bodyBuf);
    req.end();
  });
}

test('KYBForge Full Commercial & Regulatory Verification Suite (38 tests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kybforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const appInstance = createKybForgeServer({ dataFile, allowLocalhostWebhooks: true });
  await new Promise((resolve) => appInstance.server.listen(0, '127.0.0.1', resolve));
  const { port } = appInstance.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const adminClient = new KYBForgeClient({ baseUrl, apiKey: ADMIN_KEY });
  const analystClient = new KYBForgeClient({ baseUrl, apiKey: ANALYST_KEY });
  const mlroClient = new KYBForgeClient({ baseUrl, apiKey: MLRO_KEY });

  t.after(async () => {
    await appInstance.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health, JWKS discovery & Public Trust Summary', async () => {
    const health = await adminClient.getHealth();
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'KYBForge');
    assert.equal(health.auditChainValid, true);
    assert.ok(health.activeSigningKid.startsWith('kbk_'));

    const jwks = await adminClient.getJwks();
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);
    assert.equal(jwks.keys[0].alg, 'EdDSA');

    const pub = await rawRequest(baseUrl, 'GET', '/api/public/trust-summary');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.ed25519Verified, true);
    assert.equal(pub.json.auditChainValid, true);
  });

  await t.test('02. Seeded demo workspace overview & 5-application risk distribution', async () => {
    const ov = await adminClient.getOverview();
    assert.equal(ov.totals.applications, 5);
    assert.equal(ov.totals.approved, 2); // acme_cloud + berlin_saas
    assert.equal(ov.radarSummary.overdueCount, 1); // berlin_saas
    assert.equal(ov.byTier.PROHIBITED, 1); // crimson_shell
    assert.equal(ov.byTier.HIGH, 1); // cayman_fintech
  });

  await t.test('03. Strict RBAC enforcement (401 unauth, 403 auditor write, 403 reviewer KEK rotate)', async () => {
    const unauth = await rawRequest(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);

    const audWrite = await rawRequest(baseUrl, 'POST', '/api/applications', {
      headers: { 'X-API-Key': AUDITOR_KEY },
      body: { legalName: 'Unauthorized Corp' },
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.code, 'FORBIDDEN_ROLE');

    const revKek = await rawRequest(baseUrl, 'POST', '/api/vault/rotate-kek', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: {},
    });
    assert.equal(revKek.status, 403);
  });

  await t.test('04. US EIN deterministic validator rejects invalid IRS prefixes & zero serials', async () => {
    assert.equal(validateUsEin('84-2910452').valid, true);
    assert.equal(validateUsEin('07-1234567').valid, false);
    assert.equal(validateUsEin('07-1234567').reason, 'IRS_INVALID_EIN_PREFIX_07');
    assert.equal(validateUsEin('00-9999999').valid, false);
    assert.equal(validateUsEin('84-0000000').valid, false);
  });

  await t.test('05. ISO 17442 LEI MOD 97-10 validator passes valid & rejects tampered check digits', async () => {
    const validLei = computeLeiCheckDigits('549300KYBFORGE2026');
    const ok = validateLei(validLei);
    assert.equal(ok.valid, true);
    const tampered = `${validLei.slice(0, 19)}${validLei[19] === '9' ? '0' : '9'}`;
    const bad = validateLei(tampered);
    assert.equal(bad.valid, false);
    assert.equal(bad.reason, 'LEI_ISO7064_MOD97_CHECKSUM_FAILED');
  });

  await t.test('06. Vietnam Enterprise Tax Code (VN_MST) exact MOD-11 validator', async () => {
    const ok1 = validateVnMst('0315248910');
    assert.equal(ok1.valid, true);
    assert.equal(ok1.country, 'VN');
    const okBranch = validateVnMst('0315248910-001');
    assert.equal(okBranch.valid, true);
    assert.equal(okBranch.details.branchCode, '001');
    const bad = validateVnMst('0315248919');
    assert.equal(bad.valid, false);
    assert.equal(bad.reason, 'VN_MST_MOD11_CHECKSUM_FAILED');
  });

  await t.test('07. EU/UK VAT (DE/FR/NL/BE/PL/GB), SG UEN & UK CRN deterministic validators', async () => {
    assert.equal(validateEuVat('DE294817367').valid, true);
    assert.equal(validateEuVat('DE294817368').valid, false);
    // FR: siren 404833048 -> 404833048 % 97 = 56; (12 + 3*56) % 97 = 180 % 97 = 83 -> FR83404833048
    assert.equal(validateEuVat('FR83404833048').valid, true);
    assert.equal(validateEuVat('FR84404833048').valid, false);
    // GB: 9999999 -> weighted sum 315; (315 + 73) % 97 = 0 -> GB999999973
    assert.equal(validateEuVat('GB999999973').valid, true);
    assert.equal(validateEuVat('GB999999974').valid, false);
    // NL: Supports both corporate 11-proef (NL004495445B01) & post-2020 Mod-97 BTW-id (NL000099998B57)
    assert.equal(validateEuVat('NL004495445B01').valid, true);
    assert.equal(validateEuVat('NL000099998B57').valid, true);
    assert.equal(validateEuVat('NL004495446B02').valid, false);
    // BE: base 04030192 -> 4030192 % 97 = 36 -> 97 - 36 = 61 -> BE0403019261
    assert.equal(validateEuVat('BE0403019261').valid, true);
    assert.equal(validateEuVat('BE0403019260').valid, false);
    // PL: 5260250995 -> weights [6,5,7,2,3,4,5,6,7] => 30+10+42+0+6+20+0+54+63=225 % 11 = 5
    assert.equal(validateEuVat('PL5260250995').valid, true);
    assert.equal(validateEuVat('PL5260250994').valid, false);
    assert.equal(validateSgUen('201912345A').valid, true);
    assert.equal(validateUkCrn('SC654321').valid, true);
    assert.equal(validateUkCrn('INVALID').valid, false);

    // Also test via REST endpoint
    const apiRes = await adminClient.validateRegistryId('VN_MST', '0315248910');
    assert.equal(apiRes.validation.valid, true);
  });

  await t.test('08. Registry standing (DISSOLVED), mail-drop address & cross-border heuristics', async () => {
    const created = await analystClient.createApplication({
      id: 'app_dissolved_test',
      legalName: 'Ghost Dissolved Ventures LLC',
      incorporationCountry: 'US',
      operatingCountry: 'SG',
      registeredAddress: '1209 Orange St, Wilmington, DE 19801',
      taxIdType: 'US_EIN',
      taxId: '84-1122334',
      registryStanding: 'DISSOLVED',
      mcc: '5734',
    });
    assert.equal(created.status, 201);
    const { registry, risk } = created.body.assessment;
    assert.equal(registry.standingValid, false);
    assert.equal(registry.isMailDropAddress, true);
    assert.equal(registry.jurisdictionMismatch, true);
    assert.equal(risk.riskTier, 'PROHIBITED');
    assert.ok(risk.statutoryBlockers.includes('INACTIVE_ENTITY_STANDING:DISSOLVED'));
  });

  await t.test('09. Multi-layer Transitive UBO Discovery Graph exact integer bps math (SaigonPay)', async () => {
    const res = await adminClient.evaluateUbo('ent_app_saigon_pay', 2500);
    const ev = res.evaluation;
    assert.equal(ev.cddCompliant, true);
    assert.equal(ev.totalMappedNaturalBps, 10000);
    assert.equal(ev.unmappedEquityBps, 0);
    assert.equal(ev.ubos.length, 2);
    const linh = ev.ubos.find((u) => u.nodeId === 'per_tran_linh');
    const minh = ev.ubos.find((u) => u.nodeId === 'per_nguyen_minh');
    // 50% of 60% = 30% + 25% direct = 5500 bps; 50% of 60% = 30% + 15% direct = 4500 bps
    assert.equal(linh.effectiveBps, 5500);
    assert.equal(minh.effectiveBps, 4500);
    assert.equal(linh.paths.length, 2);
    assert.equal(ev.controlPersons.length, 1);
  });

  await t.test('10. UBO Cycle Detection (409), >100% Cap (409) & Cannot Own Natural Person (400)', async () => {
    const cycleRes = await rawRequest(baseUrl, 'POST', '/api/ubo/edges', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { ownerNodeId: 'ent_app_saigon_pay', ownedNodeId: 'ent_mekong_holdco', ownershipBps: 1000 },
    });
    assert.equal(cycleRes.status, 409);
    assert.equal(cycleRes.json.code, 'UBO_CYCLE_DETECTED');

    const extraNode = await rawRequest(baseUrl, 'POST', '/api/ubo/nodes', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { id: 'per_overflow_test', name: 'Extra Shareholder', nodeType: 'natural_person', country: 'VN' },
    });
    assert.equal(extraNode.status, 201);

    const capRes = await rawRequest(baseUrl, 'POST', '/api/ubo/edges', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { ownerNodeId: 'per_overflow_test', ownedNodeId: 'ent_app_saigon_pay', ownershipBps: 100 },
    });
    assert.equal(capRes.status, 409);
    assert.equal(capRes.json.code, 'UBO_OWNERSHIP_EXCEEDS_100_PERCENT');

    const ownPerson = await rawRequest(baseUrl, 'POST', '/api/ubo/edges', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { ownerNodeId: 'ent_mekong_holdco', ownedNodeId: 'per_nguyen_minh', ownershipBps: 1000 },
    });
    assert.equal(ownPerson.status, 400);
    assert.equal(ownPerson.json.code, 'CANNOT_OWN_NATURAL_PERSON');
  });

  await t.test('11. Control Prong Enforcement & Opaque Offshore Holding Layer Detection', async () => {
    await analystClient.createApplication({
      id: 'app_opaque_test',
      legalName: 'Opaque Shell Holdings Inc.',
      incorporationCountry: 'US',
      taxIdType: 'US_EIN',
      taxId: '84-7788991',
      mcc: '5734',
    });
    await rawRequest(baseUrl, 'POST', '/api/ubo/nodes', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { id: 'ent_bvi_layer', name: 'Secret BVI Holding Ltd.', nodeType: 'legal_entity', country: 'VG' },
    });
    await rawRequest(baseUrl, 'POST', '/api/ubo/edges', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { ownerNodeId: 'ent_bvi_layer', ownedNodeId: 'ent_app_opaque_test', ownershipBps: 7000 },
    });

    const uboEval = await adminClient.evaluateUbo('ent_app_opaque_test', 2500);
    assert.equal(uboEval.evaluation.cddCompliant, false);
    const gapCodes = uboEval.evaluation.gaps.map((g) => g.code);
    assert.ok(gapCodes.includes('CONTROL_PRONG_MISSING'));
    assert.ok(gapCodes.includes('OPAQUE_HOLDING_LAYER'));
  });

  await t.test('12. High-Risk EDD auto-tightens UBO discovery threshold to 10% (1000 bps)', async () => {
    const assess = await adminClient.assessApplication('app_cayman_fintech');
    assert.equal(assess.assessment.risk.riskTier, 'HIGH');
    assert.equal(assess.assessment.risk.diligenceLevel, 'EDD');
    assert.equal(assess.assessment.ubo.thresholdBps, 1000);
    assert.equal(assess.assessment.risk.periodicReviewMonths, 12);
  });

  await t.test('13. FATF / BSA AML Risk Scoring Matrix tiers & review cadences', async () => {
    const low = await adminClient.assessApplication('app_acme_cloud');
    assert.equal(low.assessment.risk.riskTier, 'LOW');
    assert.equal(low.assessment.risk.periodicReviewMonths, 36);

    const prohibited = await adminClient.assessApplication('app_crimson_shell');
    assert.equal(prohibited.assessment.risk.riskTier, 'PROHIBITED');
    assert.equal(prohibited.assessment.risk.hasStatutoryBlockers, true);
  });

  await t.test('14. Shell-Company High-Velocity Heuristic (<90d age + >=$500k/mo)', async () => {
    const recentIso = new Date(Date.now() - 20 * 86400 * 1000).toISOString();
    const res = await analystClient.createApplication({
      id: 'app_shelf_velocity',
      legalName: 'Instant Velocity Trading LLC',
      incorporationCountry: 'US',
      incorporatedAt: recentIso,
      taxIdType: 'US_EIN',
      taxId: '84-5544332',
      mcc: '5734',
      expectedMonthlyVolumeCents: 75000000,
    });
    const factorCodes = res.body.assessment.risk.factors.map((f) => f.code);
    assert.ok(factorCodes.includes('SHELF_COMPANY_HIGH_VELOCITY'));
  });

  await t.test('15. Document Attachment & Verification completes SaigonPay checklist', async () => {
    const att = await rawRequest(baseUrl, 'POST', '/api/applications/app_saigon_pay/documents', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: {
        docType: 'ubo_government_id',
        title: 'Vietnam CCCD Verified Packet',
        content: 'CCCD verification pass for Nguyen Quang Minh & Tran Thuy Linh.',
      },
    });
    assert.equal(att.status, 201);
    assert.equal(att.json.document.status, 'PENDING_REVIEW');

    const ver = await rawRequest(
      baseUrl,
      'POST',
      `/api/applications/app_saigon_pay/documents/${att.json.document.id}/verify`,
      {
        headers: { 'X-API-Key': MLRO_KEY },
        body: { status: 'VERIFIED', reviewNotes: 'Matches notarized passport copy.' },
      }
    );
    assert.equal(ver.status, 200);
    assert.equal(ver.json.assessment.risk.allMandatoryDocsVerified, true);
  });

  await t.test('16. Strict Dual-Control SoD Approval Enforcement (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    // app_saigon_pay was created by analyst_kyb; analyst_kyb MUST be blocked from approving it!
    const selfApprove = await analystClient.approveApplication('app_saigon_pay', { notes: 'Self approve attempt' });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.body.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('17. Incomplete EDD & UBO CDD block approval (409)', async () => {
    const eddBlock = await mlroClient.approveApplication('app_cayman_fintech', {});
    assert.equal(eddBlock.status, 409);
    assert.equal(eddBlock.body.code, 'EDD_REQUIREMENTS_INCOMPLETE');

    const uboBlock = await mlroClient.approveApplication('app_opaque_test', {});
    assert.equal(uboBlock.status, 409);
    assert.equal(uboBlock.body.code, 'UBO_CDD_INCOMPLETE');
  });

  await t.test('18. Statutory Hard Block prevents approval (409 STATUTORY_KYB_BLOCK)', async () => {
    const statBlock = await mlroClient.approveApplication('app_crimson_shell', {});
    assert.equal(statBlock.status, 409);
    assert.equal(statBlock.body.code, 'STATUTORY_KYB_BLOCK');
  });

  let saigonApprovalCert = null;
  await t.test('19. Dual-Control Approval issues Ed25519 KYBA1 Certificate & offline JWKS verification', async () => {
    const ok = await mlroClient.approveApplication('app_saigon_pay', { notes: 'MLRO approved after full CDD.' });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.application.status, 'APPROVED');
    saigonApprovalCert = ok.body.certificate;
    assert.equal(saigonApprovalCert.version, 'KYBA1');

    const jwks = await adminClient.getJwks();
    const verified = verifyCertificateOffline(saigonApprovalCert, jwks);
    assert.equal(verified.valid, true);

    const tampered = JSON.parse(JSON.stringify(saigonApprovalCert));
    tampered.payload.legalName = 'TAMPERED ENTITY LLC';
    const badVerify = verifyCertificateOffline(tampered, jwks);
    assert.equal(badVerify.valid, false);
    assert.equal(badVerify.reason, 'PAYLOAD_HASH_MISMATCH');
  });

  await t.test('20. Adverse Rejection & SAR Flagging issues KYBD1 & enforces BSA Legal Hold', async () => {
    // Attach an evidence doc to crimson_shell first so we can verify legal hold gets applied
    const docRes = await rawRequest(baseUrl, 'POST', '/api/applications/app_crimson_shell/documents', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { docType: 'articles_of_incorporation', title: 'Suspicious Shell Filing', content: 'Iranian shell doc' },
    });
    const vltId = docRes.json.vaultArtifact.id;

    const rej = await mlroClient.rejectApplication('app_crimson_shell', {
      reason: 'OFAC / FATF Blacklist prohibited jurisdiction and sanctioned UBO detected.',
      sarFlagged: true,
    });
    assert.equal(rej.status, 200);
    assert.equal(rej.body.application.status, 'REJECTED');
    assert.equal(rej.body.application.sarFlagged, true);
    assert.equal(rej.body.certificate.version, 'KYBD1');

    // Also reject app_dissolved_test so workspace prohibited open count becomes 0
    await mlroClient.rejectApplication('app_dissolved_test', {
      reason: 'Entity dissolved in state corporate registry.',
      sarFlagged: false,
    });

    // Verify vault artifact is now locked under BSA Legal Hold
    const shredAttempt = await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${vltId}/shred`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Attempt early purge' },
    });
    assert.equal(shredAttempt.status, 409);
    assert.equal(shredAttempt.json.code, 'LEGAL_HOLD_ACTIVE');
  });

  await t.test('21. Risk Waiver statutory guard (409) + Dual-Control SoD (409) + KYBW1 cert', async () => {
    const statWaiver = await rawRequest(baseUrl, 'POST', '/api/waivers', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: {
        applicationId: 'app_crimson_shell',
        justification: 'Attempting to waive prohibited jurisdiction',
        compensatingControls: 'None possible under OFAC law',
      },
    });
    assert.equal(statWaiver.status, 409);
    assert.equal(statWaiver.json.code, 'STATUTORY_WAIVER_FORBIDDEN');

    const reqW = await rawRequest(baseUrl, 'POST', '/api/waivers', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: {
        applicationId: 'app_cayman_fintech',
        justification: 'Provisional sandbox onboarding while certified bank reference clears',
        compensatingControls: 'Hard $25,000/mo cap and manual MLRO wire sign-off',
        monthlyVolumeCapCents: 2500000,
        ttlDays: 30,
      },
    });
    assert.equal(reqW.status, 201);
    const wId = reqW.json.waiver.id;

    // Self-approval blocked
    const selfW = await rawRequest(baseUrl, 'POST', `/api/waivers/${wId}/approve`, {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: {},
    });
    assert.equal(selfW.status, 409);
    assert.equal(selfW.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // MLRO approves
    const okW = await rawRequest(baseUrl, 'POST', `/api/waivers/${wId}/approve`, {
      headers: { 'X-API-Key': MLRO_KEY },
      body: { notes: 'Approved 30-day provisional cap.' },
    });
    assert.equal(okW.status, 200);
    assert.equal(okW.json.certificate.version, 'KYBW1');
  });

  await t.test('22. Active Risk Waiver allows provisional onboarding approval of High-Risk EDD entity', async () => {
    const appOk = await mlroClient.approveApplication('app_cayman_fintech', {
      notes: 'Provisional approval under active KYBW1 waiver.',
    });
    assert.equal(appOk.status, 200);
    assert.equal(appOk.body.application.status, 'APPROVED');
    assert.ok(appOk.body.certificate.payload.waiverId);
  });

  await t.test('23. Periodic KYB Review Radar detects seeded overdue review (app_berlin_saas)', async () => {
    const sweep = await adminClient.runRadarSweep();
    assert.equal(sweep.summary.overdueCount, 1);
    assert.equal(sweep.overdueReviews[0].applicationId, 'app_berlin_saas');
    assert.ok(sweep.overdueReviews[0].daysOverdue >= 44);
  });

  await t.test('24. Perpetual KYC (pKYC) trigger downgrades APPROVED business & blocks gate', async () => {
    const trig = await rawRequest(baseUrl, 'POST', '/api/applications/app_cayman_fintech/pkyc-trigger', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: {
        triggerType: 'VOLUME_SPIKE_3X',
        summary: 'Observed $95,000 inbound wire volume exceeding provisional $25,000 cap.',
        observedMonthlyVolumeCents: 9500000,
      },
    });
    assert.equal(trig.status, 201);
    assert.equal(trig.json.application.status, 'EDD_REQUIRED');

    const gate = await adminClient.evaluateGate({ applicationId: 'app_cayman_fintech' });
    assert.equal(gate.body.decision, 'BLOCK');
    assert.ok(gate.body.blockers.some((b) => b.code === 'OPEN_PKYC_TRIGGER'));
  });

  await t.test('25. Compliance Gate returns ALLOW for clean approved entities & BLOCK for overdue/rejected', async () => {
    const allowRes = await adminClient.evaluateGate({ applicationId: 'app_acme_cloud' });
    assert.equal(allowRes.body.decision, 'ALLOW');

    const allowSaigon = await adminClient.evaluateGate({ applicationId: 'app_saigon_pay' });
    assert.equal(allowSaigon.body.decision, 'ALLOW');

    const overdueBlock = await adminClient.evaluateGate({ applicationId: 'app_berlin_saas' });
    assert.equal(overdueBlock.body.decision, 'BLOCK');
    assert.ok(overdueBlock.body.blockers.some((b) => b.code === 'PERIODIC_REVIEW_OVERDUE'));

    const rejectedBlock = await adminClient.evaluateGate({ applicationId: 'app_crimson_shell' });
    assert.equal(rejectedBlock.body.decision, 'BLOCK');
  });

  await t.test('26. Posture Cert (KYPS1) & Dual-Key Ed25519 JWKS Zero-Downtime Rotation', async () => {
    const rot = await rawRequest(baseUrl, 'POST', '/api/keys/rotate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.jwks.keys.length >= 2);

    const postureRes = await rawRequest(baseUrl, 'POST', '/api/posture/certificate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(postureRes.status, 201);
    const postureCert = postureRes.json.certificate;
    assert.equal(postureCert.version, 'KYPS1');

    const jwks = await adminClient.getJwks();
    // Both pre-rotation KYBA1 AND post-rotation KYPS1 verify cleanly offline!
    assert.equal(verifyCertificateOffline(saigonApprovalCert, jwks).valid, true);
    assert.equal(verifyCertificateOffline(postureCert, jwks).valid, true);
    assert.notEqual(saigonApprovalCert.kid, postureCert.kid);
  });

  let portalToken = null;
  let portalJti = null;
  await t.test('27. Zero-Leakage Salted-Scrypt PIN Counterparty Portal (KYCP1)', async () => {
    const invRes = await rawRequest(baseUrl, 'POST', '/api/portal/invites', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { applicationId: 'app_cayman_fintech', contactName: 'CFO Meridian', contactEmail: 'cfo@meridian.example' },
    });
    assert.equal(invRes.status, 201);
    const inviteId = invRes.json.invite.id;
    const pin = invRes.json.oneTimePin;
    assert.ok(pin.length >= 6);

    const wrongPin = await rawRequest(baseUrl, 'POST', '/api/portal/unlock', {
      body: { inviteId, pin: '000000' },
    });
    assert.equal(wrongPin.status, 401);

    const unlock = await rawRequest(baseUrl, 'POST', '/api/portal/unlock', {
      body: { inviteId, pin },
    });
    assert.equal(unlock.status, 200);
    assert.ok(unlock.json.token.startsWith('KYCP1.'));
    portalToken = unlock.json.token;
    portalJti = unlock.json.jti;

    const viewRes = await rawRequest(baseUrl, 'GET', '/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(viewRes.status, 200);
    const bodyStr = JSON.stringify(viewRes.json);
    assert.equal(viewRes.json.portal.applicationId, 'app_cayman_fintech');
    // Zero-leakage assertions: NEVER exposes internal AML risk score, SAR flag, PEP flag, or other apps!
    assert.equal(bodyStr.includes('sarFlagged'), false);
    assert.equal(bodyStr.includes('riskScore'), false);
    assert.equal(bodyStr.includes('app_acme_cloud'), false);
    assert.equal(bodyStr.includes('keyHex'), false);
  });

  await t.test('28. Counterparty Portal Encrypted Upload & Instant JTI Revocation (401 TOKEN_REVOKED)', async () => {
    const upload = await rawRequest(baseUrl, 'POST', '/api/portal/documents', {
      headers: { Authorization: `Bearer ${portalToken}` },
      body: {
        docType: 'source_of_funds_statement',
        title: 'Audited Treasury Bank Statement Q3',
        content: 'Bank Reference #CH-998120 confirming institutional capital source.',
      },
    });
    assert.equal(upload.status, 201);
    assert.equal(upload.json.document.status, 'PENDING_REVIEW');

    const rev = await rawRequest(baseUrl, 'POST', '/api/portal/revoke-jti', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await rawRequest(baseUrl, 'GET', '/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'TOKEN_REVOKED');
  });

  let testVaultId = null;
  await t.test('29. AES-256-GCM AAD BSA Vault: store, audit-reason guard, decrypt & tamper detection (422)', async () => {
    const stored = await rawRequest(baseUrl, 'POST', '/api/vault/artifacts', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: {
        title: 'Signed UBO Passport Bundle',
        category: 'kyb_ubo_id',
        applicationId: 'app_saigon_pay',
        content: 'CONFIDENTIAL_PASSPORT_EXTRACT_2026',
      },
    });
    assert.equal(stored.status, 201);
    testVaultId = stored.json.artifact.id;

    const noReason = await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${testVaultId}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'short' },
    });
    assert.equal(noReason.status, 400);
    assert.equal(noReason.json.code, 'DECRYPT_REASON_REQUIRED');

    const dec = await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${testVaultId}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'FinCEN BSA examination verification' },
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.artifact.content, 'CONFIDENTIAL_PASSPORT_EXTRACT_2026');

    // Simulate direct disk ciphertext tamper on a separate artifact
    const tamperStore = await rawRequest(baseUrl, 'POST', '/api/vault/artifacts', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: { title: 'Tamper Target', category: 'test', content: 'ORIGINAL_BYTES' },
    });
    const rawArt = appInstance.getState().vault.artifacts.find((a) => a.id === tamperStore.json.artifact.id);
    rawArt.dataCiphertextHex = (rawArt.dataCiphertextHex[0] === 'a' ? 'b' : 'a') + rawArt.dataCiphertextHex.slice(1);

    const tamperRes = await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${tamperStore.json.artifact.id}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Integrity check on tampered record' },
    });
    assert.equal(tamperRes.status, 422);
    assert.equal(tamperRes.json.code, 'VAULT_TAMPER_DETECTED');
    // Restore or shred clean artifact so later KEK rotation won't trip on deliberately tampered record
    rawArt.shredded = true;
  });

  await t.test('30. BSA Vault KEK Zero-Downtime Rotation, Legal Hold (409) & Crypto-Shredding (410)', async () => {
    const rot = await rawRequest(baseUrl, 'POST', '/api/vault/rotate-kek', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedCount >= 1);

    const decAfter = await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${testVaultId}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Verify post-KEK-rotation decryption integrity' },
    });
    assert.equal(decAfter.status, 200);
    assert.equal(decAfter.json.artifact.content, 'CONFIDENTIAL_PASSPORT_EXTRACT_2026');

    await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${testVaultId}/legal-hold`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { enabled: true, reason: 'BSA 5-Year Regulatory Hold' },
    });
    const blockedShred = await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${testVaultId}/shred`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Blocked while hold active' },
    });
    assert.equal(blockedShred.status, 409);

    await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${testVaultId}/legal-hold`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { enabled: false },
    });
    const okShred = await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${testVaultId}/shred`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Retention window elapsed' },
    });
    assert.equal(okShred.status, 200);

    const afterShred = await rawRequest(baseUrl, 'POST', `/api/vault/artifacts/${testVaultId}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Verify shredded artifact returns 410' },
    });
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.json.code, 'ARTIFACT_SHREDDED');
  });

  await t.test('31. Hardened Protocol-First SSRF Defense blocks all bypass vectors', async () => {
    const cases = [
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['gopher://127.0.0.1:6379/_INFO', 'SSRF_PROTOCOL_BLOCKED'],
      ['https://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://10.0.0.5/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://192.168.1.10/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_HOST_BLOCKED'],
      ['http://localhost:8080/hook', 'SSRF_HOST_BLOCKED'],
      ['http://[::1]:8080/hook', 'SSRF_IPV6_BLOCKED'],
    ];
    for (const [url, expectedCode] of cases) {
      const check = validateOutboundUrl(url, { allowLocalhost: false });
      assert.equal(check.ok, false, `Expected SSRF block for ${url}`);
      assert.equal(check.code, expectedCode, `Unexpected code for ${url}: ${check.code}`);
    }
    assert.equal(validateOutboundUrl('https://hooks.partner-bank.example/kyb').ok, true);
  });

  await t.test('32. Live Local HMAC-SHA256 Webhook Delivery, Dual-Secret Rotation & Replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const hookPort = receiver.address().port;

    try {
      const reg = await adminClient.registerWebhook({
        name: 'Local Test Receiver',
        url: `http://127.0.0.1:${hookPort}/kyb-events`,
        events: ['*'],
      });
      assert.equal(reg.status, 201);
      const whId = reg.body.webhook.id;
      const oldSecret = reg.body.webhook.secret;

      // Rotate secret so both new (v1) and old (v1_prev) signatures are sent
      const rot = await adminClient.rotateWebhookSecret(whId);
      assert.equal(rot.status, 200);
      const newSecret = rot.body.webhook.secret;

      await adminClient.runRadarSweep();
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      assert.equal(last.headers['x-kybforge-event'], 'review.overdue');

      // Verify middleware accepts BOTH oldSecret (grace window) AND newSecret!
      let verifiedOld = false;
      kybForgeWebhookMiddleware({ secret: oldSecret })(
        { headers: last.headers, rawBody: last.rawBody },
        { setHeader() {}, end() {} },
        () => {
          verifiedOld = true;
        }
      );
      let verifiedNew = false;
      kybForgeWebhookMiddleware({ secret: newSecret })(
        { headers: last.headers, rawBody: last.rawBody },
        { setHeader() {}, end() {} },
        () => {
          verifiedNew = true;
        }
      );
      assert.equal(verifiedOld, true);
      assert.equal(verifiedNew, true);

      // Test 1-click delivery replay
      const listWh = await rawRequest(baseUrl, 'GET', '/api/webhooks', { headers: { 'X-API-Key': ADMIN_KEY } });
      const deliveryId = listWh.json.deliveries[listWh.json.deliveries.length - 1].id;
      const beforeCount = received.length;
      const replay = await rawRequest(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, {
        headers: { 'X-API-Key': ADMIN_KEY },
        body: {},
      });
      assert.equal(replay.status, 200);
      assert.equal(replay.json.delivery.status, 'delivered');
      assert.equal(received.length, beforeCount + 1);
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('33. Live Server-Sent Events (/api/events) real-time broadcast', async () => {
    const receivedEvent = await new Promise((resolve, reject) => {
      const req = http.get(
        `${baseUrl}/api/events?apiKey=${encodeURIComponent(ADMIN_KEY)}`,
        (res) => {
          assert.equal(res.statusCode, 200);
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected') && !buf.includes('__triggered__')) {
              buf += '__triggered__';
              adminClient.assessApplication('app_acme_cloud').catch(reject);
            }
            if (buf.includes('event: application.assessed')) {
              req.destroy();
              resolve(buf);
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout waiting for application.assessed'));
      }, 4000);
    });
    assert.ok(receivedEvent.includes('event: application.assessed'));
  });

  await t.test('34. Prototype Pollution Blocking, Audit Secret Scrubbing & Hash-Chain Verification', async () => {
    const protoRes = await rawRequest(baseUrl, 'POST', '/api/applications', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: '{"legalName":"Evil","__proto__":{"polluted":true}}',
    });
    assert.equal(protoRes.status, 400);
    assert.equal(protoRes.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');

    // Secret scrubbing inside audit details
    await rawRequest(baseUrl, 'POST', '/api/applications/app_acme_cloud/pkyc-trigger', {
      headers: { 'X-API-Key': ANALYST_KEY },
      body: {
        triggerType: 'NOTE',
        summary: 'Leaked AKIAIOSFODNN7EXAMPLE and sk_live_' + '1234567890abcdef1234 and SSN 123-45-6789',
      },
    });
    const auditRes = await rawRequest(baseUrl, 'GET', '/api/audit', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.json.verification.valid, true);
    const auditJsonStr = JSON.stringify(auditRes.json.entries);
    assert.equal(auditJsonStr.includes('AKIAIOSFODNN7EXAMPLE'), false);
    assert.equal(auditJsonStr.includes('sk_live_' + '1234567890abcdef1234'), false);
    assert.equal(auditJsonStr.includes('123-45-6789'), false);
    assert.ok(auditJsonStr.includes('[REDACTED_AWS_ACCESS_KEY]'));
    assert.ok(auditJsonStr.includes('[REDACTED_STRIPE_KEY]'));
    assert.ok(auditJsonStr.includes('[REDACTED_US_SSN]'));

    // Verify tamper detection on cloned state
    const cloned = JSON.parse(JSON.stringify(appInstance.getState()));
    cloned.auditLog[0].action = 'TAMPERED_ACTION';
    assert.equal(verifyAuditChain(cloned).valid, false);
  });

  await t.test('35. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Injection CSV + XSS-Safe A4 HTML Pack', async () => {
    // Inject formula payload & XSS payload into a test application
    await analystClient.createApplication({
      id: 'app_csv_xss_test',
      legalName: '=CMD|\' /C calc\'!A0 <script>alert(1)</script>',
      incorporationCountry: 'US',
      taxIdType: 'US_EIN',
      taxId: '84-9988776',
    });

    const csvPaths = [
      '/api/exports/applications.csv',
      '/api/exports/ubo.csv',
      '/api/exports/radar.csv',
      '/api/exports/audit.csv',
    ];
    for (const p of csvPaths) {
      const res = await rawRequest(baseUrl, 'GET', p, { headers: { 'X-API-Key': AUDITOR_KEY } });
      assert.equal(res.status, 200, `CSV failed: ${p}`);
      assert.equal(res.buffer[0], 0xef, `Missing UTF-8 BOM byte 0 on ${p}`);
      assert.equal(res.buffer[1], 0xbb, `Missing UTF-8 BOM byte 1 on ${p}`);
      assert.equal(res.buffer[2], 0xbf, `Missing UTF-8 BOM byte 2 on ${p}`);
      if (p === '/api/exports/applications.csv') {
        assert.ok(res.text.includes("'=CMD|"), 'Formula injection cell must be prefixed with apostrophe');
      }
    }

    const htmlRes = await rawRequest(baseUrl, 'GET', '/api/exports/regulatory-pack.html', {
      headers: { 'X-API-Key': AUDITOR_KEY },
    });
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert(1)</script>'), false);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });

  await t.test('36. Official SDK, Express requireKybCleared (451) Middleware & API Key Provisioning', async () => {
    const newKey = await adminClient.createApiKey({ name: 'Payment Engine Bot', role: 'auditor' });
    assert.equal(newKey.status, 201);
    assert.ok(newKey.body.apiKey.key.startsWith('kb_aud_'));

    const botClient = new KYBForgeClient({ baseUrl, apiKey: newKey.body.apiKey.key });
    const mw = requireKybCleared({
      client: botClient,
      getApplicationId: (req) => req.applicationId,
    });

    // Clean approved entity -> ALLOW (next called)
    let allowed = false;
    await mw(
      { applicationId: 'app_saigon_pay' },
      { setHeader() {}, end() {} },
      () => {
        allowed = true;
      }
    );
    assert.equal(allowed, true);

    // Blocked entity -> HTTP 451 UNAVAILABLE_FOR_LEGAL_REASONS
    let blockedStatus = 0;
    let blockedBody = '';
    await mw(
      { applicationId: 'app_crimson_shell' },
      {
        set statusCode(v) {
          blockedStatus = v;
        },
        setHeader() {},
        end(txt) {
          blockedBody = txt;
        },
      },
      () => {
        assert.fail('Should not call next() for prohibited entity');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(JSON.parse(blockedBody).code, 'UNAVAILABLE_FOR_LEGAL_REASONS');
  });

  await t.test('37. Official Async CLI (bin/kybforge.js): validate-id, status, ubo-check, kyb-gate (0/2), verify-cert', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'kybforge.js');

    const valOk = await execFileAsync(process.execPath, [cliPath, 'validate-id', '--type', 'VN_MST', '--value', '0315248910']);
    assert.equal(JSON.parse(valOk.stdout).valid, true);

    await assert.rejects(
      execFileAsync(process.execPath, [cliPath, 'validate-id', '--type', 'US_EIN', '--value', '07-1234567']),
      (err) => err.code === 2
    );

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--key', ADMIN_KEY]);
    assert.equal(JSON.parse(statusOut.stdout).status, 'ok');

    const uboOut = await execFileAsync(process.execPath, [
      cliPath,
      'ubo-check',
      '--entity',
      'ent_app_saigon_pay',
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(uboOut.stdout).cddCompliant, true);

    const gateAllow = await execFileAsync(process.execPath, [
      cliPath,
      'kyb-gate',
      '--application',
      'app_saigon_pay',
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    await assert.rejects(
      execFileAsync(process.execPath, [
        cliPath,
        'kyb-gate',
        '--application',
        'app_berlin_saas',
        '--url',
        baseUrl,
        '--key',
        ADMIN_KEY,
      ]),
      (err) => err.code === 2
    );

    const verifyOut = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--id',
      saigonApprovalCert.certId,
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(verifyOut.stdout).valid, true);
  });

  await t.test('38. Strict CSP Headers, Zero-Inline-HTML/JS Hygiene, Route Parity & AtomicStore Persistence', async () => {
    const indexRes = await rawRequest(baseUrl, 'GET', '/');
    assert.equal(indexRes.status, 200);
    assert.ok(indexRes.headers['content-security-policy'].includes("script-src 'self'"));
    assert.ok(indexRes.headers['content-security-policy'].includes("style-src 'self'"));
    assert.equal(indexRes.headers['x-content-type-options'], 'nosniff');
    assert.equal(indexRes.headers['x-frame-options'], 'DENY');

    const publicDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), false, `Inline <script> forbidden in ${htmlFile}`);
      assert.equal(/<style\b/i.test(content), false, `Inline <style> forbidden in ${htmlFile}`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `Inline style= attribute forbidden in ${htmlFile}`);
      assert.equal(/\son[a-z]+\s*=/i.test(content), false, `Inline event handler forbidden in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(publicDir, jsFile), 'utf8');
      assert.equal(/\.innerHTML\b/.test(content), false, `innerHTML forbidden in ${jsFile}`);
      assert.equal(/\.outerHTML\b/.test(content), false, `outerHTML forbidden in ${jsFile}`);
    }

    // Verify AtomicStore persisted state reloads cleanly into a fresh server instance
    const reloaded = createKybForgeServer({ dataFile });
    assert.equal(reloaded.getState().applications.some((a) => a.id === 'app_saigon_pay' && a.status === 'APPROVED'), true);
    assert.equal(verifyAuditChain(reloaded.getState()).valid, true);
    await reloaded.close();
  });
});
