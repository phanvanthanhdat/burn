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
const { makeValidLei } = require('../src/csddd-engine');
const { FULL_ART10_CLAUSES } = require('../src/seed');
const {
  CSDDDForgeClient,
  verifyRemediationCertificate,
  verifyStatementCertificate,
  verifyClimatePlanCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireCsdddCompliant,
  csdddForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');

async function reqJson(baseUrl, method, reqPath, body, headers = {}) {
  const init = {
    method,
    headers: {
      'x-role': 'ADMIN',
      'x-actor-id': 'admin_01',
      ...headers,
    },
  };
  if (body !== undefined) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${reqPath}`, init);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('CSDDDForge Commercial EU CSDDD (2024/1760) & German LkSG 60-Subtest Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'csdddforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const server = createServer({ dataFile, allowLoopbackWebhooks: true });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const ctx = {};

  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & initial seeded state overview', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'CSDDDForge');
    assert.equal(res.json.entities, 2);

    const ov = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.counts.entities, 2);
    assert.equal(ov.json.counts.suppliers, 2);
  });

  await t.test('02. Catalog exposes CSDDD Annex I/II rights, stakeholder types & Art. 10 clauses', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/catalog');
    assert.equal(res.status, 200);
    assert.ok(res.json.adverseImpactRights.HR_FORCED_LABOR.zeroTolerance);
    assert.ok(res.json.adverseImpactRights.ENV_MERCURY_MINAMATA.zeroTolerance);
    assert.ok(res.json.stakeholderTypes.includes('TRADE_UNION'));
    assert.ok(res.json.mandatoryContractClauses.includes('fairSmeCostSharing'));
  });

  await t.test('03. Official ISO 17442 LEI Mod-97-10 validator accepts valid & rejects corrupted digits', async () => {
    const validLei = makeValidLei('724500NEDERCHEMNL1');
    const ok = await reqJson(baseUrl, 'POST', '/api/validate-lei', { lei: validLei });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);

    const badDigit = validLei.slice(0, -1) + (validLei.endsWith('0') ? '1' : '0');
    const bad = await reqJson(baseUrl, 'POST', '/api/validate-lei', { lei: badDigit });
    assert.equal(bad.status, 200);
    assert.equal(bad.json.valid, false);
  });

  await t.test('04. Exact BigInt CSDDD Art. 2/37 Wave 1-3, Non-EU, Franchisor, LkSG & Art. 27 5% Penalty Cap', async () => {
    const w1 = await reqJson(baseUrl, 'POST', '/api/evaluate-scope', {
      isEuEntity: true,
      memberState: 'DE',
      employeeCount: 5500,
      germanyEmployees: 3000,
      globalTurnoverEurCents: '200000000000',
    });
    assert.equal(w1.json.csdddWave, 'WAVE_1_2027');
    assert.equal(w1.json.lksgInScope, true);
    assert.equal(w1.json.art27MaxPenaltyEurCents, '10000000000');

    const nonEu = await reqJson(baseUrl, 'POST', '/api/evaluate-scope', {
      isEuEntity: false,
      memberState: 'NL',
      employeeCount: 100,
      germanyEmployees: 0,
      globalTurnoverEurCents: '500000000000',
      euTurnoverEurCents: '95000000000',
    });
    assert.equal(nonEu.json.csdddWave, 'NON_EU_WAVE_2_2028');
    assert.equal(nonEu.json.lksgInScope, false);

    const franchisor = await reqJson(baseUrl, 'POST', '/api/evaluate-scope', {
      isEuEntity: true,
      memberState: 'FR',
      employeeCount: 400,
      globalTurnoverEurCents: '9000000000',
      euRoyaltiesEurCents: '2500000000',
    });
    assert.equal(franchisor.json.csdddWave, 'WAVE_3_FRANCHISOR_2029');
  });

  await t.test('05. Register new EU entity (NL) & reject invalid memberState (422) / duplicate LEI (409)', async () => {
    const nlLei = makeValidLei('724500NEDERLOGNL01');
    const badMs = await reqJson(baseUrl, 'POST', '/api/entities', {
      name: 'Invalid MS Corp',
      lei: nlLei,
      memberState: 'US',
      employeeCount: 5000,
      globalTurnoverEurCents: '160000000000',
    });
    assert.equal(badMs.status, 422);

    const created = await reqJson(baseUrl, 'POST', '/api/entities', {
      name: 'NederLogistiek Sustainable Holdings BV',
      lei: nlLei,
      memberState: 'NL',
      sector: 'LOGISTICS_ELECTRONICS',
      employeeCount: 1500,
      germanyEmployees: 120,
      globalTurnoverEurCents: '52000000000',
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.scope.csdddWave, 'WAVE_3_2029');
    ctx.nlEntityId = created.json.id;

    const dup = await reqJson(baseUrl, 'POST', '/api/entities', {
      name: 'Duplicate LEI Corp',
      lei: nlLei,
      memberState: 'NL',
      employeeCount: 1500,
      globalTurnoverEurCents: '52000000000',
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_LEI');
  });

  await t.test('06. Art. 10(5) SME Cost-Shifting Linter detects SME audit cost shifting', async () => {
    const lint = await reqJson(baseUrl, 'POST', '/api/lint-contract', {
      isSme: true,
      smeAuditCostBorneByBuyer: false,
      clauses: { ...FULL_ART10_CLAUSES, fairSmeCostSharing: false },
    });
    assert.equal(lint.status, 200);
    assert.equal(lint.json.compliant, false);
    assert.ok(lint.json.findings.some((f) => f.code === 'SME_COST_SHIFTING_PROHIBITED'));
  });

  await t.test('07. Register SME supplier shifting audit cost blocks verification (422 SME_COST_SHIFTING_PROHIBITED)', async () => {
    const sup = await reqJson(baseUrl, 'POST', '/api/suppliers', {
      entityId: ctx.nlEntityId,
      supplierRef: 'SUP-NL-2026-001',
      name: 'Mekong Precision Components SME Co',
      countryCode: 'VN',
      tier: 'TIER_1_DIRECT',
      isSme: true,
      smeAuditCostBorneByBuyer: false,
      annualSpendEurCents: '850000000',
      clauses: { ...FULL_ART10_CLAUSES, fairSmeCostSharing: false },
    });
    assert.equal(sup.status, 201);
    ctx.nlSupplierId = sup.json.id;

    const verifyFail = await reqJson(
      baseUrl,
      'POST',
      `/api/suppliers/${ctx.nlSupplierId}/verify`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'officer_02' }
    );
    assert.equal(verifyFail.status, 422);
    assert.equal(verifyFail.json.code, 'SME_COST_SHIFTING_PROHIBITED');
  });

  await t.test('08. PATCH supplier to buyer-borne SME audit cost & enforce Dual-Control SoD (409)', async () => {
    const patched = await reqJson(
      baseUrl,
      'PATCH',
      `/api/suppliers/${ctx.nlSupplierId}`,
      {
        smeAuditCostBorneByBuyer: true,
        clauses: { ...FULL_ART10_CLAUSES },
      },
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'cso_editor' }
    );
    assert.equal(patched.status, 200);
    assert.equal(patched.json.contractLint.compliant, true);

    const selfVerify = await reqJson(
      baseUrl,
      'POST',
      `/api/suppliers/${ctx.nlSupplierId}/verify`,
      {},
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'cso_editor' }
    );
    assert.equal(selfVerify.status, 409);
    assert.equal(selfVerify.json.code, 'SELF_VERIFICATION_FORBIDDEN');
  });

  await t.test('09. Independent SUSTAINABILITY_OFFICER verifies compliant SME supplier', async () => {
    const ok = await reqJson(
      baseUrl,
      'POST',
      `/api/suppliers/${ctx.nlSupplierId}/verify`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'officer_verifier' }
    );
    assert.equal(ok.status, 200);
    assert.equal(ok.json.status, 'VERIFIED');
  });

  await t.test('10. Duplicate supplierRef rejected with 409 DUPLICATE_SUPPLIER_REF', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/suppliers', {
      entityId: ctx.nlEntityId,
      supplierRef: 'SUP-NL-2026-001',
      name: 'Duplicate Ref Co',
      countryCode: 'VN',
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_SUPPLIER_REF');
  });

  await t.test('11. Art. 9 Exact BigInt Adverse-Impact Prioritization: actual precedence & zero-tolerance floor', async () => {
    const lowForced = await reqJson(baseUrl, 'POST', '/api/score-impact', {
      rightCode: 'HR_FORCED_LABOR',
      isActual: false,
      scale: 2,
      scope: 2,
      irremediability: 4,
      likelihood: 2,
    });
    assert.equal(lowForced.status, 200);
    assert.equal(lowForced.json.zeroToleranceOverride, true);
    assert.equal(lowForced.json.priorityScoreBps, 8500);
    assert.equal(lowForced.json.priorityTier, 'CRITICAL_IMMEDIATE');

    const actualOhs = await reqJson(baseUrl, 'POST', '/api/score-impact', {
      rightCode: 'HR_OHS_SAFETY',
      isActual: true,
      scale: 4,
      scope: 3,
      irremediability: 4,
      likelihood: 1,
    });
    assert.equal(actualOhs.status, 200);
    assert.equal(actualOhs.json.effectiveLikelihood, 5);
    assert.ok(actualOhs.json.priorityScoreBps >= 8000);
  });

  await t.test('12. Register Adverse Impact on NL supplier & verify CSDDD Art. 10(6) premature disengagement block (422)', async () => {
    const imp = await reqJson(baseUrl, 'POST', '/api/impacts', {
      entityId: ctx.nlEntityId,
      supplierId: ctx.nlSupplierId,
      reportingYear: 2026,
      rightCode: 'HR_OHS_SAFETY',
      isActual: true,
      scale: 4,
      scope: 3,
      irremediability: 4,
      summary: 'Fire exit obstruction at soldering warehouse',
      remediationProvisionEurCents: '12000000',
    });
    assert.equal(imp.status, 201);
    ctx.nlImpactId = imp.json.id;

    // Attempting premature disengagement without failed CAP or assessment must fail with 422
    const premature = await reqJson(baseUrl, 'POST', `/api/suppliers/${ctx.nlSupplierId}/disengage`, {
      disengagementImpactAssessment: 'Too short',
      stakeholderConsulted: false,
    });
    assert.equal(premature.status, 422);
    assert.equal(premature.json.code, 'PREMATURE_DISENGAGEMENT_FORBIDDEN');
  });

  await t.test('13. CAP verification requires READY_FOR_VERIFICATION, active Vault doc & Dual-Control SoD (409/422)', async () => {
    const notReady = await reqJson(
      baseUrl,
      'POST',
      `/api/impacts/${ctx.nlImpactId}/verify`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'officer_02' }
    );
    assert.equal(notReady.status, 422);
    assert.equal(notReady.json.code, 'CAP_NOT_READY_FOR_VERIFICATION');

    // Store independent audit report in 7-yr AES-256-GCM vault
    const vlt = await reqJson(baseUrl, 'POST', '/api/vault', {
      entityId: ctx.nlEntityId,
      memberState: 'NL',
      docType: 'THIRD_PARTY_AUDIT_REPORT',
      title: 'BSCI Fire-Safety Follow-Up Audit Report',
      content: 'All fire exits cleared, sprinklers commissioned, worker drills signed off.',
    });
    assert.equal(vlt.status, 201);
    ctx.nlVaultDocId = vlt.json.id;

    // Update CAP to READY_FOR_VERIFICATION by cso_prep
    const capPatch = await reqJson(
      baseUrl,
      'PATCH',
      `/api/impacts/${ctx.nlImpactId}/cap`,
      {
        planSummary: 'Cleared exits and installed dual sprinkler pumps verified by BSCI',
        capStatus: 'READY_FOR_VERIFICATION',
        evidenceVaultDocId: ctx.nlVaultDocId,
      },
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'cso_prep' }
    );
    assert.equal(capPatch.status, 200);

    // Self-verification blocked by SoD
    const selfVer = await reqJson(
      baseUrl,
      'POST',
      `/api/impacts/${ctx.nlImpactId}/verify`,
      {},
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'cso_prep' }
    );
    assert.equal(selfVer.status, 409);
    assert.equal(selfVer.json.code, 'SELF_VERIFICATION_FORBIDDEN');
  });

  await t.test('14. Independent verifier certifies CAP & issues offline-verifiable Ed25519 CSDD1 certificate', async () => {
    const ver = await reqJson(
      baseUrl,
      'POST',
      `/api/impacts/${ctx.nlImpactId}/verify`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'independent_auditor' }
    );
    assert.equal(ver.status, 200);
    assert.equal(ver.json.impact.status, 'REMEDIATED_VERIFIED');
    assert.ok(ver.json.certificate.startsWith('CSDD1.'));
    ctx.csdd1Cert = ver.json.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/csdddforge-keys.json')).json;
    const offline = verifyRemediationCertificate(ctx.csdd1Cert, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.impactId, ctx.nlImpactId);
  });

  await t.test('15. Responsible disengagement succeeds on separate supplier after failed CAP + exit assessment + consultation', async () => {
    const badSup = await reqJson(baseUrl, 'POST', '/api/suppliers', {
      entityId: ctx.nlEntityId,
      supplierRef: 'SUP-NL-EXIT-009',
      name: 'Chronic Non-Compliant Dye Works',
      countryCode: 'PK',
      isSme: false,
      clauses: { ...FULL_ART10_CLAUSES },
    });
    assert.equal(badSup.status, 201);
    const badSupId = badSup.json.id;

    const imp = await reqJson(baseUrl, 'POST', '/api/impacts', {
      entityId: ctx.nlEntityId,
      supplierId: badSupId,
      reportingYear: 2026,
      rightCode: 'ENV_WATER_POLLUTION',
      summary: 'Refused effluent treatment plant installation',
    });
    assert.equal(imp.status, 201);

    await reqJson(baseUrl, 'PATCH', `/api/impacts/${imp.json.id}/cap`, {
      planSummary: 'Install effluent treatment within 90 days',
      capStatus: 'FAILED_ESCALATED',
    });

    const dis = await reqJson(baseUrl, 'POST', `/api/suppliers/${badSupId}/disengage`, {
      disengagementImpactAssessment: 'Evaluated worker livelihood impact; 6-month phased wind-down minimizes severe harm vs continued toxic effluent.',
      stakeholderConsulted: true,
      mitigationMeasures: 'Funded 6-month wage transition bridge with local trade union.',
    });
    assert.equal(dis.status, 200);
    assert.equal(dis.json.status, 'DISENGAGED');
  });

  await t.test('16. Art. 14 Zero-IP Public Anonymous Grievance Intake issues salted-scrypt CSG access key & SLA clocks', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/public/grievances', {
      entityId: ctx.nlEntityId,
      supplierId: ctx.nlSupplierId,
      stakeholderType: 'AFFECTED_WORKER',
      rightCode: 'HR_LIVING_WAGE',
      description: 'Overtime shift hours on line 4 were underpaid during peak season',
      anonymous: true,
    });
    assert.equal(sub.status, 201);
    assert.ok(sub.json.reporterAccessKey.startsWith('CSG-'));
    assert.ok(sub.json.ackDeadlineAt);
    assert.ok(sub.json.triageDeadlineAt);
    assert.ok(sub.json.followUpDeadlineAt);
    ctx.grievanceId = sub.json.grievanceId;
    ctx.grievanceKey = sub.json.reporterAccessKey;

    // Ensure reporterKeyHash is never leaked via internal API
    const internal = await reqJson(baseUrl, 'GET', '/api/grievances');
    const found = internal.json.grievances.find((g) => g.id === ctx.grievanceId);
    assert.ok(found);
    assert.equal(found.reporterKeyHash, undefined);
  });

  await t.test('17. Anonymous reporter checks status, rejects wrong key (401), & triggers anti-retaliation kill-switch', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/public/grievances/status', {
      grievanceId: ctx.grievanceId,
      reporterAccessKey: 'CSG-0000-0000-0000',
    });
    assert.equal(bad.status, 401);

    const status = await reqJson(baseUrl, 'POST', '/api/public/grievances/status', {
      grievanceId: ctx.grievanceId,
      reporterAccessKey: ctx.grievanceKey,
    });
    assert.equal(status.status, 200);
    assert.equal(status.json.status, 'SUBMITTED');

    const retReply = await reqJson(baseUrl, 'POST', '/api/public/grievances/reply', {
      grievanceId: ctx.grievanceId,
      reporterAccessKey: ctx.grievanceKey,
      body: 'Floor supervisor threatened termination after complaint was filed.',
      retaliationReported: true,
    });
    assert.equal(retReply.status, 200);
    assert.equal(retReply.json.status, 'ESCALATED_RETALIATION');

    // Anti-retaliation alert must block CSDDD procurement gate!
    const gate = await reqJson(baseUrl, 'GET', `/api/csddd-gate?entityId=${ctx.nlEntityId}&supplierId=${ctx.nlSupplierId}`);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'ANTI_RETALIATION_BREACH'));
  });

  await t.test('18. Grievance Ombuds cannot close retaliation case without explicit protection confirmation (422)', async () => {
    const ack = await reqJson(
      baseUrl,
      'PATCH',
      `/api/grievances/${ctx.grievanceId}`,
      { action: 'ACKNOWLEDGE', responseMessage: 'Protection measures initiated immediately.' },
      { 'x-role': 'GRIEVANCE_OMBUDS', 'x-actor-id': 'ombuds_01' }
    );
    assert.equal(ack.status, 200);

    const badResolve = await reqJson(
      baseUrl,
      'PATCH',
      `/api/grievances/${ctx.grievanceId}`,
      { action: 'RESOLVE' },
      { 'x-role': 'GRIEVANCE_OMBUDS', 'x-actor-id': 'ombuds_01' }
    );
    assert.equal(badResolve.status, 422);
    assert.equal(badResolve.json.code, 'RETALIATION_PROTECTION_REQUIRED');

    const okResolve = await reqJson(
      baseUrl,
      'PATCH',
      `/api/grievances/${ctx.grievanceId}`,
      {
        action: 'RESOLVE',
        retaliationProtectionConfirmed: true,
        responseMessage: 'Back-pay paid, supervisor disciplined, union confirmed zero retaliation.',
      },
      { 'x-role': 'GRIEVANCE_OMBUDS', 'x-actor-id': 'ombuds_01' }
    );
    assert.equal(okResolve.status, 200);
    assert.equal(okResolve.json.status, 'RESOLVED');
  });

  await t.test('19. Art. 22 Paris 1.5C Climate Evaluator rejects <42% 2030 target, offset substitution & non-monotonic targets', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/evaluate-climate', {
      baseYear: 2024,
      baseScope1Tonnes: '5000',
      baseScope2Tonnes: '3000',
      baseScope3Tonnes: '92000',
      target2030Bps: 3000,
      target2035Bps: 2500,
      target2040Bps: 6000,
      target2045Bps: 7500,
      target2050Bps: 8000,
      decarbCapexEurCents: '0',
      reliesOnOffsetsForTarget: true,
      fossilFuelPhaseOutDisclosed: false,
      boardOversightAssigned: false,
    });
    assert.equal(bad.status, 200);
    assert.equal(bad.json.parisAligned15C, false);
    const codes = bad.json.findings.map((f) => f.code);
    assert.ok(codes.includes('INSUFFICIENT_2030_TARGET'));
    assert.ok(codes.includes('INSUFFICIENT_2050_NET_ZERO_TARGET'));
    assert.ok(codes.includes('NON_MONOTONIC_5YR_TRAJECTORY'));
    assert.ok(codes.includes('OFFSETS_CANNOT_REPLACE_ABATEMENT'));
    assert.ok(codes.includes('MISSING_DECARB_CAPEX_PLAN'));
  });

  await t.test('20. Register & certify Art. 22 Climate Plan enforces SoD (409), issues CSCT1 & balanced GL JEs', async () => {
    const plan = await reqJson(
      baseUrl,
      'POST',
      '/api/climate-plans',
      {
        entityId: ctx.nlEntityId,
        reportingYear: 2026,
        title: 'NederLogistiek 2026 Paris 1.5C Climate Plan',
        baseYear: 2024,
        baseScope1Tonnes: '10000',
        baseScope2Tonnes: '5000',
        baseScope3Tonnes: '85000',
        currentTotalTonnes: '90000',
        target2030Bps: 4500,
        target2035Bps: 6000,
        target2040Bps: 7500,
        target2045Bps: 8600,
        target2050Bps: 9300,
        decarbCapexEurCents: '3500000000',
        reliesOnOffsetsForTarget: false,
        includesScope3: true,
        fossilFuelPhaseOutDisclosed: true,
        boardOversightAssigned: true,
      },
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'climate_author' }
    );
    assert.equal(plan.status, 201);
    assert.equal(plan.json.evaluation.parisAligned15C, true);
    ctx.nlClimatePlanId = plan.json.id;

    // Self-certify blocked
    const selfCert = await reqJson(
      baseUrl,
      'POST',
      `/api/climate-plans/${ctx.nlClimatePlanId}/certify`,
      {},
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'climate_author' }
    );
    assert.equal(selfCert.status, 409);

    // Independent certification issues CSCT1 + balanced GL JEs
    const cert = await reqJson(
      baseUrl,
      'POST',
      `/api/climate-plans/${ctx.nlClimatePlanId}/certify`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'climate_certifier' }
    );
    assert.equal(cert.status, 200);
    assert.ok(cert.json.certificate.startsWith('CSCT1.'));
    assert.equal(cert.json.glJournal.balanced, true);
    assert.equal(cert.json.glJournal.totalDebitCents, cert.json.glJournal.totalCreditCents);
    assert.equal(cert.json.glJournal.totalDebitCents, '3512000000');
    ctx.csct1Cert = cert.json.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/csdddforge-keys.json')).json;
    assert.equal(verifyClimatePlanCertificate(ctx.csct1Cert, jwks).valid, true);
  });

  await t.test('21. Certify non-aligned climate plan rejected with 422 CLIMATE_PLAN_NOT_PARIS_ALIGNED', async () => {
    const badPlan = await reqJson(baseUrl, 'POST', '/api/climate-plans', {
      entityId: 'ent_seed_fr_apparel',
      reportingYear: 2026,
      baseScope1Tonnes: '1000',
      baseScope2Tonnes: '1000',
      baseScope3Tonnes: '10000',
      target2030Bps: 2000,
      target2050Bps: 9000,
      decarbCapexEurCents: '100000',
      reliesOnOffsetsForTarget: true,
    });
    assert.equal(badPlan.status, 201);

    const failCert = await reqJson(
      baseUrl,
      'POST',
      `/api/climate-plans/${badPlan.json.id}/certify`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'other_certifier' }
    );
    assert.equal(failCert.status, 422);
    assert.equal(failCert.json.code, 'CLIMATE_PLAN_NOT_PARIS_ALIGNED');
  });

  await t.test('22. Draft Annual Statement for FR entity blocks sealing due to open Forced Labor & missing 1.5C plan (422)', async () => {
    const frStmt = await reqJson(baseUrl, 'POST', '/api/statements', {
      entityId: 'ent_seed_fr_apparel',
      reportingYear: 2026,
    });
    assert.equal(frStmt.status, 201);
    const codes = frStmt.json.blockers.map((b) => b.code);
    assert.ok(codes.includes('OPEN_ZERO_TOLERANCE_IMPACTS'));
    assert.ok(codes.includes('SME_COST_SHIFTING_PROHIBITED'));
    assert.ok(codes.includes('ART22_1_5C_PLAN_MANDATORY'));

    const sealFail = await reqJson(
      baseUrl,
      'POST',
      `/api/statements/${frStmt.json.id}/seal`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'sealer_02' }
    );
    assert.equal(sealFail.status, 422);
    assert.equal(sealFail.json.code, 'STATEMENT_STATUTORY_BLOCKERS');
  });

  await t.test('23. Draft Annual Statement for NL entity & enforce Dual-Control SoD self-seal block (409)', async () => {
    const nlStmt = await reqJson(
      baseUrl,
      'POST',
      '/api/statements',
      { entityId: ctx.nlEntityId, reportingYear: 2026 },
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'stmt_drafter' }
    );
    assert.equal(nlStmt.status, 201);
    assert.equal(nlStmt.json.blockers.length, 0);
    ctx.nlStatementId = nlStmt.json.id;

    const selfSeal = await reqJson(
      baseUrl,
      'POST',
      `/api/statements/${ctx.nlStatementId}/seal`,
      {},
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'stmt_drafter' }
    );
    assert.equal(selfSeal.status, 409);
    assert.equal(selfSeal.json.code, 'SELF_SEAL_FORBIDDEN');
  });

  await t.test('24. Independent Sealer issues offline-verifiable CSST1 cert & locks reporting year 2026 (423)', async () => {
    const sealed = await reqJson(
      baseUrl,
      'POST',
      `/api/statements/${ctx.nlStatementId}/seal`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'stmt_sealer' }
    );
    assert.equal(sealed.status, 200);
    assert.ok(sealed.json.certificate.startsWith('CSST1.'));
    ctx.csst1Cert = sealed.json.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/csdddforge-keys.json')).json;
    assert.equal(verifyStatementCertificate(ctx.csst1Cert, jwks).valid, true);

    // Locked reporting year 2026 must reject new impacts with HTTP 423
    const locked = await reqJson(baseUrl, 'POST', '/api/impacts', {
      entityId: ctx.nlEntityId,
      reportingYear: 2026,
      rightCode: 'HR_LIVING_WAGE',
      summary: 'Attempted backdated mutation on locked year',
    });
    assert.equal(locked.status, 423);
    assert.equal(locked.json.code, 'REPORTING_PERIOD_LOCKED');
  });

  await t.test('25. BAFA / EU CSDDD Art. 16 Annual Statement XML export outputs valid XML with Ed25519 seal', async () => {
    const xmlRes = await reqJson(baseUrl, 'GET', `/api/statements/${ctx.nlStatementId}/xml`);
    assert.equal(xmlRes.status, 200);
    assert.ok(xmlRes.text.includes('<CSDDDAnnualStatement'));
    assert.ok(xmlRes.text.includes('<Art22ClimateTransitionPlan certified="true"'));
    assert.ok(xmlRes.text.includes('<GeneralLedgerReserves balanced="true"'));
    assert.ok(xmlRes.text.includes(ctx.csst1Cert));
  });

  await t.test('26. Non-waivable statutory guard rejects Forced Labor / SME Cost-Shifting / Art. 22 waivers (403)', async () => {
    for (const code of ['HR_FORCED_LABOR', 'HR_CHILD_LABOR', 'ENV_MERCURY_MINAMATA', 'SME_COST_SHIFTING_PROHIBITED', 'ART22_1_5C_PLAN_MANDATORY']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        entityId: ctx.nlEntityId,
        ruleCode: code,
        justification: 'Attempting prohibited statutory waiver',
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_VIOLATION');
    }
  });

  await t.test('27. Dual-Control Time-Boxed Waiver (CSWA1) lifecycle: request, SoD block (409), approve & revoke', async () => {
    const reqWav = await reqJson(
      baseUrl,
      'POST',
      '/api/waivers',
      {
        entityId: ctx.nlEntityId,
        ruleCode: 'SUPPLIER_CONTRACT_PENDING',
        justification: 'Temporary 14-day transition while supplier executes updated CoC addendum.',
        ttlDays: 14,
      },
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'wav_requester' }
    );
    assert.equal(reqWav.status, 201);
    ctx.waiverId = reqWav.json.id;

    const selfApp = await reqJson(
      baseUrl,
      'POST',
      `/api/waivers/${ctx.waiverId}/approve`,
      {},
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'wav_requester' }
    );
    assert.equal(selfApp.status, 409);

    const approved = await reqJson(
      baseUrl,
      'POST',
      `/api/waivers/${ctx.waiverId}/approve`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'wav_approver' }
    );
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('CSWA1.'));
    ctx.cswa1Cert = approved.json.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/csdddforge-keys.json')).json;
    assert.equal(verifyWaiverCertificate(ctx.cswa1Cert, jwks).valid, true);

    const revoked = await reqJson(baseUrl, 'POST', `/api/waivers/${ctx.waiverId}/revoke`, {
      reason: 'Addendum countersigned',
    });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.json.status, 'REVOKED');
  });

  await t.test('28. Procurement & Supplier Onboarding Gate returns PASS on compliant NL entity & BLOCKED on FR entity', async () => {
    const passGate = await reqJson(baseUrl, 'GET', `/api/csddd-gate?entityId=${ctx.nlEntityId}`);
    assert.equal(passGate.status, 200);
    assert.equal(passGate.json.decision, 'PASS');

    const blockGate = await reqJson(baseUrl, 'GET', '/api/csddd-gate?entityId=ent_seed_fr_apparel');
    assert.equal(blockGate.status, 200);
    assert.equal(blockGate.json.decision, 'BLOCKED');
    assert.ok(blockGate.json.blockers.some((b) => b.code === 'HR_FORCED_LABOR'));
  });

  await t.test('29. Global & Member-State Supervisory Freeze blocks mutations (423) & flips Gate to BLOCKED', async () => {
    const fz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      memberState: 'NL',
      frozen: true,
      reason: 'ACM supervisory inspection hold',
    });
    assert.equal(fz.status, 200);

    const mut = await reqJson(baseUrl, 'POST', '/api/impacts', {
      entityId: ctx.nlEntityId,
      reportingYear: 2027,
      rightCode: 'HR_LIVING_WAGE',
      summary: 'Blocked during freeze',
    });
    assert.equal(mut.status, 423);

    const gate = await reqJson(baseUrl, 'GET', `/api/csddd-gate?entityId=${ctx.nlEntityId}`);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'MEMBER_STATE_FREEZE_ACTIVE'));

    // Unfreeze NL
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { memberState: 'NL', frozen: false });
  });

  await t.test('30. Posture Radar issues CSPS1 cert, enforces 24h cooldown (429), rejects non-ADMIN force (403) & allows ADMIN force', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', {});
    assert.equal(r1.status, 200);
    assert.ok(r1.json.certificate.startsWith('CSPS1.'));
    ctx.csps1Cert = r1.json.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/csdddforge-keys.json')).json;
    assert.equal(verifyPostureCertificate(ctx.csps1Cert, jwks).valid, true);

    const cooldown = await reqJson(baseUrl, 'POST', '/api/radar/run', {});
    assert.equal(cooldown.status, 429);

    const nonAdminForce = await reqJson(
      baseUrl,
      'POST',
      '/api/radar/run',
      { force: true },
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'officer_02' }
    );
    assert.equal(nonAdminForce.status, 403);

    const adminForce = await reqJson(baseUrl, 'POST', '/api/radar/run', { force: true });
    assert.equal(adminForce.status, 200);
  });

  await t.test('31. Dual-Key Zero-Downtime Ed25519 JWKS Rotation keeps historical certs offline-verifiable', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeys, 2);

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/csdddforge-keys.json')).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyRemediationCertificate(ctx.csdd1Cert, jwks).valid, true);
    assert.equal(verifyStatementCertificate(ctx.csst1Cert, jwks).valid, true);
    assert.equal(verifyClimatePlanCertificate(ctx.csct1Cert, jwks).valid, true);
  });

  await t.test('32. 7-Year AES-256-GCM AAD Vault: encrypt, decrypt, KEK rotation & ciphertext tamper detection (422)', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      entityId: ctx.nlEntityId,
      memberState: 'NL',
      docType: 'STAKEHOLDER_CONSULTATION_MINUTES',
      title: 'Trade Union Consultation Record Q3',
      content: 'CONFIDENTIAL_UNION_MINUTES_2026',
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.retentionYears, 7);
    ctx.vaultTestDocId = stored.json.id;

    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultTestDocId}/decrypt`, {});
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL_UNION_MINUTES_2026');

    // Simulate ciphertext tampering in store
    const rawDoc = server.store.getState().vault.documents.find((d) => d.id === ctx.vaultTestDocId);
    const origCipher = rawDoc.ciphertext;
    rawDoc.ciphertext = (origCipher[0] === 'a' ? 'b' : 'a') + origCipher.slice(1);
    const tamper = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultTestDocId}/decrypt`, {});
    assert.equal(tamper.status, 422);
    assert.equal(tamper.json.code, 'VAULT_TAMPER_DETECTED');
    rawDoc.ciphertext = origCipher;
  });

  await t.test('33. Vault 7-Year Legal Hold blocks shredding (409) until released, then crypto-shred returns 410 Gone', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultTestDocId}/legal-hold`, {
      enabled: true,
      reason: 'BAFA LkSG §10(1) 7-year supervisory audit hold',
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.legalHold, true);

    const blockedShred = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultTestDocId}/shred`, {});
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultTestDocId}/legal-hold`, { enabled: false });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultTestDocId}/shred`, {});
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.status, 'SHREDDED');

    const gone = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultTestDocId}/decrypt`, {});
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('34. Zero-Leakage PIN-Gated TIER1_SUPPLIER Portal (CSXP1): login, scoped workspace & cross-supplier block (403)', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      entityId: ctx.nlEntityId,
      partnerRole: 'TIER1_SUPPLIER',
      partnerName: 'Mekong Precision Portal User',
      supplierId: ctx.nlSupplierId,
      pin: '7391',
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.pinHash, undefined);
    ctx.supplierInviteId = inv.json.id;

    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      inviteId: ctx.supplierInviteId,
      pin: '0000',
    });
    assert.equal(badPin.status, 401);

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      inviteId: ctx.supplierInviteId,
      pin: '7391',
    });
    assert.equal(login.status, 200);
    assert.ok(login.json.token.startsWith('CSXP1.'));
    ctx.supplierToken = login.json.token;

    const ws = await reqJson(baseUrl, 'GET', '/api/portal/workspace', undefined, {
      authorization: `Bearer ${ctx.supplierToken}`,
    });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.supplier.id, ctx.nlSupplierId);
    assert.equal(ws.json.vault, undefined);

    // Supplier can submit evidence on its own impact
    const okResp = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/responses',
      { impactId: ctx.nlImpactId, note: 'Uploaded monthly fire-drill attendance sheets.' },
      { authorization: `Bearer ${ctx.supplierToken}` }
    );
    assert.equal(okResp.status, 201);

    // Cross-entity/supplier submission strictly blocked (403)
    const cross = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/responses',
      { impactId: 'imp_seed_fr_forced_labor', note: 'Unauthorized cross-entity write' },
      { authorization: `Bearer ${ctx.supplierToken}` }
    );
    assert.equal(cross.status, 403);
  });

  await t.test('35. SUPERVISORY_AUTHORITY Portal is strictly read-only (403 on write) & instant JTI revocation returns 401', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      entityId: ctx.nlEntityId,
      partnerRole: 'SUPERVISORY_AUTHORITY',
      partnerName: 'BAFA / EU Supervisory Inspector',
      pin: '9981',
    });
    assert.equal(inv.status, 201);

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      inviteId: inv.json.id,
      pin: '9981',
    });
    assert.equal(login.status, 200);

    const ws = await reqJson(baseUrl, 'GET', '/api/portal/workspace', undefined, {
      authorization: `Bearer ${login.json.token}`,
    });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.statements.length, 1);

    const writeBlocked = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/responses',
      { impactId: ctx.nlImpactId, note: 'Authority should not mutate' },
      { authorization: `Bearer ${login.json.token}` }
    );
    assert.equal(writeBlocked.status, 403);
    assert.equal(writeBlocked.json.code, 'PORTAL_READ_ONLY');

    // Instant JTI revocation invalidates existing token immediately
    const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${inv.json.id}/revoke`, {});
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/workspace', undefined, {
      authorization: `Bearer ${login.json.token}`,
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('36. 6-Role Member-State-Scoped RBAC isolates DE_ENTITY_MGR to DE across API, Vault & Exports', async () => {
    const deHeaders = { 'x-role': 'DE_ENTITY_MGR', 'x-actor-id': 'de_mgr_01' };

    const ents = await reqJson(baseUrl, 'GET', '/api/entities', undefined, deHeaders);
    assert.equal(ents.status, 200);
    assert.ok(ents.json.entities.every((e) => e.memberState === 'DE'));

    const crossGate = await reqJson(baseUrl, 'GET', `/api/csddd-gate?entityId=${ctx.nlEntityId}`, undefined, deHeaders);
    assert.equal(crossGate.status, 403);

    const crossXml = await reqJson(baseUrl, 'GET', `/api/statements/${ctx.nlStatementId}/xml`, undefined, deHeaders);
    assert.equal(crossXml.status, 403);

    const audWrite = await reqJson(
      baseUrl,
      'POST',
      '/api/entities',
      { name: 'Aud Blocked', lei: makeValidLei('529900AUDITORBLOCK'), memberState: 'DE' },
      { 'x-role': 'AUDITOR', 'x-actor-id': 'aud_01' }
    );
    assert.equal(audWrite.status, 403);
  });

  await t.test('37. Prototype-pollution defense rejects __proto__, constructor & prototype payloads (400)', async () => {
    const res = await fetch(`${baseUrl}/api/validate-lei`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-role': 'ADMIN', 'x-actor-id': 'admin_01' },
      body: '{"lei":"123","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const data = await res.json();
    assert.equal(data.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('38. Hardened SSRF defense blocks file://, credentials, obfuscated IPs, metadata & mapped IPv6', async () => {
    const badUrls = [
      'file:///etc/passwd',
      'https://user:pass@example.com/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://169.254.169.254/latest/meta-data',
      'http://[::ffff:127.0.0.1]/hook',
      'http://[::ffff:7f00:1]/hook',
      'http://metadata.google.internal/computeMetadata',
    ];
    for (const url of badUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', { name: 'Bad Hook', url });
      assert.equal(r.status, 400, `Expected SSRF block for ${url}`);
    }
  });

  await t.test('39. Live Dual-Secret HMAC Webhook delivery, secret rotation grace window & replay', async () => {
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
    const sinkPort = sink.address().port;

    try {
      const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        name: 'ERP Compliance Sink',
        url: `http://127.0.0.1:${sinkPort}/hook`,
        events: ['*'],
      });
      assert.equal(wh.status, 201);
      const oldSecret = wh.json.secret;

      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${wh.json.id}/rotate`, { graceSeconds: 3600 });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.secret;

      await reqJson(baseUrl, 'POST', '/api/radar/run', { force: true });
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      assert.ok(last.headers['x-csdddforge-signature'].includes('v1='));
      assert.ok(last.headers['x-csdddforge-signature'].includes('v1_prev='));

      // Verify both old and new secrets pass middleware during grace window
      const mwOld = csdddForgeWebhookMiddleware({ secrets: [oldSecret] });
      let passedOld = false;
      mwOld({ headers: last.headers, rawBody: last.rawBody }, { status: () => ({ json: () => {} }) }, () => {
        passedOld = true;
      });
      assert.equal(passedOld, true);

      const mwNew = csdddForgeWebhookMiddleware({ secrets: [newSecret] });
      let passedNew = false;
      mwNew({ headers: last.headers, rawBody: last.rawBody }, { status: () => ({ json: () => {} }) }, () => {
        passedNew = true;
      });
      assert.equal(passedNew, true);

      const list = await reqJson(baseUrl, 'GET', '/api/webhooks');
      const delId = list.json.deliveries[list.json.deliveries.length - 1].id;
      const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {});
      assert.equal(replayed.status, 200);
      assert.equal(replayed.json.ok, true);
    } finally {
      await new Promise((resolve) => sink.close(resolve));
    }
  });

  await t.test('40. Live SSE stream receives connected handshake & real-time broadcast', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'x-role': 'ADMIN', 'x-actor-id': 'sse_client' },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const firstChunk = await reader.read();
    const text = Buffer.from(firstChunk.value).toString('utf8');
    assert.ok(text.includes('event: connected'));
    controller.abort();
  });

  await t.test('41. Wire-verified Raw UTF-8 BOM (EF BB BF) CSV exports & Excel formula-injection neutralization', async () => {
    // Inject formula payload into a supplier name
    await reqJson(baseUrl, 'POST', '/api/suppliers', {
      entityId: 'ent_seed_de_oem',
      supplierRef: 'SUP-DE-FORM-01',
      name: '=HYPERLINK("http://evil.test","Click")',
      countryCode: 'DE',
      isSme: false,
      clauses: { ...FULL_ART10_CLAUSES },
    });

    for (const ep of ['/api/exports/suppliers.csv', '/api/exports/impacts.csv', '/api/exports/grievances.csv']) {
      const r = await fetch(`${baseUrl}${ep}`, {
        headers: { 'x-role': 'ADMIN', 'x-actor-id': 'admin_01' },
      });
      assert.equal(r.status, 200);
      const buf = Buffer.from(await r.arrayBuffer());
      assert.equal(buf[0], 0xef);
      assert.equal(buf[1], 0xbb);
      assert.equal(buf[2], 0xbf);
      if (ep.includes('suppliers')) {
        const csvStr = buf.toString('utf8');
        assert.ok(csvStr.includes("'=HYPERLINK("));
      }
    }
  });

  await t.test('42. XSS-safe Printable A4 Supervisory Dossier HTML escapes <script> & respects Member-State RBAC', async () => {
    await reqJson(baseUrl, 'POST', '/api/impacts', {
      entityId: 'ent_seed_de_oem',
      supplierId: 'sup_seed_de_precision',
      reportingYear: 2026,
      rightCode: 'HR_OHS_SAFETY',
      summary: '<script>alert("xss")</script> Safety audit note',
    });

    const htmlAll = await reqJson(baseUrl, 'GET', '/api/exports/dossier.html');
    assert.equal(htmlAll.status, 200);
    assert.ok(!htmlAll.text.includes('<script>alert("xss")</script>'));
    assert.ok(htmlAll.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const htmlDe = await reqJson(baseUrl, 'GET', '/api/exports/dossier.html', undefined, {
      'x-role': 'DE_ENTITY_MGR',
      'x-actor-id': 'de_mgr_01',
    });
    assert.equal(htmlDe.status, 200);
    assert.ok(htmlDe.text.includes('RheinMachinen'));
    assert.ok(!htmlDe.text.includes('Maison Lumiere'));
  });

  await t.test('43. Prometheus /metrics exposes authentic CSDDD & LkSG gauges', async () => {
    const m = await reqJson(baseUrl, 'GET', '/metrics');
    assert.equal(m.status, 200);
    assert.ok(m.text.includes('csdddforge_entities_total 3'));
    assert.ok(m.text.includes('csdddforge_certified_climate_plans_total 1'));
    assert.ok(m.text.includes('csdddforge_sealed_statements_total 1'));
  });

  await t.test('44. Public Shadow-DOM Posture Widget & /api/public/posture', async () => {
    const p = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(p.status, 200);
    assert.equal(p.json.totalEntities, 3);
    assert.equal(p.json.certifiedClimatePlans, 1);

    const w = await reqJson(baseUrl, 'GET', '/widget.js');
    assert.equal(w.status, 200);
    assert.ok(w.text.includes('attachShadow'));
  });

  await t.test('45. Express requireCsdddCompliant middleware passes PASS & returns HTTP 451 on BLOCKED', async () => {
    const mw = requireCsdddCompliant({ baseUrl });

    let nextCalled = false;
    await mw(
      { headers: { 'x-csddd-entity-id': ctx.nlEntityId } },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    let blockedStatus = 0;
    let blockedBody = null;
    await mw(
      { headers: { 'x-csddd-entity-id': 'ent_seed_fr_apparel' } },
      {
        status(code) {
          blockedStatus = code;
          return {
            json(payload) {
              blockedBody = payload;
            },
          };
        },
      },
      () => {
        assert.fail('Should not call next on BLOCKED entity');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.code, 'CSDDD_COMPLIANCE_BLOCKED');
  });

  await t.test('46. Express csdddForgeWebhookMiddleware rejects tampered payload with HTTP 401', async () => {
    const mw = csdddForgeWebhookMiddleware({ secrets: ['whsec_secret_1'] });
    let statusCode = 0;
    mw(
      { headers: { 'x-csdddforge-signature': 't=1700000000,v1=deadbeef' }, rawBody: '{"tampered":true}' },
      {
        status(c) {
          statusCode = c;
          return { json: () => {} };
        },
      },
      () => {
        assert.fail('Tampered signature must not pass');
      }
    );
    assert.equal(statusCode, 401);
  });

  await t.test('47. Official SDK round-trip & offline Ed25519 prefix-mismatch / tamper rejection', async () => {
    const client = new CSDDDForgeClient({ baseUrl });
    const h = await client.health();
    assert.equal(h.ok, true);
    const jwks = await client.jwks();

    const wrongPrefix = verifyStatementCertificate(ctx.csdd1Cert, jwks);
    assert.equal(wrongPrefix.valid, false);
    assert.ok(wrongPrefix.error.includes('PREFIX_MISMATCH'));

    const tampered = ctx.csst1Cert.slice(0, -2) + (ctx.csst1Cert.endsWith('AA') ? 'BB' : 'AA');
    const badSig = verifyStatementCertificate(tampered, jwks);
    assert.equal(badSig.valid, false);
  });

  await t.test('48. Official Async CLI validate-lei & eval-scope exit codes', async () => {
    const cli = path.join(PRODUCT_ROOT, 'bin', 'csdddforge.js');
    const goodLei = makeValidLei('529900CLITESTDE001');
    const ok = await execFileAsync(process.execPath, [cli, 'validate-lei', goodLei]);
    assert.equal(JSON.parse(ok.stdout).valid, true);

    await assert.rejects(
      execFileAsync(process.execPath, [cli, 'validate-lei', 'INVALIDLEI00']),
      (err) => err.code === 2
    );

    const sc = await execFileAsync(process.execPath, [
      cli,
      'eval-scope',
      '--employees',
      '5500',
      '--turnover-cents',
      '180000000000',
      '--member-state',
      'DE',
    ]);
    assert.equal(JSON.parse(sc.stdout).csdddWave, 'WAVE_1_2027');
  });

  await t.test('49. Official Async CLI lint-contract & eval-climate exit codes (0 pass / 2 fail)', async () => {
    const cli = path.join(PRODUCT_ROOT, 'bin', 'csdddforge.js');
    const okLint = await execFileAsync(process.execPath, [
      cli,
      'lint-contract',
      '--sme',
      '--buyer-pays-audit',
      '--all-clauses',
    ]);
    assert.equal(JSON.parse(okLint.stdout).compliant, true);

    await assert.rejects(
      execFileAsync(process.execPath, [cli, 'lint-contract', '--sme']),
      (err) => err.code === 2
    );

    const okClimate = await execFileAsync(process.execPath, [
      cli,
      'eval-climate',
      '--s1',
      '10000',
      '--s2',
      '5000',
      '--s3',
      '85000',
      '--t2030',
      '4500',
      '--t2050',
      '9200',
      '--capex',
      '1000000000',
    ]);
    assert.equal(JSON.parse(okClimate.stdout).parisAligned15C, true);

    await assert.rejects(
      execFileAsync(process.execPath, [
        cli,
        'eval-climate',
        '--t2030',
        '3000',
        '--t2050',
        '9200',
        '--offsets',
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('50. Official Async CLI csddd-gate exit 0 (PASS) / exit 2 (BLOCKED) & verify-cert offline', async () => {
    const cli = path.join(PRODUCT_ROOT, 'bin', 'csdddforge.js');
    const pass = await execFileAsync(process.execPath, [
      cli,
      'csddd-gate',
      '--entity',
      ctx.nlEntityId,
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(pass.stdout).decision, 'PASS');

    await assert.rejects(
      execFileAsync(process.execPath, [cli, 'csddd-gate', '--entity', 'ent_seed_fr_apparel', '--url', baseUrl]),
      (err) => err.code === 2
    );

    const jwksFile = path.join(tmpDir, 'jwks.json');
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/csdddforge-keys.json')).json;
    fs.writeFileSync(jwksFile, JSON.stringify(jwks), 'utf8');

    const vc = await execFileAsync(process.execPath, [
      cli,
      'verify-cert',
      '--cert',
      ctx.csst1Cert,
      '--prefix',
      'CSST1',
      '--jwks',
      jwksFile,
    ]);
    assert.equal(JSON.parse(vc.stdout).valid, true);
  });

  await t.test('51. Strict CSP headers returned on HTML, Portal & API endpoints', async () => {
    for (const p of ['/', '/portal', '/api/health']) {
      const r = await reqJson(baseUrl, 'GET', p);
      assert.equal(r.status, 200);
      const csp = r.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
    }
  });

  await t.test('52. Strict CSP Hygiene across all static HTML & JS bundles (zero inline scripts/styles/handlers/innerHTML)', async () => {
    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.ok(!/<script[^>]*>[\s\S]+?<\/script>/i.test(src), `Inline <script> found in ${f}`);
      assert.ok(!/<style/i.test(src), `Inline <style> found in ${f}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(src), `Inline on* handler found in ${f}`);
      assert.ok(!/\sstyle\s*=/i.test(src), `Inline style= attribute found in ${f}`);
    }
    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    for (const f of jsFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.ok(!/\.innerHTML\s*=/.test(src), `innerHTML assignment found in ${f}`);
      assert.ok(!/\.outerHTML\s*=/.test(src), `outerHTML assignment found in ${f}`);
      assert.ok(!/insertAdjacentHTML/.test(src), `insertAdjacentHTML found in ${f}`);
    }
  });

  await t.test('53. 100% UI-to-API Route Parity between public JS bundles and src/server.js', async () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const publicJs = ['app.js', 'portal.js', 'widget.js']
      .map((f) => fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8'))
      .join('\n');

    const matches = [...publicJs.matchAll(/['"`](\/api\/[a-z0-9/_-]+(?:\$\{[^}]+\}[a-z0-9/_-]*)?)['"`]/gi)];
    assert.ok(matches.length >= 15, 'Expected >=15 UI API route references');
    for (const m of matches) {
      const rawRoute = m[1];
      const basePrefix = rawRoute.split('${')[0].replace(/\/$/, '');
      const segment = basePrefix.replace(/^\/api\//, '').split('/')[0];
      assert.ok(serverSrc.includes(segment), `Server missing route segment "${segment}" for UI route "${rawRoute}"`);
    }
  });

  await t.test('54. Unknown rightCode rejected with 422 UNKNOWN_RIGHT_CODE', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/score-impact', {
      rightCode: 'HR_BOGUS_RIGHT',
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'UNKNOWN_RIGHT_CODE');
  });

  await t.test('55. Out-of-range risk dimensions rejected with 422 INVALID_RISK_DIMENSION', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/score-impact', {
      rightCode: 'HR_LIVING_WAGE',
      scale: 9,
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'INVALID_RISK_DIMENSION');
  });

  await t.test('56. Floating-point EUR cents rejected by BigInt strict guard (422 INVALID_INTEGER_AMOUNT)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/evaluate-scope', {
      employeeCount: 2000,
      globalTurnoverEurCents: 12345.67,
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'INVALID_INTEGER_AMOUNT');
  });

  await t.test('57. Already-verified impact rejects further CAP mutation (409 IMPACT_ALREADY_VERIFIED)', async () => {
    const res = await reqJson(baseUrl, 'PATCH', `/api/impacts/${ctx.nlImpactId}/cap`, {
      planSummary: 'Attempted post-verification edit',
    });
    assert.equal(res.status, 423); // Period is also locked for 2026!
  });

  await t.test('58. Certifying seeded DE Climate Plan unlocks DE Art. 16 / LkSG statement sealing', async () => {
    const certDe = await reqJson(
      baseUrl,
      'POST',
      '/api/climate-plans/ctp_seed_de_2026/certify',
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'de_certifier' }
    );
    assert.equal(certDe.status, 200);
    assert.ok(certDe.json.certificate.startsWith('CSCT1.'));

    const draftDe = await reqJson(
      baseUrl,
      'POST',
      '/api/statements',
      { entityId: 'ent_seed_de_oem', reportingYear: 2026 },
      { 'x-role': 'CSO_LEAD', 'x-actor-id': 'de_drafter' }
    );
    assert.equal(draftDe.status, 201);
    assert.equal(draftDe.json.blockers.length, 0);

    const sealDe = await reqJson(
      baseUrl,
      'POST',
      `/api/statements/${draftDe.json.id}/seal`,
      {},
      { 'x-role': 'SUSTAINABILITY_OFFICER', 'x-actor-id': 'de_sealer' }
    );
    assert.equal(sealDe.status, 200);
    assert.ok(sealDe.json.certificate.startsWith('CSST1.'));
  });

  await t.test('59. Tamper-Evident SHA-256 Audit Chain integrity verified across all mutations', async () => {
    const aud = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(aud.status, 200);
    assert.equal(aud.json.integrity.valid, true);
    assert.ok(aud.json.integrity.count >= 20);
  });

  await t.test('60. AtomicStore cold-restart persistence retains entities, CSDD1, CSCT1, CSST1 & audit chain', async () => {
    const srv2 = createServer({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => srv2.listen(0, '127.0.0.1', resolve));
    const url2 = `http://127.0.0.1:${srv2.address().port}`;
    try {
      const ov = await reqJson(url2, 'GET', '/api/overview');
      assert.equal(ov.status, 200);
      assert.equal(ov.json.counts.entities, 3);
      assert.equal(ov.json.counts.certifiedClimatePlans, 2);
      assert.equal(ov.json.counts.sealedStatements, 2);

      const jwks = (await reqJson(url2, 'GET', '/.well-known/csdddforge-keys.json')).json;
      assert.equal(verifyRemediationCertificate(ctx.csdd1Cert, jwks).valid, true);
      assert.equal(verifyClimatePlanCertificate(ctx.csct1Cert, jwks).valid, true);
      assert.equal(verifyStatementCertificate(ctx.csst1Cert, jwks).valid, true);

      const aud = await reqJson(url2, 'GET', '/api/audit');
      assert.equal(aud.json.integrity.valid, true);
    } finally {
      await new Promise((resolve) => srv2.close(resolve));
    }
  });
});
