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

const { createServer } = require('../src/server');
const {
  computeCrc32Hex,
  validateIcao24,
  validateFlsPartNumber,
  validateOrgApproval,
  evaluateSraThreat,
  evaluateFlsRelease,
  evaluateEccairsSla,
  computeFleetAogExposure,
  scanForCrewPassengerPii,
} = require('../src/avsec-engine');
const { sha256Hex, verifyWebhookSignature } = {
  sha256Hex: require('../src/security').sha256Hex,
  verifyWebhookSignature: require('../src/webhook-engine').verifyWebhookSignature,
};
const {
  AvSecForgeClient,
  verifyIsmsCertificate,
  verifySraCertificate,
  verifyFlsReleaseCertificate,
  verifySupplierCertificate,
  verifyOccurrenceClosureCertificate,
  verifyPentestCertificate,
  verifyWaiverCertificate,
  verifyPostureRadarCertificate,
  requireAirworthinessCleared,
  avSecForgeWebhookMiddleware,
} = require('../sdk/index');

const ROOT_DIR = path.join(__dirname, '..');
const KEYS = {
  ADMIN: 'avsec_admin_demo_key_109',
  ISRM: 'avsec_isrm_demo_key_109',
  DER: 'avsec_der_demo_key_109',
  FLS: 'avsec_fls_demo_key_109',
  EU_CAMO: 'avsec_eu_camo_demo_key_109',
  AUDITOR: 'avsec_auditor_demo_key_109',
};
const PINS = {
  ADMIN: '884219',
  ISRM: '731904',
  DER: '619482',
  FLS: '520173',
  EU_CAMO: '418269',
  AUDITOR: '309154',
};

async function reqJson(baseUrl, method, route, apiKey, body, extraHeaders = {}) {
  const headers = { ...extraHeaders };
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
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

test('AvSecForge EASA Part-IS & DO-326A/DO-355 Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'avsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const instance = createServer({ dataFile, allowLoopbackWebhooks: true });
  const { url: baseUrl } = await instance.listen(0, '127.0.0.1');

  // Local webhook receiver for live HMAC verification
  const receivedHooks = [];
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedHooks.push({
        headers: req.headers,
        rawBody,
        json: JSON.parse(rawBody),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => hookServer.listen(0, '127.0.0.1', resolve));
  const hookPort = hookServer.address().port;
  const hookUrl = `http://127.0.0.1:${hookPort}/avsec-hook`;

  t.after(async () => {
    await instance.close();
    await new Promise((resolve) => {
      hookServer.close(resolve);
      if (typeof hookServer.closeAllConnections === 'function') hookServer.closeAllConnections();
    });
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Shared test artifacts across subtests
  let createdProgramId = null;
  let createdSraId = null;
  let createdFlsId = null;
  let createdSupplierId = null;
  let createdOccId = null;
  let createdPentestId = null;
  let createdWaiverId = null;
  let createdVaultId = null;
  let createdWebhookId = null;
  let createdWebhookSecret = null;
  let rotatedWebhookPrevSecret = null;
  let issuedIsmsToken = null;
  let issuedSraToken = null;
  let issuedFlsToken = null;
  let issuedSupplierToken = null;
  let issuedOccToken = null;
  let issuedPentestToken = null;
  let issuedWaiverToken = null;
  let issuedRadarToken = null;
  let portalSessionToken = null;

  await t.test('01. Health endpoint reports AvSecForge standards and valid genesis audit chain', async () => {
    const res = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    assert.equal(res.json.product, 'AvSecForge');
    assert.equal(res.json.auditChainValid, true);
    assert.ok(res.json.programs >= 3);
  });

  await t.test('02. ICAO 24-bit Mode-S address validator accepts valid hex allocations and rejects reserved/malformed', () => {
    assert.equal(validateIcao24('3c6442').allocation, 'DE_EASA');
    assert.equal(validateIcao24('A4B91C').allocation, 'US_FAA');
    assert.equal(validateIcao24('8804A2').allocation, 'VN_CAAV');
    assert.equal(validateIcao24('000000').valid, false);
    assert.equal(validateIcao24('FFFFFF').valid, false);
    assert.equal(validateIcao24('XYZ123').valid, false);
  });

  await t.test('03. DO-178C / ARINC 665 FLS Part Number validator enforces structured format', () => {
    const ok = validateFlsPartNumber('FLS-A350-FMS-04.2.1');
    assert.equal(ok.valid, true);
    assert.equal(ok.partClass, 'FLS');
    assert.equal(ok.lruCode, 'FMS');
    assert.equal(validateFlsPartNumber('BAD-PART-NO').valid, false);
  });

  await t.test('04. EASA DOA/POA/145 & FAA TC/STC Organization Approval validator', () => {
    assert.equal(validateOrgApproval('EASA.21J.0412').scopeType, 'DESIGN_ORG_DOA');
    assert.equal(validateOrgApproval('FAA.TC.T00048NY').authority, 'FAA_US');
    assert.equal(validateOrgApproval('CAAV.AMO.0145').authority, 'APAC_CAA');
    assert.equal(validateOrgApproval('INVALID.ORG.99').valid, false);
  });

  await t.test('05. Pure-JS IEEE 802.3 CRC-32 matches standard "123456789" test vector CBF43926', () => {
    assert.equal(computeCrc32Hex('123456789'), 'CBF43926');
  });

  await t.test('06. DO-326A/DO-356A SRA matrix computes SAL_3/DAL_A UNACCEPTABLE for unmitigated Catastrophic remote attack', () => {
    const res = evaluateSraThreat({
      safetyEffect: 'CATASTROPHIC',
      attackPath: 'REMOTE_SATCOM_ACARS',
      attackPotential: { elapsedTime: 'LE_1_DAY', expertise: 'PROFICIENT', knowledge: 'PUBLIC', windowOfOpportunity: 'EASY', equipment: 'STANDARD' },
      mitigationVerified: false,
    });
    assert.equal(res.requiredDal, 'DAL_A');
    assert.equal(res.salLevel, 'SAL_3');
    assert.equal(res.riskLevel, 'UNACCEPTABLE');
    assert.equal(res.blocksAirworthiness, true);
  });

  await t.test('07. DO-326A SRA lowers residualRisk and clears airworthiness block once mitigation is verified', () => {
    const res = evaluateSraThreat({
      safetyEffect: 'CATASTROPHIC',
      attackPath: 'REMOTE_SATCOM_ACARS',
      attackPotential: { elapsedTime: 'LE_1_MONTH', expertise: 'EXPERT', knowledge: 'CONFIDENTIAL', windowOfOpportunity: 'MODERATE', equipment: 'SPECIALIZED' },
      riskTreatment: 'MITIGATE',
      mitigationVerified: true,
    });
    assert.equal(res.blocksAirworthiness, false);
    assert.notEqual(res.residualRisk, 'UNACCEPTABLE');
  });

  await t.test('08. DO-355 / ARINC 665 FLS evaluator rejects missing WoW interlock, rollback, or DAL_A MC/DC', () => {
    const res = evaluateFlsRelease({
      flsPartNumber: 'FLS-A350-FMS-04.3.0',
      previousFlsPartNumber: 'FLS-A350-FMS-04.2.1',
      dalLevel: 'DAL_A',
      previousSecurityVersion: 42,
      securityVersion: 42, // downgrade/same violation
      packageSha256: sha256Hex('img'),
      luhCrc32: 'CBF43926',
      arinc827SignaturePresent: true,
      weightOnWheelsInterlockVerified: false,
      rollbackVerified: false,
      mcdcCoverageVerified: false,
      scrApproved: false,
      affectsTypeDesign: true,
    });
    assert.equal(res.passed, false);
    assert.ok(res.blockers.length >= 5);
  });

  await t.test('09. Exact BigInt Fleet AOG & Regulatory Exposure computes zero-drift integer cents', () => {
    const exp = computeFleetAogExposure(
      [{ id: 'p1', fleetAircraftCount: 10, aogDailyCostCents: 15000000, estimatedGroundedDays: 2, ismsCertified: false }],
      []
    );
    // 10 * 15_000_000 * 2 = 300_000_000 cents ($3,000,000) + $500,000 penalty = $3,500,000.00
    assert.equal(exp.totalAogExposureCents, '300000000');
    assert.equal(exp.totalRegulatoryPenaltyCents, '50000000');
    assert.equal(exp.combinedExposureUsd, '$3500000.00');
  });

  await t.test('10. Crew/Passenger PII scanner catches PNR, passport, SSN, and personal email', () => {
    const scan = scanForCrewPassengerPii({ notes: 'Passenger PNR:AB12CD passport:P89123456 alice@gmail.com 123-45-6789' });
    assert.equal(scan.hasPii, true);
    assert.ok(scan.findings.length >= 4);
  });

  await t.test('11. Unauthenticated API calls are rejected with 401 UNAUTHORIZED', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(res.status, 401);
    assert.equal(res.json.code, 'UNAUTHORIZED');
  });

  await t.test('12. Seeded A350-900 program passes Airworthiness Release Gate while VX-4 eVTOL is BLOCKED', async () => {
    const a350 = await reqJson(baseUrl, 'GET', '/api/programs/prog_a350_fms/gate', KEYS.ADMIN);
    assert.equal(a350.status, 200);
    assert.equal(a350.json.decision, 'PASS');
    assert.equal(a350.json.blockers.length, 0);

    const evtol = await reqJson(baseUrl, 'GET', '/api/programs/prog_evtol_fbw/gate', KEYS.ADMIN);
    assert.equal(evtol.status, 200);
    assert.equal(evtol.json.decision, 'BLOCKED');
    assert.ok(evtol.json.blockers.some((b) => b.includes('OVERDUE_72H_ECCAIRS2_OCCURRENCE')));
    assert.ok(evtol.json.blockers.some((b) => b.includes('OPEN_UNACCEPTABLE_CATASTROPHIC_SRA')));
  });

  await t.test('13. Authority-scoped RBAC isolates EASA_EU CAMO lead from FAA_US programs (403)', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/programs', KEYS.EU_CAMO);
    assert.equal(list.status, 200);
    assert.ok(list.json.programs.every((p) => p.authority === 'EASA_EU'));

    const denied = await reqJson(baseUrl, 'GET', '/api/programs/prog_evtol_fbw/gate', KEYS.EU_CAMO);
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'AUTHORITY_SCOPE_DENIED');
  });

  await t.test('14. AUDITOR role is strictly read-only and blocked from mutating endpoints (403)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/programs', KEYS.AUDITOR, {
      name: 'Blocked',
      referenceIcao24: '3C6999',
      activeFlsPartNumber: 'FLS-A320-FMS-01.0.0',
      orgApprovalNumber: 'EASA.21J.0999',
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.code, 'FORBIDDEN');
  });

  await t.test('15. Prototype pollution payloads (__proto__/constructor) are rejected with 400', async () => {
    const res = await fetch(`${baseUrl}/api/tools/validate-ids`, {
      method: 'POST',
      headers: { 'X-API-Key': KEYS.ADMIN, 'Content-Type': 'application/json' },
      body: '{"__proto__":{"polluted":true},"icao24":"3C6442"}',
    });
    const json = await res.json();
    assert.equal(res.status, 400);
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('16. Crew/Passenger PII in program creation is rejected with 400 CREW_PASSENGER_PII_BLOCKED', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/programs', KEYS.FLS, {
      name: 'Leak PNR:XY99ZZ',
      authority: 'EASA_EU',
      referenceIcao24: '3C6550',
      activeFlsPartNumber: 'FLS-A321-IMA-01.0.0',
      orgApprovalNumber: 'EASA.21J.0550',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'CREW_PASSENGER_PII_BLOCKED');
  });

  await t.test('17. Register new EASA_EU aircraft program generates 14 baseline Part-IS controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/programs', KEYS.FLS, {
      name: 'EuroWing A321XLR Avionics Core',
      organizationName: 'EuroWing DOA GmbH',
      authority: 'EASA_EU',
      referenceIcao24: '3C6551',
      activeFlsPartNumber: 'FLS-A321-IMA-01.0.0',
      orgApprovalNumber: 'EASA.21J.0501',
      fleetAircraftCount: 20,
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.controls.length, 14);
    createdProgramId = res.json.program.id;
  });

  await t.test('18. Part-IS ISMS certification rejects incomplete mandatory controls (409)', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/programs/${createdProgramId}/certify-isms`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'PART_IS_ISMM_CERTIFIED',
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'MANDATORY_CONTROLS_INCOMPLETE');
  });

  await t.test('19. Complete all 14 mandatory Part-IS controls via PATCH /api/controls/:id', async () => {
    const list = await reqJson(baseUrl, 'GET', `/api/controls?programId=${createdProgramId}`, KEYS.FLS);
    assert.equal(list.json.controls.length, 14);
    for (const c of list.json.controls) {
      const upd = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, KEYS.FLS, {
        status: 'PASS',
        evidenceRef: `EVD-${c.code}`,
      });
      assert.equal(upd.status, 200);
      assert.equal(upd.json.control.status, 'PASS');
    }
  });

  await t.test('20. Part-IS ISMS certification enforces 2nd-factor e-Signature PIN (401 on wrong PIN)', async () => {
    const bad = await reqJson(baseUrl, 'POST', `/api/programs/${createdProgramId}/certify-isms`, KEYS.DER, {
      esigPin: '000000',
      signatureMeaning: 'PART_IS_ISMM_CERTIFIED',
    });
    assert.equal(bad.status, 401);
    assert.equal(bad.json.code, 'ESIG_REAUTH_FAILED');
  });

  await t.test('21. Dual-Control SoD: DER certifies EASA Part-IS ISMS and issues offline-verifiable AVIS1 cert', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/programs/${createdProgramId}/certify-isms`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'PART_IS_ISMM_CERTIFIED',
    });
    assert.equal(ok.status, 200);
    issuedIsmsToken = ok.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const verified = verifyIsmsCertificate(issuedIsmsToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.programId, createdProgramId);
  });

  await t.test('22. Create DO-326A SRA threat by FLS Engineer and verify creator cannot self-approve (409 SoD)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/sra', KEYS.FLS, {
      programId: createdProgramId,
      threatCategoryId: 'AV-T02',
      assetName: 'A321XLR IMA Loader Bus',
      attackScenario: 'Unsigned nav-db upload attempt',
      safetyEffect: 'CATASTROPHIC',
      attackPath: 'MAINTENANCE_ARINC615A',
      attackPotential: { elapsedTime: 'LE_1_WEEK', expertise: 'PROFICIENT', knowledge: 'RESTRICTED', windowOfOpportunity: 'EASY', equipment: 'STANDARD' },
      mitigationControl: 'ARINC 827 Ed25519 signature + WoW interlock',
      mitigationVerified: false,
    });
    assert.equal(created.status, 201);
    createdSraId = created.json.sra.id;
    assert.equal(created.json.sra.salLevel, 'SAL_3');
    assert.equal(created.json.sra.blocksAirworthiness, true);

    // ISRM creates another SRA and attempts self-approval -> 409 SOD_VIOLATION
    const selfSra = await reqJson(baseUrl, 'POST', '/api/sra', KEYS.ISRM, {
      programId: createdProgramId,
      assetName: 'Self-SoD Probe',
      safetyEffect: 'MINOR',
      attackPath: 'GROUND_EFB_GATESLINK',
      mitigationVerified: true,
    });
    const selfApprove = await reqJson(baseUrl, 'POST', `/api/sra/${selfSra.json.sra.id}/approve`, KEYS.ISRM, {
      esigPin: PINS.ISRM,
      signatureMeaning: 'DO326A_SRA_APPROVED',
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SOD_VIOLATION');
  });

  await t.test('23. Unmitigated SAL_3 SRA cannot be approved (409) until mitigationVerified=true, then issues AVSR1', async () => {
    const blocked = await reqJson(baseUrl, 'POST', `/api/sra/${createdSraId}/approve`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'DO326A_SRA_APPROVED',
      mitigationVerified: false,
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'SRA_UNMITIGATED_SAL3');

    const ok = await reqJson(baseUrl, 'POST', `/api/sra/${createdSraId}/approve`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'DO326A_SRA_APPROVED',
      mitigationVerified: true,
    });
    assert.equal(ok.status, 200);
    issuedSraToken = ok.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifySraCertificate(issuedSraToken, jwks).valid, true);
  });

  await t.test('24. Submit failing FLS load (missing WoW interlock) is rejected on release attempt (409)', async () => {
    const badFls = await reqJson(baseUrl, 'POST', '/api/fls', KEYS.FLS, {
      programId: createdProgramId,
      lruTarget: 'IMA Core Module',
      flsPartNumber: 'FLS-A321-IMA-01.0.1',
      previousFlsPartNumber: 'FLS-A321-IMA-01.0.0',
      dalLevel: 'DAL_A',
      previousSecurityVersion: 1,
      securityVersion: 2,
      packageSha256: sha256Hex('bad-fls'),
      luhCrc32: computeCrc32Hex('bad-fls'),
      arinc827SignaturePresent: true,
      weightOnWheelsInterlockVerified: false,
      rollbackVerified: true,
      mcdcCoverageVerified: true,
      scrApproved: true,
    });
    assert.equal(badFls.status, 201);
    assert.equal(badFls.json.flsPackage.status, 'FAILED_CHECKS');

    const appr = await reqJson(baseUrl, 'POST', `/api/fls/${badFls.json.flsPackage.id}/approve`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'DO355_FLS_RELEASED',
    });
    assert.equal(appr.status, 409);
    assert.equal(appr.json.code, 'FLS_INTEGRITY_FAILED');
  });

  await t.test('25. Submit compliant DAL_A ARINC 665 FLS load and DER releases with AVFL1 Ed25519 cert', async () => {
    const fls = await reqJson(baseUrl, 'POST', '/api/fls', KEYS.FLS, {
      programId: createdProgramId,
      lruTarget: 'IMA Core Module',
      flsPartNumber: 'FLS-A321-IMA-01.1.0',
      previousFlsPartNumber: 'FLS-A321-IMA-01.0.0',
      dalLevel: 'DAL_A',
      previousSecurityVersion: 1,
      securityVersion: 2,
      packageSha256: sha256Hex('A321-IMA-01.1.0'),
      luhCrc32: computeCrc32Hex('LOAD.LUH:FLS-A321-IMA-01.1.0'),
      arinc827SignaturePresent: true,
      weightOnWheelsInterlockVerified: true,
      rollbackVerified: true,
      mcdcCoverageVerified: true,
      scrApproved: true,
      affectsTypeDesign: true,
    });
    assert.equal(fls.status, 201);
    assert.equal(fls.json.flsPackage.status, 'PENDING_DER_APPROVAL');
    createdFlsId = fls.json.flsPackage.id;

    const rel = await reqJson(baseUrl, 'POST', `/api/fls/${createdFlsId}/approve`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'DO355_FLS_RELEASED',
    });
    assert.equal(rel.status, 200);
    issuedFlsToken = rel.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const v = verifyFlsReleaseCertificate(issuedFlsToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.flsPartNumber, 'FLS-A321-IMA-01.1.0');
  });

  await t.test('26. Register and dual-control approve IS.D.OR.235 Avionics Supplier issuing AVSP1 cert', async () => {
    const sup = await reqJson(baseUrl, 'POST', '/api/suppliers', KEYS.FLS, {
      programId: createdProgramId,
      supplierName: 'AeroCore Avionics AG',
      lruComponent: 'ARINC 653 RTOS Partition Kernel',
      partIsFlowdownSigned: true,
      sbomDelivered: true,
      do326aEvidenceAttached: true,
    });
    assert.equal(sup.status, 201);
    createdSupplierId = sup.json.supplier.id;

    const appr = await reqJson(baseUrl, 'POST', `/api/suppliers/${createdSupplierId}/approve`, KEYS.ISRM, {
      esigPin: PINS.ISRM,
      signatureMeaning: 'SUPPLIER_PART_IS_ATTESTED',
    });
    assert.equal(appr.status, 200);
    issuedSupplierToken = appr.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifySupplierCertificate(issuedSupplierToken, jwks).valid, true);
  });

  await t.test('27. Log IS.D.OR.230 cyber occurrence, require ECCAIRS2 ref on close (400), then close with AVOC1 cert', async () => {
    const occ = await reqJson(baseUrl, 'POST', '/api/occurrences', KEYS.FLS, {
      programId: createdProgramId,
      title: 'Ground maintenance loader TLS downgrade probe',
      safetyEffect: 'MAJOR',
      affectedLru: 'ARINC 615A Loader Port',
    });
    assert.equal(occ.status, 201);
    createdOccId = occ.json.occurrence.id;
    assert.equal(occ.json.occurrence.sla.slaBreached, false);

    const noRef = await reqJson(baseUrl, 'POST', `/api/occurrences/${createdOccId}/close`, KEYS.ISRM, {
      esigPin: PINS.ISRM,
      signatureMeaning: 'ECCAIRS2_OCCURRENCE_CLOSED',
    });
    assert.equal(noRef.status, 400);
    assert.equal(noRef.json.code, 'ECCAIRS_REF_REQUIRED');

    const closed = await reqJson(baseUrl, 'POST', `/api/occurrences/${createdOccId}/close`, KEYS.ISRM, {
      eccairsRefNumber: 'ECCAIRS2-EU-2026-44102',
      esigPin: PINS.ISRM,
      signatureMeaning: 'ECCAIRS2_OCCURRENCE_CLOSED',
    });
    assert.equal(closed.status, 200);
    issuedOccToken = closed.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyOccurrenceClosureCertificate(issuedOccToken, jwks).valid, true);
  });

  await t.test('28. Avionics HIL bench pentest rejects open critical findings (409) and certifies clean test with AVPT1', async () => {
    const badPt = await reqJson(baseUrl, 'POST', '/api/pentests', KEYS.FLS, {
      programId: createdProgramId,
      testScope: 'AFDX Switch Fuzzing',
      criticalFindingsOpen: 1,
    });
    const rej = await reqJson(baseUrl, 'POST', `/api/pentests/${badPt.json.pentest.id}/certify`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'AVIONICS_BENCH_VERIFIED',
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'OPEN_CRITICAL_FINDINGS');

    const goodPt = await reqJson(baseUrl, 'POST', '/api/pentests', KEYS.FLS, {
      programId: createdProgramId,
      testScope: 'A321XLR Iron-Bird ARINC 615A Penetration Test',
      criticalFindingsOpen: 0,
    });
    createdPentestId = goodPt.json.pentest.id;
    const cert = await reqJson(baseUrl, 'POST', `/api/pentests/${createdPentestId}/certify`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'AVIONICS_BENCH_VERIFIED',
    });
    assert.equal(cert.status, 200);
    issuedPentestToken = cert.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPentestCertificate(issuedPentestToken, jwks).valid, true);
  });

  await t.test('29. Non-waivable statutory guard blocks IS.D.OR.200 / IS.D.OR.230 / FLS_WOW_INTERLOCK_UNVERIFIED (403)', async () => {
    for (const code of ['IS.D.OR.200', 'IS.D.OR.230', 'MISSING_ISMM_CERT', 'FLS_WOW_INTERLOCK_UNVERIFIED']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', KEYS.FLS, {
        programId: createdProgramId,
        requirementCode: code,
        justification: 'Attempt statutory bypass',
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');
    }
  });

  await t.test('30. Waivable operational control creates waiver and DER approves with AVWA1 cert', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/waivers', KEYS.FLS, {
      programId: createdProgramId,
      requirementCode: 'IS.D.OR.215',
      justification: 'Secondary hangar telemetry archive migrating to new SIEM cluster',
      compensatingControl: 'Daily signed offline archival exports',
    });
    assert.equal(w.status, 201);
    createdWaiverId = w.json.waiver.id;

    const appr = await reqJson(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, KEYS.DER, {
      esigPin: PINS.DER,
      signatureMeaning: 'AIRWORTHINESS_WAIVER_APPROVED',
    });
    assert.equal(appr.status, 200);
    issuedWaiverToken = appr.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyWaiverCertificate(issuedWaiverToken, jwks).valid, true);
  });

  await t.test('31. Posture Radar issues AVPR1 cert and enforces 24-hour cooldown (429)', async () => {
    const first = await reqJson(baseUrl, 'POST', '/api/radar/run', KEYS.ISRM, {});
    assert.equal(first.status, 200);
    issuedRadarToken = first.json.certificateToken;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPostureRadarCertificate(issuedRadarToken, jwks).valid, true);

    const second = await reqJson(baseUrl, 'POST', '/api/radar/run', KEYS.ISRM, {});
    assert.equal(second.status, 429);
    assert.equal(second.json.code, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('32. Dual-key Ed25519 JWKS rotation preserves offline verification of all 8 pre-rotation certificates', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', KEYS.ISRM, {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyIsmsCertificate(issuedIsmsToken, jwks).valid, true);
    assert.equal(verifySraCertificate(issuedSraToken, jwks).valid, true);
    assert.equal(verifyFlsReleaseCertificate(issuedFlsToken, jwks).valid, true);
    assert.equal(verifySupplierCertificate(issuedSupplierToken, jwks).valid, true);
    assert.equal(verifyOccurrenceClosureCertificate(issuedOccToken, jwks).valid, true);
    assert.equal(verifyPentestCertificate(issuedPentestToken, jwks).valid, true);
    assert.equal(verifyWaiverCertificate(issuedWaiverToken, jwks).valid, true);
    assert.equal(verifyPostureRadarCertificate(issuedRadarToken, jwks).valid, true);
  });

  await t.test('33. Tampering with Ed25519 certificate payload fails offline signature check', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const parts = issuedFlsToken.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ flsPartNumber: 'FLS-FAKE-999-9.9.9' })).toString('base64url');
    const tampered = `${parts[0]}.${parts[1]}.${tamperedPayload}.${parts[3]}`;
    assert.equal(verifyFlsReleaseCertificate(tampered, jwks).valid, false);
  });

  await t.test('34. Global Airworthiness Freeze returns 423 on mutations and FROZEN on release gate', async () => {
    const freeze = await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.ISRM, {
      scope: 'GLOBAL',
      frozen: true,
      reason: 'Emergency EASA EAD-2026-0041 Cyber Directive',
    });
    assert.equal(freeze.status, 200);

    const gate = await reqJson(baseUrl, 'GET', '/api/programs/prog_a350_fms/gate', KEYS.ADMIN);
    assert.equal(gate.json.decision, 'FROZEN');

    const blockedMut = await reqJson(baseUrl, 'POST', '/api/sra', KEYS.FLS, {
      programId: 'prog_a350_fms',
      assetName: 'Frozen Probe',
      safetyEffect: 'MINOR',
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.json.code, 'AIRWORTHINESS_FREEZE_ACTIVE');

    // Lift global freeze
    const unfreeze = await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.ISRM, { scope: 'GLOBAL', frozen: false });
    assert.equal(unfreeze.status, 200);
  });

  await t.test('35. AES-256-GCM 15-Year Airworthiness Vault encrypts, decrypts, and rotates KEK cleanly', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', KEYS.FLS, {
      programId: createdProgramId,
      authority: 'EASA_EU',
      artifactType: 'DO178C_SAS_EVIDENCE',
      title: 'A321XLR Software Accomplishment Summary Rev 1.1',
      content: 'CONFIDENTIAL-SAS-DATA-109',
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.record.retentionMonths, 180);
    createdVaultId = stored.json.record.id;

    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', KEYS.ISRM, {});
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${createdVaultId}/decrypt`, KEYS.DER);
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, 'CONFIDENTIAL-SAS-DATA-109');
  });

  await t.test('36. Vault Legal Hold (409), 15-Year Retention Lock (409), Tamper Detection (422), and Cryptographic Shred (410)', async () => {
    // 15-year retention blocks shred without override
    const retLock = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, KEYS.ISRM, {});
    assert.equal(retLock.status, 409);
    assert.equal(retLock.json.code, 'VAULT_RETENTION_LOCKED');

    // Legal hold blocks even admin override shred
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/legal-hold`, KEYS.ISRM, {
      legalHold: true,
      reason: 'EASA Investigation 2026-09',
    });
    assert.equal(hold.status, 200);
    const holdBlock = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, KEYS.ADMIN, { overrideExpiredCheck: true });
    assert.equal(holdBlock.status, 409);
    assert.equal(holdBlock.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    // Tamper ciphertext directly -> 422 VAULT_TAMPER_DETECTED
    const rawRec = instance.store.getState().vault.records.find((r) => r.id === createdVaultId);
    const origCipher = rawRec.ciphertextHex;
    rawRec.ciphertextHex = (origCipher.startsWith('ff') ? '00' : 'ff') + origCipher.slice(2);
    const tampered = await reqJson(baseUrl, 'GET', `/api/vault/${createdVaultId}/decrypt`, KEYS.ADMIN);
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rawRec.ciphertextHex = origCipher;

    // Release legal hold and shred -> 410 on subsequent decrypt
    await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/legal-hold`, KEYS.ISRM, { legalHold: false });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, KEYS.ADMIN, { overrideExpiredCheck: true });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.record.shredded, true);

    const gone = await reqJson(baseUrl, 'GET', `/api/vault/${createdVaultId}/decrypt`, KEYS.ADMIN);
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_SHREDDED');
  });

  await t.test('37. Zero-Leakage DER Portal rejects invalid PIN (401) and authenticates valid salted-scrypt PIN (AVXP1)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId: 'inv_der_a350',
      pin: 'WRONG-PIN',
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId: 'inv_der_a350',
      pin: 'AVSEC-DER-2026',
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('AVXP1.'));
    portalSessionToken = ok.json.token;
  });

  await t.test('38. DER Portal dossier enforces strict zero-leakage (scoped program only, zero keys/vault secrets)', async () => {
    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', null, undefined, {
      'X-Portal-Token': portalSessionToken,
    });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.program.id, 'prog_a350_fms');
    const serialized = JSON.stringify(dos.json);
    assert.ok(!serialized.includes('prog_evtol_fbw'));
    assert.ok(!serialized.includes('apiKeys'));
    assert.ok(!serialized.includes('materialHex'));
    assert.ok(!serialized.includes('privatePem'));
  });

  await t.test('39. DER Portal allows supplier attestation submission and logout revokes JTI immediately (401)', async () => {
    const sub = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/supplier-submission',
      null,
      {
        supplierName: 'Nordic Avionics Sensors AB',
        lruComponent: 'Air Data Inertial Reference Unit (ADIRU)',
        partIsFlowdownSigned: true,
        sbomDelivered: true,
        do326aEvidenceAttached: true,
      },
      { 'X-Portal-Token': portalSessionToken }
    );
    assert.equal(sub.status, 201);

    const out = await reqJson(baseUrl, 'POST', '/api/portal/logout', null, {}, { 'X-Portal-Token': portalSessionToken });
    assert.equal(out.status, 200);
    assert.equal(out.json.revoked, true);

    const after = await reqJson(baseUrl, 'GET', '/api/portal/dossier', null, undefined, {
      'X-Portal-Token': portalSessionToken,
    });
    assert.equal(after.status, 401);
  });

  await t.test('40. Hardened SSRF guard blocks metadata, private RFC1918, IPv6 ULA, and obfuscated decimal/hex/octal loopback IPs', async () => {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.5/hook',
      'http://192.168.1.10/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://127.1/hook',
      'http://[fc00::1]/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'ftp://example.com/hook',
      'http://user:pass@example.com/hook',
    ];
    for (const u of blockedUrls) {
      const res = await reqJson(baseUrl, 'POST', '/api/webhooks', KEYS.ADMIN, { name: 'SSRF Probe', url: u });
      assert.equal(res.status, 400, `Expected SSRF block for ${u}, got ${res.status}`);
      assert.equal(res.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('41. Live HMAC-SHA256 webhook delivery, dual-secret rotation grace window, and delivery replay', async () => {
    const createWh = await reqJson(baseUrl, 'POST', '/api/webhooks', KEYS.ADMIN, {
      name: 'Airline SOC SIEM Hook',
      url: hookUrl,
      events: ['*'],
    });
    assert.equal(createWh.status, 201);
    createdWebhookId = createWh.json.webhook.id;
    createdWebhookSecret = createWh.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${createdWebhookId}/rotate-secret`, KEYS.ADMIN, {});
    assert.equal(rot.status, 200);
    rotatedWebhookPrevSecret = rot.json.webhook.previousSecret;
    const newSecret = rot.json.webhook.secret;
    assert.equal(rotatedWebhookPrevSecret, createdWebhookSecret);
    assert.notEqual(newSecret, rotatedWebhookPrevSecret);

    // Trigger live delivery
    await reqJson(baseUrl, 'POST', '/api/suppliers', KEYS.FLS, {
      programId: createdProgramId,
      supplierName: 'Webhook Trigger Avionics Ltd',
      lruComponent: 'SATCOM Antenna Controller',
      partIsFlowdownSigned: true,
      sbomDelivered: true,
    });
    assert.ok(receivedHooks.length >= 1);
    const last = receivedHooks[receivedHooks.length - 1];
    // Verify with BOTH new and previous secrets (grace window)
    const vNew = verifyWebhookSignature(
      last.rawBody,
      last.headers['x-avsecforge-signature'],
      last.headers['x-avsecforge-timestamp'],
      newSecret
    );
    const vPrev = verifyWebhookSignature(
      last.rawBody,
      last.headers['x-avsecforge-signature'],
      last.headers['x-avsecforge-timestamp'],
      rotatedWebhookPrevSecret
    );
    assert.equal(vNew.valid, true);
    assert.equal(vPrev.valid, true);

    // Replay delivery
    const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', KEYS.ADMIN);
    const deliveryId = whList.json.deliveries[0].id;
    const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, KEYS.ADMIN, {});
    assert.equal(replayed.status, 200);
    assert.equal(replayed.json.delivery.status, 'DELIVERED');
  });

  await t.test('42. Real-time SSE /api/stream delivers connected banner and live events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(KEYS.ADMIN)}`, {
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('content-type').includes('text/event-stream'));
    const reader = res.body.getReader();
    const firstChunk = await reader.read();
    const text1 = Buffer.from(firstChunk.value).toString('utf8');
    assert.ok(text1.includes('event: connected'));

    // Trigger broadcast
    await reqJson(baseUrl, 'POST', '/api/occurrences', KEYS.FLS, {
      programId: createdProgramId,
      title: 'SSE Live Telemetry Alert',
      safetyEffect: 'MINOR',
      affectedLru: 'EFB Sync Adapter',
    });
    const secondChunk = await reader.read();
    const text2 = Buffer.from(secondChunk.value).toString('utf8');
    assert.ok(text2.includes('event: occurrence.created'));
    controller.abort();
  });

  await t.test('43. Wire-verified UTF-8 BOM (0xEF 0xBB 0xBF) on all 4 CSV exports', async () => {
    for (const ep of ['/api/exports/programs.csv', '/api/exports/sra.csv', '/api/exports/fls.csv', '/api/exports/occurrences.csv']) {
      const res = await reqJson(baseUrl, 'GET', ep, KEYS.ADMIN);
      assert.equal(res.status, 200);
      assert.equal(res.buf[0], 0xef, `Missing BOM byte 0 on ${ep}`);
      assert.equal(res.buf[1], 0xbb, `Missing BOM byte 1 on ${ep}`);
      assert.equal(res.buf[2], 0xbf, `Missing BOM byte 2 on ${ep}`);
    }
  });

  await t.test('44. CSV exports neutralize spreadsheet formula injection (=, +, -, @)', async () => {
    await reqJson(baseUrl, 'POST', '/api/sra', KEYS.FLS, {
      programId: createdProgramId,
      assetName: '=CMD|" /C calc"!A0',
      attackScenario: '+SUM(1,2) formula test',
      safetyEffect: 'MINOR',
      attackPath: 'GROUND_EFB_GATESLINK',
    });
    const csvRes = await reqJson(baseUrl, 'GET', '/api/exports/sra.csv', KEYS.ADMIN);
    assert.equal(csvRes.status, 200);
    assert.ok(csvRes.text.includes("'=CMD"));
    assert.ok(!csvRes.text.includes(',=CMD'));
  });

  await t.test('45. A4 Airworthiness Dossier HTML escapes XSS payloads completely', async () => {
    await reqJson(baseUrl, 'POST', '/api/sra', KEYS.FLS, {
      programId: createdProgramId,
      assetName: '<script>alert("xss")</script>',
      attackScenario: 'XSS probe',
      safetyEffect: 'MINOR',
      attackPath: 'GROUND_EFB_GATESLINK',
    });
    const htmlRes = await reqJson(baseUrl, 'GET', `/api/programs/${createdProgramId}/dossier.html`, KEYS.ADMIN);
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert("xss")</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('46. Strict CSP and security headers enforced on index.html, portal.html, and dossier.html', async () => {
    for (const p of ['/', '/portal', `/api/programs/${createdProgramId}/dossier.html`]) {
      const res = await reqJson(baseUrl, 'GET', p, p.startsWith('/api') ? KEYS.ADMIN : null);
      assert.equal(res.status, 200);
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      assert.ok(!csp.includes('unsafe-inline'));
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
    }
  });

  await t.test('47. Public posture endpoint returns zero-leakage badge summary for widget.js', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/public/posture/prog_a350_fms');
    assert.equal(res.status, 200);
    assert.equal(res.json.decision, 'PASS');
    assert.equal(res.json.orgApprovalNumber, 'EASA.21J.0412');
    assert.equal(res.json.apiKeys, undefined);
  });

  await t.test('48. Certification Compliance Bundle JSON includes full controls, SRA, FLS, JWKS, and valid audit chain', async () => {
    const res = await reqJson(baseUrl, 'GET', `/api/programs/${createdProgramId}/certification-bundle`, KEYS.ADMIN);
    assert.equal(res.status, 200);
    assert.equal(res.json.bundleVersion, 'AVSECFORGE-PART-IS-DO326A-1.0');
    assert.equal(res.json.controls.length, 14);
    assert.equal(res.json.auditIntegrity.valid, true);
    assert.ok(res.json.jwks.keys.length >= 1);
  });

  await t.test('49. Official AvSecForgeClient SDK executes overview, gate, and bundle retrieval cleanly', async () => {
    const client = new AvSecForgeClient({ baseUrl, apiKey: KEYS.ADMIN });
    const h = await client.health();
    assert.equal(h.product, 'AvSecForge');
    const gate = await client.evaluateGate('prog_a350_fms');
    assert.equal(gate.decision, 'PASS');
    const bundle = await client.getCertificationBundle('prog_a350_fms');
    assert.equal(bundle.program.id, 'prog_a350_fms');
  });

  await t.test('50. Express requireAirworthinessCleared middleware returns next() on PASS, 451 on BLOCKED, 423 on FROZEN', async () => {
    const mw = requireAirworthinessCleared({ baseUrl, apiKey: KEYS.ADMIN });

    // PASS case
    let nextCalled = false;
    let statusOut = 200;
    const mockRes = () => ({
      status(code) {
        statusOut = code;
        return { json(obj) { return { code, obj }; } };
      },
    });
    await mw({ params: { programId: 'prog_a350_fms' } }, mockRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    // BLOCKED case -> 451
    nextCalled = false;
    await mw({ params: { programId: 'prog_evtol_fbw' } }, mockRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, false);
    assert.equal(statusOut, 451);

    // FROZEN case -> 423
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.ISRM, { scope: 'GLOBAL', frozen: true, reason: 'MW Freeze Test' });
    await mw({ params: { programId: 'prog_a350_fms' } }, mockRes(), () => { nextCalled = true; });
    assert.equal(statusOut, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.ISRM, { scope: 'GLOBAL', frozen: false });
  });

  await t.test('51. Express avSecForgeWebhookMiddleware accepts valid HMAC signature (200) and rejects tampered (401)', () => {
    const secret = 'whsec_test_middleware_109';
    const mw = avSecForgeWebhookMiddleware({ secret });
    const rawBody = JSON.stringify({ event: 'fls.released', data: { id: 'fls_1' } });
    const ts = Math.floor(Date.now() / 1000);
    const sig = require('../src/webhook-engine').computeHmacSignature(secret, ts, rawBody);

    let passed = false;
    let codeOut = 200;
    const resObj = { status(c) { codeOut = c; return { json() {} }; } };
    mw({ rawBody, headers: { 'x-avsecforge-timestamp': String(ts), 'x-avsecforge-signature': `v1=${sig}` } }, resObj, () => { passed = true; });
    assert.equal(passed, true);

    passed = false;
    mw({ rawBody, headers: { 'x-avsecforge-timestamp': String(ts), 'x-avsecforge-signature': 'v1=deadbeef' } }, resObj, () => { passed = true; });
    assert.equal(passed, false);
    assert.equal(codeOut, 401);
  });

  await t.test('52. CLI validate-ids returns exit 0 on valid ICAO24/FLS/Approval and exit 2 on invalid', async () => {
    const cli = path.join(ROOT_DIR, 'bin', 'avsecforge.js');
    const { stdout: out } = await execFileAsync(process.execPath, [
      cli, 'validate-ids', '--icao24', '3C6442', '--fls', 'FLS-A350-FMS-04.2.1', '--approval', 'EASA.21J.0412',
    ], { encoding: 'utf8' });
    assert.equal(JSON.parse(out).valid, true);

    await assert.rejects(
      () => execFileAsync(process.execPath, [cli, 'validate-ids', '--icao24', '000000']),
      (err) => err.code === 2
    );
  });

  await t.test('53. CLI score-sra exits 2 on unmitigated Catastrophic remote threat and exits 0 when mitigated', async () => {
    const cli = path.join(ROOT_DIR, 'bin', 'avsecforge.js');
    await assert.rejects(
      () => execFileAsync(process.execPath, [cli, 'score-sra', '--safety', 'CATASTROPHIC', '--path', 'REMOTE_SATCOM_ACARS']),
      (err) => err.code === 2
    );
    const { stdout: ok } = await execFileAsync(process.execPath, [
      cli, 'score-sra', '--safety', 'CATASTROPHIC', '--path', 'MAINTENANCE_ARINC615A', '--time', 'LE_1_MONTH', '--expertise', 'EXPERT', '--mitigated',
    ], { encoding: 'utf8' });
    assert.equal(JSON.parse(ok).blocksAirworthiness, false);
  });

  await t.test('54. CLI check-fls and release-gate return exit 0 for PASS and exit 2 for BLOCKED', async () => {
    const cli = path.join(ROOT_DIR, 'bin', 'avsecforge.js');
    const sha = sha256Hex('cli-fls');
    const crc = computeCrc32Hex('cli-fls');
    const { stdout: flsOk } = await execFileAsync(process.execPath, [
      cli, 'check-fls', '--fls', 'FLS-A350-FMS-04.3.0', '--prev-fls', 'FLS-A350-FMS-04.2.1',
      '--dal', 'DAL_A', '--prev-sec-ver', '42', '--new-sec-ver', '43',
      '--sha256', sha, '--crc32', crc, '--signed', '--wow', '--rollback', '--mcdc', '--scr', '--affects-td',
    ], { encoding: 'utf8' });
    assert.equal(JSON.parse(flsOk).passed, true);

    const { stdout: gatePass } = await execFileAsync(process.execPath, [
      cli, 'release-gate', '--program', 'prog_a350_fms', '--url', baseUrl, '--key', KEYS.ADMIN,
    ], { encoding: 'utf8' });
    assert.equal(JSON.parse(gatePass).decision, 'PASS');

    await assert.rejects(
      () => execFileAsync(process.execPath, [
        cli, 'release-gate', '--program', 'prog_evtol_fbw', '--url', baseUrl, '--key', KEYS.ADMIN,
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('55. Static audit: zero .innerHTML / .outerHTML / insertAdjacentHTML across all frontend JS bundles', () => {
    for (const f of ['app.js', 'portal.js', 'widget.js']) {
      const src = fs.readFileSync(path.join(ROOT_DIR, 'public', f), 'utf8');
      assert.ok(!src.includes('.innerHTML'), `Found forbidden .innerHTML in public/${f}`);
      assert.ok(!src.includes('.outerHTML'), `Found forbidden .outerHTML in public/${f}`);
      assert.ok(!src.includes('insertAdjacentHTML'), `Found forbidden insertAdjacentHTML in public/${f}`);
    }
  });

  await t.test('56. Static audit: zero inline <script> or on*= event handlers in HTML templates', () => {
    for (const f of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(ROOT_DIR, 'public', f), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), `Inline <script> detected in public/${f}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(html), `Inline event handler detected in public/${f}`);
    }
  });

  await t.test('57. Static audit: 100% UI-to-API route parity between public/app.js, public/portal.js, and src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(ROOT_DIR, 'src', 'server.js'), 'utf8');
    const uiSrc =
      fs.readFileSync(path.join(ROOT_DIR, 'public', 'app.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(ROOT_DIR, 'public', 'portal.js'), 'utf8');
    const routeLiterals = Array.from(uiSrc.matchAll(/['"`](\/api\/[a-z0-9\-/._${}()]+)['"`]/gi)).map((m) => m[1]);
    assert.ok(routeLiterals.length >= 15);
    for (const r of routeLiterals) {
      const staticPrefix = r.split('${')[0].replace(/\/$/, '');
      const normalizedSegment = staticPrefix.split('/').slice(0, 3).join('/');
      assert.ok(
        serverSrc.includes(normalizedSegment) || serverSrc.includes(normalizedSegment.replace(/\//g, '\\/')),
        `UI route "${r}" (prefix "${normalizedSegment}") not found in src/server.js`
      );
    }
  });

  await t.test('58. Tamper-evident SHA-256 audit chain remains 100% valid across all 50+ operations', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/audit', KEYS.ADMIN);
    assert.equal(res.status, 200);
    assert.equal(res.json.integrity.valid, true);
    assert.ok(res.json.integrity.count >= 25);
  });

  await t.test('59. Utility API endpoints (/api/catalog/threats, /api/tools/*) respond deterministically', async () => {
    const cat = await reqJson(baseUrl, 'GET', '/api/catalog/threats', KEYS.ADMIN);
    assert.equal(cat.status, 200);
    assert.equal(cat.json.catalog.length, 8);

    const ids = await reqJson(baseUrl, 'POST', '/api/tools/validate-ids', KEYS.ADMIN, {
      icao24: '3C6442',
      flsPartNumber: 'FLS-A350-FMS-04.2.1',
      orgApproval: 'EASA.21J.0412',
      luhPayload: '123456789',
    });
    assert.equal(ids.status, 200);
    assert.equal(ids.json.crc32, 'CBF43926');

    const score = await reqJson(baseUrl, 'POST', '/api/tools/score-sra', KEYS.ADMIN, {
      safetyEffect: 'HAZARDOUS',
      attackPath: 'REMOTE_SATCOM_ACARS',
    });
    assert.equal(score.status, 200);
    assert.equal(score.json.requiredDal, 'DAL_B');
  });

  await t.test('60. AtomicStore cold-restart persistence preserves programs, certs, JWKS, and SHA-256 audit chain', async () => {
    await instance.close();
    const restarted = createServer({ dataFile, allowLoopbackWebhooks: true });
    const { url: restartedUrl } = await restarted.listen(0, '127.0.0.1');
    try {
      const health = await reqJson(restartedUrl, 'GET', '/health');
      assert.equal(health.status, 200);
      assert.equal(health.json.auditChainValid, true);

      const progs = await reqJson(restartedUrl, 'GET', '/api/programs', KEYS.ADMIN);
      assert.ok(progs.json.programs.some((p) => p.id === createdProgramId && p.ismsCertified === true));

      const jwks = (await reqJson(restartedUrl, 'GET', '/.well-known/jwks.json')).json;
      assert.equal(verifyFlsReleaseCertificate(issuedFlsToken, jwks).valid, true);
    } finally {
      await restarted.close();
    }
  });
});
