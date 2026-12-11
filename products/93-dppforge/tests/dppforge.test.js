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
const { computeGtin14CheckDigit, validateEori, validateGtin14, validateCasNumber } = require('../src/espr-engine');
const {
  DPPForgeClient,
  verifyRepairabilityCertificate,
  verifyPassportCertificate,
  verifyUnsoldDisclosureCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireEsprMarketCleared,
  dppForgeWebhookMiddleware,
} = require('../sdk/index');

function gtin14(prefix13) {
  return `${prefix13}${computeGtin14CheckDigit(prefix13)}`;
}

async function startTestServer(dataFile, extraOpts = {}) {
  const srv = createServer({ dataFile, allowLocalhostWebhooks: true, ...extraOpts });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  return { server: srv, baseUrl: `http://127.0.0.1:${port}` };
}

async function apiFetch(baseUrl, method, route, { role = 'ADMIN', actorId = 'usr_admin', body, headers = {} } = {}) {
  const hdrs = {
    'X-Role': role,
    'X-Actor-Id': actorId,
    'X-Actor-Email': `${actorId}@dppforge.eu`,
    ...headers,
  };
  const opts = { method, headers: hdrs };
  if (body !== undefined) {
    hdrs['Content-Type'] = 'application/json';
    opts.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, opts);
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('json') ? await res.json() : await res.text();
  return { status: res.status, headers: res.headers, data };
}

test('DPPForge Commercial EU ESPR (2024/1781) 60-Subtest Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dppforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const { server, baseUrl } = await startTestServer(dataFile);

  let nlOperatorId = null;
  let furnitureProductId = null;
  let furnitureAssessmentId = null;
  let furniturePassportId = null;
  let preRotationCertToken = null;
  let derogationVaultDocId = null;
  let derogationEventId = null;
  let frDisclosureId = null;
  let lowScoreProductId = null;
  let lowScorePassportId = null;
  let activeWaiverId = null;
  let supplierInviteId = null;
  let repairerPortalToken = null;
  let webhookId = null;
  let webhookSecret = null;
  let webhookDeliveryId = null;

  // Local webhook receiver server for live HMAC & replay testing
  const receivedHooks = [];
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedHooks.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => hookServer.listen(0, '127.0.0.1', resolve));
  const hookPort = hookServer.address().port;
  const hookUrl = `http://127.0.0.1:${hookPort}/webhook`;

  t.after(async () => {
    await server.closeGracefully();
    await new Promise((resolve) => hookServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & initial seeded state overview', async () => {
    const h = await apiFetch(baseUrl, 'GET', '/health');
    assert.equal(h.status, 200);
    assert.equal(h.data.ok, true);
    assert.equal(h.data.passportsSealed, 2);

    const ov = await apiFetch(baseUrl, 'GET', '/api/overview?year=2026');
    assert.equal(ov.status, 200);
    assert.equal(ov.data.overview.operatorCount, 3);
    assert.equal(ov.data.overview.sealedPassportCount, 2);
  });

  await t.test('02. ESPR Working Plan 2025-2030 product groups catalog', async () => {
    const res = await apiFetch(baseUrl, 'GET', '/api/espr/groups');
    assert.equal(res.status, 200);
    assert.equal(res.data.groups.length, 6);
    const textiles = res.data.groups.find((g) => g.code === 'TEXTILES_APPAREL');
    assert.equal(textiles.annexVIIBanCovered, true);
    assert.equal(textiles.banEffectiveLarge, '2026-07-19');
  });

  await t.test('03. EU-27 EORI validator accepts EU & rejects non-EU/malformed', async () => {
    assert.equal(validateEori('FR88420193400018').valid, true);
    assert.equal(validateEori('US123456789').code, 'NON_EU_MEMBER_STATE');
    assert.equal(validateEori('BAD').code, 'INVALID_EORI_FORMAT');
    const apiRes = await apiFetch(baseUrl, 'POST', '/api/validate-eori', { body: { eori: 'NL823456789B01' } });
    assert.equal(apiRes.data.valid, true);
    assert.equal(apiRes.data.memberState, 'NL');
  });

  await t.test('04. GS1 GTIN-14 Mod-10 check-digit validation', async () => {
    const valid = gtin14('0871234500011');
    assert.equal(validateGtin14(valid).valid, true);
    const tampered = valid.slice(0, 13) + String((Number(valid[13]) + 1) % 10);
    assert.equal(validateGtin14(tampered).code, 'INVALID_GTIN14_CHECKSUM');
    const apiRes = await apiFetch(baseUrl, 'POST', '/api/validate-gtin', { body: { gtin14: tampered } });
    assert.equal(apiRes.data.valid, false);
  });

  await t.test('05. Official CAS RN Mod-10 check-digit validation', async () => {
    assert.equal(validateCasNumber('335-67-1').valid, true);
    assert.equal(validateCasNumber('7439-92-1').valid, true);
    assert.equal(validateCasNumber('335-67-2').code, 'INVALID_CAS_CHECKSUM');
    const apiRes = await apiFetch(baseUrl, 'POST', '/api/validate-cas', { body: { casNumber: '18540-29-9' } });
    assert.equal(apiRes.data.valid, true);
  });

  await t.test('06. Pure-JS Version-2 25x25 SVG QR endpoint returns deterministic SVG', async () => {
    const qr1 = await apiFetch(baseUrl, 'GET', '/api/public/passports/dpp_seed_fr_parka/qr.svg');
    const qr2 = await apiFetch(baseUrl, 'GET', '/api/public/passports/dpp_seed_fr_parka/qr.svg');
    assert.equal(qr1.status, 200);
    assert.match(qr1.headers.get('content-type'), /image\/svg\+xml/);
    assert.match(qr1.data, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
    assert.equal(qr1.data, qr2.data);
  });

  await t.test('07. Register new EU Economic Operator (NL) & reject duplicate EORI (409)', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/operators', {
      body: {
        legalName: 'Dutch Circular Living B.V.',
        eori: 'NL823456789001',
        companySize: 'LARGE',
        contactEmail: 'espr@dutchcircular.nl',
      },
    });
    assert.equal(r.status, 201);
    nlOperatorId = r.data.operator.id;

    const dup = await apiFetch(baseUrl, 'POST', '/api/operators', {
      body: { legalName: 'Dup', eori: 'NL823456789001', companySize: 'LARGE' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.data.code, 'DUPLICATE_OPERATOR_EORI');
  });

  await t.test('08. Register Regulated Product SKU (FURNITURE) & reject duplicate GTIN-14 (409)', async () => {
    const code = gtin14('0871234500901');
    const r = await apiFetch(baseUrl, 'POST', '/api/products', {
      body: {
        operatorId: nlOperatorId,
        sku: 'DCL-CHAIR-01',
        name: 'Modular Recycled Oak Office Chair',
        productGroup: 'FURNITURE',
        gtin14: code,
        sparePartsCatalog: [{ partCode: 'OAK-ARM-01', name: 'Armrest Pair', priceEurCents: 2500, deliveryDays: 5 }],
      },
    });
    assert.equal(r.status, 201);
    furnitureProductId = r.data.product.id;

    const dup = await apiFetch(baseUrl, 'POST', '/api/products', {
      body: { operatorId: nlOperatorId, sku: 'DUP', name: 'Dup', productGroup: 'FURNITURE', gtin14: code },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.data.code, 'DUPLICATE_PRODUCT_GTIN14');
  });

  await t.test('09. Exact BigInt French AGEC / EU Repairability price-ratio curve (10%->1000, 20%->500, 30%->0)', async () => {
    const r1 = await apiFetch(baseUrl, 'POST', '/api/calculate-repairability', {
      body: {
        productGroup: 'CONSUMER_ELECTRONICS',
        documentationHundredths: 800,
        disassemblyHundredths: 800,
        sparePartsAvailabilityHundredths: 800,
        productPriceEurCents: 100000,
        sparePartsBasketEurCents: 20000, // exactly 20.00% -> 500
        durabilityReliabilityHundredths: 800,
        sparePartsCommitmentYears: 7,
      },
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.data.calculation.sparePartsPriceRatioBps, '2000');
    assert.equal(r1.data.calculation.criteriaHundredths.sparePartsPriceRatio, '500');
    assert.equal(r1.data.calculation.indexHundredths, '740');
    assert.equal(r1.data.calculation.grade, 'B');
  });

  await t.test('10. Repairability floor & spare-parts commitment violation detection', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/calculate-repairability', {
      body: {
        productGroup: 'CONSUMER_ELECTRONICS',
        documentationHundredths: 300,
        disassemblyHundredths: 300,
        sparePartsAvailabilityHundredths: 400,
        sparePartsPriceRatioHundredths: 300,
        durabilityReliabilityHundredths: 400,
        sparePartsCommitmentYears: 2, // below 7 yrs
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.calculation.compliant, false);
    const codes = r.data.calculation.violations.map((v) => v.code);
    assert.ok(codes.includes('REPAIRABILITY_BELOW_ESPR_FLOOR'));
    assert.ok(codes.includes('SPARE_PARTS_COMMITMENT_TOO_SHORT'));
  });

  await t.test('11. Exact BigInt SoC microgram-to-ppb math & REACH 0.1% SVHC disclosure trigger', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/calculate-circularity', {
      body: {
        productGroup: 'FURNITURE',
        materials: [{ name: 'Recycled Oak', massGrams: 1000, recycledGrams: 400, recyclableGrams: 900 }],
        substances: [
          { casNumber: '7439-92-1', name: 'Lead (exempt alloy)', massMicrograms: 1200000 }, // 1200 ppm = 1,200,000 ppb >= 1,000,000 ppb
        ],
        cradleToGateGramsCo2e: 22500,
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.calculation.recycledContentBps, 4000);
    assert.equal(r.data.calculation.svhcDisclosureCount, 1);
    assert.equal(r.data.calculation.substances[0].concentrationPpm, '1200');
  });

  await t.test('12. Non-waivable banned substance (PFOA > 25 ppb) blocks assessment verification (422)', async () => {
    const asm = await apiFetch(baseUrl, 'POST', '/api/assessments', {
      actorId: 'usr_eng_1',
      role: 'ECODESIGN_ENGINEER',
      body: {
        productId: furnitureProductId,
        documentationHundredths: 800,
        disassemblyHundredths: 800,
        sparePartsAvailabilityHundredths: 800,
        sparePartsPriceRatioHundredths: 800,
        durabilityReliabilityHundredths: 800,
        sparePartsCommitmentYears: 6,
        materials: [{ name: 'Fabric', massGrams: 1000, recycledGrams: 300, recyclableGrams: 800 }],
        substances: [{ casNumber: '335-67-1', name: 'PFOA', massMicrograms: 50 }], // 50 ppb > 25 ppb limit!
      },
    });
    assert.equal(asm.status, 201);
    assert.equal(asm.data.assessment.hasNonWaivableViolation, true);

    const ver = await apiFetch(baseUrl, 'POST', `/api/assessments/${asm.data.assessment.id}/verify`, {
      actorId: 'usr_dir_1',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    assert.equal(ver.status, 422);
    assert.equal(ver.data.code, 'NON_WAIVABLE_VIOLATION_PRESENT');
  });

  await t.test('13. Recycled mass exceeding total material mass rejected with 422', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/calculate-circularity', {
      body: {
        productGroup: 'FURNITURE',
        materials: [{ name: 'Impossible Wood', massGrams: 500, recycledGrams: 600, recyclableGrams: 500 }],
      },
    });
    assert.equal(r.status, 422);
    assert.equal(r.data.code, 'RECYCLED_EXCEEDS_TOTAL_MASS');
  });

  await t.test('14. Submit compliant Assessment & enforce Dual-Control SoD (409 SELF_VERIFICATION_FORBIDDEN)', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/assessments', {
      actorId: 'usr_eng_alpha',
      role: 'ECODESIGN_ENGINEER',
      body: {
        productId: furnitureProductId,
        documentationHundredths: 860,
        disassemblyHundredths: 880,
        sparePartsAvailabilityHundredths: 840,
        sparePartsPriceRatioHundredths: 820,
        durabilityReliabilityHundredths: 900,
        sparePartsCommitmentYears: 7,
        materials: [{ name: 'Recycled Oak & Steel', massGrams: 6400, recycledGrams: 2800, recyclableGrams: 6000 }],
        cradleToGateGramsCo2e: 31200,
      },
    });
    assert.equal(r.status, 201);
    furnitureAssessmentId = r.data.assessment.id;

    const selfVer = await apiFetch(baseUrl, 'POST', `/api/assessments/${furnitureAssessmentId}/verify`, {
      actorId: 'usr_eng_alpha',
      role: 'ECODESIGN_ENGINEER',
      body: {},
    });
    assert.equal(selfVer.status, 409);
    assert.equal(selfVer.data.code, 'SELF_VERIFICATION_FORBIDDEN');
  });

  await t.test('15. Independent verifier seals assessment with offline-verifiable DPPR1 Ed25519 cert', async () => {
    const ver = await apiFetch(baseUrl, 'POST', `/api/assessments/${furnitureAssessmentId}/verify`, {
      actorId: 'usr_dir_beta',
      role: 'ESPR_DIRECTOR',
      body: { notes: 'Verified modular chair assessment' },
    });
    assert.equal(ver.status, 200);
    assert.equal(ver.data.assessment.status, 'VERIFIED');
    const jwks = (await apiFetch(baseUrl, 'GET', '/.well-known/jwks.json')).data;
    const check = verifyRepairabilityCertificate(ver.data.assessment.certificate.token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.grade, 'A');
    preRotationCertToken = ver.data.assessment.certificate.token;
  });

  await t.test('16. Draft DPP enforces granularity identifiers & mints GS1 Digital Link + EU Registry URI', async () => {
    const badItem = await apiFetch(baseUrl, 'POST', '/api/passports', {
      actorId: 'usr_eng_alpha',
      role: 'ECODESIGN_ENGINEER',
      body: { productId: furnitureProductId, assessmentId: furnitureAssessmentId, granularity: 'ITEM' },
    });
    assert.equal(badItem.status, 400);
    assert.equal(badItem.data.code, 'MISSING_SERIAL_FOR_ITEM_DPP');

    const ok = await apiFetch(baseUrl, 'POST', '/api/passports', {
      actorId: 'usr_eng_alpha',
      role: 'ECODESIGN_ENGINEER',
      body: {
        productId: furnitureProductId,
        assessmentId: furnitureAssessmentId,
        granularity: 'MODEL',
        warrantyMonths: 60,
      },
    });
    assert.equal(ok.status, 201);
    furniturePassportId = ok.data.passport.id;
    assert.match(ok.data.passport.euRegistryUri, /^ESPR-REG-2026-NL-/);
    assert.match(ok.data.passport.digitalLinkUri, /\/01\/\d{14}$/);
  });

  await t.test('17. Draft Passport PATCH allowed while DRAFT; self-sealing blocked (409)', async () => {
    const p = await apiFetch(baseUrl, 'PATCH', `/api/passports/${furniturePassportId}`, {
      actorId: 'usr_eng_alpha',
      role: 'ECODESIGN_ENGINEER',
      body: { warrantyMonths: 72 },
    });
    assert.equal(p.status, 200);
    assert.equal(p.data.passport.warrantyMonths, 72);

    const selfSeal = await apiFetch(baseUrl, 'POST', `/api/passports/${furniturePassportId}/seal`, {
      actorId: 'usr_eng_alpha',
      role: 'ECODESIGN_ENGINEER',
      body: {},
    });
    assert.equal(selfSeal.status, 409);
    assert.equal(selfSeal.data.code, 'SELF_SEALING_FORBIDDEN');
  });

  await t.test('18. Independent sealer issues DPPP1 cert & locks passport immutability (423)', async () => {
    const s = await apiFetch(baseUrl, 'POST', `/api/passports/${furniturePassportId}/seal`, {
      actorId: 'usr_dir_beta',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    assert.equal(s.status, 200);
    assert.equal(s.data.passport.status, 'SEALED');
    const jwks = (await apiFetch(baseUrl, 'GET', '/.well-known/jwks.json')).data;
    assert.equal(verifyPassportCertificate(s.data.passport.certificate.token, jwks).valid, true);

    const lockedPatch = await apiFetch(baseUrl, 'PATCH', `/api/passports/${furniturePassportId}`, {
      actorId: 'usr_dir_beta',
      role: 'ESPR_DIRECTOR',
      body: { warrantyMonths: 12 },
    });
    assert.equal(lockedPatch.status, 423);
    assert.equal(lockedPatch.data.code, 'PASSPORT_SEALED_IMMUTABLE');
  });

  await t.test('19. ESPR Art. 9/10 PUBLIC JSON-LD hides disassembly guide, spare parts & EORI', async () => {
    const pub = await apiFetch(baseUrl, 'GET', '/api/public/passports/dpp_seed_de_phone');
    assert.equal(pub.status, 200);
    assert.equal(pub.data.accessTier, 'PUBLIC');
    assert.equal(pub.data.technicalRepairData, undefined);
    assert.equal(pub.data.regulatoryAuthorityData, undefined);
    assert.equal(pub.data.ecodesignPerformance.repairabilityGrade, 'A');
  });

  await t.test('20. REPAIRER_RECYCLER JSON-LD exposes disassembly & spare parts but hides EORI/vault', async () => {
    const rep = await apiFetch(baseUrl, 'GET', '/api/passports/dpp_seed_de_phone/jsonld?tier=REPAIRER_RECYCLER');
    assert.equal(rep.status, 200);
    assert.ok(rep.data.technicalRepairData.disassemblyGuide.includes('Phillips'));
    assert.ok(rep.data.technicalRepairData.sparePartsCatalog.length >= 2);
    assert.equal(rep.data.regulatoryAuthorityData, undefined);
  });

  await t.test('21. AUTHORITY_CUSTOMS JSON-LD exposes EU Registry URI, EORI, vault ID & Ed25519 certs', async () => {
    const auth = await apiFetch(baseUrl, 'GET', '/api/passports/dpp_seed_de_phone/jsonld?tier=AUTHORITY_CUSTOMS');
    assert.equal(auth.status, 200);
    assert.equal(auth.data.regulatoryAuthorityData.economicOperator.eori, 'DE77519028412009');
    assert.equal(auth.data.regulatoryAuthorityData.evidenceVaultDocId, 'vdoc_seed_de_rep');
    assert.ok(auth.data.regulatoryAuthorityData.passportCertificate.token.startsWith('DPPP1.'));
  });

  await t.test('22. Lifecycle repair event appends onto sealed passport & updates repair count', async () => {
    const r = await apiFetch(baseUrl, 'POST', `/api/passports/${furniturePassportId}/repairs`, {
      body: { eventType: 'REPAIR', repairerName: 'Amsterdam Circular Workshop', partsReplaced: ['OAK-ARM-01'], summary: 'Replaced armrest' },
    });
    assert.equal(r.status, 201);
    const pub = await apiFetch(baseUrl, 'GET', `/api/public/passports/${furniturePassportId}`);
    assert.equal(pub.data.lifecycleRepairCount, 1);
  });

  await t.test('23. Chapter VI Unsold-Goods Ban evaluator: LARGE Textiles destruction post-Jul-2026 prohibited', async () => {
    const ev = await apiFetch(baseUrl, 'POST', '/api/unsold/evaluate', {
      body: {
        companySize: 'LARGE',
        productGroup: 'TEXTILES_APPAREL',
        eventDate: '2026-08-01',
        units: 200,
        unitMassGrams: 500,
        unitFairValueEurCents: 4500,
        treatmentOutcome: 'DESTROYED',
        derogationReason: 'OVERSTOCK',
      },
    });
    assert.equal(ev.status, 200);
    assert.equal(ev.data.evaluation.prohibitedDestruction, true);
    assert.equal(ev.data.evaluation.violations[0].code, 'ANNEX_VII_DESTRUCTION_BAN_VIOLATION');
  });

  await t.test('24. Chapter VI MEDIUM enterprise Annex VII ban deferred to 2030-07-19', async () => {
    const ev2026 = await apiFetch(baseUrl, 'POST', '/api/unsold/evaluate', {
      body: {
        companySize: 'MEDIUM',
        productGroup: 'FOOTWEAR',
        eventDate: '2026-08-01',
        units: 20,
        unitMassGrams: 900,
        unitFairValueEurCents: 6000,
        treatmentOutcome: 'DESTROYED',
      },
    });
    assert.equal(ev2026.data.evaluation.annexVIIBanApplicable, false);
    assert.equal(ev2026.data.evaluation.prohibitedDestruction, false);

    const ev2030 = await apiFetch(baseUrl, 'POST', '/api/unsold/evaluate', {
      body: {
        companySize: 'MEDIUM',
        productGroup: 'FOOTWEAR',
        eventDate: '2030-08-01',
        units: 20,
        unitMassGrams: 900,
        unitFairValueEurCents: 6000,
        treatmentOutcome: 'DESTROYED',
        derogationReason: 'SEASONAL_OBSOLESCENCE',
      },
    });
    assert.equal(ev2030.data.evaluation.annexVIIBanApplicable, true);
    assert.equal(ev2030.data.evaluation.prohibitedDestruction, true);
  });

  await t.test('25. POST /api/unsold hard-blocks prohibited Annex VII destruction with 422', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/unsold', {
      body: {
        operatorId: 'op_atelier_fr',
        productGroup: 'TEXTILES_APPAREL',
        eventDate: '2026-09-01',
        units: 30,
        unitMassGrams: 800,
        unitFairValueEurCents: 9000,
        treatmentOutcome: 'DESTROYED',
        derogationReason: 'BRAND_PROTECTION',
      },
    });
    assert.equal(r.status, 422);
    assert.equal(r.data.code, 'ANNEX_VII_DESTRUCTION_BAN_VIOLATION');
  });

  await t.test('26. Art. 25(5) derogation without vault evidence doc rejected with 422', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/unsold', {
      body: {
        operatorId: 'op_atelier_fr',
        productGroup: 'TEXTILES_APPAREL',
        eventDate: '2026-09-10',
        units: 10,
        unitMassGrams: 840,
        unitFairValueEurCents: 9500,
        treatmentOutcome: 'DESTROYED',
        derogationReason: 'HEALTH_HYGIENE_SAFETY',
      },
    });
    assert.equal(r.status, 422);
    assert.equal(r.data.code, 'DEROGATION_EVIDENCE_REQUIRED');
  });

  await t.test('27. Art. 25(5) derogation WITH vault doc enforces Dual-Control SoD approval', async () => {
    const doc = await apiFetch(baseUrl, 'POST', '/api/vault', {
      actorId: 'usr_anl_1',
      role: 'CIRCULARITY_ANALYST',
      body: {
        operatorId: 'op_atelier_fr',
        docType: 'MOLD_CONTAMINATION_INSPECTION',
        title: 'Warehouse Flood Contamination Safety Notice',
        content: 'Batch #98 flooded with sewage; certified non-recoverable health hazard.',
      },
    });
    assert.equal(doc.status, 201);
    derogationVaultDocId = doc.data.document.id;

    const ev = await apiFetch(baseUrl, 'POST', '/api/unsold', {
      actorId: 'usr_anl_1',
      role: 'CIRCULARITY_ANALYST',
      body: {
        operatorId: 'op_atelier_fr',
        productGroup: 'TEXTILES_APPAREL',
        eventDate: '2026-09-12',
        units: 10,
        unitMassGrams: 840,
        unitFairValueEurCents: 9500,
        treatmentOutcome: 'DESTROYED',
        derogationReason: 'HEALTH_HYGIENE_SAFETY',
        evidenceVaultDocId: derogationVaultDocId,
      },
    });
    assert.equal(ev.status, 201);
    assert.equal(ev.data.event.complianceStatus, 'DEROGATION_PENDING_APPROVAL');
    derogationEventId = ev.data.event.id;

    const selfApp = await apiFetch(baseUrl, 'POST', `/api/unsold/${derogationEventId}/approve`, {
      actorId: 'usr_anl_1',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.data.code, 'SELF_APPROVAL_FORBIDDEN');

    const okApp = await apiFetch(baseUrl, 'POST', `/api/unsold/${derogationEventId}/approve`, {
      actorId: 'usr_dir_2',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    assert.equal(okApp.status, 200);
    assert.equal(okApp.data.event.complianceStatus, 'DEROGATION_APPROVED');
  });

  await t.test('28. Art. 24 Annual Disclosure compiles exact BigInt diversion bps & balanced GL JEs', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/disclosures', {
      actorId: 'usr_anl_1',
      role: 'CIRCULARITY_ANALYST',
      body: { operatorId: 'op_atelier_fr', reportingYear: 2026 },
    });
    assert.equal(r.status, 201);
    frDisclosureId = r.data.disclosure.id;
    const s = r.data.disclosure.summary;
    assert.equal(s.totalUnits, '130'); // 120 donated + 10 derogated destroyed
    assert.equal(s.balanced, true);
    assert.equal(s.totalDebitsCents, s.totalCreditsCents);
    assert.equal(s.circularDiversionRateBps, 9231); // 120/130 = 92.3077% -> 9231 bps
  });

  await t.test('29. Art. 24 Disclosure Dual-Control DPUD1 certification locks reporting year (423)', async () => {
    const selfCert = await apiFetch(baseUrl, 'POST', `/api/disclosures/${frDisclosureId}/certify`, {
      actorId: 'usr_anl_1',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    assert.equal(selfCert.status, 409);

    const cert = await apiFetch(baseUrl, 'POST', `/api/disclosures/${frDisclosureId}/certify`, {
      actorId: 'usr_dir_2',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.data.disclosure.status, 'CERTIFIED_LOCKED');
    const jwks = (await apiFetch(baseUrl, 'GET', '/.well-known/jwks.json')).data;
    assert.equal(verifyUnsoldDisclosureCertificate(cert.data.disclosure.certificate.token, jwks).valid, true);

    const lockedEvent = await apiFetch(baseUrl, 'POST', '/api/unsold', {
      body: {
        operatorId: 'op_atelier_fr',
        productGroup: 'TEXTILES_APPAREL',
        eventDate: '2026-10-01',
        units: 5,
        unitMassGrams: 500,
        unitFairValueEurCents: 5000,
        treatmentOutcome: 'RECYCLED',
      },
    });
    assert.equal(lockedEvent.status, 423);
    assert.equal(lockedEvent.data.code, 'REPORTING_PERIOD_LOCKED');
  });

  await t.test('30. EU Market Placement Gate returns PASS for sealed DPP & BLOCKED for missing DPP', async () => {
    const pass = await apiFetch(baseUrl, 'GET', `/api/market-gate?passportId=${furniturePassportId}&year=2026`);
    assert.equal(pass.status, 200);
    assert.equal(pass.data.gate.decision, 'PASS');

    const miss = await apiFetch(baseUrl, 'GET', '/api/market-gate?productId=prod_it_boot&year=2026');
    assert.equal(miss.data.gate.decision, 'BLOCKED');
    assert.ok(miss.data.gate.blockers.some((b) => b.code === 'PASSPORT_MISSING'));
  });

  await t.test('31. Non-waivable statutory violations strictly rejected by waiver API (403)', async () => {
    const w1 = await apiFetch(baseUrl, 'POST', '/api/waivers', {
      body: { operatorId: 'op_atelier_fr', violationCode: 'ANNEX_VII_DESTRUCTION_BAN_VIOLATION', justification: 'Want to burn stock' },
    });
    assert.equal(w1.status, 403);
    assert.equal(w1.data.code, 'NON_WAIVABLE_STATUTORY_VIOLATION');

    const w2 = await apiFetch(baseUrl, 'POST', '/api/waivers', {
      body: { productId: furnitureProductId, violationCode: 'BANNED_SUBSTANCE_EXCEEDED', justification: 'PFAS' },
    });
    assert.equal(w2.status, 403);
    assert.equal(w2.data.code, 'NON_WAIVABLE_STATUTORY_VIOLATION');
  });

  await t.test('32. Dual-Control DPWA1 waiver clears waivable repairability gap & revocation re-blocks gate', async () => {
    const prod = await apiFetch(baseUrl, 'POST', '/api/products', {
      body: {
        operatorId: nlOperatorId,
        sku: 'DCL-LAMP-02',
        name: 'Transitional Desk Lamp',
        productGroup: 'FURNITURE',
        gtin14: gtin14('0871234500902'),
      },
    });
    lowScoreProductId = prod.data.product.id;

    const asm = await apiFetch(baseUrl, 'POST', '/api/assessments', {
      actorId: 'usr_eng_w1',
      role: 'ECODESIGN_ENGINEER',
      body: {
        productId: lowScoreProductId,
        documentationHundredths: 450,
        disassemblyHundredths: 450,
        sparePartsAvailabilityHundredths: 500,
        sparePartsPriceRatioHundredths: 500,
        durabilityReliabilityHundredths: 500, // avg 4.80 < 5.50 floor
        sparePartsCommitmentYears: 5,
        materials: [{ name: 'Steel', massGrams: 1000, recycledGrams: 300, recyclableGrams: 900 }],
      },
    });
    await apiFetch(baseUrl, 'POST', `/api/assessments/${asm.data.assessment.id}/verify`, {
      actorId: 'usr_dir_w2',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    const dpp = await apiFetch(baseUrl, 'POST', '/api/passports', {
      actorId: 'usr_eng_w1',
      role: 'ECODESIGN_ENGINEER',
      body: { productId: lowScoreProductId, assessmentId: asm.data.assessment.id, granularity: 'MODEL' },
    });
    lowScorePassportId = dpp.data.passport.id;
    await apiFetch(baseUrl, 'POST', `/api/passports/${lowScorePassportId}/seal`, {
      actorId: 'usr_dir_w2',
      role: 'ESPR_DIRECTOR',
      body: {},
    });

    const blockedBefore = await apiFetch(baseUrl, 'GET', `/api/market-gate?passportId=${lowScorePassportId}`);
    assert.equal(blockedBefore.data.gate.decision, 'BLOCKED');

    const wReq = await apiFetch(baseUrl, 'POST', '/api/waivers', {
      actorId: 'usr_eng_w1',
      role: 'ECODESIGN_ENGINEER',
      body: { productId: lowScoreProductId, violationCode: 'REPAIRABILITY_BELOW_ESPR_FLOOR', justification: 'Gen-2 redesign Q4' },
    });
    activeWaiverId = wReq.data.waiver.id;

    const selfApp = await apiFetch(baseUrl, 'POST', `/api/waivers/${activeWaiverId}/approve`, {
      actorId: 'usr_eng_w1',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    assert.equal(selfApp.status, 409);

    const app = await apiFetch(baseUrl, 'POST', `/api/waivers/${activeWaiverId}/approve`, {
      actorId: 'usr_dir_w2',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    assert.equal(app.status, 200);
    const jwks = (await apiFetch(baseUrl, 'GET', '/.well-known/jwks.json')).data;
    assert.equal(verifyWaiverCertificate(app.data.waiver.certificate.token, jwks).valid, true);

    const cleared = await apiFetch(baseUrl, 'GET', `/api/market-gate?passportId=${lowScorePassportId}`);
    assert.equal(cleared.data.gate.decision, 'PASS');

    await apiFetch(baseUrl, 'POST', `/api/waivers/${activeWaiverId}/revoke`, {
      actorId: 'usr_dir_w2',
      role: 'ESPR_DIRECTOR',
      body: {},
    });
    const blockedAfter = await apiFetch(baseUrl, 'GET', `/api/market-gate?passportId=${lowScorePassportId}`);
    assert.equal(blockedAfter.data.gate.decision, 'BLOCKED');
  });

  await t.test('33. Global Regulatory Freeze blocks mutations (423) & Market Gate, then releases cleanly', async () => {
    await apiFetch(baseUrl, 'POST', '/api/governance/freeze', {
      body: { active: true, reason: 'DGCCRF / EU Market Surveillance Sweep' },
    });
    const mut = await apiFetch(baseUrl, 'POST', '/api/operators', {
      body: { legalName: 'Blocked', eori: 'BE0991122334', companySize: 'LARGE' },
    });
    assert.equal(mut.status, 423);
    assert.equal(mut.data.code, 'GLOBAL_REGULATORY_FREEZE_ACTIVE');

    const gate = await apiFetch(baseUrl, 'GET', `/api/market-gate?passportId=${furniturePassportId}`);
    assert.equal(gate.data.gate.decision, 'BLOCKED');

    await apiFetch(baseUrl, 'POST', '/api/governance/freeze', { body: { active: false } });
    const gateClear = await apiFetch(baseUrl, 'GET', `/api/market-gate?passportId=${furniturePassportId}`);
    assert.equal(gateClear.data.gate.decision, 'PASS');
  });

  await t.test('34. 24-Hour Cooldown ESPR Posture Radar Sweep issues DPPS1 & enforces 429', async () => {
    const s1 = await apiFetch(baseUrl, 'POST', '/api/radar/run', { body: { reportingYear: 2026 } });
    assert.equal(s1.status, 200);
    const jwks = (await apiFetch(baseUrl, 'GET', '/.well-known/jwks.json')).data;
    assert.equal(verifyRadarCertificate(s1.data.sweep.certificate.token, jwks).valid, true);

    const s2 = await apiFetch(baseUrl, 'POST', '/api/radar/run', {
      role: 'ECODESIGN_ENGINEER',
      body: { reportingYear: 2026 },
    });
    assert.equal(s2.status, 429);
    assert.equal(s2.data.code, 'RADAR_COOLDOWN_ACTIVE');

    const forced = await apiFetch(baseUrl, 'POST', '/api/radar/run', {
      role: 'ESPR_DIRECTOR',
      body: { reportingYear: 2026, force: true },
    });
    assert.equal(forced.status, 200);
  });

  await t.test('35. 7-Year AES-256-GCM AAD Vault store & decrypt round-trip', async () => {
    const dec = await apiFetch(baseUrl, 'GET', `/api/vault/${derogationVaultDocId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.match(dec.data.content, /flooded with sewage/);
  });

  await t.test('36. Vault KEK rotation re-wraps DEKs & preserves decryption', async () => {
    const rot = await apiFetch(baseUrl, 'POST', '/api/vault/rotate-kek', { body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.data.rewrappedOperatorDeks >= 1);

    const dec = await apiFetch(baseUrl, 'GET', `/api/vault/${derogationVaultDocId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.match(dec.data.content, /flooded with sewage/);
  });

  await t.test('37. Vault AAD ciphertext tamper detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const stored = await apiFetch(baseUrl, 'POST', '/api/vault', {
      body: { operatorId: nlOperatorId, title: 'Tamper Target', content: 'Original confidential BoM' },
    });
    const doc = server.dppStore.getState().vault.documents.find((d) => d.id === stored.data.document.id);
    const origCt = doc.ctHex;
    doc.ctHex = (origCt[0] === 'a' ? 'b' : 'a') + origCt.slice(1);

    const dec = await apiFetch(baseUrl, 'GET', `/api/vault/${stored.data.document.id}/decrypt`);
    assert.equal(dec.status, 422);
    assert.equal(dec.data.code, 'VAULT_TAMPER_DETECTED');
    doc.ctHex = origCt;
  });

  await t.test('38. Vault Legal Hold blocks shredding (409); releasing hold enables shredding (410)', async () => {
    const stored = await apiFetch(baseUrl, 'POST', '/api/vault', {
      body: { operatorId: nlOperatorId, title: 'Hold Test Doc', content: 'Temporary draft report', legalHold: true },
    });
    const id = stored.data.document.id;
    const blocked = await apiFetch(baseUrl, 'POST', `/api/vault/${id}/shred`, { body: {} });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.data.code, 'LEGAL_HOLD_ACTIVE');

    await apiFetch(baseUrl, 'POST', `/api/vault/${id}/hold`, { body: { enabled: false } });
    const shredded = await apiFetch(baseUrl, 'POST', `/api/vault/${id}/shred`, { body: {} });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.data.document.shredded, true);

    const gone = await apiFetch(baseUrl, 'GET', `/api/vault/${id}/decrypt`);
    assert.equal(gone.status, 410);
    assert.equal(gone.data.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('39. Zero-Leakage Salted-Scrypt External Portal (REPAIRER) login, workspace & repair logging', async () => {
    const bad = await apiFetch(baseUrl, 'POST', '/api/portal/login', {
      body: { email: 'bench@berlin-repair.de', pin: 'WRONGPIN' },
    });
    assert.equal(bad.status, 401);

    const ok = await apiFetch(baseUrl, 'POST', '/api/portal/login', {
      body: { email: 'bench@berlin-repair.de', pin: 'REPAIR2026' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.data.token.startsWith('DPXP1.'));
    repairerPortalToken = ok.data.token;

    const ws = await apiFetch(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { Authorization: `Bearer ${repairerPortalToken}` },
    });
    assert.equal(ws.status, 200);
    assert.equal(ws.data.operator.id, 'op_nordwerk_de');
    assert.ok(ws.data.passports[0].technicalRepairData.disassemblyGuide);

    const rep = await apiFetch(baseUrl, 'POST', '/api/portal/repairs', {
      headers: { Authorization: `Bearer ${repairerPortalToken}` },
      body: { passportId: 'dpp_seed_de_phone', eventType: 'REPAIR', partsReplaced: ['NW-USBC-MOD'], summary: 'USB-C board swapped' },
    });
    assert.equal(rep.status, 201);
  });

  await t.test('40. External Portal Cross-Operator Isolation blocks repair on another operator passport (403)', async () => {
    const cross = await apiFetch(baseUrl, 'POST', '/api/portal/repairs', {
      headers: { Authorization: `Bearer ${repairerPortalToken}` },
      body: { passportId: 'dpp_seed_fr_parka', eventType: 'REPAIR', summary: 'Unauthorized cross-operator write' },
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.data.code, 'PORTAL_OPERATOR_ISOLATION_FORBIDDEN');
  });

  await t.test('41. External Portal SUPPLIER invite uploads scoped BOM declaration & blocks cross-operator upload', async () => {
    const inv = await apiFetch(baseUrl, 'POST', '/api/portal/invites', {
      body: {
        operatorId: nlOperatorId,
        stakeholderType: 'SUPPLIER',
        partnerName: 'Rotterdam Recycled Timber Mill',
        email: 'compliance@rotterdam-timber.nl',
        pin: 'TIMBER2026',
      },
    });
    assert.equal(inv.status, 201);
    supplierInviteId = inv.data.invite.id;

    const sess = await apiFetch(baseUrl, 'POST', '/api/portal/login', {
      body: { email: 'compliance@rotterdam-timber.nl', pin: 'TIMBER2026' },
    });
    const tok = sess.data.token;

    const up = await apiFetch(baseUrl, 'POST', '/api/portal/vault', {
      headers: { Authorization: `Bearer ${tok}` },
      body: { title: 'FSC Recycled Timber Batch Cert', content: '100% Post-Consumer Oak Batch NL-991' },
    });
    assert.equal(up.status, 201);

    const badUp = await apiFetch(baseUrl, 'POST', '/api/portal/vault', {
      headers: { Authorization: `Bearer ${tok}` },
      body: { operatorId: 'op_atelier_fr', title: 'Hijack', content: 'No' },
    });
    assert.equal(badUp.status, 403);
  });

  await t.test('42. External Portal MARKET_SURVEILLANCE receives AUTHORITY_CUSTOMS view & Art. 24 disclosures', async () => {
    await apiFetch(baseUrl, 'POST', '/api/portal/invites', {
      body: {
        operatorId: 'op_atelier_fr',
        stakeholderType: 'MARKET_SURVEILLANCE',
        partnerName: 'DGCCRF France Inspector',
        email: 'inspector@dgccrf.gouv.fr',
        pin: 'INSPECT99',
      },
    });
    const sess = await apiFetch(baseUrl, 'POST', '/api/portal/login', {
      body: { email: 'inspector@dgccrf.gouv.fr', pin: 'INSPECT99' },
    });
    const ws = await apiFetch(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { Authorization: `Bearer ${sess.data.token}` },
    });
    assert.equal(ws.status, 200);
    assert.ok(ws.data.passports[0].regulatoryAuthorityData.euRegistryUri);
    assert.ok(ws.data.disclosures.length >= 1);

    const msg = await apiFetch(baseUrl, 'POST', '/api/portal/messages', {
      headers: { Authorization: `Bearer ${sess.data.token}` },
      body: { subject: 'Art. 24 Spot Check', body: 'Verified certified disclosure DPUD1.' },
    });
    assert.equal(msg.status, 201);
  });

  await t.test('43. Instant Portal JTI Revocation immediately invalidates active DPXP1 token (401)', async () => {
    const rev = await apiFetch(baseUrl, 'POST', '/api/portal/invites/pinv_seed_repairer_de/revoke', { body: {} });
    assert.equal(rev.status, 200);
    assert.equal(rev.data.invite.active, false);

    const after = await apiFetch(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { Authorization: `Bearer ${repairerPortalToken}` },
    });
    assert.equal(after.status, 401);
    assert.equal(after.data.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('44. Dual-Key Ed25519 JWKS Rotation preserves offline verification of pre-rotation certs', async () => {
    const rot = await apiFetch(baseUrl, 'POST', '/api/keys/rotate', { body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.jwks.keys.length, 2);

    const oldValid = verifyRepairabilityCertificate(preRotationCertToken, rot.data.jwks);
    assert.equal(oldValid.valid, true);
  });

  await t.test('45. 6-Role Member-State-Scoped RBAC isolates FR_BRAND_MGR & blocks AUDITOR writes', async () => {
    const audWrite = await apiFetch(baseUrl, 'POST', '/api/operators', {
      role: 'AUDITOR',
      body: { legalName: 'No', eori: 'ES123456789', companySize: 'LARGE' },
    });
    assert.equal(audWrite.status, 403);

    const frOps = await apiFetch(baseUrl, 'GET', '/api/operators', { role: 'FR_BRAND_MGR' });
    assert.equal(frOps.status, 200);
    assert.ok(frOps.data.operators.every((o) => o.memberState === 'FR'));

    const frWriteDe = await apiFetch(baseUrl, 'POST', '/api/products', {
      role: 'FR_BRAND_MGR',
      body: {
        operatorId: 'op_nordwerk_de',
        sku: 'X',
        name: 'Cross-Border',
        productGroup: 'CONSUMER_ELECTRONICS',
        gtin14: gtin14('0401234500999'),
      },
    });
    assert.equal(frWriteDe.status, 403);
    assert.equal(frWriteDe.data.code, 'MEMBER_STATE_SCOPE_FORBIDDEN');
  });

  await t.test('46. Prototype pollution payload blocked with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const r = await apiFetch(baseUrl, 'POST', '/api/validate-eori', {
      body: '{"eori":"FR12345678","__proto__":{"polluted":true}}',
    });
    assert.equal(r.status, 400);
    assert.equal(r.data.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('47. Hardened SSRF defense blocks file://, credentials, obfuscated IPs, metadata & mapped IPv6', async () => {
    const strictSrv = await startTestServer(path.join(tmpDir, 'ssrf.json'), { allowLocalhostWebhooks: false });
    try {
      const badUrls = [
        ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
        ['http://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
        ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
        ['http://0177.0.0.1/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
        ['http://169.254.169.254/latest/meta-data', 'SSRF_PRIVATE_IP_BLOCKED'],
        ['http://metadata.google.internal/computeMetadata', 'SSRF_METADATA_BLOCKED'],
        ['http://[::ffff:7f00:1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ];
      for (const [url, expectedCode] of badUrls) {
        const res = await apiFetch(strictSrv.baseUrl, 'POST', '/api/webhooks', { body: { name: 'Bad', url } });
        assert.equal(res.status, 400, `Expected 400 for ${url}`);
        assert.equal(res.data.code, expectedCode, `Expected ${expectedCode} for ${url}`);
      }
    } finally {
      await strictSrv.server.closeGracefully();
    }
  });

  await t.test('48. Live Dual-Secret HMAC Webhook delivery, secret rotation grace window & replay', async () => {
    const wh = await apiFetch(baseUrl, 'POST', '/api/webhooks', {
      body: { name: 'Live Receiver', url: hookUrl, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    webhookId = wh.data.webhook.id;
    webhookSecret = wh.data.webhook.secret;

    const rot = await apiFetch(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, { body: {} });
    assert.equal(rot.status, 200);
    const newSecret = rot.data.webhook.secret;

    // Trigger event
    await apiFetch(baseUrl, 'POST', `/api/passports/${furniturePassportId}/repairs`, {
      body: { eventType: 'INSPECTION', summary: 'Trigger webhook delivery' },
    });
    assert.ok(receivedHooks.length >= 1);
    const last = receivedHooks[receivedHooks.length - 1];
    const ts = last.headers['x-dppforge-timestamp'];
    const sig = last.headers['x-dppforge-signature'];
    assert.equal(verifyWebhookSignature(last.rawBody, ts, sig, webhookSecret).valid, true);
    assert.equal(verifyWebhookSignature(last.rawBody, ts, sig, newSecret).valid, true);

    const dels = await apiFetch(baseUrl, 'GET', '/api/webhooks/deliveries');
    webhookDeliveryId = dels.data.deliveries[dels.data.deliveries.length - 1].id;
    const prevCount = receivedHooks.length;
    const rep = await apiFetch(baseUrl, 'POST', `/api/webhooks/deliveries/${webhookDeliveryId}/replay`, { body: {} });
    assert.equal(rep.status, 200);
    assert.equal(receivedHooks.length, prevCount + 1);
  });

  await t.test('49. Live SSE stream receives connected handshake & real-time broadcast', async () => {
    const ac = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-Role': 'ADMIN' },
      signal: ac.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    const text1 = decoder.decode(first.value);
    assert.match(text1, /event: connected/);

    await apiFetch(baseUrl, 'POST', `/api/passports/${furniturePassportId}/repairs`, {
      body: { eventType: 'CLEANING', summary: 'SSE ping' },
    });
    const second = await reader.read();
    const text2 = decoder.decode(second.value);
    assert.match(text2, /event: passport\.repair_recorded/);
    ac.abort();
  });

  await t.test('50. Raw UTF-8 BOM CSV wire verification & Excel formula-injection neutralization', async () => {
    // Register product with Excel formula injection payload in name
    const fProd = await apiFetch(baseUrl, 'POST', '/api/products', {
      body: {
        operatorId: nlOperatorId,
        sku: '=HYPERLINK("http://evil")',
        name: '+CMD|" /C calc"!A0',
        productGroup: 'FURNITURE',
        gtin14: gtin14('0871234500955'),
      },
    });
    const fAsm = await apiFetch(baseUrl, 'POST', '/api/assessments', {
      actorId: 'usr_csv_1',
      role: 'ECODESIGN_ENGINEER',
      body: {
        productId: fProd.data.product.id,
        materials: [{ name: 'Wood', massGrams: 1000, recycledGrams: 300, recyclableGrams: 900 }],
      },
    });
    await apiFetch(baseUrl, 'POST', '/api/passports', {
      actorId: 'usr_csv_1',
      role: 'ECODESIGN_ENGINEER',
      body: { productId: fProd.data.product.id, assessmentId: fAsm.data.assessment.id, granularity: 'MODEL' },
    });

    const rawRes = await fetch(`${baseUrl}/api/exports/passports.csv`, { headers: { 'X-Role': 'ADMIN' } });
    assert.equal(rawRes.status, 200);
    const bytes = new Uint8Array(await rawRes.arrayBuffer());
    assert.equal(bytes[0], 0xef);
    assert.equal(bytes[1], 0xbb);
    assert.equal(bytes[2], 0xbf);
    const csvText = Buffer.from(bytes.slice(3)).toString('utf8');
    assert.ok(csvText.includes("'=HYPERLINK("));
    assert.ok(csvText.includes("'+CMD|"));

    const rawUnsold = await fetch(`${baseUrl}/api/exports/unsold.csv?year=2026`, { headers: { 'X-Role': 'FR_BRAND_MGR' } });
    const uBytes = new Uint8Array(await rawUnsold.arrayBuffer());
    assert.equal(uBytes[0], 0xef);
  });

  await t.test('51. XSS-safe A4 Compliance Dossier HTML escapes <script> & respects RBAC scope', async () => {
    await apiFetch(baseUrl, 'POST', '/api/operators', {
      body: {
        legalName: '<script>alert("xss")</script> GmbH',
        eori: 'AT998877665544',
        companySize: 'SMALL_MICRO',
      },
    });
    const htmlRes = await apiFetch(baseUrl, 'GET', '/api/exports/audit-pack.html?year=2026');
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.data.includes('<script>alert("xss")</script>'));
    assert.ok(htmlRes.data.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const frHtml = await apiFetch(baseUrl, 'GET', '/api/exports/audit-pack.html?year=2026', { role: 'FR_BRAND_MGR' });
    assert.ok(frHtml.data.includes('FR88420193400018'));
    assert.ok(!frHtml.data.includes('DE77519028412009'));
  });

  await t.test('52. Prometheus /metrics endpoint exposes authentic ESPR gauges', async () => {
    const m = await apiFetch(baseUrl, 'GET', '/metrics');
    assert.equal(m.status, 200);
    assert.match(m.data, /dppforge_passports_sealed_total \d+/);
    assert.match(m.data, /dppforge_audit_chain_entries_total \d+/);
  });

  await t.test('53. Public Shadow-DOM Posture Widget & /api/public/posture', async () => {
    const w = await apiFetch(baseUrl, 'GET', '/widget.js');
    assert.equal(w.status, 200);
    assert.match(w.data, /attachShadow/);

    const p = await apiFetch(baseUrl, 'GET', '/api/public/posture?year=2026');
    assert.equal(p.status, 200);
    assert.ok(p.data.sealedPassports >= 3);
  });

  await t.test('54. Express requireEsprMarketCleared middleware passes PASS & returns HTTP 451 on BLOCKED', async () => {
    const mw = requireEsprMarketCleared({ baseUrl });
    let nextCalled = false;
    await mw(
      { headers: { 'x-dpp-id': furniturePassportId }, query: {} },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    let blockedStatus = 0;
    let blockedBody = null;
    await mw(
      { headers: { 'x-dpp-id': lowScorePassportId }, query: {} },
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
        throw new Error('Should not call next');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.code, 'ESPR_MARKET_BLOCKED');
  });

  await t.test('55. Express dppForgeWebhookMiddleware passes valid signature & rejects tampered (401)', async () => {
    const last = receivedHooks[receivedHooks.length - 1];
    const mw = dppForgeWebhookMiddleware({ secrets: [webhookSecret] });

    let ok = false;
    mw({ rawBody: last.rawBody, headers: last.headers }, { status: () => ({ json: () => {} }) }, () => {
      ok = true;
    });
    assert.equal(ok, true);

    let badCode = 0;
    mw(
      { rawBody: last.rawBody + 'tampered', headers: last.headers },
      {
        status(c) {
          badCode = c;
          return { json() {} };
        },
      },
      () => {
        throw new Error('Should reject');
      }
    );
    assert.equal(badCode, 401);
  });

  await t.test('56. Official SDK round-trip & offline Ed25519 prefix-mismatch / tamper rejection', async () => {
    const sdk = new DPPForgeClient({ baseUrl });
    const ov = await sdk.getOverview(2026);
    assert.ok(ov.overview.sealedPassportCount >= 3);
    const jwks = await sdk.getJwks();
    assert.equal(verifyPassportCertificate(preRotationCertToken, jwks).reason, 'PREFIX_MISMATCH');
    const tampered = preRotationCertToken.slice(0, -4) + 'AAAA';
    assert.equal(verifyRepairabilityCertificate(tampered, jwks).valid, false);
  });

  await t.test('57. Official Async CLI (validate-gtin, calc-repairability, check-unsold, market-gate exit 0/2)', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'dppforge.js');
    const g1 = await execFileAsync(process.execPath, [cliPath, 'validate-gtin', gtin14('0301234500101')]);
    assert.equal(JSON.parse(g1.stdout).valid, true);

    const mPass = await execFileAsync(process.execPath, [
      cliPath,
      'market-gate',
      '--passport',
      furniturePassportId,
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(mPass.stdout).decision, 'PASS');

    let blockedExit = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'market-gate',
        '--passport',
        lowScorePassportId,
        '--url',
        baseUrl,
      ]);
    } catch (err) {
      blockedExit = err.code;
    }
    assert.equal(blockedExit, 2);

    let banExit = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'check-unsold',
        '--size',
        'LARGE',
        '--group',
        'TEXTILES_APPAREL',
        '--date',
        '2026-08-01',
        '--outcome',
        'DESTROYED',
      ]);
    } catch (err) {
      banExit = err.code;
    }
    assert.equal(banExit, 2);
  });

  await t.test('58. Strict CSP Hygiene across all static HTML & JS bundles', async () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const f of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(pubDir, f), 'utf8');
      assert.ok(!/<script[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i.test(html), `Inline script found in ${f}`);
      assert.ok(!/<style[\s>]/i.test(html), `Inline style tag found in ${f}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(html), `Inline event handler found in ${f}`);
    }
    for (const f of ['app.js', 'portal.js', 'widget.js']) {
      const js = fs.readFileSync(path.join(pubDir, f), 'utf8');
      assert.ok(!js.includes('innerHTML'), `innerHTML usage found in ${f}`);
    }
    const indexRes = await apiFetch(baseUrl, 'GET', '/');
    assert.match(indexRes.headers.get('content-security-policy'), /script-src 'self'/);
  });

  await t.test('59. 100% UI-to-API Route Parity between public JS and src/server.js', async () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'].map((f) =>
      fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8')
    );
    const routePattern = /['"`](\/api\/[a-zA-Z0-9_/-]+)/g;
    const uiRoutes = new Set();
    for (const src of uiFiles) {
      let m;
      while ((m = routePattern.exec(src)) !== null) {
        const clean = m[1].replace(/\/$/, '');
        if (!clean.includes('${')) uiRoutes.add(clean);
      }
    }
    assert.ok(uiRoutes.size >= 15);
    for (const route of uiRoutes) {
      const baseSeg = route.split('/').slice(0, 4).join('/');
      const found =
        serverSrc.includes(`'${route}'`) ||
        serverSrc.includes(`"${route}"`) ||
        serverSrc.includes(baseSeg.replace(/\//g, '\\/'));
      assert.ok(found, `UI route ${route} missing in src/server.js`);
    }
  });

  await t.test('60. Tamper-Evident SHA-256 Audit Chain & AtomicStore cold-restart persistence', async () => {
    const aud = await apiFetch(baseUrl, 'GET', '/api/audit');
    assert.equal(aud.status, 200);
    assert.equal(aud.data.verification.valid, true);
    assert.ok(aud.data.verification.count > 20);

    // Cold restart with the same dataFile
    const rebooted = await startTestServer(dataFile);
    try {
      const p = await apiFetch(rebooted.baseUrl, 'GET', `/api/passports/${furniturePassportId}`);
      assert.equal(p.status, 200);
      assert.equal(p.data.passport.status, 'SEALED');

      const aud2 = await apiFetch(rebooted.baseUrl, 'GET', '/api/audit');
      assert.equal(aud2.data.verification.valid, true);
      assert.equal(aud2.data.verification.count, aud.data.verification.count);
      assert.ok(supplierInviteId);
    } finally {
      await rebooted.server.closeGracefully();
    }
  });
});
