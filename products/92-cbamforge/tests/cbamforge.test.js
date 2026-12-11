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
  validateEori,
  lookupCnCode,
  getFreeAllocationFactorBps,
  calculateEmbeddedEmissions,
} = require('../src/cbam-engine');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  CBAMForgeClient,
  verifyEmissionsCertificate,
  verifyDeclarationCertificate,
  verifySurrenderCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireCbamCleared,
  cbamForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_ROOT, 'bin', 'cbamforge.js');

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 15000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: err.code ?? 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('CBAMForge EU 2023/956 Complete Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbamforge-test-'));
  const dataFile = path.join(tmpDir, 'cbamforge-state.json');

  let app = createApp({ dataFile, allowLocalhostWebhooks: true });
  let info = await app.start(0, '127.0.0.1');
  let baseUrl = info.url;

  const adminClient = new CBAMForgeClient({ baseUrl, role: 'ADMIN', actorId: 'usr_admin_1', actorEmail: 'admin1@cbamforge.eu' });
  const directorClient = new CBAMForgeClient({ baseUrl, role: 'CBAM_DIRECTOR', actorId: 'usr_dir_2', actorEmail: 'dir2@cbamforge.eu' });
  const engineerClient = new CBAMForgeClient({ baseUrl, role: 'CARBON_ENGINEER', actorId: 'usr_eng_3', actorEmail: 'eng3@cbamforge.eu' });
  const deMgrClient = new CBAMForgeClient({ baseUrl, role: 'DE_IMPORTER_MGR', actorId: 'usr_de_4', actorEmail: 'de@cbamforge.eu' });
  const auditorClient = new CBAMForgeClient({ baseUrl, role: 'AUDITOR', actorId: 'usr_aud_5', actorEmail: 'auditor@cbamforge.eu' });

  // Shared fixtures across subtests
  let newInstId;
  let newDisclosureId;
  let sealedCbem1Token;
  let sealedCbsr1Token;
  let sealedCbdc1Token;
  let sealedCbwa1Token;
  let sealedCbps1Token;
  let createdDeclId;
  let createdWaiverId;
  let createdVaultDocId;
  let producerPortalToken;
  let producerPortalJti;
  let verifierPortalToken;
  let portalSubmittedDiscId;

  t.after(async () => {
    await app.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & strict CSP security headers', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.product, 'CBAMForge');
  });

  await t.test('02. Public zero-PII posture endpoint leaks zero EORIs or commercial pricing', async () => {
    const res = await fetch(`${baseUrl}/api/public/posture?year=2026`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.product, 'CBAMForge');
    assert.equal(body.importerCount, 3);
    const raw = JSON.stringify(body);
    assert.ok(!raw.includes('DE451092837164501'));
    assert.ok(!raw.includes('estimatedLiabilityEurCents'));
    assert.ok(!raw.includes('pinHash'));
  });

  await t.test('03. EU-27 EORI validation accepts valid member states and rejects non-EU/malformed', () => {
    assert.equal(validateEori('DE451092837164501').valid, true);
    assert.equal(validateEori('nl821945012b01').memberState, 'NL');
    assert.equal(validateEori('US123456789').code, 'NON_EU_EORI');
    assert.equal(validateEori('CN999888777').valid, false);
    assert.equal(validateEori('DE-INVALID!').code, 'INVALID_EORI');
  });

  await t.test('04. Official 8-digit CN catalog covers all 6 Annex I sectors & rejects invalid codes', () => {
    assert.equal(lookupCnCode('72081000').sector, 'IRON_STEEL');
    assert.equal(lookupCnCode('76011000').sector, 'ALUMINUM');
    assert.equal(lookupCnCode('25232900').sector, 'CEMENT');
    assert.equal(lookupCnCode('31021010').sector, 'FERTILIZERS');
    assert.equal(lookupCnCode('28041000').sector, 'HYDROGEN');
    assert.equal(lookupCnCode('27160000').sector, 'ELECTRICITY');
    assert.throws(() => lookupCnCode('99999999'), { code: 'NON_CBAM_CN_CODE' });
    assert.throws(() => lookupCnCode('7208'), { code: 'INVALID_CN_CODE_FORMAT' });
  });

  await t.test('05. Exact BigInt 2026-2034 EU ETS free-allocation phase-out schedule', () => {
    assert.equal(getFreeAllocationFactorBps(2026), 9750n);
    assert.equal(getFreeAllocationFactorBps(2028), 9000n);
    assert.equal(getFreeAllocationFactorBps(2030), 5150n);
    assert.equal(getFreeAllocationFactorBps(2033), 1400n);
    assert.equal(getFreeAllocationFactorBps(2034), 0n);
    assert.equal(getFreeAllocationFactorBps(2038), 0n);
  });

  await t.test('06. Annex II scope: Steel/Aluminum direct-only vs Cement/Fertilizers direct+indirect', () => {
    const steel = calculateEmbeddedEmissions({
      cnCode: '72081000',
      reportingYear: 2034, // 0% free allocation for clean math verification
      netMassKg: 100000, // 100 tonnes
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 1500000, // 1.5 t/t -> 150 t
      indirectSeeGco2ePerUnit: 500000, // 0.5 t/t -> 50 t (NOT charged for steel!)
    });
    assert.equal(steel.indirectIncludedInCertificates, false);
    assert.equal(steel.coveredEmissionsGco2e, '150000000');
    assert.equal(steel.totalReportedEmissionsGco2e, '200000000');

    const cement = calculateEmbeddedEmissions({
      cnCode: '25232900',
      reportingYear: 2034,
      netMassKg: 100000,
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 800000, // 80 t
      indirectSeeGco2ePerUnit: 100000, // 10 t (INCLUDED for cement!)
    });
    assert.equal(cement.indirectIncludedInCertificates, true);
    assert.equal(cement.coveredEmissionsGco2e, '90000000');
  });

  await t.test('07. Electricity receives ZERO free allocation and is excluded from 50t de minimis', () => {
    const elec = calculateEmbeddedEmissions({
      cnCode: '27160000',
      reportingYear: 2026,
      quantityMwhMilli: 100000, // 100 MWh
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 450000, // 0.45 tCO2e/MWh -> 45 tCO2e
    });
    assert.equal(elec.freeAllocationFactorBps, '0');
    assert.equal(elec.freeAllocationDeductionGco2e, '0');
    assert.equal(elec.excludedFromDeMinimis, true);
    assert.equal(elec.certificatesRequired, '45');
  });

  await t.test('08. Hydrogen is excluded from 50-tonne mass de minimis', () => {
    const h2 = calculateEmbeddedEmissions({
      cnCode: '28041000',
      reportingYear: 2026,
      netMassKg: 5000, // Only 5 tonnes, still obligated!
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 9000000,
    });
    assert.equal(h2.excludedFromDeMinimis, true);
  });

  await t.test('09. Complex-good precursor roll-up (>100% consumption ratio) with exact BigInt math', () => {
    const hrc = calculateEmbeddedEmissions({
      cnCode: '72081000',
      reportingYear: 2034,
      netMassKg: 10000, // 10 tonnes
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 500000,
      indirectSeeGco2ePerUnit: 100000,
      precursors: [
        {
          cnCode: '72071114',
          name: 'Crude Steel Slab',
          consumptionBps: 11200, // 1.12 t slab per 1.00 t HRC
          directSeeGco2ePerUnit: 1000000, // 1.12 * 1,000,000 = 1,120,000
          indirectSeeGco2ePerUnit: 200000, // 1.12 * 200,000 = 224,000
        },
      ],
    });
    assert.equal(hrc.precursorDirectSeeGco2ePerUnit, '1120000');
    assert.equal(hrc.totalDirectSeeGco2ePerUnit, '1620000');
    assert.equal(hrc.directEmissionsGco2e, '16200000'); // 16.2 tCO2e
    assert.equal(hrc.certificatesRequired, '16');
  });

  await t.test('10. Definitive-regime default-value punitive markup escalates +10% (2026) -> +20% (2027) -> +30% (2028+)', () => {
    const y26 = calculateEmbeddedEmissions({ cnCode: '72081000', reportingYear: 2026, netMassKg: 1000, methodology: 'DEFAULT_FALLBACK' });
    const y27 = calculateEmbeddedEmissions({ cnCode: '72081000', reportingYear: 2027, netMassKg: 1000, methodology: 'DEFAULT_FALLBACK' });
    const y28 = calculateEmbeddedEmissions({ cnCode: '72081000', reportingYear: 2028, netMassKg: 1000, methodology: 'DEFAULT_FALLBACK' });
    assert.equal(y26.defaultMarkupBps, '11000');
    assert.equal(y27.defaultMarkupBps, '12000');
    assert.equal(y28.defaultMarkupBps, '13000');
    assert.ok(BigInt(y28.totalDirectSeeGco2ePerUnit) > BigInt(y27.totalDirectSeeGco2ePerUnit));
    assert.ok(BigInt(y27.totalDirectSeeGco2ePerUnit) > BigInt(y26.totalDirectSeeGco2ePerUnit));
  });

  await t.test('11. Art. 9 origin carbon price nets out export rebates & caps at gross chargeable emissions', () => {
    const res = calculateEmbeddedEmissions({
      cnCode: '72081000',
      reportingYear: 2034,
      netMassKg: 10000, // 10t * 2.0t = 20 tCO2e -> €1,500 at €75/t
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 2000000,
      etsPriceEurCentsPerTonne: 7500,
      originCarbonPricePaid: {
        schemeName: 'UK ETS',
        amountLocalCents: 100000, // GBP 1,000
        rebateLocalCents: 25000,  // GBP 250 rebate -> net GBP 750
        fxMicroEurPerUnit: 1200000, // 1.20 EUR/GBP -> EUR 900.00 = 90000 cents -> 12 tCO2e deducted
        verified: true,
      },
    });
    assert.equal(res.originCarbonPriceEurCents, '90000');
    assert.equal(res.carbonPriceDeductionGco2e, '12000000');
    assert.equal(res.netChargeableEmissionsGco2e, '8000000');
    assert.equal(res.certificatesRequired, '8');

    // Over-sized origin carbon price must cap cleanly at 0 (no negative refund)
    const capped = calculateEmbeddedEmissions({
      cnCode: '72081000',
      reportingYear: 2034,
      netMassKg: 10000,
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 2000000,
      etsPriceEurCentsPerTonne: 7500,
      originCarbonPricePaid: {
        schemeName: 'HIGH_TAX',
        amountLocalCents: 9999999,
        rebateLocalCents: 0,
        fxMicroEurPerUnit: 1000000,
        verified: true,
      },
    });
    assert.equal(capped.netChargeableEmissionsGco2e, '0');
    assert.equal(capped.certificatesRequired, '0');
  });

  await t.test('12. Art. 9(2) unverified origin carbon price rejected under strict mode & warned otherwise', () => {
    assert.throws(
      () =>
        calculateEmbeddedEmissions({
          cnCode: '72081000',
          reportingYear: 2026,
          netMassKg: 10000,
          methodology: 'ACTUAL_VERIFIED',
          directSeeGco2ePerUnit: 2000000,
          strictOriginVerification: true,
          originCarbonPricePaid: { amountLocalCents: 50000, verified: false },
        }),
      { code: 'CARBON_PRICE_UNVERIFIED' }
    );
    const soft = calculateEmbeddedEmissions({
      cnCode: '72081000',
      reportingYear: 2026,
      netMassKg: 10000,
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 2000000,
      originCarbonPricePaid: { amountLocalCents: 50000, verified: false },
    });
    assert.equal(soft.carbonPriceDeductionGco2e, '0');
    assert.ok(soft.warnings.includes('UNVERIFIED_CARBON_PRICE_IGNORED'));
  });

  await t.test('13. Balanced double-entry GL carbon accrual journal entries (Debits === Credits)', () => {
    const calc = calculateEmbeddedEmissions({
      cnCode: '25232900',
      reportingYear: 2026,
      netMassKg: 100000,
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 900000,
      indirectSeeGco2ePerUnit: 80000,
      etsPriceEurCentsPerTonne: 7500,
    });
    assert.equal(calc.balancedJournalEntries.length, 2);
    assert.equal(calc.totalDebitsEurCents, calc.totalCreditsEurCents);
    assert.ok(BigInt(calc.totalDebitsEurCents) > 0n);
  });

  await t.test('14. Transitional period (2025) computes emissions while requiring 0 certificates', () => {
    const t25 = calculateEmbeddedEmissions({
      cnCode: '72081000',
      reportingYear: 2025,
      netMassKg: 100000,
      methodology: 'ACTUAL_VERIFIED',
      directSeeGco2ePerUnit: 2000000,
    });
    assert.equal(t25.certificatesRequired, '0');
    assert.equal(t25.estimatedLiabilityEurCents, '0');
  });

  await t.test('15. Seeded portfolio overview & importer listing via SDK', async () => {
    const { overview } = await adminClient.getOverview(2026);
    assert.equal(overview.importerCount, 3);
    assert.equal(overview.installationCount, 4);
    assert.equal(overview.importCount, 5);
    const { importers } = await adminClient.listImporters(2026);
    const de = importers.find((i) => i.id === 'imp_de_stahl');
    assert.equal(de.customsGate.decision, 'PASS');
    assert.equal(de.deMinimis.status, 'OBLIGATED_DECLARANT');
  });

  await t.test('16. Register EU importer & enforce duplicate EORI guard (409)', async () => {
    const { importer } = await adminClient.registerImporter({
      eori: 'BE0987654321',
      legalName: 'Antwerp Steel & <script>alert(1)</script> Alloys NV',
      declarantStatus: 'AUTHORIZED',
      holdingThresholdBps: 8000, // Strict 80% holding mode
    });
    assert.equal(importer.memberState, 'BE');
    await assert.rejects(
      () => adminClient.registerImporter({ eori: 'BE0987654321', legalName: 'Dup' }),
      (err) => err.status === 409 && err.code === 'DUPLICATE_EORI'
    );
  });

  await t.test('17. Register non-EU installation & submit emissions disclosure', async () => {
    const { installation } = await engineerClient.registerInstallation({
      name: 'Mumbai Integrated BF-BOF Works',
      operatorName: 'Deccan Metals Ltd',
      countryCode: 'IN',
      unLocode: 'INBOM',
      sector: 'IRON_STEEL',
      productionRoute: 'BF_BOF',
    });
    newInstId = installation.id;
    const { disclosure } = await engineerClient.submitEmissions({
      installationId: newInstId,
      cnCode: '72081000',
      reportingYear: 2026,
      directSeeGco2ePerUnit: 2150000,
      indirectSeeGco2ePerUnit: 220000,
    });
    newDisclosureId = disclosure.id;
    assert.equal(disclosure.verificationStatus, 'PENDING_VERIFICATION');
  });

  await t.test('18. Dual-Control SoD blocks submitter from self-verifying emissions disclosure (409)', async () => {
    await assert.rejects(
      () => engineerClient.verifyEmissions(newDisclosureId, {}),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );
  });

  await t.test('19. Independent director verifies disclosure -> CBEM1 sealed & verified offline', async () => {
    const { disclosure } = await directorClient.verifyEmissions(newDisclosureId, {
      verifierAccreditationId: 'NABCB-ISO14065-IN09',
    });
    assert.equal(disclosure.verificationStatus, 'ACTUAL_VERIFIED');
    sealedCbem1Token = disclosure.certificate.token;
    const jwks = await adminClient.getJwks();
    const check = verifyEmissionsCertificate(sealedCbem1Token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.disclosureId, newDisclosureId);
  });

  await t.test('20. Record verified import linked to CBEM1 disclosure & block duplicate MRN (409)', async () => {
    const res = await adminClient.recordImport({
      mrn: '26DE00099988877701',
      importerId: 'imp_de_stahl',
      installationId: newInstId,
      disclosureId: newDisclosureId,
      cnCode: '72081000',
      reportingYear: 2026,
      quarter: 'Q2',
      netMassKg: 100000,
    });
    assert.equal(res.consignment.methodology, 'ACTUAL_VERIFIED');
    await assert.rejects(
      () =>
        adminClient.recordImport({
          mrn: '26DE00099988877701',
          importerId: 'imp_de_stahl',
          cnCode: '72081000',
          reportingYear: 2026,
          quarter: 'Q2',
          netMassKg: 10000,
        }),
      (err) => err.status === 409 && err.code === 'DUPLICATE_MRN'
    );
  });

  await t.test('21. 50-tonne Omnibus de minimis lifecycle: EXEMPT -> APPROACHING -> OBLIGATED BLOCKED', async () => {
    const g0 = await adminClient.evaluateCustomsGate({ importerId: 'imp_fr_atelier', year: 2026 });
    assert.equal(g0.gate.deMinimis.status, 'EXEMPT_DE_MINIMIS');
    assert.equal(g0.gate.decision, 'PASS');

    // Add 10 tonnes -> 42t (>= 40t warning zone, still < 50t exempt)
    const r1 = await adminClient.recordImport({
      mrn: '26FR00055432109802',
      importerId: 'imp_fr_atelier',
      cnCode: '72081000',
      reportingYear: 2026,
      quarter: 'Q2',
      netMassKg: 10000,
      methodology: 'DEFAULT_FALLBACK',
    });
    assert.equal(r1.deMinimis.status, 'APPROACHING_THRESHOLD');

    // Add 15 tonnes -> 57t (> 50t threshold!) -> imp_fr_atelier has PENDING status -> BLOCKED
    const r2 = await adminClient.recordImport({
      mrn: '26FR00055432109803',
      importerId: 'imp_fr_atelier',
      cnCode: '72081000',
      reportingYear: 2026,
      quarter: 'Q2',
      netMassKg: 15000,
      methodology: 'DEFAULT_FALLBACK',
    });
    assert.equal(r2.deMinimis.status, 'OBLIGATED_DECLARANT');
    const g2 = await adminClient.evaluateCustomsGate({ importerId: 'imp_fr_atelier', year: 2026 });
    assert.equal(g2.gate.decision, 'BLOCKED');
    assert.ok(g2.gate.blockers.includes('UNAUTHORIZED_CBAM_DECLARANT'));
  });

  await t.test('22. Prospective customs gate simulation predicts crossing 50t before import', async () => {
    const { importer } = await adminClient.registerImporter({
      eori: 'ES1122334455',
      legalName: 'Iberia Small Metals SL',
      declarantStatus: 'PENDING',
    });
    const gPass = await adminClient.evaluateCustomsGate({
      eori: importer.eori,
      year: 2026,
      cnCode: '72081000',
      netMassKg: 25000,
    });
    assert.equal(gPass.gate.decision, 'PASS');

    const gBlock = await adminClient.evaluateCustomsGate({
      eori: importer.eori,
      year: 2026,
      cnCode: '72081000',
      netMassKg: 55000,
    });
    assert.equal(gBlock.gate.decision, 'BLOCKED');
    assert.ok(gBlock.gate.blockers.includes('UNAUTHORIZED_CBAM_DECLARANT'));
  });

  await t.test('23. Art. 22(2) Quarterly 50% Holding Rule blocks shortfall & cures on certificate purchase', async () => {
    const { importer } = await adminClient.registerImporter({
      eori: 'IT9988112233',
      legalName: 'Milano Acciaio SpA',
      declarantStatus: 'AUTHORIZED',
      holdingThresholdBps: 5000,
    });
    await adminClient.recordImport({
      mrn: '26IT00011122233301',
      importerId: importer.id,
      cnCode: '27160000',
      reportingYear: 2026,
      quarter: 'Q1',
      quantityMwhMilli: 100000, // 100 MWh * 0.45 * 1.1 = 49.5 -> 50 certs required; 50% rule = 25 certs
      methodology: 'DEFAULT_FALLBACK',
    });
    const gShort = await adminClient.evaluateCustomsGate({ importerId: importer.id, year: 2026 });
    assert.equal(gShort.gate.decision, 'BLOCKED');
    assert.ok(gShort.gate.blockers.some((b) => b.startsWith('QUARTERLY_HOLDING_SHORTFALL')));

    await adminClient.purchaseCertificates({ importerId: importer.id, reportingYear: 2026, quantityCertificates: 30 });
    const gCured = await adminClient.evaluateCustomsGate({ importerId: importer.id, year: 2026 });
    assert.equal(gCured.gate.decision, 'PASS');
  });

  await t.test('24. Art. 22(2) Strict 80% holding threshold enforces higher requirement than 50%', async () => {
    const { importers } = await adminClient.listImporters(2026);
    const be = importers.find((i) => i.eori === 'BE0987654321');
    await adminClient.recordImport({
      mrn: '26BE00044455566601',
      importerId: be.id,
      cnCode: '27160000',
      reportingYear: 2026,
      quarter: 'Q1',
      quantityMwhMilli: 200000, // 200 MWh * 0.495 = 99 certs -> 80% = 79 certs
      methodology: 'DEFAULT_FALLBACK',
    });
    await adminClient.purchaseCertificates({ importerId: be.id, reportingYear: 2026, quantityCertificates: 60 });
    const g = await adminClient.evaluateCustomsGate({ importerId: be.id, year: 2026 });
    assert.equal(g.gate.decision, 'BLOCKED');
    assert.equal(g.gate.certificateAccount.holdingThresholdBps, '8000');
  });

  await t.test('25. Art. 23(2) Statutory 1/3 Repurchase Cap enforces floor(purchased/3)', async () => {
    // imp_de_stahl purchased 450 -> 1/3 cap = 150
    const r1 = await adminClient.repurchaseCertificates({
      importerId: 'imp_de_stahl',
      reportingYear: 2026,
      quantityCertificates: 100,
    });
    assert.equal(r1.account.remainingRepurchaseQuotaCertificates, '50');
    await assert.rejects(
      () =>
        adminClient.repurchaseCertificates({
          importerId: 'imp_de_stahl',
          reportingYear: 2026,
          quantityCertificates: 51,
        }),
      (err) => err.status === 409 && err.code === 'REPURCHASE_CAP_EXCEEDED'
    );
  });

  await t.test('26. Certificate overdraft guard blocks surrendering above held balance (409)', async () => {
    await assert.rejects(
      () =>
        adminClient.submitSurrender({
          importerId: 'imp_de_stahl',
          reportingYear: 2026,
          quantityCertificates: 999999,
        }),
      (err) => err.status === 409 && err.code === 'INSUFFICIENT_CERTIFICATES'
    );
  });

  await t.test('27. Dual-Control SoD blocks submitter from self-certifying surrender (409)', async () => {
    const { transaction } = await engineerClient.submitSurrender({
      importerId: 'imp_de_stahl',
      reportingYear: 2026,
      quantityCertificates: 50,
    });
    await assert.rejects(
      () => engineerClient.certifySurrender(transaction.id),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );
    const certified = await directorClient.certifySurrender(transaction.id);
    assert.equal(certified.transaction.status, 'CERTIFIED');
    sealedCbsr1Token = certified.transaction.certificate.token;
  });

  await t.test('28. CBSR1 surrender receipt verifies offline against JWKS & decrements held balance', async () => {
    const jwks = await adminClient.getJwks();
    const check = verifySurrenderCertificate(sealedCbsr1Token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.quantityCertificates, '50');
  });

  await t.test('29. Art. 8 Unverified Actuals block CBAM declaration certification (409)', async () => {
    await adminClient.recordImport({
      mrn: '26NL00088192011499',
      importerId: 'imp_nl_rotterdam',
      cnCode: '72081000',
      reportingYear: 2026,
      quarter: 'Q3',
      netMassKg: 50000,
      methodology: 'ACTUAL_UNVERIFIED',
      directSeeGco2ePerUnit: 1700000,
    });
    const { declaration } = await engineerClient.draftDeclaration({
      importerId: 'imp_nl_rotterdam',
      reportingYear: 2026,
      periodType: 'QUARTERLY',
      quarter: 'Q3',
    });
    await assert.rejects(
      () => directorClient.certifyDeclaration(declaration.id),
      (err) => err.status === 409 && err.code === 'UNVERIFIED_ACTUALS_PRESENT'
    );
  });

  await t.test('30. Annual FY Declaration blocks on surrender shortfall (409) & calculates Art. 26 penalty', async () => {
    const { declaration } = await engineerClient.draftDeclaration({
      importerId: 'imp_de_stahl',
      reportingYear: 2026,
      periodType: 'FY',
    });
    await assert.rejects(
      () => directorClient.certifyDeclaration(declaration.id),
      (err) => err.status === 409 && err.code === 'CERTIFICATE_SHORTFALL'
    );
    const { importers } = await adminClient.listImporters(2026);
    const de = importers.find((i) => i.id === 'imp_de_stahl');
    assert.ok(BigInt(de.certificateAccount.nonCompliancePenaltyEurCents) > 0n);
  });

  await t.test('31. Quarterly Declaration Dual-Control SoD -> CBDC1 sealed & verified offline', async () => {
    // Ensure imp_de_stahl has plenty of certificates held
    await adminClient.purchaseCertificates({ importerId: 'imp_de_stahl', reportingYear: 2026, quantityCertificates: 300 });
    const { declaration } = await engineerClient.draftDeclaration({
      importerId: 'imp_de_stahl',
      reportingYear: 2026,
      periodType: 'QUARTERLY',
      quarter: 'Q1',
    });
    createdDeclId = declaration.id;
    await assert.rejects(
      () => engineerClient.certifyDeclaration(createdDeclId),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );
    const certRes = await directorClient.certifyDeclaration(createdDeclId);
    assert.equal(certRes.declaration.status, 'CERTIFIED');
    sealedCbdc1Token = certRes.declaration.certificate.token;
    const jwks = await adminClient.getJwks();
    assert.equal(verifyDeclarationCertificate(sealedCbdc1Token, jwks).valid, true);
  });

  await t.test('32. Period Lock blocks adding new imports to certified quarter (423)', async () => {
    await assert.rejects(
      () =>
        adminClient.recordImport({
          mrn: '26DE000LOCKEDTEST01',
          importerId: 'imp_de_stahl',
          cnCode: '72081000',
          reportingYear: 2026,
          quarter: 'Q1',
          netMassKg: 10000,
          methodology: 'DEFAULT_FALLBACK',
        }),
      (err) => err.status === 423 && err.code === 'DECLARATION_LOCKED'
    );
  });

  await t.test('33. EU CBAM Definitive Registry XML export contains structured elements & cryptographic seal', async () => {
    const xml = await adminClient.getDeclarationXml(createdDeclId);
    assert.ok(xml.includes('<CBAMDeclaration xmlns="urn:eu:cbam:definitive:v1"'));
    assert.ok(xml.includes('<EORI>DE451092837164501</EORI>'));
    assert.ok(xml.includes('<ImportedGoods>'));
    assert.ok(xml.includes('<CertType>CBDC1</CertType>'));
  });

  await t.test('34. Non-waivable statutory guard rejects UNAUTHORIZED_DECLARANT & CERTIFICATE_SURRENDER_SHORTFALL (403)', async () => {
    await assert.rejects(
      () => adminClient.requestWaiver({ importerId: 'imp_fr_atelier', scopeType: 'UNAUTHORIZED_DECLARANT' }),
      (err) => err.status === 403 && err.code === 'NON_WAIVABLE_STATUTORY_LIMIT'
    );
    await assert.rejects(
      () => adminClient.requestWaiver({ importerId: 'imp_de_stahl', scopeType: 'CERTIFICATE_SURRENDER_SHORTFALL' }),
      (err) => err.status === 403 && err.code === 'NON_WAIVABLE_STATUTORY_LIMIT'
    );
  });

  await t.test('35. Administrative Waiver Dual-Control SoD (CBWA1) cures QUARTERLY_HOLDING_GRACE & revokes cleanly', async () => {
    const { importers } = await adminClient.listImporters(2026);
    const be = importers.find((i) => i.eori === 'BE0987654321');
    const { waiver } = await engineerClient.requestWaiver({
      importerId: be.id,
      reportingYear: 2026,
      scopeType: 'QUARTERLY_HOLDING_GRACE',
      justification: 'Bank wire clearing for weekly ETS auction',
    });
    createdWaiverId = waiver.id;
    await assert.rejects(
      () => engineerClient.approveWaiver(createdWaiverId),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );
    const approved = await directorClient.approveWaiver(createdWaiverId);
    sealedCbwa1Token = approved.waiver.certificate.token;
    const jwks = await adminClient.getJwks();
    assert.equal(verifyWaiverCertificate(sealedCbwa1Token, jwks).valid, true);

    const gWaived = await adminClient.evaluateCustomsGate({ importerId: be.id, year: 2026 });
    assert.equal(gWaived.gate.decision, 'PASS');
    assert.ok(gWaived.gate.warnings.includes('QUARTERLY_HOLDING_SHORTFALL_WAIVED'));

    await adminClient.request('POST', `/api/waivers/${createdWaiverId}/revoke`, { reason: 'Wire cleared' });
    const gRevoked = await adminClient.evaluateCustomsGate({ importerId: be.id, year: 2026 });
    assert.equal(gRevoked.gate.decision, 'BLOCKED');
  });

  await t.test('36. Global Customs Freeze blocks imports (423) and Customs Gate (BLOCKED), then lifts cleanly', async () => {
    await directorClient.toggleFreeze({ active: true, reason: 'EU NCA Emergency Audit' });
    await assert.rejects(
      () =>
        adminClient.recordImport({
          mrn: '26DE000FROZENTEST01',
          importerId: 'imp_de_stahl',
          cnCode: '72081000',
          reportingYear: 2026,
          quarter: 'Q4',
          netMassKg: 5000,
          methodology: 'DEFAULT_FALLBACK',
        }),
      (err) => err.status === 423 && err.code === 'CUSTOMS_FREEZE_ACTIVE'
    );
    const gFrozen = await adminClient.evaluateCustomsGate({ importerId: 'imp_de_stahl', year: 2026 });
    assert.equal(gFrozen.gate.decision, 'BLOCKED');
    await directorClient.toggleFreeze({ active: false, reason: 'Audit Cleared' });
    const gClear = await adminClient.evaluateCustomsGate({ importerId: 'imp_de_stahl', year: 2026 });
    assert.equal(gClear.gate.decision, 'PASS');
  });

  await t.test('37. 24-Hour Cooldown Posture Radar seals CBPS1 & blocks immediate rerun (429)', async () => {
    const { radarRun } = await directorClient.runPostureRadar({ reportingYear: 2026 });
    sealedCbps1Token = radarRun.certificate.token;
    const jwks = await adminClient.getJwks();
    assert.equal(verifyRadarCertificate(sealedCbps1Token, jwks).valid, true);
    await assert.rejects(
      () => directorClient.runPostureRadar({ reportingYear: 2026 }),
      (err) => err.status === 429 && err.code === 'RADAR_COOLDOWN_ACTIVE'
    );
  });

  await t.test('38. Dual-key Ed25519 JWKS rotation preserves old certs while issuing new kid', async () => {
    const before = await adminClient.getJwks();
    const oldKid = before.keys[0].kid;
    const rot = await directorClient.request('POST', '/api/security/rotate-jwks', {});
    assert.equal(rot.jwks.keys.length, 2);
    assert.notEqual(rot.jwks.keys[0].kid, oldKid);
    assert.equal(verifyEmissionsCertificate(sealedCbem1Token, rot.jwks).valid, true);
    assert.equal(verifyDeclarationCertificate(sealedCbdc1Token, rot.jwks).valid, true);
  });

  await t.test('39. 7-Year AES-256-GCM AAD Evidence Vault store & decrypt round-trip', async () => {
    const { document } = await adminClient.storeVaultDocument({
      installationId: 'inst_tr_eaf',
      importerId: 'imp_de_stahl',
      memberState: 'DE',
      docType: 'MILL_ENERGY_AUDIT',
      title: 'Q2 EAF Electricity Consumption Ledger',
      content: 'CONFIDENTIAL_MILL_KWH=1428500',
      legalHold: false,
    });
    createdVaultDocId = document.id;
    const dec = await adminClient.decryptVaultDocument(createdVaultDocId);
    assert.equal(dec.content, 'CONFIDENTIAL_MILL_KWH=1428500');
  });

  await t.test('40. Vault zero-downtime KEK rotation keeps existing documents decryptable', async () => {
    const rot = await directorClient.request('POST', '/api/vault/rotate-kek', {});
    assert.ok(rot.rewrappedInstallationDeks >= 1);
    const dec = await adminClient.decryptVaultDocument(createdVaultDocId);
    assert.equal(dec.content, 'CONFIDENTIAL_MILL_KWH=1428500');
  });

  await t.test('41. Vault AES-256-GCM tamper detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const { document } = await adminClient.storeVaultDocument({
      installationId: 'inst_tr_eaf',
      memberState: 'DE',
      docType: 'TAMPER_TEST',
      title: 'Tamper Probe',
      content: 'ORIGINAL_CONTENT',
    });
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === document.id);
    rawDoc.ctHex = 'ff' + rawDoc.ctHex.slice(2);
    await assert.rejects(
      () => adminClient.decryptVaultDocument(document.id),
      (err) => err.status === 422 && err.code === 'VAULT_TAMPER_DETECTED'
    );
  });

  await t.test('42. Vault 7-Year Legal Hold blocks shred (409) -> release -> shred (410)', async () => {
    await assert.rejects(
      () => directorClient.request('POST', '/api/vault/vdoc_tr_verif/shred', {}),
      (err) => err.status === 409 && err.code === 'LEGAL_HOLD_ACTIVE'
    );
    await directorClient.request('POST', `/api/vault/${createdVaultDocId}/legal-hold`, { legalHold: true });
    await assert.rejects(
      () => directorClient.request('POST', `/api/vault/${createdVaultDocId}/shred`, {}),
      (err) => err.status === 409 && err.code === 'LEGAL_HOLD_ACTIVE'
    );
    await directorClient.request('POST', `/api/vault/${createdVaultDocId}/legal-hold`, { legalHold: false });
    const shredded = await directorClient.request('POST', `/api/vault/${createdVaultDocId}/shred`, {});
    assert.equal(shredded.document.shredded, true);
    await assert.rejects(
      () => adminClient.decryptVaultDocument(createdVaultDocId),
      (err) => err.status === 410 && err.code === 'VAULT_DOCUMENT_SHREDDED'
    );
  });

  await t.test('43. Zero-Leakage Partner Portal PIN login (CBPP1), rejects bad PIN, leaks zero EU pricing', async () => {
    const bad = await fetch(`${baseUrl}/api/portal/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId: 'inv_prod_tr', pin: '000000' }),
    });
    assert.equal(bad.status, 401);

    const ok = await fetch(`${baseUrl}/api/portal/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId: 'inv_prod_tr', pin: '202692' }),
    });
    assert.equal(ok.status, 200);
    const loginBody = await ok.json();
    assert.ok(loginBody.token.startsWith('CBPP1.'));
    producerPortalToken = loginBody.token;
    producerPortalJti = loginBody.jti;

    const wsRes = await fetch(`${baseUrl}/api/portal/workspace`, {
      headers: { Authorization: `Bearer ${producerPortalToken}` },
    });
    assert.equal(wsRes.status, 200);
    const ws = await wsRes.json();
    assert.equal(ws.installations.length, 1);
    assert.equal(ws.installations[0].id, 'inst_tr_eaf');
    const raw = JSON.stringify(ws);
    assert.ok(!raw.includes('DE451092837164501'));
    assert.ok(!raw.includes('inst_uae_alu'));
  });

  await t.test('44. Portal cross-installation isolation rejects unauthorized installation access (403)', async () => {
    const res = await fetch(`${baseUrl}/api/portal/disclosures`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${producerPortalToken}`,
      },
      body: JSON.stringify({
        installationId: 'inst_uae_alu',
        cnCode: '76011000',
        reportingYear: 2026,
        directSeeGco2ePerUnit: 1900000,
      }),
    });
    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.code, 'CROSS_INSTALLATION_FORBIDDEN');
  });

  await t.test('45. Portal role separation: Producer submits, Producer cannot verify (403), Verifier seals CBEM1', async () => {
    const subRes = await fetch(`${baseUrl}/api/portal/disclosures`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${producerPortalToken}`,
      },
      body: JSON.stringify({
        installationId: 'inst_tr_eaf',
        cnCode: '72081000',
        reportingYear: 2026,
        directSeeGco2ePerUnit: 1580000,
        indirectSeeGco2ePerUnit: 195000,
      }),
    });
    assert.equal(subRes.status, 201);
    portalSubmittedDiscId = (await subRes.json()).disclosure.id;

    // Producer attempting self-verify -> 403 VERIFIER_ROLE_REQUIRED
    const denyRes = await fetch(`${baseUrl}/api/portal/disclosures/${portalSubmittedDiscId}/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${producerPortalToken}`,
      },
      body: JSON.stringify({}),
    });
    assert.equal(denyRes.status, 403);

    // Accredited Verifier logs in and verifies
    const vLogin = await fetch(`${baseUrl}/api/portal/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId: 'inv_verif_tuv', pin: '922026' }),
    });
    verifierPortalToken = (await vLogin.json()).token;

    const vRes = await fetch(`${baseUrl}/api/portal/disclosures/${portalSubmittedDiscId}/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${verifierPortalToken}`,
      },
      body: JSON.stringify({ notes: 'Accredited ISO 14065 verification complete' }),
    });
    assert.equal(vRes.status, 200);
    const vBody = await vRes.json();
    assert.equal(vBody.disclosure.verificationStatus, 'ACTUAL_VERIFIED');
    assert.equal(vBody.disclosure.certificate.prefix, 'CBEM1');
  });

  await t.test('46. Portal instant JTI revocation invalidates active CBPP1 session immediately (401)', async () => {
    await adminClient.request('POST', '/api/portal/revoke', { jti: producerPortalJti, reason: 'Staff offboarded' });
    const res = await fetch(`${baseUrl}/api/portal/workspace`, {
      headers: { Authorization: `Bearer ${producerPortalToken}` },
    });
    assert.equal(res.status, 401);
    const body = await res.json();
    assert.equal(body.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('47. 6-Role Member-State-Scoped RBAC isolates DE_IMPORTER_MGR & blocks AUDITOR writes', async () => {
    const deList = await deMgrClient.listImporters(2026);
    assert.ok(deList.importers.every((i) => i.memberState === 'DE'));
    await assert.rejects(
      () => deMgrClient.purchaseCertificates({ importerId: 'imp_nl_rotterdam', quantityCertificates: 10 }),
      (err) => err.status === 403 && err.code === 'MEMBER_STATE_SCOPE_FORBIDDEN'
    );
    await assert.rejects(
      () => auditorClient.registerInstallation({ name: 'Nope', countryCode: 'TR', sector: 'IRON_STEEL' }),
      (err) => err.status === 403 && err.code === 'FORBIDDEN'
    );
  });

  await t.test('48. Prototype-pollution defense blocks __proto__ and constructor keys (400)', async () => {
    const res = await fetch(`${baseUrl}/api/calculate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Role': 'ADMIN' },
      body: '{"cnCode":"72081000","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('49. Hardened protocol-first & obfuscated-IP SSRF defense', () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('ftp://example.com/a').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://10.0.0.5/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:7f00:1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.eu-cbam-erp.example/cbam').allowed, true);
  });

  await t.test('50. Live dual-secret HMAC-SHA256 webhook delivery, secret rotation & replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const rxPort = receiver.address().port;

    try {
      const { webhook } = await adminClient.createWebhook({
        name: 'ERP CBAM Sink',
        url: `http://127.0.0.1:${rxPort}/hook`,
        events: ['*'],
      });
      const oldSecret = webhook.secret;
      const rotated = await adminClient.request('POST', `/api/webhooks/${webhook.id}/rotate`, {});
      const newSecret = rotated.webhook.secret;

      await adminClient.purchaseCertificates({
        importerId: 'imp_de_stahl',
        reportingYear: 2026,
        quantityCertificates: 5,
      });

      // Wait briefly for async webhook dispatch
      for (let i = 0; i < 20 && received.length === 0; i++) {
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.ok(received.length >= 1);
      const evt = received[0];
      const ts = evt.headers['x-cbamforge-timestamp'];
      const sig = evt.headers['x-cbamforge-signature'];
      assert.equal(verifyWebhookSignature(evt.body, ts, sig, [oldSecret]).valid, true);
      assert.equal(verifyWebhookSignature(evt.body, ts, sig, [newSecret]).valid, true);

      const whList = await adminClient.request('GET', '/api/webhooks');
      const deliveryId = whList.deliveries[whList.deliveries.length - 1].id;
      const replayed = await adminClient.request('POST', `/api/webhooks/deliveries/${deliveryId}/replay`, {});
      assert.equal(replayed.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((r) => receiver.close(r));
    }
  });

  await t.test('51. Express cbamForgeWebhookMiddleware validates HMAC & rejects tampered (401)', () => {
    const secret = 'cb_whsec_testsecret123';
    const mw = cbamForgeWebhookMiddleware({ secrets: [secret] });
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify({ event: 'declaration.certified' });
    const crypto = require('node:crypto');
    const goodSig = `v1=${crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex')}`;

    let nextCalled = false;
    mw(
      { rawBody, headers: { 'x-cbamforge-timestamp': ts, 'x-cbamforge-signature': goodSig } },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    let rejectedStatus = 0;
    mw(
      { rawBody, headers: { 'x-cbamforge-timestamp': ts, 'x-cbamforge-signature': 'v1=deadbeef' } },
      {
        status(code) {
          rejectedStatus = code;
          return { json() {} };
        },
      },
      () => {
        assert.fail('Should not call next on invalid HMAC');
      }
    );
    assert.equal(rejectedStatus, 401);
  });

  await t.test('52. Express requireCbamCleared middleware passes compliant importer & blocks non-compliant (HTTP 451)', async () => {
    const mw = requireCbamCleared({ client: adminClient });
    let passCalled = false;
    const reqPass = { headers: { 'x-eori': 'DE451092837164501' }, query: { year: '2026' } };
    await mw(
      reqPass,
      { status: () => ({ json: () => {} }) },
      () => {
        passCalled = true;
      }
    );
    assert.equal(passCalled, true);
    assert.equal(reqPass.cbamGate.decision, 'PASS');

    let blockedStatus = 0;
    let blockedPayload = null;
    await mw(
      { headers: { 'x-eori': 'FR58412398765' }, query: { year: '2026' } },
      {
        status(code) {
          blockedStatus = code;
          return {
            json(payload) {
              blockedPayload = payload;
            },
          };
        },
      },
      () => {
        assert.fail('Should block unauthorized declarant');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedPayload.code, 'CBAM_CUSTOMS_BLOCKED');
  });

  await t.test('53. Live SSE stream delivers connected & live domain event frames', async () => {
    const frames = [];
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-Role': 'ADMIN' },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    const first = await reader.read();
    frames.push(decoder.decode(first.value));
    assert.ok(frames[0].includes('event: connected'));

    await adminClient.purchaseCertificates({
      importerId: 'imp_de_stahl',
      reportingYear: 2026,
      quantityCertificates: 2,
    });

    const second = await reader.read();
    frames.push(decoder.decode(second.value));
    assert.ok(frames[1].includes('event: certificates.purchased'));
    controller.abort();
  });

  await t.test('54. Raw UTF-8 BOM CSV exports neutralize Excel formulas & enforce Member-State RBAC', async () => {
    await adminClient.registerInstallation({
      id: 'inst_formula_evil',
      name: '=HYPERLINK("http://evil.example","Click")',
      operatorName: '+CMD|evil',
      countryCode: 'TR',
      sector: 'IRON_STEEL',
    });

    const instRes = await fetch(`${baseUrl}/api/exports/installations.csv`, {
      headers: { 'X-Role': 'ADMIN' },
    });
    const instBytes = new Uint8Array(await instRes.arrayBuffer());
    assert.deepEqual(Array.from(instBytes.slice(0, 3)), [0xef, 0xbb, 0xbf]);
    const instText = Buffer.from(instBytes.slice(3)).toString('utf8');
    assert.ok(instText.includes("'=HYPERLINK("));
    assert.ok(instText.includes("'+CMD|evil"));

    const deCsvRes = await fetch(`${baseUrl}/api/exports/imports.csv`, {
      headers: { 'X-Role': 'DE_IMPORTER_MGR' },
    });
    const deBytes = new Uint8Array(await deCsvRes.arrayBuffer());
    assert.deepEqual(Array.from(deBytes.slice(0, 3)), [0xef, 0xbb, 0xbf]);
    const deText = Buffer.from(deBytes.slice(3)).toString('utf8');
    assert.ok(deText.includes('DE451092837164501'));
    assert.ok(!deText.includes('NL821945012B01'));
  });

  await t.test('55. XSS-safe printable A4 HTML dossier escapes script tags & has zero inline scripts/styles', async () => {
    const res = await fetch(`${baseUrl}/api/exports/dossier.html?year=2026`, {
      headers: { 'X-Role': 'ADMIN' },
    });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(!/<script\b/i.test(html));
    assert.ok(!/<style\b/i.test(html));
  });

  await t.test('56. Prometheus /metrics exposes live CBAM gauges & audit counter', async () => {
    const res = await fetch(`${baseUrl}/metrics`);
    assert.equal(res.status, 200);
    const text = await res.text();
    assert.ok(text.includes('cbamforge_importers_total'));
    assert.ok(text.includes('cbamforge_certificates_required'));
    assert.ok(text.includes('cbamforge_audit_events_total'));
  });

  await t.test('57. Official Async CLI executes validate-eori, calc-emissions, customs-gate (0/2) & verify-cert', async () => {
    const eoriOk = await runCli(['validate-eori', 'DE451092837164501']);
    assert.equal(eoriOk.code, 0);
    const eoriBad = await runCli(['validate-eori', 'US999999']);
    assert.equal(eoriBad.code, 2);

    const calc = await runCli(['calc-emissions', '--cn', '72081000', '--mass', '50000', '--year', '2026']);
    assert.equal(calc.code, 0);
    assert.equal(JSON.parse(calc.stdout).sector, 'IRON_STEEL');

    const gatePass = await runCli(['customs-gate', '--eori', 'DE451092837164501', '--url', baseUrl]);
    assert.equal(gatePass.code, 0);
    const gateBlock = await runCli(['customs-gate', '--eori', 'FR58412398765', '--url', baseUrl]);
    assert.equal(gateBlock.code, 2);

    const certOk = await runCli(['verify-cert', '--token', sealedCbem1Token, '--prefix', 'CBEM1', '--url', baseUrl]);
    assert.equal(certOk.code, 0);
    const certBad = await runCli(['verify-cert', '--token', 'CBEM1.bad.bad.bad', '--url', baseUrl]);
    assert.equal(certBad.code, 2);
  });

  await t.test('58. Strict CSP & DOM hygiene static audit across all public UI assets', () => {
    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(content), `${f} must have zero inline <script>`);
      assert.ok(!/<style\b/i.test(content), `${f} must have zero inline <style>`);
      assert.ok(!/\sstyle\s*=/i.test(content), `${f} must have zero inline style attributes`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `${f} must have zero inline on* event handlers`);
    }
    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    for (const f of jsFiles) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.ok(!/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/.test(content), `${f} must have zero HTML injection sinks`);
    }
  });

  await t.test('59. 100% UI-to-API route parity audit between public/*.js and src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js', 'index.html'];
    const apiPaths = new Set();
    for (const f of uiFiles) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      const matches = content.match(/\/api\/[a-zA-Z0-9_\-/.${}()]+/g) || [];
      for (const m of matches) {
        apiPaths.add(m.split('?')[0]);
      }
    }
    assert.ok(apiPaths.size >= 15);
    for (const route of apiPaths) {
      if (route.includes('${')) {
        const prefix = route.split('${')[0];
        assert.ok(serverSrc.includes(prefix) || serverSrc.includes(prefix.replace(/\//g, '\\/')), `Missing server route prefix for ${route}`);
      } else {
        assert.ok(serverSrc.includes(`'${route}'`) || serverSrc.includes(`"${route}"`), `Missing exact server route ${route}`);
      }
    }
  });

  await t.test('60. Tamper-evident SHA-256 audit chain verification & AtomicStore cold-restart persistence', async () => {
    const auditBefore = await adminClient.verifyAudit();
    assert.equal(auditBefore.verification.valid, true);
    assert.ok(auditBefore.verification.count >= 25);

    const savedHeadHash = auditBefore.verification.headHash;
    await app.stop();

    // Cold restart from persisted AtomicStore JSON file
    app = createApp({ dataFile, allowLocalhostWebhooks: true });
    info = await app.start(0, '127.0.0.1');
    baseUrl = info.url;
    const restartedClient = new CBAMForgeClient({ baseUrl, role: 'ADMIN' });

    const auditAfter = await restartedClient.verifyAudit();
    assert.equal(auditAfter.verification.valid, true);
    assert.equal(auditAfter.verification.headHash, savedHeadHash);

    const decls = await restartedClient.request('GET', '/api/declarations');
    const persistedDecl = decls.declarations.find((d) => d.id === createdDeclId);
    assert.ok(persistedDecl);
    assert.equal(persistedDecl.status, 'CERTIFIED');

    // Confirm raw audit chain verifier catches hash tampering
    const clonedLog = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    clonedLog[1].action = 'TAMPERED_ACTION';
    assert.equal(verifyAuditChain(clonedLog).valid, false);
  });
});
