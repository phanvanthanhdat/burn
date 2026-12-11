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
  computeGtin14CheckDigit,
  validateGtin14,
  buildGs1DigitalLink,
  generateGs1QrSvg,
  validateCategoryAndCapacity,
  evaluateHazardousSubstances,
  evaluateCarbonFootprint,
  evaluateRecycledContent,
  evaluateRecyclingReport,
} = require('../src/battery-engine');
const { verifyAuditChain, validateOutboundUrl } = require('../src/security');
const {
  BatteryForgeClient,
  verifyCarbonCertificate,
  verifyRecycledCertificate,
  verifyPassportCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireBatteryPassportCleared,
  batteryForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.join(__dirname, '..');

function makeTempDataFile(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'batteryforge-test-'));
  return { dir, file: path.join(dir, name || 'batteryforge.json') };
}

async function reqJson(baseUrl, method, route, { apiKey = 'bp_admin_key', portalToken = null, body = null } = {}) {
  const headers = {};
  if (apiKey) headers['X-Api-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  const opts = { method, headers };
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
    opts.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, opts);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('BatteryForge — 60-Subtest Commercial EU 2023/1542 Verification Suite', async (t) => {
  const tmp = makeTempDataFile('state.json');
  const app = createApp({ dataFile: tmp.file, allowLocalhostWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  // Local mock webhook receiver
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
      res.end('{"received":true}');
    });
  });
  await new Promise((resolve) => hookServer.listen(0, '127.0.0.1', resolve));
  const hookPort = hookServer.address().port;

  t.after(async () => {
    await app.close();
    await new Promise((resolve) => hookServer.close(() => resolve()));
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint reports BatteryForge v1.0.0 and seeded EU 2023/1542 portfolio', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/health', { apiKey: null });
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.product, 'BatteryForge');
    assert.equal(r.json.version, '1.0.0');
    assert.equal(r.json.batteries, 4);
    assert.equal(r.json.partners, 3);
    assert.equal(r.json.passports, 2);
  });

  await t.test('02. GS1 GTIN-14 Mod-10 check-digit engine validates real GTINs and rejects corrupted digits', () => {
    assert.equal(computeGtin14CheckDigit('0426099123001'), 5);
    assert.equal(validateGtin14('04260991230015').valid, true);
    const badCheck = validateGtin14('04260991230019');
    assert.equal(badCheck.valid, false);
    assert.equal(badCheck.code, 'INVALID_GTIN14_CHECKSUM');
    const badLen = validateGtin14('12345');
    assert.equal(badLen.code, 'INVALID_GTIN14_FORMAT');
  });

  await t.test('03. GS1 Digital Link builder constructs canonical AI 01/21 and AI 01/10 URIs', () => {
    const ser = buildGs1DigitalLink({ gtin14: '04260991230015', serialNumber: 'SN-2026-01' });
    assert.equal(ser.digitalLinkUri, 'https://id.batteryforge.eu/01/04260991230015/21/SN-2026-01');
    const batch = buildGs1DigitalLink({ gtin14: '04260991230022', batchNumber: 'LOT-Q2' });
    assert.equal(batch.digitalLinkUri, 'https://id.batteryforge.eu/01/04260991230022/10/LOT-Q2');
    assert.throws(() => buildGs1DigitalLink({ gtin14: '04260991230015' }), /MISSING_GS1_IDENTIFIER|required/);
  });

  await t.test('04. Pure-JS SVG QR generator produces deterministic, CSP-safe SVG without scripts', () => {
    const svg1 = generateGs1QrSvg('https://id.batteryforge.eu/01/04260991230015/21/DE-EV-2026-0001');
    const svg2 = generateGs1QrSvg('https://id.batteryforge.eu/01/04260991230015/21/DE-EV-2026-0001');
    assert.equal(svg1, svg2);
    assert.ok(svg1.startsWith('<svg '));
    assert.ok(svg1.includes('<rect '));
    assert.ok(!svg1.includes('<script'));
  });

  await t.test('05. EU 2023/1542 Art. 3 category validator enforces >2 kWh rule for INDUSTRIAL_GT_2KWH', () => {
    assert.equal(validateCategoryAndCapacity('EV', 82000).passportMandatory, true);
    assert.equal(validateCategoryAndCapacity('LMT', 720).passportMandatory, true);
    assert.equal(validateCategoryAndCapacity('PORTABLE', 15).passportMandatory, false);
    const badInd = validateCategoryAndCapacity('INDUSTRIAL_GT_2KWH', 1800);
    assert.equal(badInd.valid, false);
    assert.equal(badInd.code, 'INDUSTRIAL_CAPACITY_BELOW_2KWH');
  });

  await t.test('06. Art. 6 Hazardous Substance engine enforces 5 ppm Hg ban and Portable Cd/Pb limits + Art. 13(5) symbols', () => {
    const hgBad = evaluateHazardousSubstances({ category: 'EV', mercuryPpm: 6, cadmiumPpm: 0, leadPpm: 0 });
    assert.equal(hgBad.compliant, false);
    assert.equal(hgBad.violations[0].code, 'HAZARDOUS_HG_LIMIT_EXCEEDED');
    assert.equal(hgBad.violations[0].nonWaivable, true);
    const portBad = evaluateHazardousSubstances({ category: 'PORTABLE', mercuryPpm: 0, cadmiumPpm: 25, leadPpm: 150 });
    assert.equal(portBad.compliant, false);
    assert.equal(portBad.violations.length, 2);
    assert.ok(portBad.mandatoryChemicalSymbols.includes('Cd'));
    assert.ok(portBad.mandatoryChemicalSymbols.includes('Pb'));
    const evLeadLabel = evaluateHazardousSubstances({ category: 'EV', mercuryPpm: 0, cadmiumPpm: 0, leadPpm: 50 });
    assert.equal(evLeadLabel.compliant, true);
    assert.deepEqual(evLeadLabel.mandatoryChemicalSymbols, ['Pb']);
  });

  await t.test('07. Art. 7 Annex II Carbon Footprint uses exact BigInt half-up math and assigns Class A-E', () => {
    const clsA = evaluateCarbonFootprint({
      category: 'INDUSTRIAL_GT_2KWH',
      ratedCapacityWh: 250000,
      rawMaterialGrams: 6800000,
      manufacturingGrams: 3900000,
      distributionGrams: 600000,
      endOfLifeGrams: 700000,
    });
    assert.equal(clsA.intensityGramsPerKwh, '48000');
    assert.equal(clsA.performanceClass, 'A');
    assert.equal(clsA.compliant, true);

    const clsE = evaluateCarbonFootprint({
      category: 'LMT',
      ratedCapacityWh: 720,
      rawMaterialGrams: 48000,
      manufacturingGrams: 30000,
      distributionGrams: 3960,
      endOfLifeGrams: 3000,
    });
    assert.equal(clsE.intensityGramsPerKwh, '118000');
    assert.equal(clsE.performanceClass, 'E');
    assert.equal(clsE.compliant, false);
    assert.equal(clsE.violations[0].code, 'CARBON_THRESHOLD_EXCEEDED');
  });

  await t.test('08. Art. 8 Recycled Content handles LFP (0 Co/Ni) cleanly and enforces Phase 1 (2031) vs Phase 2 (2036)', () => {
    const lfp = evaluateRecycledContent({
      phase: 'PHASE_1_2031',
      cobaltTotalGrams: 0,
      cobaltRecycledGrams: 0,
      lithiumTotalGrams: 10000,
      lithiumRecycledGrams: 800,
      nickelTotalGrams: 0,
      nickelRecycledGrams: 0,
    });
    assert.equal(lfp.compliant, true);
    assert.equal(lfp.metals.cobalt.status, 'NOT_PRESENT');
    assert.equal(lfp.metals.lithium.shareBps, 800);

    const p2Fail = evaluateRecycledContent({
      phase: 'PHASE_2_2036',
      cobaltTotalGrams: 10000,
      cobaltRecycledGrams: 2000, // 20% < 26% Phase 2 target
      lithiumTotalGrams: 10000,
      lithiumRecycledGrams: 1000, // 10% < 12% Phase 2 target
      nickelTotalGrams: 10000,
      nickelRecycledGrams: 1000, // 10% < 15% Phase 2 target
    });
    assert.equal(p2Fail.compliant, false);
    assert.equal(p2Fail.violations.length, 3);
  });

  await t.test('09. Art. 8 Recycled Content rejects impossible recycled > total mass with HTTP 422 semantics', () => {
    assert.throws(
      () => evaluateRecycledContent({ lithiumTotalGrams: 100, lithiumRecycledGrams: 150 }),
      (err) => err.status === 422 && err.code === 'RECYCLED_EXCEEDS_TOTAL_MASS'
    );
  });

  await t.test('10. Art. 71 Annex XII Recycling Efficiency engine enforces 2025/2030 efficiency and 2027/2031 metal recovery', () => {
    const pass2027 = evaluateRecyclingReport({
      wasteChemistry: 'LI_ION',
      targetYear: 2027,
      inputMassGrams: 100000,
      recoveredOutputMassGrams: 68000, // 68% >= 65%
      materialRecoveryBps: { cobalt: 9200, copper: 9100, nickel: 9000, lithium: 5500 },
    });
    assert.equal(pass2027.compliant, true);

    const fail2031 = evaluateRecyclingReport({
      wasteChemistry: 'LI_ION',
      targetYear: 2031,
      inputMassGrams: 100000,
      recoveredOutputMassGrams: 68000, // 68% < 70%
      materialRecoveryBps: { cobalt: 9200, lithium: 5500 }, // Co < 95%, Li < 80%
    });
    assert.equal(fail2031.compliant, false);
    assert.equal(fail2031.violations.length, 3);
  });

  await t.test('11. Overview KPIs show 2/4 passing EU Market Gate out of the box', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview?year=2026');
    assert.equal(r.status, 200);
    assert.equal(r.json.kpis.totalBatteries, 4);
    assert.equal(r.json.kpis.marketGatePassed, 2);
    assert.equal(r.json.kpis.marketGateBlocked, 2);
    assert.equal(r.json.kpis.certifiedPassports, 2);
  });

  await t.test('12. EV NMC811 (DE) passes Market Gate and BPCF1/BPRC1/BPDP1 verify offline against JWKS', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/market?ubi=BPP-2026-DE-EV-01');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.gateStatus, 'PASS');

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const carbons = (await reqJson(baseUrl, 'GET', '/api/carbon')).json.declarations;
    const recycleds = (await reqJson(baseUrl, 'GET', '/api/recycled')).json.declarations;
    const passports = (await reqJson(baseUrl, 'GET', '/api/passports')).json.passports;

    const c1 = carbons.find((x) => x.batteryId === 'bat_ev_nmc_01');
    const r1 = recycleds.find((x) => x.batteryId === 'bat_ev_nmc_01');
    const p1 = passports.find((x) => x.batteryId === 'bat_ev_nmc_01');

    assert.equal(verifyCarbonCertificate(c1.certificate.token, jwks).valid, true);
    assert.equal(verifyRecycledCertificate(r1.certificate.token, jwks).valid, true);
    assert.equal(verifyPassportCertificate(p1.certificate.token, jwks).valid, true);
  });

  await t.test('13. LMT E-Bike Pack (118 kgCO2e/kWh) is blocked by Art. 7(3) ceiling and cannot compile passport', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/market?ubi=BPP-2026-FR-LMT-03');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.gateStatus, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'CARBON_THRESHOLD_EXCEEDED'));

    const compile = await reqJson(baseUrl, 'POST', '/api/passports', {
      apiKey: 'bp_engineer_key',
      body: { batteryId: 'bat_lmt_ebike_03' },
    });
    assert.equal(compile.status, 409);
    assert.equal(compile.json.code, 'CARBON_THRESHOLD_EXCEEDED');
  });

  await t.test('14. Administrative waivers strictly forbid waiving CARBON_THRESHOLD_EXCEEDED or HAZARDOUS_HG_LIMIT_EXCEEDED', async () => {
    const wCarbon = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'bp_engineer_key',
      body: { batteryId: 'bat_lmt_ebike_03', blockerCode: 'CARBON_THRESHOLD_EXCEEDED', justification: 'Attempt bypass' },
    });
    assert.equal(wCarbon.status, 409);
    assert.equal(wCarbon.json.code, 'NON_WAIVABLE_STATUTORY_VIOLATION');

    const wHg = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'bp_engineer_key',
      body: { batteryId: 'bat_lmt_ebike_03', blockerCode: 'HAZARDOUS_HG_LIMIT_EXCEEDED', justification: 'Attempt Hg bypass' },
    });
    assert.equal(wHg.status, 409);
    assert.equal(wHg.json.code, 'NON_WAIVABLE_STATUTORY_VIOLATION');
  });

  await t.test('15. Dual-Control SoD blocks self-certification of Nordic EV Carbon/Recycled/Passport and clears via second approver', async () => {
    // Seeded Nordic declarations were submitted by Sofia (LCA_ANALYST); engineer certifies carbon & recycled
    const cCert = await reqJson(baseUrl, 'POST', '/api/carbon/cfd_ev_nordic_04/certify', { apiKey: 'bp_engineer_key', body: {} });
    assert.equal(cCert.status, 200);
    assert.equal(cCert.json.status, 'CERTIFIED');

    const rCert = await reqJson(baseUrl, 'POST', '/api/recycled/rcd_ev_nordic_04/certify', { apiKey: 'bp_engineer_key', body: {} });
    assert.equal(rCert.status, 200);
    assert.equal(rCert.json.status, 'CERTIFIED');

    // Engineer compiles passport -> self-certify MUST fail 409
    const compiled = await reqJson(baseUrl, 'POST', '/api/passports', {
      apiKey: 'bp_engineer_key',
      body: { batteryId: 'bat_ev_nordic_04' },
    });
    assert.equal(compiled.status, 201);

    const selfCert = await reqJson(baseUrl, 'POST', `/api/passports/${compiled.json.id}/certify`, {
      apiKey: 'bp_engineer_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_CERTIFICATION_FORBIDDEN');

    // Director certifies passport -> BPDP1 sealed & Market Gate PASS!
    const dirCert = await reqJson(baseUrl, 'POST', `/api/passports/${compiled.json.id}/certify`, {
      apiKey: 'bp_director_key',
      body: {},
    });
    assert.equal(dirCert.status, 200);
    assert.equal(dirCert.json.status, 'CERTIFIED');

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/market?ubi=BPP-2026-SE-EV-04');
    assert.equal(gate.json.gateStatus, 'PASS');
  });

  await t.test('16. Annex XIII Tier-1 Public QR endpoint exposes carbon & recycled % with ZERO supplier/BMS/dismantling leakage', async () => {
    const pub = await reqJson(baseUrl, 'GET', '/api/public/passports/BPP-2026-DE-EV-01', { apiKey: null });
    assert.equal(pub.status, 200);
    assert.equal(pub.json.accessTier, 'PUBLIC');
    assert.equal(pub.json.carbonFootprint.performanceClass, 'B');
    assert.equal(pub.json.recycledContentSharesPct.cobalt, '20.00');
    assert.equal(pub.json.supplierId, undefined);
    assert.equal(pub.json.dismantling, undefined);
    assert.equal(pub.json.bmsDiagnostics, undefined);
    assert.equal(pub.json.manufacturerEori, undefined);
  });

  await t.test('17. Public GS1 QR SVG endpoint returns image/svg+xml without auth', async () => {
    const res = await fetch(`${baseUrl}/api/public/qr/BPP-2026-DE-EV-01`);
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('content-type').includes('image/svg+xml'));
    const body = await res.text();
    assert.ok(body.startsWith('<svg '));
    assert.ok(!body.includes('<script'));
  });

  await t.test('18. Annex XIII Tier-3 internal dossier exposes full supplier, EORI, and due diligence to authorized staff', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/batteries/BPP-2026-DE-EV-01/dossier', { apiKey: 'bp_auditor_key' });
    assert.equal(r.status, 200);
    assert.equal(r.json.accessTier, 'NOTIFIED_BODY');
    assert.equal(r.json.supplierId, 'prt_cell_dach');
    assert.equal(r.json.manufacturerEori, 'DE8492017462910');
    assert.ok(r.json.dismantling.manualRef);
  });

  await t.test('19. Art. 14 BMS Telemetry detects Second-Life Repurposing (70-80% SoH) and EOL Recycling (<60% or thermal runaway)', async () => {
    // Register a test battery for BMS degradation testing
    const reg = await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_engineer_key',
      body: {
        ubi: 'BPP-2026-DE-BESS-BMS',
        modelName: 'BMS Degradation Test Rack',
        category: 'INDUSTRIAL_GT_2KWH',
        chemistry: 'LFP',
        ratedCapacityWh: 100000,
        gtin14: '04260991230015',
        serialNumber: 'DE-BMS-99',
        regionCode: 'DACH',
        notifiedBodyVerified: true,
      },
    });
    assert.equal(reg.status, 201);

    // Drop remaining capacity to 75% -> Second-Life Eligible
    const sl = await reqJson(baseUrl, 'POST', `/api/batteries/${reg.json.id}/bms`, {
      apiKey: 'bp_engineer_key',
      body: { remainingCapacityWh: 75000, fullCycleCount: 2800, roundTripEfficiencyBps: 8800 },
    });
    assert.equal(sl.status, 200);
    assert.equal(sl.json.sohBps, 7500);
    assert.equal(sl.json.secondLifeEligible, true);
    assert.equal(sl.json.eolRecyclingRequired, false);

    // Thermal runaway event -> Mandatory EOL Recycling & Gate Blocked
    const eol = await reqJson(baseUrl, 'POST', `/api/batteries/${reg.json.id}/bms`, {
      apiKey: 'bp_engineer_key',
      body: { thermalRunawayEvents: 1, status: 'WASTE' },
    });
    assert.equal(eol.status, 200);
    assert.equal(eol.json.eolRecyclingRequired, true);
    const gate = await reqJson(baseUrl, 'GET', `/api/gate/market?batteryId=${reg.json.id}`);
    assert.ok(gate.json.blockers.some((b) => b.code === 'BATTERY_EOL_RECYCLING_REQUIRED'));
  });

  await t.test('20. BMS rejects impossible remainingCapacityWh > ratedCapacityWh with HTTP 422', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/batteries/bat_ev_nmc_01/bms', {
      apiKey: 'bp_engineer_key',
      body: { remainingCapacityWh: 999999 },
    });
    assert.equal(r.status, 422);
    assert.equal(r.json.code, 'REMAINING_EXCEEDS_RATED');
  });

  await t.test('21. Dual-Control Waiver (BPWA1) clears non-statutory DUE_DILIGENCE_UNVERIFIED blocker and blocks self-approval', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_engineer_key',
      body: {
        ubi: 'BPP-2026-DE-WAIV-01',
        modelName: 'Transitional DD Test Pack',
        category: 'PORTABLE',
        chemistry: 'LFP',
        ratedCapacityWh: 50,
        gtin14: '04260991230022',
        serialNumber: 'DE-WAIV-01',
        regionCode: 'DACH',
        notifiedBodyVerified: false,
      },
    });
    assert.equal(reg.status, 201);

    const c = await reqJson(baseUrl, 'POST', '/api/carbon', {
      apiKey: 'bp_lca_key',
      body: { batteryId: reg.json.id, rawMaterialGrams: 1500, manufacturingGrams: 1000, distributionGrams: 100, endOfLifeGrams: 100 },
    });
    await reqJson(baseUrl, 'POST', `/api/carbon/${c.json.id}/certify`, { apiKey: 'bp_director_key', body: {} });
    const rc = await reqJson(baseUrl, 'POST', '/api/recycled', {
      apiKey: 'bp_lca_key',
      body: { batteryId: reg.json.id, lithiumTotalGrams: 100, lithiumRecycledGrams: 10 },
    });
    await reqJson(baseUrl, 'POST', `/api/recycled/${rc.json.id}/certify`, { apiKey: 'bp_director_key', body: {} });

    const gateBefore = await reqJson(baseUrl, 'GET', `/api/gate/market?batteryId=${reg.json.id}`);
    assert.equal(gateBefore.json.gateStatus, 'BLOCKED');
    assert.ok(gateBefore.json.blockers.some((b) => b.code === 'DUE_DILIGENCE_UNVERIFIED'));

    const reqW = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'bp_engineer_key',
      body: { batteryId: reg.json.id, blockerCode: 'DUE_DILIGENCE_UNVERIFIED', justification: 'Audit scheduled next month' },
    });
    assert.equal(reqW.status, 201);

    const selfApp = await reqJson(baseUrl, 'POST', `/api/waivers/${reqW.json.id}/approve`, { apiKey: 'bp_engineer_key', body: {} });
    assert.equal(selfApp.status, 409);

    const appW = await reqJson(baseUrl, 'POST', `/api/waivers/${reqW.json.id}/approve`, { apiKey: 'bp_director_key', body: {} });
    assert.equal(appW.status, 200);

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyWaiverCertificate(appW.json.certificate.token, jwks).valid, true);

    const gateAfter = await reqJson(baseUrl, 'GET', `/api/gate/market?batteryId=${reg.json.id}`);
    assert.equal(gateAfter.json.gateStatus, 'PASS');

    // Revoking waiver re-blocks gate
    await reqJson(baseUrl, 'POST', `/api/waivers/${reqW.json.id}/revoke`, { apiKey: 'bp_director_key', body: { reason: 'Expired' } });
    const gateRevoked = await reqJson(baseUrl, 'GET', `/api/gate/market?batteryId=${reg.json.id}`);
    assert.equal(gateRevoked.json.gateStatus, 'BLOCKED');
  });

  await t.test('22. Market Surveillance Region Freeze returns HTTP 423 and blocks Market Gate until lifted', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'bp_director_key',
      body: { regionCode: 'DACH', frozen: true, reason: 'KBA Germany recall inquiry' },
    });
    assert.equal(frz.status, 200);
    assert.equal(frz.json.frozen, true);

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/market?ubi=BPP-2026-DE-EV-01');
    assert.equal(gate.json.gateStatus, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'MARKET_SURVEILLANCE_FREEZE_ACTIVE'));

    const writeBlocked = await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_engineer_key',
      body: {
        ubi: 'BPP-2026-DE-FROZEN',
        category: 'EV',
        ratedCapacityWh: 60000,
        gtin14: '04260991230015',
        serialNumber: 'DE-FRZ-1',
        regionCode: 'DACH',
      },
    });
    assert.equal(writeBlocked.status, 423);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'bp_director_key',
      body: { regionCode: 'DACH', frozen: false },
    });
    const gateOk = await reqJson(baseUrl, 'GET', '/api/gate/market?ubi=BPP-2026-DE-EV-01');
    assert.equal(gateOk.json.gateStatus, 'PASS');
  });

  let latestRadarToken = null;
  await t.test('23. Posture Radar issues BPPS1 Ed25519 certificate and enforces 24h cooldown (HTTP 429)', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', { apiKey: 'bp_director_key', body: { reportingYear: 2026 } });
    assert.equal(r1.status, 201);
    latestRadarToken = r1.json.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyRadarCertificate(latestRadarToken, jwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', { apiKey: 'bp_director_key', body: { reportingYear: 2026 } });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('24. Dual-key Ed25519 JWKS rotation preserves verification of older certificates while issuing new kid', async () => {
    const beforeJwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(beforeJwks.keys.length, 1);

    const rotated = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: 'bp_director_key', body: {} });
    assert.equal(rotated.status, 200);
    assert.equal(rotated.json.keys.length, 2);
    assert.notEqual(rotated.json.keys[0].kid, beforeJwks.keys[0].kid);

    // Old BPPS1 cert still verifies against dual-key JWKS!
    assert.equal(verifyRadarCertificate(latestRadarToken, rotated.json).valid, true);
  });

  await t.test('25. 10-Year AES-256-GCM AAD Vault encrypts, decrypts, rotates KEK, detects tamper (422), enforces legal hold (409) & shreds (410)', async () => {
    // Store non-hold doc
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: 'bp_director_key',
      body: {
        partnerId: 'prt_cell_dach',
        batteryId: 'bat_ev_nmc_01',
        regionCode: 'DACH',
        docType: 'LCA_AUDIT_REPORT',
        title: 'ISO 14040 Cell Manufacturing LCA Verification',
        content: 'PEFCR_SCORE=64.0_KG_KWH;AUDITOR=TUV_SUD;CONFIDENTIAL_BOM_HASH=abc123',
        legalHold: false,
      },
    });
    assert.equal(stored.status, 201);

    // Rotate Master KEK zero-downtime
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: 'bp_director_key', body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedPartnerDeks >= 1);

    // Decrypt after KEK rotation succeeds
    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${stored.json.id}/decrypt`, { apiKey: 'bp_director_key', body: {} });
    assert.equal(dec.status, 200);
    assert.ok(dec.json.content.includes('PEFCR_SCORE=64.0'));

    // Seeded Art. 38(3) 10-yr legal hold doc blocks shredding with 409
    const shredHeld = await reqJson(baseUrl, 'POST', '/api/vault/vdoc_ev_cell_01/shred', { apiKey: 'bp_director_key', body: {} });
    assert.equal(shredHeld.status, 409);
    assert.equal(shredHeld.json.code, 'LEGAL_HOLD_ACTIVE');

    // Tamper ciphertext in state -> decrypt returns 422 VAULT_TAMPER_DETECTED
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === stored.json.id);
    const origCt = rawDoc.ctHex;
    rawDoc.ctHex = (origCt[0] === '0' ? 'f' : '0') + origCt.slice(1);
    const tampered = await reqJson(baseUrl, 'POST', `/api/vault/${stored.json.id}/decrypt`, { apiKey: 'bp_director_key', body: {} });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rawDoc.ctHex = origCt;

    // Shred unheld doc -> 200, subsequent decrypt -> 410 GONE
    const shredOk = await reqJson(baseUrl, 'POST', `/api/vault/${stored.json.id}/shred`, { apiKey: 'bp_director_key', body: {} });
    assert.equal(shredOk.status, 200);
    assert.equal(shredOk.json.shredded, true);

    const decGone = await reqJson(baseUrl, 'POST', `/api/vault/${stored.json.id}/decrypt`, { apiKey: 'bp_director_key', body: {} });
    assert.equal(decGone.status, 410);
    assert.equal(decGone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('26. Zero-Leakage Cell Supplier Portal isolates cross-supplier batteries (403) and accepts assigned declarations', async () => {
    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_sup_dach', pin: '202691' },
    });
    assert.equal(login.status, 200);
    assert.ok(login.json.token.startsWith('BPPP1.'));

    // Session only shows DACH supplier's batteries, NOT Nordic supplier's battery
    const sess = await reqJson(baseUrl, 'GET', '/api/portal/session', { apiKey: null, portalToken: login.json.token });
    assert.equal(sess.status, 200);
    assert.ok(sess.json.assignedBatteries.every((b) => b.id !== 'bat_ev_nordic_04'));

    // Cross-supplier Tier-2 passport access blocked with 403
    const cross = await reqJson(baseUrl, 'GET', '/api/portal/passport/BPP-2026-SE-EV-04', {
      apiKey: null,
      portalToken: login.json.token,
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'PARTNER_ISOLATION_FORBIDDEN');

    // Cross-supplier declaration submission blocked with 403
    const crossDecl = await reqJson(baseUrl, 'POST', '/api/portal/declarations', {
      apiKey: null,
      portalToken: login.json.token,
      body: { batteryId: 'bat_ev_nordic_04', declarationType: 'CARBON', rawMaterialGrams: 1, manufacturingGrams: 1, distributionGrams: 1, endOfLifeGrams: 1 },
    });
    assert.equal(crossDecl.status, 403);
  });

  await t.test('27. Zero-Leakage Authorized Recycler Portal reads Annex XIII Tier-2 dismantling data, submits Art. 71 report, and honors instant JTI revocation', async () => {
    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_rec_benelux', pin: '912026' },
    });
    assert.equal(login.status, 200);

    // Recycler gets Annex XIII Tier-2 (dismantling + BMS diagnostics, ZERO supplierId)
    const tier2 = await reqJson(baseUrl, 'GET', '/api/portal/passport/BPP-2026-DE-EV-01', {
      apiKey: null,
      portalToken: login.json.token,
    });
    assert.equal(tier2.status, 200);
    assert.equal(tier2.json.accessTier, 'LEGITIMATE_INTEREST');
    assert.ok(tier2.json.dismantling.extinguishingAgent);
    assert.ok(tier2.json.bmsDiagnostics.sohBps > 0);
    assert.equal(tier2.json.supplierId, undefined);

    // Recycler submits Art. 71 report via portal
    const recSub = await reqJson(baseUrl, 'POST', '/api/portal/recycling', {
      apiKey: null,
      portalToken: login.json.token,
      body: {
        batteryId: 'bat_ev_nmc_01',
        wasteChemistry: 'LI_ION',
        targetYear: 2027,
        inputMassGrams: 5000000,
        recoveredOutputMassGrams: 3750000,
        materialRecoveryBps: { cobalt: 9300, copper: 9400, nickel: 9200, lithium: 6100 },
      },
    });
    assert.equal(recSub.status, 201);
    assert.equal(recSub.json.compliant, true);

    // Instant JTI revocation invalidates token with 401
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: 'bp_director_key',
      body: { jti: login.json.jti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/session', {
      apiKey: null,
      portalToken: login.json.token,
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('28. 6-Role Region-Scoped RBAC isolates DACH_PLANT_MGR from NORDIC/BENELUX batteries & exports and blocks AUDITOR writes', async () => {
    const dachList = await reqJson(baseUrl, 'GET', '/api/batteries', { apiKey: 'bp_dach_key' });
    assert.equal(dachList.status, 200);
    assert.ok(dachList.json.batteries.every((b) => b.regionCode === 'DACH'));

    const dachCross = await reqJson(baseUrl, 'GET', '/api/gate/market?ubi=BPP-2026-SE-EV-04', { apiKey: 'bp_dach_key' });
    assert.equal(dachCross.status, 403);
    assert.equal(dachCross.json.code, 'REGION_SCOPE_FORBIDDEN');

    const audWrite = await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_auditor_key',
      body: { ubi: 'BPP-AUD', category: 'EV', ratedCapacityWh: 50000, gtin14: '04260991230015', serialNumber: 'A1' },
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.code, 'FORBIDDEN_ROLE');

    // DACH CSV export must not leak NORDIC UBI
    const dachCsv = await reqJson(baseUrl, 'GET', '/api/exports/passports.csv', { apiKey: 'bp_dach_key' });
    assert.equal(dachCsv.status, 200);
    assert.ok(dachCsv.text.includes('BPP-2026-DE-EV-01'));
    assert.ok(!dachCsv.text.includes('BPP-2026-SE-EV-04'));
  });

  await t.test('29. Prototype pollution defense rejects __proto__, constructor, and prototype JSON keys with HTTP 400', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/tools/validate-gtin', {
      body: '{"gtin14":"04260991230015","__proto__":{"polluted":true}}',
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('30. Hardened protocol-first SSRF guard blocks file://, private IPs, metadata, obfuscated IPv4, and IPv4-mapped IPv6', () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f.0.0.1/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/computeMetadata').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:7f00:1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.partner.eu/batteryforge').allowed, true);
  });

  await t.test('31. Live Dual-Secret Rotating HMAC Webhooks deliver, rotate with grace verification, and replay cleanly', async () => {
    const createWh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: 'bp_director_key',
      body: { name: 'Local ERP Receiver', url: `http://127.0.0.1:${hookPort}/hook`, events: ['*'] },
    });
    assert.equal(createWh.status, 201);
    const oldSecret = createWh.json.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${createWh.json.id}/rotate`, {
      apiKey: 'bp_director_key',
      body: {},
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;

    // Trigger domain event via BMS update
    await reqJson(baseUrl, 'POST', '/api/batteries/bat_ev_nmc_01/bms', {
      apiKey: 'bp_engineer_key',
      body: { fullCycleCount: 50 },
    });
    assert.ok(receivedHooks.length >= 1);
    const last = receivedHooks[receivedHooks.length - 1];
    assert.equal(
      verifyWebhookSignature({
        rawBody: last.rawBody,
        timestamp: last.headers['x-batteryforge-timestamp'],
        signatureHeader: last.headers['x-batteryforge-signature'],
        secret: newSecret,
      }),
      true
    );
    assert.equal(
      verifyWebhookSignature({
        rawBody: last.rawBody,
        timestamp: last.headers['x-batteryforge-timestamp'],
        signatureHeader: last.headers['x-batteryforge-signature'],
        secret: oldSecret,
      }),
      true
    );

    // Replay delivery
    const whList = (await reqJson(baseUrl, 'GET', '/api/webhooks')).json;
    const deliveryId = whList.deliveries[whList.deliveries.length - 1].id;
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, {
      apiKey: 'bp_director_key',
      body: {},
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.status, 'DELIVERED');
  });

  await t.test('32. Live SSE /api/events stream emits connected frame and real-time domain events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-Api-Key': 'bp_admin_key' },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    const chunkText = new TextDecoder().decode(first.value);
    assert.ok(chunkText.includes('event: connected'));
    controller.abort();
  });

  await t.test('33. Raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) CSV exports neutralize Excel formula injection', async () => {
    // Register a battery with formula-injection payload in modelName
    await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_engineer_key',
      body: {
        ubi: 'BPP-2026-DE-CSV-01',
        modelName: '=HYPERLINK("http://evil.test","Click")',
        category: 'PORTABLE',
        chemistry: 'LFP',
        ratedCapacityWh: 40,
        gtin14: '04260991230039',
        serialNumber: 'DE-CSV-01',
        regionCode: 'DACH',
      },
    });

    const rawRes = await fetch(`${baseUrl}/api/exports/passports.csv`, {
      headers: { 'X-Api-Key': 'bp_admin_key' },
    });
    assert.equal(rawRes.status, 200);
    const bytes = new Uint8Array(await rawRes.arrayBuffer());
    assert.equal(bytes[0], 0xef);
    assert.equal(bytes[1], 0xbb);
    assert.equal(bytes[2], 0xbf);
    const decoded = Buffer.from(bytes.slice(3)).toString('utf8');
    assert.ok(decoded.includes("'=HYPERLINK("));
  });

  await t.test('34. Carbon and Recycled CSV exports carry raw UTF-8 BOM wire bytes', async () => {
    for (const route of ['/api/exports/carbon.csv', '/api/exports/recycled.csv']) {
      const res = await fetch(`${baseUrl}${route}`, { headers: { 'X-Api-Key': 'bp_admin_key' } });
      assert.equal(res.status, 200);
      const bytes = new Uint8Array(await res.arrayBuffer());
      assert.equal(bytes[0], 0xef);
      assert.equal(bytes[1], 0xbb);
      assert.equal(bytes[2], 0xbf);
    }
  });

  await t.test('35. DIN SPEC 99100 / EU Annex XIII JSON-LD export emits valid W3C credentials context', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/exports/passport/BPP-2026-DE-EV-01.jsonld');
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.json['@context']));
    assert.equal(r.json.uniqueBatteryIdentifier, 'BPP-2026-DE-EV-01');
    assert.equal(r.json.euConformity.marketGateStatus, 'PASS');
    assert.ok(r.json.euConformity.certificateToken.startsWith('BPDP1.'));
  });

  await t.test('36. Printable A4 EU Declaration of Conformity HTML escapes XSS payloads cleanly', async () => {
    await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_engineer_key',
      body: {
        ubi: 'BPP-2026-DE-XSS-01',
        modelName: '<script>alert(1)</script>SafePack',
        category: 'PORTABLE',
        chemistry: 'LFP',
        ratedCapacityWh: 30,
        gtin14: '04260991230046',
        serialNumber: 'DE-XSS-01',
        regionCode: 'DACH',
      },
    });
    const htmlRes = await reqJson(baseUrl, 'GET', '/api/exports/eu-doc.html?year=2026');
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;SafePack'));
    assert.ok(!htmlRes.text.includes('<script>alert(1)</script>'));
  });

  await t.test('37. Prometheus /metrics endpoint exposes real-time BatteryForge compliance gauges', async () => {
    const res = await reqJson(baseUrl, 'GET', '/metrics', { apiKey: null });
    assert.equal(res.status, 200);
    assert.ok(res.text.includes('batteryforge_batteries_total'));
    assert.ok(res.text.includes('batteryforge_gate_passed_total'));
    assert.ok(res.text.includes('batteryforge_passports_certified_total'));
  });

  await t.test('38. Official BatteryForgeClient SDK communicates cleanly with live API', async () => {
    const client = new BatteryForgeClient({ baseUrl, apiKey: 'bp_admin_key' });
    const health = await client.getHealth();
    assert.equal(health.product, 'BatteryForge');
    const gate = await client.getMarketGate({ ubi: 'BPP-2026-DE-EV-01' });
    assert.equal(gate.gateStatus, 'PASS');
  });

  await t.test('39. Express requireBatteryPassportCleared middleware allows PASS and blocks non-compliant packs with HTTP 451', async () => {
    const client = new BatteryForgeClient({ baseUrl, apiKey: 'bp_admin_key' });
    const mw = requireBatteryPassportCleared({ client });

    let nextCalled = false;
    await mw(
      { params: { ubi: 'BPP-2026-DE-EV-01' } },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    let blockedStatus = null;
    let blockedBody = null;
    await mw(
      { params: { ubi: 'BPP-2026-FR-LMT-03' } },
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
        assert.fail('Should not call next for blocked battery');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.code, 'BATTERY_MARKET_GATE_BLOCKED');
  });

  await t.test('40. Express batteryForgeWebhookMiddleware rejects forged HMAC signatures with HTTP 401', () => {
    const mw = batteryForgeWebhookMiddleware({ secret: 'bp_whsec_test_secret' });
    let status = null;
    mw(
      {
        rawBody: '{"event":"test"}',
        headers: {
          'x-batteryforge-timestamp': String(Math.floor(Date.now() / 1000)),
          'x-batteryforge-signature': 'v1=deadbeef',
        },
      },
      {
        status(code) {
          status = code;
          return { json: () => {} };
        },
      },
      () => assert.fail('Should not pass forged webhook')
    );
    assert.equal(status, 401);
  });

  await t.test('41. Official Async CLI executes status, validate-gtin, calc-carbon, and calc-recycled', async () => {
    const cli = path.join(PRODUCT_DIR, 'bin', 'batteryforge.js');
    const st = await execFileAsync(process.execPath, [cli, 'status', `--url=${baseUrl}`]);
    assert.ok(JSON.parse(st.stdout).health.ok);

    const gtinOk = await execFileAsync(process.execPath, [cli, 'validate-gtin', '04260991230015']);
    assert.equal(JSON.parse(gtinOk.stdout).valid, true);

    const carb = await execFileAsync(process.execPath, [
      cli,
      'calc-carbon',
      '--category=EV',
      '--wh=82000',
      '--raw=3148000',
      '--mfg=1680000',
      '--dist=180000',
      '--eol=240000',
    ]);
    assert.equal(JSON.parse(carb.stdout).performanceClass, 'B');

    const rec = await execFileAsync(process.execPath, [
      cli,
      'calc-recycled',
      '--phase=PHASE_1_2031',
      '--co-total=1000',
      '--co-rec=200',
      '--li-total=1000',
      '--li-rec=80',
    ]);
    assert.equal(JSON.parse(rec.stdout).compliant, true);
  });

  await t.test('42. CLI market-gate exits 0 for PASS, exits 2 for BLOCKED, and verify-cert validates BPPS1', async () => {
    const cli = path.join(PRODUCT_DIR, 'bin', 'batteryforge.js');
    const passRes = await execFileAsync(process.execPath, [
      cli,
      'market-gate',
      '--ubi=BPP-2026-DE-EV-01',
      `--url=${baseUrl}`,
    ]);
    assert.equal(JSON.parse(passRes.stdout).gateStatus, 'PASS');

    let blockedCode = 0;
    try {
      await execFileAsync(process.execPath, [cli, 'market-gate', '--ubi=BPP-2026-FR-LMT-03', `--url=${baseUrl}`]);
    } catch (err) {
      blockedCode = err.code;
    }
    assert.equal(blockedCode, 2);

    const certRes = await execFileAsync(process.execPath, [
      cli,
      'verify-cert',
      latestRadarToken,
      '--prefix=BPPS1',
      `--url=${baseUrl}`,
    ]);
    assert.equal(JSON.parse(certRes.stdout).valid, true);
  });

  await t.test('43. Stateless /api/tools/* endpoints validate GTIN, Carbon, and Recycled Content over HTTP', async () => {
    const g = await reqJson(baseUrl, 'POST', '/api/tools/validate-gtin', {
      body: { gtin14: '04260991230015', serialNumber: 'S-1' },
    });
    assert.equal(g.status, 200);
    assert.ok(g.json.digitalLinkUri.endsWith('/21/S-1'));

    const c = await reqJson(baseUrl, 'POST', '/api/tools/calc-carbon', {
      body: { category: 'EV', ratedCapacityWh: 100000, rawMaterialGrams: 3000000, manufacturingGrams: 1500000, distributionGrams: 200000, endOfLifeGrams: 300000 },
    });
    assert.equal(c.status, 200);
    assert.equal(c.json.performanceClass, 'A');

    const r = await reqJson(baseUrl, 'POST', '/api/tools/calc-recycled', {
      body: { phase: 'PHASE_1_2031', cobaltTotalGrams: 500, cobaltRecycledGrams: 100 },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.compliant, true);
  });

  await t.test('44. Industrial stationary storage enforces minimum 70% round-trip efficiency (Art. 10)', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_engineer_key',
      body: {
        ubi: 'BPP-2026-NL-RTE-LOW',
        modelName: 'Low RTE BESS Pack',
        category: 'INDUSTRIAL_GT_2KWH',
        chemistry: 'LFP',
        ratedCapacityWh: 50000,
        gtin14: '04260991230022',
        serialNumber: 'NL-RTE-1',
        regionCode: 'BENELUX',
        roundTripEfficiencyBps: 6200, // < 7000 bps minimum!
        notifiedBodyVerified: true,
      },
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.json.bmsTelemetry.rteBelowMinimum, true);
    const gate = await reqJson(baseUrl, 'GET', `/api/gate/market?batteryId=${reg.json.id}`);
    assert.ok(gate.json.blockers.some((b) => b.code === 'BMS_EFFICIENCY_BELOW_MIN'));
  });

  await t.test('45. Mercury >5 ppm blocks battery market gate and passport compilation even for EV packs', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_engineer_key',
      body: {
        ubi: 'BPP-2026-DE-HG-FAIL',
        modelName: 'Contaminated Hg Cell Pack',
        category: 'EV',
        chemistry: 'NMC811',
        ratedCapacityWh: 60000,
        gtin14: '04260991230015',
        serialNumber: 'DE-HG-01',
        regionCode: 'DACH',
        mercuryPpm: 9,
        notifiedBodyVerified: true,
      },
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.json.hazardous.compliant, false);
    const gate = await reqJson(baseUrl, 'GET', `/api/gate/market?batteryId=${reg.json.id}`);
    assert.ok(gate.json.blockers.some((b) => b.code === 'HAZARDOUS_HG_LIMIT_EXCEEDED'));
  });

  await t.test('46. Duplicate UBI registration is rejected with HTTP 409 DUPLICATE_UBI', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/batteries', {
      apiKey: 'bp_engineer_key',
      body: {
        ubi: 'BPP-2026-DE-EV-01',
        category: 'EV',
        ratedCapacityWh: 82000,
        gtin14: '04260991230015',
        serialNumber: 'DUP-1',
        regionCode: 'DACH',
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_UBI');
  });

  await t.test('47. Public posture endpoint returns aggregate KPIs with zero internal PII', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/public/posture', { apiKey: null });
    assert.equal(r.status, 200);
    assert.equal(r.json.product, 'BatteryForge');
    assert.equal(r.json.regulation, 'EU 2023/1542');
    assert.equal(r.json.apiKeys, undefined);
    assert.equal(r.json.partners, undefined);
  });

  await t.test('48. Registering new Cell Supplier and creating PIN-gated Portal Invite works end-to-end', async () => {
    const prt = await reqJson(baseUrl, 'POST', '/api/partners', {
      apiKey: 'bp_director_key',
      body: {
        name: 'Munich SolidState GmbH',
        partnerType: 'CELL_SUPPLIER',
        countryCode: 'DE',
        regionCode: 'DACH',
        contactEmail: 'compliance@munich-ss.de',
      },
    });
    assert.equal(prt.status, 201);

    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: 'bp_director_key',
      body: { partnerId: prt.json.id, pin: '778899' },
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.pinHash, undefined);

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: inv.json.id, pin: '778899' },
    });
    assert.equal(login.status, 200);
  });

  await t.test('49. Portal login rejects wrong PIN with HTTP 401 and weak invite PIN with HTTP 400', async () => {
    const badLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_sup_dach', pin: '000000' },
    });
    assert.equal(badLogin.status, 401);

    const weak = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: 'bp_director_key',
      body: { partnerId: 'prt_cell_dach', pin: '123' },
    });
    assert.equal(weak.status, 400);
    assert.equal(weak.json.code, 'WEAK_PIN');
  });

  await t.test('50. Recycler cannot post to /api/portal/declarations and Supplier cannot post to /api/portal/recycling (HTTP 403)', async () => {
    const supLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_sup_dach', pin: '202691' },
    });
    const supRec = await reqJson(baseUrl, 'POST', '/api/portal/recycling', {
      apiKey: null,
      portalToken: supLogin.json.token,
      body: { inputMassGrams: 1000, recoveredOutputMassGrams: 800 },
    });
    assert.equal(supRec.status, 403);

    const recLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_rec_benelux', pin: '912026' },
    });
    const recDecl = await reqJson(baseUrl, 'POST', '/api/portal/declarations', {
      apiKey: null,
      portalToken: recLogin.json.token,
      body: { batteryId: 'bat_ev_nmc_01' },
    });
    assert.equal(recDecl.status, 403);
  });

  await t.test('51. Vault legal-hold toggle enables and releases hold cleanly', async () => {
    const doc = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: 'bp_director_key',
      body: {
        partnerId: 'prt_cell_dach',
        regionCode: 'DACH',
        docType: 'UN38_3_REPORT',
        title: 'Temporary Hold Toggle Test',
        content: 'TEST_CONTENT_HOLD',
        legalHold: false,
      },
    });
    const hOn = await reqJson(baseUrl, 'POST', `/api/vault/${doc.json.id}/hold`, {
      apiKey: 'bp_director_key',
      body: { enabled: true, reason: 'Active review' },
    });
    assert.equal(hOn.json.legalHold, true);

    const hOff = await reqJson(baseUrl, 'POST', `/api/vault/${doc.json.id}/hold`, {
      apiKey: 'bp_director_key',
      body: { enabled: false },
    });
    assert.equal(hOff.json.legalHold, false);
  });

  await t.test('52. Invalid JSON body returns HTTP 400 INVALID_JSON and unknown API routes return HTTP 404', async () => {
    const badJson = await reqJson(baseUrl, 'POST', '/api/tools/validate-gtin', { body: '{bad-json' });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.code, 'INVALID_JSON');

    const notFound = await reqJson(baseUrl, 'GET', '/api/nonexistent');
    assert.equal(notFound.status, 404);
  });

  await t.test('53. Strict CSP headers (script-src self; style-src self) served on HTML, JS, and API routes', async () => {
    for (const route of ['/', '/portal', '/app.js', '/portal.js', '/widget.js', '/api/health']) {
      const res = await fetch(`${baseUrl}${route}`);
      assert.equal(res.status, 200, `Expected 200 on ${route}`);
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"), `Missing script-src self on ${route}`);
      assert.ok(csp.includes("style-src 'self'"), `Missing style-src self on ${route}`);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
    }
  });

  await t.test('54. Frontend HTML & JS contain zero inline scripts, inline styles, on* handlers, or innerHTML', () => {
    const pubDir = path.join(PRODUCT_DIR, 'public');
    for (const file of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), `Inline script detected in ${file}`);
      assert.ok(!/\sstyle\s*=/i.test(html), `Inline style detected in ${file}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(html), `Inline on* handler detected in ${file}`);
    }
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const js = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.ok(!/\.innerHTML\b/.test(js), `innerHTML detected in ${file}`);
      assert.ok(!/\beval\s*\(/.test(js), `eval() detected in ${file}`);
    }
  });

  await t.test('55. Every /api/... endpoint referenced in public/app.js, portal.js, and widget.js exists in src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8');
    const pubDir = path.join(PRODUCT_DIR, 'public');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPathRe = /['"`](\/api\/[a-zA-Z0-9/_${}.-]+)(?:\?[^'"`]*)?['"`]/g;
    const found = new Set();

    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(pubDir, f), 'utf8');
      let m;
      while ((m = apiPathRe.exec(src)) !== null) {
        found.add(m[1]);
      }
    }
    assert.ok(found.size >= 12, `Expected >=12 UI API references, found ${found.size}`);

    for (const ep of found) {
      const staticPrefix = ep.split('${')[0].replace(/\/+$/, '');
      const hasExact = serverSrc.includes(`'${ep}'`) || serverSrc.includes(`"${ep}"`);
      const hasRegexPrefix = serverSrc.includes(staticPrefix.replace(/\//g, '\\/')) || serverSrc.includes(staticPrefix);
      assert.ok(hasExact || hasRegexPrefix, `UI route ${ep} not matched in src/server.js`);
    }
  });

  await t.test('56. Portal invite listing never exposes salted-scrypt pinHash', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/portal/invites', { apiKey: 'bp_director_key' });
    assert.equal(r.status, 200);
    assert.ok(r.json.invites.length >= 2);
    for (const inv of r.json.invites) {
      assert.equal(inv.pinHash, undefined);
    }
  });

  await t.test('57. /api/certificates/verify verifies valid BPPS1 token and rejects tampered token', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      body: { token: latestRadarToken, prefix: 'BPPS1' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);

    const tamperedToken = latestRadarToken.slice(0, -4) + 'AAAA';
    const bad = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      body: { token: tamperedToken, prefix: 'BPPS1' },
    });
    assert.equal(bad.status, 200);
    assert.equal(bad.json.valid, false);
  });

  await t.test('58. Tamper-evident SHA-256 audit chain verifies 100% intact and catches record mutation', async () => {
    const aud = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(aud.status, 200);
    assert.equal(aud.json.verification.valid, true);
    assert.ok(aud.json.verification.count >= 20);

    // Mutate a clone and verify tamper detection
    const clone = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    clone[0].action = 'tampered.action';
    const check = verifyAuditChain(clone);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'HASH_TAMPER_DETECTED');
  });

  await t.test('59. Missing API key on protected routes returns HTTP 401 UNAUTHORIZED', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/batteries', { apiKey: null });
    assert.equal(r.status, 401);
    assert.equal(r.json.code, 'UNAUTHORIZED');
  });

  await t.test('60. AtomicStore persists certified Nordic EV passport, JWKS keys, vault, and audit chain across cold restart', async () => {
    const restarted = createApp({ dataFile: tmp.file });
    await new Promise((resolve) => restarted.server.listen(0, '127.0.0.1', resolve));
    const rBase = `http://127.0.0.1:${restarted.server.address().port}`;
    try {
      const gate = await reqJson(rBase, 'GET', '/api/gate/market?ubi=BPP-2026-SE-EV-04');
      assert.equal(gate.status, 200);
      assert.equal(gate.json.gateStatus, 'PASS');

      const jwks = (await reqJson(rBase, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
      assert.equal(jwks.keys.length, 2);
      assert.equal(verifyRadarCertificate(latestRadarToken, jwks).valid, true);

      const aud = await reqJson(rBase, 'GET', '/api/audit');
      assert.equal(aud.json.verification.valid, true);
    } finally {
      await restarted.close();
    }
  });
});
