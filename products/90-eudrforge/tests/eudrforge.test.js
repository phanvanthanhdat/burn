'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');

function runCliAsync(cliPath, args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [cliPath, ...args], { encoding: 'utf8' }, (err, stdout, stderr) => {
      resolve({
        status: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        stdout: stdout || '',
        stderr: stderr || '',
      });
    });
  });
}

const { createServer } = require('../src/server');
const {
  validateEoriNumber,
  validateCommodityAndHsCode,
  validatePlotGeoJson,
} = require('../src/geo-engine');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  EUDRForgeClient,
  verifyPlotCertificate,
  verifyRiskCertificate,
  verifyDdsCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireEudrCustomsCleared,
  eudrForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');

function makeTempDataFile() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'eudrforge-test-'));
  return { dir, file: path.join(dir, 'state.json') };
}

async function reqJson(baseUrl, method, route, { apiKey = 'ed_admin_key', bearer = null, body = null } = {}) {
  const headers = {};
  if (apiKey) headers['X-Api-Key'] = apiKey;
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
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

test('EUDRForge — 60-Subtest Commercial EU 2023/1115 Verification Suite', async (t) => {
  const tmp = makeTempDataFile();
  let app = createServer({ dataFile: tmp.file, allowLocalhostWebhooks: true });
  let bound = await app.listen(0, '127.0.0.1');
  let baseUrl = bound.url;

  t.after(async () => {
    try {
      await app.close();
    } catch {}
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  });

  // 1. Health & Boot
  await t.test('01. Health endpoint reports EUDRForge v1.0.0 and seeded portfolio', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/health', { apiKey: null });
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.product, 'EUDRForge');
    assert.equal(r.json.shipmentsCount, 4);
    assert.equal(r.json.plotsCount, 4);
    assert.equal(r.json.ddsCount, 2);
  });

  // 2. EU EORI Validator
  await t.test('02. EU EORI validator accepts valid EORI and rejects malformed formats', () => {
    assert.equal(validateEoriNumber('DE8492017462910').valid, true);
    assert.equal(validateEoriNumber('NL123456789').valid, true);
    assert.equal(validateEoriNumber('123456789').valid, false);
    assert.equal(validateEoriNumber('D1').code, 'INVALID_EORI_FORMAT');
  });

  // 3. 7-Commodity Annex I HS/CN Validation
  await t.test('03. EUDR Annex I validates all 7 commodities and blocks HS mismatch', () => {
    assert.equal(validateCommodityAndHsCode('COFFEE', '09011100').valid, true);
    assert.equal(validateCommodityAndHsCode('COCOA', '18010000').valid, true);
    assert.equal(validateCommodityAndHsCode('RUBBER', '40012200').valid, true);
    assert.equal(validateCommodityAndHsCode('WOOD', '44071200').valid, true);
    assert.equal(validateCommodityAndHsCode('PALM_OIL', '15111000').valid, true);
    assert.equal(validateCommodityAndHsCode('SOY', '12019000').valid, true);
    assert.equal(validateCommodityAndHsCode('CATTLE', '02013000').valid, true);
    assert.equal(validateCommodityAndHsCode('COFFEE', '18010000').code, 'HS_CODE_COMMODITY_MISMATCH');
    assert.equal(validateCommodityAndHsCode('BANANA', '08031000').code, 'UNSUPPORTED_EUDR_COMMODITY');
  });

  // 4. GeoJSON 6-Decimal Precision Enforcement
  await t.test('04. EC TRACES NT 6-decimal coordinate precision check rejects coarse GPS', () => {
    const coarse = validatePlotGeoJson(
      { type: 'Point', coordinates: [108.04, 12.66] },
      { commodity: 'COFFEE', declaredAreaSqm: 20000 }
    );
    assert.equal(coarse.valid, false);
    assert.ok(coarse.errors.some((e) => e.code === 'INSUFFICIENT_COORDINATE_PRECISION'));

    const fine = validatePlotGeoJson(
      { type: 'Point', coordinates: [108.041234, 12.665123] },
      { commodity: 'COFFEE', declaredAreaSqm: 20000 }
    );
    assert.equal(fine.valid, true);
  });

  // 5. WGS84 Bounds & 3D Altitude Rejection
  await t.test('05. GeoJSON rejects out-of-bounds WGS84 coordinates and 3D Z altitude', () => {
    const oob = validatePlotGeoJson({ type: 'Point', coordinates: [195.123456, 12.665123] }, { commodity: 'COFFEE' });
    assert.equal(oob.valid, false);
    assert.ok(oob.errors.some((e) => e.code === 'WGS84_BOUNDS_EXCEEDED'));

    const z3d = validatePlotGeoJson({ type: 'Point', coordinates: [108.041234, 12.665123, 540] }, { commodity: 'COFFEE' });
    assert.equal(z3d.valid, false);
    assert.ok(z3d.errors.some((e) => e.code === 'ALTITUDE_NOT_ALLOWED_TRACES'));
  });

  // 6. 4-Hectare Polygon Rule & Cattle Establishment Exception
  await t.test('06. EUDR Art. 9(1)(d) forbids Point > 4 ha for crops but permits Point for Cattle', () => {
    const bigCoffeePoint = validatePlotGeoJson(
      { type: 'Point', coordinates: [108.041234, 12.665123] },
      { commodity: 'COFFEE', declaredAreaSqm: 55000 } // 5.5 ha
    );
    assert.equal(bigCoffeePoint.valid, false);
    assert.ok(bigCoffeePoint.errors.some((e) => e.code === 'POINT_FORBIDDEN_OVER_4HA'));

    const bigCattlePoint = validatePlotGeoJson(
      { type: 'Point', coordinates: [-55.123456, -12.654321] },
      { commodity: 'CATTLE', declaredAreaSqm: 250000 } // 25 ha ranch
    );
    assert.equal(bigCattlePoint.valid, true);
  });

  // 7. Polygon Self-Intersection (Bowtie) Detection
  await t.test('07. GeoJSON validator detects self-intersecting bowtie polygons', () => {
    const bowtie = {
      type: 'Polygon',
      coordinates: [
        [
          [108.041234, 12.661234],
          [108.043234, 12.663234],
          [108.043234, 12.661234],
          [108.041234, 12.663234],
          [108.041234, 12.661234],
        ],
      ],
    };
    const res = validatePlotGeoJson(bowtie, { commodity: 'COFFEE' });
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.code === 'POLYGON_SELF_INTERSECTION'));
  });

  // 8. RFC 7946 Winding Order & Unclosed Ring Detection
  await t.test('08. GeoJSON detects clockwise exterior ring (RFC 7946) and unclosed rings', () => {
    const cwPoly = {
      type: 'Polygon',
      coordinates: [
        [
          [108.041234, 12.661234],
          [108.041234, 12.663234],
          [108.043234, 12.663234],
          [108.043234, 12.661234],
          [108.041234, 12.661234],
        ],
      ],
    };
    const cwRes = validatePlotGeoJson(cwPoly, { commodity: 'COFFEE' });
    assert.equal(cwRes.valid, false);
    assert.ok(cwRes.errors.some((e) => e.code === 'INVALID_WINDING_ORDER'));

    const unclosed = {
      type: 'Polygon',
      coordinates: [
        [
          [108.041234, 12.661234],
          [108.043234, 12.661234],
          [108.043234, 12.663234],
          [108.041234, 12.663234],
        ],
      ],
    };
    const unRes = validatePlotGeoJson(unclosed, { commodity: 'COFFEE' });
    assert.equal(unRes.valid, false);
    assert.ok(unRes.errors.some((e) => e.code === 'POLYGON_RING_UNCLOSED'));
  });

  // 9. Exact Spherical-Excess Geodesic Area & Interior Hole Subtraction
  await t.test('09. Spherical-excess geodesic area computes exact hectares and subtracts interior holes', () => {
    const outerOnly = {
      type: 'Polygon',
      coordinates: [
        [
          [108.041234, 12.661234],
          [108.045234, 12.661234],
          [108.045234, 12.665234],
          [108.041234, 12.665234],
          [108.041234, 12.661234],
        ],
      ],
    };
    const withHole = {
      type: 'Polygon',
      coordinates: [
        outerOnly.coordinates[0],
        // Clockwise interior hole (pond/clearing inside farm)
        [
          [108.042234, 12.662234],
          [108.042234, 12.663234],
          [108.043234, 12.663234],
          [108.043234, 12.662234],
          [108.042234, 12.662234],
        ],
      ],
    };
    const rOuter = validatePlotGeoJson(outerOnly, { commodity: 'COFFEE' });
    const rHole = validatePlotGeoJson(withHole, { commodity: 'COFFEE' });
    assert.equal(rOuter.valid, true);
    assert.equal(rHole.valid, true);
    assert.ok(BigInt(rOuter.geodesicAreaSqm) > 150000n && BigInt(rOuter.geodesicAreaSqm) < 250000n);
    assert.ok(BigInt(rHole.geodesicAreaSqm) < BigInt(rOuter.geodesicAreaSqm));
  });

  // 10. Protected Forest Reserve Overlap Detection
  await t.test('10. Live /api/plots/validate flags overlap with Tai National Park protected reserve', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/plots/validate', {
      body: {
        commodity: 'COCOA',
        geometry: {
          type: 'Point',
          coordinates: [-7.301234, 5.821234], // inside seeded Tai National Park reserve
        },
        declaredAreaSqm: 20000,
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, false);
    assert.ok(r.json.errors.some((e) => e.code === 'PROTECTED_FOREST_OVERLAP'));
    assert.equal(r.json.protectedZonesHit.length, 1);
  });

  // 11. Seeded Overview KPIs & Art. 13 Low-Risk Simplified DD Detection
  await t.test('11. Overview KPIs show 2/4 passing gate and German Wood on Art. 13 Simplified DD', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview?year=2026');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.shipmentsTotal, 4);
    assert.equal(ov.json.kpis.shipmentsPassingGate, 2);
    assert.equal(ov.json.kpis.readinessPct, 50);

    const deGate = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-DE-WOD-02&year=2026');
    assert.equal(deGate.status, 200);
    assert.equal(deGate.json.gateStatus, 'PASS');
    assert.equal(deGate.json.dueDiligencePath, 'ART13_SIMPLIFIED_LOW_RISK');
  });

  // 12. Vietnam Coffee Gate PASS + Offline Ed25519 Verification
  await t.test('12. Vietnam Coffee passes Customs Gate and EDDS1 + EDPL1 verify offline against JWKS', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const ddsRes = await reqJson(baseUrl, 'GET', '/api/dds?year=2026');
    const vnDds = ddsRes.json.ddsStatements.find((d) => d.shipmentRef === 'SHP-2026-VN-COF-01');
    assert.ok(vnDds?.certificate?.token);
    const vDds = verifyDdsCertificate(vnDds.certificate.token, jwks);
    assert.equal(vDds.valid, true);
    assert.equal(vDds.payload.referenceNumber, vnDds.referenceNumber);

    const plots = (await reqJson(baseUrl, 'GET', '/api/plots')).json.plots;
    const vnPlot = plots.find((p) => p.id === 'plt_vn_coffee_01');
    const vPl = verifyPlotCertificate(vnPlot.certificate.token, jwks);
    assert.equal(vPl.valid, true);
  });

  // 13. Post-2020 Deforestation Blocker on Ivory Coast Cocoa
  await t.test('13. Post-2020 canopy loss alert blocks Ivory Coast Cocoa Customs Gate & DDS compilation', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-CI-COC-03&year=2026');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.gateStatus, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'DEFORESTATION_DETECTED_POST_2020'));

    const ddsAttempt = await reqJson(baseUrl, 'POST', '/api/dds', {
      body: { shipmentId: 'shp_ci_cocoa_2026' },
    });
    assert.equal(ddsAttempt.status, 409);
    assert.equal(ddsAttempt.json.code, 'DEFORESTATION_DETECTED_POST_2020');
  });

  // 14. Statutory Non-Waivable Deforestation Guard
  await t.test('14. Administrative waivers strictly forbid waiving DEFORESTATION_DETECTED_POST_2020', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/waivers', {
      body: {
        shipmentId: 'shp_ci_cocoa_2026',
        waivedCode: 'DEFORESTATION_DETECTED_POST_2020',
        justification: 'Attempt to bypass statutory deforestation ban',
      },
    });
    assert.equal(w.status, 409);
    assert.equal(w.json.code, 'STATUTORY_EUDR_NON_WAIVABLE');
  });

  // 15. Wood Forest Degradation (Primary -> Plantation) & Mandatory Scientific Name
  await t.test('15. Wood requires scientific species name and detects primary-to-plantation degradation', async () => {
    const badWoodPlot = await reqJson(baseUrl, 'POST', '/api/plots', {
      apiKey: 'ed_gis_key',
      body: {
        plotCode: 'DE-DEG-01',
        name: 'Converted Wood Parcel',
        exporterId: 'exp_de_bavaria',
        regionCode: 'EU',
        countryCode: 'DE',
        commodity: 'WOOD',
        primaryForestConvertedToPlantation: true,
        geometry: {
          type: 'Point',
          coordinates: [11.612345, 48.152345],
        },
        declaredAreaSqm: 20000,
      },
    });
    assert.equal(badWoodPlot.status, 201);
    assert.equal(badWoodPlot.json.cutoffEvaluation.deforestationFree, false);
    assert.ok(badWoodPlot.json.cutoffEvaluation.blockers.some((b) => b.code === 'FOREST_DEGRADATION_WOOD_VIOLATION'));

    const noSpeciesShip = await reqJson(baseUrl, 'POST', '/api/shipments', {
      apiKey: 'ed_officer_key',
      body: {
        shipmentRef: 'SHP-2026-WOD-NOSPECIES',
        exporterId: 'exp_de_bavaria',
        regionCode: 'EU',
        commodity: 'WOOD',
        hsCode: '44071200',
        netMassGrams: 1000000,
        plotAllocations: [{ plotId: 'plt_de_wood_01', allocatedMassGrams: 1000000 }],
      },
    });
    assert.equal(noSpeciesShip.status, 201);
    assert.ok(noSpeciesShip.json.riskSummary.blockers.some((b) => b.code === 'WOOD_SCIENTIFIC_NAME_REQUIRED'));
  });

  // 16. Biological Yield-Fraud / Plot Laundering Detection
  await t.test('16. Biological yield-fraud guard blocks claiming impossible harvest tonnage from small plot', async () => {
    const fraudShip = await reqJson(baseUrl, 'POST', '/api/shipments', {
      apiKey: 'ed_officer_key',
      body: {
        shipmentRef: 'SHP-2026-VN-FRAUD',
        exporterId: 'exp_vn_daklak',
        regionCode: 'SEA',
        commodity: 'COFFEE',
        hsCode: '09011100',
        netMassGrams: 90000000, // 90,000 kg from ~6ha plot already allocating 18,000 kg -> far exceeds ~33t ceiling
        plotAllocations: [{ plotId: 'plt_vn_coffee_01', allocatedMassGrams: 90000000 }],
      },
    });
    assert.equal(fraudShip.status, 201);
    assert.ok(fraudShip.json.riskSummary.blockers.some((b) => b.code === 'YIELD_FRAUD_EXCEEDS_PLOT_CAPACITY'));
  });

  // 17. Mass-Balance Deficit Guard (Zero Unknown Origin)
  await t.test('17. Mass-balance guard blocks shipment with untraced unknown-origin volume', async () => {
    const deficitShip = await reqJson(baseUrl, 'POST', '/api/shipments', {
      apiKey: 'ed_officer_key',
      body: {
        shipmentRef: 'SHP-2026-VN-DEFICIT',
        exporterId: 'exp_vn_daklak',
        regionCode: 'SEA',
        commodity: 'COFFEE',
        hsCode: '09011100',
        netMassGrams: 5000000,
        plotAllocations: [{ plotId: 'plt_vn_coffee_01', allocatedMassGrams: 2000000 }],
      },
    });
    assert.equal(deficitShip.status, 201);
    assert.ok(deficitShip.json.riskSummary.blockers.some((b) => b.code === 'MASS_BALANCE_DEFICIT'));
  });

  // 18. Art. 13 Mixing Disqualification (LOW + STANDARD)
  await t.test('18. Mixing LOW-risk plot with STANDARD-risk plot disqualifies Art. 13 Simplified DD', async () => {
    const mixPlot = await reqJson(baseUrl, 'POST', '/api/plots', {
      apiKey: 'ed_gis_key',
      body: {
        plotCode: 'VN-WOD-MIX',
        name: 'Vietnam Acacia Wood Parcel',
        exporterId: 'exp_vn_daklak',
        regionCode: 'SEA',
        countryCode: 'VN',
        commodity: 'WOOD',
        geometry: { type: 'Point', coordinates: [108.071234, 12.691234] },
        declaredAreaSqm: 20000,
      },
    });
    assert.equal(mixPlot.status, 201);

    const mixShip = await reqJson(baseUrl, 'POST', '/api/shipments', {
      apiKey: 'ed_officer_key',
      body: {
        shipmentRef: 'SHP-2026-MIX-WOD',
        exporterId: 'exp_de_bavaria',
        regionCode: 'EU',
        commodity: 'WOOD',
        hsCode: '44071200',
        scientificName: 'Picea abies; Acacia mangium',
        netMassGrams: 2000000,
        plotAllocations: [
          { plotId: 'plt_de_wood_01', allocatedMassGrams: 1000000 },
          { plotId: mixPlot.json.id, allocatedMassGrams: 1000000 },
        ],
      },
    });
    assert.equal(mixShip.status, 201);
    assert.equal(mixShip.json.riskSummary.simplifiedDdEligible, false);
    assert.ok(mixShip.json.riskSummary.warnings.some((w) => w.code === 'ART13_MIXING_DISQUALIFIED'));
  });

  // 19. Dual-Control SoD Plot Registration & Certification (EDPL1)
  let newPlotId;
  await t.test('19. Dual-Control SoD blocks plot self-certification and issues EDPL1 via second approver', async () => {
    const pRes = await reqJson(baseUrl, 'POST', '/api/plots', {
      apiKey: 'ed_officer_key',
      body: {
        plotCode: 'VN-DLK-002',
        name: 'Ea Hleo Robusta Parcel B2',
        exporterId: 'exp_vn_daklak',
        regionCode: 'SEA',
        countryCode: 'VN',
        commodity: 'COFFEE',
        geometry: {
          type: 'Polygon',
          coordinates: [
            [
              [108.081234, 12.701234],
              [108.084234, 12.701234],
              [108.084234, 12.704234],
              [108.081234, 12.704234],
              [108.081234, 12.701234],
            ],
          ],
        },
        legality: { landTenureVerified: true, fpicVerified: true, landTitleRef: 'VN-LURC-002' },
      },
    });
    assert.equal(pRes.status, 201);
    newPlotId = pRes.json.id;

    // Self-certification blocked
    const selfCert = await reqJson(baseUrl, 'POST', `/api/plots/${newPlotId}/certify`, {
      apiKey: 'ed_officer_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Second approver certifies EDPL1
    const cert = await reqJson(baseUrl, 'POST', `/api/plots/${newPlotId}/certify`, {
      apiKey: 'ed_director_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.status, 'CERTIFIED');
    assert.ok(cert.json.certificate.token.startsWith('EDPL1.'));
  });

  // 20. HIGH-Risk Brazil Soy Requires Art. 11 RMAP -> Dual-Control EDRA1 -> Clears DDS & Gate!
  let brRmapId;
  let brDdsId;
  await t.test('20. HIGH-risk BR-PA Soy is blocked until Art. 11 RMAP (EDRA1) is certified with Dual-Control SoD', async () => {
    const preGate = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-BR-SOY-04&year=2026');
    assert.equal(preGate.json.gateStatus, 'BLOCKED');
    assert.ok(preGate.json.blockers.some((b) => b.code === 'HIGH_RISK_RMAP_REQUIRED'));

    const rmap = await reqJson(baseUrl, 'POST', '/api/risk-assessments', {
      apiKey: 'ed_officer_key',
      body: {
        shipmentId: 'shp_br_soy_2026',
        mitigationActions: ['CAR registry polygon match verified', '50cm Planet NICFI deforestation-free imagery signed'],
        independentAuditRef: 'SGS-BR-2026-108',
      },
    });
    assert.equal(rmap.status, 201);
    brRmapId = rmap.json.id;

    const selfRmap = await reqJson(baseUrl, 'POST', `/api/risk-assessments/${brRmapId}/certify`, {
      apiKey: 'ed_officer_key',
      body: {},
    });
    assert.equal(selfRmap.status, 409);
    assert.equal(selfRmap.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const certRmap = await reqJson(baseUrl, 'POST', `/api/risk-assessments/${brRmapId}/certify`, {
      apiKey: 'ed_director_key',
      body: {},
    });
    assert.equal(certRmap.status, 200);
    assert.equal(certRmap.json.status, 'CERTIFIED');
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyRiskCertificate(certRmap.json.certificate.token, jwks).valid, true);
  });

  // 21. Compile & Dual-Control Certify TRACES NT DDS (EDDS1) + XML Export for Brazil Soy
  await t.test('21. TRACES NT DDS compilation, SoD certification (EDDS1) & Annex II XML export clear BR-PA Soy', async () => {
    const compiled = await reqJson(baseUrl, 'POST', '/api/dds', {
      apiKey: 'ed_officer_key',
      body: { shipmentId: 'shp_br_soy_2026', eoriNumber: 'DE8492017462910' },
    });
    assert.equal(compiled.status, 201);
    brDdsId = compiled.json.id;
    assert.match(compiled.json.referenceNumber, /^26EU[A-F0-9]{10}$/);
    assert.equal(compiled.json.verificationNumber.length, 8);

    const selfCert = await reqJson(baseUrl, 'POST', `/api/dds/${brDdsId}/certify`, {
      apiKey: 'ed_officer_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const certified = await reqJson(baseUrl, 'POST', `/api/dds/${brDdsId}/certify`, {
      apiKey: 'ed_director_key',
      body: {},
    });
    assert.equal(certified.status, 200);
    assert.equal(certified.json.status, 'CERTIFIED');

    const xmlRes = await reqJson(baseUrl, 'GET', `/api/dds/${brDdsId}/xml`);
    assert.equal(xmlRes.status, 200);
    assert.ok(xmlRes.text.includes('<DueDiligenceStatement'));
    assert.ok(xmlRes.text.includes(compiled.json.referenceNumber));

    const postGate = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-BR-SOY-04&year=2026');
    assert.equal(postGate.json.gateStatus, 'PASS');
  });

  // 22. Art. 31 Substantiated Concern Revokes Clearance Until Dual-Control Resolution
  let concernId;
  await t.test('22. Art. 31 Substantiated Concern immediately blocks Customs Gate until Dual-Control resolution', async () => {
    const filed = await reqJson(baseUrl, 'POST', '/api/concerns', {
      apiKey: 'ed_gis_key',
      body: {
        shipmentId: 'shp_br_soy_2026',
        source: 'Global Canopy Watch',
        severity: 'HIGH',
        summary: 'Boundary check requested on northern corner of BR-PA-108',
      },
    });
    assert.equal(filed.status, 201);
    concernId = filed.json.id;

    const blocked = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-BR-SOY-04&year=2026');
    assert.equal(blocked.json.gateStatus, 'BLOCKED');
    assert.ok(blocked.json.blockers.some((b) => b.code === 'SUBSTANTIATED_CONCERN_OPEN'));

    // Self-resolve forbidden
    const selfRes = await reqJson(baseUrl, 'POST', `/api/concerns/${concernId}/resolve`, {
      apiKey: 'ed_gis_key',
      body: { resolutionNotes: 'Self close attempt' },
    });
    assert.equal(selfRes.status, 403); // GIS lacks concerns:resolve

    const resolved = await reqJson(baseUrl, 'POST', `/api/concerns/${concernId}/resolve`, {
      apiKey: 'ed_director_key',
      body: { resolutionNotes: '50cm Pleiades imagery confirmed 0% clearing inside boundary' },
    });
    assert.equal(resolved.status, 200);
    assert.equal(resolved.json.status, 'RESOLVED');

    const cleared = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-BR-SOY-04&year=2026');
    assert.equal(cleared.json.gateStatus, 'PASS');
  });

  // 23. Ground-Truth Satellite Re-Verification Workflow
  await t.test('23. High-resolution ground-truth clearance updates plot cut-off status', async () => {
    const gt = await reqJson(baseUrl, 'POST', '/api/plots/plt_ci_cocoa_01/ground-truth', {
      apiKey: 'ed_director_key',
      body: { cleared: true, notes: 'Verified cocoa shade-tree pruning, not deforestation' },
    });
    assert.equal(gt.status, 200);
    assert.equal(gt.json.cutoffEvaluation.deforestationFree, true);
    // Revert back to un-cleared so CI cocoa stays blocked for middleware/CLI tests
    await reqJson(baseUrl, 'POST', '/api/plots/plt_ci_cocoa_01/ground-truth', {
      apiKey: 'ed_director_key',
      body: { cleared: false, notes: 'Pending physical NGO verification' },
    });
  });

  // 24. Administrative Waiver Lifecycle (EDWA1) with Dual-Control SoD & Revocation
  let waiverId;
  await t.test('24. Dual-Control Administrative Waiver (EDWA1) approves non-statutory gap & supports revocation', async () => {
    const reqW = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'ed_officer_key',
      body: {
        shipmentId: 'shp_vn_coffee_2026',
        waivedCode: 'LAND_TENURE_UNVERIFIED',
        justification: 'Notarized Vietnamese-to-English LURC translation in courier transit (7 days)',
      },
    });
    assert.equal(reqW.status, 201);
    waiverId = reqW.json.id;

    const selfApp = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/approve`, {
      apiKey: 'ed_officer_key',
      body: {},
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const appW = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/approve`, {
      apiKey: 'ed_director_key',
      body: {},
    });
    assert.equal(appW.status, 200);
    assert.equal(appW.json.status, 'APPROVED');
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyWaiverCertificate(appW.json.certificate.token, jwks).valid, true);

    const revW = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/revoke`, {
      apiKey: 'ed_director_key',
      body: { reason: 'Certified translation received early' },
    });
    assert.equal(revW.status, 200);
    assert.equal(revW.json.status, 'REVOKED');
  });

  // 25. Regional Enforcement Freeze (HTTP 423)
  await t.test('25. Regional Competent Authority Freeze locks DDS compilation (423) and blocks Customs Gate', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'ed_director_key',
      body: { regionCode: 'SEA', active: true, reason: 'Hamburg Customs Art. 23 Interim Hold' },
    });
    assert.equal(frz.status, 200);
    assert.equal(frz.json.active, true);

    const ddsLocked = await reqJson(baseUrl, 'POST', '/api/dds', {
      apiKey: 'ed_officer_key',
      body: { shipmentId: 'shp_vn_coffee_2026' },
    });
    assert.equal(ddsLocked.status, 423);
    assert.equal(ddsLocked.json.code, 'REGION_FREEZE_ACTIVE');

    const gateFrozen = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-VN-COF-01&year=2026');
    assert.equal(gateFrozen.json.gateStatus, 'BLOCKED');
    assert.ok(gateFrozen.json.blockers.some((b) => b.code === 'REGION_FREEZE_ACTIVE'));

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'ed_director_key',
      body: { regionCode: 'SEA', active: false },
    });
  });

  // 26. 24-Hour Cooldown Posture Radar (EDPS1 / HTTP 429)
  let radarToken;
  await t.test('26. Posture Radar issues EDPS1 certificate and enforces 24h cooldown (429) unless force:true', async () => {
    const first = await reqJson(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: 'ed_director_key',
      body: { reportingYear: 2026 },
    });
    assert.equal(first.status, 201);
    radarToken = first.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyRadarCertificate(radarToken, jwks).valid, true);

    const second = await reqJson(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: 'ed_director_key',
      body: { reportingYear: 2026 },
    });
    assert.equal(second.status, 429);
    assert.equal(second.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const forced = await reqJson(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: 'ed_director_key',
      body: { reportingYear: 2026, force: true },
    });
    assert.equal(forced.status, 201);
  });

  // 27. 5-Year AES-256-GCM AAD Vault Encrypt/Decrypt & KEK Rotation
  let testDocId;
  await t.test('27. 5-Year AES-256-GCM Vault encrypts, decrypts, and survives KEK rotation cleanly', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: 'ed_officer_key',
      body: {
        exporterId: 'exp_vn_daklak',
        shipmentId: 'shp_vn_coffee_2026',
        docType: 'SATELLITE_BASELINE_REPORT',
        title: 'Sentinel-2 Dec 2020 Canopy Proof',
        content: 'SENTINEL2_HASH=abc123;CANOPY_2020=12.4%;LOSS=0.0%',
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    testDocId = stored.json.id;

    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: 'ed_director_key', body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedExporterDeks >= 1);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${testDocId}/decrypt`, { apiKey: 'ed_director_key', body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'SENTINEL2_HASH=abc123;CANOPY_2020=12.4%;LOSS=0.0%');
  });

  // 28. Vault Legal Hold (409) & Crypto-Shredding (410)
  await t.test('28. Vault enforces 5-year Art. 12(3) legal hold (409) and cryptographic shredding (410)', async () => {
    const blockedShred = await reqJson(baseUrl, 'POST', `/api/vault/${testDocId}/shred`, { apiKey: 'ed_director_key', body: {} });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${testDocId}/legal-hold`, {
      apiKey: 'ed_director_key',
      body: { enabled: false },
    });

    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${testDocId}/shred`, { apiKey: 'ed_director_key', body: {} });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const afterShred = await reqJson(baseUrl, 'POST', `/api/vault/${testDocId}/decrypt`, { apiKey: 'ed_director_key', body: {} });
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  // 29. Vault AES-256-GCM AAD Tamper Detection (422)
  await t.test('29. Vault detects ciphertext/AAD tampering deterministically with HTTP 422', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: 'ed_director_key',
      body: {
        exporterId: 'exp_de_bavaria',
        docType: 'FSC_CHAIN_OF_CUSTODY',
        title: 'Tamper Probe Doc',
        content: 'ORIGINAL_FSC_CERTIFICATE_PAYLOAD',
      },
    });
    assert.equal(stored.status, 201);
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === stored.json.id);
    rawDoc.ctHex = `${rawDoc.ctHex.slice(0, -2)}${rawDoc.ctHex.endsWith('00') ? 'ff' : '00'}`;

    const tampered = await reqJson(baseUrl, 'POST', `/api/vault/${stored.json.id}/decrypt`, { apiKey: 'ed_director_key', body: {} });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
  });

  // 30. Zero-Leakage PIN-Gated Exporter Portal Login (EDEP1), Submission, Isolation (403) & JTI Revocation (401)
  await t.test('30. Exporter Portal login (EDEP1), plot submission, cross-exporter isolation (403) & JTI revocation (401)', async () => {
    const badLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_vn_daklak', pin: '000000' },
    });
    assert.equal(badLogin.status, 401);

    const okLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_vn_daklak', pin: '202690' },
    });
    assert.equal(okLogin.status, 200);
    assert.ok(okLogin.json.token.startsWith('EDEP1.'));
    const { token, jti } = okLogin.json;

    const ws = await reqJson(baseUrl, 'GET', '/api/portal/workspace', { apiKey: null, bearer: token });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.exporter.id, 'exp_vn_daklak');

    // Cross-exporter isolation
    const xTenant = await reqJson(baseUrl, 'GET', '/api/portal/workspace?exporterId=exp_de_bavaria', { apiKey: null, bearer: token });
    assert.equal(xTenant.status, 403);
    assert.equal(xTenant.json.code, 'EXPORTER_ISOLATION_VIOLATION');

    // Portal GeoJSON submission
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/submit-plot', {
      apiKey: null,
      bearer: token,
      body: {
        plotCode: 'VN-PORTAL-01',
        name: 'Smallholder Cooperative Plot P1',
        commodity: 'COFFEE',
        geometry: { type: 'Point', coordinates: [108.091234, 12.711234] },
        declaredAreaSqm: 18000,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.submission.geoValid, true);

    // Instant JTI revocation
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', { apiKey: 'ed_director_key', body: { jti } });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/workspace', { apiKey: null, bearer: token });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  // 31. Dual-Key Ed25519 JWKS Rotation Retains Previous Key
  await t.test('31. Ed25519 JWKS rotation keeps 2 keys so previously signed EDPS1 cert still verifies offline', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: 'ed_director_key', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.keys.length, 2);

    const stillValid = verifyRadarCertificate(radarToken, rot.json);
    assert.equal(stillValid.valid, true);
  });

  // 32. 6-Role RBAC Enforcement (AUDITOR read-only, GIS cannot certify)
  await t.test('32. 6-Role RBAC blocks AUDITOR writes and GIS_ANALYST certifications with 403', async () => {
    const noAuth = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: null });
    assert.equal(noAuth.status, 401);

    const audWrite = await reqJson(baseUrl, 'POST', '/api/exporters', {
      apiKey: 'ed_auditor_key',
      body: { name: 'Blocked Exporter', regionCode: 'SEA' },
    });
    assert.equal(audWrite.status, 403);

    const gisCert = await reqJson(baseUrl, 'POST', `/api/plots/${newPlotId}/certify`, {
      apiKey: 'ed_gis_key',
      body: {},
    });
    assert.equal(gisCert.status, 403);
  });

  // 33. Region-Scoped RBAC & Export Isolation (SEA_SOURCING_MGR sees SEA only)
  await t.test('33. SEA_SOURCING_MGR is isolated to SEA across API lists, gates, CSVs, GeoJSON, and HTML pack', async () => {
    const seaShips = await reqJson(baseUrl, 'GET', '/api/shipments?year=2026', { apiKey: 'ed_sea_key' });
    assert.equal(seaShips.status, 200);
    assert.ok(seaShips.json.shipments.length >= 1);
    assert.ok(seaShips.json.shipments.every((s) => s.regionCode === 'SEA'));

    const crossGate = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-DE-WOD-02&year=2026', {
      apiKey: 'ed_sea_key',
    });
    assert.equal(crossGate.status, 403);
    assert.equal(crossGate.json.code, 'REGION_SCOPE_FORBIDDEN');

    const seaCsv = await reqJson(baseUrl, 'GET', '/api/exports/shipments.csv?year=2026', { apiKey: 'ed_sea_key' });
    assert.equal(seaCsv.status, 200);
    assert.ok(seaCsv.text.includes('SHP-2026-VN-COF-01'));
    assert.equal(seaCsv.text.includes('SHP-2026-DE-WOD-02'), false);
    assert.equal(seaCsv.text.includes('SHP-2026-BR-SOY-04'), false);

    const seaHtml = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html?year=2026', { apiKey: 'ed_sea_key' });
    assert.equal(seaHtml.status, 200);
    assert.equal(seaHtml.text.includes('SHP-2026-DE-WOD-02'), false);
  });

  // 34. Prototype Pollution Defense
  await t.test('34. Prototype pollution payload (__proto__ / constructor) is rejected with HTTP 400', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/exporters', {
      body: '{"name":"Evil","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  // 35. Hardened Protocol-First + Obfuscated-IP + Hex IPv4-Mapped IPv6 SSRF Defense
  await t.test('35. SSRF guard blocks file://, credentials, decimal/octal IP, metadata, and hex IPv4-mapped IPv6', () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('https://user:pass@hooks.example.com/cb').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/computeMetadata').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:7f00:0001]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://127.0.0.1:9999/hook', { allowLocalhost: false }).code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.customer.eu/eudr').allowed, true);
  });

  // 36. Live Dual-Secret HMAC Webhook Delivery, Rotation & Replay
  await t.test('36. Live local webhook delivery, dual-secret rotation grace window & replay verification', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          event: req.headers['x-eudrforge-event'],
          ts: req.headers['x-eudrforge-timestamp'],
          sig: req.headers['x-eudrforge-signature'],
          rawBody: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const rxPort = receiver.address().port;

    try {
      const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        body: { name: 'ERP EUDR Hook', url: `http://127.0.0.1:${rxPort}/hook`, events: ['*'] },
      });
      assert.equal(wh.status, 201);
      const oldSecret = wh.json.secret;

      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${wh.json.id}/rotate`, { body: {} });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.secret;
      assert.notEqual(oldSecret, newSecret);

      // Trigger event via radar sweep
      await reqJson(baseUrl, 'POST', '/api/radar/sweep', { body: { force: true } });
      await new Promise((r) => setTimeout(r, 150));

      assert.ok(received.length >= 1);
      const latest = received[received.length - 1];
      assert.equal(
        verifyWebhookSignature({ rawBody: latest.rawBody, timestamp: latest.ts, signatureHeader: latest.sig, secret: newSecret }),
        true
      );
      assert.equal(
        verifyWebhookSignature({ rawBody: latest.rawBody, timestamp: latest.ts, signatureHeader: latest.sig, secret: oldSecret }),
        true
      );

      const whList = await reqJson(baseUrl, 'GET', '/api/webhooks');
      const delId = whList.json.deliveries[whList.json.deliveries.length - 1].id;
      const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, { body: {} });
      assert.equal(replayed.status, 200);
      assert.equal(replayed.json.status, 'DELIVERED');
    } finally {
      await new Promise((r) => receiver.close(r));
    }
  });

  // 37. Live SSE Real-Time Event Stream
  await t.test('37. Live /api/events SSE stream delivers connected frame and live event broadcast', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-Api-Key': 'ed_admin_key' },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const firstChunk = await reader.read();
    const text1 = Buffer.from(firstChunk.value).toString('utf8');
    assert.ok(text1.includes('event: connected'));

    const sweepPromise = reqJson(baseUrl, 'POST', '/api/radar/sweep', { body: { force: true } });
    const secondChunk = await reader.read();
    await sweepPromise;
    const text2 = Buffer.from(secondChunk.value).toString('utf8');
    assert.ok(text2.includes('event: radar.sweep_completed'));
    controller.abort();
  });

  // 38. Raw Wire-Byte UTF-8 BOM (0xEF 0xBB 0xBF) CSV + Excel Formula-Injection Neutralization
  await t.test('38. CSV exports carry exact UTF-8 BOM wire bytes and neutralize Excel formula payloads', async () => {
    await reqJson(baseUrl, 'POST', '/api/shipments', {
      body: {
        shipmentRef: '=HYPERLINK("http://evil.example","CLICK")',
        exporterId: 'exp_vn_daklak',
        regionCode: 'SEA',
        commodity: 'COFFEE',
        hsCode: '09011100',
        description: '+cmd|" /C calc"!A0',
        netMassGrams: 100000,
        plotAllocations: [{ plotId: newPlotId, allocatedMassGrams: 100000 }],
      },
    });

    const res = await fetch(`${baseUrl}/api/exports/shipments.csv?year=2026`, {
      headers: { 'X-Api-Key': 'ed_admin_key' },
    });
    assert.equal(res.status, 200);
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.equal(bytes[0], 0xef);
    assert.equal(bytes[1], 0xbb);
    assert.equal(bytes[2], 0xbf);
    const csvStr = Buffer.from(bytes.slice(3)).toString('utf8');
    assert.ok(csvStr.includes("'=HYPERLINK("));
    assert.ok(csvStr.includes("'+cmd|"));
  });

  // 39. Plots CSV, DDS CSV & TRACES NT GeoJSON FeatureCollection Export
  await t.test('39. Plots CSV, DDS CSV & TRACES NT GeoJSON exports return valid structured payloads', async () => {
    const pRes = await fetch(`${baseUrl}/api/exports/plots.csv`, { headers: { 'X-Api-Key': 'ed_admin_key' } });
    const pBytes = new Uint8Array(await pRes.arrayBuffer());
    assert.deepEqual([pBytes[0], pBytes[1], pBytes[2]], [0xef, 0xbb, 0xbf]);

    const dRes = await fetch(`${baseUrl}/api/exports/dds.csv?year=2026`, { headers: { 'X-Api-Key': 'ed_admin_key' } });
    const dBytes = new Uint8Array(await dRes.arrayBuffer());
    assert.deepEqual([dBytes[0], dBytes[1], dBytes[2]], [0xef, 0xbb, 0xbf]);

    const gRes = await reqJson(baseUrl, 'GET', '/api/exports/traces.geojson?shipmentId=shp_vn_coffee_2026');
    assert.equal(gRes.status, 200);
    assert.equal(gRes.json.type, 'FeatureCollection');
    assert.equal(gRes.json.features.length, 1);
    assert.equal(gRes.json.features[0].id, 'VN-DLK-001');
  });

  // 40. XSS-Safe A4 Audit Pack HTML Export
  await t.test('40. A4 Audit Pack HTML escapes malicious script tags safely', async () => {
    await reqJson(baseUrl, 'POST', '/api/shipments', {
      body: {
        shipmentRef: 'SHP-XSS-TEST',
        exporterId: 'exp_vn_daklak',
        regionCode: 'SEA',
        commodity: 'COFFEE',
        hsCode: '09011100',
        description: '<script>alert("xss")</script>',
        netMassGrams: 100000,
        plotAllocations: [{ plotId: newPlotId, allocatedMassGrams: 100000 }],
      },
    });

    const htmlRes = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html?year=2026');
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert'), false);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  // 41. Public Posture Endpoint & Prometheus /metrics
  await t.test('41. Public /api/public/posture and Prometheus /metrics expose EUDR gauges', async () => {
    const pub = await reqJson(baseUrl, 'GET', '/api/public/posture', { apiKey: null });
    assert.equal(pub.status, 200);
    assert.equal(pub.json.regulation, 'EU 2023/1115');
    assert.ok(pub.json.ddsCertifiedCount >= 3);

    const met = await reqJson(baseUrl, 'GET', '/metrics', { apiKey: null });
    assert.equal(met.status, 200);
    assert.ok(met.text.includes('eudrforge_shipments_passing_gate'));
    assert.ok(met.text.includes('eudrforge_dds_certified_total'));
  });

  // 42. Official SDK Client Roundtrip
  await t.test('42. Official EUDRForgeClient SDK interacts seamlessly with live API', async () => {
    const client = new EUDRForgeClient({ baseUrl, apiKey: 'ed_admin_key' });
    const h = await client.getHealth();
    assert.equal(h.ok, true);
    const gate = await client.getCustomsGate({ shipmentRef: 'SHP-2026-VN-COF-01', reportingYear: 2026 });
    assert.equal(gate.gateStatus, 'PASS');
  });

  // 43. Express Middleware: requireEudrCustomsCleared (PASS -> next(), BLOCKED -> HTTP 451)
  await t.test('43. Express middleware passes cleared shipments and blocks non-compliant shipments with HTTP 451', async () => {
    const client = new EUDRForgeClient({ baseUrl, apiKey: 'ed_admin_key' });
    const mw = requireEudrCustomsCleared({ client });

    let nextCalled = false;
    const mockRes1 = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; } };
    await mw({ query: { shipmentRef: 'SHP-2026-VN-COF-01', year: '2026' } }, mockRes1, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    let nextCalled2 = false;
    const mockRes2 = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; } };
    await mw({ query: { shipmentRef: 'SHP-2026-CI-COC-03', year: '2026' } }, mockRes2, () => { nextCalled2 = true; });
    assert.equal(nextCalled2, false);
    assert.equal(mockRes2.statusCode, 451);
    assert.equal(mockRes2.body.code, 'EUDR_CUSTOMS_GATE_BLOCKED');
  });

  // 44. Express Middleware: eudrForgeWebhookMiddleware (Valid -> next(), Invalid -> HTTP 401)
  await t.test('44. Express webhook middleware rejects forged HMAC signatures with HTTP 401', () => {
    const mw = eudrForgeWebhookMiddleware({ secret: 'top_secret_123' });
    const resObj = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; } };
    let passed = false;
    mw({ headers: { 'x-eudrforge-timestamp': String(Math.floor(Date.now() / 1000)), 'x-eudrforge-signature': 'v1=deadbeef' }, rawBody: '{}' }, resObj, () => {
      passed = true;
    });
    assert.equal(passed, false);
    assert.equal(resObj.statusCode, 401);
  });

  // 45. Async CLI: status, validate-eori, validate-hs, validate-geojson
  await t.test('45. Official CLI executes status, validate-eori, validate-hs & validate-geojson offline/online', async () => {
    const cli = path.join(PRODUCT_ROOT, 'bin', 'eudrforge.js');
    const outStatus = await runCliAsync(cli, ['status', `--url=${baseUrl}`, '--key=ed_admin_key']);
    assert.equal(outStatus.status, 0);
    assert.equal(JSON.parse(outStatus.stdout).health.ok, true);

    const outEori = await runCliAsync(cli, ['validate-eori', 'DE8492017462910']);
    assert.equal(outEori.status, 0);
    assert.equal(JSON.parse(outEori.stdout).valid, true);

    const outHs = await runCliAsync(cli, ['validate-hs', '--commodity=COFFEE', '--hs=09011100']);
    assert.equal(outHs.status, 0);
    assert.equal(JSON.parse(outHs.stdout).valid, true);

    const outGeo = await runCliAsync(cli, [
      'validate-geojson',
      '--commodity=COFFEE',
      '--json={"type":"Point","coordinates":[108.041234,12.665123]}',
    ]);
    assert.equal(outGeo.status, 0);
    assert.equal(JSON.parse(outGeo.stdout).valid, true);
  });

  // 46. Async CLI: customs-gate Exit 0 (PASS) vs Exit 2 (BLOCKED) & verify-cert
  await t.test('46. CLI customs-gate exits 0 for PASS, exits 2 for BLOCKED, and verify-cert validates EDPS1', async () => {
    const cli = path.join(PRODUCT_ROOT, 'bin', 'eudrforge.js');
    const passRes = await runCliAsync(cli, ['customs-gate', '--shipment=SHP-2026-VN-COF-01', `--url=${baseUrl}`, '--key=ed_admin_key']);
    assert.equal(passRes.status, 0);
    assert.equal(JSON.parse(passRes.stdout).gateStatus, 'PASS');

    const blockedRes = await runCliAsync(cli, ['customs-gate', '--shipment=SHP-2026-CI-COC-03', `--url=${baseUrl}`, '--key=ed_admin_key']);
    assert.equal(blockedRes.status, 2);
    assert.equal(JSON.parse(blockedRes.stdout).gateStatus, 'BLOCKED');

    const certRes = await runCliAsync(cli, ['verify-cert', radarToken, '--prefix=EDPS1', `--url=${baseUrl}`]);
    assert.equal(certRes.status, 0);
    assert.equal(JSON.parse(certRes.stdout).valid, true);
  });

  // 47. Country Benchmarks CRUD & Inspection Quotas
  await t.test('47. Art. 29 Country Benchmarks update updates Art. 16 inspection quotas (1%/3%/9%)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/benchmarks', {
      apiKey: 'ed_director_key',
      body: { countryCode: 'GH', tier: 'HIGH', notes: 'Temporary elevated forest watch' },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.inspectionQuotaPct, 9);

    const list = await reqJson(baseUrl, 'GET', '/api/benchmarks');
    assert.ok(list.json.benchmarks.some((b) => b.countryCode === 'GH' && b.tier === 'HIGH'));
  });

  // 48. Upstream DDS Reference Inheritance (EUDR Art. 4(9))
  await t.test('48. Downstream derived product referencing upstream TRACES DDS passes risk check without re-submitting plots', async () => {
    const derived = await reqJson(baseUrl, 'POST', '/api/shipments', {
      apiKey: 'ed_officer_key',
      body: {
        shipmentRef: 'SHP-2026-EU-ROASTED-01',
        exporterId: 'exp_de_bavaria',
        regionCode: 'EU',
        commodity: 'COFFEE',
        hsCode: '09012100',
        description: 'Roasted Coffee Derived from Certified Upstream DDS',
        netMassGrams: 5000000,
        plotAllocations: [],
        upstreamDdsRefs: [{ referenceNumber: '26EUABCDEF1234', verificationNumber: '12345678' }],
      },
    });
    assert.equal(derived.status, 201);
    assert.equal(derived.json.riskSummary.blockers.length, 0);
  });

  // 49. MultiPolygon Area & Topology Validation
  await t.test('49. MultiPolygon disjoint parcels validate cleanly and sum geodesic areas', () => {
    const mp = {
      type: 'MultiPolygon',
      coordinates: [
        [
          [
            [108.041234, 12.661234],
            [108.043234, 12.661234],
            [108.043234, 12.663234],
            [108.041234, 12.663234],
            [108.041234, 12.661234],
          ],
        ],
        [
          [
            [108.051234, 12.671234],
            [108.053234, 12.671234],
            [108.053234, 12.673234],
            [108.051234, 12.673234],
            [108.051234, 12.671234],
          ],
        ],
      ],
    };
    const res = validatePlotGeoJson(mp, { commodity: 'RUBBER' });
    assert.equal(res.valid, true);
    assert.ok(BigInt(res.geodesicAreaSqm) > 80000n);
  });

  // 50. Declared vs Geodesic Area Critical Discrepancy Guard (>50%)
  await t.test('50. Geodesic vs declared area >50% discrepancy triggers AREA_DISCREPANCY_CRITICAL', () => {
    const poly = {
      type: 'Polygon',
      coordinates: [
        [
          [108.041234, 12.661234],
          [108.043234, 12.661234],
          [108.043234, 12.663234],
          [108.041234, 12.663234],
          [108.041234, 12.661234],
        ],
      ],
    };
    // Actual polygon is ~4.8 ha (48,000 m²); declaring 1,000,000 m² (100 ha) triggers critical discrepancy
    const res = validatePlotGeoJson(poly, { commodity: 'COFFEE', declaredAreaSqm: 1000000 });
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.code === 'AREA_DISCREPANCY_CRITICAL'));
  });

  // 51. Duplicate Consecutive Vertex & Degenerate Zero-Area Sliver Rejection
  await t.test('51. GeoJSON rejects consecutive duplicate vertices and degenerate zero-area slivers', () => {
    const dup = {
      type: 'Polygon',
      coordinates: [
        [
          [108.041234, 12.661234],
          [108.041234, 12.661234],
          [108.043234, 12.663234],
          [108.041234, 12.663234],
          [108.041234, 12.661234],
        ],
      ],
    };
    assert.ok(validatePlotGeoJson(dup, { commodity: 'COFFEE' }).errors.some((e) => e.code === 'DUPLICATE_CONSECUTIVE_VERTEX'));

    const sliver = {
      type: 'Polygon',
      coordinates: [
        [
          [108.041234, 12.661234],
          [108.042234, 12.661234],
          [108.043234, 12.661234],
          [108.041234, 12.661234],
        ],
      ],
    };
    assert.ok(validatePlotGeoJson(sliver, { commodity: 'COFFEE' }).errors.some((e) => e.code === 'ZERO_AREA_POLYGON'));
  });

  // 52. Unsupported GeoJSON Geometry Type Rejection
  await t.test('52. GeoJSON rejects unsupported LineString geometry per EC TRACES NT spec', () => {
    const line = { type: 'LineString', coordinates: [[108.041234, 12.661234], [108.043234, 12.663234]] };
    const res = validatePlotGeoJson(line, { commodity: 'COFFEE' });
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.code === 'UNSUPPORTED_GEOJSON_TYPE'));
  });

  // 53. Strict CSP Security Headers on Static UI & API
  await t.test('53. Strict CSP headers (script-src self; style-src self) served on HTML, JS, and API routes', async () => {
    for (const route of ['/', '/portal', '/app.js', '/portal.js', '/widget.js', '/styles.css', '/api/health']) {
      const r = await reqJson(baseUrl, 'GET', route, { apiKey: null });
      assert.equal(r.status, 200, `Expected 200 on ${route}`);
      const csp = r.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"), `Missing script-src self on ${route}`);
      assert.ok(csp.includes("style-src 'self'"), `Missing style-src self on ${route}`);
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
    }
  });

  // 54. Static Frontend CSP Hygiene Audit (Zero inline scripts/styles/handlers/innerHTML)
  await t.test('54. Frontend HTML & JS contain zero inline scripts, inline styles, on* handlers, or innerHTML', () => {
    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(src), false, `Inline <script> found in ${f}`);
      assert.equal(/\sstyle\s*=/i.test(src), false, `Inline style= found in ${f}`);
      assert.equal(/\son[a-z]+\s*=/i.test(src), false, `Inline on*= handler found in ${f}`);
    }
    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    for (const f of jsFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.equal(/\binnerHTML\b/.test(src), false, `innerHTML found in ${f}`);
      assert.equal(/\beval\s*\(/.test(src), false, `eval() found in ${f}`);
    }
  });

  // 55. 100% UI-to-API Route Parity Verification
  await t.test('55. Every /api/... endpoint referenced in public/app.js, portal.js, and widget.js exists in src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const foundRoutes = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      const matches = src.match(/\/api\/[a-zA-Z0-9_.\-/${}?=&]+/g) || [];
      for (const m of matches) {
        const clean = m.split('?')[0];
        foundRoutes.add(clean);
      }
    }
    assert.ok(foundRoutes.size >= 15);
    for (const route of foundRoutes) {
      const normalizedPrefix = route.split('${')[0].replace(/\/$/, '');
      assert.ok(serverSrc.includes(normalizedPrefix), `UI route ${route} not found in src/server.js`);
    }
  });

  // 56. Portal Admin Invite Creation (Salted Scrypt Hash Never Leaked)
  await t.test('56. Portal invite listing never exposes salted-scrypt pinHash', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: 'ed_director_key',
      body: { exporterId: 'exp_de_bavaria', pin: '884422' },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.pin, '884422');
    assert.equal(created.json.pinHash, undefined);

    const list = await reqJson(baseUrl, 'GET', '/api/portal/invites', { apiKey: 'ed_director_key' });
    assert.equal(list.status, 200);
    for (const inv of list.json.invites) {
      assert.equal(inv.pinHash, undefined);
    }
  });

  // 57. Server-Side Certificate Verification Endpoint
  await t.test('57. /api/certificates/verify verifies valid tokens and rejects tampered tokens', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      body: { token: radarToken, expectedPrefix: 'EDPS1' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);

    const bad = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      body: { token: `${radarToken.slice(0, -4)}AAAA`, expectedPrefix: 'EDPS1' },
    });
    assert.equal(bad.status, 200);
    assert.equal(bad.json.valid, false);
  });

  // 58. Tamper-Evident SHA-256 Audit Chain Verification
  await t.test('58. Tamper-evident SHA-256 audit chain verifies 100% intact and catches record mutation', async () => {
    const audit = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(audit.status, 200);
    assert.equal(audit.json.chain.valid, true);
    assert.ok(audit.json.chain.count >= 25);

    const cloned = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    cloned[1].action = 'tampered.action';
    const broken = verifyAuditChain(cloned);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'HASH_TAMPER_DETECTED');
  });

  // 59. Exporter Registration & 404 Handling
  await t.test('59. Registering new exporter and handling unknown routes return accurate status codes', async () => {
    const exp = await reqJson(baseUrl, 'POST', '/api/exporters', {
      apiKey: 'ed_director_key',
      body: { name: 'Kalimantan Sustainable Rubber PT', countryCode: 'ID', regionCode: 'SEA', commodities: ['RUBBER'] },
    });
    assert.equal(exp.status, 201);
    assert.equal(exp.json.countryCode, 'ID');

    const nf = await reqJson(baseUrl, 'GET', '/api/nonexistent-route');
    assert.equal(nf.status, 404);
    assert.equal(nf.json.code, 'NOT_FOUND');
  });

  // 60. AtomicStore Cold-Restart Persistence Across Full Server Reboot
  await t.test('60. AtomicStore persists plots, certified BR-PA DDS, JWKS, and audit chain across cold restart', async () => {
    await app.close();
    app = createServer({ dataFile: tmp.file, allowLocalhostWebhooks: true });
    bound = await app.listen(0, '127.0.0.1');
    baseUrl = bound.url;

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/customs?shipmentRef=SHP-2026-BR-SOY-04&year=2026');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.gateStatus, 'PASS');

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyRadarCertificate(radarToken, jwks).valid, true);

    const audit = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(audit.json.chain.valid, true);
  });
});
