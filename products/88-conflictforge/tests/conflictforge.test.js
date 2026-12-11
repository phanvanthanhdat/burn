'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createApp } = require('../src/server');
const { sha256Hex, verifyAuditChain, validateOutboundUrl } = require('../src/security');
const {
  ConflictForgeClient,
  verifySmelterCertificate,
  verifyDeclarationCertificate,
  verifyFormSdCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireConflictMineralsCleared,
  conflictForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_DIR, 'bin', 'conflictforge.js');

async function reqJson(baseUrl, method, route, { apiKey = 'cf_admin_key', bearer = null, body = null } = {}) {
  const headers = {};
  if (bearer) {
    headers.Authorization = `Bearer ${bearer}`;
  } else if (apiKey) {
    headers['X-Api-Key'] = apiKey;
  }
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
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, json, text };
}

test('ConflictForge 60-Point Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'conflictforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  let app = createApp({ dataFile, allowLocalhostWebhooks: true });

  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  let port = app.server.address().port;
  let baseUrl = `http://127.0.0.1:${port}`;

  // Local webhook sink for Test #45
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
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((resolve) => hookServer.listen(0, '127.0.0.1', resolve));
  const hookPort = hookServer.address().port;
  const hookUrl = `http://127.0.0.1:${hookPort}/sink`;

  t.after(async () => {
    await app.close();
    await new Promise((resolve) => hookServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let createdSmelterId;
  let createdSmelterCert;
  let cleanDeclId;
  let cleanDeclCert;
  let capId;
  let waiverId;
  let filing2026Id;
  let filing2026Cert;
  let webhookId;
  let webhookSecret;
  let firstDeliveryId;
  let portalToken;
  let portalJti;
  let vaultDocId;
  let uflpaProdSku = 'PV-XINJIANG-US';
  let uflpaSupId;

  await t.test('01. Health, JWKS Ed25519 key structure & strict security headers', async () => {
    const h = await reqJson(baseUrl, 'GET', '/api/health', { apiKey: null });
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.service, 'ConflictForge');
    assert.ok(h.headers.get('content-security-policy').includes("script-src 'self'"));
    assert.equal(h.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(h.headers.get('x-frame-options'), 'DENY');

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
    assert.equal(jwks.json.keys[0].alg, 'EdDSA');
  });

  await t.test('02. Seeded Overview KPIs, 6 Statutory Regimes & 3TG/Extended Catalog', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview?year=2026');
    assert.equal(r.status, 200);
    assert.equal(Object.keys(r.json.regimes).length, 6);
    assert.ok(r.json.regimes.SEC_FORM_SD);
    assert.ok(r.json.regimes.EU_2017_821);
    assert.ok(r.json.regimes.US_UFLPA);
    assert.equal(r.json.coveredCountries.length, 10);
    assert.ok(r.json.coveredCountries.includes('CD'));
    assert.equal(r.json.kpis.productsTotal, 3);
    assert.equal(r.json.kpis.smeltersTotal, 8);
  });

  await t.test('03. Exact BigInt EU 2017/821 Annex I import volume threshold check', async () => {
    const under = await reqJson(baseUrl, 'POST', '/api/calculators/eu-thresholds', {
      body: { tinKg: 4999, tantalumKg: 99, tungstenKg: 99, goldKg: 99 },
    });
    assert.equal(under.status, 200);
    assert.equal(under.json.inScopeEuUnionImporter, false);
    assert.equal(under.json.exceededMinerals.length, 0);

    const over = await reqJson(baseUrl, 'POST', '/api/calculators/eu-thresholds', {
      body: { tinKg: 5000, tantalumKg: 40, tungstenKg: 100, goldKg: 150 },
    });
    assert.equal(over.status, 200);
    assert.equal(over.json.inScopeEuUnionImporter, true);
    assert.deepEqual(over.json.exceededMinerals, ['TIN', 'TUNGSTEN', 'GOLD']);
    assert.equal(over.json.breakdown.GOLD.utilizationBps, 15000);
  });

  await t.test('04. Exact BigInt BOM-to-Smelter Roll-Up: 100% RMAP -> DRC_CONFLICT_FREE', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/calculators/bom-rollup', {
      body: {
        lines: [
          {
            partNumber: 'P1',
            mineral: 'TIN',
            componentMassGrams: '500',
            mineralMassGrams: '100',
            declarationCertified: true,
            recycledBps: 4000,
            smelterStatuses: ['RMAP_CONFORMANT'],
            coveredCountryExposed: false,
          },
          {
            partNumber: 'P2',
            mineral: 'GOLD',
            componentMassGrams: '200',
            mineralMassGrams: '50',
            declarationCertified: true,
            recycledBps: 1000,
            smelterStatuses: ['RMAP_CONFORMANT'],
            coveredCountryExposed: false,
          },
        ],
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.totalMineralMassGrams, '150');
    assert.equal(r.json.coverageBps, 10000);
    assert.equal(r.json.rmapConformantBps, 10000);
    // (100*4000 + 50*1000) / 150 = 450000 / 150 = 3000 bps
    assert.equal(r.json.recycledScrapBps, 3000);
    assert.equal(r.json.secDetermination, 'DRC_CONFLICT_FREE');
  });

  await t.test('05. Exact BigInt BOM Roll-Up detects UFLPA_DETENTION_RISK & NOT_FOUND_DRC_CONFLICT_FREE', async () => {
    const uflpa = await reqJson(baseUrl, 'POST', '/api/calculators/bom-rollup', {
      body: {
        lines: [
          {
            partNumber: 'CELL-1',
            mineral: 'POLYSILICON',
            componentMassGrams: 1000,
            mineralMassGrams: 250,
            declarationCertified: true,
            smelterStatuses: ['UFLPA_ENTITY_LIST'],
          },
        ],
      },
    });
    assert.equal(uflpa.status, 200);
    assert.equal(uflpa.json.secDetermination, 'UFLPA_DETENTION_RISK');
    assert.equal(uflpa.json.uflpaRiskDetected, true);

    const sanc = await reqJson(baseUrl, 'POST', '/api/calculators/bom-rollup', {
      body: {
        lines: [
          {
            partNumber: 'GOLD-1',
            mineral: 'GOLD',
            componentMassGrams: 100,
            mineralMassGrams: 10,
            declarationCertified: true,
            smelterStatuses: ['HIGH_RISK_SANCTIONED'],
          },
        ],
      },
    });
    assert.equal(sanc.status, 200);
    assert.equal(sanc.json.secDetermination, 'NOT_FOUND_DRC_CONFLICT_FREE');
  });

  await t.test('06. BOM Roll-Up rejects negative, non-integer, >10000 bps & mineral > component mass (400)', async () => {
    const neg = await reqJson(baseUrl, 'POST', '/api/calculators/bom-rollup', {
      body: { lines: [{ mineral: 'TIN', componentMassGrams: -5, mineralMassGrams: 1 }] },
    });
    assert.equal(neg.status, 400);

    const bps = await reqJson(baseUrl, 'POST', '/api/calculators/bom-rollup', {
      body: { lines: [{ mineral: 'TIN', componentMassGrams: 100, mineralMassGrams: 10, recycledBps: 10001 }] },
    });
    assert.equal(bps.status, 400);
    assert.equal(bps.json.code, 'INVALID_RECYCLED_BPS');

    const over = await reqJson(baseUrl, 'POST', '/api/calculators/bom-rollup', {
      body: { lines: [{ mineral: 'TIN', componentMassGrams: 10, mineralMassGrams: 25 }] },
    });
    assert.equal(over.status, 400);
    assert.equal(over.json.code, 'MINERAL_EXCEEDS_COMPONENT_MASS');
  });

  await t.test('07. Zero-Eval Declaration Linter catches CMRT <6.0, bad CID, recycled-DRC contradiction, UFLPA & Sanctioned', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/declarations/lint', {
      body: {
        templateType: 'CMRT',
        templateVersion: '5.12',
        signatoryName: '',
        recycledBps: 10000,
        drcCoveredCountrySourcing: true,
        originCountries: ['CN-XJ'],
        smelterCids: ['BAD_CID', 'CID009888', 'CID009999'],
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.passed, false);
    const codes = r.json.issues.map((i) => i.code);
    assert.ok(codes.includes('OUTDATED_CMRT_VERSION'));
    assert.ok(codes.includes('MISSING_DECLARATION_SIGNATORY'));
    assert.ok(codes.includes('RECYCLED_DRC_CONTRADICTION'));
    assert.ok(codes.includes('INVALID_SMELTER_CID'));
    assert.ok(codes.includes('UFLPA_FORCED_LABOR_HIT'));
    assert.ok(codes.includes('SANCTIONED_SMELTER_HIT'));
  });

  await t.test('08. Duplicate Product SKU rejected (409) & invalid UFLPA sector rejected (422)', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/products', {
      body: { sku: 'MCU-IOT-US', name: 'Duplicate', regionCode: 'US' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_PRODUCT_SKU');

    const bad = await reqJson(baseUrl, 'POST', '/api/products', {
      body: { sku: 'BAD-SEC-1', name: 'Bad', regionCode: 'US', uflpaSector: 'INVALID_SECTOR' },
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'INVALID_UFLPA_SECTOR');
  });

  await t.test('09. Register Supplier validates 9-digit DUNS (422) & rejects duplicate supplierCode (409)', async () => {
    const badDuns = await reqJson(baseUrl, 'POST', '/api/suppliers', {
      body: { supplierCode: 'SUP-NEW-1', name: 'Bad DUNS', duns: '12345', regionCode: 'US' },
    });
    assert.equal(badDuns.status, 422);
    assert.equal(badDuns.json.code, 'INVALID_DUNS_FORMAT');

    const dup = await reqJson(baseUrl, 'POST', '/api/suppliers', {
      body: { supplierCode: 'SUP-APEX-US', name: 'Dup', duns: '999888777', regionCode: 'US' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_SUPPLIER_CODE');
  });

  await t.test('10. Register RMI Smelter validates CID format (422) & rejects duplicate CID (409)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/smelters', {
      body: { cid: 'SMELTER-99', name: 'Invalid', mineral: 'TIN', countryCode: 'DE' },
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'INVALID_SMELTER_CID');

    const dup = await reqJson(baseUrl, 'POST', '/api/smelters', {
      body: { cid: 'CID001105', name: 'Dup MSC', mineral: 'TIN', countryCode: 'MY' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_SMELTER_CID');
  });

  await t.test('11. Register new RMI Smelter & verify Strict SoD blocks self-certification (409)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/smelters', {
      apiKey: 'cf_mgr_key',
      body: {
        cid: 'CID004411',
        name: 'Aurubis Belgium NV',
        mineral: 'TIN',
        countryCode: 'BE',
        rmapStatus: 'RMAP_CONFORMANT',
      },
    });
    assert.equal(created.status, 201);
    createdSmelterId = created.json.smelter.id;

    const selfCert = await reqJson(baseUrl, 'POST', `/api/smelters/${createdSmelterId}/certify`, {
      apiKey: 'cf_mgr_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('12. Independent CFO certifies Smelter & issues offline-verifiable Ed25519 CFSM1 cert', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/smelters/${createdSmelterId}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.smelter.status, 'VERIFIED');
    createdSmelterCert = cert.json.smelter.certificate.token;
    assert.ok(createdSmelterCert.startsWith('CFSM1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const verified = verifySmelterCertificate(createdSmelterCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.cid, 'CID004411');
  });

  await t.test('13. Submitting declaration into locked 2025 SEC Form SD year blocked (423 PERIOD_LOCKED)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_eng_key',
      body: {
        supplierId: 'sup_apex_us',
        reportingYear: 2025,
        templateType: 'CMRT',
        templateVersion: '6.4',
        revision: 2,
        signatoryName: 'Elena Rostova',
        smelterCids: ['CID001105'],
      },
    });
    assert.equal(r.status, 423);
    assert.equal(r.json.code, 'PERIOD_LOCKED');
  });

  await t.test('14. Duplicate (supplier, year, template, revision) declaration rejected (409 DUPLICATE_DECLARATION)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_eng_key',
      body: {
        supplierId: 'sup_apex_us',
        reportingYear: 2026,
        templateType: 'CMRT',
        templateVersion: '6.4',
        revision: 1,
        signatoryName: 'Elena Rostova',
        smelterCids: ['CID001105'],
      },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, 'DUPLICATE_DECLARATION');
  });

  await t.test('15. Declaration with UFLPA Entity List smelter blocked from certification (409 HIGH_RISK_SMELTER_BLOCKED)', async () => {
    const sup = await reqJson(baseUrl, 'POST', '/api/suppliers', {
      apiKey: 'cf_admin_key',
      body: {
        supplierCode: 'SUP-TEST-UFLPA',
        name: 'Test Polysilicon Sub-Tier',
        duns: '555666777',
        regionCode: 'US',
        uflpaSector: 'POLYSILICON',
      },
    });
    assert.equal(sup.status, 201);
    uflpaSupId = sup.json.supplier.id;

    const sub = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_eng_key',
      body: {
        supplierId: uflpaSupId,
        reportingYear: 2026,
        templateType: 'CMRT',
        templateVersion: '6.4',
        revision: 1,
        signatoryName: 'Officer A',
        originCountries: ['CN-XJ'],
        smelterCids: ['CID009888'],
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.declaration.uflpaRiskDetected, true);

    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${sub.json.declaration.id}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.code, 'HIGH_RISK_SMELTER_BLOCKED');
  });

  await t.test('16. Declaration with OFAC-sanctioned smelter blocked from certification (409 HIGH_RISK_SMELTER_BLOCKED)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_eng_key',
      body: {
        supplierId: uflpaSupId,
        reportingYear: 2026,
        templateType: 'CMRT',
        templateVersion: '6.4',
        revision: 2,
        signatoryName: 'Officer B',
        originCountries: ['RU'],
        smelterCids: ['CID009999'],
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.declaration.sanctionedSmelterDetected, true);

    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${sub.json.declaration.id}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.code, 'HIGH_RISK_SMELTER_BLOCKED');
  });

  await t.test('17. Declaration with lint error (outdated CMRT 5.1) blocked from certification (409 DECLARATION_LINT_BLOCKED)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_eng_key',
      body: {
        supplierId: 'sup_apex_us',
        reportingYear: 2026,
        templateType: 'CMRT',
        templateVersion: '5.1',
        revision: 2,
        signatoryName: 'Elena Rostova',
        smelterCids: ['CID001105'],
      },
    });
    assert.equal(sub.status, 201);

    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${sub.json.declaration.id}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.code, 'DECLARATION_LINT_BLOCKED');
  });

  await t.test('18. Strict SoD blocks declaration submitter from self-certifying (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_mgr_key',
      body: {
        supplierId: 'sup_apex_us',
        reportingYear: 2026,
        templateType: 'EMRT',
        templateVersion: '1.3',
        revision: 1,
        signatoryName: 'Elena Rostova',
        originCountries: ['FI'],
        smelterCids: ['CID003210'],
      },
    });
    assert.equal(sub.status, 201);
    cleanDeclId = sub.json.declaration.id;

    const selfCert = await reqJson(baseUrl, 'POST', `/api/declarations/${cleanDeclId}/certify`, {
      apiKey: 'cf_mgr_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('19. Independent CFO certifies EMRT 1.3 declaration & seals offline-verifiable Ed25519 CFCM1 cert', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${cleanDeclId}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.declaration.status, 'CERTIFIED');
    cleanDeclCert = cert.json.declaration.certificate.token;
    assert.ok(cleanDeclCert.startsWith('CFCM1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const verified = verifyDeclarationCertificate(cleanDeclCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.templateType, 'EMRT');
  });

  await t.test('20. Clean seeded product MCU-IOT-US passes Supply-Chain Release Gate (PASS / DRC_CONFLICT_FREE)', async () => {
    const g = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=MCU-IOT-US&year=2026');
    assert.equal(g.status, 200);
    assert.equal(g.json.gateStatus, 'PASS');
    assert.equal(g.json.rollup.secDetermination, 'DRC_CONFLICT_FREE');
    assert.equal(g.json.rollup.coverageBps, 10000);
    assert.equal(g.json.rollup.rmapConformantBps, 10000);
  });

  await t.test('21. Product BMS-48V-US with uncertified declaration + unmitigated non-conformant smelter is BLOCKED', async () => {
    const g = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=BMS-48V-US&year=2026');
    assert.equal(g.status, 200);
    assert.equal(g.json.gateStatus, 'BLOCKED');
    const codes = g.json.blockers.map((b) => b.code);
    assert.ok(codes.includes('NON_CONFORMANT_SMELTER_NO_CAP'));
    assert.ok(codes.includes('UNCERTIFIED_SUPPLIER_DECLARATION'));
  });

  await t.test('22. Create 90-day OECD Step 3 Smelter Removal CAP & verify Strict SoD blocks self-verification (409)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/caps', {
      apiKey: 'cf_mgr_key',
      body: {
        supplierId: 'sup_solar_us',
        smelterCid: 'CID009101',
        replacementCid: 'CID001105',
        actionPlan: 'Transition Tin supply from Kivu Artisanal to MSC RMAP Conformant',
        dueDays: 90,
      },
    });
    assert.equal(created.status, 201);
    capId = created.json.cap.id;

    const selfVerify = await reqJson(baseUrl, 'POST', `/api/caps/${capId}/verify`, {
      apiKey: 'cf_mgr_key',
      body: { evidenceRef: 'PO-TRANSITION-2026-09' },
    });
    assert.equal(selfVerify.status, 409);
    assert.equal(selfVerify.json.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('23. CAP closure enforces RMAP_CONFORMANT replacement & evidenceRef (422) and succeeds via CFO', async () => {
    const noEv = await reqJson(baseUrl, 'POST', `/api/caps/${capId}/verify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(noEv.status, 422);
    assert.equal(noEv.json.code, 'MISSING_CAP_EVIDENCE');

    const badRepl = await reqJson(baseUrl, 'POST', `/api/caps/${capId}/verify`, {
      apiKey: 'cf_cfo_key',
      body: { replacementCid: 'CID009101', evidenceRef: 'EV-1' },
    });
    assert.equal(badRepl.status, 422);
    assert.equal(badRepl.json.code, 'INVALID_REPLACEMENT_SMELTER');

    const ok = await reqJson(baseUrl, 'POST', `/api/caps/${capId}/verify`, {
      apiKey: 'cf_cfo_key',
      body: { replacementCid: 'CID001105', evidenceRef: 'PO-MSC-2026-VERIFIED' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.cap.status, 'VERIFIED_CLOSED');
  });

  await t.test('24. Clean rev 2 declaration + independent CFO CFCM1 certification flips BMS-48V-US gate to PASS', async () => {
    const rev2 = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_eng_key',
      body: {
        supplierId: 'sup_solar_us',
        reportingYear: 2026,
        templateType: 'CMRT',
        templateVersion: '6.4',
        revision: 2,
        signatoryName: 'Marcus Vance',
        originCountries: ['MY', 'US'],
        recycledBps: 2500,
        smelterCids: ['CID001105', 'CID002589'],
      },
    });
    assert.equal(rev2.status, 201);

    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${rev2.json.declaration.id}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 200);

    const g = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=BMS-48V-US&year=2026');
    assert.equal(g.status, 200);
    assert.equal(g.json.gateStatus, 'PASS');
    assert.equal(g.json.rollup.secDetermination, 'DRC_CONFLICT_FREE');
  });

  await t.test('25. Temporary Waivers strictly forbid UFLPA_FORCED_LABOR & SANCTIONED_SMELTER (409 STATUTORY_WAIVER_FORBIDDEN)', async () => {
    const w1 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'cf_eng_key',
      body: { waiverType: 'UFLPA_FORCED_LABOR', productId: 'prod_bms_us', justification: 'Attempt illegal UFLPA bypass' },
    });
    assert.equal(w1.status, 409);
    assert.equal(w1.json.code, 'STATUTORY_WAIVER_FORBIDDEN');

    const w2 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'cf_eng_key',
      body: { waiverType: 'SANCTIONED_SMELTER', productId: 'prod_bms_us', justification: 'Attempt illegal OFAC bypass' },
    });
    assert.equal(w2.status, 409);
    assert.equal(w2.json.code, 'STATUTORY_WAIVER_FORBIDDEN');
  });

  await t.test('26. Valid SMELTER_TRANSITION_90D waiver enforces Dual-Control SoD (409), seals CFWA1 & revokes cleanly', async () => {
    const reqW = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'cf_mgr_key',
      body: {
        waiverType: 'SMELTER_TRANSITION_90D',
        productId: 'prod_bms_us',
        durationDays: 30,
        justification: 'Approved 30d smelter transition grace',
      },
    });
    assert.equal(reqW.status, 201);
    waiverId = reqW.json.waiver.id;

    const selfApp = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/approve`, {
      apiKey: 'cf_mgr_key',
      body: {},
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const appW = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/approve`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(appW.status, 200);
    assert.equal(appW.json.waiver.status, 'APPROVED');
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyWaiverCertificate(appW.json.waiver.certificate.token, jwks).valid, true);

    const revW = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/revoke`, {
      apiKey: 'cf_cfo_key',
      body: { reason: 'Transition completed early' },
    });
    assert.equal(revW.status, 200);
    assert.equal(revW.json.waiver.status, 'REVOKED');
  });

  await t.test('27. RCOI_IN_PROGRESS waiver temporarily clears missing-declaration product until revoked', async () => {
    const newSup = await reqJson(baseUrl, 'POST', '/api/suppliers', {
      apiKey: 'cf_admin_key',
      body: { supplierCode: 'SUP-NEW-RCOI', name: 'New Tier-1 Supplier', duns: '445566778', regionCode: 'US' },
    });
    assert.equal(newSup.status, 201);
    const newProd = await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: 'cf_admin_key',
      body: {
        sku: 'RCOI-TEMP-US',
        name: 'New Prototype Sensor',
        regionCode: 'US',
        bomComponents: [
          { partNumber: 'SENS-1', supplierId: newSup.json.supplier.id, mineral: 'TIN', componentMassGrams: 50, mineralMassGrams: 5 },
        ],
      },
    });
    assert.equal(newProd.status, 201);

    const gBlocked = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=RCOI-TEMP-US&year=2026');
    assert.equal(gBlocked.json.gateStatus, 'BLOCKED');

    const wReq = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'cf_eng_key',
      body: { waiverType: 'RCOI_IN_PROGRESS', productId: newProd.json.product.id, durationDays: 14 },
    });
    await reqJson(baseUrl, 'POST', `/api/waivers/${wReq.json.waiver.id}/approve`, { apiKey: 'cf_cfo_key', body: {} });

    const gPass = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=RCOI-TEMP-US&year=2026');
    assert.equal(gPass.json.gateStatus, 'PASS');

    await reqJson(baseUrl, 'POST', `/api/waivers/${wReq.json.waiver.id}/revoke`, { apiKey: 'cf_cfo_key', body: {} });
    const gBlockedAgain = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=RCOI-TEMP-US&year=2026');
    assert.equal(gBlockedAgain.json.gateStatus, 'BLOCKED');
  });

  await t.test('28. SEC Form SD Draft Creation rejects duplicate draft (409) & Strict SoD blocks self-certification (409)', async () => {
    const draft = await reqJson(baseUrl, 'POST', '/api/form-sd', {
      apiKey: 'cf_mgr_key',
      body: {
        reportingYear: 2026,
        cik: '0001849201',
        issuerName: 'ConflictForge Manufacturing Corp.',
        ipsaAuditFeeCents: 3000000,
        remediationReserveCents: 600000,
      },
    });
    assert.equal(draft.status, 201);
    filing2026Id = draft.json.filing.id;

    const dup = await reqJson(baseUrl, 'POST', '/api/form-sd', {
      apiKey: 'cf_mgr_key',
      body: { reportingYear: 2026 },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_FORM_SD_FILING');

    const selfCert = await reqJson(baseUrl, 'POST', `/api/form-sd/${filing2026Id}/certify`, {
      apiKey: 'cf_mgr_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('29. SEC Form SD Certification blocked while unresolved UFLPA product hit exists (409 FORM_SD_BLOCKERS_ACTIVE)', async () => {
    const badProd = await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: 'cf_admin_key',
      body: {
        sku: uflpaProdSku,
        name: 'Solar Panel Exposed to Xinjiang Silicon',
        regionCode: 'US',
        uflpaSector: 'POLYSILICON',
        bomComponents: [
          { partNumber: 'SI-01', supplierId: uflpaSupId, mineral: 'POLYSILICON', componentMassGrams: 1000, mineralMassGrams: 200 },
        ],
      },
    });
    assert.equal(badProd.status, 201);

    const blocked = await reqJson(baseUrl, 'POST', `/api/form-sd/${filing2026Id}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'FORM_SD_BLOCKERS_ACTIVE');

    // Clean up UFLPA supplier by submitting & certifying rev 3 with clean RMAP smelter so Form SD can lock cleanly
    const cleanRev3 = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_eng_key',
      body: {
        supplierId: uflpaSupId,
        reportingYear: 2026,
        templateType: 'CMRT',
        templateVersion: '6.4',
        revision: 3,
        signatoryName: 'Officer Clean',
        originCountries: ['US'],
        smelterCids: ['CID002589'],
      },
    });
    assert.equal(cleanRev3.status, 201);
    const certClean = await reqJson(baseUrl, 'POST', `/api/declarations/${cleanRev3.json.declaration.id}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(certClean.status, 200);
  });

  await t.test('30. Independent CFO certifies SEC Form SD FY2026 (CFSD1), locks 2026 (423) & balances GAAP JEs', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/form-sd/${filing2026Id}/certify`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.filing.status, 'CERTIFIED_LOCKED');
    filing2026Cert = cert.json.filing.certificate.token;
    assert.ok(filing2026Cert.startsWith('CFSD1.'));

    // Strictly balanced GAAP JEs (Debits === Credits)
    let debits = 0n;
    let credits = 0n;
    for (const je of cert.json.filing.journalEntries) {
      debits += BigInt(je.debitCents);
      credits += BigInt(je.creditCents);
    }
    assert.equal(debits, 3600000n);
    assert.equal(credits, 3600000n);

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const ver = verifyFormSdCertificate(filing2026Cert, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.reportingYear, 2026);

    // 2026 is now permanently locked
    const lockedTry = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'cf_eng_key',
      body: {
        supplierId: 'sup_apex_us',
        reportingYear: 2026,
        templateType: 'CMRT',
        templateVersion: '6.4',
        revision: 9,
        signatoryName: 'Late',
        smelterCids: ['CID001105'],
      },
    });
    assert.equal(lockedTry.status, 423);
    assert.equal(lockedTry.json.code, 'PERIOD_LOCKED');
  });

  await t.test('31. Global SEC/CBP Audit Freeze blocks mutations (423) & forces Release Gate BLOCKED until released', async () => {
    const on = await reqJson(baseUrl, 'POST', '/api/governance/audit-freeze', {
      apiKey: 'cf_cfo_key',
      body: { active: true, reason: 'CBP UFLPA Detention Inquiry' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.auditFreeze.active, true);

    const mut = await reqJson(baseUrl, 'POST', '/api/smelters', {
      apiKey: 'cf_admin_key',
      body: { cid: 'CID007777', name: 'Blocked During Freeze', mineral: 'TIN', countryCode: 'DE' },
    });
    assert.equal(mut.status, 423);
    assert.equal(mut.json.code, 'AUDIT_FREEZE_ACTIVE');

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=MCU-IOT-US&year=2026');
    assert.equal(gate.json.gateStatus, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'AUDIT_FREEZE_ACTIVE'));

    const off = await reqJson(baseUrl, 'POST', '/api/governance/audit-freeze', {
      apiKey: 'cf_cfo_key',
      body: { active: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.auditFreeze.active, false);
  });

  await t.test('32. Compliance Posture Radar seals CFPS1, enforces 24h cooldown (429) & allows ADMIN force', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: 'cf_mgr_key',
      body: { reportingYear: 2026 },
    });
    assert.equal(r1.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyRadarCertificate(r1.json.sweep.certificate.token, jwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: 'cf_mgr_key',
      body: { reportingYear: 2026, force: true },
    });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const r3 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: 'cf_admin_key',
      body: { reportingYear: 2026, force: true },
    });
    assert.equal(r3.status, 200);
  });

  await t.test('33. Dual-Key Zero-Downtime Ed25519 JWKS Rotation keeps prior certs valid while new certs use new kid', async () => {
    const beforeJwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const oldKid = beforeJwks.keys[0].kid;

    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: 'cf_cfo_key', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    assert.notEqual(rot.json.jwks.keys[0].kid, oldKid);
    assert.equal(rot.json.jwks.keys[1].kid, oldKid);

    // Prior cert signed by oldKid still verifies offline
    assert.equal(verifyFormSdCertificate(filing2026Cert, rot.json.jwks).valid, true);
    assert.equal(verifySmelterCertificate(createdSmelterCert, rot.json.jwks).valid, true);
  });

  await t.test('34. 6-Role RBAC: AUDITOR blocked from mutations (403) & SQE blocked from certifying (403)', async () => {
    const audMut = await reqJson(baseUrl, 'POST', '/api/smelters', {
      apiKey: 'cf_aud_key',
      body: { cid: 'CID008111', name: 'Aud Try', mineral: 'TIN', countryCode: 'US' },
    });
    assert.equal(audMut.status, 403);

    const engCert = await reqJson(baseUrl, 'POST', `/api/smelters/${createdSmelterId}/certify`, {
      apiKey: 'cf_eng_key',
      body: {},
    });
    assert.equal(engCert.status, 403);
  });

  await t.test('35. Region-Scoped RBAC: EU_COMPLIANCE_MGR strictly isolated to EU across API, Vault & Exports', async () => {
    const prods = await reqJson(baseUrl, 'GET', '/api/products?year=2026', { apiKey: 'cf_eu_key' });
    assert.equal(prods.status, 200);
    assert.ok(prods.json.products.length >= 1);
    assert.ok(prods.json.products.every((p) => p.regionCode === 'EU'));

    const usGate = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=MCU-IOT-US&year=2026', { apiKey: 'cf_eu_key' });
    assert.equal(usGate.status, 403);
    assert.equal(usGate.json.code, 'REGION_SCOPE_FORBIDDEN');

    const vault = await reqJson(baseUrl, 'GET', '/api/vault', { apiKey: 'cf_eu_key' });
    assert.equal(vault.status, 200);
    assert.ok(vault.json.documents.every((d) => d.regionCode === 'EU'));

    const csv = await reqJson(baseUrl, 'GET', '/api/exports/bom-rollup.csv?year=2026', { apiKey: 'cf_eu_key' });
    assert.equal(csv.status, 200);
    assert.ok(csv.text.includes('INV-800V-EU'));
    assert.ok(!csv.text.includes('MCU-IOT-US'));
  });

  await t.test('36. 7-Year AES-256-GCM AAD Vault encrypts, decrypts round-trip & detects tampering (422)', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: 'cf_admin_key',
      body: {
        supplierId: 'sup_solar_us',
        productId: 'prod_bms_us',
        docType: 'UFLPA_CHAIN_OF_CUSTODY',
        title: 'SunPeak Smelter Invoice & Chain of Custody',
        content: 'CONFIDENTIAL-SMELTER-BILL-OF-LADING-2026-0091',
        legalHold: true,
        legalHoldReason: '7-Year CBP UFLPA Detention Defense Hold',
      },
    });
    assert.equal(stored.status, 201);
    vaultDocId = stored.json.document.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL-SMELTER-BILL-OF-LADING-2026-0091');

    // Tamper ciphertext in memory & verify 422 VAULT_TAMPER_DETECTED
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === vaultDocId);
    const origCt = rawDoc.ctHex;
    rawDoc.ctHex = (origCt[0] === 'a' ? 'b' : 'a') + origCt.slice(1);
    const tampered = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rawDoc.ctHex = origCt;
  });

  await t.test('37. Vault Master KEK Rotation re-wraps all per-supplier DEKs cleanly without breaking decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: 'cf_cfo_key', body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedSupplierDeks >= 1);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL-SMELTER-BILL-OF-LADING-2026-0091');
  });

  await t.test('38. Vault 7-Year Legal Hold blocks cryptographic shredding (409 LEGAL_HOLD_ACTIVE)', async () => {
    const shred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(shred.status, 409);
    assert.equal(shred.json.code, 'LEGAL_HOLD_ACTIVE');
  });

  await t.test('39. Releasing Legal Hold allows irreversible cryptographic shredding (410 VAULT_DOCUMENT_SHREDDED)', async () => {
    const rel = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      apiKey: 'cf_cfo_key',
      body: { enabled: false },
    });
    assert.equal(rel.status, 200);
    assert.equal(rel.json.document.legalHold, false);

    const shred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(shred.status, 200);
    assert.equal(shred.json.document.shredded, true);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, {
      apiKey: 'cf_cfo_key',
      body: {},
    });
    assert.equal(dec.status, 410);
    assert.equal(dec.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('40. External Supplier Portal login rejects wrong PIN (401) & issues CFSP1 bearer token on valid PIN', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_demo_sup_solar', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteId: 'inv_demo_sup_solar', pin: '619482' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('CFSP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('41. Supplier Portal enforces strict zero-leakage anti-IDOR isolation across suppliers (403)', async () => {
    const own = await reqJson(baseUrl, 'GET', '/api/portal/workspace', { bearer: portalToken });
    assert.equal(own.status, 200);
    assert.equal(own.json.supplier.supplierCode, 'SUP-SOLAR-US');
    assert.ok(own.json.declarations.every((d) => d.supplierId === 'sup_solar_us'));

    const idorGet = await reqJson(baseUrl, 'GET', '/api/portal/workspace?supplierId=sup_nordic_eu', {
      bearer: portalToken,
    });
    assert.equal(idorGet.status, 403);
    assert.equal(idorGet.json.code, 'PORTAL_SUPPLIER_ISOLATION');

    const idorPost = await reqJson(baseUrl, 'POST', '/api/portal/declarations', {
      bearer: portalToken,
      body: {
        supplierId: 'sup_nordic_eu',
        reportingYear: 2027,
        templateType: 'CMRT',
        templateVersion: '6.4',
        signatoryName: 'Spoofed',
        smelterCids: ['CID001105'],
      },
    });
    assert.equal(idorPost.status, 403);
    assert.equal(idorPost.json.code, 'PORTAL_SUPPLIER_ISOLATION');
  });

  await t.test('42. Supplier Portal live CMRT submission (2027) & Admin JTI revocation invalidates token (401)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/declarations', {
      bearer: portalToken,
      body: {
        reportingYear: 2027,
        templateType: 'CMRT',
        templateVersion: '6.4',
        revision: 1,
        signatoryName: 'Marcus Vance',
        originCountries: ['MY', 'US'],
        recycledBps: 3000,
        smelterCids: ['CID001105', 'CID002589'],
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.declaration.submittedVia, 'PORTAL');

    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: 'cf_admin_key',
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/workspace', { bearer: portalToken });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('43. Admin Portal Invite Creation works without being shadowed by external portal token guard', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: 'cf_mgr_key',
      body: { supplierId: 'sup_apex_us', pin: '449922' },
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.oneTimePin, '449922');

    const list = await reqJson(baseUrl, 'GET', '/api/portal/invites', { apiKey: 'cf_mgr_key' });
    assert.equal(list.status, 200);
    assert.ok(list.json.invites.some((i) => i.id === inv.json.invite.id));
  });

  await t.test('44. Hardened Protocol-First SSRF Guard blocks dangerous schemes, metadata, private, obfuscated & hex IPv6', async () => {
    const cases = [
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['gopher://127.0.0.1:6379/', 'SSRF_PROTOCOL_BLOCKED'],
      ['http://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata', 'SSRF_METADATA_BLOCKED'],
      ['http://10.0.0.5/internal', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://[::ffff:7f00:1]/loopback', 'SSRF_PRIVATE_IP_BLOCKED'],
    ];
    for (const [url, expectedCode] of cases) {
      const check = validateOutboundUrl(url, { allowLocalhost: false });
      assert.equal(check.allowed, false, `Expected blocked for ${url}`);
      assert.equal(check.code, expectedCode, `Unexpected code for ${url}: ${check.code}`);
    }
  });

  await t.test('45. Live Dual-Secret HMAC-SHA256 Webhook delivery, signature verification, secret rotation & replay', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: 'cf_admin_key',
      body: { name: 'Local Sink', url: hookUrl, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    webhookId = wh.json.webhook.id;
    webhookSecret = wh.json.webhook.secret;

    // Trigger live event
    await reqJson(baseUrl, 'POST', '/api/smelters', {
      apiKey: 'cf_admin_key',
      body: { cid: 'CID006611', name: 'Webhook Trigger Smelter', mineral: 'GOLD', countryCode: 'CH', rmapStatus: 'RMAP_CONFORMANT' },
    });

    // Wait briefly for async delivery
    for (let i = 0; i < 20 && receivedHooks.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(receivedHooks.length >= 1);
    const first = receivedHooks[0];
    const okSig = verifyWebhookSignature({
      rawBody: first.rawBody,
      timestamp: first.headers['x-conflictforge-timestamp'],
      signatureHeader: first.headers['x-conflictforge-signature'],
      secret: webhookSecret,
    });
    assert.equal(okSig, true);

    // Rotate secret & verify dual signature accepts both old & new secret on replay
    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, {
      apiKey: 'cf_admin_key',
      body: {},
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.webhook.secret;

    const listWh = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: 'cf_admin_key' });
    firstDeliveryId = listWh.json.deliveries[0].id;
    const beforeCount = receivedHooks.length;
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${firstDeliveryId}/replay`, {
      apiKey: 'cf_admin_key',
      body: {},
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'DELIVERED');
    assert.ok(receivedHooks.length > beforeCount);

    const latest = receivedHooks[receivedHooks.length - 1];
    assert.equal(
      verifyWebhookSignature({
        rawBody: latest.rawBody,
        timestamp: latest.headers['x-conflictforge-timestamp'],
        signatureHeader: latest.headers['x-conflictforge-signature'],
        secret: webhookSecret,
      }),
      true
    );
    assert.equal(
      verifyWebhookSignature({
        rawBody: latest.rawBody,
        timestamp: latest.headers['x-conflictforge-timestamp'],
        signatureHeader: latest.headers['x-conflictforge-signature'],
        secret: newSecret,
      }),
      true
    );
  });

  await t.test('46. Real-Time SSE Event Stream emits connected & live broadcast frames', async () => {
    const frames = await new Promise((resolve, reject) => {
      const collected = [];
      const req = http.request(
        `${baseUrl}/api/events`,
        { headers: { 'X-Api-Key': 'cf_admin_key' } },
        (res) => {
          assert.equal(res.statusCode, 200);
          res.on('data', (chunk) => {
            collected.push(chunk.toString('utf8'));
            const joined = collected.join('');
            if (joined.includes('event: connected') && joined.includes('event: smelter.registered')) {
              req.destroy();
              resolve(joined);
            }
          });
          // Trigger live broadcast once connected
          setTimeout(() => {
            reqJson(baseUrl, 'POST', '/api/smelters', {
              apiKey: 'cf_admin_key',
              body: { cid: 'CID006622', name: 'SSE Live Smelter', mineral: 'TIN', countryCode: 'JP', rmapStatus: 'RMAP_CONFORMANT' },
            }).catch(reject);
          }, 30);
        }
      );
      req.on('error', () => {});
      req.end();
      setTimeout(() => reject(new Error('SSE timeout')), 3000);
    });
    assert.ok(frames.includes('event: connected'));
    assert.ok(frames.includes('event: smelter.registered'));
  });

  await t.test('47. Wire-Verified Raw UTF-8 BOM (0xEF 0xBB 0xBF) CSVs neutralize Excel/Sheets formula injection', async () => {
    // Seed a formula-injection smelter name
    await reqJson(baseUrl, 'POST', '/api/smelters', {
      apiKey: 'cf_admin_key',
      body: { cid: 'CID006633', name: '=HYPERLINK("http://evil.test","Click")', mineral: 'TIN', countryCode: 'US', rmapStatus: 'RMAP_ACTIVE' },
    });

    for (const ep of ['/api/exports/smelters.csv', '/api/exports/declarations.csv', '/api/exports/bom-rollup.csv?year=2026']) {
      const res = await fetch(`${baseUrl}${ep}`, { headers: { 'X-Api-Key': 'cf_admin_key' } });
      assert.equal(res.status, 200);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.equal(buf[0], 0xef, `${ep} missing BOM byte 0`);
      assert.equal(buf[1], 0xbb, `${ep} missing BOM byte 1`);
      assert.equal(buf[2], 0xbf, `${ep} missing BOM byte 2`);
      if (ep.includes('smelters.csv')) {
        const text = buf.slice(3).toString('utf8');
        assert.ok(text.includes("'=HYPERLINK("));
      }
    }
  });

  await t.test('48. Balanced Compliance & Audit Reserve Journal Entry CSV includes raw wire UTF-8 BOM', async () => {
    const res = await fetch(`${baseUrl}/api/exports/journal-entries.csv`, {
      headers: { 'X-Api-Key': 'cf_admin_key' },
    });
    assert.equal(res.status, 200);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.deepEqual([...buf.slice(0, 3)], [0xef, 0xbb, 0xbf]);
    const text = buf.slice(3).toString('utf8');
    assert.ok(text.includes('6410'));
    assert.ok(text.includes('2185'));
  });

  await t.test('49. Authentic SEC Form SD & RCOI Text Dossier includes Item 1.01/1.02, CFSD1 seal & exact SHA-256 digest', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/reports/form-sd-dossier?year=2026');
    assert.equal(r.status, 200);
    assert.ok(r.text.includes('FORM SD SPECIALIZED DISCLOSURE'));
    assert.ok(r.text.includes('ITEM 1.01: REASONABLE COUNTRY OF ORIGIN INQUIRY'));
    assert.ok(r.text.includes('CFSD1.'));
    const match = r.text.match(/SHA-256 Dossier Integrity Digest: ([0-9a-f]{64})/);
    assert.ok(match);
    const bodyBefore = r.text.split('\n\nSHA-256 Dossier Integrity Digest:')[0];
    assert.equal(sha256Hex(bodyBefore), match[1]);
  });

  await t.test('50. XSS-Safe Printable A4 Conflict Minerals Audit Pack HTML escapes malicious script tags', async () => {
    await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: 'cf_admin_key',
      body: { sku: 'XSS-SKU-1', name: '<script>alert("xss")</script>Module', regionCode: 'US' },
    });
    const r = await reqJson(baseUrl, 'GET', '/api/reports/audit-pack.html?year=2026');
    assert.equal(r.status, 200);
    assert.ok(r.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    assert.ok(!r.text.includes('<script>alert("xss")</script>'));
  });

  await t.test('51. Prometheus /metrics endpoint exposes 3TG, UFLPA, RMAP & OECD readiness gauges', async () => {
    const r = await reqJson(baseUrl, 'GET', '/metrics', { apiKey: null });
    assert.equal(r.status, 200);
    assert.ok(r.text.includes('conflictforge_products_total'));
    assert.ok(r.text.includes('conflictforge_smelters_rmap_conformant'));
    assert.ok(r.text.includes('conflictforge_smelters_uflpa_flagged'));
    assert.ok(r.text.includes('conflictforge_oecd_readiness_pct'));
  });

  await t.test('52. Official SDK Client & Express 451 requireConflictMineralsCleared middleware (PASS vs BLOCKED)', async () => {
    const client = new ConflictForgeClient({ baseUrl, apiKey: 'cf_admin_key' });
    const mw = requireConflictMineralsCleared({ client });

    // PASS case
    let nextCalled = false;
    await mw(
      { params: { sku: 'MCU-IOT-US' }, query: { year: '2026' } },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    // BLOCKED case -> HTTP 451
    let capturedStatus = null;
    let capturedBody = null;
    await mw(
      { params: { sku: 'RCOI-TEMP-US' }, query: { year: '2026' } },
      {
        status(code) {
          capturedStatus = code;
          return {
            json(b) {
              capturedBody = b;
            },
          };
        },
      },
      () => {
        throw new Error('Should not call next on blocked SKU');
      }
    );
    assert.equal(capturedStatus, 451);
    assert.equal(capturedBody.code, 'CONFLICT_MINERALS_GATE_BLOCKED');
  });

  await t.test('53. Official SDK conflictForgeWebhookMiddleware validates signed payloads & rejects tampered (401)', async () => {
    const mw = conflictForgeWebhookMiddleware({ secret: webhookSecret });
    const latest = receivedHooks[0];
    let passed = false;
    mw(
      { headers: latest.headers, rawBody: latest.rawBody },
      { status: () => ({ json: () => {} }) },
      () => {
        passed = true;
      }
    );
    assert.equal(passed, true);

    let rejStatus = null;
    mw(
      { headers: { ...latest.headers, 'x-conflictforge-signature': 'v1=0000' }, rawBody: latest.rawBody },
      {
        status(code) {
          rejStatus = code;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(rejStatus, 401);
  });

  await t.test('54. Official Async CLI (calc-eu-thresholds, calc-bom, lint-declaration, rcoi-gate 0/2, verify-cert)', async () => {
    const eu = await execFileAsync(process.execPath, [CLI_PATH, 'calc-eu-thresholds', '--tin=5100', '--gold=120']);
    assert.equal(JSON.parse(eu.stdout).inScopeEuUnionImporter, true);

    const bom = await execFileAsync(process.execPath, [
      CLI_PATH,
      'calc-bom',
      '--mineral=TIN',
      '--comp-g=200',
      '--min-g=20',
      '--recycled-bps=2500',
      '--statuses=RMAP_CONFORMANT',
    ]);
    assert.equal(JSON.parse(bom.stdout).secDetermination, 'DRC_CONFLICT_FREE');

    const gatePass = await execFileAsync(process.execPath, [
      CLI_PATH,
      'rcoi-gate',
      '--sku=MCU-IOT-US',
      '--year=2026',
      `--url=${baseUrl}`,
    ]);
    assert.equal(JSON.parse(gatePass.stdout).gateStatus, 'PASS');

    let blockedCode = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH,
        'rcoi-gate',
        '--sku=RCOI-TEMP-US',
        '--year=2026',
        `--url=${baseUrl}`,
      ]);
    } catch (err) {
      blockedCode = err.code;
    }
    assert.equal(blockedCode, 2);

    const ver = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      filing2026Cert,
      '--prefix=CFSD1',
      `--url=${baseUrl}`,
    ]);
    assert.equal(JSON.parse(ver.stdout).valid, true);
  });

  await t.test('55. Strict Prototype Pollution Guard rejects __proto__ & constructor payloads with 400', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/smelters', {
      body: '{"cid":"CID005555","__proto__":{"polluted":true}}',
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');

    const r2 = await reqJson(baseUrl, 'POST', '/api/products', {
      body: '{"sku":"PP-1","constructor":{"prototype":{"x":1}}}',
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('56. Public Posture endpoint & 1-Line Shadow-DOM Widget expose zero supplier PII', async () => {
    const p = await reqJson(baseUrl, 'GET', '/api/public/posture?year=2026', { apiKey: null });
    assert.equal(p.status, 200);
    assert.equal(p.json.service, 'ConflictForge');
    assert.ok(!p.text.includes('@'));
    assert.ok(!p.text.includes('duns'));

    const w = await reqJson(baseUrl, 'GET', '/widget.js', { apiKey: null });
    assert.equal(w.status, 200);
    assert.ok(w.text.includes('attachShadow'));
  });

  await t.test('57. Strict CSP Hygiene (zero inline scripts/styles/handlers/innerHTML across public/)', async () => {
    const pubDir = path.join(PRODUCT_DIR, 'public');
    for (const file of ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.ok(!content.includes('innerHTML'), `${file} uses innerHTML`);
      if (file.endsWith('.html')) {
        assert.ok(!/<script[^>]*>[\s\S]+?<\/script>/i.test(content), `${file} contains inline script`);
        assert.ok(!/<style[\s>]/i.test(content), `${file} contains inline style tag`);
        assert.ok(!/\son[a-z]+\s*=/i.test(content), `${file} contains inline event handler`);
        assert.ok(!/\sstyle\s*=/i.test(content), `${file} contains inline style attribute`);
      }
    }
  });

  await t.test('58. 100% UI-to-API Route Parity between public/app.js, public/portal.js and src/server.js', async () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8')
      .replace(/\\\//g, '/')
      .replace(/\(\[\^\/\]\+\)/g, ':param');
    const uiSrc =
      fs.readFileSync(path.join(PRODUCT_DIR, 'public', 'app.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(PRODUCT_DIR, 'public', 'portal.js'), 'utf8');
    const routeMatches = [...uiSrc.matchAll(/['"`](\/api\/[^'"`?\s]+)/gi)].map((m) =>
      m[1].replace(/\$\{[^}]+\}/g, ':param')
    );
    assert.ok(routeMatches.length >= 15);
    for (const route of new Set(routeMatches)) {
      assert.ok(serverSrc.includes(route), `UI route ${route} missing from server.js`);
    }
  });

  await t.test('59. Tamper-Evident SHA-256 Audit Log Chain verifies intact & detects in-memory tampering', async () => {
    const a = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(a.status, 200);
    assert.equal(a.json.verification.valid, true);
    assert.ok(a.json.verification.count >= 15);

    const logCopy = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    logCopy[2].action = 'tampered.action';
    const check = verifyAuditChain(logCopy);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'HASH_TAMPER_DETECTED');
  });

  await t.test('60. AtomicStore Cold-Restart Persistence preserves products, Form SD locks, JWKS & audit chain', async () => {
    await app.close();
    app = createApp({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    port = app.server.address().port;
    baseUrl = `http://127.0.0.1:${port}`;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyFormSdCertificate(filing2026Cert, jwks).valid, true);

    const fsd = await reqJson(baseUrl, 'GET', '/api/form-sd?year=2026');
    assert.equal(fsd.status, 200);
    assert.ok(fsd.json.filings.some((f) => f.reportingYear === 2026 && f.status === 'CERTIFIED_LOCKED'));

    const audit = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(audit.json.verification.valid, true);
  });
});
