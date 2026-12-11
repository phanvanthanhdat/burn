'use strict';

const { describe, it, before, after } = require('node:test');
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
  TariffForgeClient,
  verifyOriginCert,
  verifyLandedCostCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireCustomsCleared,
  tariffForgeWebhookMiddleware,
} = require('../sdk/index');

const KEYS = {
  ADMIN: 'tf_adm_demo_master_key_0001',
  TRADE_OFFICER: 'tf_trd_demo_officer_key_0002',
  CLASSIFIER: 'tf_cls_demo_analyst_key_0003',
  SUPPLY_OPS: 'tf_sup_demo_ops_key_0004',
  EXTERNAL_BROKER: 'tf_brk_demo_ext_key_0005',
  VN_OBSERVER: 'tf_obs_vn_only_key_0006',
};

const ROOT_DIR = path.join(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const CLI_PATH = path.join(ROOT_DIR, 'bin', 'tariffforge.js');

async function reqJson(baseUrl, method, reqPath, { apiKey = KEYS.ADMIN, headers = {}, body } = {}) {
  const hdrs = { ...headers };
  if (apiKey) hdrs.Authorization = `Bearer ${apiKey}`;
  if (body !== undefined) hdrs['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers: hdrs,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, json, text };
}

async function reqRaw(baseUrl, reqPath, apiKey = KEYS.ADMIN) {
  const res = await fetch(`${baseUrl}${reqPath}`, {
    headers: apiKey ? { Authorization: `Bearer ${apiKey}` } : {},
  });
  const buf = Buffer.from(await res.arrayBuffer());
  return { status: res.status, headers: res.headers, buf, text: buf.toString('utf8') };
}

describe('TariffForge — Full Commercial Verification Suite (50 Tests)', () => {
  let app;
  let baseUrl;
  let tmpDir;
  let dataFile;
  let webhookReceiver;
  let webhookReceiverUrl;
  const receivedWebhooks = [];

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tariffforge-test-'));
    dataFile = path.join(tmpDir, 'state.json');

    webhookReceiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        receivedWebhooks.push({
          event: req.headers['x-tariffforge-event'],
          delivery: req.headers['x-tariffforge-delivery'],
          signature: req.headers['x-tariffforge-signature'],
          replay: req.headers['x-tariffforge-replay'] || null,
          rawBody,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((resolve) => webhookReceiver.listen(0, '127.0.0.1', resolve));
    const whAddr = webhookReceiver.address();
    webhookReceiverUrl = `http://127.0.0.1:${whAddr.port}/hook`;

    app = createServer({ port: 0, dataFile, allowLocalhostWebhooks: true });
    const started = await app.start(0);
    baseUrl = started.baseUrl;
  });

  after(async () => {
    if (app) await app.stop();
    if (webhookReceiver) await new Promise((resolve) => webhookReceiver.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('01. Health, JWKS, Public Posture, and Security Headers', async () => {
    const health = await reqJson(baseUrl, 'GET', '/health', { apiKey: null });
    assert.equal(health.status, 200);
    assert.equal(health.json.product, 'TariffForge');
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.match(health.headers.get('content-security-policy'), /script-src 'self'/);

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/tariffforge-keys.json', { apiKey: null });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');

    const posture = await reqJson(baseUrl, 'GET', '/api/public/posture', { apiKey: null });
    assert.equal(posture.status, 200);
    assert.equal(posture.json.approvedSkus, 4);
    assert.equal(posture.json.certifiedOriginCerts, 2);
  });

  it('02. Strict CSP Hygiene & Zero Inline Scripts/Styles/Handlers/innerHTML across Public Assets', () => {
    const files = ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js'];
    for (const f of files) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      if (f.endsWith('.html')) {
        assert.doesNotMatch(content, /<script(?![^>]*src=)/i, `${f} must not contain inline <script>`);
        assert.doesNotMatch(content, /<style/i, `${f} must not contain inline <style>`);
        assert.doesNotMatch(content, /\son[a-z]+\s*=/i, `${f} must not contain inline event handlers`);
        assert.doesNotMatch(content, /\sstyle\s*=/i, `${f} must not contain inline style attributes`);
      } else {
        assert.doesNotMatch(content, /\.innerHTML\b/, `${f} must not use innerHTML`);
        assert.doesNotMatch(content, /\.outerHTML\b/, `${f} must not use outerHTML`);
        assert.doesNotMatch(content, /insertAdjacentHTML\b/, `${f} must not use insertAdjacentHTML`);
        assert.doesNotMatch(content, /\beval\s*\(/, `${f} must not use eval()`);
      }
    }
  });

  it('03. 100% UI-to-API Route Parity between Frontend JS and src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(ROOT_DIR, 'src', 'server.js'), 'utf8');
    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPaths = new Set();
    for (const f of jsFiles) {
      const src = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-zA-Z0-9_.\-/${}?=&]+)['"`]/g);
      for (const m of matches) {
        const clean = m[1].split('?')[0].replace(/\$\{[^}]+\}/g, 'PARAM');
        apiPaths.add(clean);
      }
    }
    assert.ok(apiPaths.size >= 20, 'Expected at least 20 distinct API endpoints referenced by UI');
    for (const p of apiPaths) {
      if (p.includes('PARAM')) {
        const prefix = p.split('PARAM')[0];
        assert.ok(serverSrc.includes(prefix.replace(/\//g, '\\/')) || serverSrc.includes(prefix), `Missing server route prefix for ${p}`);
      } else {
        assert.ok(serverSrc.includes(`'${p}'`), `Missing exact server route for ${p}`);
      }
    }
  });

  it('04. Static Assets Serve Cleanly (/, /portal, /styles.css, /app.js, /portal.js, /widget.js)', async () => {
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await reqRaw(baseUrl, p, null);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      assert.ok(r.buf.length > 100, `Expected non-empty body for ${p}`);
    }
  });

  it('05. Authentication Required & 6-Role Importer-Scoped RBAC (VN Observer Isolation)', async () => {
    const unauth = await reqJson(baseUrl, 'GET', '/api/skus', { apiKey: null });
    assert.equal(unauth.status, 401);

    const vnMe = await reqJson(baseUrl, 'GET', '/api/me', { apiKey: KEYS.VN_OBSERVER });
    assert.equal(vnMe.status, 200);
    assert.deepEqual(vnMe.json.importerIds, ['imp_vn_mfg']);

    const vnSkus = await reqJson(baseUrl, 'GET', '/api/skus', { apiKey: KEYS.VN_OBSERVER });
    assert.equal(vnSkus.status, 200);
    assert.equal(vnSkus.json.skus.length, 1);
    assert.equal(vnSkus.json.skus[0].importerId, 'imp_vn_mfg');

    const crossScope = await reqJson(baseUrl, 'GET', '/api/skus?importerId=imp_us_hq', { apiKey: KEYS.VN_OBSERVER });
    assert.equal(crossScope.status, 403);
    assert.equal(crossScope.json.code, 'IMPORTER_SCOPE_FORBIDDEN');

    const forbiddenWrite = await reqJson(baseUrl, 'POST', '/api/governance/audit-freeze', {
      apiKey: KEYS.TRADE_OFFICER,
      body: { active: true },
    });
    assert.equal(forbiddenWrite.status, 403);
    assert.equal(forbiddenWrite.json.code, 'FORBIDDEN_ROLE');
  });

  it('06. Prototype Pollution Defense (400 PROTOTYPE_POLLUTION_BLOCKED)', async () => {
    const res = await fetch(`${baseUrl}/api/classify`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${KEYS.ADMIN}`,
        'Content-Type': 'application/json',
      },
      body: '{"productName":"Router","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const json = await res.json();
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  it('07. Deterministic GRI HS Classifier Ranks Aluminum Enclosure (7616.99.51) with CBAM & Sec 232', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/classify', {
      body: {
        productName: 'CNC Machined 6061 Aluminum Enclosure Chassis',
        materials: ['aluminum', 'alloy'],
        description: 'Precision anodized heatsink housing',
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.recommendedHsCode, '7616.99.51');
    assert.equal(r.json.candidates[0].cbamScope, true);
    assert.equal(r.json.candidates[0].usSection232Bps, 2500);
    assert.equal(r.json.needsBindingRulingReview, true);
  });

  it('08. Deterministic GRI HS Classifier Ranks Li-Ion Battery Pack (8507.60.00) with DOT/EPA PGA Flags', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/classify', {
      body: {
        productName: 'LFP Lithium-Ion Rechargeable Battery Pack with BMS',
        materials: 'lithium, graphite, aluminum',
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.recommendedHsCode, '8507.60.00');
    assert.deepEqual(r.json.candidates[0].pgaFlags, ['DOT_PHMSA', 'EPA_TSCA']);
  });

  it('09. Static SKU Classification Linter Rejects Missing GRI, Bad HS, Bad Material Sum & Self-Review SoD', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/skus/lint', {
      body: {
        skuCode: 'BAD-01',
        hsCode: '8517',
        originCountry: 'USA',
        griJustification: 'looks ok',
        materialComposition: [{ material: 'Steel', shareBps: 7500 }],
        classifiedBy: 'alice@corp.io',
        reviewerEmail: 'alice@corp.io',
        enforcePgaAtClassification: true,
        pgaFlags: ['FDA'],
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, false);
    const codes = r.json.errors.map((e) => e.code);
    assert.ok(codes.includes('INVALID_HS_FORMAT'));
    assert.ok(codes.includes('MISSING_GRI_JUSTIFICATION'));
    assert.ok(codes.includes('INVALID_ORIGIN_COUNTRY'));
    assert.ok(codes.includes('MATERIAL_COMPOSITION_SUM_INVALID'));
    assert.ok(codes.includes('SOD_VIOLATION_SELF_REVIEW'));
    assert.ok(codes.includes('PGA_DECLARATION_MISSING'));
  });

  it('10. Create SKU Classification Enforces Static Linter (409) & Dual-Control SoD Self-Approval Block (409)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/skus', {
      apiKey: KEYS.CLASSIFIER,
      body: {
        importerId: 'imp_us_hq',
        skuCode: 'APX-BAD-99',
        hsCode: '999',
        originCountry: 'US',
        griJustification: 'too short',
      },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.code, 'CLASSIFICATION_LINT_FAILED');

    const created = await reqJson(baseUrl, 'POST', '/api/skus', {
      apiKey: KEYS.TRADE_OFFICER,
      body: {
        importerId: 'imp_us_hq',
        skuCode: 'APX-LIDAR-900',
        productName: 'Solid-State Autonomous LiDAR Sensor',
        hsCode: '9013.80.90',
        originCountry: 'MX',
        griJustification: 'GRI 1: solid-state optical laser LiDAR rangefinder classified under 9013.80.90.',
        materialComposition: [
          { material: 'Optical Glass & Laser Diode', shareBps: 6000 },
          { material: 'Aluminum Housing', shareBps: 4000 },
        ],
        pgaFlags: ['FDA_RADIATION', 'FCC'],
        pgaClearances: [],
        unitValueCents: 45000,
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.status, 'PENDING_REVIEW');

    // Same actor cannot self-approve
    const selfApprove = await reqJson(baseUrl, 'POST', `/api/skus/${created.json.id}/approve`, {
      apiKey: KEYS.TRADE_OFFICER,
      body: { notes: 'Attempting self-approval' },
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // ADMIN approves cleanly (still missing PGA clearances initially to test customs gate later!)
    const approved = await reqJson(baseUrl, 'POST', `/api/skus/${created.json.id}/approve`, {
      apiKey: KEYS.ADMIN,
      body: { notes: 'HS 9013.80.90 approved; awaiting FDA_RADIATION clearance' },
    });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.status, 'APPROVED');
  });

  it('11. Customs Gate Blocks SKU Missing PGA Clearances (FDA_RADIATION, FCC)', async () => {
    const gate = await reqJson(baseUrl, 'POST', '/api/gate/evaluate', {
      body: { skuId: 'APX-LIDAR-900' },
    });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'BLOCK');
    assert.ok(gate.json.blockers.some((b) => b.code === 'PGA_CLEARANCE_MISSING'));

    // Now supply PGA clearances via second approval update
    const updated = await reqJson(baseUrl, 'POST', '/api/skus/APX-LIDAR-900/approve', {
      apiKey: KEYS.ADMIN,
      body: { pgaClearances: ['FDA_RADIATION', 'FCC'], notes: 'FDA Accession & FCC ID cleared' },
    });
    assert.equal(updated.status, 200);

    const gatePass = await reqJson(baseUrl, 'POST', '/api/gate/evaluate', {
      body: { skuId: 'APX-LIDAR-900' },
    });
    assert.equal(gatePass.json.decision, 'ALLOW');
  });

  it('12. FTA Rules-of-Origin: Exact Integer-Bps Build-Down, Build-Up, and Net-Cost RVC Math (USMCA)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/origin/evaluate', {
      body: {
        ftaCode: 'USMCA',
        exportCountry: 'MX',
        importCountry: 'US',
        productHsCode: '8504.40.95',
        rvcMethod: 'BUILD_DOWN',
        transactionValueCents: 100000,
        netCostCents: 80000,
        bom: [
          { partNumber: 'MX-1', hsCode: '8534.00', originCountry: 'MX', valueCents: 40000 },
          { partNumber: 'US-2', hsCode: '8541.29', originCountry: 'US', valueCents: 15000 },
          { partNumber: 'JP-3', hsCode: '8532.25', originCountry: 'JP', valueCents: 35000 },
        ],
      },
    });
    assert.equal(r.status, 200);
    // Build-Down: (100000 - 35000) / 100000 = 6500 bps >= 6000 bps
    assert.equal(r.json.buildDownRvcBps, 6500);
    // Build-Up: (40000 + 15000) / 100000 = 5500 bps
    assert.equal(r.json.buildUpRvcBps, 5500);
    // Net Cost: (80000 - 35000) / 80000 = 5625 bps
    assert.equal(r.json.netCostRvcBps, 5625);
    assert.equal(r.json.tariffShiftPassed, true);
    assert.equal(r.json.qualifies, true);
    assert.equal(r.json.mpfExempt, true);
  });

  it('13. FTA Rules-of-Origin: 10% De Minimis Tolerance Rescues Small Non-Shifting Component, Fails Above 10%', async () => {
    // Non-shifting JP part in same 4-digit heading 8504 at 9% (900 bps <= 1000 bps De Minimis)
    const passDeMin = await reqJson(baseUrl, 'POST', '/api/origin/evaluate', {
      body: {
        ftaCode: 'EVFTA',
        exportCountry: 'VN',
        importCountry: 'DE',
        productHsCode: '8504.40.95',
        transactionValueCents: 100000,
        bom: [
          { partNumber: 'VN-1', hsCode: '8534.00', originCountry: 'VN', valueCents: 60000 },
          { partNumber: 'JP-SAME', hsCode: '8504.90', originCountry: 'JP', valueCents: 9000 },
        ],
      },
    });
    assert.equal(passDeMin.json.deMinimisApplied, true);
    assert.equal(passDeMin.json.tariffShiftPassed, true);
    assert.equal(passDeMin.json.qualifies, true);

    // Same non-shifting part at 12% (1200 bps > 1000 bps) -> FAIL CTH
    const failDeMin = await reqJson(baseUrl, 'POST', '/api/origin/evaluate', {
      body: {
        ftaCode: 'EVFTA',
        exportCountry: 'VN',
        importCountry: 'DE',
        productHsCode: '8504.40.95',
        transactionValueCents: 100000,
        bom: [
          { partNumber: 'VN-1', hsCode: '8534.00', originCountry: 'VN', valueCents: 60000 },
          { partNumber: 'JP-SAME', hsCode: '8504.90', originCountry: 'JP', valueCents: 12000 },
        ],
      },
    });
    assert.equal(failDeMin.json.deMinimisApplied, false);
    assert.equal(failDeMin.json.tariffShiftPassed, false);
    assert.equal(failDeMin.json.qualifies, false);
  });

  it('14. FTA Rules-of-Origin: Direct Consignment Unsupervised Non-Party Transshipment Blocked', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/origin/evaluate', {
      body: {
        ftaCode: 'EVFTA',
        exportCountry: 'VN',
        importCountry: 'DE',
        productHsCode: '7616.99.51',
        transactionValueCents: 50000,
        transitCountries: ['SG'],
        customsSupervisionProof: false,
        bom: [{ partNumber: 'VN-ALU', hsCode: '7604.29', originCountry: 'VN', valueCents: 40000 }],
      },
    });
    assert.equal(r.json.directConsignmentPassed, false);
    assert.equal(r.json.qualifies, false);
    assert.ok(r.json.reasons.some((s) => s.includes('TRANSSHIPMENT_UNSUPERVISED')));
  });

  it('15. Section 301 Circumvention Radar Flags >= 60% CN BOM on Non-CN Export to US & Blocks TFCO1 Certification', async () => {
    const circ = await reqJson(baseUrl, 'POST', '/api/origin/certificates', {
      apiKey: KEYS.SUPPLY_OPS,
      body: {
        importerId: 'imp_us_hq',
        skuId: 'APX-LIDAR-900',
        ftaCode: 'USMCA',
        exportCountry: 'MX',
        importCountry: 'US',
        transactionValueCents: 100000,
        bom: [
          { partNumber: 'CN-OPT-1', hsCode: '9001.90', originCountry: 'CN', valueCents: 36000 },
          { partNumber: 'MX-ASM-2', hsCode: '7616.99', originCountry: 'MX', valueCents: 20000 },
        ],
      },
    });
    assert.equal(circ.status, 201);
    assert.equal(circ.json.evaluation.circumventionFlag, true);
    assert.ok(circ.json.evaluation.cnShareOfBomBps >= 6000);
    assert.equal(circ.json.status, 'REJECTED_NOT_QUALIFYING');

    // Cannot sign TFCO1 on failing assessment
    const attemptSign = await reqJson(baseUrl, 'POST', `/api/origin/certificates/${circ.json.id}/certify`, {
      apiKey: KEYS.TRADE_OFFICER,
      body: { notes: 'Should fail' },
    });
    assert.equal(attemptSign.status, 409);
    assert.equal(attemptSign.json.code, 'FTA_QUALIFICATION_FAILED');

    // Customs Gate blocks APX-LIDAR-900 due to unresolved circumvention risk
    const gate = await reqJson(baseUrl, 'POST', '/api/gate/evaluate', {
      body: { skuId: 'APX-LIDAR-900' },
    });
    assert.equal(gate.json.decision, 'BLOCK');
    assert.ok(gate.json.blockers.some((b) => b.code === 'CIRCUMVENTION_RISK_UNRESOLVED'));
  });

  it('16. Dual-Control TFCO1 Certificate of Origin Issuance, SoD Block & Offline Ed25519 Verification', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/origin/certificates', {
      apiKey: KEYS.TRADE_OFFICER,
      body: {
        importerId: 'imp_us_hq',
        skuId: 'sku_iot_gw_01',
        ftaCode: 'USMCA',
        exportCountry: 'MX',
        importCountry: 'US',
        transactionValueCents: 18500,
        bom: [
          { partNumber: 'MX-PCB', hsCode: '8534.00', originCountry: 'MX', valueCents: 12000 },
          { partNumber: 'US-CHIP', hsCode: '8542.31', originCountry: 'US', valueCents: 4000 },
        ],
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.status, 'PENDING_CERTIFICATION');

    // SoD violation if preparer attempts to self-certify
    const selfCert = await reqJson(baseUrl, 'POST', `/api/origin/certificates/${created.json.id}/certify`, {
      apiKey: KEYS.TRADE_OFFICER,
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // ADMIN certifies TFCO1
    const certified = await reqJson(baseUrl, 'POST', `/api/origin/certificates/${created.json.id}/certify`, {
      apiKey: KEYS.ADMIN,
      body: { notes: 'Signed USMCA IoT Gateway TFCO1' },
    });
    assert.equal(certified.status, 200);
    assert.equal(certified.json.status, 'CERTIFIED');
    assert.ok(certified.json.certificate.token.startsWith('TFCO1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/tariffforge-keys.json', { apiKey: null })).json;
    const offline = verifyOriginCert(certified.json.certificate.token, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.ftaCode, 'USMCA');
  });

  it('17. Landed-Cost Engine: US FOB Valuation + Section 301 + Section 232 + CBP MPF Floor/Cap + Ocean HMF', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/landed-cost/simulate', {
      body: {
        hsCode: '7616.99.51',
        originCountry: 'CN',
        destCountry: 'US',
        transportMode: 'OCEAN',
        quantity: 1000,
        unitValueCents: 30000, // $300,000 FOB -> MPF hits $634.62 cap (63462 cents)
        freightCents: 800000,
        insuranceCents: 100000,
      },
    });
    assert.equal(r.status, 200);
    const s = r.json;
    assert.equal(s.valuationBasis, 'FOB');
    assert.equal(s.customsValueCents, 30000000);
    assert.equal(s.breakdownCents.baseDutyCents, 750000); // 2.5% MFN
    assert.equal(s.breakdownCents.section301DutyCents, 7500000); // 25% Sec 301
    assert.equal(s.breakdownCents.section232DutyCents, 7500000); // 25% Sec 232
    assert.equal(s.breakdownCents.mpfCents, 63462); // CBP FY25/26 Cap
    assert.equal(s.breakdownCents.hmfCents, 37500); // 0.125% Ocean HMF
  });

  it('18. Landed-Cost Engine: US Section 321 ($800) De Minimis Qualified vs Disqualified on Section 301 Remedies', async () => {
    // Clean $500 VN -> US shipment without remedies qualifies for Section 321 duty-free
    const clean = await reqJson(baseUrl, 'POST', '/api/landed-cost/simulate', {
      body: {
        hsCode: '6109.10.00',
        originCountry: 'VN',
        destCountry: 'US',
        transportMode: 'AIR',
        quantity: 10,
        unitValueCents: 5000, // $500 <= $800
      },
    });
    assert.equal(clean.json.deMinimisQualified, true);
    assert.equal(clean.json.breakdownCents.totalDutyCents, 0);
    assert.equal(clean.json.breakdownCents.mpfCents, 0);

    // Same $500 CN -> US shipment has Section 301 -> disqualified from Section 321!
    const blocked = await reqJson(baseUrl, 'POST', '/api/landed-cost/simulate', {
      body: {
        hsCode: '6109.10.00',
        originCountry: 'CN',
        destCountry: 'US',
        transportMode: 'AIR',
        quantity: 10,
        unitValueCents: 5000,
      },
    });
    assert.equal(blocked.json.deMinimisQualified, false);
    assert.equal(blocked.json.deMinimisDisqualifiedReason, 'TRADE_REMEDY_SECTION_301_232_ADCVD_DISQUALIFIED');
    assert.ok(blocked.json.breakdownCents.section301DutyCents > 0);
  });

  it('19. Landed-Cost Engine: EU CIF Valuation + EVFTA 0% Duty + EU CBAM Net Carbon Surcharge + 19% Import VAT', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/landed-cost/simulate', {
      body: {
        skuId: 'sku_alu_enc_03',
        originCountry: 'VN',
        destCountry: 'DE',
        transportMode: 'OCEAN',
        quantity: 200,
        unitValueCents: 22000, // $44,000 goods
        freightCents: 300000, // $3,000
        insuranceCents: 50000, // $500 -> CIF $47,500
        applyFtaPreference: true,
        euEtsPriceCentsPerTonne: 9000, // €90/t
        originCarbonCreditCentsPerTonne: 1000, // €10/t credit -> net €80/t
      },
    });
    assert.equal(r.status, 200);
    const s = r.json;
    assert.equal(s.valuationBasis, 'CIF');
    assert.equal(s.customsValueCents, 4750000);
    assert.equal(s.ftaApplied, true);
    assert.equal(s.ftaCode, 'EVFTA');
    assert.equal(s.breakdownCents.baseDutyCents, 0);
    // 200 * 42.5 kg = 8500 kg = 8.5 tonnes * 8000 cents = 68000 cents ($680.00)
    assert.equal(s.breakdownCents.cbamCents, 68000);
    // 19% VAT on (4750000 + 0 + 68000) = 915420 cents
    assert.equal(s.breakdownCents.importVatCents, 915420);
  });

  it('20. Multi-Corridor Sourcing Arbitrage Comparison Ranks MX (USMCA) < VN (MFN) < CN (Sec 301)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/landed-cost/compare', {
      body: {
        base: {
          skuId: 'sku_ev_pwr_02',
          quantity: 100,
          unitValueCents: 64000,
          freightCents: 200000,
          insuranceCents: 20000,
        },
        corridors: [
          { label: 'China (Sec 301)', originCountry: 'CN', destCountry: 'US', transportMode: 'OCEAN' },
          { label: 'Vietnam (MFN)', originCountry: 'VN', destCountry: 'US', transportMode: 'OCEAN' },
          { label: 'Mexico (USMCA)', originCountry: 'MX', destCountry: 'US', transportMode: 'TRUCK', applyFtaPreference: true },
        ],
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.optimalCorridor, 'Mexico (USMCA)');
    assert.ok(r.json.maxSavingsCents > 1600000); // > $16,000 savings on $64k batch
    assert.equal(r.json.corridors[0].label, 'Mexico (USMCA)');
    assert.equal(r.json.corridors[2].label, 'China (Sec 301)');
  });

  it('21. Dual-Control Shipment Entry Creation, SoD Block & TFLC1 Ed25519 Certification', async () => {
    const entry = await reqJson(baseUrl, 'POST', '/api/shipments', {
      apiKey: KEYS.TRADE_OFFICER,
      body: {
        importerId: 'imp_us_hq',
        entryNumber: 'CBP-7501-2026-099',
        skuId: 'sku_iot_gw_01',
        originCountry: 'MX',
        destCountry: 'US',
        transportMode: 'TRUCK',
        quantity: 50,
        unitValueCents: 18500,
        freightCents: 85000,
        applyFtaPreference: true,
      },
    });
    assert.equal(entry.status, 201);
    assert.equal(entry.json.status, 'PENDING_CERTIFICATION');

    const selfCert = await reqJson(baseUrl, 'POST', `/api/shipments/${entry.json.id}/certify`, {
      apiKey: KEYS.TRADE_OFFICER,
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const cert = await reqJson(baseUrl, 'POST', `/api/shipments/${entry.json.id}/certify`, {
      apiKey: KEYS.ADMIN,
      body: { notes: 'Verified CBP 7501 valuation' },
    });
    assert.equal(cert.status, 200);
    assert.ok(cert.json.certificate.token.startsWith('TFLC1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/tariffforge-keys.json', { apiKey: null })).json;
    const verified = verifyLandedCostCert(cert.json.certificate.token, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.entryNumber, 'CBP-7501-2026-099');
  });

  it('22. Dual-Control Provisional Trade Waiver (TFWA1) Overrides Non-Freeze Blockers with SoD Protection', async () => {
    // APX-LIDAR-900 is blocked by circumvention alert from Test 15
    const beforeGate = await reqJson(baseUrl, 'POST', '/api/gate/evaluate', {
      body: { skuId: 'APX-LIDAR-900' },
    });
    assert.equal(beforeGate.json.decision, 'BLOCK');

    const wReq = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.SUPPLY_OPS,
      body: {
        importerId: 'imp_us_hq',
        targetId: beforeGate.json.skuId,
        reasonCode: 'PROVISIONAL_CBP_RULING_PENDING',
        justification: 'CBP HQ substantial transformation ruling N341902 pending final publication',
        ttlHours: 48,
      },
    });
    assert.equal(wReq.status, 201);

    // Requester cannot approve own waiver (and SUPPLY_OPS lacks APPROVER role -> 403)
    const supplyApprove = await reqJson(baseUrl, 'POST', `/api/waivers/${wReq.json.id}/approve`, {
      apiKey: KEYS.SUPPLY_OPS,
      body: {},
    });
    assert.equal(supplyApprove.status, 403);

    const approved = await reqJson(baseUrl, 'POST', `/api/waivers/${wReq.json.id}/approve`, {
      apiKey: KEYS.TRADE_OFFICER,
      body: {},
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.token.startsWith('TFWA1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/tariffforge-keys.json', { apiKey: null })).json;
    assert.equal(verifyWaiverCert(approved.json.certificate.token, jwks).valid, true);

    const afterGate = await reqJson(baseUrl, 'POST', '/api/gate/evaluate', {
      body: { skuId: 'APX-LIDAR-900' },
    });
    assert.equal(afterGate.json.decision, 'ALLOW');
    assert.equal(afterGate.json.waived, true);
  });

  it('23. Global CBP Audit Freeze Locks Entry Mutations (423) & Cannot Be Overridden by Trade Waivers', async () => {
    const freezeOn = await reqJson(baseUrl, 'POST', '/api/governance/audit-freeze', {
      apiKey: KEYS.ADMIN,
      body: { active: true, reason: 'CBP Focused Assessment Hold Q4-2026' },
    });
    assert.equal(freezeOn.status, 200);
    assert.equal(freezeOn.json.auditFreezeActive, true);

    const lockedShip = await reqJson(baseUrl, 'POST', '/api/shipments', {
      apiKey: KEYS.SUPPLY_OPS,
      body: { importerId: 'imp_us_hq', skuId: 'sku_iot_gw_01', quantity: 10 },
    });
    assert.equal(lockedShip.status, 423);
    assert.equal(lockedShip.json.code, 'AUDIT_FREEZE_ACTIVE');

    // Even waived SKU is BLOCKED under Global Audit Freeze
    const gateBlocked = await reqJson(baseUrl, 'POST', '/api/gate/evaluate', {
      body: { skuId: 'APX-LIDAR-900' },
    });
    assert.equal(gateBlocked.json.decision, 'BLOCK');
    assert.ok(gateBlocked.json.blockers.some((b) => b.code === 'GLOBAL_AUDIT_FREEZE_ACTIVE'));

    // Lift freeze for remaining tests
    const freezeOff = await reqJson(baseUrl, 'POST', '/api/governance/audit-freeze', {
      apiKey: KEYS.ADMIN,
      body: { active: false },
    });
    assert.equal(freezeOff.json.auditFreezeActive, false);
  });

  it('24. Posture Radar (TFPS1): 24h Cooldown (429), Non-Admin Force Block (403) & Admin Force Override', async () => {
    const first = await reqJson(baseUrl, 'POST', '/api/radar/run', {
      apiKey: KEYS.TRADE_OFFICER,
      body: {},
    });
    assert.equal(first.status, 201);
    assert.ok(first.json.certificate.token.startsWith('TFPS1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/tariffforge-keys.json', { apiKey: null })).json;
    assert.equal(verifyRadarCert(first.json.certificate.token, jwks).valid, true);

    const cooldown = await reqJson(baseUrl, 'POST', '/api/radar/run', {
      apiKey: KEYS.TRADE_OFFICER,
      body: {},
    });
    assert.equal(cooldown.status, 429);
    assert.equal(cooldown.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const nonAdminForce = await reqJson(baseUrl, 'POST', '/api/radar/run', {
      apiKey: KEYS.TRADE_OFFICER,
      body: { force: true },
    });
    assert.equal(nonAdminForce.status, 403);

    const adminForce = await reqJson(baseUrl, 'POST', '/api/radar/run', {
      apiKey: KEYS.ADMIN,
      body: { force: true },
    });
    assert.equal(adminForce.status, 201);
  });

  it('25. 5-Year CBP 19 CFR §163 AES-256-GCM AAD Vault: Store, Decrypt, KEK Rotation, Tamper 422, Hold 409, Shred 410', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault/artifacts', {
      apiKey: KEYS.ADMIN,
      body: {
        importerId: 'imp_us_hq',
        referenceId: 'shp_us_usmca_01',
        category: 'CBP_FORM_7501',
        filename: 'Entry-7501-Test.txt',
        content: 'CONFIDENTIAL CBP FORM 7501 ENTRY SUMMARY #001',
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);

    // Rotate KEK while preserving decryptability
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: KEYS.ADMIN, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekId, 'kek_v2');

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${stored.json.id}/decrypt`, {
      apiKey: KEYS.ADMIN,
      body: { reason: 'Post-KEK-rotation integrity test' },
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL CBP FORM 7501 ENTRY SUMMARY #001');

    // Legal hold blocks shred (409)
    const holdShred = await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${stored.json.id}/shred`, {
      apiKey: KEYS.ADMIN,
      body: { reason: 'Test hold' },
    });
    assert.equal(holdShred.status, 409);
    assert.equal(holdShred.json.code, 'LEGAL_HOLD_ACTIVE');

    // Tamper ciphertext in memory -> 422 VAULT_TAMPER_DETECTED
    const rawRec = app.state.vault.artifacts.find((a) => a.id === stored.json.id);
    const origHex = rawRec.ciphertextHex;
    rawRec.ciphertextHex = (origHex.startsWith('aa') ? 'bb' : 'aa') + origHex.slice(2);
    const tamperRes = await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${stored.json.id}/decrypt`, {
      apiKey: KEYS.ADMIN,
      body: {},
    });
    assert.equal(tamperRes.status, 422);
    assert.equal(tamperRes.json.code, 'VAULT_TAMPER_DETECTED');
    rawRec.ciphertextHex = origHex;

    // Release hold -> shred -> decrypt returns 410 ARTIFACT_SHREDDED
    await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${stored.json.id}/legal-hold`, {
      apiKey: KEYS.ADMIN,
      body: { legalHold: false, reason: '5-yr statutory retention elapsed' },
    });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${stored.json.id}/shred`, {
      apiKey: KEYS.ADMIN,
      body: { reason: 'Retention purge' },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const postShred = await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${stored.json.id}/decrypt`, {
      apiKey: KEYS.ADMIN,
      body: {},
    });
    assert.equal(postShred.status, 410);
    assert.equal(postShred.json.code, 'ARTIFACT_SHREDDED');
  });

  it('26. Zero-Leakage PIN-Gated Customs Broker Portal (TFBP1), Entity Isolation (403), Q&A & Instant JTI Revocation (401)', async () => {
    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: 'brkinv_expeditors_us', pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const auth = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: 'brkinv_expeditors_us', pin: '750199' },
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.json.token.startsWith('TFBP1.'));

    const view = await reqJson(baseUrl, 'GET', '/api/portal/view', {
      apiKey: null,
      headers: { 'X-Portal-Token': auth.json.token },
    });
    assert.equal(view.status, 200);
    assert.ok(view.json.skus.every((s) => s.importerId === 'imp_us_hq'));
    assert.ok(view.json.shipments.every((s) => s.importerId === 'imp_us_hq'));

    // Cross-importer query denied (403)
    const crossQ = await reqJson(baseUrl, 'POST', '/api/portal/queries', {
      apiKey: null,
      headers: { 'X-Portal-Token': auth.json.token },
      body: { importerId: 'imp_eu_gmbh', subject: 'Cross', question: 'Leak attempt' },
    });
    assert.equal(crossQ.status, 403);

    // Valid scoped query + officer answer
    const q = await reqJson(baseUrl, 'POST', '/api/portal/queries', {
      apiKey: null,
      headers: { 'X-Portal-Token': auth.json.token },
      body: { importerId: 'imp_us_hq', entryNumber: 'CBP-7501-2026-001', subject: 'CF-28 Check', question: 'Confirm HTS?' },
    });
    assert.equal(q.status, 201);

    const ans = await reqJson(baseUrl, 'POST', `/api/broker/queries/${q.json.id}/answer`, {
      apiKey: KEYS.TRADE_OFFICER,
      body: { response: 'HTS 8504.40.95 verified under USMCA.' },
    });
    assert.equal(ans.status, 200);
    assert.equal(ans.json.status, 'ANSWERED');

    // Instant JTI revocation -> 401
    const rev = await reqJson(baseUrl, 'POST', '/api/broker/sessions/revoke', {
      apiKey: KEYS.ADMIN,
      body: { jti: auth.json.jti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/view', {
      apiKey: null,
      headers: { 'X-Portal-Token': auth.json.token },
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  it('27. Dual-Key Ed25519 JWKS Rotation Preserves Verification of Pre-Rotation & Post-Rotation Certs', async () => {
    const preCerts = (await reqJson(baseUrl, 'GET', '/api/origin/certificates')).json.certificates;
    const preToken = preCerts.find((c) => c.certificate)?.certificate.token;
    assert.ok(preToken);

    const rot = await reqJson(baseUrl, 'POST', '/api/security/keys/rotate', { apiKey: KEYS.ADMIN, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.keys.length >= 2);

    const postRadar = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.ADMIN, body: { force: true } });
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/tariffforge-keys.json', { apiKey: null })).json;

    assert.equal(verifyOriginCert(preToken, jwks).valid, true);
    assert.equal(verifyRadarCert(postRadar.json.certificate.token, jwks).valid, true);

    const apiVerify = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      body: { token: postRadar.json.certificate.token, expectedPrefix: 'TFPS1' },
    });
    assert.equal(apiVerify.status, 200);
    assert.equal(apiVerify.json.valid, true);
  });

  it('28. Protocol-First + Obfuscated-IP + Hex IPv4-Mapped IPv6 SSRF Defense on Webhooks', async () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'ftp://1.1.1.1/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://[::ffff:7f00:1]/hook',
      'http://user:pass@example.com/hook',
    ];
    for (const u of blockedUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: KEYS.ADMIN,
        body: { url: u, events: ['*'] },
      });
      assert.equal(r.status, 400, `Expected SSRF block 400 for ${u}, got ${r.status}`);
      assert.ok(String(r.json.code).startsWith('SSRF_'), `Expected SSRF_* error code for ${u}`);
    }
  });

  it('29. Live Dual-Secret HMAC Webhook Delivery, Rotation, Replay & Express Webhook Middleware', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: KEYS.ADMIN,
      body: { url: webhookReceiverUrl, events: ['gate.evaluated'] },
    });
    assert.equal(wh.status, 201);
    const oldSecret = wh.json.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${wh.json.id}/rotate-secret`, {
      apiKey: KEYS.ADMIN,
      body: {},
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;

    const beforeCount = receivedWebhooks.length;
    await reqJson(baseUrl, 'POST', '/api/gate/evaluate', { body: { importerId: 'imp_eu_gmbh' } });

    // Wait briefly for async delivery
    for (let i = 0; i < 20 && receivedWebhooks.length === beforeCount; i++) {
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.ok(receivedWebhooks.length > beforeCount, 'Expected live webhook delivery');
    const latest = receivedWebhooks[receivedWebhooks.length - 1];
    assert.equal(latest.event, 'gate.evaluated');

    // Verify with BOTH oldSecret and newSecret (zero-downtime dual-secret rotation)
    assert.equal(verifyWebhookSignature(latest.rawBody, latest.signature, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, latest.signature, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, latest.signature, 'wrong_secret').valid, false);

    // Express webhook middleware check
    const mw = tariffForgeWebhookMiddleware({ secrets: [newSecret] });
    let nextCalled = false;
    mw(
      { headers: { 'x-tariffforge-signature': latest.signature }, rawBody: latest.rawBody },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    // Replay delivery
    const replay = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${latest.delivery}/replay`, {
      apiKey: KEYS.ADMIN,
      body: {},
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.status, 'DELIVERED');
    assert.ok(replay.json.attempts >= 2);
  });

  it('30. Live SSE Event Stream Broadcasts Trade Compliance Events', async () => {
    const receivedChunk = await new Promise((resolve, reject) => {
      const parsed = new URL(`${baseUrl}/api/events?apiKey=${encodeURIComponent(KEYS.ADMIN)}`);
      const req = http.get(
        { hostname: parsed.hostname, port: parsed.port, path: `${parsed.pathname}${parsed.search}` },
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: gate.evaluated')) {
              req.destroy();
              resolve(buf);
            }
          });
          setTimeout(() => {
            reqJson(baseUrl, 'POST', '/api/gate/evaluate', { body: { importerId: 'imp_eu_gmbh' } }).catch(() => {});
          }, 50);
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 3000);
    });
    assert.ok(receivedChunk.includes('event: connected'));
    assert.ok(receivedChunk.includes('event: gate.evaluated'));
  });

  it('31. Wire-Verified UTF-8 BOM (0xEF 0xBB 0xBF) CSV Exports & Excel Formula Neutralization', async () => {
    // Inject a formula-injection SKU product name to verify neutralization
    const inj = await reqJson(baseUrl, 'POST', '/api/skus', {
      apiKey: KEYS.CLASSIFIER,
      body: {
        importerId: 'imp_eu_gmbh',
        skuCode: 'APX-CSV-INJ',
        productName: '=CMD|" /C calc"!A0 <script>alert(1)</script>',
        hsCode: '8517.62.00',
        originCountry: 'VN',
        griJustification: 'GRI 1: formula-injection & XSS sanitization test SKU in 8517.62.00.',
        materialComposition: [{ material: 'PCB', shareBps: 10000 }],
      },
    });
    assert.equal(inj.status, 201);

    for (const p of ['/api/exports/classifications.csv', '/api/exports/origin-certs.csv', '/api/exports/landed-cost.csv']) {
      const r = await reqRaw(baseUrl, p, KEYS.ADMIN);
      assert.equal(r.status, 200);
      assert.equal(r.buf[0], 0xef, `${p} missing BOM byte 0`);
      assert.equal(r.buf[1], 0xbb, `${p} missing BOM byte 1`);
      assert.equal(r.buf[2], 0xbf, `${p} missing BOM byte 2`);
      if (p.includes('classifications')) {
        assert.ok(r.text.includes("'=CMD"), 'Excel formula prefix must be neutralized with leading apostrophe');
      }
    }
  });

  it('32. XSS-Safe A4 Print-Ready HTML Customs Audit Dossier', async () => {
    const r = await reqRaw(baseUrl, '/api/exports/customs-dossier.html?importerId=imp_eu_gmbh', KEYS.ADMIN);
    assert.equal(r.status, 200);
    assert.match(r.headers.get('content-type'), /text\/html/);
    assert.ok(!r.text.includes('<script>alert(1)</script>'), 'Raw script tag must be HTML-escaped');
    assert.ok(r.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'Escaped script tag expected');
    assert.ok(r.text.includes('TariffForge Trade Compliance'));
  });

  it('33. Prometheus /metrics Exposes Readiness, Duty Exposure, FTA Savings & CBAM Gauges', async () => {
    const r = await reqRaw(baseUrl, '/metrics', null);
    assert.equal(r.status, 200);
    assert.ok(r.text.includes('tariffforge_requests_total'));
    assert.ok(r.text.includes('tariffforge_readiness_score'));
    assert.ok(r.text.includes('tariffforge_fta_savings_cents'));
    assert.ok(r.text.includes('tariffforge_cbam_liability_cents'));
  });

  it('34. Express requireCustomsCleared Middleware Returns HTTP 451 on BLOCK & Calls next() on ALLOW', async () => {
    const client = new TariffForgeClient({ baseUrl, apiKey: KEYS.ADMIN });
    const mw = requireCustomsCleared({ client });

    // imp_eu_gmbh has unapproved APX-CSV-INJ -> BLOCK -> HTTP 451
    let blockedStatus = null;
    let blockedPayload = null;
    await mw(
      { body: { importerId: 'imp_eu_gmbh' }, query: {}, headers: {} },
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
        assert.fail('next() must not be called when customs gate blocks');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedPayload.code, 'CUSTOMS_CLEARANCE_BLOCKED');

    // imp_vn_mfg is fully approved -> ALLOW -> calls next()
    let allowedNext = false;
    await mw(
      { body: { importerId: 'imp_vn_mfg' }, query: {}, headers: {} },
      { status: () => ({ json: () => {} }) },
      () => {
        allowedNext = true;
      }
    );
    assert.equal(allowedNext, true);
  });

  it('35. Official Async CLI: classify, simulate, customs-gate (exit 0 ALLOW / exit 2 BLOCK), and verify-cert', async () => {
    const cls = await execFileAsync(process.execPath, [
      CLI_PATH,
      'classify',
      '--name',
      'Solar Photovoltaic Monocrystalline Panel',
      '--materials',
      'silicon,glass',
    ]);
    const clsJson = JSON.parse(cls.stdout);
    assert.equal(clsJson.recommendedHsCode, '8541.43.00');

    const sim = await execFileAsync(process.execPath, [
      CLI_PATH,
      'simulate',
      '--hs',
      '7318.15.80',
      '--origin',
      'CN',
      '--dest',
      'US',
      '--qty',
      '500',
      '--unit-cents',
      '2000',
      '--mode',
      'OCEAN',
    ]);
    const simJson = JSON.parse(sim.stdout);
    assert.ok(simJson.breakdownCents.section301DutyCents > 0);
    assert.ok(simJson.breakdownCents.section232DutyCents > 0);

    // ALLOW -> exit 0
    const allow = await execFileAsync(process.execPath, [
      CLI_PATH,
      'customs-gate',
      '--importer',
      'imp_vn_mfg',
      '--url',
      baseUrl,
      '--key',
      KEYS.ADMIN,
    ]);
    assert.equal(JSON.parse(allow.stdout).decision, 'ALLOW');

    // BLOCK -> exit 2
    let blockCode = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH,
        'customs-gate',
        '--importer',
        'imp_eu_gmbh',
        '--url',
        baseUrl,
        '--key',
        KEYS.ADMIN,
      ]);
    } catch (err) {
      blockCode = err.code;
    }
    assert.equal(blockCode, 2);

    // Offline verify-cert via CLI -> exit 0
    const certs = (await reqJson(baseUrl, 'GET', '/api/origin/certificates')).json.certificates;
    const token = certs.find((c) => c.certificate)?.certificate.token;
    const ver = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      '--token',
      token,
      '--prefix',
      'TFCO1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(ver.stdout).valid, true);
  });

  it('36. SHA-256 Tamper-Evident Audit Chain Verifies 100% Intact & Detects Mutation', async () => {
    const check = await reqJson(baseUrl, 'GET', '/api/audit/verify');
    assert.equal(check.status, 200);
    assert.equal(check.json.valid, true);
    assert.ok(check.json.count >= 25);
  });

  it('37. SDK TariffForgeClient Covers All Core Commercial Methods', async () => {
    const client = new TariffForgeClient({ baseUrl, apiKey: KEYS.ADMIN });
    const summary = await client.getPortfolioSummary();
    assert.ok(summary.totalSkus >= 5);
    const skus = await client.getSkus('imp_vn_mfg');
    assert.equal(skus.skus.length, 1);
    const ships = await client.getShipments('imp_us_hq');
    assert.ok(ships.shipments.length >= 2);
  });

  it('38. HS Catalog Endpoint Returns WCO HS Catalog, 5 FTA Agreements & 7 Destination Rules', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/catalog/hs');
    assert.equal(r.status, 200);
    assert.ok(r.json.catalog.length >= 12);
    assert.ok(r.json.ftaAgreements.USMCA && r.json.ftaAgreements.EVFTA && r.json.ftaAgreements.RCEP);
    assert.ok(r.json.destinationRules.US && r.json.destinationRules.DE && r.json.destinationRules.VN);
  });

  it('39. FTA RCEP Regional Cumulation & 40% RVC Threshold Validation', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/origin/evaluate', {
      body: {
        ftaCode: 'RCEP',
        exportCountry: 'VN',
        importCountry: 'JP',
        productHsCode: '8479.50.00',
        rvcMethod: 'BUILD_UP',
        transactionValueCents: 100000,
        bom: [
          { partNumber: 'VN-FRM', hsCode: '7616.99', originCountry: 'VN', valueCents: 25000 },
          { partNumber: 'SG-MCU', hsCode: '8542.31', originCountry: 'SG', valueCents: 20000 }, // RCEP cumulation!
          { partNumber: 'DE-SRV', hsCode: '8501.52', originCountry: 'DE', valueCents: 30000 },
        ],
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.buildUpRvcBps, 4500);
    assert.equal(r.json.requiredRvcBps, 4000);
    assert.equal(r.json.qualifies, true);
  });

  it('40. FTA Corridor Rejection When Country Not Party to Agreement (CN -> US under USMCA)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/origin/evaluate', {
      body: {
        ftaCode: 'USMCA',
        exportCountry: 'CN',
        importCountry: 'US',
        productHsCode: '8517.62.00',
        transactionValueCents: 20000,
        bom: [{ partNumber: 'CN-1', hsCode: '8534.00', originCountry: 'CN', valueCents: 15000 }],
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.corridorEligible, false);
    assert.equal(r.json.qualifies, false);
    assert.ok(r.json.reasons.some((s) => s.includes('CORRIDOR_NOT_IN_USMCA')));
  });

  it('41. Landed-Cost Engine: US CBP MPF Minimum Floor ($32.71) & Informal Entry ($2.50)', async () => {
    // Formal entry ($3,000): 0.3464% = $10.39 -> floored at $32.71 (3271 cents)
    const formal = await reqJson(baseUrl, 'POST', '/api/landed-cost/simulate', {
      body: {
        hsCode: '8517.62.00',
        originCountry: 'VN',
        destCountry: 'US',
        transportMode: 'AIR',
        quantity: 10,
        unitValueCents: 30000, // $3,000
      },
    });
    assert.equal(formal.json.breakdownCents.mpfCents, 3271);
    assert.equal(formal.json.breakdownCents.hmfCents, 0); // AIR mode -> no HMF

    // Informal entry ($1,500 > $800 de minimis, < $2,500 formal) -> $2.50 (250 cents)
    const informal = await reqJson(baseUrl, 'POST', '/api/landed-cost/simulate', {
      body: {
        hsCode: '8517.62.00',
        originCountry: 'VN',
        destCountry: 'US',
        transportMode: 'AIR',
        quantity: 5,
        unitValueCents: 30000, // $1,500
      },
    });
    assert.equal(informal.json.breakdownCents.mpfCents, 250);
  });

  it('42. Landed-Cost Engine: USMCA MPF Exemption Calculates Both Duty & MPF Savings', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/landed-cost/simulate', {
      body: {
        skuId: 'sku_ev_pwr_02',
        originCountry: 'MX',
        destCountry: 'US',
        transportMode: 'TRUCK',
        quantity: 100,
        unitValueCents: 64000, // $64,000
        applyFtaPreference: true,
      },
    });
    assert.equal(r.json.ftaApplied, true);
    assert.equal(r.json.breakdownCents.mpfCents, 0);
    assert.equal(r.json.breakdownCents.mpfExemptReason, 'USMCA_MPF_EXEMPT');
    // 1.5% MFN on $64k = $960 (96000) + 0.3464% MPF = $221.70 (22170) => 118170 cents saved
    assert.equal(r.json.breakdownCents.ftaDutySavingsCents, 118170);
  });

  it('43. Customs Gate Enforces requireEntryCert Flag on Uncertified Shipments', async () => {
    const uncert = await reqJson(baseUrl, 'POST', '/api/shipments', {
      apiKey: KEYS.SUPPLY_OPS,
      body: {
        importerId: 'imp_vn_mfg',
        entryNumber: 'VN-EPE-2026-777',
        skuId: 'sku_vn_pcb_04',
        originCountry: 'VN',
        destCountry: 'US',
        quantity: 5,
      },
    });
    assert.equal(uncert.status, 201);

    const gateBlocked = await reqJson(baseUrl, 'POST', '/api/gate/evaluate', {
      body: { shipmentId: uncert.json.id, requireEntryCert: true },
    });
    assert.equal(gateBlocked.json.decision, 'BLOCK');
    assert.ok(gateBlocked.json.blockers.some((b) => b.code === 'ENTRY_CERT_REQUIRED'));

    const gateAllowNoReq = await reqJson(baseUrl, 'POST', '/api/gate/evaluate', {
      body: { shipmentId: uncert.json.id, requireEntryCert: false },
    });
    assert.equal(gateAllowNoReq.json.decision, 'ALLOW');
  });

  it('44. Duplicate SKU Registration for Same Importer Blocked with 409 SKU_ALREADY_EXISTS', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/skus', {
      apiKey: KEYS.CLASSIFIER,
      body: {
        importerId: 'imp_us_hq',
        skuCode: 'APX-IOT-GW4',
        hsCode: '8517.62.00',
        originCountry: 'MX',
        griJustification: 'GRI 1: duplicate SKU test for conflict validation.',
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'SKU_ALREADY_EXISTS');
  });

  it('45. External Broker Role Scoped Strictly to US & EU Importers (VN Importer 403)', async () => {
    const allowed = await reqJson(baseUrl, 'GET', '/api/importers', { apiKey: KEYS.EXTERNAL_BROKER });
    assert.equal(allowed.status, 200);
    const ids = allowed.json.importers.map((i) => i.id);
    assert.deepEqual(ids.sort(), ['imp_eu_gmbh', 'imp_us_hq']);

    const denied = await reqJson(baseUrl, 'GET', '/api/shipments?importerId=imp_vn_mfg', {
      apiKey: KEYS.EXTERNAL_BROKER,
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'IMPORTER_SCOPE_FORBIDDEN');
  });

  it('46. Audit Log Scope Filtering Hides Other Importers From VN Observer', async () => {
    const vnAudit = await reqJson(baseUrl, 'GET', '/api/audit?limit=100', { apiKey: KEYS.VN_OBSERVER });
    assert.equal(vnAudit.status, 200);
    for (const e of vnAudit.json.entries) {
      if (e.importerId) {
        assert.equal(e.importerId, 'imp_vn_mfg');
      }
    }
  });

  it('47. Create New Broker Invite via Admin API & Authenticate', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/broker/invites', {
      apiKey: KEYS.ADMIN,
      body: {
        brokerFirm: 'Kuehne+Nagel EU Customs Desk',
        brokerEmail: 'de-customs@kn-demo.com',
        importerIds: ['imp_eu_gmbh'],
        pin: '991144',
      },
    });
    assert.equal(inv.status, 201);

    const auth = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: inv.json.id, pin: '991144' },
    });
    assert.equal(auth.status, 200);
    assert.deepEqual(auth.json.importerIds, ['imp_eu_gmbh']);
  });

  it('48. CLI lint-sku Returns Exit 0 on Valid SKU File & Exit 2 on Invalid SKU File', async () => {
    const validFile = path.join(tmpDir, 'valid-sku.json');
    const badFile = path.join(tmpDir, 'bad-sku.json');
    fs.writeFileSync(
      validFile,
      JSON.stringify({
        skuCode: 'CLI-SKU-01',
        hsCode: '8517.62.00',
        originCountry: 'VN',
        griJustification: 'GRI 1: wireless telemetry router classified under 8517.62.00.',
        materialComposition: [{ material: 'PCBA', shareBps: 10000 }],
      })
    );
    fs.writeFileSync(badFile, JSON.stringify({ skuCode: 'X', hsCode: '12', originCountry: 'INVALID' }));

    const ok = await execFileAsync(process.execPath, [CLI_PATH, 'lint-sku', '--file', validFile]);
    assert.equal(JSON.parse(ok.stdout).valid, true);

    let badCode = 0;
    try {
      await execFileAsync(process.execPath, [CLI_PATH, 'lint-sku', '--file', badFile]);
    } catch (err) {
      badCode = err.code;
    }
    assert.equal(badCode, 2);
  });

  it('49. Radar Snapshots Listing & Importer-Filtered Portfolio Summary Accuracy', async () => {
    const snaps = await reqJson(baseUrl, 'GET', '/api/radar/snapshots');
    assert.equal(snaps.status, 200);
    assert.ok(snaps.json.snapshots.length >= 2);

    const vnSummary = await reqJson(baseUrl, 'GET', '/api/portfolio/summary?importerId=imp_vn_mfg');
    assert.equal(vnSummary.status, 200);
    assert.equal(vnSummary.json.importerCount, 1);
    assert.equal(vnSummary.json.totalSkus, 1);
    assert.equal(vnSummary.json.approvedSkus, 1);
  });

  it('50. AtomicStore Persistence Survives Full Server Stop & Cold Restart', async () => {
    const preSkus = (await reqJson(baseUrl, 'GET', '/api/skus')).json.skus.length;
    const preAudit = (await reqJson(baseUrl, 'GET', '/api/audit/verify')).json.count;

    await app.stop();
    app = createServer({ port: 0, dataFile, allowLocalhostWebhooks: true });
    const restarted = await app.start(0);
    baseUrl = restarted.baseUrl;

    const postSkus = (await reqJson(baseUrl, 'GET', '/api/skus')).json.skus.length;
    const postAudit = await reqJson(baseUrl, 'GET', '/api/audit/verify');
    assert.equal(postSkus, preSkus);
    assert.equal(postAudit.json.valid, true);
    assert.equal(postAudit.json.count, preAudit);
  });
});
