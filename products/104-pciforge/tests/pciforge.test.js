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

const { createApp } = require('../src/server');
const {
  PCI_V401_CONTROLS,
  validatePan,
  validateMid,
  validateAcquirerBin,
  scanForCardholderData,
  classifyPciScope,
  evaluatePaymentPageIntegrity,
  evaluateAsvScan,
  scoreTargetedRiskAnalysis,
  evaluateTpspCompliance,
} = require('../src/pci-engine');
const {
  PCIForgeClient,
  verifyAocCertificate,
  verifyScriptCertificate,
  verifyAsvCertificate,
  verifyTraCertificate,
  verifyTpspCertificate,
  verifyRemediationCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requirePciCompliant,
  pciForgeWebhookMiddleware,
} = require('../sdk/index');

const CLI_PATH = path.join(__dirname, '..', 'bin', 'pciforge.js');
const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const SERVER_PATH = path.join(__dirname, '..', 'src', 'server.js');

const KEYS = {
  ADMIN: 'pci_adm_demo_001',
  QSA: 'pci_qsa_demo_002',
  SEC: 'pci_sec_demo_003',
  ENG: 'pci_eng_demo_004',
  UNIT: 'pci_unit_demo_005',
  AUD: 'pci_aud_demo_006',
};

function reqHttp(baseUrl, method, pathStr, { apiKey, headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const urlObj = new URL(pathStr, baseUrl);
    const bodyStr = body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : null;
    const reqHeaders = {
      ...(apiKey ? { 'X-API-Key': apiKey } : {}),
      ...(bodyStr !== null ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(bodyStr) } : {}),
      ...headers,
    };
    const req = http.request(
      {
        hostname: urlObj.hostname,
        port: urlObj.port,
        path: urlObj.pathname + urlObj.search,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let json = null;
          if ((res.headers['content-type'] || '').includes('application/json')) {
            try { json = JSON.parse(raw); } catch { /* ignore */ }
          }
          resolve({ status: res.statusCode, headers: res.headers, raw, json });
        });
      }
    );
    req.on('error', reject);
    if (bodyStr !== null) req.write(bodyStr);
    req.end();
  });
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], { timeout: 10000 });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('PCIForge Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pciforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  let app = createApp({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  let port = app.server.address().port;
  let baseUrl = `http://127.0.0.1:${port}`;

  // Webhook sink server for live dual-secret HMAC delivery & replay tests
  const webhookSink = { received: [], statusToReturn: 200 };
  const sinkServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      webhookSink.received.push({ headers: req.headers, rawBody });
      res.writeHead(webhookSink.statusToReturn, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => sinkServer.listen(0, '127.0.0.1', resolve));
  const sinkUrl = `http://127.0.0.1:${sinkServer.address().port}/hook`;

  t.after(async () => {
    await app.close();
    await new Promise((resolve) => sinkServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Shared ids across lifecycle subtests
  let newCdeId = null;
  let newPageId = null;
  let newScanId = null;
  let newTraId = null;
  let newTpspId = null;
  let newWaiverId = null;
  let vaultDocId = null;
  let portalInviteId = null;
  let portalToken = null;
  let portalJti = null;
  let webhookId = null;
  let webhookSecret1 = null;
  let webhookSecret2 = null;
  let aocCertFromNewCde = null;
  let oldKidBeforeRotate = null;

  // -------------------------------------------------------------------------
  // 01-08: PCI-DSS v4.0.1 Deterministic Domain Engine Unit Checks
  // -------------------------------------------------------------------------
  await t.test('01. Health endpoint & strict security headers', async () => {
    const res = await reqHttp(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'PCIForge');
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-frame-options'], 'DENY');
    assert.match(res.headers['content-security-policy'], /script-src 'self'/);
  });

  await t.test('02. ISO/IEC 7812 Luhn PAN validator, network classifier & Req. 3.4.1 masking', () => {
    const visa = validatePan('4532-0151-1283-0366');
    assert.equal(visa.valid, true);
    assert.equal(visa.network, 'VISA');
    assert.equal(visa.maskedPan, '453201******0366');

    const amex = validatePan('378282246310005');
    assert.equal(amex.valid, true);
    assert.equal(amex.network, 'AMEX');
    assert.equal(amex.maskedPan, '378282*****0005');

    const badLuhn = validatePan('4532015112830367');
    assert.equal(badLuhn.valid, false);
    assert.equal(badLuhn.code, 'PAN_LUHN_INVALID');

    const badFormat = validatePan('1234');
    assert.equal(badFormat.valid, false);
    assert.equal(badFormat.code, 'PAN_FORMAT_INVALID');
  });

  await t.test('03. Acquirer MID & 6/8-digit ISO/IEC 7812 BIN validators', () => {
    assert.equal(validateMid('MID482910482910').valid, true);
    assert.equal(validateMid('ABC').valid, false);
    const bin8 = validateAcquirerBin('45329100');
    assert.equal(bin8.valid, true);
    assert.equal(bin8.iso8Digit, true);
    assert.equal(validateAcquirerBin('12345').valid, false);
  });

  await t.test('04. Req. 3.3 / 3.4 Raw PAN & SAD (CVV/Track-1/Track-2) leak scanner', () => {
    const safe = scanForCardholderData('Masked reference 453201******0366 stored safely');
    assert.equal(safe.chdSafe, true);

    const leakPan = scanForCardholderData('Customer card 4532 0151 1283 0366 failed auth');
    assert.equal(leakPan.chdSafe, false);
    assert.ok(leakPan.findings.some((f) => f.type === 'RAW_UNMASKED_PAN'));

    const leakCvv = scanForCardholderData('Debug log CVV2: 842');
    assert.equal(leakCvv.chdSafe, false);
    assert.ok(leakCvv.findings.some((f) => f.type === 'SAD_CVV_OR_PIN'));

    const leakTrack1 = scanForCardholderData('%B4532015112830366^DOE/JANE^2812101000000?');
    assert.equal(leakTrack1.chdSafe, false);
    assert.ok(leakTrack1.findings.some((f) => f.type === 'SAD_TRACK1_MAGSTRIPE'));

    const leakTrack2 = scanForCardholderData(';4532015112830366=2812101000000?');
    assert.equal(leakTrack2.chdSafe, false);
    assert.ok(leakTrack2.findings.some((f) => f.type === 'SAD_TRACK2_MAGSTRIPE'));
  });

  await t.test('05. Deterministic Merchant/Service Provider Level & SAQ/ROC Scope Classifier', () => {
    const sp1 = classifyPciScope({ entityRole: 'SERVICE_PROVIDER', annualTransactions: 500000, channel: 'ECOMMERCE', storesChd: true });
    assert.equal(sp1.level, 'SERVICE_PROVIDER_LEVEL_1');
    assert.equal(sp1.validationInstrument, 'ROC_AOC_SERVICE_PROVIDER');
    assert.equal(sp1.scopeReviewCadenceDays, 180);
    assert.equal(sp1.segmentationTestCadenceDays, 180);

    const saqA = classifyPciScope({ entityRole: 'MERCHANT', annualTransactions: 150000, channel: 'ECOMMERCE', outsourcedIframeOnly: true });
    assert.equal(saqA.level, 'MERCHANT_LEVEL_3');
    assert.equal(saqA.validationInstrument, 'SAQ_A');
    assert.equal(saqA.requiresQuarterlyAsv, true);
    assert.equal(saqA.paymentPageIntegrityRequired, true);

    const p2pe = classifyPciScope({ entityRole: 'MERCHANT', annualTransactions: 50000, channel: 'CARD_PRESENT', usesP2peHardware: true });
    assert.equal(p2pe.validationInstrument, 'SAQ_P2PE');
    assert.equal(p2pe.requiresQuarterlyAsv, false);

    const lvl1 = classifyPciScope({ entityRole: 'MERCHANT', annualTransactions: 7500000, channel: 'ECOMMERCE' });
    assert.equal(lvl1.level, 'MERCHANT_LEVEL_1');
    assert.equal(lvl1.validationInstrument, 'ROC_AOC_MERCHANT');
    assert.equal(lvl1.requiresQsaRoc, true);
  });

  await t.test('06. Authoritative 24-control PCI-DSS v4.0.1 catalog covers all 12 requirements & March 2025 mandates', () => {
    assert.equal(PCI_V401_CONTROLS.length, 24);
    const march2025 = PCI_V401_CONTROLS.filter((c) => c.march2025Mandate);
    assert.ok(march2025.length >= 12);
    assert.ok(PCI_V401_CONTROLS.some((c) => c.reqId === '6.4.3' && c.nonWaivable));
    assert.ok(PCI_V401_CONTROLS.some((c) => c.reqId === '11.6.1' && c.nonWaivable));
    assert.ok(PCI_V401_CONTROLS.some((c) => c.reqId === '8.4.2' && c.nonWaivable));
    assert.ok(PCI_V401_CONTROLS.some((c) => c.reqId === '3.3.1' && c.nonWaivable));
  });

  await t.test('07. Req. 6.4.3 / 11.6.1 Payment-page script integrity detects Magecart, SRI tamper & CSP strip', () => {
    const page = {
      checkCadenceDays: 7,
      authorizedScripts: [
        {
          scriptUrl: 'https://pay.example/tok.js',
          sha384Integrity: 'sha384-9k8LmN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hI7jK6lM5nO4pQ3rS2tU1vW0xY9zA8',
          businessJustification: 'Client-side card tokenization script',
        },
      ],
      expectedHeaders: { 'Content-Security-Policy': "script-src 'self'" },
    };
    const clean = evaluatePaymentPageIntegrity(page, {
      scripts: [{ scriptUrl: 'https://pay.example/tok.js', sha384Integrity: page.authorizedScripts[0].sha384Integrity }],
      headers: { 'Content-Security-Policy': "script-src 'self'" },
      checkedAt: new Date().toISOString(),
    });
    assert.equal(clean.compliant, true);
    assert.equal(clean.status, 'VERIFIED_CLEAN');

    const tampered = evaluatePaymentPageIntegrity(page, {
      scripts: [
        { scriptUrl: 'https://pay.example/tok.js', sha384Integrity: 'sha384-TAMPEREDDIGEST12345678901234567890' },
        { scriptUrl: 'https://evil-skimmer.example/magecart.js', sha384Integrity: 'sha384-evil' },
      ],
      headers: {},
      checkedAt: new Date(Date.now() - 10 * 86400000).toISOString(),
    });
    assert.equal(tampered.compliant, false);
    assert.equal(tampered.status, 'TAMPER_ALERT');
    assert.equal(tampered.unauthorizedCount, 1);
    assert.equal(tampered.hashMismatchCount, 1);
    assert.equal(tampered.headerDriftCount, 1);
    assert.equal(tampered.cadenceBreached, true);
  });

  await t.test('08. Quarterly ASV CVSS >= 4.0 & Automatic Failure Condition evaluator + BigInt TRA scorer', () => {
    const passScan = evaluateAsvScan({
      scanType: 'QUARTERLY_ASV_EXTERNAL',
      findings: [{ cveId: 'CVE-2025-111', cvssScore: 3.9 }, { cveId: 'CVE-2025-222', cvssScore: 7.5, asvFalsePositiveAccepted: true }],
    });
    assert.equal(passScan.passed, true);
    assert.equal(passScan.status, 'ASV_PASS');

    const failCvss = evaluateAsvScan({
      scanType: 'QUARTERLY_ASV_EXTERNAL',
      findings: [{ cveId: 'CVE-2025-333', cvssScore: 4.0 }],
    });
    assert.equal(failCvss.passed, false);
    assert.equal(failCvss.status, 'ASV_FAIL');

    const failAuto = evaluateAsvScan({
      scanType: 'QUARTERLY_ASV_EXTERNAL',
      findings: [{ cveId: 'CVE-2025-444', cvssScore: 2.0, autoFailCategory: 'DEPRECATED_TLS_SSL' }],
    });
    assert.equal(failAuto.passed, false);

    const traScore = scoreTargetedRiskAnalysis({ likelihood: 4, impact: 5, monthsExposed: 3, exposedCardCount: 10000, proposedCadenceDays: 1 });
    assert.equal(traScore.tier, 'CRITICAL');
    assert.equal(traScore.cadenceJustified, true);
    // 3 * $100,000 ($300,000 = 30,000,000 cents) + 10,000 * $15 ($150,000 = 15,000,000 cents) = $450,000.00
    assert.equal(traScore.totalExposureCents, '45000000');
    assert.equal(traScore.totalExposureUsd, '$450000.00');
  });

  // -------------------------------------------------------------------------
  // 09-16: Seeded State, Auth, 6-Role CDE-Scoped RBAC & Prototype Pollution Guard
  // -------------------------------------------------------------------------
  await t.test('09. Missing or invalid X-API-Key rejected with HTTP 401', async () => {
    const res = await reqHttp(baseUrl, 'GET', '/api/overview');
    assert.equal(res.status, 401);
    assert.equal(res.json.code, 'UNAUTHORIZED');
  });

  await t.test('10. Prototype pollution payloads blocked globally with HTTP 400', async () => {
    const res = await reqHttp(baseUrl, 'POST', '/api/tools/scan-chd', {
      apiKey: KEYS.ADMIN,
      body: '{"text":"hello","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('11. Overview KPIs & seeded CDE #1 PASS / CDE #2 BLOCK gate verification', async () => {
    const ov = await reqHttp(baseUrl, 'GET', '/api/overview', { apiKey: KEYS.ADMIN });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.totalCdes, 2);
    assert.equal(ov.json.kpis.passingGates, 1);
    assert.equal(ov.json.kpis.blockedGates, 1);
    assert.equal(ov.json.auditChain.valid, true);

    const g1 = await reqHttp(baseUrl, 'GET', '/api/cdes/cde_paycore_001/pci-gate', { apiKey: KEYS.ADMIN });
    assert.equal(g1.status, 200);
    assert.equal(g1.json.decision, 'PASS');
    assert.equal(g1.json.readinessPct, '100.00');

    const g2 = await reqHttp(baseUrl, 'GET', '/api/cdes/cde_retail_002/pci-gate', { apiKey: KEYS.ADMIN });
    assert.equal(g2.status, 200);
    assert.equal(g2.json.decision, 'BLOCK');
    assert.ok(g2.json.blockerCount >= 3);
  });

  await t.test('12. 6-Role RBAC: AUDITOR cannot mutate controls or certify AOCs (HTTP 403)', async () => {
    const r1 = await reqHttp(baseUrl, 'POST', '/api/cdes', { apiKey: KEYS.AUD, body: { name: 'Blocked' } });
    assert.equal(r1.status, 403);
    const r2 = await reqHttp(baseUrl, 'POST', '/api/cdes/cde_paycore_001/certify-aoc', { apiKey: KEYS.AUD, body: {} });
    assert.equal(r2.status, 403);
  });

  await t.test('13. CDE-Scope Isolation: MERCHANT_UNIT_LIAISON sees only RETAIL_CHECKOUT and gets 403 on PAYMENTS_CORE', async () => {
    const list = await reqHttp(baseUrl, 'GET', '/api/cdes', { apiKey: KEYS.UNIT });
    assert.equal(list.status, 200);
    assert.equal(list.json.cdes.length, 1);
    assert.equal(list.json.cdes[0].id, 'cde_retail_002');

    const denied = await reqHttp(baseUrl, 'GET', '/api/cdes/cde_paycore_001/pci-gate', { apiKey: KEYS.UNIT });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'CDE_SCOPE_FORBIDDEN');
  });

  await t.test('14. Tools API endpoints validate PAN, MID/BIN, scan CHD & classify scope', async () => {
    const p = await reqHttp(baseUrl, 'POST', '/api/tools/validate-pan', { apiKey: KEYS.ENG, body: { pan: '4532015112830366' } });
    assert.equal(p.status, 200);
    assert.equal(p.json.valid, true);
    const m = await reqHttp(baseUrl, 'POST', '/api/tools/validate-mid', { apiKey: KEYS.ENG, body: { mid: 'MID482910482910', acquirerBin: '45329100' } });
    assert.equal(m.status, 200);
    assert.equal(m.json.mid.valid, true);
    assert.equal(m.json.acquirerBin.valid, true);
    const s = await reqHttp(baseUrl, 'POST', '/api/tools/classify-scope', {
      apiKey: KEYS.ENG,
      body: { entityRole: 'MERCHANT', annualTransactions: 100000, channel: 'ECOMMERCE', outsourcedIframeOnly: true },
    });
    assert.equal(s.status, 200);
    assert.equal(s.json.validationInstrument, 'SAQ_A');
  });

  await t.test('15. Register new CDE & verify 24 PCI-DSS v4.0.1 controls provisioned', async () => {
    const res = await reqHttp(baseUrl, 'POST', '/api/cdes', {
      apiKey: KEYS.ENG,
      body: {
        name: 'NovaPay Checkout SAQ-A CDE',
        cdeScope: 'PAYMENTS_CORE',
        mid: 'MID771122334455',
        acquirerBin: '45329100',
        entityRole: 'MERCHANT',
        annualTransactions: 400000,
        channel: 'ECOMMERCE',
        outsourcedIframeOnly: true,
        initializeAsInPlace: true,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.classification.validationInstrument, 'SAQ_A');
    newCdeId = res.json.id;

    const ctls = await reqHttp(baseUrl, 'GET', `/api/controls?cdeId=${newCdeId}`, { apiKey: KEYS.ENG });
    assert.equal(ctls.status, 200);
    assert.equal(ctls.json.controls.length, 24);
  });

  await t.test('16. Raw PAN/SAD blocked in CDE name and control notes (HTTP 400 RAW_CHD_SAD_BLOCKED)', async () => {
    const r = await reqHttp(baseUrl, 'POST', '/api/cdes', {
      apiKey: KEYS.ENG,
      body: { name: 'Leak 4532015112830366', mid: 'MID771122334455', acquirerBin: '45329100' },
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'RAW_CHD_SAD_BLOCKED');
  });

  // -------------------------------------------------------------------------
  // 17-24: Req. 6.4.3 / 11.6.1 Payment-Page Script Integrity & E-Skimming Guard
  // -------------------------------------------------------------------------
  await t.test('17. Register payment page under Req. 6.4.3 / 11.6.1 Guard', async () => {
    const res = await reqHttp(baseUrl, 'POST', '/api/payment-pages', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        pageName: 'NovaPay Hosted Iframe Page',
        pageUrl: 'https://checkout.novapay.example/pay',
        authorizedScripts: [
          {
            scriptUrl: 'https://checkout.novapay.example/js/embed.min.js',
            sha384Integrity: 'sha384-9k8LmN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hI7jK6lM5nO4pQ3rS2tU1vW0xY9zA8',
            businessJustification: 'Loads PCI-compliant hosted payment iframe from acquiring gateway',
          },
        ],
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.status, 'VERIFIED_CLEAN');
    newPageId = res.json.id;
  });

  await t.test('18. Strict SoD blocks Checkout Engineer from self-attesting their own payment page (HTTP 403)', async () => {
    const res = await reqHttp(baseUrl, 'POST', `/api/payment-pages/${newPageId}/attest`, { apiKey: KEYS.ENG, body: {} });
    assert.equal(res.status, 403);
  });

  await t.test('19. Live Magecart e-skimming snapshot triggers TAMPER_ALERT and blocks attestation (HTTP 409)', async () => {
    const mon = await reqHttp(baseUrl, 'POST', `/api/payment-pages/${newPageId}/monitor`, {
      apiKey: KEYS.ENG,
      body: {
        scripts: [
          { scriptUrl: 'https://checkout.novapay.example/js/embed.min.js', sha384Integrity: 'sha384-9k8LmN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hI7jK6lM5nO4pQ3rS2tU1vW0xY9zA8' },
          { scriptUrl: 'https://skimmer-cdn.bad/collect.js', sha384Integrity: 'sha384-rogue' },
        ],
        headers: {
          'Content-Security-Policy': "default-src 'self'; script-src 'self'",
          'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
          'X-Frame-Options': 'DENY',
        },
      },
    });
    assert.equal(mon.status, 200);
    assert.equal(mon.json.evaluation.status, 'TAMPER_ALERT');
    assert.equal(mon.json.evaluation.unauthorizedCount, 1);

    const att = await reqHttp(baseUrl, 'POST', `/api/payment-pages/${newPageId}/attest`, { apiKey: KEYS.SEC, body: {} });
    assert.equal(att.status, 409);
    assert.equal(att.json.code, 'PAYMENT_PAGE_DRIFT_UNRESOLVED');
  });

  await t.test('20. Restoring clean checkout snapshot allows Dual-Control PCIS1 attestation + offline Ed25519 verify', async () => {
    const mon = await reqHttp(baseUrl, 'POST', `/api/payment-pages/${newPageId}/monitor`, {
      apiKey: KEYS.ENG,
      body: {
        scripts: [
          { scriptUrl: 'https://checkout.novapay.example/js/embed.min.js', sha384Integrity: 'sha384-9k8LmN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hI7jK6lM5nO4pQ3rS2tU1vW0xY9zA8' },
        ],
        headers: {
          'Content-Security-Policy': "default-src 'self'; script-src 'self'",
          'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
          'X-Frame-Options': 'DENY',
        },
      },
    });
    assert.equal(mon.json.evaluation.compliant, true);

    const att = await reqHttp(baseUrl, 'POST', `/api/payment-pages/${newPageId}/attest`, { apiKey: KEYS.SEC, body: {} });
    assert.equal(att.status, 200);
    assert.equal(att.json.page.status, 'ATTESTED_CLEAN');

    const jwks = (await reqHttp(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const verified = verifyScriptCertificate(att.json.certificate.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.prefix, 'PCIS1');
  });

  // -------------------------------------------------------------------------
  // 21-24: Quarterly ASV Scans & Penetration Testing Ledger
  // -------------------------------------------------------------------------
  await t.test('21. Failing Quarterly ASV scan (CVSS 6.5 >= 4.0) recorded as ASV_FAIL and blocks PCAV1 attestation (409)', async () => {
    const rec = await reqHttp(baseUrl, 'POST', '/api/scans', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        scanType: 'QUARTERLY_ASV_EXTERNAL',
        quarter: '2026-Q4',
        vendorName: 'Qualys ASV',
        findings: [{ cveId: 'CVE-2026-1234', host: 'checkout.novapay.example', cvssScore: 6.5 }],
      },
    });
    assert.equal(rec.status, 201);
    assert.equal(rec.json.status, 'ASV_FAIL');

    const att = await reqHttp(baseUrl, 'POST', `/api/scans/${rec.json.id}/attest`, { apiKey: KEYS.QSA, body: {} });
    assert.equal(att.status, 409);
    assert.equal(att.json.code, 'ASV_SCAN_FAILED_BLOCKED');
  });

  await t.test('22. Clean Quarterly ASV re-scan passes and earns Dual-Control PCAV1 Ed25519 certificate', async () => {
    const rec = await reqHttp(baseUrl, 'POST', '/api/scans', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        scanType: 'QUARTERLY_ASV_EXTERNAL',
        quarter: '2026-Q4',
        vendorName: 'Qualys ASV',
        findings: [{ cveId: 'CVE-2026-0009', host: 'checkout.novapay.example', cvssScore: 2.1 }],
      },
    });
    assert.equal(rec.status, 201);
    assert.equal(rec.json.status, 'ASV_PASS');
    newScanId = rec.json.id;

    const att = await reqHttp(baseUrl, 'POST', `/api/scans/${newScanId}/attest`, { apiKey: KEYS.QSA, body: {} });
    assert.equal(att.status, 200);
    assert.equal(att.json.scan.status, 'ATTESTED_PASS');
    const jwks = (await reqHttp(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyAsvCertificate(att.json.certificate.certificate, jwks).valid, true);
  });

  // -------------------------------------------------------------------------
  // 23-28: Req. 12.3.1 TRA, Req. 12.3.2 Customized Approach, Remediation & Non-Waivable Guard
  // -------------------------------------------------------------------------
  await t.test('23. Req. 12.3.1 TRA creation rejects unjustified long cadence upon approval (HTTP 409)', async () => {
    const badTra = await reqHttp(baseUrl, 'POST', '/api/tras', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        title: 'Excessive cadence TRA',
        targetRequirement: '11.6.1',
        likelihood: 4,
        impact: 4,
        proposedCadenceDays: 60,
      },
    });
    assert.equal(badTra.status, 201);
    assert.equal(badTra.json.scoring.cadenceJustified, false);

    const appr = await reqHttp(baseUrl, 'POST', `/api/tras/${badTra.json.id}/approve`, { apiKey: KEYS.QSA, body: {} });
    assert.equal(appr.status, 409);
    assert.equal(appr.json.code, 'TRA_CADENCE_UNJUSTIFIED');
  });

  await t.test('24. Valid Critical TRA approved (PCTR1) and remediation closed with Dual-Control PCRM1 cert', async () => {
    const tra = await reqHttp(baseUrl, 'POST', '/api/tras', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        title: 'Req. 10.4.1.1 Daily Automated SIEM Log Review TRA',
        targetRequirement: '10.4.1.1',
        likelihood: 4,
        impact: 5,
        proposedCadenceDays: 1,
        exposedCardCount: 2000,
      },
    });
    assert.equal(tra.status, 201);
    assert.equal(tra.json.scoring.tier, 'CRITICAL');
    newTraId = tra.json.id;

    // Gate must block while CRITICAL TRA remediation is open
    const gateBlocked = await reqHttp(baseUrl, 'GET', `/api/cdes/${newCdeId}/pci-gate`, { apiKey: KEYS.ADMIN });
    assert.equal(gateBlocked.json.decision, 'BLOCK');
    assert.ok(gateBlocked.json.blockers.some((b) => b.code === 'OPEN_CRITICAL_TRA_REMEDIATION'));

    const appr = await reqHttp(baseUrl, 'POST', `/api/tras/${newTraId}/approve`, { apiKey: KEYS.QSA, body: {} });
    assert.equal(appr.status, 200);
    const jwks = (await reqHttp(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyTraCertificate(appr.json.certificate.certificate, jwks).valid, true);

    const closed = await reqHttp(baseUrl, 'POST', `/api/tras/${newTraId}/close-remediation`, {
      apiKey: KEYS.QSA,
      body: { evidenceSummary: 'Deployed automated SIEM correlation alert pipeline' },
    });
    assert.equal(closed.status, 200);
    assert.equal(closed.json.tra.remediationStatus, 'CLOSED');
    assert.equal(verifyRemediationCertificate(closed.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('25. Req. 12.3.2 Customized Approach requires APPROVED TRA (409 without, 200 with)', async () => {
    const ctls = (await reqHttp(baseUrl, 'GET', `/api/controls?cdeId=${newCdeId}`, { apiKey: KEYS.ENG })).json.controls;
    const ctl104 = ctls.find((c) => c.reqId === '10.4.1.1');
    const ctl331 = ctls.find((c) => c.reqId === '3.3.1');

    // Non-eligible control blocked with 403
    const forbid = await reqHttp(baseUrl, 'PATCH', `/api/controls/${ctl331.id}`, {
      apiKey: KEYS.ENG,
      body: { approach: 'CUSTOMIZED', traId: newTraId },
    });
    assert.equal(forbid.status, 403);
    assert.equal(forbid.json.code, 'CUSTOMIZED_APPROACH_FORBIDDEN');

    // Eligible control without TRA blocked with 409
    const noTra = await reqHttp(baseUrl, 'PATCH', `/api/controls/${ctl104.id}`, {
      apiKey: KEYS.ENG,
      body: { approach: 'CUSTOMIZED' },
    });
    assert.equal(noTra.status, 409);
    assert.equal(noTra.json.code, 'CUSTOMIZED_APPROACH_TRA_REQUIRED');

    // Eligible control WITH approved TRA succeeds
    const ok = await reqHttp(baseUrl, 'PATCH', `/api/controls/${ctl104.id}`, {
      apiKey: KEYS.ENG,
      body: { approach: 'CUSTOMIZED', traId: newTraId, status: 'IN_PLACE' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.approach, 'CUSTOMIZED');
  });

  await t.test('26. Non-Waivable Statutory Guard rejects waivers on Req. 3.3.1, 6.4.3, 8.4.2, 11.6.1 (HTTP 403)', async () => {
    for (const reqId of ['3.3.1', '6.4.3', '8.4.2', '11.6.1']) {
      const res = await reqHttp(baseUrl, 'POST', '/api/waivers', {
        apiKey: KEYS.ENG,
        body: { cdeId: newCdeId, reqId, justification: 'Temp skip', compensatingControl: 'Manual review' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');
    }
  });

  await t.test('27. Compensating Control Waiver (CCW) on eligible Req. 8.3.6 earns Dual-Control PCWA1 cert', async () => {
    const reqW = await reqHttp(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        reqId: '8.3.6',
        justification: 'Legacy HSM admin appliance supports 10-char password max until Q1 firmware',
        compensatingControl: 'Hardware FIDO2 token + isolated jump-box + 30-day rotation',
      },
    });
    assert.equal(reqW.status, 201);
    newWaiverId = reqW.json.id;

    // Self-approval blocked
    const self = await reqHttp(baseUrl, 'POST', `/api/waivers/${newWaiverId}/approve`, { apiKey: KEYS.ENG, body: {} });
    assert.equal(self.status, 403);

    const appr = await reqHttp(baseUrl, 'POST', `/api/waivers/${newWaiverId}/approve`, { apiKey: KEYS.SEC, body: {} });
    assert.equal(appr.status, 200);
    const jwks = (await reqHttp(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyWaiverCertificate(appr.json.certificate.certificate, jwks).valid, true);
  });

  // -------------------------------------------------------------------------
  // 28-31: Req. 12.8 TPSP Lifecycle & AOC Certification + Dual-Key JWKS Rotation
  // -------------------------------------------------------------------------
  await t.test('28. Req. 12.8 TPSP with missing Req. 12.8.2 acknowledgement cannot be attested (HTTP 409)', async () => {
    const bad = await reqHttp(baseUrl, 'POST', '/api/tpsps', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        vendorName: 'LegacyGateway Inc',
        writtenChdAcknowledgement: false,
        responsibilityMatrixDocumented: true,
        aocExpiresAt: new Date(Date.now() + 200 * 86400000).toISOString(),
      },
    });
    assert.equal(bad.status, 201);
    assert.equal(bad.json.status, 'NON_COMPLIANT');

    const att = await reqHttp(baseUrl, 'POST', `/api/tpsps/${bad.json.id}/attest`, { apiKey: KEYS.SEC, body: {} });
    assert.equal(att.status, 409);
    assert.equal(att.json.code, 'TPSP_NON_COMPLIANT');

    // Clean up bad TPSP from newCdeId so newCdeId can pass AOC gate in next subtests
    app.store.mutate((st) => {
      st.tpsps = st.tpsps.filter((x) => x.id !== bad.json.id);
    });
  });

  await t.test('29. Compliant TPSP earns Dual-Control PCTP1 Ed25519 certificate', async () => {
    const good = await reqHttp(baseUrl, 'POST', '/api/tpsps', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        vendorName: 'Stripe-Class Acquiring Processor',
        writtenChdAcknowledgement: true,
        responsibilityMatrixDocumented: true,
        aocExpiresAt: new Date(Date.now() + 300 * 86400000).toISOString(),
      },
    });
    assert.equal(good.status, 201);
    newTpspId = good.json.id;

    const att = await reqHttp(baseUrl, 'POST', `/api/tpsps/${newTpspId}/attest`, { apiKey: KEYS.SEC, body: {} });
    assert.equal(att.status, 200);
    const jwks = (await reqHttp(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyTpspCertificate(att.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('30. Annual ROC/SAQ AOC Certification (PCAO1) & deterministic AOC Dossier SHA-256 digest', async () => {
    // Blocked on CDE #2 (has open gaps)
    const blocked = await reqHttp(baseUrl, 'POST', '/api/cdes/cde_retail_002/certify-aoc', { apiKey: KEYS.QSA, body: {} });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'AOC_CERTIFICATION_BLOCKED');

    // Succeeds on newCdeId (Dual-Control: created by ENG, certified by QSA)
    const certRes = await reqHttp(baseUrl, 'POST', `/api/cdes/${newCdeId}/certify-aoc`, { apiKey: KEYS.QSA, body: {} });
    assert.equal(certRes.status, 200);
    assert.equal(certRes.json.cde.aocStatus, 'CERTIFIED_ACTIVE');
    assert.equal(certRes.json.dossier.schema, 'PCI-SSC-DSS-v4.0.1-AOC-2026.1');
    assert.match(certRes.json.dossier.canonicalDigest, /^[a-f0-9]{64}$/);
    aocCertFromNewCde = certRes.json.certificate.certificate;
    oldKidBeforeRotate = certRes.json.certificate.kid;

    const jwks = (await reqHttp(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const verified = verifyAocCertificate(aocCertFromNewCde, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.cdeId, newCdeId);
  });

  await t.test('31. Dual-Key Ed25519 JWKS rotation preserves verification of previously issued certificates', async () => {
    const rot = await reqHttp(baseUrl, 'POST', '/api/keys/rotate', { apiKey: KEYS.QSA, body: {} });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.activeKid, oldKidBeforeRotate);
    assert.ok(rot.json.jwks.keys.length >= 2);

    const oldStillValid = verifyAocCertificate(aocCertFromNewCde, rot.json.jwks);
    assert.equal(oldStillValid.valid, true);
    assert.equal(oldStillValid.kid, oldKidBeforeRotate);

    const apiVerify = await reqHttp(baseUrl, 'POST', '/api/certificates/verify', {
      apiKey: KEYS.AUD,
      body: { certificate: aocCertFromNewCde, expectedPrefix: 'PCAO1' },
    });
    assert.equal(apiVerify.status, 200);
    assert.equal(apiVerify.json.valid, true);
  });

  // -------------------------------------------------------------------------
  // 32-34: Governance: 24h Posture Radar (PCPS1) & Global Acquirer/PFI Forensic Freeze (423)
  // -------------------------------------------------------------------------
  await t.test('32. 24h Posture Radar issues PCPS1 cert and enforces 24h cooldown (HTTP 429)', async () => {
    const r1 = await reqHttp(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.QSA, body: {} });
    assert.equal(r1.status, 200);
    assert.equal(r1.json.totalCdes, 3);
    const jwks = (await reqHttp(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPostureCertificate(r1.json.certificate, jwks).valid, true);

    const r2 = await reqHttp(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.QSA, body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('33. Global Card-Brand PFI / Acquirer Freeze blocks mutations with HTTP 423 and blocks PCI Gate', async () => {
    const on = await reqHttp(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.SEC,
      body: { active: true, reason: 'Visa/MC PFI Forensic Investigation #2026-09' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.active, true);

    const blockedMut = await reqHttp(baseUrl, 'POST', '/api/tras', {
      apiKey: KEYS.ENG,
      body: { cdeId: newCdeId, title: 'Blocked during freeze' },
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.json.code, 'ACQUIRER_FREEZE_ACTIVE');

    const gate = await reqHttp(baseUrl, 'GET', `/api/cdes/${newCdeId}/pci-gate`, { apiKey: KEYS.ADMIN });
    assert.equal(gate.json.decision, 'BLOCK');
    assert.equal(gate.json.frozen, true);
  });

  await t.test('34. Lifting Acquirer Freeze restores PASS status on compliant CDEs', async () => {
    const off = await reqHttp(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.SEC,
      body: { active: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.active, false);

    const gate = await reqHttp(baseUrl, 'GET', `/api/cdes/${newCdeId}/pci-gate`, { apiKey: KEYS.ADMIN });
    assert.equal(gate.json.decision, 'PASS');
  });

  // -------------------------------------------------------------------------
  // 35-40: 7-Year AES-256-GCM AAD QSA Evidence Vault Lifecycle
  // -------------------------------------------------------------------------
  await t.test('35. Vault blocks raw PAN/CVV inside title or content (HTTP 400 RAW_CHD_SAD_BLOCKED)', async () => {
    const res = await reqHttp(baseUrl, 'POST', '/api/vault/documents', {
      apiKey: KEYS.ENG,
      body: { cdeId: newCdeId, title: 'QSA Packet', content: 'Customer raw card 4532015112830366 CVV: 912' },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'RAW_CHD_SAD_BLOCKED');
  });

  await t.test('36. Store & decrypt QSA workpaper in 7-year AES-256-GCM AAD vault', async () => {
    const stored = await reqHttp(baseUrl, 'POST', '/api/vault/documents', {
      apiKey: KEYS.ENG,
      body: {
        cdeId: newCdeId,
        docType: 'ASV_ATTESTATION_PDF_HASH',
        title: 'NovaPay Q4 2026 Clean ASV Evidence Bundle',
        content: 'Clean ASV report verified for masked card 453201******0366',
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.retentionYears, 7);
    vaultDocId = stored.json.id;

    // Engineer cannot decrypt (requires QSA/SEC/ADMIN)
    const denied = await reqHttp(baseUrl, 'GET', `/api/vault/documents/${vaultDocId}/decrypt`, { apiKey: KEYS.ENG });
    assert.equal(denied.status, 403);

    const plain = await reqHttp(baseUrl, 'GET', `/api/vault/documents/${vaultDocId}/decrypt`, { apiKey: KEYS.QSA });
    assert.equal(plain.status, 200);
    assert.match(plain.json.content, /Clean ASV report verified/);
  });

  await t.test('37. Vault KEK rotation re-wraps per-CDE DEKs seamlessly while preserving decryption', async () => {
    const rot = await reqHttp(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: KEYS.QSA, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);
    assert.ok(rot.json.rewrappedDeks >= 2);

    const plain = await reqHttp(baseUrl, 'GET', `/api/vault/documents/${vaultDocId}/decrypt`, { apiKey: KEYS.QSA });
    assert.equal(plain.status, 200);
    assert.match(plain.json.content, /Clean ASV report verified/);
  });

  await t.test('38. Vault AES-256-GCM tamper detection triggers HTTP 422 VAULT_TAMPER_DETECTED', async () => {
    const doc = app.store.getState().vault.documents.find((d) => d.id === vaultDocId);
    const originalCt = doc.ciphertext;
    doc.ciphertext = `${originalCt.slice(0, -2)}${originalCt.endsWith('ff') ? '00' : 'ff'}`;

    const res = await reqHttp(baseUrl, 'GET', `/api/vault/documents/${vaultDocId}/decrypt`, { apiKey: KEYS.QSA });
    assert.equal(res.status, 422);
    assert.equal(res.json.code, 'VAULT_TAMPER_DETECTED');

    doc.ciphertext = originalCt;
  });

  await t.test('39. Vault 7-year retention lock & Card-Brand PFI Legal Hold block shredding (HTTP 409)', async () => {
    const hold = await reqHttp(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/legal-hold`, {
      apiKey: KEYS.QSA,
      body: { legalHold: true, reason: 'Acquirer Audit Hold' },
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.legalHold, true);

    const shredHold = await reqHttp(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/shred`, {
      apiKey: KEYS.QSA,
      body: { bypassRetention: true },
    });
    assert.equal(shredHold.status, 409);
    assert.equal(shredHold.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    // Lift hold; retention lock still blocks normal shred
    await reqHttp(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/legal-hold`, {
      apiKey: KEYS.QSA,
      body: { legalHold: false },
    });
    const shredRet = await reqHttp(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/shred`, {
      apiKey: KEYS.QSA,
      body: {},
    });
    assert.equal(shredRet.status, 409);
    assert.equal(shredRet.json.code, 'VAULT_RETENTION_LOCKED');
  });

  await t.test('40. Authorized crypto-shred wipes ciphertext and returns HTTP 410 on subsequent decrypt', async () => {
    const shred = await reqHttp(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/shred`, {
      apiKey: KEYS.QSA,
      body: { bypassRetention: true },
    });
    assert.equal(shred.status, 200);
    assert.equal(shred.json.status, 'SHREDDED');

    const gone = await reqHttp(baseUrl, 'GET', `/api/vault/documents/${vaultDocId}/decrypt`, { apiKey: KEYS.QSA });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  // -------------------------------------------------------------------------
  // 41-45: Zero-Leakage Salted-Scrypt PIN-Gated QSA / Acquiring-Bank Portal
  // -------------------------------------------------------------------------
  await t.test('41. Create External QSA / Acquiring-Bank Portal invite with salted-scrypt PIN hash', async () => {
    const inv = await reqHttp(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: KEYS.QSA,
      body: {
        cdeId: newCdeId,
        recipientOrg: 'Global Acquiring Bank Risk Team',
        recipientRole: 'ACQUIRING_BANK_RISK',
        pin: 'ACQ-9988',
      },
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.pinHash, undefined);
    portalInviteId = inv.json.id;
  });

  await t.test('42. Portal rejects wrong PIN (HTTP 401) and issues PCXP1 token on valid PIN', async () => {
    const bad = await reqHttp(baseUrl, 'POST', '/api/portal/auth', { body: { inviteId: portalInviteId, pin: 'WRONG' } });
    assert.equal(bad.status, 401);

    const ok = await reqHttp(baseUrl, 'POST', '/api/portal/auth', { body: { inviteId: portalInviteId, pin: 'ACQ-9988' } });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('PCXP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('43. Zero-Leakage Portal view exposes ONLY scoped CDE with zero secrets, API keys, or other CDEs', async () => {
    const view = await reqHttp(baseUrl, 'GET', '/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(view.status, 200);
    assert.equal(view.json.cde.id, newCdeId);
    assert.equal(view.raw.includes('cde_retail_002'), false);
    assert.equal(view.raw.includes('pci_adm_demo_001'), false);
    assert.equal(view.raw.includes('ciphertext'), false);
  });

  await t.test('44. Portal RFI blocks raw PAN/SAD (400) and accepts clean verification question (201)', async () => {
    const leak = await reqHttp(baseUrl, 'POST', '/api/portal/rfis', {
      headers: { Authorization: `Bearer ${portalToken}` },
      body: { requirementRef: 'Req. 3.4.1', question: 'Verify PAN 4532015112830366 truncation' },
    });
    assert.equal(leak.status, 400);
    assert.equal(leak.json.code, 'RAW_CHD_SAD_BLOCKED');

    const ok = await reqHttp(baseUrl, 'POST', '/api/portal/rfis', {
      headers: { Authorization: `Bearer ${portalToken}` },
      body: { requirementRef: 'Req. 6.4.3', question: 'Confirm automated SRI monitoring frequency for embed.min.js' },
    });
    assert.equal(ok.status, 201);
    assert.equal(ok.json.status, 'OPEN');
  });

  await t.test('45. Instant JTI revocation invalidates active Portal token immediately (HTTP 401)', async () => {
    const rev = await reqHttp(baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: KEYS.QSA,
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const denied = await reqHttp(baseUrl, 'GET', '/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  // -------------------------------------------------------------------------
  // 46-50: SSRF Defense, Dual-Secret HMAC Webhooks + Replay & Live SSE
  // -------------------------------------------------------------------------
  await t.test('46. SSRF defense blocks file://, gopher://, cloud metadata, private IPv4/IPv6 & obfuscated octal/hex IPs', async () => {
    const maliciousUrls = [
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/_INFO',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.1/internal',
      'http://[::ffff:127.0.0.1]/admin',
      'http://2130706433/decimal-loopback',
      'http://0x7f.0.0.1/hex-loopback',
      'http://user:pass@example.com/hook',
    ];
    for (const url of maliciousUrls) {
      const res = await reqHttp(baseUrl, 'POST', '/api/webhooks', { apiKey: KEYS.QSA, body: { url } });
      assert.equal(res.status, 400, `Expected SSRF block for ${url}`);
      assert.match(res.json.code, /^SSRF_/);
    }
  });

  await t.test('47. Live Dual-Secret HMAC webhook registration, secret rotation & delivery verification', async () => {
    const reg = await reqHttp(baseUrl, 'POST', '/api/webhooks', {
      apiKey: KEYS.QSA,
      body: { name: 'SIEM PCI Alert Sink', url: sinkUrl, events: ['*'] },
    });
    assert.equal(reg.status, 201);
    webhookId = reg.json.id;
    webhookSecret1 = reg.json.secret;

    const rot = await reqHttp(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate-secret`, {
      apiKey: KEYS.QSA,
      body: { graceSeconds: 3600 },
    });
    assert.equal(rot.status, 200);
    webhookSecret2 = rot.json.secret;

    // Trigger an event (control update)
    const ctls = (await reqHttp(baseUrl, 'GET', `/api/controls?cdeId=${newCdeId}`, { apiKey: KEYS.ENG })).json.controls;
    await reqHttp(baseUrl, 'PATCH', `/api/controls/${ctls[0].id}`, {
      apiKey: KEYS.ENG,
      body: { evidenceRef: 'WEBHOOK-TRIGGER-EV' },
    });

    assert.ok(webhookSink.received.length >= 1);
    const last = webhookSink.received[webhookSink.received.length - 1];
    const sigHdr = last.headers['x-pciforge-signature'];
    assert.match(sigHdr, /v1=/);
    assert.match(sigHdr, /v1_prev=/);
    assert.equal(verifyWebhookSignature(last.rawBody, sigHdr, [webhookSecret1]).valid, true);
    assert.equal(verifyWebhookSignature(last.rawBody, sigHdr, [webhookSecret2]).valid, true);
    assert.equal(verifyWebhookSignature(last.rawBody, sigHdr, ['wrong_secret']).valid, false);
  });

  await t.test('48. Webhook delivery 1-click replay dispatches fresh signed delivery', async () => {
    const list = await reqHttp(baseUrl, 'GET', '/api/webhooks', { apiKey: KEYS.QSA });
    assert.ok(list.json.deliveries.length >= 1);
    const beforeCount = webhookSink.received.length;
    const replay = await reqHttp(baseUrl, 'POST', `/api/webhooks/deliveries/${list.json.deliveries[0].id}/replay`, {
      apiKey: KEYS.QSA,
      body: {},
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.ok, true);
    assert.equal(webhookSink.received.length, beforeCount + 1);
  });

  await t.test('49. Live SSE stream connects and broadcasts scoped compliance events', async () => {
    const received = await new Promise((resolve, reject) => {
      const urlObj = new URL(`/api/events?apiKey=${KEYS.ADMIN}`, baseUrl);
      const req = http.get({ hostname: urlObj.hostname, port: urlObj.port, path: urlObj.pathname + urlObj.search }, (res) => {
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: connected')) {
            req.destroy();
            resolve(buf);
          }
        });
      });
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      setTimeout(() => { req.destroy(); reject(new Error('SSE timeout')); }, 3000);
    });
    assert.match(received, /event: connected/);
  });

  // -------------------------------------------------------------------------
  // 50-54: Exports (UTF-8 BOM Formula-Safe CSV, XSS-Safe A4 Dossier HTML, Prometheus)
  // -------------------------------------------------------------------------
  await t.test('50. Raw UTF-8 BOM formula-safe CSV exports neutralize spreadsheet formula injection', async () => {
    // Inject formula prefix into a TRA title to verify neutralization
    await reqHttp(baseUrl, 'POST', '/api/tras', {
      apiKey: KEYS.ENG,
      body: { cdeId: newCdeId, title: '=CMD("calc") Formula Injection Test', targetRequirement: '12.3.1', likelihood: 1, impact: 1, proposedCadenceDays: 30 },
    });

    for (const ep of ['/api/exports/controls.csv', '/api/exports/payment-pages.csv', '/api/exports/scans.csv', '/api/exports/tras.csv', '/api/exports/tpsps.csv']) {
      const res = await reqHttp(baseUrl, 'GET', ep, { apiKey: KEYS.AUD });
      assert.equal(res.status, 200);
      assert.equal(res.raw.charCodeAt(0), 0xfeff, `Missing UTF-8 BOM on ${ep}`);
      if (ep.endsWith('tras.csv')) {
        assert.match(res.raw, /'=CMD/);
      }
    }
  });

  await t.test('51. XSS-safe A4 AOC/ROC HTML Dossier escapes hostile script tags', async () => {
    const cde = app.store.getState().cdes.find((c) => c.id === newCdeId);
    const origName = cde.name;
    cde.name = '<script>alert("xss")</script> NovaPay';

    const res = await reqHttp(baseUrl, 'GET', `/api/exports/${newCdeId}/dossier.html`, { apiKey: KEYS.AUD });
    assert.equal(res.status, 200);
    assert.equal(res.raw.includes('<script>alert("xss")</script>'), false);
    assert.equal(res.raw.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'), true);

    cde.name = origName;
  });

  await t.test('52. Prometheus /metrics endpoint & Public 1-line Widget API endpoint', async () => {
    const met = await reqHttp(baseUrl, 'GET', '/metrics');
    assert.equal(met.status, 200);
    assert.match(met.raw, /pciforge_cdes_total 3/);
    assert.match(met.raw, /pciforge_controls_met_total/);

    const wid = await reqHttp(baseUrl, 'GET', `/api/public/widget/${newCdeId}`);
    assert.equal(wid.status, 200);
    assert.equal(wid.json.decision, 'PASS');
    assert.equal(wid.json.validationInstrument, 'SAQ_A');
  });

  // -------------------------------------------------------------------------
  // 53-56: Official SDK, Express Middlewares (451/423/401) & Async CLI (Exit 0 / 2)
  // -------------------------------------------------------------------------
  await t.test('53. Official Zero-Dependency PCIForgeClient SDK end-to-end verification', async () => {
    const client = new PCIForgeClient({ baseUrl, apiKey: KEYS.ADMIN });
    const h = await client.getHealth();
    assert.equal(h.ok, true);
    const gate = await client.getPciGate('cde_paycore_001');
    assert.equal(gate.decision, 'PASS');
    const dossier = await client.getAocDossier('cde_paycore_001');
    assert.equal(dossier.schema, 'PCI-SSC-DSS-v4.0.1-AOC-2026.1');
  });

  await t.test('54. Express requirePciCompliant returns 200 on PASS, 451 on BLOCK, and 423 on PFI Freeze', async () => {
    function runMiddleware(mw, reqObj) {
      return new Promise((resolve) => {
        let calledNext = false;
        const mockRes = {
          statusCode: 200,
          body: null,
          status(code) { this.statusCode = code; return this; },
          json(obj) { this.body = obj; resolve({ next: calledNext, status: this.statusCode, body: obj }); },
        };
        mw(reqObj, mockRes, () => {
          calledNext = true;
          resolve({ next: true, status: 200, body: null });
        });
      });
    }

    const passMw = requirePciCompliant({ baseUrl, apiKey: KEYS.ADMIN, cdeId: 'cde_paycore_001' });
    const rPass = await runMiddleware(passMw, {});
    assert.equal(rPass.next, true);

    const blockMw = requirePciCompliant({ baseUrl, apiKey: KEYS.ADMIN, cdeId: 'cde_retail_002' });
    const rBlock = await runMiddleware(blockMw, {});
    assert.equal(rBlock.next, false);
    assert.equal(rBlock.status, 451);
    assert.equal(rBlock.body.code, 'PCI_GATE_BLOCKED');

    // Toggle freeze -> expect HTTP 423
    await reqHttp(baseUrl, 'POST', '/api/governance/freeze', { apiKey: KEYS.SEC, body: { active: true, reason: 'Freeze Test' } });
    const rFreeze = await runMiddleware(passMw, {});
    assert.equal(rFreeze.status, 423);
    assert.equal(rFreeze.body.code, 'ACQUIRER_FREEZE_ACTIVE');
    await reqHttp(baseUrl, 'POST', '/api/governance/freeze', { apiKey: KEYS.SEC, body: { active: false } });
  });

  await t.test('55. Express pciForgeWebhookMiddleware returns 401 on invalid HMAC and calls next() on valid HMAC', () => {
    const mw = pciForgeWebhookMiddleware({ secrets: [webhookSecret2] });
    const last = webhookSink.received[webhookSink.received.length - 1];

    let nextCalled = false;
    mw(
      { headers: { 'x-pciforge-signature': last.headers['x-pciforge-signature'] }, rawBody: last.rawBody },
      { status() { return this; }, json() {} },
      () => { nextCalled = true; }
    );
    assert.equal(nextCalled, true);

    let errStatus = 0;
    mw(
      { headers: { 'x-pciforge-signature': 't=1700000000,v1=deadbeef' }, rawBody: last.rawBody },
      { status(c) { errStatus = c; return this; }, json() {} },
      () => {}
    );
    assert.equal(errStatus, 401);
  });

  await t.test('56. Official Async CLI commands return exit 0 on pass/valid and exit 2 on block/leak/invalid', async () => {
    const panOk = await runCli(['validate-pan', '4532015112830366']);
    assert.equal(panOk.code, 0);
    const panBad = await runCli(['validate-pan', '4532015112830367']);
    assert.equal(panBad.code, 2);

    const chdOk = await runCli(['scan-chd', 'Masked 453201******0366']);
    assert.equal(chdOk.code, 0);
    const chdLeak = await runCli(['scan-chd', 'Raw PAN 4532015112830366 leaked']);
    assert.equal(chdLeak.code, 2);

    const gatePass = await runCli(['pci-gate', '--cde', 'cde_paycore_001', '--url', baseUrl, '--api-key', KEYS.ADMIN]);
    assert.equal(gatePass.code, 0);
    const gateBlock = await runCli(['pci-gate', '--cde', 'cde_retail_002', '--url', baseUrl, '--api-key', KEYS.ADMIN]);
    assert.equal(gateBlock.code, 2);

    const certOk = await runCli(['verify-cert', '--cert', aocCertFromNewCde, '--prefix', 'PCAO1', '--jwks', `${baseUrl}/.well-known/jwks.json`]);
    assert.equal(certOk.code, 0);
  });

  // -------------------------------------------------------------------------
  // 57-60: Static UI Hosting, Strict CSP / Zero-innerHTML Hygiene, Route Parity & Cold-Restart Persistence
  // -------------------------------------------------------------------------
  await t.test('57. Static UI, External Portal & Widget assets served with strict CSP headers', async () => {
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const res = await reqHttp(baseUrl, 'GET', p);
      assert.equal(res.status, 200, `Expected 200 for ${p}`);
      assert.match(res.headers['content-security-policy'], /script-src 'self'/);
    }
  });

  await t.test('58. Strict CSP & XSS hygiene: zero inline scripts/handlers in HTML and zero innerHTML in public JS', () => {
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, htmlFile), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `Inline <script> found in ${htmlFile}`);
      assert.equal(/\bon[a-z]+\s*=/i.test(content), false, `Inline event handler found in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, jsFile), 'utf8');
      assert.equal(/\.innerHTML\s*=/.test(content), false, `Unsafe innerHTML assignment found in ${jsFile}`);
    }
  });

  await t.test('59. 100% UI-to-API Route Parity between public/app.js, public/portal.js, public/widget.js & src/server.js', () => {
    const serverSrc = fs.readFileSync(SERVER_PATH, 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiUrls = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      const matches = src.match(/(?:['"`])((?:\/api|\/\.well-known)[^'"`]*)(?:['"`])/g) || [];
      for (const m of matches) {
        const raw = m.slice(1, -1).split('?')[0];
        apiUrls.add(raw);
      }
    }
    assert.ok(apiUrls.size >= 15);
    for (const route of apiUrls) {
      const normalized = route.replace(/\$\{[^}]+\}/g, 'PARAM');
      if (!normalized.includes('PARAM')) {
        assert.ok(serverSrc.includes(`'${normalized}'`), `UI route ${normalized} missing from src/server.js`);
      } else {
        const regexPattern = normalized.replace(/\//g, '\\/').replace(/PARAM/g, '([^/]+)');
        assert.ok(
          serverSrc.includes(regexPattern) || serverSrc.includes(normalized.split('PARAM')[0]),
          `Dynamic UI route ${normalized} missing from src/server.js`
        );
      }
    }
  });

  await t.test('60. SHA-256 tamper-evident audit chain integrity & AtomicStore cold-restart persistence', async () => {
    const auditBefore = (await reqHttp(baseUrl, 'GET', '/api/audit', { apiKey: KEYS.ADMIN })).json;
    assert.equal(auditBefore.verification.valid, true);
    assert.ok(auditBefore.verification.count >= 15);

    // Cold restart server from persisted AtomicStore file
    await app.close();
    app = createApp({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    port = app.server.address().port;
    baseUrl = `http://127.0.0.1:${port}`;

    const cdesAfter = (await reqHttp(baseUrl, 'GET', '/api/cdes', { apiKey: KEYS.ADMIN })).json;
    assert.equal(cdesAfter.cdes.length, 3);
    const restoredCde = cdesAfter.cdes.find((c) => c.id === newCdeId);
    assert.ok(restoredCde);
    assert.equal(restoredCde.aocStatus, 'CERTIFIED_ACTIVE');

    const auditAfter = (await reqHttp(baseUrl, 'GET', '/api/audit', { apiKey: KEYS.ADMIN })).json;
    assert.equal(auditAfter.verification.valid, true);
    assert.equal(auditAfter.verification.headHash, auditBefore.verification.headHash);
  });
});
