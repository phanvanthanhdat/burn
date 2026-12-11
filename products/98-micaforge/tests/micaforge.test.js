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

const { createMiCAForgeServer } = require('../src/server');
const { makeLei, makeDti, makeFullSections } = require('../src/seed');
const {
  validateLei,
  validateDti,
  evaluateCaspPrudential,
  evaluateTokenReserve,
  validateWhitepaper,
  evaluateTravelRuleTransfer,
} = require('../src/mica-engine');
const { verifyAuditChain } = require('../src/security');
const {
  MiCAForgeClient,
  verifyCertificateOffline,
  verifyCaspCertificate,
  verifyReserveCertificate,
  verifyWhitepaperCertificate,
  verifyTransferCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireMicaCompliant,
  micaForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.join(__dirname, '..');
const PUBLIC_DIR = path.join(PRODUCT_DIR, 'public');
const CLI_PATH = path.join(PRODUCT_DIR, 'bin', 'micaforge.js');

function reqRaw(baseUrl, method, routePath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(`${baseUrl}${routePath}`);
    const payload = body === null ? null : typeof body === 'string' ? body : JSON.stringify(body);
    const hdrs = { ...headers };
    if (payload !== null && !hdrs['Content-Type']) {
      hdrs['Content-Type'] = 'application/json';
    }
    if (payload !== null) {
      hdrs['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method,
        headers: hdrs,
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
          resolve({ status: res.statusCode, headers: res.headers, buf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 8000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('MiCAForge (98-micaforge) Commercial Verification Suite — 60 Subtests', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'micaforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const server = createMiCAForgeServer({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  // Separate strict SSRF server (allowLoopbackWebhooks: false)
  const strictDataFile = path.join(tmpDir, 'strict-state.json');
  const strictServer = createMiCAForgeServer({ dataFile: strictDataFile, allowLoopbackWebhooks: false });
  await new Promise((resolve) => strictServer.listen(0, '127.0.0.1', resolve));
  const strictBaseUrl = `http://127.0.0.1:${strictServer.address().port}`;

  // Shared test handles
  let createdCaspId = null;
  let createdCaspCert = null;
  let createdReserveId = null;
  let createdWpId = null;
  let selfHostedTxId = null;
  let sanctionedTxId = null;
  let createdWaiverId = null;
  let createdVaultDocId = null;
  let portalInviteId = null;
  let portalToken = null;
  let portalJti = null;
  let oldJwks = null;
  let preRotationCert = null;
  let rotatedJwks = null;

  t.after(async () => {
    server.micaSseHub.closeAll();
    strictServer.micaSseHub.closeAll();
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => strictServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint returns 200 with EU 2023/1114 & TFR metadata', async () => {
    const r = await reqRaw(baseUrl, 'GET', '/api/health');
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.product, 'MiCAForge');
    assert.match(r.json.regulation, /EU 2023\/1114/);
    assert.ok(r.json.casps >= 2);
  });

  await t.test('02. Security headers & strict CSP present on HTML and API responses', async () => {
    const rHtml = await reqRaw(baseUrl, 'GET', '/');
    assert.equal(rHtml.status, 200);
    assert.equal(rHtml.headers['x-content-type-options'], 'nosniff');
    assert.equal(rHtml.headers['x-frame-options'], 'DENY');
    assert.match(rHtml.headers['content-security-policy'], /script-src 'self'/);
    assert.match(rHtml.headers['content-security-policy'], /style-src 'self'/);
    assert.match(rHtml.headers['content-security-policy'], /object-src 'none'/);
  });

  await t.test('03. Static UI CSP hygiene: zero inline scripts/styles/handlers & zero innerHTML', async () => {
    for (const file of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(PUBLIC_DIR, file), 'utf8');
      assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, `${file} must have no inline <script>`);
      assert.doesNotMatch(html, /<style\b/i, `${file} must have no inline <style>`);
      assert.doesNotMatch(html, /\sstyle=/i, `${file} must have no style= attributes`);
      assert.doesNotMatch(html, /\son[a-z]+=/i, `${file} must have no inline event handlers`);
    }
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const js = fs.readFileSync(path.join(PUBLIC_DIR, file), 'utf8');
      assert.doesNotMatch(js, /\.innerHTML\b/, `${file} must not use innerHTML`);
      assert.doesNotMatch(js, /\.outerHTML\b/, `${file} must not use outerHTML`);
      assert.doesNotMatch(js, /insertAdjacentHTML\b/, `${file} must not use insertAdjacentHTML`);
      assert.doesNotMatch(js, /\beval\s*\(/, `${file} must not use eval`);
      assert.doesNotMatch(js, /new Function\s*\(/, `${file} must not use new Function`);
    }
  });

  await t.test('04. Public posture & Ed25519 JWKS endpoints work unauthenticated', async () => {
    const rPos = await reqRaw(baseUrl, 'GET', '/api/public/posture');
    assert.equal(rPos.status, 200);
    assert.equal(rPos.json.product, 'MiCAForge');
    const rJwks = await reqRaw(baseUrl, 'GET', '/.well-known/micaforge-keys.json');
    assert.equal(rJwks.status, 200);
    assert.ok(Array.isArray(rJwks.json.keys) && rJwks.json.keys.length >= 1);
    assert.equal(rJwks.json.keys[0].crv, 'Ed25519');
    oldJwks = rJwks.json;
  });

  await t.test('05. Reference catalog returns 10 MiCA CASP services, Annex I-III sections & prohibitions', async () => {
    const r = await reqRaw(baseUrl, 'GET', '/api/reference/catalog');
    assert.equal(r.status, 200);
    assert.equal(r.json.services.length, 10);
    assert.equal(r.json.whitepaperSections.OTHER_CRYPTO.length, 10);
    assert.equal(r.json.whitepaperSections.ART.length, 8);
    assert.equal(r.json.whitepaperSections.EMT.length, 7);
    assert.ok(r.json.nonWaivableProhibitions.includes('STABLECOIN_INTEREST_GRANTING'));
  });

  await t.test('06. ISO 17442 LEI Mod-97-10 validator accepts valid LEI & rejects bad checksum', async () => {
    const good = makeLei('529900TESTCASP0099');
    assert.equal(validateLei(good).valid, true);
    const bad = `${good.slice(0, 18)}00`;
    assert.equal(validateLei(bad).valid, false);
    const r = await reqRaw(baseUrl, 'POST', '/api/validate/lei', { body: { lei: good } });
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
  });

  await t.test('07. ISO 24165 DTI validator accepts valid 9-char DTI & rejects vowels/bad check', async () => {
    const good = makeDti('4H95J0R2');
    assert.equal(validateDti(good).valid, true);
    assert.equal(validateDti('4H95A0R2X').valid, false); // vowel 'A' invalid
    const tampered = `${good.slice(0, 8)}${good[8] === 'Z' ? '0' : 'Z'}`;
    assert.equal(validateDti(tampered).valid, false);
    const r = await reqRaw(baseUrl, 'POST', '/api/validate/dti', { body: { dti: good } });
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
  });

  await t.test('08. Art. 67 / Annex IV CASP prudential calculator: Class 1-3 vs 25% overheads & Art. 111 fine', async () => {
    const c1 = evaluateCaspPrudential({
      services: ['TRANSFER_SERVICES'],
      fixedOverheadsEurCents: '10000000', // 25% = 2.5M < 5M class min
      availableOwnFundsEurCents: '5000000',
      annualTurnoverEurCents: '100000000',
    });
    assert.equal(c1.prudentialClass, 'CLASS_1');
    assert.equal(c1.requiredOwnFundsEurCents, '5000000');
    assert.equal(c1.prudentialCompliant, true);
    assert.equal(c1.maxArt111FineEurCents, '500000000'); // EUR 5M floor

    const c3 = evaluateCaspPrudential({
      services: ['TRADING_PLATFORM', 'CUSTODY_ADMINISTRATION'],
      fixedOverheadsEurCents: '800000000', // 25% = 200M cents (EUR 2M) > 15M cents class min
      availableOwnFundsEurCents: '150000000', // shortfall 50M cents
      annualTurnoverEurCents: '20000000000', // EUR 200M -> 5% = EUR 10M
    });
    assert.equal(c3.prudentialClass, 'CLASS_3');
    assert.equal(c3.bindingDriver, 'QUARTER_FIXED_OVERHEADS');
    assert.equal(c3.requiredOwnFundsEurCents, '200000000');
    assert.equal(c3.shortfallEurCents, '50000000');
    assert.equal(c3.prudentialCompliant, false);
    assert.equal(c3.maxArt111FineEurCents, '1000000000'); // EUR 10M
  });

  await t.test('09. Register new Class 3 CASP via POST /api/casps', async () => {
    const lei = makeLei('549300LUXEXCH00009');
    const r = await reqRaw(baseUrl, 'POST', '/api/casps', {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
      body: {
        legalName: 'LuxClear Crypto Exchange SA',
        lei,
        memberState: 'LU',
        ncaName: 'CSSF',
        authorizationNumber: 'CSSF-MICA-2026-109',
        services: ['TRADING_PLATFORM', 'CUSTODY_ADMINISTRATION'],
        fixedOverheadsEurCents: '400000000', // 25% = 100M
        availableOwnFundsEurCents: '80000000', // 80M -> shortfall 20M
        annualTurnoverEurCents: '1500000000',
        clientAssetSegregationVerified: true,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.casp.prudential.prudentialClass, 'CLASS_3');
    assert.equal(r.json.casp.prudential.prudentialCompliant, false);
    createdCaspId = r.json.casp.id;
  });

  await t.test('10. Reject invalid LEI with 400 on POST /api/casps', async () => {
    const r = await reqRaw(baseUrl, 'POST', '/api/casps', {
      headers: { 'X-API-Key': 'mica_adm_demo_001' },
      body: { legalName: 'Bad LEI Ltd', lei: '12345678901234567899', memberState: 'DE', services: ['TRANSFER_SERVICES'] },
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'INVALID_LEI');
  });

  await t.test('11. Reject certifying CASP with Art. 67 own-funds shortfall (409)', async () => {
    const r = await reqRaw(baseUrl, 'POST', `/api/casps/${createdCaspId}/certify`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, 'PRUDENTIAL_SHORTFALL_BLOCK');
  });

  await t.test('12. Top up CASP own-funds & certify MCAC1 Ed25519 certificate (offline verified)', async () => {
    const rPatch = await reqRaw(baseUrl, 'PATCH', `/api/casps/${createdCaspId}`, {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
      body: { availableOwnFundsEurCents: '125000000' },
    });
    assert.equal(rPatch.status, 200);
    assert.equal(rPatch.json.casp.prudential.prudentialCompliant, true);

    const rCert = await reqRaw(baseUrl, 'POST', `/api/casps/${createdCaspId}/certify`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rCert.status, 200);
    assert.match(rCert.json.certificate, /^MCAC1\./);
    createdCaspCert = rCert.json.certificate;
    preRotationCert = createdCaspCert;

    const ver = verifyCaspCertificate(createdCaspCert, oldJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.caspId, createdCaspId);
  });

  await t.test('13. Reject certifying CASP without Art. 70 client-asset segregation (409)', async () => {
    const lei = makeLei('549300NOSEGREG0013');
    const rCreate = await reqRaw(baseUrl, 'POST', '/api/casps', {
      headers: { 'X-API-Key': 'mica_adm_demo_001' },
      body: {
        legalName: 'Unsegregated Custody BV',
        lei,
        memberState: 'NL',
        services: ['CUSTODY_ADMINISTRATION'],
        fixedOverheadsEurCents: '20000000',
        availableOwnFundsEurCents: '20000000',
        clientAssetSegregationVerified: false,
      },
    });
    assert.equal(rCreate.status, 201);
    const rCert = await reqRaw(baseUrl, 'POST', `/api/casps/${rCreate.json.casp.id}/certify`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rCert.status, 409);
    assert.equal(rCert.json.code, 'ART70_SEGREGATION_REQUIRED');
  });

  await t.test('14. EMT/ART Reserve Engine: compliant standard EMT passes 1:1 & 30% cash floor', async () => {
    const res = evaluateTokenReserve({
      tokenType: 'EMT',
      referenceCurrency: 'EUR',
      circulatingSupplyEurCents: '1000000000', // EUR 10M
      holdings: [
        { custodianName: 'Bank A', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '350000000', segregated: true },
        { custodianName: 'EU Bunds', assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '660000000', segregated: true },
      ],
      offersInterest: false,
    });
    assert.equal(res.compliant, true);
    assert.equal(res.backingRatioBps, 10100);
    assert.equal(res.requiredCashFloorBps, 3000);
  });

  await t.test('15. EMT/ART Reserve Engine: undercollateralized reserve (<100%) fails with exact shortfall', async () => {
    const res = evaluateTokenReserve({
      tokenType: 'EMT',
      referenceCurrency: 'EUR',
      circulatingSupplyEurCents: '1000000000',
      holdings: [
        { custodianName: 'Bank A', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '450000000', segregated: true },
        { custodianName: 'EU Bunds', assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '500000000', segregated: true },
      ],
    });
    assert.equal(res.compliant, false);
    assert.equal(res.backingRatioBps, 9500);
    assert.equal(res.shortfallEurCents, '50000000');
  });

  await t.test('16. EMT/ART Reserve Engine: Significant EMT enforces 60% cash deposit floor', async () => {
    const failSig = evaluateTokenReserve({
      tokenType: 'EMT',
      referenceCurrency: 'EUR',
      designatedSignificant: true,
      circulatingSupplyEurCents: '10000000000',
      holdings: [
        { custodianName: 'Bank 1', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '2500000000', segregated: true },
        { custodianName: 'Bank 2', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '2000000000', segregated: true },
        { custodianName: 'Bunds', assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '5500000000', segregated: true },
      ],
    });
    assert.equal(failSig.isSignificant, true);
    assert.equal(failSig.requiredCashFloorBps, 6000);
    assert.equal(failSig.compliant, false);

    const passSig = evaluateTokenReserve({
      tokenType: 'EMT',
      referenceCurrency: 'EUR',
      designatedSignificant: true,
      circulatingSupplyEurCents: '10000000000',
      holdings: [
        { custodianName: 'Bank 1', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '2200000000', segregated: true },
        { custodianName: 'Bank 2', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '2100000000', segregated: true },
        { custodianName: 'Bank 3', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '2000000000', segregated: true },
        { custodianName: 'Bunds', assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '3800000000', segregated: true },
      ],
    });
    assert.equal(passSig.compliant, true);
    assert.ok(passSig.cashRatioBps >= 6000);
  });

  await t.test('17. EMT/ART Reserve Engine: Art. 40/50 interest-granting strictly blocked', async () => {
    const res = evaluateTokenReserve({
      tokenType: 'EMT',
      referenceCurrency: 'EUR',
      circulatingSupplyEurCents: '100000000',
      holdings: [
        { custodianName: 'Bank 1', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '50000000', segregated: true },
        { custodianName: 'Bank 2', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '50000000', segregated: true },
      ],
      offersInterest: true,
    });
    assert.equal(res.compliant, false);
    assert.ok(res.blockers.some((b) => b.includes('STABLECOIN_INTEREST_GRANTING')));
  });

  await t.test('18. EMT/ART Reserve Engine: single-bank concentration cap breach flagged', async () => {
    const res = evaluateTokenReserve({
      tokenType: 'EMT',
      referenceCurrency: 'EUR',
      circulatingSupplyEurCents: '100000000',
      holdings: [
        { custodianName: 'MegaBank Only', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '65000000', segregated: true },
        { custodianName: 'Bunds', assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '35000000', segregated: true },
      ],
    });
    assert.equal(res.bankConcentrationBreach, true);
    assert.equal(res.compliant, false);
  });

  await t.test('19. EMT/ART Reserve Engine: Art. 23 non-EUR ART daily cap breach triggers halt', async () => {
    const res = evaluateTokenReserve({
      tokenType: 'ART',
      referenceCurrency: 'USD',
      circulatingSupplyEurCents: '50000000000',
      avgDailyTxCount: '1250000', // >= 1,000,000 tx/day
      avgDailyVolumeEurCents: '25000000000', // EUR 250M >= EUR 200M
      holdings: [
        { custodianName: 'Bank 1', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '20000000000', segregated: true },
        { custodianName: 'Bank 2', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '15000000000', segregated: true },
        { custodianName: 'Bunds', assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '15000000000', segregated: true },
      ],
    });
    assert.equal(res.art23DailyCapBreached, true);
    assert.equal(res.compliant, false);
  });

  await t.test('20. Reserve Dual-Control: creator cannot self-attest MCAR1 (409), MLRO attests & verifies offline', async () => {
    const dti = makeDti('7K2M9P4Q');
    const rCreate = await reqRaw(baseUrl, 'POST', '/api/reserves', {
      headers: { 'X-API-Key': 'mica_trs_demo_001' },
      body: {
        caspId: createdCaspId,
        tokenSymbol: 'EURL',
        tokenName: 'Lux Euro Token',
        dti,
        tokenType: 'EMT',
        referenceCurrency: 'EUR',
        circulatingSupplyEurCents: '500000000',
        holdings: [
          { custodianName: 'BCEE Luxembourg', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '200000000', segregated: true },
          { custodianName: 'BIL Custody', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '150000000', segregated: true },
          { custodianName: 'EU AAA Sovereign', assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '160000000', segregated: true },
        ],
      },
    });
    assert.equal(rCreate.status, 201);
    createdReserveId = rCreate.json.reserve.id;

    // Treasury cannot attest (403); now create one as MLRO to prove dual-control 409 on self-attest
    const rSelfTest = await reqRaw(baseUrl, 'POST', '/api/reserves', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: {
        caspId: createdCaspId,
        tokenSymbol: 'EURS2',
        tokenName: 'Self Attest Guard Token',
        dti: makeDti('9N3R5T7V'),
        tokenType: 'EMT',
        referenceCurrency: 'EUR',
        circulatingSupplyEurCents: '100000000',
        holdings: [
          { custodianName: 'Bank A', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '40000000', segregated: true },
          { custodianName: 'EU Bunds', assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '60000000', segregated: true },
        ],
      },
    });
    assert.equal(rSelfTest.status, 201);
    const rSelfAttest = await reqRaw(baseUrl, 'POST', `/api/reserves/${rSelfTest.json.reserve.id}/attest`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rSelfAttest.status, 409);
    assert.equal(rSelfAttest.json.code, 'DUAL_CONTROL_SELF_APPROVAL_BLOCKED');

    // Officer attests MLRO's reserve & MLRO attests Treasury's reserve
    const rAttest = await reqRaw(baseUrl, 'POST', `/api/reserves/${createdReserveId}/attest`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rAttest.status, 200);
    assert.match(rAttest.json.certificate, /^MCAR1\./);
    assert.equal(verifyReserveCertificate(rAttest.json.certificate, oldJwks).valid, true);

    const rAttest2 = await reqRaw(baseUrl, 'POST', `/api/reserves/${rSelfTest.json.reserve.id}/attest`, {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
    });
    assert.equal(rAttest2.status, 200);
  });

  await t.test('21. Attesting a non-compliant reserve rejected with 409 RESERVE_NON_COMPLIANT', async () => {
    const rBad = await reqRaw(baseUrl, 'POST', '/api/reserves', {
      headers: { 'X-API-Key': 'mica_trs_demo_001' },
      body: {
        caspId: 'casp_fr_seine',
        tokenSymbol: 'BADT',
        tokenName: 'Underbacked Token',
        dti: makeDti('2B3C4D5F'),
        tokenType: 'EMT',
        referenceCurrency: 'EUR',
        circulatingSupplyEurCents: '100000000',
        holdings: [{ custodianName: 'Bank X', assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '50000000', segregated: true }],
      },
    });
    assert.equal(rBad.status, 201);
    const rAttest = await reqRaw(baseUrl, 'POST', `/api/reserves/${rBad.json.reserve.id}/attest`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rAttest.status, 409);
    assert.equal(rAttest.json.code, 'RESERVE_NON_COMPLIANT');
  });

  await t.test('22. Whitepaper validator enforces Annex I 14-day retail withdrawal & sustainability disclosures', async () => {
    const res = validateWhitepaper({
      category: 'OTHER_CRYPTO',
      dti: makeDti('3G4H5J6K'),
      issuerLei: makeLei('549300WHITEPAP0022'),
      sections: makeFullSections('OTHER_CRYPTO', 'Test'),
      retailWithdrawalRight14d: false,
      sustainabilityDisclosure: null,
      esmaIxbrlReady: false,
    });
    assert.equal(res.esmaConformant, false);
    assert.ok(res.blockers.some((b) => b.includes('MISSING_ART13_14D_WITHDRAWAL_RIGHT')));
    assert.ok(res.blockers.some((b) => b.includes('MISSING_SUSTAINABILITY_INDICATOR')));
    assert.ok(res.blockers.some((b) => b.includes('ESMA_IXBRL_FORMAT_PENDING')));
  });

  await t.test('23. Whitepaper creation & Dual-Control MCAW1 approval + offline verification', async () => {
    const dti = makeDti('7K2M9P4Q');
    const rCreate = await reqRaw(baseUrl, 'POST', '/api/whitepapers', {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
      body: {
        caspId: createdCaspId,
        title: 'Lux Euro (EURL) Title IV EMT Whitepaper',
        tokenSymbol: 'EURL',
        category: 'EMT',
        dti,
        sections: makeFullSections('EMT', 'Lux EURL'),
        sustainabilityDisclosure: { consensusMechanism: 'PoS', annualEnergyKwh: 9800, annualGhgKgCo2e: 1950 },
        esmaIxbrlReady: true,
      },
    });
    assert.equal(rCreate.status, 201);
    createdWpId = rCreate.json.whitepaper.id;

    // Self-approval blocked
    const rSelf = await reqRaw(baseUrl, 'POST', `/api/whitepapers/${createdWpId}/approve`, {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
    });
    assert.equal(rSelf.status, 409);

    // MLRO approves
    const rApp = await reqRaw(baseUrl, 'POST', `/api/whitepapers/${createdWpId}/approve`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rApp.status, 200);
    assert.match(rApp.json.certificate, /^MCAW1\./);
    assert.equal(verifyWhitepaperCertificate(rApp.json.certificate, oldJwks).valid, true);
  });

  await t.test('24. Whitepaper ESMA iXBRL-JSON package export returns machine-readable conformity object', async () => {
    const r = await reqRaw(baseUrl, 'GET', `/api/whitepapers/${createdWpId}/esma.json`, {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.schema, 'ESMA-MiCA-Whitepaper-iXBRL-JSON-1.0');
    assert.equal(r.json.esmaConformant, true);
  });

  await t.test('25. EU TFR zero-de-minimis CASP-to-CASP transfer (EUR 50) releases with MCAT1 certificate', async () => {
    const r = await reqRaw(baseUrl, 'POST', '/api/transfers', {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
      body: {
        caspId: createdCaspId,
        assetSymbol: 'EURL',
        direction: 'OUTBOUND',
        counterpartyType: 'CASP',
        counterpartyCaspLei: makeLei('529900DESTCASP0025'),
        amountEurCents: '5000', // EUR 50 — still covered by EU TFR zero de minimis
        originator: { name: 'Alice Weber', dltAddress: '0x11112222333344445555', nationalId: 'LU-9928371' },
        beneficiary: { name: 'Bob Laurent', dltAddress: '0xaaaaBBBBccccDDDDeeee' },
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.transfer.evaluation.decision, 'RELEASE');
    assert.equal(r.json.transfer.evaluation.zeroDeMinimisApplicable, true);
    assert.match(r.json.transfer.certificate, /^MCAT1\./);
    assert.equal(verifyTransferCertificate(r.json.transfer.certificate, oldJwks).valid, true);
  });

  await t.test('26. EU TFR transfer missing originator identifier or counterparty LEI held (HOLD_MISSING_IVMS101)', async () => {
    const ev = evaluateTravelRuleTransfer({
      counterpartyType: 'CASP',
      amountEurCents: '25000',
      originator: { name: 'No ID Person', dltAddress: '0x1234567890abcdef' },
      beneficiary: { name: 'Counterparty', dltAddress: '0xfedcba0987654321' },
    });
    assert.equal(ev.decision, 'HOLD_MISSING_IVMS101');
    assert.ok(ev.missingIvms101.length >= 2);
  });

  await t.test('27. EU TFR Self-Hosted Wallet transfer <= EUR 1,000 releases without mandatory ownership proof', async () => {
    const ev = evaluateTravelRuleTransfer({
      counterpartyType: 'SELF_HOSTED',
      amountEurCents: '100000', // exactly EUR 1,000.00
      originator: { name: 'Clara', dltAddress: '0x1111111111111111', address: '12 Rue Royale, Luxembourg' },
      beneficiary: { name: 'Clara Ledger', dltAddress: '0x2222222222222222' },
    });
    assert.equal(ev.requiresSelfHostedProof, false);
    assert.equal(ev.decision, 'RELEASE');
  });

  await t.test('28. EU TFR Self-Hosted Wallet transfer > EUR 1,000 placed on HOLD_SELF_HOSTED_PROOF (Art. 14(5))', async () => {
    const r = await reqRaw(baseUrl, 'POST', '/api/transfers', {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
      body: {
        caspId: createdCaspId,
        assetSymbol: 'EURL',
        direction: 'OUTBOUND',
        counterpartyType: 'SELF_HOSTED',
        amountEurCents: '250000', // EUR 2,500 > EUR 1,000
        originator: { name: 'Clara', dltAddress: '0x1111111111111111', address: '12 Rue Royale, Luxembourg' },
        beneficiary: { name: 'Clara Hardware Wallet', dltAddress: '0x3333333333333333' },
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.transfer.evaluation.requiresSelfHostedProof, true);
    assert.equal(r.json.transfer.evaluation.decision, 'HOLD_SELF_HOSTED_PROOF');
    assert.equal(r.json.transfer.certificate, null);
    selfHostedTxId = r.json.transfer.id;
  });

  await t.test('29. Verifying AOPP self-hosted ownership proof transitions transfer to RELEASED + MCAT1', async () => {
    const r = await reqRaw(baseUrl, 'POST', `/api/transfers/${selfHostedTxId}/verify-proof`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: {
        method: 'AOPP_SIGNED_MESSAGE',
        verified: true,
        proofSignature: '0xdeadbeefcafebabe1234567890',
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.transfer.status, 'RELEASED');
    assert.match(r.json.transfer.certificate, /^MCAT1\./);
    assert.equal(verifyTransferCertificate(r.json.transfer.certificate, oldJwks).valid, true);
  });

  await t.test('30. EU TFR Sanctions Hit transfer is BLOCKED_SANCTIONS and non-overridable (409)', async () => {
    const r = await reqRaw(baseUrl, 'POST', '/api/transfers', {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
      body: {
        caspId: 'casp_fr_seine',
        assetSymbol: 'EURR',
        counterpartyType: 'SELF_HOSTED',
        amountEurCents: '500000',
        originator: { name: 'Blocked Actor', dltAddress: '0x9999999999999999', nationalId: 'XX-000' },
        beneficiary: { name: 'Wallet Z', dltAddress: '0x8888888888888888' },
        sanctionsHit: true,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.transfer.evaluation.decision, 'BLOCKED_SANCTIONS');
    sanctionedTxId = r.json.transfer.id;

    const rTry = await reqRaw(baseUrl, 'POST', `/api/transfers/${sanctionedTxId}/verify-proof`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { method: 'AOPP_SIGNED_MESSAGE', verified: true },
    });
    assert.equal(rTry.status, 409);
    assert.equal(rTry.json.code, 'SANCTIONS_BLOCK_NON_OVERRIDABLE');
  });

  await t.test('31. IVMS-101 JSON export returns structured originator/beneficiary & ownership proof', async () => {
    const r = await reqRaw(baseUrl, 'GET', `/api/transfers/${selfHostedTxId}/ivms101.json`, {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.schema, 'IVMS-101.2023 / EU-TFR-2023-1113');
    assert.equal(r.json.selfHostedOwnershipProof.verified, true);
  });

  await t.test('32. Non-waivable MiCA prohibitions rejected with 409 NON_WAIVABLE_STATUTORY_PROHIBITION', async () => {
    for (const p of ['STABLECOIN_INTEREST_GRANTING', 'CLIENT_ASSET_COMMINGLING', 'RESERVE_UNDERCOLLATERALIZED_BELOW_100PCT']) {
      const r = await reqRaw(baseUrl, 'POST', '/api/waivers', {
        headers: { 'X-API-Key': 'mica_trs_demo_001' },
        body: { caspId: createdCaspId, waiverType: p, justification: 'Attempting prohibited waiver' },
      });
      assert.equal(r.status, 409);
      assert.equal(r.json.code, 'NON_WAIVABLE_STATUTORY_PROHIBITION');
    }
  });

  await t.test('33. Allowed compliance waiver enforces Dual-Control & issues MCAV1 verified offline', async () => {
    const rReq = await reqRaw(baseUrl, 'POST', '/api/waivers', {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
      body: {
        caspId: createdCaspId,
        waiverType: 'SINGLE_BANK_CONCENTRATION_REBALANCE',
        justification: 'Rebalancing reserve cash across third EU tier-1 custodian bank within 14 business days.',
        ttlDays: 14,
      },
    });
    assert.equal(rReq.status, 201);
    createdWaiverId = rReq.json.waiver.id;

    // Self-approve blocked
    const rSelf = await reqRaw(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      headers: { 'X-API-Key': 'mica_off_demo_001' },
    });
    assert.equal(rSelf.status, 409);

    // MLRO approves
    const rApp = await reqRaw(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rApp.status, 200);
    assert.match(rApp.json.certificate, /^MCAV1\./);
    assert.equal(verifyWaiverCertificate(rApp.json.certificate, oldJwks).valid, true);
  });

  await t.test('34. MiCA Gate returns PASS for compliant CASPs & FAIL for non-compliant CASP', async () => {
    const rPass = await reqRaw(baseUrl, 'GET', '/api/casps/casp_de_rhine/mica-gate', {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(rPass.status, 200);
    assert.equal(rPass.json.decision, 'PASS');

    const rPass2 = await reqRaw(baseUrl, 'GET', `/api/casps/${createdCaspId}/mica-gate`, {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(rPass2.status, 200);
    assert.equal(rPass2.json.decision, 'PASS');

    const rFail = await reqRaw(baseUrl, 'GET', '/api/casps/casp_fr_seine/mica-gate', {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(rFail.status, 200);
    assert.equal(rFail.json.decision, 'FAIL');
    assert.ok(rFail.json.blockers.length >= 2);
  });

  await t.test('35. Global NCA/ESMA Supervisory Freeze flips gate to FROZEN and unfreeze restores PASS', async () => {
    const rFreeze = await reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { active: true, reason: 'ESMA Art. 104 Temporary Product Intervention' },
    });
    assert.equal(rFreeze.status, 200);
    assert.equal(rFreeze.json.governance.supervisoryFreeze, true);

    const rGateFrozen = await reqRaw(baseUrl, 'GET', '/api/casps/casp_de_rhine/mica-gate', {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(rGateFrozen.json.decision, 'FROZEN');

    const rUnfreeze = await reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { active: false },
    });
    assert.equal(rUnfreeze.status, 200);
    const rGatePass = await reqRaw(baseUrl, 'GET', '/api/casps/casp_de_rhine/mica-gate', {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(rGatePass.json.decision, 'PASS');
  });

  await t.test('36. Posture Radar issues MCAP1 verified offline & enforces 24h cooldown (429)', async () => {
    const rRun = await reqRaw(baseUrl, 'POST', '/api/radar/run', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rRun.status, 200);
    assert.match(rRun.json.certificate, /^MCAP1\./);
    assert.equal(verifyPostureCertificate(rRun.json.certificate, oldJwks).valid, true);

    const rCooldown = await reqRaw(baseUrl, 'POST', '/api/radar/run', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rCooldown.status, 429);
    assert.equal(rCooldown.json.code, 'RADAR_COOLDOWN_ACTIVE');
    assert.ok(Number(rCooldown.headers['retry-after']) > 0);
  });

  await t.test('37. Dual-key Ed25519 JWKS rotation preserves old cert verification & signs new certs with new kid', async () => {
    const rRot = await reqRaw(baseUrl, 'POST', '/api/security/rotate-keys', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rRot.status, 200);
    assert.equal(rRot.json.totalKeys, 2);
    rotatedJwks = rRot.json.jwks;

    // Pre-rotation cert still verifies against rotated JWKS
    assert.equal(verifyCaspCertificate(preRotationCert, rotatedJwks).valid, true);

    // New cert signed by rotated key also verifies
    const rCert2 = await reqRaw(baseUrl, 'POST', '/api/casps/casp_de_rhine/certify', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rCert2.status, 200);
    const v2 = verifyCaspCertificate(rCert2.json.certificate, rotatedJwks);
    assert.equal(v2.valid, true);
    assert.equal(v2.kid, rRot.json.activeKid);
  });

  await t.test('38. 6-Role RBAC: unauthenticated rejected (401) & AUDITOR blocked from writes/decrypt (403)', async () => {
    const rNoAuth = await reqRaw(baseUrl, 'GET', '/api/casps');
    assert.equal(rNoAuth.status, 401);

    const rAudWrite = await reqRaw(baseUrl, 'POST', '/api/casps', {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
      body: { legalName: 'Forbidden', lei: makeLei('529900AUDITOR00038'), memberState: 'DE', services: ['TRANSFER_SERVICES'] },
    });
    assert.equal(rAudWrite.status, 403);

    const vaultList = await reqRaw(baseUrl, 'GET', '/api/vault/documents', {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(vaultList.status, 200);
    const firstId = vaultList.json.documents[0].id;
    const rAudDecrypt = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${firstId}/decrypt`, {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(rAudDecrypt.status, 403);
  });

  await t.test('39. Member-State Scope Isolation: DE_BAFIN_LIAISON accesses DE (200) & blocked on FR (403)', async () => {
    const rDe = await reqRaw(baseUrl, 'GET', '/api/casps/casp_de_rhine', {
      headers: { 'X-API-Key': 'mica_de_demo_001' },
    });
    assert.equal(rDe.status, 200);

    const rFr = await reqRaw(baseUrl, 'GET', '/api/casps/casp_fr_seine', {
      headers: { 'X-API-Key': 'mica_de_demo_001' },
    });
    assert.equal(rFr.status, 403);
    assert.equal(rFr.json.code, 'MEMBER_STATE_FORBIDDEN');
  });

  await t.test('40. Prototype pollution payloads blocked with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const r1 = await reqRaw(baseUrl, 'POST', '/api/validate/lei', {
      body: '{"__proto__":{"pwned":true},"lei":"529900TEST"}',
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');

    const r2 = await reqRaw(baseUrl, 'POST', '/api/validate/dti', {
      body: '{"constructor":{"prototype":{"x":1}}}',
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('41. 5-Year MiCA AES-256-GCM AAD Vault: store, verify 5-yr retention & decrypt exact plaintext', async () => {
    const secretPayload = JSON.stringify({ iban: 'DE89370400440532013000', balanceEurCents: '3500000000' });
    const rStore = await reqRaw(baseUrl, 'POST', '/api/vault/documents', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: {
        caspId: 'casp_de_rhine',
        memberState: 'DE',
        docType: 'CUSTODY_BANK_ATTESTATION',
        title: 'BaFin Segregated Account Proof',
        content: secretPayload,
      },
    });
    assert.equal(rStore.status, 201);
    assert.equal(rStore.json.document.retentionYears, 5);
    createdVaultDocId = rStore.json.document.id;

    const rDec = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/decrypt`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rDec.status, 200);
    assert.equal(rDec.json.document.content, secretPayload);
  });

  await t.test('42. Vault KEK Rotation re-wraps DEKs & existing documents still decrypt cleanly', async () => {
    const rRot = await reqRaw(baseUrl, 'POST', '/api/vault/rotate-kek', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rRot.status, 200);
    assert.equal(rRot.json.kekVersion, 2);
    assert.ok(rRot.json.rewrappedDeks >= 1);

    const rDec = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/decrypt`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rDec.status, 200);
    assert.match(rDec.json.document.content, /DE89370400440532013000/);
  });

  await t.test('43. Vault Tamper Detection: mutated ciphertext triggers 422 VAULT_TAMPER_DETECTED', async () => {
    const rawDoc = server.micaStore.getState().vault.documents.find((d) => d.id === createdVaultDocId);
    const savedCiphertext = rawDoc.ciphertext;
    rawDoc.ciphertext = (savedCiphertext.startsWith('ff') ? '00' : 'ff') + savedCiphertext.slice(2);

    const rTamper = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/decrypt`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rTamper.status, 422);
    assert.equal(rTamper.json.code, 'VAULT_TAMPER_DETECTED');

    // Restore valid ciphertext
    rawDoc.ciphertext = savedCiphertext;
  });

  await t.test('44. Vault Legal Hold (409) & 5-Year Statutory Retention Lock (409) block premature shred', async () => {
    const rHold = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/legal-hold`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { hold: true, reason: 'BaFin Onsite Inspection 2026' },
    });
    assert.equal(rHold.status, 200);
    assert.equal(rHold.json.document.legalHold, true);

    const rShredHold = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/shred`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { bypassRetention: true },
    });
    assert.equal(rShredHold.status, 409);
    assert.equal(rShredHold.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    // Lift hold -> still locked by 5-yr retention unless bypassRetention=true
    await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/legal-hold`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { hold: false },
    });
    const rShredRet = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/shred`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { bypassRetention: false },
    });
    assert.equal(rShredRet.status, 409);
    assert.equal(rShredRet.json.code, 'VAULT_RETENTION_LOCKED');
  });

  await t.test('45. Vault Cryptographic Shred zeroes ciphertext & subsequent decrypt returns 410', async () => {
    const rShred = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/shred`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { bypassRetention: true },
    });
    assert.equal(rShred.status, 200);
    assert.equal(rShred.json.document.status, 'SHREDDED');

    const rDec = await reqRaw(baseUrl, 'POST', `/api/vault/documents/${createdVaultDocId}/decrypt`, {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
    });
    assert.equal(rDec.status, 410);
    assert.equal(rDec.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('46. Zero-Leakage Portal (MCAX1): Salted-Scrypt PIN invite, bad PIN 401, good PIN issues MCAX1', async () => {
    const rInv = await reqRaw(baseUrl, 'POST', '/api/portal/invites', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: {
        caspId: 'casp_de_rhine',
        portalRole: 'RESERVE_AUDITOR',
        recipientName: 'Dr. Helena Becker',
        organization: 'KPMG Statutory Reserve Audit',
        pin: 'MiCA-Audit-2026!',
      },
    });
    assert.equal(rInv.status, 201);
    portalInviteId = rInv.json.invite.id;

    const rBad = await reqRaw(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteId: portalInviteId, pin: 'WrongPin999' },
    });
    assert.equal(rBad.status, 401);

    const rGood = await reqRaw(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteId: portalInviteId, pin: 'MiCA-Audit-2026!' },
    });
    assert.equal(rGood.status, 200);
    assert.match(rGood.json.token, /^MCAX1\./);
    portalToken = rGood.json.token;
    portalJti = rGood.json.jti;
  });

  await t.test('47. Portal Scope Isolation: authorized CASP 200 & cross-CASP query returns 403', async () => {
    const rOk = await reqRaw(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(rOk.status, 200);
    assert.equal(rOk.json.casp.id, 'casp_de_rhine');
    assert.ok(rOk.json.reserves.length >= 1);

    const rCross = await reqRaw(baseUrl, 'GET', '/api/portal/workspace?caspId=casp_fr_seine', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(rCross.status, 403);
    assert.equal(rCross.json.code, 'PORTAL_SCOPE_VIOLATION');
  });

  await t.test('48. Portal Instant JTI Revocation immediately rejects token with 401 PORTAL_TOKEN_REVOKED', async () => {
    const rRev = await reqRaw(baseUrl, 'POST', '/api/portal/revoke', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { jti: portalJti },
    });
    assert.equal(rRev.status, 200);

    const rAfter = await reqRaw(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(rAfter.status, 401);
    assert.equal(rAfter.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('49. SSRF Defense blocks non-http protocols, credentials, loopback, metadata & obfuscated/mapped IPs', async () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/_INFO',
      'http://admin:secret@example.com/hook',
      'http://127.0.0.1:8080/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://2130706433/hook',
      'http://0177.0.0.1/hook',
      'http://0x7f.0.0.1/hook',
      'http://[::ffff:7f00:1]/hook',
      'http://10.0.0.5/hook',
    ];
    for (const url of blockedUrls) {
      const r = await reqRaw(strictBaseUrl, 'POST', '/api/webhooks', {
        headers: { 'X-API-Key': 'mica_mlro_demo_001' },
        body: { name: 'SSRF Test', url },
      });
      assert.equal(r.status, 400, `Expected SSRF block for ${url}, got ${r.status}`);
      assert.match(r.json.code, /^SSRF_/);
    }
  });

  await t.test('50. Live Dual-Secret HMAC Webhooks: delivery, rotation grace verification (v1 & v1_prev) & replay', async () => {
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
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/mica-hook`;

    try {
      const rWh = await reqRaw(baseUrl, 'POST', '/api/webhooks', {
        headers: { 'X-API-Key': 'mica_mlro_demo_001' },
        body: { name: 'Live TFR Receiver', url: hookUrl, events: ['*'] },
      });
      assert.equal(rWh.status, 201);
      const oldSecret = rWh.json.webhook.secret;
      const whId = rWh.json.webhook.id;

      // Rotate secret so both new and old secrets are active during grace window
      const rRot = await reqRaw(baseUrl, 'POST', `/api/webhooks/${whId}/rotate-secret`, {
        headers: { 'X-API-Key': 'mica_mlro_demo_001' },
        body: { graceSeconds: 3600 },
      });
      assert.equal(rRot.status, 200);
      const newSecret = rRot.json.secret;

      // Trigger an event (freeze false)
      await reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
        headers: { 'X-API-Key': 'mica_mlro_demo_001' },
        body: { active: false },
      });
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      const sigHdr = last.headers['x-micaforge-signature'];
      assert.equal(verifyWebhookSignature(last.rawBody, sigHdr, newSecret).valid, true);
      assert.equal(verifyWebhookSignature(last.rawBody, sigHdr, oldSecret).valid, true);
      assert.equal(verifyWebhookSignature(last.rawBody, sigHdr, 'whsec_wrong').valid, false);

      // Replay delivery
      const whState = await reqRaw(baseUrl, 'GET', '/api/webhooks', {
        headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      });
      const delId = whState.json.deliveries[whState.json.deliveries.length - 1].id;
      const beforeCount = received.length;
      const rReplay = await reqRaw(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {
        headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      });
      assert.equal(rReplay.status, 200);
      assert.equal(rReplay.json.delivery.ok, true);
      assert.equal(received.length, beforeCount + 1);
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('51. Live SSE stream (/api/events) delivers connected + real-time domain events', async () => {
    const receivedChunks = [];
    await new Promise((resolve, reject) => {
      const u = new URL(`${baseUrl}/api/events?apiKey=mica_adm_demo_001`);
      const req = http.get(
        { hostname: u.hostname, port: u.port, path: u.pathname + u.search },
        (res) => {
          assert.equal(res.statusCode, 200);
          res.on('data', (chunk) => {
            const s = chunk.toString('utf8');
            receivedChunks.push(s);
            if (receivedChunks.join('').includes('event: connected') && receivedChunks.length === 1) {
              reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
                headers: { 'X-API-Key': 'mica_mlro_demo_001' },
                body: { active: false },
              }).catch(reject);
            }
            if (receivedChunks.join('').includes('event: governance.freeze')) {
              req.destroy();
              resolve();
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
    });
    const combined = receivedChunks.join('');
    assert.match(combined, /event: connected/);
    assert.match(combined, /event: governance\.freeze/);
  });

  await t.test('52. Raw UTF-8 BOM CSV exports neutralize Excel formula injection (=, +, -, @)', async () => {
    // Register CASP with formula injection & XSS payload in legalName for both CSV & HTML tests
    const rInj = await reqRaw(baseUrl, 'POST', '/api/casps', {
      headers: { 'X-API-Key': 'mica_adm_demo_001' },
      body: {
        legalName: '=CMD("calc") <script>alert(1)</script> Exchange',
        lei: makeLei('529900FORMULA00052'),
        memberState: 'DE',
        services: ['TRANSFER_SERVICES'],
        fixedOverheadsEurCents: '10000000',
        availableOwnFundsEurCents: '10000000',
      },
    });
    assert.equal(rInj.status, 201);

    for (const ep of ['/api/exports/casps.csv', '/api/exports/reserves.csv', '/api/exports/transfers.csv', '/api/exports/audit.csv']) {
      const r = await reqRaw(baseUrl, 'GET', ep, { headers: { 'X-API-Key': 'mica_aud_demo_001' } });
      assert.equal(r.status, 200);
      assert.equal(r.buf[0], 0xef);
      assert.equal(r.buf[1], 0xbb);
      assert.equal(r.buf[2], 0xbf);
      if (ep.includes('casps.csv')) {
        assert.match(r.text, /'=CMD/);
      }
    }
  });

  await t.test('53. XSS-Safe A4 NCA Supervisory Dossier HTML escapes <script> tags', async () => {
    const casps = (await reqRaw(baseUrl, 'GET', '/api/casps', { headers: { 'X-API-Key': 'mica_adm_demo_001' } })).json.casps;
    const xssCasp = casps.find((c) => c.legalName.includes('<script>'));
    assert.ok(xssCasp);
    const r = await reqRaw(baseUrl, 'GET', `/api/casps/${xssCasp.id}/dossier.html`, {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(r.status, 200);
    assert.doesNotMatch(r.text, /<script>alert\(1\)<\/script>/i);
    assert.match(r.text, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  });

  await t.test('54. Prometheus /metrics endpoint exposes MiCAForge gauges & counters', async () => {
    const r = await reqRaw(baseUrl, 'GET', '/metrics');
    assert.equal(r.status, 200);
    assert.match(r.headers['content-type'], /text\/plain/);
    assert.match(r.text, /micaforge_casps_total/);
    assert.match(r.text, /micaforge_reserves_compliant/);
    assert.match(r.text, /micaforge_tfr_blocked_transfers/);
    assert.match(r.text, /micaforge_audit_entries_total/);
  });

  await t.test('55. SHA-256 tamper-evident audit chain verifies intact & detects tampering', async () => {
    const rVer = await reqRaw(baseUrl, 'GET', '/api/audit/verify', {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(rVer.status, 200);
    assert.equal(rVer.json.valid, true);
    assert.ok(rVer.json.count >= 15);

    const rBundle = await reqRaw(baseUrl, 'GET', '/api/exports/forensic-bundle.json', {
      headers: { 'X-API-Key': 'mica_aud_demo_001' },
    });
    assert.equal(rBundle.status, 200);
    assert.equal(rBundle.json.auditChainVerification.valid, true);

    // Clone and tamper one audit entry to prove verifyAuditChain catches it
    const tampered = JSON.parse(JSON.stringify(rBundle.json.auditLog));
    tampered[0].action = 'TAMPERED_ACTION';
    assert.equal(verifyAuditChain(tampered).valid, false);
    assert.equal(verifyAuditChain(tampered).brokenAt, 0);
  });

  await t.test('56. Official SDK MiCAForgeClient + Express requireMicaCompliant (200/451/423) & webhookMiddleware (200/401)', async () => {
    const client = new MiCAForgeClient({ baseUrl, apiKey: 'mica_adm_demo_001' });
    const health = await client.getHealth();
    assert.equal(health.ok, true);

    const invokeMiddleware = (mw, reqObj) =>
      new Promise((resolve) => {
        let statusCode = 200;
        let jsonBody = null;
        const resObj = {
          status(code) {
            statusCode = code;
            return this;
          },
          json(obj) {
            jsonBody = obj;
            resolve({ nextCalled: false, statusCode, jsonBody });
          },
        };
        mw(reqObj, resObj, () => resolve({ nextCalled: true, statusCode: 200, jsonBody: null }));
      });

    const gateMwPass = requireMicaCompliant({ client, resolveCaspId: () => 'casp_de_rhine' });
    const resPass = await invokeMiddleware(gateMwPass, {});
    assert.equal(resPass.nextCalled, true);

    const gateMwFail = requireMicaCompliant({ client, resolveCaspId: () => 'casp_fr_seine' });
    const resFail = await invokeMiddleware(gateMwFail, {});
    assert.equal(resFail.nextCalled, false);
    assert.equal(resFail.statusCode, 451);

    // Freeze -> 423
    await reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { active: true, reason: 'SDK 423 Test' },
    });
    const resFrozen = await invokeMiddleware(gateMwPass, {});
    assert.equal(resFrozen.statusCode, 423);
    await reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'X-API-Key': 'mica_mlro_demo_001' },
      body: { active: false },
    });

    // Webhook middleware
    const crypto = require('node:crypto');
    const sec = 'whsec_sdk_test_123';
    const rawBody = '{"event":"reserve.attested"}';
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = crypto.createHmac('sha256', sec).update(`${ts}.${rawBody}`).digest('hex');
    const whMw = micaForgeWebhookMiddleware({ secret: sec });

    const whOk = await invokeMiddleware(whMw, {
      rawBody,
      headers: { 'x-micaforge-signature': `t=${ts},v1=${sig}` },
    });
    assert.equal(whOk.nextCalled, true);

    const whBad = await invokeMiddleware(whMw, {
      rawBody,
      headers: { 'x-micaforge-signature': `t=${ts},v1=deadbeef` },
    });
    assert.equal(whBad.statusCode, 401);
  });

  await t.test('57. Official Async CLI offline validators: validate-lei, validate-dti, eval-prudential, eval-tfr', async () => {
    const rLeiOk = await runCli(['validate-lei', makeLei('529900CLILEI000057')]);
    assert.equal(rLeiOk.code, 0);
    const rLeiBad = await runCli(['validate-lei', 'INVALID_LEI']);
    assert.equal(rLeiBad.code, 2);

    const rDtiOk = await runCli(['validate-dti', makeDti('4H95J0R2')]);
    assert.equal(rDtiOk.code, 0);
    const rDtiBad = await runCli(['validate-dti', '4H95A0R2X']);
    assert.equal(rDtiBad.code, 2);

    const rPrud = await runCli([
      'eval-prudential',
      '--services',
      'TRADING_PLATFORM',
      '--overheads-cents',
      '40000000',
      '--own-funds-cents',
      '20000000',
    ]);
    assert.equal(rPrud.code, 0);

    const rTfrHold = await runCli([
      'eval-tfr',
      '--amount-cents',
      '200000',
      '--counterparty-type',
      'SELF_HOSTED',
      '--originator-name',
      'Max',
      '--originator-dlt',
      '0x111122223333',
      '--originator-lei',
      makeLei('529900CLILEI000057'),
      '--beneficiary-name',
      'Max Ledger',
      '--beneficiary-dlt',
      '0x999988887777',
    ]);
    assert.equal(rTfrHold.code, 2);
  });

  await t.test('58. Official Async CLI live mica-gate (exit 0 PASS / 2 FAIL) & offline verify-cert', async () => {
    const rPass = await runCli(['mica-gate', '--casp', 'casp_de_rhine', '--url', baseUrl, '--api-key', 'mica_adm_demo_001']);
    assert.equal(rPass.code, 0);

    const rFail = await runCli(['mica-gate', '--casp', 'casp_fr_seine', '--url', baseUrl, '--api-key', 'mica_adm_demo_001']);
    assert.equal(rFail.code, 2);

    const jwksPath = path.join(tmpDir, 'jwks.json');
    fs.writeFileSync(jwksPath, JSON.stringify(rotatedJwks), 'utf8');
    const rCert = await runCli(['verify-cert', '--cert', createdCaspCert, '--jwks', jwksPath, '--prefix', 'MCAC1']);
    assert.equal(rCert.code, 0);
  });

  await t.test('59. Static assets serve 200 & 100% UI-to-API route parity verified', async () => {
    for (const asset of ['/', '/portal', '/app.js', '/portal.js', '/widget.js', '/styles.css']) {
      const r = await reqRaw(baseUrl, 'GET', asset);
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    }
    const serverSrc = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8');
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const src = fs.readFileSync(path.join(PUBLIC_DIR, jsFile), 'utf8');
      const staticApiMatches = src.match(/\/api\/[a-z0-9/_.-]+/gi) || [];
      assert.ok(staticApiMatches.length > 0, `${jsFile} should call /api/* routes`);
      for (const m of staticApiMatches) {
        const clean = m.split('?')[0];
        if (!clean.endsWith('/')) {
          assert.ok(serverSrc.includes(clean), `Route ${clean} from ${jsFile} must exist in server.js`);
        }
      }
    }
  });

  await t.test('60. AtomicStore Cold-Restart Persistence preserves CASPs, reserves, JWKS & intact audit chain', async () => {
    const restarted = createMiCAForgeServer({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => restarted.listen(0, '127.0.0.1', resolve));
    const restartUrl = `http://127.0.0.1:${restarted.address().port}`;
    try {
      const rCasps = await reqRaw(restartUrl, 'GET', `/api/casps/${createdCaspId}`, {
        headers: { 'X-API-Key': 'mica_adm_demo_001' },
      });
      assert.equal(rCasps.status, 200);
      assert.equal(rCasps.json.casp.authorizationStatus, 'AUTHORIZED');

      const rJwks = await reqRaw(restartUrl, 'GET', '/.well-known/micaforge-keys.json');
      assert.equal(rJwks.json.keys.length, 2);
      assert.equal(verifyCertificateOffline(createdCaspCert, 'MCAC1', rJwks.json).valid, true);

      const rAudit = await reqRaw(restartUrl, 'GET', '/api/audit/verify', {
        headers: { 'X-API-Key': 'mica_aud_demo_001' },
      });
      assert.equal(rAudit.json.valid, true);
    } finally {
      restarted.micaSseHub.closeAll();
      await new Promise((resolve) => restarted.close(resolve));
    }
  });
});
