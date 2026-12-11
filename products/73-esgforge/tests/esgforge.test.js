'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createServer } = require('../src/server');
const { calculateExactGrams, formatTonnes } = require('../src/factor-engine');
const { validateOutboundUrl } = require('../src/security');
const {
  ESGForgeClient,
  verifyCertificateOffline,
  verifyGhgInventoryCert,
  verifyCsrdDisclosureCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireEsgComplianceGate,
  esgForgeWebhookMiddleware,
} = require('../sdk/index');

const ADM_KEY = 'esg_adm_demo_master_key_0001';
const MGR_KEY = 'esg_mgr_demo_lead_key_0002';
const ANL_KEY = 'esg_anl_demo_data_key_0003'; // Scoped to ent_us_hq only
const AUD_KEY = 'esg_aud_demo_assure_key_0004';
const SUP_KEY = 'esg_sup_demo_procure_key_0005';
const OBS_KEY = 'esg_obs_demo_view_key_0006';

async function apiReq(baseUrl, method, urlPath, { apiKey = ADM_KEY, body, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (apiKey) reqHeaders.Authorization = `Bearer ${apiKey}`;
  if (body !== undefined) reqHeaders['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: reqHeaders,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('ESGForge — Comprehensive 44-Test Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'esgforge-test-'));
  const dataFile = path.join(tmpDir, 'esgforge-state.json');

  let server = createServer({ dataFile, allowLocalhostWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let port = server.address().port;
  let baseUrl = `http://127.0.0.1:${port}`;

  // Local webhook sink for live delivery, rotation & replay verification
  const receivedHooks = [];
  const sinkServer = http.createServer((req, res) => {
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
  await new Promise((resolve) => sinkServer.listen(0, '127.0.0.1', resolve));
  const sinkPort = sinkServer.address().port;

  let mintedEsgg1 = null;
  let mintedEsgc1 = null;
  let mintedEsgw1 = null;
  let mintedEsgp1 = null;
  let createdVaultArtId = null;
  let createdWebhookId = null;
  let createdWebhookSecret = null;
  let rotatedWebhookSecret = null;

  t.after(async () => {
    await server.shutdown();
    await new Promise((resolve) => sinkServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & strict CSP security headers', async () => {
    const r = await apiReq(baseUrl, 'GET', '/health', { apiKey: null });
    assert.equal(r.status, 200);
    assert.equal(r.json.product, 'ESGForge');
    assert.equal(r.json.auditChainValid, true);
    assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
    assert.match(r.headers.get('content-security-policy'), /style-src 'self'/);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. Exact BigInt integer-gram calculation eliminates IEEE-754 drift', async () => {
    // 0.1 + 0.2 style float traps with 51% equity share (5100 bps)
    const g1 = calculateExactGrams(100000, 659, 5100);
    assert.equal(g1, 33609000);
    assert.equal(formatTonnes(g1), '33.609');
    const g2 = calculateExactGrams(0.3, 1000, 10000);
    assert.equal(g2, 300);
    assert.equal(formatTonnes(g2), '0.000');
  });

  await t.test('03. Seeded multi-entity inventory summary & exact integer reconciliation invariant', async () => {
    const r = await apiReq(baseUrl, 'GET', '/api/inventory/summary?entityId=ent_us_hq&period=FY2026');
    assert.equal(r.status, 200);
    const s = r.json;
    assert.equal(s.scope1Grams + s.scope2LocationGrams + s.scope3Grams, s.totalLocationGrams);
    assert.equal(s.scope1Grams + s.scope2MarketGrams + s.scope3Grams, s.totalMarketGrams);
    // 180k / 240k kWh matched with US Wind REC = 75.00% = 7500 bps
    assert.equal(s.recCoverageBps, 7500);
    // Unmatched 60k kWh * 312 residual g/kWh = 18,720,000 g = 18.720 tCO2e
    assert.equal(s.scope2MarketGrams, 18720000);
    assert.equal(s.scope2MarketTonnes, '18.720');
    assert.equal(s.scope2LocationGrams, 54240000);
  });

  await t.test('04. EU subsidiary 100% EU GO retirement yields 0 gCO2e Market-Based Scope 2', async () => {
    const r = await apiReq(baseUrl, 'GET', '/api/inventory/summary?entityId=ent_eu_gmbh&period=FY2026');
    assert.equal(r.status, 200);
    assert.equal(r.json.recCoverageBps, 10000);
    assert.equal(r.json.scope2MarketGrams, 0);
    assert.equal(r.json.scope2LocationGrams, 31410000);
  });

  await t.test('05. APAC 51% Equity-Share JV scales activity emissions by exact 5100 bps', async () => {
    const r = await apiReq(baseUrl, 'GET', '/api/inventory/summary?entityId=ent_apac_jv&period=FY2026');
    assert.equal(r.status, 200);
    assert.equal(r.json.scope2LocationGrams, 33609000);
  });

  await t.test('06. Register custom versioned emission factor & reject duplicate version (409)', async () => {
    const r1 = await apiReq(baseUrl, 'POST', '/api/factors', {
      body: {
        code: 'S3_CUSTOM_DATA_CENTER',
        name: 'Custom Colocation kWh Supplier Primary Factor',
        scope: 'SCOPE_3',
        category: 'CAT_1_CLOUD_COMPUTE',
        unit: 'kwh',
        gramsPerUnit: 145,
        version: '2026.1',
        defaultDqs: 1,
      },
    });
    assert.equal(r1.status, 201);
    const r2 = await apiReq(baseUrl, 'POST', '/api/factors', {
      body: {
        code: 'S3_CUSTOM_DATA_CENTER',
        name: 'Duplicate',
        scope: 'SCOPE_3',
        unit: 'kwh',
        gramsPerUnit: 145,
        version: '2026.1',
      },
    });
    assert.equal(r2.status, 409);
    assert.equal(r2.json.code, 'FACTOR_VERSION_EXISTS');
  });

  await t.test('07. Record activity with idempotency key deduplication & frozen factor snapshot', async () => {
    const payload = {
      entityId: 'ent_us_hq',
      period: 'FY2026',
      factorCode: 'S3_CUSTOM_DATA_CENTER',
      quantity: 10000,
      dqs: 1,
      facility: 'EQUINIX-SV5',
      description: 'Colocation Rack Energy',
      idempotencyKey: 'idem-colo-q2-01',
    };
    const r1 = await apiReq(baseUrl, 'POST', '/api/activities', { body: payload });
    assert.equal(r1.status, 201);
    assert.equal(r1.json.deduplicated, false);
    assert.equal(r1.json.activity.locationGrams, 1450000);

    const r2 = await apiReq(baseUrl, 'POST', '/api/activities', { body: payload });
    assert.equal(r2.status, 200);
    assert.equal(r2.json.deduplicated, true);
    assert.equal(r2.json.activity.id, r1.json.activity.id);
  });

  await t.test('08. Activity input validation rejects negative quantity & invalid period', async () => {
    const r1 = await apiReq(baseUrl, 'POST', '/api/activities', {
      body: { entityId: 'ent_us_hq', period: 'FY2026', factorCode: 'S1_DIESEL_LITER', quantity: -5 },
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.code, 'INVALID_QUANTITY');

    const r2 = await apiReq(baseUrl, 'POST', '/api/activities', {
      body: { entityId: 'ent_us_hq', period: '2026-BAD', factorCode: 'S1_DIESEL_LITER', quantity: 10 },
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.code, 'INVALID_PERIOD_FORMAT');
  });

  await t.test('09. Scope 2 REC Market-Boundary Match Guard blocks US REC on EU entity (422)', async () => {
    const r = await apiReq(baseUrl, 'POST', '/api/recs/retire', {
      body: {
        recId: 'rec_us_wind_2026',
        entityId: 'ent_eu_gmbh',
        period: 'FY2026',
        marketBoundary: 'EU',
        kwh: 5000,
      },
    });
    assert.equal(r.status, 422);
    assert.equal(r.json.code, 'REC_MARKET_BOUNDARY_MISMATCH');
  });

  await t.test('10. Scope 2 REC Vintage Window Guard blocks stale vintage >1yr (422)', async () => {
    const reg = await apiReq(baseUrl, 'POST', '/api/recs', {
      body: {
        entityId: 'ent_us_hq',
        serialNumber: 'MRETS-US-OLD-2021-001',
        marketBoundary: 'US',
        vintageYear: 2021,
        totalKwh: 10000,
      },
    });
    assert.equal(reg.status, 201);
    const ret = await apiReq(baseUrl, 'POST', '/api/recs/retire', {
      body: { recId: reg.json.id, entityId: 'ent_us_hq', period: 'FY2026', kwh: 5000 },
    });
    assert.equal(ret.status, 422);
    assert.equal(ret.json.code, 'REC_VINTAGE_MISMATCH');
  });

  await t.test('11. Scope 2 REC Zero Double-Counting Guard blocks over-allocation (409)', async () => {
    // rec_us_wind_2026 has 20,000 kWh remaining; trying 25,000 must return 409
    const r = await apiReq(baseUrl, 'POST', '/api/recs/retire', {
      body: { recId: 'rec_us_wind_2026', entityId: 'ent_us_hq', period: 'FY2026', kwh: 25000 },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, 'REC_OVERALLOCATION');
  });

  await t.test('12. SBTi 1.5C Trajectory, Shadow Carbon Price & Abatement MAC Calculation', async () => {
    const r = await apiReq(baseUrl, 'GET', '/api/targets/trajectory?entityId=ent_us_hq&period=FY2026');
    assert.equal(r.status, 200);
    const tr = r.json.trajectory;
    // FY2024 -> FY2026 = 2 yrs * 4.20% = 8.40% reduction -> 460t * 0.916 = 421.360 tCO2e
    assert.equal(tr.budgetGrams, 421360000);
    assert.equal(tr.status, 'ON_TRACK');
    assert.ok(tr.shadowCarbonLiabilityCents > 0);

    const ini = await apiReq(baseUrl, 'POST', '/api/targets/initiatives', {
      body: {
        entityId: 'ent_us_hq',
        title: 'Employee EV Commute Stipend',
        scope: 'SCOPE_3',
        annualAbatementGrams: 10000000, // 10 tCO2e
        costCents: 250000, // $2,500 -> $250/tCO2e
      },
    });
    assert.equal(ini.status, 201);
    assert.equal(ini.json.macCentsPerTonne, 25000);
  });

  await t.test('13. GHG Protocol Ch.5 Base-Year Recalculation >=5% Materiality Trigger', async () => {
    // 5% of 460t = 23t; recording 30t M&A acquisition on ent_eu_gmbh (5% of 135t = 6.75t) triggers flag!
    const r = await apiReq(baseUrl, 'POST', '/api/targets/base-year-change', {
      body: {
        entityId: 'ent_eu_gmbh',
        changeType: 'ACQUISITION',
        description: 'Acquired Munich Dev Studio',
        impactGrams: 15000000, // 15t / 135t = 11.11% >= 5%
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.trajectory.baseYearRecalcRequired, true);
    assert.ok(r.json.trajectory.structuralImpactBps >= 500);
  });

  await t.test('14. Scope 3 Supplier Primary-Data Migration Updates Spend Coverage Bps', async () => {
    const before = await apiReq(baseUrl, 'GET', '/api/suppliers?entityId=ent_us_hq');
    assert.equal(before.status, 200);
    const upd = await apiReq(baseUrl, 'POST', '/api/suppliers/sup_snowflake_us/primary-data', {
      apiKey: SUP_KEY,
      body: { dataStatus: 'PRIMARY_VERIFIED', primaryIntensityGramsPerUsd: 52 },
    });
    assert.equal(upd.status, 200);
    const after = await apiReq(baseUrl, 'GET', '/api/suppliers?entityId=ent_us_hq');
    assert.ok(after.json.primarySpendCoverageBps > before.json.primarySpendCoverageBps);
  });

  await t.test('15. CSRD ESRS E1 & ISSB S2 Readiness Evaluation Detects EU Base-Year Block', async () => {
    const us = await apiReq(baseUrl, 'GET', '/api/assurance/readiness?entityId=ent_us_hq&period=FY2026');
    assert.equal(us.status, 200);
    assert.notEqual(us.json.readiness.status, 'BLOCKED');

    const eu = await apiReq(baseUrl, 'GET', '/api/assurance/readiness?entityId=ent_eu_gmbh&period=FY2026');
    assert.equal(eu.status, 200);
    assert.equal(eu.json.readiness.status, 'BLOCKED');
    assert.ok(eu.json.readiness.blockingFailures.includes('GHG_CH5_BASE_YEAR_INTEGRITY'));
  });

  await t.test('16. Dual-Control Period Assurance Lock (ESGG1): Freeze Guard (423) & Strict SoD (409)', async () => {
    const init = await apiReq(baseUrl, 'POST', '/api/assurance/period-locks', {
      apiKey: MGR_KEY,
      body: { entityId: 'ent_us_hq', period: 'FY2026' },
    });
    assert.equal(init.status, 201);
    const lockId = init.json.id;

    // Raw activity writes during PENDING_ASSURANCE must be frozen with HTTP 423
    const frozen = await apiReq(baseUrl, 'POST', '/api/activities', {
      apiKey: ANL_KEY,
      body: { entityId: 'ent_us_hq', period: 'FY2026', factorCode: 'S1_DIESEL_LITER', quantity: 50 },
    });
    assert.equal(frozen.status, 423);
    assert.equal(frozen.json.code, 'REPORTING_PERIOD_LOCKED');

    // Same actor self-approval must fail with 409 SELF_APPROVAL_FORBIDDEN
    const selfApp = await apiReq(baseUrl, 'POST', `/api/assurance/period-locks/${lockId}/approve`, {
      apiKey: MGR_KEY,
      body: {},
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent Assurance Reviewer succeeds & mints Ed25519 ESGG1 certificate
    const okApp = await apiReq(baseUrl, 'POST', `/api/assurance/period-locks/${lockId}/approve`, {
      apiKey: AUD_KEY,
      body: { notes: 'ISO 14064-3 Limited Assurance Verified' },
    });
    assert.equal(okApp.status, 200);
    assert.equal(okApp.json.status, 'LOCKED');
    assert.ok(okApp.json.certificate.token.startsWith('ESGG1.'));
    mintedEsgg1 = okApp.json.certificate.token;
  });

  await t.test('17. Dual-Control CSRD/ISSB S2 Disclosure Certification (ESGC1) & Strict SoD', async () => {
    const req = await apiReq(baseUrl, 'POST', '/api/assurance/disclosures', {
      apiKey: MGR_KEY,
      body: { entityId: 'ent_us_hq', period: 'FY2026', framework: 'CSRD_ESRS_E1_ISSB_S2' },
    });
    assert.equal(req.status, 201);
    const discId = req.json.id;

    const selfCert = await apiReq(baseUrl, 'POST', `/api/assurance/disclosures/${discId}/certify`, {
      apiKey: MGR_KEY,
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const okCert = await apiReq(baseUrl, 'POST', `/api/assurance/disclosures/${discId}/certify`, {
      apiKey: AUD_KEY,
      body: { assuranceStatement: 'CSRD ESRS E1 Verified' },
    });
    assert.equal(okCert.status, 200);
    assert.equal(okCert.json.status, 'CERTIFIED');
    assert.ok(okCert.json.certificate.token.startsWith('ESGC1.'));
    mintedEsgc1 = okCert.json.certificate.token;
  });

  await t.test('18. Dual-Control Methodology Waiver (ESGW1) & Strict SoD Enforcement', async () => {
    const req = await apiReq(baseUrl, 'POST', '/api/assurance/waivers', {
      apiKey: ANL_KEY,
      body: {
        entityId: 'ent_us_hq',
        waiverType: 'SCOPE3_EXCLUSION',
        reason: 'Cat 9 Downstream Transportation immaterial (<0.1% pure SaaS)',
        ttlDays: 180,
      },
    });
    assert.equal(req.status, 201);
    const wavId = req.json.id;

    const app = await apiReq(baseUrl, 'POST', `/api/assurance/waivers/${wavId}/approve`, {
      apiKey: AUD_KEY,
      body: {},
    });
    assert.equal(app.status, 200);
    assert.equal(app.json.status, 'APPROVED');
    assert.ok(app.json.certificate.token.startsWith('ESGW1.'));
    mintedEsgw1 = app.json.certificate.token;
  });

  await t.test('19. Carbon & Compliance Radar Sweep (ESGP1) with 24h Cooldown (429) & Super Admin Force', async () => {
    const r1 = await apiReq(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: MGR_KEY,
      body: { entityId: 'ent_us_hq', period: 'FY2026' },
    });
    assert.equal(r1.status, 201);
    assert.ok(r1.json.certificate.token.startsWith('ESGP1.'));
    mintedEsgp1 = r1.json.certificate.token;

    // Immediate second run without force must return 429 RADAR_COOLDOWN_ACTIVE
    const r2 = await apiReq(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: MGR_KEY,
      body: { entityId: 'ent_us_hq', period: 'FY2026', force: true }, // Non-super-admin cannot force
    });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');

    // Super Admin force override succeeds
    const r3 = await apiReq(baseUrl, 'POST', '/api/radar/sweep', {
      apiKey: ADM_KEY,
      body: { entityId: 'ent_us_hq', period: 'FY2026', force: true },
    });
    assert.equal(r3.status, 201);
    assert.equal(r3.json.forced, true);
  });

  await t.test('20. Dual-Key Ed25519 JWKS Rotation & Offline SDK Certificate Verification', async () => {
    const jwksBefore = (await apiReq(baseUrl, 'GET', '/.well-known/esgforge-keys.json', { apiKey: null })).json;
    assert.equal(verifyGhgInventoryCert(mintedEsgg1, jwksBefore).valid, true);
    assert.equal(verifyCsrdDisclosureCert(mintedEsgc1, jwksBefore).valid, true);
    assert.equal(verifyWaiverCert(mintedEsgw1, jwksBefore).valid, true);
    assert.equal(verifyRadarCert(mintedEsgp1, jwksBefore).valid, true);

    // Rotate signing keys — old certificates must STILL verify against dual-key JWKS!
    const rot = await apiReq(baseUrl, 'POST', '/api/security/rotate-keys', { body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.keys.length, 2);

    const jwksAfter = (await apiReq(baseUrl, 'GET', '/.well-known/esgforge-keys.json', { apiKey: null })).json;
    assert.equal(verifyGhgInventoryCert(mintedEsgg1, jwksAfter).valid, true);

    // Tampered certificate must fail offline verification
    const tampered = `${mintedEsgg1.slice(0, -4)}AAAA`;
    assert.equal(verifyCertificateOffline(tampered, jwksAfter).valid, false);
  });

  await t.test('21. AES-256-GCM AAD Vault: Encrypt, Decrypt, KEK Rotation, Tamper Detection (422)', async () => {
    const storeRes = await apiReq(baseUrl, 'POST', '/api/vault/artifacts', {
      body: {
        entityId: 'ent_us_hq',
        period: 'FY2026',
        category: 'UTILITY_BILL',
        filename: 'q4-metered-bill.txt',
        content: 'CONFIDENTIAL PG&E METER #99102: 60,000 kWh',
        legalHold: true,
      },
    });
    assert.equal(storeRes.status, 201);
    createdVaultArtId = storeRes.json.id;

    // Rotate KEK — existing artifact must still decrypt seamlessly!
    const rot = await apiReq(baseUrl, 'POST', '/api/vault/rotate-kek', { body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekId, 'kek_v2');

    const dec = await apiReq(baseUrl, 'GET', `/api/vault/artifacts/${createdVaultArtId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL PG&E METER #99102: 60,000 kWh');

    // Simulate ciphertext tampering directly in state -> must return 422 VAULT_TAMPER_DETECTED
    const rawArt = server.store.getState().vault.artifacts.find((a) => a.id === createdVaultArtId);
    const origCipher = rawArt.ciphertextHex;
    rawArt.ciphertextHex = `${origCipher.slice(0, -2)}${origCipher.endsWith('ff') ? '00' : 'ff'}`;
    const tampered = await apiReq(baseUrl, 'GET', `/api/vault/artifacts/${createdVaultArtId}/decrypt`);
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rawArt.ciphertextHex = origCipher;
  });

  await t.test('22. AES-256-GCM Vault: 10-Year CSRD Legal Hold Guard (409) & Crypto-Shredding (410)', async () => {
    // Active legal hold blocks shredding with 409
    const blocked = await apiReq(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultArtId}/shred`, {
      body: { reason: 'Premature deletion test' },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold -> shred succeeds -> subsequent decrypt returns 410 ARTIFACT_SHREDDED
    const rel = await apiReq(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultArtId}/legal-hold`, {
      body: { legalHold: false, reason: 'Retention window cleared' },
    });
    assert.equal(rel.status, 200);

    const shred = await apiReq(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultArtId}/shred`, {
      body: { reason: 'GDPR Art 17 Purge' },
    });
    assert.equal(shred.status, 200);
    assert.equal(shred.json.shredded, true);

    const gone = await apiReq(baseUrl, 'GET', `/api/vault/artifacts/${createdVaultArtId}/decrypt`);
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'ARTIFACT_SHREDDED');
  });

  await t.test('23. Zero-Leakage PIN-Gated Buyer RFP Portal (ESGR1), Buyer Q&A & Instant JTI Revocation', async () => {
    // Wrong PIN fails 401
    const bad = await apiReq(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: 'inv_rfp_demo_01', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    // Valid PIN issues ESGR1 token
    const ok = await apiReq(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: 'inv_rfp_demo_01', pin: '842910' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('ESGR1.'));
    const portalToken = ok.json.token;

    // Fetch buyer dossier — verify zero internal leakage!
    const dos = await apiReq(baseUrl, 'GET', '/api/portal/dossier', { apiKey: portalToken });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.entityId, 'ent_us_hq');
    assert.ok(dos.json.certificates.inventoryAssuranceCert.startsWith('ESGG1.'));
    assert.ok(dos.json.certificates.csrdDisclosureCert.startsWith('ESGC1.'));
    assert.equal(dos.json.waivers, undefined);
    assert.equal(dos.json.vault, undefined);
    assert.equal(dos.json.shadowCarbonLiabilityCents, undefined);
    assert.ok(!dos.text.includes('ent_eu_gmbh'));
    assert.ok(!dos.text.includes('PG&E Commercial Account'));

    // Buyer submits RFP follow-up question
    const q = await apiReq(baseUrl, 'POST', '/api/portal/questions', {
      apiKey: portalToken,
      body: { question: 'Will FY2027 cover Cat 11 downstream cloud usage?' },
    });
    assert.equal(q.status, 201);

    // Admin revokes invite JTI -> portal token immediately rejected with 401 PORTAL_TOKEN_REVOKED
    const rev = await apiReq(baseUrl, 'POST', '/api/portal/revoke', {
      body: { inviteId: 'inv_rfp_demo_01' },
    });
    assert.equal(rev.status, 200);

    const afterRev = await apiReq(baseUrl, 'GET', '/api/portal/dossier', { apiKey: portalToken });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('24. Admin Portal Invite Routes Not Shadowed by External Buyer Token Guard', async () => {
    const list = await apiReq(baseUrl, 'GET', '/api/portal/invites', { apiKey: ADM_KEY });
    assert.equal(list.status, 200);
    assert.ok(Array.isArray(list.json.invites));

    const create = await apiReq(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: MGR_KEY,
      body: {
        entityId: 'ent_us_hq',
        buyerCompany: 'Acme Enterprise Procurement',
        buyerEmail: 'esg@acme.example.com',
        pin: '774411',
      },
    });
    assert.equal(create.status, 201);
  });

  await t.test('25. 6-Role Entity-Scoped RBAC Enforcement & Observer Read-Only Guard', async () => {
    // Unauthenticated rejected 401
    const noAuth = await apiReq(baseUrl, 'GET', '/api/entities', { apiKey: null });
    assert.equal(noAuth.status, 401);

    // Observer cannot write activities (403)
    const obsWrite = await apiReq(baseUrl, 'POST', '/api/activities', {
      apiKey: OBS_KEY,
      body: { entityId: 'ent_us_hq', period: 'FY2025', factorCode: 'S1_DIESEL_LITER', quantity: 5 },
    });
    assert.equal(obsWrite.status, 403);

    // Entity-scoped Carbon Analyst (ent_us_hq) cannot read ent_eu_gmbh (403 ENTITY_SCOPE_FORBIDDEN)
    const crossEnt = await apiReq(baseUrl, 'GET', '/api/inventory/summary?entityId=ent_eu_gmbh', {
      apiKey: ANL_KEY,
    });
    assert.equal(crossEnt.status, 403);
    assert.equal(crossEnt.json.code, 'ENTITY_SCOPE_FORBIDDEN');
  });

  await t.test('26. Prototype Pollution Defense Blocks __proto__ Payloads (400)', async () => {
    const res = await fetch(`${baseUrl}/api/factors`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADM_KEY}`, 'Content-Type': 'application/json' },
      body: '{"__proto__":{"polluted":true},"code":"BAD"}',
    });
    assert.equal(res.status, 400);
    const json = await res.json();
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('27. Hardened Protocol-First + Obfuscated-IP + Metadata SSRF Defense', async () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379/').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:127.0.0.1]/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.example.com/esg').allowed, true);
  });

  await t.test('28. Live Dual-Secret HMAC-SHA256 Webhook Delivery, Rotation & 1-Click Replay', async () => {
    const reg = await apiReq(baseUrl, 'POST', '/api/webhooks', {
      body: { url: `http://127.0.0.1:${sinkPort}/esg-hook`, events: ['*'] },
    });
    assert.equal(reg.status, 201);
    createdWebhookId = reg.json.id;
    createdWebhookSecret = reg.json.secret;

    const rot = await apiReq(baseUrl, 'POST', `/api/webhooks/${createdWebhookId}/rotate`, { body: {} });
    assert.equal(rot.status, 200);
    rotatedWebhookSecret = rot.json.secret;

    // Trigger live event -> webhook fires with both v1 (new secret) and v1_prev (old secret)
    await apiReq(baseUrl, 'POST', '/api/activities', {
      body: {
        entityId: 'ent_us_hq',
        period: 'FY2025',
        factorCode: 'S1_DIESEL_LITER',
        quantity: 100,
        description: '=HYPERLINK("http://evil.example","TriggerHook")',
      },
    });
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(receivedHooks.length >= 1);
    const latest = receivedHooks[receivedHooks.length - 1];
    const sigHdr = latest.headers['x-esgforge-signature'];
    assert.match(sigHdr, /v1=/);
    assert.match(sigHdr, /v1_prev=/);
    // Verifies with BOTH old and new secret during rotation window!
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHdr, [createdWebhookSecret]).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHdr, [rotatedWebhookSecret]).valid, true);

    // Replay delivery via API
    const list = await apiReq(baseUrl, 'GET', '/api/webhooks');
    const dlvId = list.json.deliveries[list.json.deliveries.length - 1].id;
    const replay = await apiReq(baseUrl, 'POST', `/api/webhooks/deliveries/${dlvId}/replay`, { body: {} });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.attempts, 2);
    assert.equal(replay.json.status, 'DELIVERED');
  });

  await t.test('29. Live SSE Stream Delivers Real-Time Entity-Scoped Events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(ANL_KEY)}`, {
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    const chunk1 = decoder.decode(first.value);
    assert.match(chunk1, /event: connected/);

    // Broadcast event on ent_us_hq -> analyst receives it
    await apiReq(baseUrl, 'POST', '/api/targets/initiatives', {
      body: { entityId: 'ent_us_hq', title: 'SSE Test Solar Canopy', annualAbatementGrams: 5000000, costCents: 10000 },
    });
    const second = await reader.read();
    const chunk2 = decoder.decode(second.value);
    assert.match(chunk2, /event: initiative\.created/);
    controller.abort();
  });

  await t.test('30. Raw Wire-Byte UTF-8 BOM (0xEF 0xBB 0xBF) CSV Export & Excel Formula Neutralization', async () => {
    const res = await fetch(`${baseUrl}/api/exports/activities.csv`, {
      headers: { Authorization: `Bearer ${ADM_KEY}` },
    });
    assert.equal(res.status, 200);
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.equal(bytes[0], 0xef);
    assert.equal(bytes[1], 0xbb);
    assert.equal(bytes[2], 0xbf);
    const decoded = Buffer.from(bytes.slice(3)).toString('utf8');
    // Formula injection from test #28 must be neutralized with leading single quote!
    assert.match(decoded, /'=HYPERLINK\(/);
  });

  await t.test('31. RECs, Suppliers & Audit CSV Exports All Emit Exact UTF-8 BOM Wire Bytes', async () => {
    for (const p of ['/api/exports/recs.csv', '/api/exports/suppliers.csv', '/api/exports/audit.csv']) {
      const res = await fetch(`${baseUrl}${p}`, { headers: { Authorization: `Bearer ${ADM_KEY}` } });
      assert.equal(res.status, 200);
      const bytes = new Uint8Array(await res.arrayBuffer());
      assert.deepEqual([bytes[0], bytes[1], bytes[2]], [0xef, 0xbb, 0xbf]);
    }
  });

  await t.test('32. XSS-Safe Printable A4 HTML Assurance Pack Escapes Malicious Strings', async () => {
    await apiReq(baseUrl, 'POST', '/api/entities', {
      body: {
        id: 'ent_xss_test',
        name: '<script>alert("xss")</script> SafeCorp',
        country: 'US',
        marketBoundary: 'US',
      },
    });
    const r = await apiReq(baseUrl, 'GET', '/api/exports/assurance-report.html?entityId=ent_xss_test&period=FY2026');
    assert.equal(r.status, 200);
    assert.ok(!r.text.includes('<script>alert("xss")</script>'));
    assert.ok(r.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('33. Prometheus /metrics Exposition & Forensic JSON Bundle', async () => {
    const m = await apiReq(baseUrl, 'GET', '/metrics', { apiKey: null });
    assert.equal(m.status, 200);
    assert.match(m.text, /esgforge_emissions_grams\{entity="ent_us_hq",scope="scope2_market"\}/);
    assert.match(m.text, /esgforge_csrd_readiness_bps\{entity="ent_us_hq"\}/);

    const f = await apiReq(baseUrl, 'GET', '/api/exports/forensic-bundle?entityId=ent_us_hq&period=FY2026');
    assert.equal(f.status, 200);
    assert.equal(f.json.auditChainVerification.valid, true);
    assert.equal(f.json.entities.length, 1);
  });

  await t.test('34. SHA-256 Audit Chain Integrity & Tamper Detection', async () => {
    const a1 = await apiReq(baseUrl, 'GET', '/api/audit');
    assert.equal(a1.status, 200);
    assert.equal(a1.json.verification.valid, true);

    // Mutate audit entry in memory and verify tamper detection triggers
    const savedAction = server.store.getState().auditLog[0].action;
    server.store.getState().auditLog[0].action = 'tampered.action';
    const a2 = await apiReq(baseUrl, 'GET', '/api/audit');
    assert.equal(a2.json.verification.valid, false);
    assert.equal(a2.json.verification.reason, 'HASH_TAMPER_DETECTED');
    server.store.getState().auditLog[0].action = savedAction;
  });

  await t.test('35. Official SDK ESGForgeClient & Express requireEsgComplianceGate (200 vs 451)', async () => {
    const client = new ESGForgeClient({ baseUrl, apiKey: ADM_KEY });
    const inv = await client.getInventorySummary('ent_us_hq', 'FY2026');
    assert.equal(inv.entityId, 'ent_us_hq');

    // Passing entity -> next() called
    const passMw = requireEsgComplianceGate({ client, entityId: 'ent_us_hq', minReadinessBps: 7500, requireAssuredLock: true });
    let nextCalled = false;
    const reqPass = {};
    await passMw(reqPass, {}, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(reqPass.esgGate.allowed, true);

    // Blocked entity (ent_eu_gmbh has >=5% base year trigger) -> HTTP 451!
    const failMw = requireEsgComplianceGate({ client, entityId: 'ent_eu_gmbh', minReadinessBps: 7500 });
    let capturedStatus = 0;
    const mockRes = {
      status(code) {
        capturedStatus = code;
        return { json() {} };
      },
    };
    await failMw({}, mockRes, () => {
      throw new Error('Should not invoke next() on blocked entity');
    });
    assert.equal(capturedStatus, 451);
  });

  await t.test('36. Official SDK esgForgeWebhookMiddleware Verifies Valid & Rejects Forged Signatures', async () => {
    const mw = esgForgeWebhookMiddleware({ secrets: [rotatedWebhookSecret, createdWebhookSecret] });
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify({ event: 'activity.recorded' });
    const sig = crypto.createHmac('sha256', rotatedWebhookSecret).update(`${ts}.${rawBody}`).digest('hex');

    let passed = false;
    mw({ headers: { 'x-esgforge-signature': `t=${ts},v1=${sig}` }, rawBody }, {}, () => {
      passed = true;
    });
    assert.equal(passed, true);

    let rejected = 0;
    mw(
      { headers: { 'x-esgforge-signature': `t=${ts},v1=deadbeef` }, rawBody },
      { status: (c) => ({ json: () => { rejected = c; } }) },
      () => {}
    );
    assert.equal(rejected, 401);
  });

  await t.test('37. Official Async CLI: calc, status & verify-cert', async () => {
    const cliPath = path.resolve(__dirname, '..', 'bin', 'esgforge.js');

    const c = await execFileAsync(process.execPath, [cliPath, 'calc', '--factor', 'S2_GRID_US_CAMX', '--qty', '10000']);
    const cJson = JSON.parse(c.stdout);
    assert.equal(cJson.grams, 2260000);
    assert.equal(cJson.tonnes, '2.260');

    const s = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--api-key', ADM_KEY, '--entity', 'ent_us_hq']);
    const sJson = JSON.parse(s.stdout);
    assert.equal(sJson.entityId, 'ent_us_hq');

    const v = await execFileAsync(process.execPath, [cliPath, 'verify-cert', '--url', baseUrl, '--token', mintedEsgg1, '--prefix', 'ESGG1']);
    const vJson = JSON.parse(v.stdout);
    assert.equal(vJson.valid, true);
  });

  await t.test('38. Official Async CLI: rfp-gate Exits 0 on READY & Exits 2 on BLOCKED', async () => {
    const cliPath = path.resolve(__dirname, '..', 'bin', 'esgforge.js');

    const ok = await execFileAsync(process.execPath, [
      cliPath,
      'rfp-gate',
      '--url',
      baseUrl,
      '--api-key',
      ADM_KEY,
      '--entity',
      'ent_us_hq',
      '--require-lock',
    ]);
    assert.equal(JSON.parse(ok.stdout).allowed, true);

    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'rfp-gate',
        '--url',
        baseUrl,
        '--api-key',
        ADM_KEY,
        '--entity',
        'ent_eu_gmbh',
      ]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 2);
  });

  await t.test('39. Official Async CLI: lint-inventory Exits 0 for US HQ & Exits 2 for Blocked EU Entity', async () => {
    const cliPath = path.resolve(__dirname, '..', 'bin', 'esgforge.js');
    const ok = await execFileAsync(process.execPath, [
      cliPath,
      'lint-inventory',
      '--url',
      baseUrl,
      '--api-key',
      ADM_KEY,
      '--entity',
      'ent_us_hq',
    ]);
    assert.equal(JSON.parse(ok.stdout).status, 'READY');

    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'lint-inventory',
        '--url',
        baseUrl,
        '--api-key',
        ADM_KEY,
        '--entity',
        'ent_eu_gmbh',
      ]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 2);
  });

  await t.test('40. 1-Line Shadow-DOM Sustainability Posture Widget & Public API', async () => {
    const wJs = await apiReq(baseUrl, 'GET', '/widget.js', { apiKey: null });
    assert.equal(wJs.status, 200);
    assert.match(wJs.text, /attachShadow/);

    const wApi = await apiReq(baseUrl, 'GET', '/api/widget/posture?entityId=ent_us_hq&period=FY2026', { apiKey: null });
    assert.equal(wApi.status, 200);
    assert.equal(wApi.json.status, 'READY');
    assert.equal(wApi.json.recCoverageBps, 7500);
  });

  await t.test('41. Strict CSP Hygiene: Zero Inline Scripts, Zero Event Handlers, Zero Inline Styles, Zero innerHTML', async () => {
    const publicDir = path.resolve(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), `${htmlFile} contains inline <script>`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `${htmlFile} contains inline event handler`);
      assert.ok(!/\sstyle\s*=/i.test(content), `${htmlFile} contains inline style attribute`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(publicDir, jsFile), 'utf8');
      assert.ok(!/\.innerHTML\b/.test(content), `${jsFile} uses forbidden innerHTML`);
      assert.ok(!/\beval\s*\(/.test(content), `${jsFile} uses forbidden eval()`);
    }
  });

  await t.test('42. 100% UI-to-API Route Parity Across Studio, Portal & Widget Bundles', async () => {
    const publicDir = path.resolve(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.resolve(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPaths = new Set();

    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(publicDir, f), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-zA-Z0-9_/${}-]+)/g);
      for (const m of matches) {
        const cleaned = m[1].split('?')[0];
        apiPaths.add(cleaned);
      }
    }
    assert.ok(apiPaths.size >= 18, `Expected >=18 UI API routes, found ${apiPaths.size}`);
    for (const route of apiPaths) {
      // Static routes must appear directly in server.js; dynamic template routes check their static prefix
      const prefix = route.includes('${') ? route.split('${')[0] : route;
      assert.ok(
        serverSrc.includes(prefix) || serverSrc.includes(prefix.replace(/\/$/, '')),
        `UI calls ${route} (prefix ${prefix}) which is missing in src/server.js`
      );
    }
  });

  await t.test('43. Public Certificate Verification Endpoint (/api/certificates/verify)', async () => {
    const r = await apiReq(baseUrl, 'POST', '/api/certificates/verify', {
      apiKey: null,
      body: { token: mintedEsgc1 },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
    assert.equal(r.json.prefix, 'ESGC1');
  });

  await t.test('44. AtomicStore Disk Persistence Across Full Server Restart', async () => {
    await server.shutdown();
    server = createServer({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = server.address().port;
    baseUrl = `http://127.0.0.1:${port}`;

    // Verify persisted locks, custom factors, rotated KEK & intact audit chain survived restart!
    const rd = await apiReq(baseUrl, 'GET', '/api/assurance/readiness?entityId=ent_us_hq&period=FY2026');
    assert.equal(rd.status, 200);
    assert.equal(rd.json.periodLocks[0].status, 'LOCKED');
    assert.equal(rd.json.disclosures[0].status, 'CERTIFIED');

    const v = await apiReq(baseUrl, 'GET', '/api/vault/artifacts?entityId=ent_us_hq');
    assert.equal(v.json.activeKekId, 'kek_v2');

    const a = await apiReq(baseUrl, 'GET', '/api/audit');
    assert.equal(a.json.verification.valid, true);
  });
});
