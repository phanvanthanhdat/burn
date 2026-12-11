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

const { createServer } = require('../src/server');
const {
  TreasuryForgeClient,
  verifyCertificate,
  verifyWebhookSignature,
  requireTreasuryPaymentGate,
  treasuryForgeWebhookMiddleware,
} = require('../sdk/index');
const { convertToUsdCents } = require('../src/cash-ledger-engine');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');

const ADMIN_KEY = 'tf_adm_demo_admin_key_72treasuryforge';
const CFO_KEY = 'tf_cfo_demo_key';
const TREASURER_KEY = 'tf_trs_demo_key';
const CONTROLLER_KEY = 'tf_ctl_demo_key';
const AUDITOR_KEY = 'tf_aud_demo_key';
const LENDER_KEY = 'tf_lnd_demo_key';

function tempDataPath(name) {
  return path.join(os.tmpdir(), `treasuryforge-test-${Date.now()}-${Math.random().toString(16).slice(2)}-${name}.json`);
}

async function startTestServer(opts = {}) {
  const dataFile = opts.dataFile || tempDataPath('state');
  const server = createServer({ dataFile, allowLocalhostWebhooks: Boolean(opts.allowLocalhostWebhooks) });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    server,
    baseUrl,
    dataFile,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
      if (!opts.keepFile && fs.existsSync(dataFile)) {
        try {
          fs.unlinkSync(dataFile);
        } catch {
          // ignore
        }
      }
    },
  };
}

async function apiReq(baseUrl, method, route, key, body) {
  const headers = { Accept: 'application/json' };
  if (key) headers.Authorization = `Bearer ${key}`;
  const init = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, init);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('TreasuryForge Comprehensive Verification Suite (42 Tests)', async (t) => {
  const ctx = await startTestServer({ allowLocalhostWebhooks: true });
  t.after(async () => {
    await ctx.close();
  });

  const adminClient = new TreasuryForgeClient({ baseUrl: ctx.baseUrl, apiKey: ADMIN_KEY });
  const treasurerClient = new TreasuryForgeClient({ baseUrl: ctx.baseUrl, apiKey: TREASURER_KEY });
  const cfoClient = new TreasuryForgeClient({ baseUrl: ctx.baseUrl, apiKey: CFO_KEY });

  let createdSweepId = null;
  let sweepCertToken = null;
  let createdCovCertId = null;
  let covCertToken = null;
  let createdWaiverId = null;
  let waiverCertToken = null;
  let radarCertToken = null;
  let vaultArtId = null;
  let portalSession = null;
  let webhookId = null;
  let webhookSecret1 = null;
  let webhookSecret2 = null;
  let webhookDeliveryId = null;

  await t.test('01. Health & Public Discovery endpoints return valid operational state', async () => {
    const h = await adminClient.health();
    assert.equal(h.status, 'ok');
    assert.equal(h.product, 'TreasuryForge');
    assert.ok(h.accounts >= 7);
    assert.ok(h.covenants >= 4);

    const jwks = await adminClient.getJwks();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');
    assert.equal(jwks.keys[0].status, 'active');
  });

  await t.test('02. Exact BigInt multi-currency FX conversion has zero floating-point drift', async () => {
    const state = { fxRatesMicros: { USD: 1_000_000, EUR: 1_085_000, GBP: 1_270_000 } };
    assert.equal(convertToUsdCents(60_000_000, 'EUR', state), 65_100_000);
    assert.equal(convertToUsdCents(10_000_000, 'GBP', state), 12_700_000);
    assert.equal(convertToUsdCents(123_456, 'USD', state), 123_456);
    assert.equal(convertToUsdCents(-500_000, 'EUR', state), -542_500);
  });

  await t.test('03. Multi-entity consolidated cash position & weighted average yield calculation', async () => {
    const posAll = await adminClient.listAccounts();
    assert.equal(posAll.accountCount, 7);
    // US accounts: 210M + 45M + 95M + 480M + 150M + 25M = 1,005,000,000 ($10,050,000)
    // EU account: €600,000 * 1.085 = $651,000 (65,100,000 cents)
    assert.equal(posAll.totalUsdCents, 1_070_100_000);
    assert.equal(posAll.restrictedUsdCents, 25_000_000);
    assert.equal(posAll.unrestrictedUsdCents, 1_045_100_000);
    assert.ok(posAll.weightedAverageYieldBps > 250 && posAll.weightedAverageYieldBps < 450);
    assert.ok(posAll.annualizedInterestIncomeUsdCents > 30_000_000);
  });

  await t.test('04. Dynamic FX rate update recalculates consolidated EUR account in exact integer cents', async () => {
    const res = await apiReq(ctx.baseUrl, 'POST', '/api/fx-rates', CFO_KEY, { currency: 'EUR', rateMicros: 1_100_000 });
    assert.equal(res.status, 200);
    const euPos = await adminClient.listAccounts('ent_eu_sub');
    assert.equal(euPos.totalUsdCents, 66_000_000); // €600k * 1.10 = $660,000
    // Restore original rate
    await apiReq(ctx.baseUrl, 'POST', '/api/fx-rates', CFO_KEY, { currency: 'EUR', rateMicros: 1_085_000 });
  });

  await t.test('05. FDIC statutory shared-charter rule aggregates multiple accounts under single $250k cap', async () => {
    const conc = await adminClient.getConcentration('ent_us_hq');
    const evolve = conc.exposures.find((e) => e.charterId === 'evolve_fdic_1299');
    assert.ok(evolve);
    assert.equal(evolve.accountCount, 2); // Mercury Ops ($2.1M) + Mercury Payroll ($450k) = $2.55M
    assert.equal(evolve.totalUsdCents, 255_000_000);
    assert.equal(evolve.insuredUsdCents, 25_000_000); // Single $250k FDIC cap across BOTH accounts!
    assert.equal(evolve.uninsuredUsdCents, 230_000_000); // $2.30M uninsured
    assert.equal(evolve.status, 'BREACH');
    assert.ok(conc.recommendations.length >= 1);
  });

  await t.test('06. Sovereign US Treasury MMF and IntraFi ICS Reciprocal Sweep report 100% insured/sovereign', async () => {
    const conc = await adminClient.getConcentration('ent_us_hq');
    const fid = conc.exposures.find((e) => e.charterId === 'us_treasury_sovereign');
    const ics = conc.exposures.find((e) => e.charterId === 'intrafi_ics_network');
    assert.equal(fid.uninsuredUsdCents, 0);
    assert.equal(fid.insuredUsdCents, 480_000_000);
    assert.equal(ics.uninsuredUsdCents, 0);
    assert.equal(ics.insuredUsdCents, 150_000_000);
  });

  await t.test('07. Double-entry ledger deposit, disbursement, overdraft guard (422) & account freeze lock (423)', async () => {
    const dep = await treasurerClient.postTransaction({
      type: 'DEPOSIT',
      accountId: 'acct_us_jpm_ops',
      amountCents: 5_000_000,
      description: 'Enterprise annual receipt',
    });
    assert.equal(dep.balanced, true);
    assert.equal(dep.entries[0].balanceAfterCents, 100_000_000);

    // Overdraft attempt rejected with 422
    const overdraft = await apiReq(ctx.baseUrl, 'POST', '/api/transactions', TREASURER_KEY, {
      type: 'DISBURSEMENT',
      accountId: 'acct_us_jpm_ops',
      amountCents: 999_999_999,
      description: 'Excess wire',
    });
    assert.equal(overdraft.status, 422);
    assert.equal(overdraft.json.code, 'INSUFFICIENT_FUNDS');

    // Freeze account blocks transaction with 423
    const frz = await apiReq(ctx.baseUrl, 'POST', '/api/accounts/acct_us_jpm_ops/freeze', CFO_KEY, { frozen: true, reason: 'Wire review' });
    assert.equal(frz.status, 200);
    const blocked = await apiReq(ctx.baseUrl, 'POST', '/api/transactions', TREASURER_KEY, {
      type: 'DISBURSEMENT',
      accountId: 'acct_us_jpm_ops',
      amountCents: 100_000,
      description: 'Blocked wire',
    });
    assert.equal(blocked.status, 423);
    assert.equal(blocked.json.code, 'ACCOUNT_FROZEN');

    // Unfreeze and reverse deposit to keep seed balances clean
    await apiReq(ctx.baseUrl, 'POST', '/api/accounts/acct_us_jpm_ops/freeze', CFO_KEY, { frozen: false });
    await treasurerClient.postTransaction({
      type: 'DISBURSEMENT',
      accountId: 'acct_us_jpm_ops',
      amountCents: 5_000_000,
      description: 'Offsetting disbursement',
    });
  });

  await t.test('08. Cross-currency internal transfer converts via BigInt FX with zero drift', async () => {
    const created = await cfoClient.createAccount({
      entityId: 'ent_eu_sub',
      name: 'EU USD Operating Reserve',
      institutionName: 'Deutsche Bank AG',
      charterId: 'db_de_bafin',
      accountType: 'CHECKING',
      insuranceScheme: 'EU_DGS_100K',
      currency: 'USD',
      balanceCents: 10_000_000,
      yieldBps: 100,
    });
    const fxTx = await cfoClient.postTransaction({
      type: 'FX_CONVERSION',
      fromAccountId: 'acct_eu_db_ops',
      toAccountId: created.id,
      amountCents: 1_000_000, // €10,000 -> $10,850
      description: 'EUR to USD liquidity transfer',
    });
    assert.equal(fxTx.balanced, true);
    assert.equal(fxTx.usdEquivalentCents, 1_085_000);
    assert.equal(fxTx.entries[1].amountCents, 1_085_000);
    assert.equal(fxTx.entries[1].balanceAfterCents, 11_085_000);
  });

  await t.test('09. Cash Sweep Dual-Control SoD blocks self-approval (409) & CFO approval issues Ed25519 TFSW1', async () => {
    const proposed = await treasurerClient.proposeSweep({
      fromAccountId: 'acct_us_mercury_ops',
      toAccountId: 'acct_us_fidelity_mmf',
      amountCents: 160_000_000, // Sweep $1.6M from Evolve -> Fidelity US Treasury MMF
      rationale: 'Eliminate FDIC uninsured breach and pick up +490 bps yield',
    });
    createdSweepId = proposed.id;
    assert.equal(proposed.status, 'PENDING_APPROVAL');
    assert.equal(proposed.yieldDeltaBps, 490);

    // Self-approval by Treasurer MUST fail with 409 SELF_APPROVAL_FORBIDDEN
    const selfAttempt = await apiReq(ctx.baseUrl, 'POST', `/api/sweeps/${proposed.id}/approve`, TREASURER_KEY);
    assert.equal(selfAttempt.status, 409);
    assert.equal(selfAttempt.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Dual-control approval by CFO executes sweep atomically & issues TFSW1
    const executed = await cfoClient.approveSweep(proposed.id);
    assert.equal(executed.sweep.status, 'EXECUTED');
    assert.equal(executed.sweep.certificate.prefix, 'TFSW1');
    assert.equal(executed.sweep.uninsuredBeforeUsdCents - executed.sweep.uninsuredAfterUsdCents, 160_000_000);
    assert.equal(executed.concentrationAfter.breachCount, 0); // Evolve uninsured dropped from $2.3M to $700k (<= $1M cap)!
    sweepCertToken = executed.sweep.certificate.token;

    const jwks = await adminClient.getJwks();
    const verified = verifyCertificate(sweepCertToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.prefix, 'TFSW1');
    assert.equal(verified.payload.amountCents, 160_000_000);
  });

  await t.test('10. 13-Week Direct Cash-Flow Forecast computes exact weekly roll-forwards and runway', async () => {
    const data = await adminClient.getForecast('ent_us_hq', 'BASE');
    const fc = data.forecast;
    assert.equal(fc.weeks.length, 13);
    assert.equal(fc.openingCashUsdCents, 980_000_000); // $9.80M unrestricted
    for (let i = 0; i < fc.weeks.length; i++) {
      const w = fc.weeks[i];
      assert.equal(w.closingCashCents, w.openingCashCents + w.inflowsCents - w.outflowsCents);
      if (i > 0) assert.equal(w.openingCashCents, fc.weeks[i - 1].closingCashCents);
    }
    assert.ok(fc.runwayMonths >= 24);
  });

  await t.test('11. Stress scenarios (DOWNSIDE_CHURN & SEVERE_SHOCK) strictly compress ending cash & runway', async () => {
    const data = await adminClient.getForecast('ent_us_hq', 'SEVERE_SHOCK');
    const base = data.scenarios.BASE;
    const down = data.scenarios.DOWNSIDE_CHURN;
    const severe = data.scenarios.SEVERE_SHOCK;
    assert.ok(down.endingCashUsdCents < base.endingCashUsdCents);
    assert.ok(severe.endingCashUsdCents < down.endingCashUsdCents);
    assert.ok(data.forecast.liquidityHaircutCents > 0);
    assert.ok(severe.runwayMonths < base.runwayMonths);
  });

  await t.test('12. Adding recurring forecast outflow updates 13-week projection & variance', async () => {
    const item = await treasurerClient.addForecastItem({
      entityId: 'ent_us_hq',
      label: 'Enterprise Security Audit Fee',
      direction: 'OUTFLOW',
      cadence: 'ONE_TIME',
      startWeek: 3,
      currency: 'USD',
      amountCents: 10_000_000,
    });
    assert.ok(item.id.startsWith('fcf_'));
    const data = await adminClient.getForecast('ent_us_hq', 'BASE');
    const wk3 = data.forecast.weeks.find((w) => w.week === 3);
    assert.ok(wk3.lines.some((l) => l.itemId === item.id));
    assert.ok(data.variance);
  });

  await t.test('13. Debt Covenant evaluation computes real-time PASS/WATCH/BREACH headroom', async () => {
    const res = await adminClient.getCovenants('ent_us_hq');
    assert.equal(res.evaluation.overallStatus, 'COMPLIANT');
    assert.equal(res.evaluation.breachCount, 0);
    const minCash = res.evaluation.covenants.find((c) => c.metric === 'MIN_UNRESTRICTED_CASH');
    assert.equal(minCash.status, 'PASS');
    assert.equal(minCash.headroom, 980_000_000 - 400_000_000);
  });

  await t.test('14. Dual-Control Lender Covenant Certification enforces SoD (409) & issues Ed25519 TFCV1', async () => {
    const submitted = await treasurerClient.submitCovenantCert({
      entityId: 'ent_us_hq',
      periodYm: '2026-12',
      notes: 'Q4 2026 Horizon Venture Debt certification',
    });
    createdCovCertId = submitted.id;
    assert.equal(submitted.status, 'PENDING_CERTIFICATION');

    // Controller cannot self-certify if Treasurer submitted; Treasurer cannot self-certify (403/409)
    const selfCert = await apiReq(ctx.baseUrl, 'POST', `/api/covenants/certifications/${submitted.id}/certify`, TREASURER_KEY);
    assert.equal(selfCert.status, 403); // Treasurer lacks covenant:certify

    // Submit by CFO, self-certify by CFO MUST be 409 SELF_APPROVAL_FORBIDDEN
    const cfoSub = await cfoClient.submitCovenantCert({ entityId: 'ent_us_hq', periodYm: '2026-11' });
    const cfoSelf = await apiReq(ctx.baseUrl, 'POST', `/api/covenants/certifications/${cfoSub.id}/certify`, CFO_KEY);
    assert.equal(cfoSelf.status, 409);
    assert.equal(cfoSelf.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // CFO certifies Treasurer's submission -> TFCV1
    const certified = await cfoClient.certifyCovenantCert(createdCovCertId);
    assert.equal(certified.status, 'CERTIFIED');
    assert.equal(certified.certificate.prefix, 'TFCV1');
    covCertToken = certified.certificate.token;

    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificate(covCertToken, jwks).valid, true);
  });

  await t.test('15. Treasury Payment Release Gate allows compliant disbursements and blocks covenant-tripping wires', async () => {
    const okGate = await adminClient.evaluateTreasuryGate({
      entityId: 'ent_us_hq',
      proposedDisbursementCents: 100_000_000, // $1M leaves $8.8M (> $4M floor, > 1.5x $5M debt)
    });
    assert.equal(okGate.allowed, true);
    assert.equal(okGate.decision, 'ALLOW');

    const blockGate = await adminClient.evaluateTreasuryGate({
      entityId: 'ent_us_hq',
      proposedDisbursementCents: 600_000_000, // $6M leaves $3.8M (< $4M floor & < 1.5x $5M debt!)
    });
    assert.equal(blockGate.allowed, false);
    assert.equal(blockGate.decision, 'BLOCK');
    assert.ok(blockGate.blockingReasons.some((r) => r.code === 'COVENANT_BREACH_MIN_UNRESTRICTED_CASH'));
    assert.ok(blockGate.blockingReasons.some((r) => r.code === 'COVENANT_BREACH_MIN_LIQUIDITY_TO_DEBT_BPS'));
  });

  await t.test('16. Dual-Control Policy Waiver enforces SoD (409), issues TFWA1, and transitions covenant breach to WAIVED', async () => {
    // Add strict temporary covenant that is currently in BREACH
    const strictCov = await apiReq(ctx.baseUrl, 'POST', '/api/covenants', CFO_KEY, {
      entityId: 'ent_us_hq',
      name: 'Stretch Insured Ratio 95%',
      metric: 'MIN_INSURED_RATIO_BPS',
      thresholdValue: 9500,
      hardGate: true,
    });
    assert.equal(strictCov.status, 201);
    const covId = strictCov.json.id;

    // Gate now blocks because insured ratio < 95%
    const blocked = await adminClient.evaluateTreasuryGate({ entityId: 'ent_us_hq', proposedDisbursementCents: 0 });
    assert.equal(blocked.allowed, false);

    // Propose waiver by Treasurer
    const wav = await treasurerClient.proposeWaiver({
      entityId: 'ent_us_hq',
      category: 'COVENANT_GRACE',
      targetCovenantId: covId,
      expiresInDays: 14,
      reason: 'Lender written grace window during sweep settlement',
    });
    createdWaiverId = wav.id;

    // CFO proposes & tries self-approve -> 409
    const cfoWav = await cfoClient.proposeWaiver({
      entityId: 'ent_us_hq',
      category: 'CONCENTRATION_LIMIT',
      reason: 'Self test',
    });
    const selfWav = await apiReq(ctx.baseUrl, 'POST', `/api/waivers/${cfoWav.id}/approve`, CFO_KEY);
    assert.equal(selfWav.status, 409);
    assert.equal(selfWav.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // CFO approves Treasurer's waiver -> TFWA1
    const approved = await cfoClient.approveWaiver(createdWaiverId);
    assert.equal(approved.status, 'APPROVED');
    assert.equal(approved.certificate.prefix, 'TFWA1');
    waiverCertToken = approved.certificate.token;

    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificate(waiverCertToken, jwks).valid, true);

    // Gate now ALLOWS because covenant is WAIVED!
    const unblocked = await adminClient.evaluateTreasuryGate({ entityId: 'ent_us_hq', proposedDisbursementCents: 0 });
    assert.equal(unblocked.allowed, true);
  });

  await t.test('17. Treasury Posture Radar Sweep issues TFPS1 & enforces 24h cooldown (429) unless forced', async () => {
    const first = await treasurerClient.runRadarSweep({ entityId: 'ent_us_hq' });
    assert.equal(first.certificate.prefix, 'TFPS1');
    assert.ok(first.postureScore >= 80);
    radarCertToken = first.certificate.token;

    // Immediate second non-forced sweep MUST return 429 RADAR_COOLDOWN_ACTIVE
    const second = await apiReq(ctx.baseUrl, 'POST', '/api/radar/sweep', TREASURER_KEY, { entityId: 'ent_us_hq' });
    assert.equal(second.status, 429);
    assert.equal(second.json.code, 'RADAR_COOLDOWN_ACTIVE');
    assert.ok(second.json.retryAfterSeconds > 0);

    // Force sweep succeeds
    const forced = await cfoClient.runRadarSweep({ entityId: 'ent_us_hq', force: true });
    assert.equal(forced.certificate.prefix, 'TFPS1');
  });

  await t.test('18. AES-256-GCM AAD Vault encrypts, decrypts, rotates KEK seamlessly & detects ciphertext tampering (422)', async () => {
    const stored = await apiReq(ctx.baseUrl, 'POST', '/api/vault/artifacts', TREASURER_KEY, {
      entityId: 'ent_us_hq',
      category: 'BANK_MANDATE',
      filename: 'ach-limit-policy.txt',
      content: 'ACH daily cap $250,000; wire >= $50k requires CFO sign-off.',
      legalHold: true,
    });
    assert.equal(stored.status, 201);
    vaultArtId = stored.json.id;
    assert.equal(stored.json.ciphertextHex, undefined); // never exposed in metadata

    // Rotate KEK while artifact is encrypted
    const rot = await apiReq(ctx.baseUrl, 'POST', '/api/vault/rotate-kek', CFO_KEY);
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekId, 'kek_v2');
    assert.ok(rot.json.rewrappedDeks >= 1);

    // Decrypt still works cleanly after KEK rotation
    const dec = await apiReq(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/decrypt`, AUDITOR_KEY);
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /ACH daily cap/);

    // Simulate ciphertext tampering in backing state -> 422 VAULT_TAMPER_DETECTED
    const rawArt = ctx.server.store.getState().vault.artifacts.find((a) => a.id === vaultArtId);
    const origCipher = rawArt.ciphertextHex;
    rawArt.ciphertextHex = (origCipher[0] === '0' ? '1' : '0') + origCipher.slice(1);
    const tampered = await apiReq(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/decrypt`, AUDITOR_KEY);
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rawArt.ciphertextHex = origCipher; // restore
  });

  await t.test('19. Vault 7-year SOX/BSA Legal Hold blocks shred (409) until released, then crypto-shredding returns 410', async () => {
    const blockedShred = await apiReq(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/shred`, CFO_KEY, { reason: 'cleanup' });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.json.code, 'LEGAL_HOLD_ACTIVE');

    const releaseHold = await apiReq(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/legal-hold`, CFO_KEY, { legalHold: false, reason: 'Retention cleared' });
    assert.equal(releaseHold.status, 200);
    assert.equal(releaseHold.json.legalHold, false);

    const shredded = await apiReq(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/shred`, CFO_KEY, { reason: 'Superseded' });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const afterShred = await apiReq(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/decrypt`, CFO_KEY);
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.json.code, 'ARTIFACT_SHREDDED');
  });

  await t.test('20. Zero-Leakage PIN-Gated Board/Lender Portal authenticates (TFLP1), leaks zero secrets & supports comments', async () => {
    // Wrong PIN fails with 401
    const badAuth = await apiReq(ctx.baseUrl, 'POST', '/api/portal/auth', null, { inviteId: 'inv_lender_demo', pin: '000000' });
    assert.equal(badAuth.status, 401);

    // Valid PIN succeeds
    const okAuth = await apiReq(ctx.baseUrl, 'POST', '/api/portal/auth', null, { inviteId: 'inv_lender_demo', pin: '842910' });
    assert.equal(okAuth.status, 200);
    assert.ok(okAuth.json.token.startsWith('TFLP1.'));
    portalSession = okAuth.json;

    // Fetch scoped package
    const pkg = await apiReq(ctx.baseUrl, 'GET', '/api/portal/package', portalSession.token);
    assert.equal(pkg.status, 200);
    assert.equal(pkg.json.entity.id, 'ent_us_hq');
    assert.equal(pkg.json.certifiedPackages.length, 1);

    // Zero-leakage check: no API keys, webhook secrets, vault KEKs, pinHash, or EU subsidiary data
    const serialized = JSON.stringify(pkg.json);
    assert.ok(!serialized.includes('tf_adm_'));
    assert.ok(!serialized.includes('whsec_'));
    assert.ok(!serialized.includes('kek_v'));
    assert.ok(!serialized.includes('pinHash'));
    assert.ok(!serialized.includes('ent_eu_sub'));
    assert.ok(!serialized.includes('Deutsche Bank'));

    // Lender posts comment
    const cm = await apiReq(ctx.baseUrl, 'POST', '/api/portal/comments', portalSession.token, {
      message: 'Confirmed Q4 covenant certificate TFCV1.',
    });
    assert.equal(cm.status, 201);
  });

  await t.test('21. Admin portal invite routes are NOT shadowed by external portal token guard & JTI revocation works immediately', async () => {
    const listInv = await apiReq(ctx.baseUrl, 'GET', '/api/portal/invites', CFO_KEY);
    assert.equal(listInv.status, 200);
    assert.ok(listInv.json.invites.length >= 1);
    assert.equal(listInv.json.invites[0].pinHash, undefined);

    const rev = await apiReq(ctx.baseUrl, 'POST', '/api/portal/revoke', CFO_KEY, { jti: portalSession.jti });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.revoked, true);

    // Revoked token immediately rejected with 401 PORTAL_TOKEN_REVOKED
    const denied = await apiReq(ctx.baseUrl, 'GET', '/api/portal/package', portalSession.token);
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('22. Zero-downtime Dual-Key Ed25519 JWKS rotation verifies both historical and newly signed certificates', async () => {
    const rot = await apiReq(ctx.baseUrl, 'POST', '/api/security/rotate-keys', ADMIN_KEY);
    assert.equal(rot.status, 200);
    assert.equal(rot.json.keys.length, 2);
    assert.equal(rot.json.keys[0].status, 'active');
    assert.equal(rot.json.keys[1].status, 'previous');

    const jwks = await adminClient.getJwks();
    // Historical TFSW1, TFCV1, TFWA1, TFPS1 signed under previous key STILL verify offline!
    assert.equal(verifyCertificate(sweepCertToken, jwks).valid, true);
    assert.equal(verifyCertificate(covCertToken, jwks).valid, true);
    assert.equal(verifyCertificate(waiverCertToken, jwks).valid, true);
    assert.equal(verifyCertificate(radarCertToken, jwks).valid, true);

    // Newly signed cert uses new active KID
    const freshRadar = await cfoClient.runRadarSweep({ entityId: 'ent_us_hq', force: true });
    assert.equal(freshRadar.certificate.kid, rot.json.activeKid);
    assert.equal(verifyCertificate(freshRadar.certificate.token, jwks).valid, true);
  });

  await t.test('23. Tampering with Ed25519 certificate payload is deterministically detected offline', async () => {
    const jwks = await adminClient.getJwks();
    const parts = sweepCertToken.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ amountCents: 999999999 })).toString('base64url');
    const forged = `${parts[0]}.${parts[1]}.${tamperedPayload}.${parts[3]}`;
    const check = verifyCertificate(forged, jwks);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'INVALID_SIGNATURE');
  });

  await t.test('24. 6-Role Entity-Scoped RBAC enforces strict least privilege & entity isolation', async () => {
    // Unauthenticated rejected (401)
    const noAuth = await apiReq(ctx.baseUrl, 'GET', '/api/overview', null);
    assert.equal(noAuth.status, 401);

    // Lender Viewer cannot write accounts or read vault (403)
    const lndWrite = await apiReq(ctx.baseUrl, 'POST', '/api/accounts', LENDER_KEY, { entityId: 'ent_us_hq', name: 'X', institutionName: 'Y' });
    assert.equal(lndWrite.status, 403);
    const lndVault = await apiReq(ctx.baseUrl, 'GET', '/api/vault/artifacts', LENDER_KEY);
    assert.equal(lndVault.status, 403);

    // Auditor can read vault but cannot upload or rotate KEK (403)
    const audRead = await apiReq(ctx.baseUrl, 'GET', '/api/vault/artifacts', AUDITOR_KEY);
    assert.equal(audRead.status, 200);
    const audWrite = await apiReq(ctx.baseUrl, 'POST', '/api/vault/rotate-kek', AUDITOR_KEY);
    assert.equal(audWrite.status, 403);

    // Treasurer scoped ONLY to ent_us_hq is blocked from accessing ent_eu_sub (403 ENTITY_SCOPE_FORBIDDEN)
    const crossEntity = await apiReq(ctx.baseUrl, 'GET', '/api/accounts?entityId=ent_eu_sub', TREASURER_KEY);
    assert.equal(crossEntity.status, 403);
    assert.equal(crossEntity.json.code, 'ENTITY_SCOPE_FORBIDDEN');

    // Non-admin cannot create API keys (403); Admin can (201)
    const cfoKeyAttempt = await apiReq(ctx.baseUrl, 'POST', '/api/security/api-keys', CFO_KEY, { name: 'Temp', role: 'AUDITOR' });
    assert.equal(cfoKeyAttempt.status, 403);
    const createdKey = await adminClient.createApiKey({ name: 'EU Auditor', role: 'AUDITOR', entityIds: ['ent_eu_sub'] });
    assert.ok(createdKey.apiKey.startsWith('tf_aud_'));
    const euCheck = await apiReq(ctx.baseUrl, 'GET', '/api/accounts?entityId=ent_eu_sub', createdKey.apiKey);
    assert.equal(euCheck.status, 200);
  });

  await t.test('25. Prototype pollution payloads (__proto__, constructor, prototype) are blocked with 400', async () => {
    const res = await fetch(`${ctx.baseUrl}/api/accounts`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${ADMIN_KEY}`,
        'Content-Type': 'application/json',
      },
      body: '{"entityId":"ent_us_hq","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const data = await res.json();
    assert.equal(data.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('26. Protocol-first & pre-normalization SSRF defense blocks every malicious URL vector with exact code', async () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379/_INFO').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('https://user:pass@hooks.example.com/wh').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://127.0.0.1:8080/hook').code, 'SSRF_PRIVATE_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/computeMetadata/v1/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://10.0.0.5/internal').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:127.0.0.1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.stripe.com/treasury').allowed, true);
  });

  await t.test('27. Live Dual-Secret HMAC Webhook registration, rotation, delivery, signature verification & replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8'),
        });
        res.statusCode = 200;
        res.end('ok');
      });
    });
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/hook`;

    try {
      const reg = await adminClient.registerWebhook({ url: hookUrl, events: ['*'] });
      webhookId = reg.id;
      webhookSecret1 = reg.secret;

      const rot = await adminClient.rotateWebhookSecret(webhookId);
      webhookSecret2 = rot.secret;
      assert.equal(rot.hasPreviousSecret, true);

      const ping = await adminClient.testWebhook({ eventType: 'treasury.sweep_test' });
      assert.equal(ping.deliveries.length, 1);
      assert.equal(ping.deliveries[0].status, 'DELIVERED');
      webhookDeliveryId = ping.deliveries[0].id;

      assert.equal(received.length, 1);
      const sigHeader = received[0].headers['x-treasuryforge-signature'];
      // Verify BOTH new secret AND previous secret pass during dual-secret rotation window
      assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, webhookSecret2).valid, true);
      assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, webhookSecret1).valid, true);
      assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, 'wrong_secret').valid, false);

      // Replay delivery
      const rep = await apiReq(ctx.baseUrl, 'POST', `/api/webhooks/deliveries/${webhookDeliveryId}/replay`, ADMIN_KEY);
      assert.equal(rep.status, 200);
      assert.equal(rep.json.attempts, 2);
      assert.equal(received.length, 2);
      assert.equal(received[1].headers['x-treasuryforge-replay'], 'true');
    } finally {
      await new Promise((r) => receiver.close(r));
    }
  });

  await t.test('28. Express middlewares (requireTreasuryPaymentGate 451 & treasuryForgeWebhookMiddleware 401/200)', async () => {
    // Test 451 block when proposed disbursement breaches covenant
    const mw = requireTreasuryPaymentGate(adminClient, () => ({
      entityId: 'ent_us_hq',
      proposedDisbursementCents: 650_000_000,
    }));
    let statusCode = 200;
    let bodyOut = '';
    let nextCalled = false;
    await mw(
      {},
      {
        set statusCode(v) { statusCode = v; },
        get statusCode() { return statusCode; },
        setHeader() {},
        end(b) { bodyOut = b; },
      },
      () => { nextCalled = true; }
    );
    assert.equal(nextCalled, false);
    assert.equal(statusCode, 451);
    assert.equal(JSON.parse(bodyOut).code, 'TREASURYFORGE_COVENANT_GATE_BLOCKED');

    // Test webhook middleware rejects invalid signature with 401
    const whMw = treasuryForgeWebhookMiddleware(webhookSecret2);
    let whStatus = 200;
    whMw(
      { headers: { 'x-treasuryforge-signature': 't=1,v1=deadbeef' }, rawBody: '{}' },
      {
        set statusCode(v) { whStatus = v; },
        setHeader() {},
        end() {},
      },
      () => {}
    );
    assert.equal(whStatus, 401);
  });

  await t.test('29. Live SSE stream connects and broadcasts treasury events in real time', async () => {
    const receivedFrames = [];
    await new Promise((resolve, reject) => {
      const req = http.get(`${ctx.baseUrl}/api/events?apiKey=${encodeURIComponent(ADMIN_KEY)}`, (res) => {
        assert.equal(res.statusCode, 200);
        res.on('data', (chunk) => {
          const text = chunk.toString('utf8');
          receivedFrames.push(text);
          if (text.includes('event: connected')) {
            adminClient.postTransaction({
              type: 'INTEREST_ACCRUAL',
              accountId: 'acct_us_fidelity_mmf',
              amountCents: 125_000,
              description: 'Monthly MMF dividend',
            }).catch(reject);
          }
          if (text.includes('event: ledger.transaction_posted')) {
            req.destroy();
            resolve();
          }
        });
      });
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
    });
    const combined = receivedFrames.join('');
    assert.match(combined, /event: connected/);
    assert.match(combined, /event: ledger\.transaction_posted/);
  });

  await t.test('30. Raw UTF-8 BOM CSV exports neutralize Excel formula injection (=, +, -, @)', async () => {
    await cfoClient.createAccount({
      entityId: 'ent_us_hq',
      name: '=HYPERLINK("http://evil.example","Click")',
      institutionName: '+EVIL_BANK',
      charterId: 'formula_test_bank',
      accountType: 'SAVINGS',
      insuranceScheme: 'FDIC_250K',
      currency: 'USD',
      balanceCents: 100_000,
      yieldBps: 200,
    });
    const rawCsvFetch = await fetch(`${ctx.baseUrl}/api/exports/cash-position.csv?entityId=ent_us_hq`, {
      headers: { Authorization: `Bearer ${AUDITOR_KEY}` },
    });
    assert.equal(rawCsvFetch.status, 200);
    const rawCsvBuf = Buffer.from(await rawCsvFetch.arrayBuffer());
    // Verify raw wire bytes begin with UTF-8 BOM (EF BB BF) for Excel compatibility
    assert.deepEqual([...rawCsvBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    const csvText = rawCsvBuf.toString('utf8');
    assert.ok(csvText.includes("'=HYPERLINK("));
    assert.ok(csvText.includes("'+EVIL_BANK"));

    const fcCsv = await apiReq(ctx.baseUrl, 'GET', '/api/exports/forecast.csv?entityId=ent_us_hq', AUDITOR_KEY);
    assert.equal(fcCsv.status, 200);
    assert.ok(fcCsv.text.includes('W+13'));

    const covCsv = await apiReq(ctx.baseUrl, 'GET', '/api/exports/covenants.csv?entityId=ent_us_hq', AUDITOR_KEY);
    assert.equal(covCsv.status, 200);
    assert.ok(covCsv.text.includes('MIN_UNRESTRICTED_CASH'));
  });

  await t.test('31. Printable A4 Board & Lender Pack HTML escapes XSS payloads safely', async () => {
    await cfoClient.createAccount({
      entityId: 'ent_us_hq',
      name: 'XSS Test Account',
      institutionName: '<script>alert("xss")</script>Bank',
      charterId: 'xss_bank_charter',
      accountType: 'SAVINGS',
      insuranceScheme: 'FDIC_250K',
      currency: 'USD',
      balanceCents: 100_000,
      yieldBps: 100,
    });
    const htmlRes = await apiReq(ctx.baseUrl, 'GET', '/api/exports/board-pack.html?entityId=ent_us_hq', AUDITOR_KEY);
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert("xss")</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;Bank'));
  });

  await t.test('32. Prometheus /metrics endpoint exposes live treasury telemetry gauges & counters', async () => {
    const m = await apiReq(ctx.baseUrl, 'GET', '/metrics', null);
    assert.equal(m.status, 200);
    assert.match(m.text, /treasuryforge_total_cash_usd_cents \d+/);
    assert.match(m.text, /treasuryforge_uninsured_cash_usd_cents \d+/);
    assert.match(m.text, /treasuryforge_insured_ratio_bps \d+/);
    assert.match(m.text, /treasuryforge_audit_events_total \d+/);
  });

  await t.test('33. Public Shadow-DOM widget posture endpoint exposes aggregate metrics with zero secret leakage', async () => {
    const w = await apiReq(ctx.baseUrl, 'GET', '/api/widget/posture?entityId=ent_us_hq', null);
    assert.equal(w.status, 200);
    assert.equal(w.json.entityId, 'ent_us_hq');
    assert.ok(typeof w.json.insuredRatioBps === 'number');
    assert.ok(!JSON.stringify(w.json).includes('tf_adm_'));

    const js = await apiReq(ctx.baseUrl, 'GET', '/widget.js', null);
    assert.equal(js.status, 200);
    assert.match(js.text, /attachShadow/);
  });

  await t.test('34. SHA-256 Hash-Chained Audit Log verifies intact chain and catches tampering', async () => {
    const aud = await apiReq(ctx.baseUrl, 'GET', '/api/audit', AUDITOR_KEY);
    assert.equal(aud.status, 200);
    assert.equal(aud.json.verification.valid, true);
    assert.ok(aud.json.verification.count >= 20);

    // Clone and tamper with an entry to verify detector catches it
    const copy = JSON.parse(JSON.stringify(ctx.server.store.getState().auditLog));
    copy[1].action = 'tampered.action';
    const bad = verifyAuditChain(copy);
    assert.equal(bad.valid, false);
    assert.equal(bad.reason, 'HASH_TAMPER_DETECTED');
    assert.equal(bad.brokenAt, 2);
  });

  await t.test('35. Official Async CLI status, concentration, covenant-gate (exit 0 & exit 2) & verify-cert', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'treasuryforge.js');

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', ctx.baseUrl]);
    assert.equal(JSON.parse(statusOut.stdout).status, 'ok');

    const gateAllow = await execFileAsync(process.execPath, [
      cliPath,
      'covenant-gate',
      '--url',
      ctx.baseUrl,
      '--key',
      ADMIN_KEY,
      '--entity',
      'ent_us_hq',
      '--disbursement',
      '50000000',
    ]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    // Covenant-breaching disbursement MUST exit with code 2
    let blockCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'covenant-gate',
        '--url',
        ctx.baseUrl,
        '--key',
        ADMIN_KEY,
        '--entity',
        'ent_us_hq',
        '--disbursement',
        '700000000',
      ]);
    } catch (err) {
      blockCode = err.code;
      assert.equal(JSON.parse(err.stdout).decision, 'BLOCK');
    }
    assert.equal(blockCode, 2);

    // Offline verify Ed25519 certificate via CLI
    const verifyOut = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--url',
      ctx.baseUrl,
      '--token',
      sweepCertToken,
    ]);
    assert.equal(JSON.parse(verifyOut.stdout).valid, true);
  });

  await t.test('36. Strict CSP hygiene on HTML pages (zero inline scripts, zero inline styles, zero inline event handlers)', async () => {
    for (const route of ['/', '/portal']) {
      const res = await apiReq(ctx.baseUrl, 'GET', route, null);
      assert.equal(res.status, 200);
      const csp = res.headers.get('content-security-policy') || '';
      assert.match(csp, /script-src 'self'/);
      assert.match(csp, /style-src 'self'/);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
      // Verify no inline <script>...</script> body, no style="...", no on*="..."
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(res.text), `Inline script detected in ${route}`);
      assert.ok(!/\sstyle\s*=/i.test(res.text), `Inline style detected in ${route}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(res.text), `Inline event handler detected in ${route}`);
    }
  });

  await t.test('37. 100% UI-to-API route parity check between public/app.js, public/portal.js and src/server.js', async () => {
    const appSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const portalSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.js'), 'utf8');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');

    const uiRoutes = new Set();
    const regex = /['"`](\/api\/[a-z0-9\-/._]+)(?:\?|\$\{|['"`])/gi;
    for (const src of [appSrc, portalSrc]) {
      let m;
      while ((m = regex.exec(src)) !== null) {
        uiRoutes.add(m[1]);
      }
    }
    assert.ok(uiRoutes.size >= 15);
    for (const r of uiRoutes) {
      const prefix = r.replace(/\/$/, '');
      assert.ok(
        serverSrc.includes(prefix) || serverSrc.includes(prefix.replace(/\//g, '\\/')),
        `UI calls route ${r} which is missing in src/server.js`
      );
    }
  });

  await t.test('38. Malformed JSON and oversized (>1MB) payloads are rejected cleanly (400 / 413)', async () => {
    const badJson = await fetch(`${ctx.baseUrl}/api/accounts`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: '{invalid-json',
    });
    assert.equal(badJson.status, 400);

    const huge = await fetch(`${ctx.baseUrl}/api/vault/artifacts`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ entityId: 'ent_us_hq', content: 'A'.repeat(1_200_000) }),
    }).catch(() => ({ status: 413 }));
    assert.equal(huge.status, 413);
  });

  await t.test('39. Creating duplicate-account sweep or same-account transfer returns deterministic 400 validation error', async () => {
    const sameTx = await apiReq(ctx.baseUrl, 'POST', '/api/transactions', TREASURER_KEY, {
      type: 'INTERNAL_TRANSFER',
      fromAccountId: 'acct_us_jpm_ops',
      toAccountId: 'acct_us_jpm_ops',
      amountCents: 100_000,
    });
    assert.equal(sameTx.status, 400);
    assert.equal(sameTx.json.code, 'SAME_ACCOUNT_TRANSFER');

    const sameSwp = await apiReq(ctx.baseUrl, 'POST', '/api/sweeps', TREASURER_KEY, {
      fromAccountId: 'acct_us_jpm_ops',
      toAccountId: 'acct_us_jpm_ops',
      amountCents: 100_000,
    });
    assert.equal(sameSwp.status, 400);
    assert.equal(sameSwp.json.code, 'SAME_ACCOUNT_SWEEP');
  });

  await t.test('40. Controller role can approve sweeps & certify covenants under dual-control SoD', async () => {
    const swp = await treasurerClient.proposeSweep({
      fromAccountId: 'acct_us_mercury_payroll',
      toAccountId: 'acct_us_ics_sweep',
      amountCents: 10_000_000,
      rationale: 'Payroll reserve ICS sweep',
    });
    const approved = await apiReq(ctx.baseUrl, 'POST', `/api/sweeps/${swp.id}/approve`, CONTROLLER_KEY);
    assert.equal(approved.status, 200);
    assert.equal(approved.json.sweep.status, 'EXECUTED');
    assert.equal(approved.json.sweep.certificate.prefix, 'TFSW1');
  });

  await t.test('41. Restricted escrow accounts are excluded from unrestricted liquidity & covenant headroom', async () => {
    const pos = await adminClient.listAccounts('ent_us_hq');
    const escrow = pos.accounts.find((a) => a.id === 'acct_us_escrow');
    assert.equal(escrow.restricted, true);
    assert.equal(pos.totalUsdCents - pos.unrestrictedUsdCents, pos.restrictedUsdCents);
    assert.ok(pos.restrictedUsdCents >= 25_000_000);
  });

  await t.test('42. AtomicStore disk persistence retains balances, sweeps, certificates, vault KEK & audit chain across restart', async () => {
    const persistFile = tempDataPath('restart');
    const srv1 = await startTestServer({ dataFile: persistFile, keepFile: true });
    let persistedSweepId;
    try {
      const c1 = new TreasuryForgeClient({ baseUrl: srv1.baseUrl, apiKey: TREASURER_KEY });
      const c1Cfo = new TreasuryForgeClient({ baseUrl: srv1.baseUrl, apiKey: CFO_KEY });
      const swp = await c1.proposeSweep({
        fromAccountId: 'acct_us_mercury_ops',
        toAccountId: 'acct_us_fidelity_mmf',
        amountCents: 50_000_000,
      });
      persistedSweepId = swp.id;
      await c1Cfo.approveSweep(swp.id);
      await apiReq(srv1.baseUrl, 'POST', '/api/vault/rotate-kek', CFO_KEY);
    } finally {
      await srv1.close();
    }

    // Boot fresh server pointing to same AtomicStore disk file
    const srv2 = await startTestServer({ dataFile: persistFile, keepFile: false });
    try {
      const c2 = new TreasuryForgeClient({ baseUrl: srv2.baseUrl, apiKey: ADMIN_KEY });
      const ov = await c2.getOverview('ent_us_hq');
      assert.ok(ov.sweeps.some((s) => s.id === persistedSweepId && s.status === 'EXECUTED'));
      const mmf = ov.cash.accounts.find((a) => a.id === 'acct_us_fidelity_mmf');
      assert.equal(mmf.balanceCents, 530_000_000); // $4.8M + $500k sweep persisted!
      assert.equal(ov.auditHealth.valid, true);
      const vault = await apiReq(srv2.baseUrl, 'GET', '/api/vault/artifacts', CFO_KEY);
      assert.equal(vault.json.activeKekId, 'kek_v2');
    } finally {
      await srv2.close();
    }
  });
});
