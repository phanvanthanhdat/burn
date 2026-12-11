'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createServer } = require('../src/server');
const { verifyAuditChain } = require('../src/security');
const {
  TransferForgeClient,
  verifyLocalFileCert,
  verifyBenchmarkCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireTransferPricingCompliant,
  transferForgeWebhookMiddleware,
} = require('../sdk/index');

const ADMIN_KEY = 'tp_adm_demo_master_key_0001';
const DIR_KEY = 'tp_dir_demo_taxdir_key_0002';
const CTL_KEY = 'tp_ctl_demo_controller_key_0003';
const ANL_KEY = 'tp_anl_demo_analyst_key_0004';
const AUD_KEY = 'tp_aud_demo_auditor_key_0005';
const VN_OBS_KEY = 'tp_obs_demo_vn_only_key_0006';

describe('TransferForge — 46-Test OECD BEPS Enterprise Verification Suite', () => {
  let server;
  let baseUrl;
  let tmpDir;
  let dataFile;
  let webhookSink;
  let webhookSinkUrl;
  const receivedWebhooks = [];

  async function req(method, reqPath, { key = ADMIN_KEY, token = null, body = undefined } = {}) {
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    else if (key) headers.Authorization = `Bearer ${key}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${baseUrl}${reqPath}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: res.status, headers: res.headers, buf, text, json };
  }

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'transferforge-test-'));
    dataFile = path.join(tmpDir, 'transferforge-state.json');

    webhookSink = http.createServer((sReq, sRes) => {
      const chunks = [];
      sReq.on('data', (c) => chunks.push(c));
      sReq.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        receivedWebhooks.push({
          headers: sReq.headers,
          rawBody,
          json: JSON.parse(rawBody),
        });
        sRes.writeHead(200, { 'Content-Type': 'application/json' });
        sRes.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((resolve) => webhookSink.listen(0, '127.0.0.1', resolve));
    webhookSinkUrl = `http://127.0.0.1:${webhookSink.address().port}/hook`;

    server = createServer({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    if (server) await server.shutdown();
    if (webhookSink) await new Promise((resolve) => webhookSink.close(resolve));
    if (tmpDir && fs.existsSync(tmpDir)) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('01. Health endpoint, Ed25519 JWKS discovery & strict CSP security headers', async () => {
    const h = await req('GET', '/health', { key: null });
    assert.equal(h.status, 200);
    assert.equal(h.json.product, 'TransferForge');
    assert.match(h.headers.get('content-security-policy'), /script-src 'self'/);
    assert.match(h.headers.get('content-security-policy'), /style-src 'self'/);
    assert.equal(h.headers.get('x-frame-options'), 'DENY');
    assert.equal(h.headers.get('x-content-type-options'), 'nosniff');

    const jwks = await req('GET', '/.well-known/transferforge-keys.json', { key: null });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
  });

  it('02. Seeded multi-entity portfolio summary & exact integer-cent tax exposure', async () => {
    const res = await req('GET', '/api/portfolio/summary');
    assert.equal(res.status, 200);
    assert.equal(res.json.entityCount, 4);
    assert.equal(res.json.agreementCount, 4);
    assert.equal(res.json.benchmarkCount, 3);
    assert.equal(res.json.sealedBenchmarksCount, 3);
    assert.equal(res.json.transactionCount, 4);
    assert.equal(res.json.armsLengthCount, 3);
    assert.equal(res.json.outOfRangeCount, 1);
    assert.equal(res.json.complianceScoreBps, 7500);
    assert.ok(res.json.totalTaxExposureUsdCents > 0);
    assert.ok(res.json.totalPenaltyExposureUsdCents > 0);
  });

  it('03. Public posture badge endpoint leaks zero sensitive keys or secrets', async () => {
    const res = await req('GET', '/api/public/posture', { key: null });
    assert.equal(res.status, 200);
    assert.equal(res.json.product, 'TransferForge');
    assert.equal(res.json.entityCount, 4);
    assert.equal(res.text.includes('keyHex'), false);
    assert.equal(res.text.includes('privateKeyPem'), false);
    assert.equal(res.text.includes('portalHmacSecret'), false);
  });

  it('04. OECD BEPS Action 13 Country-by-Country Reporting (CbCR) Table 1 aggregation', async () => {
    const res = await req('GET', '/api/cbcr?period=2026-Q3');
    assert.equal(res.status, 200);
    assert.equal(res.json.jurisdictionCount, 4);
    assert.equal(res.json.cbcrFilingMandatory, false); // $36.1M < $810M threshold
    const vn = res.json.jurisdictions.find((j) => j.country === 'VN');
    assert.ok(vn);
    assert.equal(vn.regime, 'Decree 132/2020/ND-CP (Form 01/GDLK)');
    assert.equal(vn.relatedPartyRevenueUsdCents, 65100000); // $651,000 exact Cost+8.5%
  });

  it('05. Exact integer-bps OECD Interquartile Range (IQR) engine & screening', async () => {
    const res = await req('POST', '/api/benchmarks/iqr-preview', {
      body: {
        comparables: [
          { name: 'A', pliBps: 500, accepted: true },
          { name: 'B', pliBps: 700, accepted: true },
          { name: 'C', pliBps: 900, accepted: true },
          { name: 'D', pliBps: 1100, accepted: true },
          { name: 'E', pliBps: 1300, accepted: true },
          { name: 'Rejected Captive', pliBps: 100, accepted: false },
        ],
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.acceptedCount, 5);
    assert.equal(res.json.rejectedCount, 1);
    assert.equal(res.json.minBps, 500);
    assert.equal(res.json.q1Bps, 700);
    assert.equal(res.json.medianBps, 900);
    assert.equal(res.json.q3Bps, 1100);
    assert.equal(res.json.maxBps, 1300);
    assert.equal(res.json.iqrSpreadBps, 400);
    assert.equal(res.json.validForSealing, true);
  });

  it('06. Reject benchmark creation with fewer than 3 accepted comparables (422)', async () => {
    const res = await req('POST', '/api/benchmarks', {
      key: ANL_KEY,
      body: {
        title: 'Insufficient Comparables Study',
        method: 'COST_PLUS',
        comparables: [
          { name: 'Only 1', pliBps: 800, accepted: true },
          { name: 'Only 2', pliBps: 900, accepted: true },
        ],
      },
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.code, 'INSUFFICIENT_COMPARABLES');
  });

  it('07. Benchmark creation + Strict SoD Dual-Control TPBM1 Sealing + Offline Ed25519 Verification', async () => {
    const createRes = await req('POST', '/api/benchmarks', {
      key: ANL_KEY,
      body: {
        title: 'SG Shared Services Cost-Plus Study 2026',
        method: 'COST_PLUS',
        comparables: [
          { name: 'Comp 1', pliBps: 520, accepted: true },
          { name: 'Comp 2', pliBps: 640, accepted: true },
          { name: 'Comp 3', pliBps: 760, accepted: true },
          { name: 'Comp 4', pliBps: 880, accepted: true },
        ],
      },
    });
    assert.equal(createRes.status, 201);
    const bmId = createRes.json.id;
    assert.equal(createRes.json.status, 'DRAFT');

    // Analyst lacks benchmark:seal role -> 403
    const forbidRes = await req('POST', `/api/benchmarks/${bmId}/seal`, { key: ANL_KEY, body: {} });
    assert.equal(forbidRes.status, 403);

    // Self-seal SoD violation test: Tax Director creates a study and tries to self-seal -> 409
    const selfStudy = await req('POST', '/api/benchmarks', {
      key: DIR_KEY,
      body: {
        title: 'Self Seal Attempt Study',
        method: 'COST_PLUS',
        comparables: [
          { name: 'C1', pliBps: 600, accepted: true },
          { name: 'C2', pliBps: 700, accepted: true },
          { name: 'C3', pliBps: 800, accepted: true },
        ],
      },
    });
    const sodFail = await req('POST', `/api/benchmarks/${selfStudy.json.id}/seal`, { key: DIR_KEY, body: {} });
    assert.equal(sodFail.status, 409);
    assert.equal(sodFail.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent Tax Director seals Analyst's study -> 200 TPBM1
    const sealRes = await req('POST', `/api/benchmarks/${bmId}/seal`, { key: DIR_KEY, body: { notes: 'Verified' } });
    assert.equal(sealRes.status, 200);
    assert.equal(sealRes.json.status, 'SEALED');
    assert.match(sealRes.json.sealCert.token, /^TPBM1\./);

    const jwks = (await req('GET', '/.well-known/transferforge-keys.json', { key: null })).json;
    const verified = verifyBenchmarkCert(sealRes.json.sealCert.token, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.benchmarkId, bmId);
  });

  it('08. Register new Singapore entity & update exact micro-USD FX rate', async () => {
    const ent = await req('POST', '/api/entities', {
      key: DIR_KEY,
      body: {
        id: 'ent_sg_hub',
        name: 'CloudScale APAC Hub Pte Ltd',
        country: 'SG',
        functionalProfile: 'SHARED_SERVICES',
        currency: 'SGD',
        citRateBps: 1700,
        headcount: 18,
      },
    });
    assert.equal(ent.status, 201);
    assert.equal(ent.json.country, 'SG');

    const fx = await req('POST', '/api/fx-rates', {
      key: DIR_KEY,
      body: { currency: 'SGD', fxToUsdMicros: 750000 },
    });
    assert.equal(fx.status, 200);
    assert.equal(fx.json.fxToUsdMicros, 750000);
  });

  it('09. Zero-eval Agreement Linter catches self-dealing, DEMPE mismatch, and out-of-IQR rates (409)', async () => {
    const lintRes = await req('POST', '/api/agreements/lint', {
      body: {
        providerEntityId: 'ent_vn_rd',
        recipientEntityId: 'ent_vn_rd',
        txType: 'IP_ROYALTY',
        method: 'CUP_ROYALTY',
        contractedRateBps: 2500, // outside [1200, 1600]
        benchmarkId: 'bm_global_ip_royalty_2026',
      },
    });
    assert.equal(lintRes.status, 200);
    assert.equal(lintRes.json.valid, false);
    const codes = lintRes.json.issues.map((i) => i.code);
    assert.ok(codes.includes('SELF_DEALING_FORBIDDEN'));
    assert.ok(codes.includes('DEMPE_IP_OWNER_MISMATCH'));
    assert.ok(codes.includes('CONTRACT_RATE_OUTSIDE_IQR'));

    const createBlocked = await req('POST', '/api/agreements', {
      body: {
        providerEntityId: 'ent_vn_rd',
        recipientEntityId: 'ent_vn_rd',
        txType: 'IP_ROYALTY',
        method: 'CUP_ROYALTY',
        contractedRateBps: 2500,
        benchmarkId: 'bm_global_ip_royalty_2026',
      },
    });
    assert.equal(createBlocked.status, 409);
    assert.equal(createBlocked.json.code, 'AGREEMENT_LINT_FAILED');
  });

  it('10. Exact integer-cent Cost-Plus & Treaty WHT calculation on new transaction', async () => {
    const res = await req('POST', '/api/transactions', {
      key: ANL_KEY,
      body: {
        period: '2026-Q4',
        agreementId: 'agr_vn_us_rd',
        currency: 'USD',
        baseCents: 10000000, // $100,000.00 cost base -> +8.50% = $108,500.00 billed; 5% WHT = $5,425.00
        description: 'Q4 VN R&D Cost-Plus Test',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.billedUsdCents, 10850000);
    assert.equal(res.json.actualPliBps, 850);
    assert.equal(res.json.whtUsdCents, 542500);
    assert.equal(res.json.netCashPayableUsdCents, 10307500);
    assert.equal(res.json.benchmarkEval.verdict, 'ARMS_LENGTH');
  });

  it('11. Multilateral bilateral netting offsets US<->IE royalty vs shared services accurately', async () => {
    const elim = await req('GET', '/api/eliminations?period=2026-Q3');
    assert.equal(elim.status, 200);
    // US->IE royalty is $392,000 (0% WHT); IE->US mgmt is $108,000 (0% WHT) -> net wire IE->US = $284,000; savings = $216,000!
    const usIePair = elim.json.nettingSettlements.find(
      (n) =>
        (n.payerEntityId === 'ent_ie_emea' && n.payeeEntityId === 'ent_us_hq') ||
        (n.payerEntityId === 'ent_us_hq' && n.payeeEntityId === 'ent_ie_emea')
    );
    assert.ok(usIePair);
    assert.equal(usIePair.payerEntityId, 'ent_ie_emea');
    assert.equal(usIePair.payeeEntityId, 'ent_us_hq');
    assert.equal(usIePair.grossPairCashUsdCents, 50000000); // $500k gross cash legs
    assert.equal(usIePair.netWireTransferUsdCents, 28400000); // $284k net wire
    assert.equal(usIePair.nettingSavingsUsdCents, 21600000); // $216k wire/FX saved
  });

  it('12. Zero-Drift Consolidation Elimination JEs strictly balance Debits == Credits', async () => {
    const elim = await req('GET', '/api/eliminations?period=2026-Q3');
    assert.equal(elim.status, 200);
    assert.equal(elim.json.zeroDrift, true);
    assert.equal(elim.json.totalDebitsUsdCents, elim.json.totalCreditsUsdCents);
    assert.ok(elim.json.journalEntries.length >= 9);
  });

  it('13. Intercompany elimination drift detection blocks period close gate', async () => {
    const driftTx = await req('POST', '/api/transactions', {
      key: CTL_KEY,
      body: {
        period: '2026-Q4',
        agreementId: 'agr_us_ie_royalty',
        currency: 'USD',
        baseCents: 10000000,
        billedCents: 1400000,
        recipientBookedCents: 1350000, // $500 unbooked mismatch -> drift!
        description: 'Mismatched counterparty booking',
      },
    });
    assert.equal(driftTx.status, 201);
    assert.equal(driftTx.json.eliminationDriftUsdCents, 50000);

    const elim = await req('GET', '/api/eliminations?period=2026-Q4');
    assert.equal(elim.json.zeroDrift, false);
    assert.ok(elim.json.deficiencies.some((d) => d.code === 'INTERCOMPANY_ELIMINATION_DRIFT'));

    const gate = await req('POST', '/api/gate/evaluate', { body: { period: '2026-Q4' } });
    assert.equal(gate.json.decision, 'BLOCK');

    // Fix drift via true-up alignment
    const fixed = await req('POST', `/api/transactions/${driftTx.json.id}/true-up`, {
      key: CTL_KEY,
      body: { reason: 'Reconcile counterparty booking' },
    });
    assert.equal(fixed.status, 200);
    assert.equal(fixed.json.transaction.eliminationDriftUsdCents, 0);
  });

  it('14. Close Gate blocks 2026-Q3 while German LRD transaction is out of IQR', async () => {
    const gate = await req('POST', '/api/gate/evaluate', { body: { period: '2026-Q3' } });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'BLOCK');
    assert.equal(gate.json.code, 'TP_GATE_BLOCKED');
    assert.ok(gate.json.reasons.some((r) => r.includes('PLI_BELOW_IQR')));
  });

  it('15. Dual-Control SoD Exception Waiver (TPWA1) clears Close Gate, and Revocation re-blocks it', async () => {
    const wReq = await req('POST', '/api/waivers', {
      key: ANL_KEY,
      body: {
        period: '2026-Q3',
        targetTxId: 'tx_q3_ie_de_lrd_oor',
        oecdBasis: 'OECD_PARA_1_149_MARKET_PENETRATION',
        reason: 'DACH expansion launch year temporary operating margin exception',
      },
    });
    assert.equal(wReq.status, 201);
    const wId = wReq.json.id;

    // Self-approval SoD check: Tax Director creates and tries to self-approve -> 409
    const selfW = await req('POST', '/api/waivers', {
      key: DIR_KEY,
      body: { period: '2026-Q3', reason: 'Self waiver test' },
    });
    const sodBlock = await req('POST', `/api/waivers/${selfW.json.id}/approve`, { key: DIR_KEY, body: {} });
    assert.equal(sodBlock.status, 409);
    assert.equal(sodBlock.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Tax Director approves Analyst's waiver -> TPWA1
    const approved = await req('POST', `/api/waivers/${wId}/approve`, {
      key: DIR_KEY,
      body: { notes: 'Approved for Q3 pending Q4 true-up' },
    });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.status, 'ACTIVE');
    assert.match(approved.json.certificate.token, /^TPWA1\./);

    const jwks = (await req('GET', '/.well-known/transferforge-keys.json', { key: null })).json;
    assert.equal(verifyWaiverCert(approved.json.certificate.token, jwks).valid, true);

    // Gate now ALLOWS 2026-Q3
    const gateAllow = await req('POST', '/api/gate/evaluate', { body: { period: '2026-Q3' } });
    assert.equal(gateAllow.json.decision, 'ALLOW');

    // Revoke waiver -> Gate BLOCKS again
    const rev = await req('POST', `/api/waivers/${wId}/revoke`, {
      key: DIR_KEY,
      body: { reason: 'Proceeding with actual OECD median true-up instead' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');

    const gateReblock = await req('POST', '/api/gate/evaluate', { body: { period: '2026-Q3' } });
    assert.equal(gateReblock.json.decision, 'BLOCK');
  });

  it('16. Automated OECD Median True-Up brings German LRD to 3.60% median & clears tax exposure to $0', async () => {
    const tu = await req('POST', '/api/transactions/tx_q3_ie_de_lrd_oor/true-up', {
      key: CTL_KEY,
      body: { reason: 'Q3 OECD median true-up to 360 bps' },
    });
    assert.equal(tu.status, 200);
    assert.equal(tu.json.applied, true);
    assert.equal(tu.json.transaction.actualPliBps, 360);
    assert.equal(tu.json.transaction.benchmarkEval.verdict, 'ARMS_LENGTH');
    assert.equal(tu.json.transaction.primaryTaxExposureUsdCents, 0);
    assert.equal(tu.json.transaction.penaltyExposureUsdCents, 0);

    const gate = await req('POST', '/api/gate/evaluate', { body: { period: '2026-Q3' } });
    assert.equal(gate.json.decision, 'ALLOW');
  });

  it('17. Dual-Control OECD Local File Certification (TPLC1) enforces Strict SoD & Period Lock (423)', async () => {
    const sub = await req('POST', '/api/local-files/submit', {
      key: CTL_KEY,
      body: { period: '2026-Q3', notes: 'Q3 Local File ready for certification' },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.status, 'PENDING_CERTIFICATION');

    // Controller lacks certify permission -> 403
    const noPerm = await req('POST', '/api/local-files/certify', { key: CTL_KEY, body: { period: '2026-Q3' } });
    assert.equal(noPerm.status, 403);

    // Self-certification SoD check using Admin submitting & certifying Q4
    await req('POST', '/api/local-files/submit', { key: ADMIN_KEY, body: { period: '2026-Q4' } });
    const selfCert = await req('POST', '/api/local-files/certify', { key: ADMIN_KEY, body: { period: '2026-Q4' } });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Tax Director independently certifies & locks 2026-Q3 -> TPLC1
    const certRes = await req('POST', '/api/local-files/certify', {
      key: DIR_KEY,
      body: { period: '2026-Q3', notes: 'OECD Action 13 certified' },
    });
    assert.equal(certRes.status, 200);
    assert.equal(certRes.json.status, 'CERTIFIED_LOCKED');
    assert.match(certRes.json.certificate.token, /^TPLC1\./);

    const jwks = (await req('GET', '/.well-known/transferforge-keys.json', { key: null })).json;
    const ok = verifyLocalFileCert(certRes.json.certificate.token, jwks);
    assert.equal(ok.valid, true);
    assert.equal(ok.payload.period, '2026-Q3');

    // Post-lock mutation into 2026-Q3 is strictly rejected with 423 PERIOD_LOCKED
    const lockedMut = await req('POST', '/api/transactions', {
      key: ADMIN_KEY,
      body: { period: '2026-Q3', agreementId: 'agr_vn_us_rd', baseCents: 1000000 },
    });
    assert.equal(lockedMut.status, 423);
    assert.equal(lockedMut.json.code, 'PERIOD_LOCKED');
  });

  it('18. Global Tax Audit Freeze blocks mutations & Close Gate (423), then cleanly releases', async () => {
    const freezeOn = await req('POST', '/api/governance/freeze', {
      key: DIR_KEY,
      body: { frozen: true, reason: 'IRS §482 Examination Notice' },
    });
    assert.equal(freezeOn.status, 200);
    assert.equal(freezeOn.json.globalAuditFreeze, true);

    const txBlocked = await req('POST', '/api/transactions', {
      key: ADMIN_KEY,
      body: { period: '2026-Q4', agreementId: 'agr_vn_us_rd', baseCents: 500000 },
    });
    assert.equal(txBlocked.status, 423);
    assert.equal(txBlocked.json.code, 'AUDIT_FREEZE_ACTIVE');

    const gateBlocked = await req('POST', '/api/gate/evaluate', { body: { period: '2026-Q3' } });
    assert.equal(gateBlocked.status, 423);
    assert.equal(gateBlocked.json.decision, 'BLOCK');

    const freezeOff = await req('POST', '/api/governance/freeze', {
      key: DIR_KEY,
      body: { frozen: false },
    });
    assert.equal(freezeOff.status, 200);
    assert.equal(freezeOff.json.globalAuditFreeze, false);
  });

  it('19. 24-Hour Cooldown Posture Radar Sweep (TPPS1) enforces 429 cooldown & Admin force override', async () => {
    const r1 = await req('POST', '/api/radar/sweep', { key: DIR_KEY, body: {} });
    assert.equal(r1.status, 201);
    assert.match(r1.json.certificate.token, /^TPPS1\./);

    const jwks = (await req('GET', '/.well-known/transferforge-keys.json', { key: null })).json;
    assert.equal(verifyRadarCert(r1.json.certificate.token, jwks).valid, true);

    // Immediate second call blocked by 24h cooldown (429)
    const r2 = await req('POST', '/api/radar/sweep', { key: DIR_KEY, body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');

    // Admin force override succeeds
    const r3 = await req('POST', '/api/radar/sweep', { key: ADMIN_KEY, body: { force: true } });
    assert.equal(r3.status, 201);
  });

  it('20. Dual-Key Ed25519 JWKS rotation preserves verification of pre-rotation certificates', async () => {
    const lfRes = await req('GET', '/api/local-files');
    const preToken = lfRes.json.localFiles.find((x) => x.period === '2026-Q3').certificate.token;

    const rot = await req('POST', '/api/keys/rotate', { key: ADMIN_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.keys.length, 2);

    const jwks = (await req('GET', '/.well-known/transferforge-keys.json', { key: null })).json;
    assert.equal(verifyLocalFileCert(preToken, jwks).valid, true);

    const verifyApi = await req('POST', '/api/certificates/verify', {
      body: { token: preToken, expectedPrefix: 'TPLC1' },
    });
    assert.equal(verifyApi.status, 200);
    assert.equal(verifyApi.json.valid, true);
  });

  it('21. AES-256-GCM AAD Intercompany Vault: store, decrypt, KEK rotation & 10-year Legal Hold', async () => {
    const stored = await req('POST', '/api/vault/artifacts', {
      key: CTL_KEY,
      body: {
        entityId: 'ent_us_hq',
        agreementId: 'agr_us_ie_royalty',
        period: '2026-Q3',
        category: 'INTERCOMPANY_AGREEMENT',
        filename: 'US-IE-IP-License-2026.txt',
        content: 'CONFIDENTIAL IP ROYALTY LICENSE — 14.00% ARM-LENGTH CUP RATE',
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    const docId = stored.json.id;

    // Rotate KEK and verify re-wrapped DEK still decrypts cleanly
    const rot = await req('POST', '/api/vault/rotate-kek', { key: ADMIN_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekId, 'kek_v2');

    const dec = await req('POST', `/api/vault/artifacts/${docId}/decrypt`, {
      key: DIR_KEY,
      body: { reason: 'Big-4 review' },
    });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /CONFIDENTIAL IP ROYALTY LICENSE/);

    // Legal hold blocks crypto-shredding (409)
    const shredBlocked = await req('POST', `/api/vault/artifacts/${docId}/shred`, { key: DIR_KEY, body: {} });
    assert.equal(shredBlocked.status, 409);
    assert.equal(shredBlocked.json.code, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold -> shred succeeds -> subsequent decrypt returns 410 ARTIFACT_SHREDDED
    const release = await req('POST', `/api/vault/artifacts/${docId}/legal-hold`, {
      key: DIR_KEY,
      body: { legalHold: false, reason: 'Superseded draft' },
    });
    assert.equal(release.status, 200);

    const shredded = await req('POST', `/api/vault/artifacts/${docId}/shred`, { key: DIR_KEY, body: {} });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const gone = await req('POST', `/api/vault/artifacts/${docId}/decrypt`, { key: DIR_KEY, body: {} });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'ARTIFACT_SHREDDED');
  });

  it('22. Vault AES-256-GCM ciphertext tamper detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const stored = await req('POST', '/api/vault/artifacts', {
      key: ADMIN_KEY,
      body: {
        entityId: 'ent_de_lrd',
        agreementId: 'agr_ie_de_lrd',
        filename: 'DE-LRD-Addendum.txt',
        content: 'UNMODIFIED LRD CONTRACT CLAUSE',
      },
    });
    const docId = stored.json.id;
    const rawArt = server.store.getState().vault.artifacts.find((a) => a.id === docId);
    // Flip a byte in ciphertextHex directly to simulate disk tampering
    rawArt.ciphertextHex = (rawArt.ciphertextHex[0] === 'a' ? 'b' : 'a') + rawArt.ciphertextHex.slice(1);

    const tampered = await req('POST', `/api/vault/artifacts/${docId}/decrypt`, { key: ADMIN_KEY, body: {} });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
  });

  it('23. Zero-Leakage PIN-Gated External Tax Auditor Portal (TPAP1): scope isolation, IDR Q&A & JTI revocation', async () => {
    const inv = await req('POST', '/api/portal/invites', {
      key: DIR_KEY,
      body: {
        auditorName: 'Marcus Chen, CPA',
        auditorFirm: 'PwC Global Transfer Pricing',
        period: '2026-Q3',
        entityIds: ['ent_vn_rd'],
        pin: 'VN-AUDIT-2026',
      },
    });
    assert.equal(inv.status, 201);
    const inviteId = inv.json.id;

    // Wrong PIN -> 401
    const badPin = await req('POST', '/api/portal/auth', {
      key: null,
      body: { inviteId, pin: 'WRONG-PIN' },
    });
    assert.equal(badPin.status, 401);

    // Valid PIN -> TPAP1 token
    const auth = await req('POST', '/api/portal/auth', {
      key: null,
      body: { inviteId, pin: 'VN-AUDIT-2026' },
    });
    assert.equal(auth.status, 200);
    assert.match(auth.json.token, /^TPAP1\./);
    const portalToken = auth.json.token;

    // Scoped dossier only returns ent_vn_rd & leaks zero secrets
    const dossier = await req('GET', '/api/portal/dossier', { token: portalToken });
    assert.equal(dossier.status, 200);
    assert.equal(dossier.json.entities.length, 1);
    assert.equal(dossier.json.entities[0].id, 'ent_vn_rd');
    assert.equal(dossier.json.localFileStatus.status, 'CERTIFIED_LOCKED');
    assert.equal(dossier.text.includes('keyHex'), false);
    assert.equal(dossier.text.includes('ent_de_lrd'), false);

    // Auditor submits IDR -> Tax Director answers -> Auditor sees response
    const idr = await req('POST', '/api/portal/idr', {
      token: portalToken,
      body: {
        subject: 'Vietnam Decree 132 Form 01 Confirmation',
        question: 'Please confirm 5% service WHT remittance receipt for Q3 VN->US charge.',
      },
    });
    assert.equal(idr.status, 201);

    const ans = await req('POST', `/api/portal/idr/${idr.json.id}/respond`, {
      key: DIR_KEY,
      body: { response: 'Remitted to HCMC Tax Dept; receipt archived in Vault doc tpdoc_seed_master_rd.' },
    });
    assert.equal(ans.status, 200);
    assert.equal(ans.json.status, 'ANSWERED');

    // Instant JTI revocation -> 401 PORTAL_TOKEN_REVOKED
    const rev = await req('POST', `/api/portal/invites/${inviteId}/revoke`, { key: DIR_KEY, body: {} });
    assert.equal(rev.status, 200);

    const afterRev = await req('GET', '/api/portal/dossier', { token: portalToken });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  it('24. 6-Role Entity-Scoped RBAC isolates ENTITY_OBSERVER strictly to Vietnam subsidiary', async () => {
    // Missing key -> 401
    const noKey = await req('GET', '/api/entities', { key: null });
    assert.equal(noKey.status, 401);

    // VN Observer sees only ent_vn_rd
    const vnEnts = await req('GET', '/api/entities', { key: VN_OBS_KEY });
    assert.equal(vnEnts.status, 200);
    assert.equal(vnEnts.json.entities.length, 1);
    assert.equal(vnEnts.json.entities[0].id, 'ent_vn_rd');

    // VN Observer blocked from querying ent_us_hq (403 ENTITY_SCOPE_FORBIDDEN)
    const crossEnt = await req('GET', '/api/transactions?entityId=ent_us_hq', { key: VN_OBS_KEY });
    assert.equal(crossEnt.status, 403);
    assert.equal(crossEnt.json.code, 'ENTITY_SCOPE_FORBIDDEN');

    // VN Observer blocked from writing entities (403 FORBIDDEN_ROLE)
    const writeBlocked = await req('POST', '/api/entities', {
      key: VN_OBS_KEY,
      body: { name: 'Unauthorized Entity', country: 'US' },
    });
    assert.equal(writeBlocked.status, 403);
    assert.equal(writeBlocked.json.code, 'FORBIDDEN_ROLE');

    // External Auditor can read but cannot mutate transactions
    const audRead = await req('GET', '/api/portfolio/summary', { key: AUD_KEY });
    assert.equal(audRead.status, 200);
    const audWrite = await req('POST', '/api/transactions', {
      key: AUD_KEY,
      body: { period: '2026-Q4', agreementId: 'agr_vn_us_rd', baseCents: 100000 },
    });
    assert.equal(audWrite.status, 403);
  });

  it('25. Prototype pollution payload defense blocks __proto__ / constructor / prototype (400)', async () => {
    const res = await fetch(`${baseUrl}/api/entities`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${ADMIN_KEY}`,
        'Content-Type': 'application/json',
      },
      body: '{"name":"Evil","country":"US","__proto__":{"polluted":true}}',
    });
    const json = await res.json();
    assert.equal(res.status, 400);
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
    assert.equal(({}).polluted, undefined);
  });

  it('26. Protocol-first + obfuscated IPv4 + hex IPv4-mapped IPv6 + metadata SSRF defense', async () => {
    const blockedUrls = [
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['gopher://127.0.0.1:6379/_INFO', 'SSRF_PROTOCOL_BLOCKED'],
      ['http://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data/', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:7f00:1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://10.0.0.5/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ];
    for (const [url, expectedCode] of blockedUrls) {
      const r = await req('POST', '/api/webhooks', { key: ADMIN_KEY, body: { url } });
      assert.equal(r.status, 400, `Expected 400 for ${url}`);
      assert.equal(r.json.code, expectedCode, `Expected ${expectedCode} for ${url}, got ${r.json.code}`);
    }
  });

  it('27. Live dual-secret HMAC webhook delivery, secret rotation & delivery replay', async () => {
    const wh = await req('POST', '/api/webhooks', {
      key: ADMIN_KEY,
      body: { url: webhookSinkUrl, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    const whId = wh.json.id;
    const oldSecret = wh.json.secret;

    const rot = await req('POST', `/api/webhooks/${whId}/rotate`, { key: ADMIN_KEY, body: {} });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;
    assert.notEqual(newSecret, oldSecret);

    // Trigger domain event to fire webhook
    const beforeCount = receivedWebhooks.length;
    await req('POST', '/api/transactions', {
      key: ADMIN_KEY,
      body: { period: '2026-Q4', agreementId: 'agr_vn_us_rd', baseCents: 2000000, description: 'Webhook trigger tx' },
    });
    assert.ok(receivedWebhooks.length > beforeCount);
    const latest = receivedWebhooks[receivedWebhooks.length - 1];
    const sigHeader = latest.headers['x-transferforge-signature'];
    assert.match(sigHeader, /v1=/);
    assert.match(sigHeader, /v1_prev=/);

    // Both oldSecret and newSecret verify cleanly during rotation window
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHeader, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHeader, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHeader, 'wrong_secret').valid, false);

    // Replay delivery
    const whList = await req('GET', '/api/webhooks');
    const dlvId = whList.json.deliveries[whList.json.deliveries.length - 1].id;
    const replayed = await req('POST', `/api/webhooks/deliveries/${dlvId}/replay`, { key: ADMIN_KEY, body: {} });
    assert.equal(replayed.status, 200);
    assert.equal(replayed.json.attempts, 2);
  });

  it('28. Live SSE event stream receives real-time domain broadcasts', async () => {
    const controller = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      signal: controller.signal,
    });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();

    const firstChunk = await reader.read();
    const firstText = decoder.decode(firstChunk.value);
    assert.match(firstText, /event: connected/);

    // Trigger an event while SSE connected
    await req('POST', '/api/transactions', {
      key: ADMIN_KEY,
      body: { period: '2026-Q4', agreementId: 'agr_vn_us_rd', baseCents: 3000000, description: 'SSE live tx' },
    });
    const secondChunk = await reader.read();
    const secondText = decoder.decode(secondChunk.value);
    assert.match(secondText, /transaction\.recorded/);
    controller.abort();
  });

  it('29. Raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) CSV exports & Excel formula-injection neutralization', async () => {
    // Record a tx with malicious formula injection description
    await req('POST', '/api/transactions', {
      key: ADMIN_KEY,
      body: {
        period: '2026-Q4',
        agreementId: 'agr_vn_us_rd',
        baseCents: 1000000,
        description: '=HYPERLINK("http://evil.example","Click")',
      },
    });

    for (const expPath of [
      '/api/exports/transactions.csv?period=2026-Q4',
      '/api/exports/eliminations.csv?period=2026-Q4',
      '/api/exports/cbcr.csv?period=2026-Q3',
    ]) {
      const r = await req('GET', expPath);
      assert.equal(r.status, 200);
      assert.equal(r.buf[0], 0xef, `Missing BOM byte 0 on ${expPath}`);
      assert.equal(r.buf[1], 0xbb, `Missing BOM byte 1 on ${expPath}`);
      assert.equal(r.buf[2], 0xbf, `Missing BOM byte 2 on ${expPath}`);
      if (expPath.includes('transactions.csv')) {
        assert.ok(r.text.includes("'=HYPERLINK("), 'Excel formula must be neutralized with leading apostrophe');
      }
    }
  });

  it('30. XSS-safe printable A4 OECD Local File HTML evidence pack escapes script payloads', async () => {
    await req('POST', '/api/transactions', {
      key: ADMIN_KEY,
      body: {
        period: '2026-Q4',
        agreementId: 'agr_vn_us_rd',
        baseCents: 1000000,
        description: '<script>alert("xss")</script>Q4 Memo',
      },
    });
    const htmlRes = await req('GET', '/api/exports/local-file.html?period=2026-Q4');
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert("xss")</script>'), false);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  it('31. Prometheus /metrics endpoint exports valid transfer pricing gauges and counters', async () => {
    const m = await req('GET', '/metrics', { key: null });
    assert.equal(m.status, 200);
    assert.match(m.text, /transferforge_entities_total \d+/);
    assert.match(m.text, /transferforge_compliance_score_bps \d+/);
    assert.match(m.text, /transferforge_gross_volume_usd_cents \d+/);
    assert.match(m.text, /transferforge_audit_log_entries_total \d+/);
  });

  it('32. Official SDK client methods & Express requireTransferPricingCompliant (HTTP 451 / next()) middleware', async () => {
    const client = new TransferForgeClient({ baseUrl, apiKey: ADMIN_KEY });
    const summary = await client.getPortfolioSummary();
    assert.ok(summary.entityCount >= 4);

    const mw = requireTransferPricingCompliant({ client });

    // 2026-Q3 is compliant -> calls next()
    let calledNext = false;
    await mw({ body: { period: '2026-Q3' }, headers: {} }, {}, () => {
      calledNext = true;
    });
    assert.equal(calledNext, true);

    // 2026-Q1 has no transactions -> BLOCKED with HTTP 451 Unavailable For Legal Reasons
    let capturedStatus = 0;
    let capturedBody = null;
    await mw(
      { body: { period: '2026-Q1' }, headers: {} },
      {
        status(code) {
          capturedStatus = code;
          return {
            json(payload) {
              capturedBody = payload;
            },
          };
        },
      },
      () => {
        assert.fail('Should not call next() on blocked period');
      }
    );
    assert.equal(capturedStatus, 451);
    assert.equal(capturedBody.code, 'TP_GATE_BLOCKED');
  });

  it('33. Official Express transferForgeWebhookMiddleware verifies valid HMAC & rejects tampered body (401)', () => {
    const secret = 'whsec_test_middleware_secret_1234';
    const mw = transferForgeWebhookMiddleware({ secret });
    const rawBody = JSON.stringify({ event: 'local_file.certified_locked', period: '2026-Q3' });
    const ts = String(Math.floor(Date.now() / 1000));
    const crypto = require('node:crypto');
    const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');

    let okNext = false;
    mw({ headers: { 'x-transferforge-signature': `t=${ts},v1=${sig}` }, rawBody }, {}, () => {
      okNext = true;
    });
    assert.equal(okNext, true);

    let failStatus = 0;
    mw(
      { headers: { 'x-transferforge-signature': `t=${ts},v1=${sig}` }, rawBody: `${rawBody}TAMPERED` },
      {
        status(code) {
          failStatus = code;
          return { json() {} };
        },
      },
      () => assert.fail('Should reject tampered webhook')
    );
    assert.equal(failStatus, 401);
  });

  it('34. Official Async CLI: iqr offline math, status, tp-gate (exit 0 / exit 2), lint-agreement & verify-cert', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'transferforge.js');

    // Offline IQR calculation
    const iqrOut = await execFileAsync(process.execPath, [cliPath, 'iqr', '--plis', '620,740,850,980,1140']);
    const iqrJson = JSON.parse(iqrOut.stdout);
    assert.equal(iqrJson.q1Bps, 740);
    assert.equal(iqrJson.medianBps, 850);
    assert.equal(iqrJson.q3Bps, 980);

    // Status
    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--key', ADMIN_KEY]);
    assert.ok(JSON.parse(statusOut.stdout).entityCount >= 4);

    // tp-gate ALLOW -> exit 0
    const allowOut = await execFileAsync(process.execPath, [
      cliPath,
      'tp-gate',
      '--period',
      '2026-Q3',
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(allowOut.stdout).decision, 'ALLOW');

    // tp-gate BLOCK -> exit 2
    let blockCode = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'tp-gate', '--period', '2026-Q1', '--url', baseUrl, '--key', ADMIN_KEY]);
    } catch (e) {
      blockCode = e.code;
    }
    assert.equal(blockCode, 2);

    // lint-agreement CLI
    const agrFile = path.join(tmpDir, 'bad-agr.json');
    fs.writeFileSync(
      agrFile,
      JSON.stringify({
        providerEntityId: 'ent_vn_rd',
        recipientEntityId: 'ent_vn_rd',
        txType: 'CONTRACT_RD',
        method: 'COST_PLUS',
        contractedRateBps: 850,
        benchmarkId: 'bm_apac_rd_2026',
      })
    );
    let lintExit = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'lint-agreement', '--file', agrFile, '--url', baseUrl, '--key', ADMIN_KEY]);
    } catch (e) {
      lintExit = e.code;
    }
    assert.equal(lintExit, 2);

    // verify-cert CLI against live JWKS
    const lfRes = await req('GET', '/api/local-files');
    const token = lfRes.json.localFiles.find((x) => x.period === '2026-Q3').certificate.token;
    const certOut = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--token',
      token,
      '--prefix',
      'TPLC1',
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(certOut.stdout).valid, true);
  });

  it('35. Strict CSP hygiene across public HTML & JS (zero inline scripts, handlers, styles, or innerHTML)', () => {
    const publicDir = path.join(__dirname, '..', 'public');
    for (const file of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(publicDir, file), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(html), false, `Inline <script> found in ${file}`);
      assert.equal(/\bon[a-z]+\s*=/i.test(html), false, `Inline event handler found in ${file}`);
      assert.equal(/\bstyle\s*=/i.test(html), false, `Inline style attribute found in ${file}`);
    }
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const js = fs.readFileSync(path.join(publicDir, file), 'utf8');
      assert.equal(/\.innerHTML\b/.test(js), false, `innerHTML found in ${file}`);
      assert.equal(/\beval\s*\(/.test(js), false, `eval() found in ${file}`);
    }
  });

  it('36. 100% UI-to-API route parity check across app.js, portal.js, and widget.js', () => {
    const publicDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPaths = new Set();

    for (const file of uiFiles) {
      const src = fs.readFileSync(path.join(publicDir, file), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-z0-9\-/]+)/gi);
      for (const m of matches) {
        apiPaths.add(m[1].replace(/\/$/, ''));
      }
    }

    assert.ok(apiPaths.size >= 15, 'Should discover at least 15 UI API routes');
    for (const route of apiPaths) {
      const staticPrefix = route.split('/').slice(0, 3).join('/');
      assert.ok(
        serverSrc.includes(route) || serverSrc.includes(staticPrefix),
        `UI route ${route} missing in src/server.js`
      );
    }
  });

  it('37. Static frontend assets (/, /portal, /styles.css, /app.js, /portal.js, /widget.js) serve 200 with strict CSP', async () => {
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await req('GET', asset, { key: null });
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
      assert.match(r.headers.get('content-security-policy'), /default-src 'self'/);
    }
  });

  it('38. Routine entity negative operating margin triggers ROUTINE_ENTITY_LOSS_ANOMALY', async () => {
    const lossTx = await req('POST', '/api/transactions', {
      key: ADMIN_KEY,
      body: {
        period: '2026-Q4',
        agreementId: 'agr_ie_de_lrd',
        currency: 'EUR',
        baseCents: 50000000,
        operatingProfitCents: -2500000, // -5.00% loss on a Limited Risk Distributor!
        description: 'Unexpected routine LRD operating loss',
      },
    });
    assert.equal(lossTx.status, 201);
    assert.equal(lossTx.json.routineLossAnomaly, true);
    assert.equal(lossTx.json.actualPliBps, -500);
    assert.equal(lossTx.json.benchmarkEval.position, 'BELOW_Q1');

    const elim = await req('GET', '/api/eliminations?period=2026-Q4');
    assert.ok(elim.json.deficiencies.some((d) => d.code === 'ROUTINE_ENTITY_LOSS_ANOMALY'));
  });

  it('39. Stale benchmark (>3 years OECD freshness window) flagged deterministically', async () => {
    const oldBm = await req('POST', '/api/benchmarks', {
      key: ANL_KEY,
      body: {
        title: 'Stale 2021 Legacy Benchmark Study',
        method: 'COST_PLUS',
        studyDate: '2021-01-01',
        validUntil: '2024-01-01',
        comparables: [
          { name: 'Old 1', pliBps: 700, accepted: true },
          { name: 'Old 2', pliBps: 850, accepted: true },
          { name: 'Old 3', pliBps: 1000, accepted: true },
        ],
      },
    });
    assert.equal(oldBm.status, 201);
    const summary = await req('GET', '/api/portfolio/summary');
    assert.ok(summary.json.staleBenchmarksCount >= 1);
  });

  it('40. Profit Split (PROFIT_SPLIT) DEMPE allocation method computes exact bps share', async () => {
    const psBm = await req('POST', '/api/benchmarks', {
      key: ANL_KEY,
      body: {
        title: 'Residual Profit Split DEMPE Study 2026',
        method: 'PROFIT_SPLIT',
        comparables: [
          { name: 'JV 1', pliBps: 2000, accepted: true },
          { name: 'JV 2', pliBps: 2500, accepted: true },
          { name: 'JV 3', pliBps: 3000, accepted: true },
        ],
      },
    });
    await req('POST', `/api/benchmarks/${psBm.json.id}/seal`, { key: DIR_KEY, body: {} });

    const agr = await req('POST', '/api/agreements', {
      key: DIR_KEY,
      body: {
        title: 'US-IE Joint AI Platform Profit Split (25%)',
        providerEntityId: 'ent_ie_emea',
        recipientEntityId: 'ent_us_hq',
        txType: 'MANAGEMENT_FEE',
        method: 'PROFIT_SPLIT',
        currency: 'USD',
        contractedRateBps: 2500,
        benchmarkId: psBm.json.id,
      },
    });
    assert.equal(agr.status, 201);

    const tx = await req('POST', '/api/transactions', {
      key: ADMIN_KEY,
      body: {
        period: '2026-Q4',
        agreementId: agr.json.id,
        currency: 'USD',
        baseCents: 40000000, // $400k residual profit -> 25% = $100k exact
        description: 'Q4 Residual Profit Split allocation',
      },
    });
    assert.equal(tx.status, 201);
    assert.equal(tx.json.billedUsdCents, 10000000);
    assert.equal(tx.json.actualPliBps, 2500);
    assert.equal(tx.json.benchmarkEval.verdict, 'ARMS_LENGTH');
  });

  it('41. Tamper-evident SHA-256 audit log verifies 100% intact across all lifecycle operations', async () => {
    const audit = await req('GET', '/api/audit');
    assert.equal(audit.status, 200);
    assert.equal(audit.json.verification.valid, true);
    assert.ok(audit.json.verification.count >= 25);

    // Verify independent chain verifier catches tampering
    const cloned = JSON.parse(JSON.stringify(server.store.getState().auditLog));
    assert.equal(verifyAuditChain(cloned).valid, true);
    cloned[3].actor = 'TAMPERED_ACTOR';
    const broken = verifyAuditChain(cloned);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'HASH_TAMPER_DETECTED');
  });

  it('42. Reject invalid period formats & non-positive base amounts cleanly (400)', async () => {
    const badPeriod = await req('POST', '/api/transactions', {
      body: { period: 'INVALID', agreementId: 'agr_vn_us_rd', baseCents: 100000 },
    });
    assert.equal(badPeriod.status, 400);
    assert.equal(badPeriod.json.code, 'INVALID_PERIOD_FORMAT');

    const badAmt = await req('POST', '/api/transactions', {
      body: { period: '2026-Q4', agreementId: 'agr_vn_us_rd', baseCents: 0 },
    });
    assert.equal(badAmt.status, 400);
    assert.equal(badAmt.json.code, 'INVALID_BASE_AMOUNT');
  });

  it('43. Reject malformed JSON payloads cleanly with 400 INVALID_JSON', async () => {
    const res = await fetch(`${baseUrl}/api/entities`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: '{not-valid-json',
    });
    const json = await res.json();
    assert.equal(res.status, 400);
    assert.equal(json.code, 'INVALID_JSON');
  });

  it('44. Certifying an un-reconciled period with deficiencies is blocked (409 UNRESOLVED_TP_DEFICIENCIES)', async () => {
    const certBlocked = await req('POST', '/api/local-files/certify', {
      key: DIR_KEY,
      body: { period: '2026-Q4' }, // has unwaived ROUTINE_ENTITY_LOSS_ANOMALY
    });
    assert.equal(certBlocked.status, 409);
    assert.equal(certBlocked.json.code, 'UNRESOLVED_TP_DEFICIENCIES');
  });

  it('45. Non-existent routes return structured 404 JSON', async () => {
    const r = await req('GET', '/api/does-not-exist');
    assert.equal(r.status, 404);
    assert.equal(r.json.code, 'NOT_FOUND');
  });

  it('46. AtomicStore disk persistence survives full server shutdown and restart', async () => {
    await server.shutdown();
    server = createServer({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;

    const ents = await req('GET', '/api/entities');
    assert.equal(ents.status, 200);
    assert.ok(ents.json.entities.some((e) => e.id === 'ent_sg_hub'), 'Registered SG entity must persist across restart');

    const lfs = await req('GET', '/api/local-files');
    const q3 = lfs.json.localFiles.find((x) => x.period === '2026-Q3');
    assert.equal(q3.status, 'CERTIFIED_LOCKED');

    const audit = await req('GET', '/api/audit');
    assert.equal(audit.json.verification.valid, true);
  });
});
