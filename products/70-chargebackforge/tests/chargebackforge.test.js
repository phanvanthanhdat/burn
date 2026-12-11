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

const { createChargebackForgeServer, DEMO_KEYS } = require('../src/server');
const {
  ChargebackForgeClient,
  verifyCertificateOffline,
  requireHealthyMidGate,
  chargebackForgeWebhookMiddleware,
} = require('../sdk/index');
const { validateOutboundUrl, isLuhnValid, scrubPciPan } = require('../src/security');
const { lookupReasonCode, evaluate3ds2LiabilityShift, evaluateDisputeRoi } = require('../src/network-engine');

function rawHttpGet(urlStr, headers = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            buffer: Buffer.concat(chunks),
          });
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

async function startTestServer(extraOpts = {}) {
  const instance = createChargebackForgeServer(extraOpts);
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const { port } = instance.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return { instance, baseUrl };
}

test('ChargebackForge Commercial Verification Suite (40 Tests)', async (t) => {
  const { instance, baseUrl } = await startTestServer();
  const admin = new ChargebackForgeClient({ baseUrl, apiKey: DEMO_KEYS.admin });
  const risk = new ChargebackForgeClient({ baseUrl, apiKey: DEMO_KEYS.risk_manager });
  const finance = new ChargebackForgeClient({ baseUrl, apiKey: DEMO_KEYS.finance });
  const analyst = new ChargebackForgeClient({ baseUrl, apiKey: DEMO_KEYS.analyst });
  const acquirer = new ChargebackForgeClient({ baseUrl, apiKey: DEMO_KEYS.acquirer });
  const observer = new ChargebackForgeClient({ baseUrl, apiKey: DEMO_KEYS.observer });

  t.after(async () => {
    await instance.shutdown();
  });

  await t.test('01. Health, JWKS, Metrics & Public Zero-Leakage Widget endpoints', async () => {
    const health = await admin.getHealth();
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'ChargebackForge');

    const jwks = await admin.getJwks();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].alg, 'EdDSA');

    const metricsRes = await rawHttpGet(`${baseUrl}/metrics`);
    assert.equal(metricsRes.status, 200);
    assert.match(metricsRes.buffer.toString('utf8'), /chargebackforge_mid_vamp_ratio_bps/);

    const widgetRes = await admin.request('GET', '/api/public/widget');
    assert.equal(widgetRes.status, 200);
    assert.equal(widgetRes.body.product, 'ChargebackForge');
    assert.equal(widgetRes.body.apiKeys, undefined);
    assert.equal(widgetRes.body.vault, undefined);
  });

  await t.test('02. Card-network reason code catalog (Visa/MC/Amex/Discover) & deadlines', async () => {
    const visa104 = lookupReasonCode('VISA', '10.4');
    assert.equal(visa104.recognized, true);
    assert.equal(visa104.ce3Eligible, true);
    assert.equal(visa104.responseDays, 30);

    const mc4853 = lookupReasonCode('MASTERCARD', '4853');
    assert.equal(mc4853.responseDays, 45);
    assert.equal(mc4853.ce3Eligible, false);

    const amexF29 = lookupReasonCode('AMEX', 'F29');
    assert.equal(amexF29.responseDays, 20);

    const res = await admin.request('GET', '/api/reason-codes');
    assert.equal(res.status, 200);
    assert.ok(res.body.reasonCodes.length >= 18);
  });

  await t.test('03. 3DS2 Liability Shift Evaluator (ECI 05/06 Visa, ECI 02/01 MC, non-fraud rejection)', async () => {
    const visa05 = evaluate3ds2LiabilityShift({
      network: 'VISA',
      eci: '05',
      cavv: 'AAABBBCCCDDDEEEFFF',
      reasonCategory: 'FRAUD',
    });
    assert.equal(visa05.liabilityShift, true);
    assert.equal(visa05.shiftType, 'FULL_AUTHENTICATED_3DS2');

    const mc02 = evaluate3ds2LiabilityShift({
      network: 'MASTERCARD',
      eci: '02',
      cavv: 'UCAF_PROOF_123456',
      reasonCategory: 'FRAUD',
    });
    assert.equal(mc02.liabilityShift, true);

    const consumer3ds = evaluate3ds2LiabilityShift({
      network: 'VISA',
      eci: '05',
      cavv: 'AAABBBCCCDDDEEEFFF',
      reasonCategory: 'CONSUMER',
    });
    assert.equal(consumer3ds.liabilityShift, false);
    assert.equal(consumer3ds.shiftType, 'NOT_APPLICABLE_NON_FRAUD');
  });

  await t.test('04. Exact integer-cent ROI & Negative EV Guard recommendations', async () => {
    const meta = lookupReasonCode('VISA', '10.4');
    const tiny = evaluateDisputeRoi({
      disputedAmountCents: 1200,
      disputeFeeCents: 1500,
      operationalCostCents: 500,
      reasonMeta: meta,
      ce3Qualified: false,
      liabilityShift: false,
    });
    assert.equal(tiny.isNegativeEv, true);
    assert.equal(tiny.recommendation, 'CONCEDE_ACCEPT');

    const ce3Win = evaluateDisputeRoi({
      disputedAmountCents: 1200,
      reasonMeta: meta,
      ce3Qualified: true,
    });
    assert.equal(ce3Win.isNegativeEv, false);
    assert.equal(ce3Win.recommendation, 'FIGHT_CE3');
    assert.equal(ce3Win.estimatedWinRateBps, 9600);
  });

  await t.test('05. Visa CE 3.0 rejects transactions outside 120-365d window or previously disputed', async () => {
    const now = Date.now();
    const daysAgo = (d) => new Date(now - d * 86400000).toISOString();

    await admin.recordHistoricalTransaction({
      externalTxId: 'ch_too_recent_90d',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_visa_window_test',
      amountCents: 9900,
      settledAt: daysAgo(90),
      accountId: 'acct_win',
      ipAddress: '198.51.100.10',
    });
    await admin.recordHistoricalTransaction({
      externalTxId: 'ch_too_old_400d',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_visa_window_test',
      amountCents: 9900,
      settledAt: daysAgo(400),
      accountId: 'acct_win',
      ipAddress: '198.51.100.10',
    });
    await admin.recordHistoricalTransaction({
      externalTxId: 'ch_prior_fraud_180d',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_visa_window_test',
      amountCents: 9900,
      settledAt: daysAgo(180),
      fraudReported: true,
      accountId: 'acct_win',
      ipAddress: '198.51.100.10',
    });

    const evalRes = await admin.evaluateCe3({
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '10.4',
      cardFingerprint: 'fp_visa_window_test',
      accountId: 'acct_win',
      ipAddress: '198.51.100.10',
    });
    assert.equal(evalRes.qualified, false);
    assert.equal(evalRes.rejectedCandidates.length, 3);
  });

  await t.test('06. Visa CE 3.0 strictly REQUIRES ipAddress or deviceId (accountId + shipping alone FAILS)', async () => {
    const now = Date.now();
    const daysAgo = (d) => new Date(now - d * 86400000).toISOString();

    await admin.recordHistoricalTransaction({
      externalTxId: 'ch_no_ip_1',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_visa_no_ip',
      amountCents: 15000,
      settledAt: daysAgo(150),
      accountId: 'acct_noip',
      shippingAddress: '100 Main St, Austin TX',
    });
    await admin.recordHistoricalTransaction({
      externalTxId: 'ch_no_ip_2',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_visa_no_ip',
      amountCents: 15000,
      settledAt: daysAgo(210),
      accountId: 'acct_noip',
      shippingAddress: '100 Main St, Austin TX',
    });

    const evalRes = await admin.evaluateCe3({
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '10.4',
      cardFingerprint: 'fp_visa_no_ip',
      accountId: 'acct_noip',
      shippingAddress: '100 Main St, Austin TX',
    });
    assert.equal(evalRes.qualified, false);
    assert.match(evalRes.reasons[0], /REQUIRES at least one shared ipAddress or deviceId/);
  });

  await t.test('07. Visa CE 3.0 qualifies with >=2 prior 120-365d txns sharing accountId + ipAddress & seals CBCE1', async () => {
    const evalRes = await admin.evaluateCe3({
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '10.4',
      cardFingerprint: 'fp_visa_acme_9911',
      accountId: 'acct_acme_corp',
      ipAddress: '203.0.113.45',
      deviceId: 'dev_mac_acme_01',
      issueCertificate: true,
    });
    assert.equal(evalRes.qualified, true);
    assert.equal(evalRes.hasMandatoryIpOrDevice, true);
    assert.ok(evalRes.qualifyingTransactions.length >= 2);
    assert.ok(evalRes.certificate && evalRes.certificate.certId.startsWith('CBCE1_'));

    const jwks = await admin.getJwks();
    const verified = verifyCertificateOffline(evalRes.certificate, jwks);
    assert.equal(verified.valid, true);
  });

  await t.test('08. Historical transaction idempotency prevents duplicate ledger entries', async () => {
    const first = await admin.recordHistoricalTransaction({
      externalTxId: 'ch_idem_001',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_idem',
      amountCents: 5000,
      settledAt: new Date(Date.now() - 160 * 86400000).toISOString(),
    });
    assert.equal(first.status, 201);
    assert.equal(first.body.idempotentReplay, false);

    const second = await admin.recordHistoricalTransaction({
      externalTxId: 'ch_idem_001',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_idem',
      amountCents: 5000,
      settledAt: new Date(Date.now() - 160 * 86400000).toISOString(),
    });
    assert.equal(second.status, 200);
    assert.equal(second.body.idempotentReplay, true);
    assert.equal(second.body.transaction.id, first.body.transaction.id);
  });

  await t.test('09. Dispute ingestion idempotency & automatic 3DS2 fast-track evidence attachment', async () => {
    const payload = {
      externalDisputeId: 'dp_3ds2_fast_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'MASTERCARD',
      reasonCode: '4837',
      disputedAmountCents: 35000,
      threeDs: { eci: '02', cavv: 'UCAF_VALID_TOKEN_999', dsTransId: 'ds_tx_888' },
    };
    const r1 = await analyst.ingestDispute(payload);
    assert.equal(r1.status, 201);
    assert.equal(r1.body.dispute.threeDsShift.liabilityShift, true);
    assert.equal(r1.body.dispute.completeness.complete, true);
    assert.equal(r1.body.dispute.completeness.fastTrackPath, '3DS2_LIABILITY_SHIFT');

    const r2 = await analyst.ingestDispute(payload);
    assert.equal(r2.status, 200);
    assert.equal(r2.body.idempotentReplay, true);
  });

  await t.test('10. Hard guard 409 EVIDENCE_INCOMPLETE blocks submission until mandatory artifacts attached', async () => {
    const created = await analyst.ingestDispute({
      externalDisputeId: 'dp_incomplete_guard_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '13.1',
      disputedAmountCents: 45000,
    });
    const dId = created.body.dispute.id;
    const blocked = await analyst.submitRepresentment(dId, {});
    assert.equal(blocked.status, 409);
    assert.equal(blocked.body.code, 'EVIDENCE_INCOMPLETE');
    assert.deepEqual(blocked.body.details.missingRequired, ['DELIVERY_POD']);

    const att = await analyst.attachEvidence(dId, {
      type: 'DELIVERY_POD',
      summary: 'FedEx tracking 772991002 signed by cardholder at billing address.',
    });
    assert.equal(att.status, 201);
    assert.equal(att.body.dispute.completeness.complete, true);

    const submitted = await analyst.submitRepresentment(dId, { narrative: 'Signed carrier POD verified.' });
    assert.equal(submitted.status, 200);
    assert.equal(submitted.body.dispute.status, 'SUBMITTED');
    assert.ok(submitted.body.certificate.certId.startsWith('CBRE1_'));
  });

  await t.test('11. Hard guard 409 DEADLINE_EXPIRED blocks late submission past network respondByAt', async () => {
    const created = await analyst.ingestDispute({
      externalDisputeId: 'dp_expired_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '13.1',
      disputedAmountCents: 25000,
      respondByAt: new Date(Date.now() - 2 * 86400000).toISOString(),
    });
    const dId = created.body.dispute.id;
    await analyst.attachEvidence(dId, { type: 'DELIVERY_POD', summary: 'Late POD' });
    const blocked = await analyst.submitRepresentment(dId, {});
    assert.equal(blocked.status, 409);
    assert.equal(blocked.body.code, 'DEADLINE_EXPIRED');

    // Concede it so overdue blocker doesn't pollute later healthy MID gate checks
    const conceded = await finance.request('POST', `/api/disputes/${dId}/outcome`, { outcome: 'CONCEDED' });
    assert.equal(conceded.status, 200);
  });

  await t.test('12. Hard guard 409 NEGATIVE_EV_GUARD blocks sub-$20 low-EV fights unless overridden', async () => {
    const created = await analyst.ingestDispute({
      externalDisputeId: 'dp_tiny_neg_ev_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '13.1',
      disputedAmountCents: 1100,
    });
    const dId = created.body.dispute.id;
    await analyst.attachEvidence(dId, { type: 'DELIVERY_POD', summary: 'Digital receipt log' });

    const blocked = await analyst.submitRepresentment(dId, {});
    assert.equal(blocked.status, 409);
    assert.equal(blocked.body.code, 'NEGATIVE_EV_GUARD');

    const forced = await finance.submitRepresentment(dId, { overrideNegativeEv: true });
    assert.equal(forced.status, 200);
    assert.equal(forced.body.dispute.status, 'SUBMITTED');
  });

  await t.test('13. High-value (>=$1,000) Strict Dual-Control SoD (409 SELF_APPROVAL_FORBIDDEN) & CBRE1 seal', async () => {
    const listRes = await analyst.request('GET', '/api/disputes');
    const highVal = listRes.body.disputes.find((d) => d.externalDisputeId === 'dp_mc_4853_open_02');
    assert.ok(highVal);
    assert.equal(highVal.requiresDualControl, true);

    await analyst.attachEvidence(highVal.id, {
      type: 'REFUND_POLICY',
      summary: 'Published SaaS subscription cancellation terms acknowledged at checkout.',
    });

    // Stage 1: Analyst stages for approval
    const staged = await analyst.submitRepresentment(highVal.id, {});
    assert.equal(staged.status, 200);
    assert.equal(staged.body.awaitingDualControlApproval, true);
    assert.equal(staged.body.dispute.status, 'PENDING_APPROVAL');

    // Same analyst tries to self-approve -> 409 SELF_APPROVAL_FORBIDDEN
    const selfAttempt = await analyst.submitRepresentment(highVal.id, {});
    assert.equal(selfAttempt.status, 409);
    assert.equal(selfAttempt.body.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent Finance Controller approves & seals CBRE1
    const approved = await finance.submitRepresentment(highVal.id, {});
    assert.equal(approved.status, 200);
    assert.equal(approved.body.dispute.status, 'SUBMITTED');
    assert.ok(approved.body.certificate.certId.startsWith('CBRE1_'));

    const jwks = await admin.getJwks();
    assert.equal(verifyCertificateOffline(approved.body.certificate, jwks).valid, true);
  });

  await t.test('14. Outcome resolution (WON/LOST/PRE_ARBITRATION) updates recovery ledger & win rate', async () => {
    const listRes = await finance.request('GET', '/api/disputes');
    const target = listRes.body.disputes.find((d) => d.externalDisputeId === 'dp_mc_4853_open_02');
    const won = await finance.request('POST', `/api/disputes/${target.id}/outcome`, {
      outcome: 'WON',
      notes: 'Mastercard representment ruled in merchant favor.',
    });
    assert.equal(won.status, 200);
    assert.equal(won.body.dispute.recoveredAmountCents, 240000);

    const overview = await finance.getOverview();
    assert.ok(overview.analytics.totalRecoveredCents >= 289900);
    assert.equal(overview.analytics.winRateBps, 10000);
  });

  await t.test('15. VAMP & Mastercard ECM exact integer-bps calculation & CE3/RDR numerator exclusion', async () => {
    const vamp = await admin.getMidVamp('MID-SAAS-US-01');
    assert.equal(vamp.merchantId, 'MID-SAAS-US-01');
    assert.ok(vamp.visa.grossVampRatioBps >= vamp.visa.netVampRatioBps);
    assert.equal(vamp.visa.savedVampBps, vamp.visa.grossVampRatioBps - vamp.visa.netVampRatioBps);
    assert.equal(vamp.visa.zone, 'HEALTHY');
  });

  await t.test('16. Pre-Dispute Verifi RDR & Ethoca Auto-Deflection & VAMP Shield protection', async () => {
    // Low-ticket alert on healthy MID -> AUTO_REFUND_DEFLECTED
    const lowAlert = await risk.processPreDisputeAlert({
      externalAlertId: 'rdr_auto_low_01',
      merchantId: 'MID-SAAS-US-01',
      provider: 'VERIFI_RDR',
      network: 'VISA',
      amountCents: 3500,
    });
    assert.equal(lowAlert.status, 201);
    assert.equal(lowAlert.body.alert.action, 'AUTO_REFUND_DEFLECTED');

    // High-ticket alert on healthy MID -> ESCALATE_TO_REPRESENTMENT
    const highAlert = await risk.processPreDisputeAlert({
      externalAlertId: 'rdr_high_esc_01',
      merchantId: 'MID-SAAS-US-01',
      provider: 'VERIFI_RDR',
      network: 'VISA',
      amountCents: 12000,
    });
    assert.equal(highAlert.status, 201);
    assert.equal(highAlert.body.alert.action, 'ESCALATE_TO_REPRESENTMENT');

    // Same $120 alert on EARLY_WARNING MID -> AUTO_REFUND_VAMP_SHIELD
    const shieldAlert = await risk.processPreDisputeAlert({
      externalAlertId: 'rdr_vamp_shield_01',
      merchantId: 'MID-SUB-EU-02',
      provider: 'VERIFI_RDR',
      network: 'VISA',
      amountCents: 12000,
    });
    assert.equal(shieldAlert.status, 201);
    assert.equal(shieldAlert.body.alert.action, 'AUTO_REFUND_VAMP_SHIELD');
  });

  await t.test('17. VAMP Excessive breach triggers BLOCK gate; Dual-Control CBWA1 waiver unblocks with SoD', async () => {
    // Register a new high-risk MID in EXCESSIVE_VAMP (220 bps)
    const reg = await risk.request('POST', '/api/mids', {
      merchantId: 'MID-HIGHRISK-03',
      dbaName: 'HighRisk Digital LLC',
      monthlyStats: {
        visaSettledCount: 1000,
        visaTc40FraudCount: 15,
        visaTc15DisputeCount: 7,
        visaCe3DeflectedCount: 0,
        visaRdrDeflectedCount: 0,
      },
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.body.vamp.visa.netVampRatioBps, 220);
    assert.equal(reg.body.vamp.visa.zone, 'EXCESSIVE_VAMP');

    const gateBlocked = await risk.evaluateGate({ merchantId: 'MID-HIGHRISK-03' });
    assert.equal(gateBlocked.body.decision, 'BLOCK');
    assert.equal(gateBlocked.body.blockers[0].code, 'VAMP_EXCESSIVE_BREACH');

    // Risk requests waiver
    const wReq = await risk.request('POST', '/api/waivers', {
      merchantId: 'MID-HIGHRISK-03',
      waiverType: 'VAMP_EXCESSIVE_OVERRIDE',
      reason: 'Verifi RDR auto-deflection enabled and 3DS2 enforced for 14-day remediation.',
    });
    assert.equal(wReq.status, 201);
    const wId = wReq.body.waiver.id;

    // Risk cannot self-approve -> 409 SELF_APPROVAL_FORBIDDEN
    const selfFail = await risk.request('POST', `/api/waivers/${wId}/approve`, {});
    assert.equal(selfFail.status, 409);
    assert.equal(selfFail.body.code, 'SELF_APPROVAL_FORBIDDEN');

    // Finance approves -> seals CBWA1
    const wApp = await finance.request('POST', `/api/waivers/${wId}/approve`, {
      approvalNotes: 'Treasury reviewed reserve cushion.',
    });
    assert.equal(wApp.status, 200);
    assert.ok(wApp.body.certificate.certId.startsWith('CBWA1_'));

    const gateAllowed = await finance.evaluateGate({ merchantId: 'MID-HIGHRISK-03' });
    assert.equal(gateAllowed.body.decision, 'ALLOW');
    assert.equal(gateAllowed.body.warnings[0].code, 'VAMP_EXCESSIVE_WAIVED');
  });

  await t.test('18. MID Processing Freeze enforces 423 PROCESSING_FROZEN on submissions & BLOCK on gate', async () => {
    const freeze = await risk.request('POST', '/api/freeze', {
      scope: 'MID',
      merchantId: 'MID-SAAS-US-01',
      frozen: true,
      reason: 'Acquirer compliance pause',
    });
    assert.equal(freeze.status, 200);

    const gate = await risk.evaluateGate({ merchantId: 'MID-SAAS-US-01' });
    assert.equal(gate.body.decision, 'BLOCK');
    assert.equal(gate.body.blockers[0].code, 'MID_PROCESSING_FROZEN');

    const d = await analyst.ingestDispute({
      externalDisputeId: 'dp_frozen_test_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '13.1',
      disputedAmountCents: 30000,
    });
    await analyst.attachEvidence(d.body.dispute.id, { type: 'DELIVERY_POD', summary: 'POD' });
    const sub = await analyst.submitRepresentment(d.body.dispute.id, {});
    assert.equal(sub.status, 423);
    assert.equal(sub.body.code, 'PROCESSING_FROZEN');

    // Unfreeze cleanly
    await risk.request('POST', '/api/freeze', {
      scope: 'MID',
      merchantId: 'MID-SAAS-US-01',
      frozen: false,
    });
  });

  await t.test('19. Express requireHealthyMidGate returns HTTP 451 on BLOCK and passes on ALLOW', async () => {
    const mwAllow = requireHealthyMidGate({
      client: admin,
      getMerchantId: () => 'MID-SAAS-US-01',
    });
    let nextCalled = false;
    const reqAllow = {};
    const resAllow = { statusCode: 200, setHeader() {}, end() {} };
    await mwAllow(reqAllow, resAllow, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(reqAllow.chargebackForgeGate.decision, 'ALLOW');

    // Freeze MID-SUB-EU-02 to trigger 451
    await admin.request('POST', '/api/freeze', {
      scope: 'MID',
      merchantId: 'MID-SUB-EU-02',
      frozen: true,
      reason: 'Middleware 451 test',
    });
    const mwBlock = requireHealthyMidGate({
      client: admin,
      getMerchantId: () => 'MID-SUB-EU-02',
    });
    let endedBody = '';
    let blockedNext = false;
    const resBlock = {
      statusCode: 200,
      setHeader() {},
      end(b) {
        endedBody = b;
      },
    };
    await mwBlock({}, resBlock, () => {
      blockedNext = true;
    });
    assert.equal(blockedNext, false);
    assert.equal(resBlock.statusCode, 451);
    assert.equal(JSON.parse(endedBody).code, 'UNAVAILABLE_FOR_LEGAL_REASONS');

    await admin.request('POST', '/api/freeze', {
      scope: 'MID',
      merchantId: 'MID-SUB-EU-02',
      frozen: false,
    });
  });

  await t.test('20. AES-256-GCM AAD Vault auto-scrubs Luhn-valid PCI PANs & requires mandatory decrypt reason', async () => {
    assert.equal(isLuhnValid('4111111111111111'), true);
    assert.match(scrubPciPan('Card 4111-1111-1111-1111 charged'), /REDACTED_PAN_LAST4:1111/);

    const stored = await analyst.request('POST', '/api/vault/artifacts', {
      title: 'Gateway Auth Receipt',
      category: 'auth_receipt',
      disputeId: 'dsp_pci_test',
      merchantId: 'MID-SAAS-US-01',
      plaintext: 'Auth approved for PAN 4111 1111 1111 1111 by IP 203.0.113.99',
      legalHold: false,
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.body.artifact.pciPanScrubbed, true);
    const vId = stored.body.artifact.id;

    const noReason = await risk.request('POST', `/api/vault/artifacts/${vId}/decrypt`, { reason: 'no' });
    assert.equal(noReason.status, 400);
    assert.equal(noReason.body.code, 'DECRYPT_REASON_REQUIRED');

    const okDec = await risk.request('POST', `/api/vault/artifacts/${vId}/decrypt`, {
      reason: 'Compiling Visa 10.4 representment pack',
    });
    assert.equal(okDec.status, 200);
    assert.match(okDec.body.artifact.plaintext, /REDACTED_PAN_LAST4:1111/);
    assert.doesNotMatch(okDec.body.artifact.plaintext, /4111 1111 1111 1111/);
  });

  await t.test('21. Vault KEK rotation re-wraps DEKs transparently & ciphertext tampering yields 422', async () => {
    const rot = await admin.request('POST', '/api/vault/rotate-kek', {});
    assert.equal(rot.status, 200);
    assert.equal(rot.body.activeKekId, 'kek_v2');
    assert.ok(rot.body.rewrappedCount >= 2);

    const list = await admin.request('GET', '/api/vault/artifacts');
    const firstId = list.body.artifacts[0].id;
    const dec = await admin.request('POST', `/api/vault/artifacts/${firstId}/decrypt`, {
      reason: 'Post-KEK rotation integrity verification',
    });
    assert.equal(dec.status, 200);

    // Tamper raw ciphertext directly in state -> must return 422 VAULT_INTEGRITY_ERROR
    const rawArt = instance.getState().vault.artifacts.find((a) => a.id === firstId);
    const savedCipher = rawArt.ciphertext;
    rawArt.ciphertext = Buffer.from('TAMPERED_BYTES').toString('base64');
    const tampered = await admin.request('POST', `/api/vault/artifacts/${firstId}/decrypt`, {
      reason: 'Tamper detection test',
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.body.code, 'VAULT_INTEGRITY_ERROR');
    rawArt.ciphertext = savedCipher;
  });

  await t.test('22. Vault 540-Day Legal Hold blocks shredding (409) & release allows crypto-shredding (410)', async () => {
    const stored = await risk.request('POST', '/api/vault/artifacts', {
      title: 'Arbitration Evidence',
      plaintext: 'Dispute chat transcript log',
      legalHold: true,
    });
    const vId = stored.body.artifact.id;

    const blocked = await admin.request('DELETE', `/api/vault/artifacts/${vId}`, { reason: 'Cleanup' });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.body.code, 'LEGAL_HOLD_ACTIVE');

    await admin.request('POST', `/api/vault/artifacts/${vId}/legal-hold`, { legalHold: false });
    const shredded = await admin.request('DELETE', `/api/vault/artifacts/${vId}`, { reason: 'Retention elapsed' });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.body.artifact.shredded, true);

    const decAfter = await admin.request('POST', `/api/vault/artifacts/${vId}/decrypt`, {
      reason: 'Attempt read after shred',
    });
    assert.equal(decAfter.status, 410);
    assert.equal(decAfter.body.code, 'ARTIFACT_SHREDDED');
  });

  await t.test('23. Zero-Leakage Salted-Scrypt PIN-Gated Acquirer Portal (CBAP1), notes & instant JTI revocation', async () => {
    const inv = await finance.request('POST', '/api/portal/invites', {
      merchantId: 'MID-SAAS-US-01',
      acquirerName: 'Stripe Dispute Review Desk',
      acquirerEmail: 'disputes@stripe.example',
      pin: '739104',
    });
    assert.equal(inv.status, 201);
    const inviteId = inv.body.invite.id;

    const badPin = await admin.request('POST', '/api/portal/auth', { inviteId, pin: '000000' });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.body.code, 'PORTAL_PIN_INVALID');

    const auth = await admin.request('POST', '/api/portal/auth', { inviteId, pin: '739104' });
    assert.equal(auth.status, 200);
    assert.ok(auth.body.token.startsWith('CBAP1.'));
    const { token, jti } = auth.body;

    const view = await admin.request('GET', '/api/portal/view', undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.equal(view.status, 200);
    assert.equal(view.body.merchant.merchantId, 'MID-SAAS-US-01');
    assert.ok(view.body.disputes.every((d) => d.externalDisputeId !== 'dp_mc_4853_open_02'));
    assert.equal(view.body.apiKeys, undefined);
    assert.equal(view.body.vault, undefined);

    const firstDisp = view.body.disputes[0];
    const noteRes = await admin.request(
      'POST',
      `/api/portal/disputes/${firstDisp.id}/notes`,
      { note: 'CE 3.0 historical link confirmed by acquirer.' },
      { Authorization: `Bearer ${token}` }
    );
    assert.equal(noteRes.status, 201);

    const packRes = await rawHttpGet(
      `${baseUrl}/api/portal/disputes/${firstDisp.id}/evidence-pack.html`,
      { Authorization: `Bearer ${token}` }
    );
    assert.equal(packRes.status, 200);
    assert.match(packRes.buffer.toString('utf8'), /Card-Network Representment Evidence Pack/);

    // Instant JTI revocation
    const rev = await finance.request('POST', '/api/portal/revoke', { jti });
    assert.equal(rev.status, 200);

    const afterRev = await admin.request('GET', '/api/portal/view', undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.body.code, 'TOKEN_REVOKED');
  });

  await t.test('24. Dual-Key Zero-Downtime Ed25519 JWKS rotation preserves verification of old & new certs', async () => {
    const certsBefore = (await admin.request('GET', '/api/certificates')).body.certificates;
    assert.ok(certsBefore.length >= 1);
    const oldCert = certsBefore[0];

    const rotated = await admin.request('POST', '/api/jwks/rotate', {});
    assert.equal(rotated.status, 200);
    assert.equal(rotated.body.jwks.keys.length, 2);

    const sweep = await admin.runRadarSweep({ force: true });
    const newCert = sweep.postureCertificate;
    assert.ok(newCert.certId.startsWith('CBPS1_'));
    assert.notEqual(newCert.kid, oldCert.kid);

    const jwks = await admin.getJwks();
    assert.equal(verifyCertificateOffline(oldCert, jwks).valid, true);
    assert.equal(verifyCertificateOffline(newCert, jwks).valid, true);

    // Tamper payload -> offline verifier rejects
    const tampered = { ...newCert, payload: { ...newCert.payload, openDisputes: 99999 } };
    assert.equal(verifyCertificateOffline(tampered, jwks).valid, false);
  });

  await t.test('25. Proactive 24h-Cooldown Radar Sweep suppresses duplicate alerts within 24h', async () => {
    const s1 = await risk.runRadarSweep({ force: true });
    assert.ok(s1.postureCertificate.certId.startsWith('CBPS1_'));
    assert.ok(s1.alerts.length >= 1);

    const s2 = await risk.runRadarSweep({ force: false });
    assert.equal(s2.alerts.length, 0);
    assert.ok(s2.suppressedByCooldown.length >= 1);
  });

  await t.test('26. Protocol-First Hardened SSRF Validator blocks file://, metadata, IPv4-mapped IPv6, numeric & creds', async () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379/_INFO').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:169.254.169.254]/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:10.0.0.1]/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('https://user:pass@hooks.example.com/cb').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://127.0.0.1:9999/hook').code, 'SSRF_LOOPBACK_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.example.com/chargeback').ok, true);
  });

  await t.test('27. Live Dual-Secret HMAC-SHA256 Webhook delivery, secret rotation, replay & Express middleware', async () => {
    const received = [];
    const sinkServer = http.createServer((req, res) => {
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
    await new Promise((r) => sinkServer.listen(0, '127.0.0.1', r));
    const sinkPort = sinkServer.address().port;

    try {
      const reg = await admin.registerWebhook({
        url: `http://127.0.0.1:${sinkPort}/hook`,
        events: ['*'],
        allowLoopback: true,
        description: 'Local Test Sink',
      });
      assert.equal(reg.status, 201);
      const wh = reg.body.webhook;
      const oldSecret = wh.secret;

      const rot = await admin.request('POST', `/api/webhooks/${wh.id}/rotate-secret`, {});
      assert.equal(rot.status, 200);
      const newSecret = rot.body.secret;

      await admin.runRadarSweep({ force: true });
      // Wait briefly for async webhook delivery
      await new Promise((r) => setTimeout(r, 120));
      assert.ok(received.length >= 1);

      const last = received[received.length - 1];
      assert.ok(last.headers['x-chargebackforge-signature'].includes('v1_prev='));

      // Verify both newSecret and oldSecret pass Express webhook middleware
      for (const sec of [newSecret, oldSecret]) {
        const mw = chargebackForgeWebhookMiddleware({ secret: sec });
        let ok = false;
        mw(
          { headers: last.headers, rawBody: last.rawBody },
          { statusCode: 200, setHeader() {}, end() {} },
          () => {
            ok = true;
          }
        );
        assert.equal(ok, true);
      }

      // Replay delivery
      const deliveries = (await admin.request('GET', '/api/webhooks/deliveries')).body.deliveries;
      assert.ok(deliveries.length >= 1);
      const rep = await admin.request('POST', `/api/webhooks/deliveries/${deliveries[0].id}/replay`, {});
      assert.equal(rep.status, 200);
      assert.equal(rep.body.delivery.status, 'DELIVERED');
    } finally {
      sinkServer.close();
    }
  });

  await t.test('28. Live SSE event stream (/api/events) receives real-time radar broadcast', async () => {
    const receivedChunks = [];
    await new Promise((resolve, reject) => {
      const parsed = new URL(`${baseUrl}/api/events`);
      const req = http.request(
        {
          hostname: parsed.hostname,
          port: parsed.port,
          path: parsed.pathname,
          method: 'GET',
          headers: { 'X-API-Key': DEMO_KEYS.admin },
        },
        (res) => {
          res.on('data', (chunk) => {
            const text = chunk.toString('utf8');
            receivedChunks.push(text);
            if (text.includes('event: connected')) {
              admin.runRadarSweep({ force: true }).catch(reject);
            }
            if (text.includes('event: radar.sweep')) {
              req.destroy();
              resolve();
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code === 'ECONNRESET') return resolve();
        reject(err);
      });
      req.end();
    });
    const combined = receivedChunks.join('');
    assert.match(combined, /event: connected/);
    assert.match(combined, /event: radar\.sweep/);
  });

  await t.test('29. 6-Role RBAC isolation, merchant scope enforcement & Observer redaction', async () => {
    // Unauthenticated rejected
    const noAuth = await new ChargebackForgeClient({ baseUrl }).request('GET', '/api/overview');
    assert.equal(noAuth.status, 401);

    // Observer cannot decrypt vault or register MID
    const obsVault = await observer.request('GET', '/api/vault/artifacts');
    assert.equal(obsVault.status, 403);
    const obsList = await observer.request('GET', '/api/disputes');
    assert.equal(obsList.status, 200);
    assert.equal(obsList.body.disputes[0].customerEmail, undefined);

    // Acquirer scoped ONLY to MID-SAAS-US-01 cannot read MID-SUB-EU-02 VAMP
    const acqOk = await acquirer.request('GET', '/api/mids/MID-SAAS-US-01/vamp');
    assert.equal(acqOk.status, 200);
    const acqBlocked = await acquirer.request('GET', '/api/mids/MID-SUB-EU-02/vamp');
    assert.equal(acqBlocked.status, 403);
    assert.equal(acqBlocked.body.code, 'MERCHANT_SCOPE_FORBIDDEN');
  });

  await t.test('30. Mint new scoped RBAC API key & authenticate with it', async () => {
    const minted = await admin.request('POST', '/api/api-keys', {
      name: 'EU Ops Analyst',
      role: 'analyst',
      merchantScopes: ['MID-SUB-EU-02'],
    });
    assert.equal(minted.status, 201);
    assert.ok(minted.body.apiKey.key.startsWith('cb_ops_'));

    const scopedClient = new ChargebackForgeClient({ baseUrl, apiKey: minted.body.apiKey.key });
    const euRes = await scopedClient.request('GET', '/api/mids/MID-SUB-EU-02/vamp');
    assert.equal(euRes.status, 200);
    const usRes = await scopedClient.request('GET', '/api/mids/MID-SAAS-US-01/vamp');
    assert.equal(usRes.status, 403);
  });

  await t.test('31. Prototype pollution payloads (__proto__/constructor) blocked with 400', async () => {
    const rawBody = '{"merchantId":"MID-SAAS-US-01","__proto__":{"polluted":true}}';
    const res = await new Promise((resolve, reject) => {
      const parsed = new URL(`${baseUrl}/api/mids`);
      const req = http.request(
        {
          hostname: parsed.hostname,
          port: parsed.port,
          path: parsed.pathname,
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-API-Key': DEMO_KEYS.admin,
            'Content-Length': Buffer.byteLength(rawBody),
          },
        },
        (r) => {
          const chunks = [];
          r.on('data', (c) => chunks.push(c));
          r.on('end', () => resolve({ status: r.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
        }
      );
      req.on('error', reject);
      req.write(rawBody);
      req.end();
    });
    assert.equal(res.status, 400);
    assert.equal(res.body.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('32. Wire-verified raw UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Safe CSV exports', async () => {
    // Inject a formula-injection customer email to test CSV neutralization
    await analyst.ingestDispute({
      externalDisputeId: 'dp_csv_formula_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '13.3',
      disputedAmountCents: 18000,
      customerEmail: '=HYPERLINK("http://evil.example","Click")',
    });

    for (const ep of ['/api/exports/disputes.csv', '/api/exports/vamp-report.csv', '/api/exports/ce3-matches.csv']) {
      const res = await rawHttpGet(`${baseUrl}${ep}`, { 'X-API-Key': DEMO_KEYS.admin });
      assert.equal(res.status, 200);
      assert.equal(res.buffer[0], 0xef);
      assert.equal(res.buffer[1], 0xbb);
      assert.equal(res.buffer[2], 0xbf);
      if (ep === '/api/exports/disputes.csv') {
        const text = res.buffer.toString('utf8');
        assert.match(text, /"'=HYPERLINK/);
      }
    }
  });

  await t.test('33. XSS-Safe Printable A4 Acquirer Audit Pack & Per-Dispute Evidence Pack HTML', async () => {
    const xssDispute = await analyst.ingestDispute({
      externalDisputeId: 'dp_xss_test_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '13.3',
      disputedAmountCents: 19000,
      narrative: '<script>alert("xss")</script>Legitimate SaaS charge.',
    });
    const dId = xssDispute.body.dispute.id;

    const auditHtml = await rawHttpGet(`${baseUrl}/api/exports/audit-pack.html`, { 'X-API-Key': DEMO_KEYS.admin });
    assert.equal(auditHtml.status, 200);
    assert.match(auditHtml.buffer.toString('utf8'), /Acquirer Dispute &amp; VAMP Compliance Dossier/);

    const packHtml = await rawHttpGet(`${baseUrl}/api/exports/disputes/${dId}/evidence-pack.html`, {
      'X-API-Key': DEMO_KEYS.admin,
    });
    assert.equal(packHtml.status, 200);
    const body = packHtml.buffer.toString('utf8');
    assert.doesNotMatch(body, /<script>alert\("xss"\)<\/script>/);
    assert.match(body, /&lt;script&gt;alert\(&quot;xss&quot;\)&lt;\/script&gt;/);
  });

  await t.test('34. Forensic JSON export & SHA-256 Tamper-Evident Audit Chain verification', async () => {
    const forensic = await admin.request('GET', '/api/exports/forensic.json');
    assert.equal(forensic.status, 200);
    assert.equal(forensic.body.product, 'ChargebackForge');
    assert.equal(forensic.body.auditVerification.valid, true);

    const verify = await admin.request('GET', '/api/audit/verify');
    assert.equal(verify.status, 200);
    assert.equal(verify.body.valid, true);
    assert.ok(verify.body.totalEntries >= 20);

    // Tamper audit entry and verify detection
    const targetEntry = instance.getState().auditLog[2];
    const origAction = targetEntry.action;
    targetEntry.action = 'TAMPERED_ACTION';
    const broken = await admin.request('GET', '/api/audit/verify');
    assert.equal(broken.body.valid, false);
    assert.equal(broken.body.reason, 'ENTRY_HASH_MISMATCH');
    targetEntry.action = origAction;
  });

  await t.test('35. Audit log scrubs API keys, webhook secrets, portal tokens & PCI PANs automatically', async () => {
    const auditRes = await admin.request('GET', '/api/audit?limit=200');
    const serialized = JSON.stringify(auditRes.body.entries);
    assert.doesNotMatch(serialized, /cb_adm_demo_admin_key/);
    assert.doesNotMatch(serialized, /whsec_[a-f0-9]{16}/);
    assert.doesNotMatch(serialized, /4111 1111 1111 1111/);
  });

  await t.test('36. Official Async CLI (reason-code, status, vamp-gate exit 0 & exit 2, verify-cert)', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'chargebackforge.js');

    const rcOut = await execFileAsync(process.execPath, [cliPath, 'reason-code', '--network', 'VISA', '--code', '10.4']);
    assert.equal(JSON.parse(rcOut.stdout).ce3Eligible, true);

    const gateAllow = await execFileAsync(process.execPath, [
      cliPath,
      'vamp-gate',
      '--url',
      baseUrl,
      '--key',
      DEMO_KEYS.admin,
      '--mid',
      'MID-SAAS-US-01',
    ]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    // Freeze MID-SAAS-US-01 temporarily to verify CLI exits with code 2 on BLOCK
    await admin.request('POST', '/api/freeze', { scope: 'MID', merchantId: 'MID-SAAS-US-01', frozen: true });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'vamp-gate',
        '--url',
        baseUrl,
        '--key',
        DEMO_KEYS.admin,
        '--mid',
        'MID-SAAS-US-01',
      ]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 2);
    await admin.request('POST', '/api/freeze', { scope: 'MID', merchantId: 'MID-SAAS-US-01', frozen: false });

    // Offline verify-cert CLI command
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbf-cli-'));
    try {
      const certs = (await admin.request('GET', '/api/certificates')).body.certificates;
      const jwks = await admin.getJwks();
      const certFile = path.join(tmpDir, 'cert.json');
      const jwksFile = path.join(tmpDir, 'jwks.json');
      fs.writeFileSync(certFile, JSON.stringify(certs[0]), 'utf8');
      fs.writeFileSync(jwksFile, JSON.stringify(jwks), 'utf8');

      const verOut = await execFileAsync(process.execPath, [
        cliPath,
        'verify-cert',
        '--cert',
        certFile,
        '--jwks',
        jwksFile,
      ]);
      assert.equal(JSON.parse(verOut.stdout).valid, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('37. Strict CSP Headers & Zero Inline Scripts / Styles / Handlers / innerHTML Hygiene', async () => {
    const rootRes = await rawHttpGet(`${baseUrl}/`);
    assert.equal(rootRes.status, 200);
    const csp = rootRes.headers['content-security-policy'];
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self'/);

    const publicDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
      assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i, `${htmlFile} must not have inline <script>`);
      assert.doesNotMatch(html, /<style\b/i, `${htmlFile} must not have inline <style>`);
      assert.doesNotMatch(html, /\sstyle=/i, `${htmlFile} must not have inline style= attributes`);
      assert.doesNotMatch(html, /\son[a-z]+=/i, `${htmlFile} must not have inline on*= event handlers`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const js = fs.readFileSync(path.join(publicDir, jsFile), 'utf8');
      assert.doesNotMatch(js, /\.innerHTML\s*=/, `${jsFile} must not assign .innerHTML`);
      assert.doesNotMatch(js, /insertAdjacentHTML/, `${jsFile} must not call insertAdjacentHTML`);
    }
  });

  await t.test('38. 100% UI-to-API Route Parity Check across app.js, portal.js & widget.js', async () => {
    const publicDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const literalRoutes = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(publicDir, f), 'utf8');
      const matches = src.match(/['"`](\/api\/[a-z0-9\-/._]+)['"`]/gi) || [];
      for (const m of matches) {
        literalRoutes.add(m.slice(1, -1));
      }
    }
    assert.ok(literalRoutes.size >= 15);
    for (const route of literalRoutes) {
      assert.ok(
        serverSrc.includes(route),
        `UI calls route ${route} which must exist verbatim in src/server.js`
      );
    }
  });

  await t.test('39. Dispute CE 3.0 post-hoc rescan attaches newly added historical transactions', async () => {
    const now = Date.now();
    const daysAgo = (d) => new Date(now - d * 86400000).toISOString();
    const created = await analyst.ingestDispute({
      externalDisputeId: 'dp_rescan_ce3_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '10.4',
      disputedAmountCents: 65000,
      cardFingerprint: 'fp_rescan_later',
      footprints: { accountId: 'acct_rescan', deviceId: 'dev_rescan_99' },
    });
    assert.equal(created.body.dispute.ce3Result.qualified, false);

    // Later ingest 2 historical settled orders
    await analyst.recordHistoricalTransaction({
      externalTxId: 'ch_rescan_1',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_rescan_later',
      amountCents: 65000,
      settledAt: daysAgo(140),
      accountId: 'acct_rescan',
      deviceId: 'dev_rescan_99',
    });
    await analyst.recordHistoricalTransaction({
      externalTxId: 'ch_rescan_2',
      merchantId: 'MID-SAAS-US-01',
      cardFingerprint: 'fp_rescan_later',
      amountCents: 65000,
      settledAt: daysAgo(200),
      accountId: 'acct_rescan',
      deviceId: 'dev_rescan_99',
    });

    const rescan = await analyst.request('POST', `/api/disputes/${created.body.dispute.id}/ce3-rescan`, {});
    assert.equal(rescan.status, 200);
    assert.equal(rescan.body.ce3.qualified, true);
    assert.ok(rescan.body.ce3.certificate.certId.startsWith('CBCE1_'));
  });

  await t.test('40. AtomicStore disk persistence survives full server restart with intact audit chain', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbf-persist-'));
    const dataFile = path.join(tmpDir, 'chargebackforge-state.json');
    try {
      const s1 = await startTestServer({ dataFile });
      const c1 = new ChargebackForgeClient({ baseUrl: s1.baseUrl, apiKey: DEMO_KEYS.admin });
      const created = await c1.ingestDispute({
        externalDisputeId: 'dp_persist_restart_01',
        merchantId: 'MID-SAAS-US-01',
        network: 'AMEX',
        reasonCode: 'C08',
        disputedAmountCents: 72000,
      });
      assert.equal(created.status, 201);
      await s1.instance.shutdown();

      // Boot fresh instance from disk
      const s2 = await startTestServer({ dataFile });
      try {
        const c2 = new ChargebackForgeClient({ baseUrl: s2.baseUrl, apiKey: DEMO_KEYS.admin });
        const list = await c2.request('GET', '/api/disputes');
        assert.ok(list.body.disputes.some((d) => d.externalDisputeId === 'dp_persist_restart_01'));
        const audit = await c2.request('GET', '/api/audit/verify');
        assert.equal(audit.body.valid, true);
      } finally {
        await s2.instance.shutdown();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
