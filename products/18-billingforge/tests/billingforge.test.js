import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

import {
  formatMinorUnits,
  calculateRecurringAmountCents,
  normalizeToMrrCents,
  calculateProration,
  calculateDiscountCents,
  calculateTaxCents,
  calculateMeteredComponentCents
} from '../src/pricing-engine.js';
import { allocateExactBuckets } from '../src/revrec-engine.js';
import { validateOutboundUrl, verifyWebhookSignature, verifyAuditChain } from '../src/security.js';
import { createBillingForgeApp } from '../src/server.js';
import {
  BillingForgeClient,
  verifyInvoiceReceiptOffline,
  entitlementGuardMiddleware,
  webhookVerifierMiddleware
} from '../sdk/index.js';

const execFileAsync = promisify(execFile);

async function startTestServer(opts = {}) {
  const app = createBillingForgeApp({
    dataFile: null,
    adminToken: 'bf_adm_test_secret_token',
    masterSecret: 'bf_test_master_secret_key',
    ...opts
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const client = new BillingForgeClient({ baseUrl, apiKey: app.adminToken });
  return { app, baseUrl, client };
}

test('1. Integer-Cent Pricing Models, Multi-Currency Minor Units & MRR Normalization', () => {
  assert.equal(formatMinorUnits(123456, 'USD'), '$1,234.56');
  assert.equal(formatMinorUnits(-500, 'EUR'), '-€5.00');
  assert.equal(formatMinorUnits(149000, 'VND'), '149,000₫');
  assert.equal(formatMinorUnits(2500, 'JPY'), '2,500¥');

  // Graduated tiers: 1..10 @ $20, 11..25 @ $15, 26+ @ $10
  const gradPlan = {
    billingModel: 'graduated',
    tiers: [
      { upTo: 10, unitAmountCents: 2000 },
      { upTo: 25, unitAmountCents: 1500 },
      { upTo: null, unitAmountCents: 1000 }
    ]
  };
  // 30 seats = 10*2000 + 15*1500 + 5*1000 = 20000 + 22500 + 5000 = 47500 cents
  assert.equal(calculateRecurringAmountCents(gradPlan, 30), 47500);

  // Volume tiers: 30 seats all @ $10 = 30000 cents
  const volPlan = { ...gradPlan, billingModel: 'volume' };
  assert.equal(calculateRecurringAmountCents(volPlan, 30), 30000);

  // Hybrid: $99 base + 4 seats @ $15 = $159.00
  const hybrid = { billingModel: 'hybrid', baseAmountCents: 9900, unitAmountCents: 1500 };
  assert.equal(calculateRecurringAmountCents(hybrid, 4), 15900);

  // Metered component with included allowance and block size
  const meteredCents = calculateMeteredComponentCents({ includedUnits: 100, blockSize: 10, unitAmountCents: 250 }, 125);
  // billable = 25 -> ceil(25/10) = 3 blocks * 250 = 750 cents
  assert.equal(meteredCents, 750);

  // MRR normalization: $12,000 annual -> $1,000 MRR; $100 annual -> 833 cents ($8.33)
  assert.equal(normalizeToMrrCents(1200000, 'annual'), 100000);
  assert.equal(normalizeToMrrCents(10000, 'annual'), 833);
  assert.equal(normalizeToMrrCents(30000, 'quarterly'), 10000);
});

test('2. Exact Integer-Cent Mid-Cycle Proration Engine (Upgrade, Downgrade & Zero-Drift)', () => {
  const start = Date.parse('2026-01-01T00:00:00Z');
  const end = Date.parse('2026-01-31T00:00:00Z'); // 30 days exact
  const mid = Date.parse('2026-01-16T00:00:00Z'); // exactly 50% remaining

  // Mid-cycle upgrade from $100.00 -> $250.00 at exact 50%
  const up = calculateProration({
    periodStartMs: start,
    periodEndMs: end,
    effectiveMs: mid,
    oldPlanName: 'Starter',
    newPlanName: 'Pro',
    oldQuantity: 1,
    newQuantity: 1,
    oldRecurringCents: 10000,
    newRecurringCents: 25000
  });
  assert.equal(up.unusedCreditCents, -5000);
  assert.equal(up.remainingChargeCents, 12500);
  assert.equal(up.netProrationCents, 7500);
  assert.equal(up.lineItems.length, 2);

  // Mid-cycle downgrade from $200.00 -> $50.00 at 25% remaining (Jan 23.5 -> exact ms)
  const qtr = start + Math.floor((end - start) * 0.75);
  const down = calculateProration({
    periodStartMs: start,
    periodEndMs: end,
    effectiveMs: qtr,
    oldPlanName: 'Pro',
    newPlanName: 'Starter',
    oldQuantity: 1,
    newQuantity: 1,
    oldRecurringCents: 20000,
    newRecurringCents: 5000
  });
  assert.equal(down.unusedCreditCents, -5000);
  assert.equal(down.remainingChargeCents, 1250);
  assert.equal(down.netProrationCents, -3750);

  // Behavior 'none' yields 0
  const none = calculateProration({
    periodStartMs: start,
    periodEndMs: end,
    effectiveMs: mid,
    oldPlanName: 'A',
    newPlanName: 'B',
    oldQuantity: 1,
    newQuantity: 2,
    oldRecurringCents: 10000,
    newRecurringCents: 20000,
    behavior: 'none'
  });
  assert.equal(none.netProrationCents, 0);
  assert.equal(none.lineItems.length, 0);
});

test('3. Coupons, Tax-Exclusive, Tax-Inclusive & EU B2B Reverse-Charge VAT Math', () => {
  assert.equal(calculateDiscountCents(10000, { type: 'percent', percentOffBps: 1550 }), 1550);
  assert.equal(calculateDiscountCents(3000, { type: 'amount', amountOffCents: 5000, currency: 'USD' }, 'USD'), 3000);

  const excl = calculateTaxCents(10000, { taxRateBps: 800, taxInclusive: false });
  assert.equal(excl.taxCents, 800);
  assert.equal(excl.grossWithTaxCents, 10800);

  // Tax-inclusive $108.00 at 8% VAT -> net $100.00, tax $8.00
  const incl = calculateTaxCents(10800, { taxRateBps: 800, taxInclusive: true });
  assert.equal(incl.netBeforeTaxCents, 10000);
  assert.equal(incl.taxCents, 800);

  const rev = calculateTaxCents(10000, { taxRateBps: 2000, reverseCharge: true });
  assert.equal(rev.taxCents, 0);
  assert.equal(rev.reverseChargeApplied, true);
});

test('4. ASC 606 Exact Integer-Cent Allocation (Zero Penny Loss Invariant)', () => {
  const b3 = allocateExactBuckets(10000, 3);
  assert.deepEqual(b3, [3334, 3333, 3333]);
  assert.equal(b3.reduce((a, b) => a + b, 0), 10000);

  const b365 = allocateExactBuckets(1200000, 365);
  assert.equal(b365.length, 365);
  assert.equal(b365.reduce((a, b) => a + b, 0), 1200000);
});

test('5. Health, Ed25519 JWKS Discovery & Seeded Zero-Drift Financial Integrity', async () => {
  const { app, client } = await startTestServer();
  try {
    const health = await client.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.trialBalanceBalanced, true);
    assert.equal(health.auditChainValid, true);

    const jwks = await client.getJwks();
    assert.ok(jwks.keys.length >= 1);
    assert.equal(jwks.keys[0].alg, 'EdDSA');
    assert.ok(jwks.keys[0].publicKeyPem.includes('BEGIN PUBLIC KEY'));

    const { analytics } = await client.getAnalytics();
    assert.ok(analytics.mrrCents > 0);
    assert.equal(analytics.arrCents, analytics.mrrCents * 12);
    assert.equal(analytics.trialBalance.balanced, true);
    assert.equal(analytics.trialBalance.varianceCents, 0);
  } finally {
    await app.close();
  }
});

test('6. Plans, Coupons, Customers & Idempotent Subscription Creation', async () => {
  const { app, client } = await startTestServer();
  try {
    const { plan } = await client.createPlan({
      name: 'Scale Seat Plan',
      billingModel: 'per_seat',
      interval: 'monthly',
      unitAmountCents: 3000,
      entitlements: ['api_access', 'priority_sla']
    });
    const { coupon } = await client.createCoupon({
      code: 'PROMO10',
      type: 'percent',
      percentOffBps: 1000,
      duration: 'once',
      maxRedemptions: 1
    });
    const { customer } = await client.createCustomer({
      company: 'Beta Systems',
      name: 'Ada Lovelace',
      email: 'ada@beta.example',
      taxRateBps: 1000
    });

    const first = await client.createSubscription({
      customerId: customer.id,
      planId: plan.id,
      quantity: 5,
      couponCode: coupon.code,
      idempotencyKey: 'sub-idem-beta-1'
    });
    assert.equal(first.idempotentHit, false);
    assert.equal(first.subscription.recurringAmountCents, 15000);
    // Subtotal 15000 - 10% (1500) = 13500 + 10% tax (1350) = 14850
    assert.equal(first.invoice.subtotalCents, 15000);
    assert.equal(first.invoice.discountCents, 1500);
    assert.equal(first.invoice.taxCents, 1350);
    assert.equal(first.invoice.totalCents, 14850);

    // Retry with same idempotencyKey returns existing subscription without double billing
    const retry = await client.createSubscription({
      customerId: customer.id,
      planId: plan.id,
      quantity: 5,
      couponCode: coupon.code,
      idempotencyKey: 'sub-idem-beta-1'
    });
    assert.equal(retry.idempotentHit, true);
    assert.equal(retry.subscription.id, first.subscription.id);

    // Max redemption (1) blocks second customer from reusing PROMO10
    await assert.rejects(
      () => client.createSubscription({ customerId: customer.id, planId: plan.id, quantity: 1, couponCode: 'PROMO10' }),
      (err) => err.statusCode === 400 && err.code === 'COUPON_EXHAUSTED'
    );
  } finally {
    await app.close();
  }
});

test('7. Mid-Cycle Upgrade & Seat Expansion: Proration Invoice & MRR Expansion Waterfall', async () => {
  const { app, client } = await startTestServer();
  try {
    const { customer } = await client.createCustomer({
      company: 'Expand Co',
      name: 'Sam',
      email: 'sam@expand.example',
      taxRateBps: 0
    });
    const startIso = '2026-06-01T00:00:00.000Z';
    const midIso = '2026-06-16T00:00:00.000Z'; // 15/30 = 50% remaining

    const created = await client.createSubscription({
      customerId: customer.id,
      planId: 'pln_growth_seat_mo', // $29/seat
      quantity: 2,
      startDate: startIso,
      markPaidImmediately: true
    });
    assert.equal(created.subscription.mrrCents, 5800);

    const { preview } = await client.previewProration(created.subscription.id, {
      newQuantity: 6,
      effectiveAt: midIso
    });
    // Old $58 -> New $174 -> 50% remaining: credit -$29 (-2900), charge +$87 (+8700) -> net +$58 (+5800)
    assert.equal(preview.proration.unusedCreditCents, -2900);
    assert.equal(preview.proration.remainingChargeCents, 8700);
    assert.equal(preview.proration.netProrationCents, 5800);
    assert.equal(preview.deltaMrrCents, 11600);

    const applied = await client.changeSubscription(created.subscription.id, {
      newQuantity: 6,
      effectiveAt: midIso,
      markPaidImmediately: true
    });
    assert.equal(applied.subscription.quantity, 6);
    assert.equal(applied.prorationInvoice.totalCents, 5800);
    assert.equal(applied.prorationInvoice.status, 'paid');

    const { analytics } = await client.getAnalytics();
    assert.ok(analytics.waterfall.expansionMrrCents >= 11600);
    assert.equal(analytics.trialBalance.balanced, true);
  } finally {
    await app.close();
  }
});

test('8. Mid-Cycle Downgrade Generates Customer Credit Balance Auto-Applied to Next Invoice', async () => {
  const { app, client } = await startTestServer();
  try {
    const { customer } = await client.createCustomer({
      company: 'RightSize Inc',
      name: 'Maya',
      email: 'maya@rightsize.example',
      taxRateBps: 0
    });
    const startIso = '2026-06-01T00:00:00.000Z';
    const midIso = '2026-06-16T00:00:00.000Z';

    const created = await client.createSubscription({
      customerId: customer.id,
      planId: 'pln_growth_seat_mo', // $29/seat
      quantity: 10, // $290
      startDate: startIso,
      markPaidImmediately: true
    });

    // Downgrade 10 -> 2 seats at 50% -> -$145 + $29 = -$116 credit balance
    const down = await client.changeSubscription(created.subscription.id, {
      newQuantity: 2,
      effectiveAt: midIso
    });
    assert.equal(down.preview.proration.netProrationCents, -11600);

    const { customers } = await client.listCustomers();
    const updatedCus = customers.find((c) => c.id === customer.id);
    assert.equal(updatedCus.creditBalanceCents, 11600);

    // Renewal on July 1 ($58 invoice) should consume $58 of credit balance -> amountDue = $0 (auto-paid)
    const tick = await client.runBillingTick('2026-07-02T00:00:00.000Z');
    assert.ok(tick.renewed.includes(created.subscription.id));

    const { invoices } = await client.listInvoices();
    const renewalInv = invoices.find((i) => i.subscriptionId === created.subscription.id && i.creditAppliedCents > 0);
    assert.ok(renewalInv);
    assert.equal(renewalInv.creditAppliedCents, 5800);
    assert.equal(renewalInv.amountDueCents, 0);
    assert.equal(renewalInv.status, 'paid');

    const { customers: afterCusts } = await client.listCustomers();
    assert.equal(afterCusts.find((c) => c.id === customer.id).creditBalanceCents, 5800);
  } finally {
    await app.close();
  }
});

test('9. Hybrid Metered Usage Dedup, Trial-to-Paid Conversion & Scheduled Cancel Tick', async () => {
  const { app, client } = await startTestServer();
  try {
    const { customer } = await client.createCustomer({
      company: 'AI Metered Co',
      name: 'Lin',
      email: 'lin@aimeter.example'
    });
    const startIso = '2026-08-01T00:00:00.000Z';
    const created = await client.createSubscription({
      customerId: customer.id,
      planId: 'pln_ai_hybrid_mo', // $99 base + $15/seat + 100 free tokens then $0.25/pack
      quantity: 2,
      trialDays: 14,
      startDate: startIso
    });
    assert.equal(created.subscription.status, 'trialing');
    assert.equal(created.invoice, null);

    // Record metered usage with duplicate idempotencyKey
    const u1 = await client.recordUsage({
      subscriptionId: created.subscription.id,
      metricKey: 'ai_tokens_1k',
      quantity: 180,
      idempotencyKey: 'usg-dedup-1'
    });
    const u2 = await client.recordUsage({
      subscriptionId: created.subscription.id,
      metricKey: 'ai_tokens_1k',
      quantity: 180,
      idempotencyKey: 'usg-dedup-1'
    });
    assert.equal(u1.idempotentHit, false);
    assert.equal(u2.idempotentHit, true);

    // Advance past 14-day trial -> converts to active + bills recurring ($99+$30=$129) + 80 overage packs ($20) = $149
    const tick1 = await client.runBillingTick('2026-08-16T00:00:00.000Z');
    assert.ok(tick1.renewed.includes(created.subscription.id));

    const { invoices } = await client.listInvoices();
    const inv = invoices.find((i) => i.subscriptionId === created.subscription.id);
    assert.ok(inv);
    assert.equal(inv.subtotalCents, 12900 + 2000);
    assert.ok(inv.lineItems.some((l) => l.type === 'metered_usage' && l.amountCents === 2000));

    // Schedule cancel at period end, then tick past period end
    await client.cancelSubscription(created.subscription.id, true);
    const tick2 = await client.runBillingTick('2026-09-20T00:00:00.000Z');
    assert.ok(tick2.canceled.includes(created.subscription.id));
  } finally {
    await app.close();
  }
});

test('10. Partial/Full Payments, Overpayment Rejection & Idempotency', async () => {
  const { app, client } = await startTestServer();
  try {
    const { invoices } = await client.listInvoices();
    const openInv = invoices.find((i) => i.status === 'open');
    assert.ok(openInv);

    // Overpayment rejected
    await assert.rejects(
      () => client.payInvoice(openInv.id, { amountCents: openInv.amountDueCents + 1 }),
      (err) => err.statusCode === 400 && err.code === 'OVERPAYMENT_REJECTED'
    );

    // Partial payment with idempotency
    const partAmt = Math.floor(openInv.amountDueCents / 2);
    const p1 = await client.payInvoice(openInv.id, { amountCents: partAmt, idempotencyKey: 'pay-part-1' });
    assert.equal(p1.invoice.status, 'open');
    assert.equal(p1.invoice.amountPaidCents, partAmt);

    const p1Dup = await client.payInvoice(openInv.id, { amountCents: partAmt, idempotencyKey: 'pay-part-1' });
    assert.equal(p1Dup.idempotentHit, true);

    // Pay remainder -> PAID + receipt reflects paid
    const p2 = await client.payInvoice(openInv.id, { amountCents: p1.invoice.amountDueCents });
    assert.equal(p2.invoice.status, 'paid');
    assert.equal(p2.invoice.amountDueCents, 0);
    assert.equal(p2.invoice.receipt.payload.status, 'paid');
  } finally {
    await app.close();
  }
});

test('11. Credit Notes (Balance & Refund) + ASC 606 Deferred Reduction & Zero-Drift GL', async () => {
  const { app, client } = await startTestServer();
  try {
    const { invoices } = await client.listInvoices();
    const paidInv = invoices.find((i) => i.status === 'paid' && i.totalCents >= 5000);
    assert.ok(paidInv);

    const { creditNote } = await client.issueCreditNote(paidInv.id, {
      amountCents: 2500,
      reason: 'sla_goodwill_credit',
      settlement: 'customer_balance'
    });
    assert.ok(creditNote.number.startsWith('CN-'));
    assert.equal(creditNote.amountCents, 2500);

    const { customers } = await client.listCustomers();
    const cus = customers.find((c) => c.id === paidInv.customerId);
    assert.ok(cus.creditBalanceCents >= 2500);

    const revrec = await client.getRevRec();
    assert.equal(revrec.trialBalance.balanced, true);
    assert.equal(revrec.trialBalance.varianceCents, 0);
  } finally {
    await app.close();
  }
});

test('12. Smart Dunning Recovery: Soft Decline Retries & Auto-Recovery Reactivation', async () => {
  const { app, client } = await startTestServer();
  try {
    const before = await client.getDunning();
    const activeCampaign = before.campaigns.find((c) => c.status === 'active');
    assert.ok(activeCampaign);

    // Advance clock 2 days -> soft decline retry fails, still active
    const futureFail = new Date(Date.now() + 2 * 86400000).toISOString();
    const tickFail = await client.runDunningTick({ nowIso: futureFail, simulateOutcome: 'fail', failureCode: 'processing_error' });
    assert.equal(tickFail.retried.length, 1);
    assert.equal(tickFail.exhausted.length, 0);

    // Advance clock 10 days -> simulate auto-retry recovery!
    const futureRecover = new Date(Date.now() + 10 * 86400000).toISOString();
    const tickRec = await client.runDunningTick({ nowIso: futureRecover, simulateOutcome: 'recover' });
    assert.equal(tickRec.recovered.length, 1);

    const after = await client.getDunning();
    const recCamp = after.campaigns.find((c) => c.id === activeCampaign.id);
    assert.equal(recCamp.status, 'recovered');
    assert.ok(recCamp.recoveredCents > 0);

    const { subscriptions } = await client.listSubscriptions();
    const reactivated = subscriptions.find((s) => s.id === activeCampaign.subscriptionId);
    assert.equal(reactivated.status, 'active');
  } finally {
    await app.close();
  }
});

test('13. Smart Dunning Hard-Decline Immediate Escalation & Subscription Exhaustion Action', async () => {
  const { app, client } = await startTestServer();
  try {
    await client.updateDunningPolicy({ exhaustionAction: 'pause_subscription', hardDeclineImmediateEscalation: true });
    const { customer } = await client.createCustomer({ company: 'FraudCard Co', name: 'X', email: 'x@fraud.example' });
    const { subscription, invoice } = await client.createSubscription({
      customerId: customer.id,
      planId: 'pln_starter_mo',
      quantity: 1,
      markPaidImmediately: false
    });

    const fail = await client.failInvoicePayment(invoice.id, {
      failureCode: 'stolen_card',
      failureMessage: 'Card reported stolen'
    });
    assert.equal(fail.exhausted, true);
    assert.equal(fail.campaign.declineType, 'hard');
    assert.equal(fail.campaign.status, 'exhausted');
    assert.equal(fail.invoice.status, 'uncollectible');
    assert.equal(fail.subscription.status, 'paused');

    // Resume subscription after customer resolves issue
    const resumed = await client.resumeSubscription(subscription.id);
    assert.equal(resumed.subscription.status, 'active');
  } finally {
    await app.close();
  }
});

test('14. ASC 606 Revenue Recognition Tick Across Future Months + Zero-Drift Trial Balance', async () => {
  const { app, client } = await startTestServer();
  try {
    const before = await client.getRevRec();
    const annualSchedule = before.schedules.find((s) => s.totalRecognizableCents === 1200000);
    assert.ok(annualSchedule);
    assert.ok(annualSchedule.deferredCents > 0);

    // Recognize all buckets up to 2 years in the future -> 100% recognized, $0 deferred
    const farFuture = '2029-12-31';
    const rec = await client.recognizeRevenue(farFuture);
    assert.ok(rec.bucketsRecognized > 0);
    assert.equal(rec.trialBalance.balanced, true);
    assert.equal(rec.trialBalance.varianceCents, 0);

    const after = await client.getRevRec();
    const afterAnnual = after.schedules.find((s) => s.id === annualSchedule.id);
    assert.equal(afterAnnual.deferredCents, 0);
    assert.equal(afterAnnual.recognizedCents, 1200000);
  } finally {
    await app.close();
  }
});

test('15. Native Ed25519 Invoice Receipts, Dual-Key Zero-Downtime Rotation & Offline SDK Verification', async () => {
  const { app, baseUrl, client } = await startTestServer();
  try {
    const { invoices: invs1 } = await client.listInvoices();
    const oldInv = invs1[0];
    const oldKeyId = oldInv.receipt.keyId;

    // Rotate active Ed25519 keypair
    const rotRes = await fetch(`${baseUrl}/api/keys/rotate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${app.adminToken}`, 'Content-Type': 'application/json' },
      body: '{}'
    }).then((r) => r.json());
    assert.ok(rotRes.activeKey.keyId !== oldKeyId);

    // Create a new subscription -> new invoice signed with new key
    const { invoice: newInv } = await client.createSubscription({
      customerId: 'cus_acme_corp',
      planId: 'pln_starter_mo',
      quantity: 1
    });
    assert.equal(newInv.receipt.keyId, rotRes.activeKey.keyId);

    // Verify BOTH old and new invoices via API and completely OFFLINE using JWKS
    const jwks = await client.getJwks();
    assert.equal(jwks.keys.length, 2);

    const vOldApi = await client.verifyInvoice(oldInv.id);
    const vNewApi = await client.verifyInvoice(newInv.id);
    assert.equal(vOldApi.verification.valid, true);
    assert.equal(vNewApi.verification.valid, true);

    assert.equal(verifyInvoiceReceiptOffline(oldInv.receipt, jwks).valid, true);
    assert.equal(verifyInvoiceReceiptOffline(newInv.receipt, jwks).valid, true);

    // Tampered totalCents fails offline Ed25519 verification
    const tampered = structuredClone(newInv.receipt);
    tampered.payload.totalCents += 1;
    assert.equal(verifyInvoiceReceiptOffline(tampered, jwks).valid, false);
  } finally {
    await app.close();
  }
});

test('16. Scoped Customer-Pinned RBAC Tokens, Cross-Customer Isolation & Revocation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // Mint an observer token pinned exclusively to cus_acme_corp
    const created = await fetch(`${baseUrl}/api/tokens`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${app.adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Acme Scoped Observer', role: 'observer', customerAllowlist: ['cus_acme_corp'] })
    }).then((r) => r.json());
    assert.ok(created.token.startsWith('bf_obs_'));

    const scopedClient = new BillingForgeClient({ baseUrl, apiKey: created.token });

    // Only sees Acme's customers & invoices
    const { customers } = await scopedClient.listCustomers();
    assert.equal(customers.length, 1);
    assert.equal(customers[0].id, 'cus_acme_corp');

    // Cannot create plans (observer is read-only -> 403)
    await assert.rejects(
      () => scopedClient.createPlan({ name: 'Forbidden', unitAmountCents: 100 }),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN'
    );

    // Cannot access another customer's entitlements -> 403 CUSTOMER_SCOPE_FORBIDDEN
    await assert.rejects(
      () => scopedClient.getEntitlements('cus_nordic_ai'),
      (err) => err.statusCode === 403 && err.code === 'CUSTOMER_SCOPE_FORBIDDEN'
    );

    // Revoke token -> immediate 401
    await fetch(`${baseUrl}/api/tokens/${created.record.id}/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${app.adminToken}` }
    });
    await assert.rejects(
      () => scopedClient.listCustomers(),
      (err) => err.statusCode === 401
    );
  } finally {
    await app.close();
  }
});

test('17. Zero-Leakage Signed Customer Billing Portal & Instant JTI Revocation', async () => {
  const { app, baseUrl, client } = await startTestServer();
  try {
    const link = await client.createPortalLink('cus_acme_corp', 60);
    assert.ok(link.token && link.jti);

    const overview = await fetch(`${baseUrl}/api/portal/overview`, {
      headers: { 'X-Portal-Token': link.token }
    }).then((r) => r.json());

    // Zero internal admin data leakage
    assert.equal(overview.customer.id, 'cus_acme_corp');
    assert.equal(overview.customer.internalRiskNotes, undefined);
    assert.equal(overview.customer.internalCostCenter, undefined);
    assert.ok(overview.invoices.every((i) => i.customerId === 'cus_acme_corp'));

    // Self-serve payment method update works
    const pmUpdate = await fetch(`${baseUrl}/api/portal/payment-method`, {
      method: 'POST',
      headers: { 'X-Portal-Token': link.token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ brand: 'mastercard', last4: '9911', expMonth: 10, expYear: 2030 })
    }).then((r) => r.json());
    assert.equal(pmUpdate.customer.paymentMethod.last4, '9911');

    // Cross-customer invoice access via portal returns 404
    const { invoices } = await client.listInvoices();
    const otherInv = invoices.find((i) => i.customerId !== 'cus_acme_corp');
    const crossRes = await fetch(`${baseUrl}/api/portal/invoices/${otherInv.id}/html`, {
      headers: { 'X-Portal-Token': link.token }
    });
    assert.equal(crossRes.status, 404);

    // Instant JTI revocation kills portal session
    await fetch(`${baseUrl}/api/portal-tokens/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${app.adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ jti: link.jti })
    });
    const afterRevoke = await fetch(`${baseUrl}/api/portal/overview`, {
      headers: { 'X-Portal-Token': link.token }
    });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await app.close();
  }
});

test('18. SSRF Guard & Live Dual-Secret HMAC-SHA256 Webhook Delivery + Rotation + Verifier Middleware', async () => {
  // Verify SSRF blocks cloud metadata, loopback, RFC1918, decimal IP, embedded creds, file://
  for (const bad of [
    'http://169.254.169.254/latest/meta-data/',
    'http://127.0.0.1:8080/hook',
    'http://localhost/hook',
    'http://[::1]/hook',
    'http://10.0.0.5/hook',
    'http://192.168.1.1/hook',
    'http://2130706433/hook',
    'http://user:pass@example.com/hook',
    'file:///etc/passwd'
  ]) {
    assert.equal(validateOutboundUrl(bad).ok, false, `Expected SSRF block for ${bad}`);
  }
  assert.equal(validateOutboundUrl('https://hooks.customer.example/billing').ok, true);

  // Spin up local webhook receiver and test live dual-secret rotation + verifier middleware
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkPort = sink.address().port;

  const { app, baseUrl } = await startTestServer({ allowPrivateWebhooks: true });
  try {
    const created = await fetch(`${baseUrl}/api/webhooks`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${app.adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Local Sink', url: `http://127.0.0.1:${sinkPort}/hook` })
    }).then((r) => r.json());
    const oldSecret = created.signingSecret;

    // Rotate secret -> dual-secret header includes both new and old signatures
    const rotated = await fetch(`${baseUrl}/api/webhooks/${created.endpoint.id}/rotate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${app.adminToken}` }
    }).then((r) => r.json());
    const newSecret = rotated.newSigningSecret;

    await fetch(`${baseUrl}/api/webhooks/test`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${app.adminToken}` }
    });

    assert.equal(received.length, 1);
    const { headers, rawBody } = received[0];
    // Both old and new secrets verify!
    assert.equal(verifyWebhookSignature(rawBody, headers['x-billingforge-signature'], headers['x-billingforge-timestamp'], [oldSecret]).valid, true);
    assert.equal(verifyWebhookSignature(rawBody, headers['x-billingforge-signature'], headers['x-billingforge-timestamp'], [newSecret]).valid, true);

    // Replay tolerance rejects stale timestamp (> 300s old)
    const staleCheck = verifyWebhookSignature(rawBody, headers['x-billingforge-signature'], '1600000000', [newSecret], 300);
    assert.equal(staleCheck.valid, false);

    // Express webhookVerifierMiddleware passes valid & rejects invalid
    const mw = webhookVerifierMiddleware({ secrets: [newSecret] });
    let nextCalled = false;
    mw({ rawBody, headers }, { statusCode: 200, end() {} }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    let rejectedStatus = 0;
    mw({ rawBody, headers: { 'x-billingforge-signature': 'v1=deadbeef', 'x-billingforge-timestamp': headers['x-billingforge-timestamp'] } }, {
      set statusCode(s) { rejectedStatus = s; },
      end() {}
    }, () => {});
    assert.equal(rejectedStatus, 401);
  } finally {
    await app.close();
    await new Promise((r) => sink.close(r));
  }
});

test('19. Live Server-Sent Events (/api/stream) Broadcasts Payment Events in Real Time', async () => {
  const { app, baseUrl, client } = await startTestServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?token=${encodeURIComponent(app.adminToken)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // First chunk is 'event: connected'
    const first = await reader.read();
    assert.ok(decoder.decode(first.value).includes('event: connected'));

    // Trigger invoice payment and confirm SSE frame arrives
    const { invoices } = await client.listInvoices();
    const openInv = invoices.find((i) => i.status === 'open');
    await client.payInvoice(openInv.id);

    const second = await reader.read();
    const frameText = decoder.decode(second.value);
    assert.ok(frameText.includes('event: invoice.paid'));
    controller.abort();
  } finally {
    await app.close();
  }
});

test('20. Compliance Exports: Raw UTF-8 BOM Formula-Safe CSV, XSS-Safe A4 HTML, Prometheus & Forensic Bundle', async () => {
  const { app, baseUrl, client } = await startTestServer();
  try {
    // Create customer with Excel formula injection + XSS payload in company name
    const { customer } = await client.createCustomer({
      company: '=HYPERLINK("http://evil.test","Click") <script>alert(1)</script>',
      name: '+2+5+cmd',
      email: 'formula@evil.example'
    });
    const { invoice } = await client.createSubscription({
      customerId: customer.id,
      planId: 'pln_starter_mo',
      quantity: 1
    });

    // Inspect raw bytes of Invoices CSV for UTF-8 BOM (0xEF 0xBB 0xBF) + formula neutralization
    const invCsvBuf = Buffer.from(await fetch(`${baseUrl}/api/exports/invoices.csv`, {
      headers: { Authorization: `Bearer ${app.adminToken}` }
    }).then((r) => r.arrayBuffer()));
    assert.equal(invCsvBuf[0], 0xef);
    assert.equal(invCsvBuf[1], 0xbb);
    assert.equal(invCsvBuf[2], 0xbf);
    const invCsvStr = invCsvBuf.subarray(3).toString('utf8');
    assert.ok(invCsvStr.includes(`"'=HYPERLINK`));

    // General Ledger CSV also has raw UTF-8 BOM
    const glCsvBuf = Buffer.from(await fetch(`${baseUrl}/api/exports/general-ledger.csv`, {
      headers: { Authorization: `Bearer ${app.adminToken}` }
    }).then((r) => r.arrayBuffer()));
    assert.equal(glCsvBuf[0], 0xef);
    assert.equal(glCsvBuf[1], 0xbb);
    assert.equal(glCsvBuf[2], 0xbf);

    // Printable A4 Invoice HTML escapes <script>
    const html = await fetch(`${baseUrl}/api/invoices/${invoice.id}/html`, {
      headers: { Authorization: `Bearer ${app.adminToken}` }
    }).then((r) => r.text());
    assert.ok(!html.includes('<script>alert(1)</script>'));
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    // Executive ASC 606 HTML Report
    const ascHtml = await fetch(`${baseUrl}/api/exports/asc606-report.html`, {
      headers: { Authorization: `Bearer ${app.adminToken}` }
    }).then((r) => r.text());
    assert.ok(ascHtml.includes('BALANCED (ZERO DRIFT)'));

    // Prometheus /metrics
    const metrics = await fetch(`${baseUrl}/metrics`).then((r) => r.text());
    assert.ok(metrics.includes('billingforge_mrr_cents'));
    assert.ok(metrics.includes('billingforge_trial_balance_valid 1'));
    assert.ok(metrics.includes('billingforge_audit_chain_valid 1'));

    // Forensic Bundle JSON
    const bundle = await fetch(`${baseUrl}/api/exports/forensic-bundle.json`, {
      headers: { Authorization: `Bearer ${app.adminToken}` }
    }).then((r) => r.json());
    assert.equal(bundle.integrity.trialBalanceBalanced, true);
    assert.equal(bundle.integrity.auditChainValid, true);
  } finally {
    await app.close();
  }
});

test('21. SHA-256 Financial Audit Chain Tamper Detection & Atomic Disk Persistence Reload', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bf-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const first = await startTestServer({ dataFile });
  let createdCustomerId = null;
  try {
    const { customer } = await first.client.createCustomer({
      company: 'Persist Corp',
      name: 'Ada',
      email: 'ada@persist.example'
    });
    createdCustomerId = customer.id;
    const auditBefore = await first.client.getAudit();
    assert.equal(auditBefore.verification.valid, true);
  } finally {
    await first.app.close();
  }

  // Reload from disk in a brand-new server instance
  const second = await startTestServer({ dataFile });
  try {
    const { customers } = await second.client.listCustomers();
    assert.ok(customers.some((c) => c.id === createdCustomerId));
    assert.equal(verifyAuditChain(second.app.state.auditLog).valid, true);

    // Mutate one audit entry -> tamper detection MUST flag invalid
    second.app.state.auditLog[0].action = 'tampered.action';
    const tamperedCheck = verifyAuditChain(second.app.state.auditLog);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.brokenAtSeq, 1);
  } finally {
    await second.app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('22. Official SDK Entitlement Guard Middleware (402 Enforcement) & Official CLI', async () => {
  const { app, baseUrl, client } = await startTestServer();
  try {
    const mw = entitlementGuardMiddleware({ client, requiredFeature: 'sso' });

    // cus_acme_corp is on Enterprise Annual (has 'sso') -> allowed
    let allowed = false;
    await mw({ headers: { 'x-customer-id': 'cus_acme_corp' } }, { statusCode: 200, end() {} }, () => { allowed = true; });
    assert.equal(allowed, true);

    // New customer with Starter plan (no 'sso') -> 402 Payment Required
    const { customer } = await client.createCustomer({ company: 'NoSSO Co', name: 'N', email: 'n@nosso.example' });
    await client.createSubscription({ customerId: customer.id, planId: 'pln_starter_mo', quantity: 1 });
    let blockedStatus = 0;
    await mw({ headers: { 'x-customer-id': customer.id } }, {
      set statusCode(s) { blockedStatus = s; },
      end() {}
    }, () => {});
    assert.equal(blockedStatus, 402);

    // Official CLI smoke tests: health & trial-balance
    const cliPath = path.resolve(process.cwd(), 'products/18-billingforge/bin/billingforge.js');
    const resolvedCli = fs.existsSync(cliPath) ? cliPath : path.resolve(process.cwd(), 'bin/billingforge.js');
    const { stdout: healthOut } = await execFileAsync(process.execPath, [
      resolvedCli, 'health', '--url', baseUrl, '--key', app.adminToken
    ]);
    assert.equal(JSON.parse(healthOut).status, 'ok');

    const { stdout: tbOut } = await execFileAsync(process.execPath, [
      resolvedCli, 'trial-balance', '--url', baseUrl, '--key', app.adminToken
    ]);
    assert.equal(JSON.parse(tbOut).balanced, true);
  } finally {
    await app.close();
  }
});

test('23. 100% UI-to-API Route Parity Verification (Studio app.js & Portal portal.js)', () => {
  const baseDir = fs.existsSync(path.resolve(process.cwd(), 'products/18-billingforge/src/server.js'))
    ? path.resolve(process.cwd(), 'products/18-billingforge')
    : process.cwd();

  const serverSrc = fs.readFileSync(path.join(baseDir, 'src/server.js'), 'utf8');
  const appJs = fs.readFileSync(path.join(baseDir, 'public/app.js'), 'utf8');
  const portalJs = fs.readFileSync(path.join(baseDir, 'public/portal.js'), 'utf8');

  // Extract static /api/... paths from UI bundles and ensure every prefix/pattern is handled in server.js
  const uiRoutes = new Set();
  const regex = /['"`](\/(?:api\/[a-z0-9/_-]+|metrics|\.well-known\/billingforge-keys\.json))/g;
  for (const src of [appJs, portalJs]) {
    let m;
    while ((m = regex.exec(src)) !== null) {
      uiRoutes.add(m[1]);
    }
  }
  assert.ok(uiRoutes.size >= 20, `Expected >=20 UI routes, found ${uiRoutes.size}`);

  for (const route of uiRoutes) {
    // Dynamic prefix routes like /api/customers/ or /api/invoices/ map to regex matchers in server.js
    const needle = route.endsWith('/') ? route.slice(0, -1).replace(/\//g, '\\/') : route;
    const foundDirect = serverSrc.includes(route);
    const foundRegex = serverSrc.includes(needle);
    assert.ok(foundDirect || foundRegex, `UI route '${route}' is missing in src/server.js`);
  }
});
