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

const { createAffiliateForgeServer } = require('../src/server');
const { verifyLedgerChain, getPartnerBalance } = require('../src/ledger-engine');
const { verifyAuditChain, sanitizeObject } = require('../src/security');
const {
  AffiliateForgeClient,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  affiliateAttributionMiddleware
} = require('../sdk/index');

const ADMIN_KEY = 'af_adm_demo_affiliateforge_admin_key_2026';
const MANAGER_KEY = 'af_mgr_demo_affiliateforge_manager_key_2026';
const TRACKER_KEY = 'af_trk_demo_affiliateforge_tracker_key_2026';
const OBSERVER_KEY = 'af_obs_demo_affiliateforge_observer_key_2026';

async function startTestServer(opts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'affiliateforge-test-'));
  const dataFile = opts.dataFile !== undefined ? opts.dataFile : path.join(tmpDir, 'state.json');
  const inst = createAffiliateForgeServer({
    dataFile,
    allowLocalhostWebhooks: Boolean(opts.allowLocalhostWebhooks),
    skipDemoActivity: Boolean(opts.skipDemoActivity)
  });
  await new Promise((resolve) => inst.server.listen(0, '127.0.0.1', resolve));
  const { port } = inst.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    ...inst,
    baseUrl,
    dataFile,
    tmpDir,
    async cleanup() {
      await inst.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

async function reqJson(baseUrl, method, urlPath, { apiKey = null, body = null, headers = {} } = {}) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
      ...headers
    },
    body: body !== null ? JSON.stringify(body) : undefined,
    redirect: 'manual'
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, headers: res.headers, text, json };
}

test('01. Health check, seeded double-entry zero-drift trial balance & SHA-256 audit chain', async () => {
  const srv = await startTestServer();
  try {
    const res = await reqJson(srv.baseUrl, 'GET', '/api/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'AffiliateForge');
    assert.equal(res.json.ledgerValid, true);
    assert.equal(res.json.trialBalanceDriftCents, 0);
    assert.equal(res.json.auditValid, true);

    const ledgerRes = await reqJson(srv.baseUrl, 'GET', '/api/ledger/verify', { apiKey: ADMIN_KEY });
    assert.equal(ledgerRes.status, 200);
    assert.equal(ledgerRes.json.verification.valid, true);
    assert.equal(ledgerRes.json.verification.trialBalance.balanced, true);
    assert.equal(ledgerRes.json.verification.trialBalance.driftCents, 0);
    assert.ok(ledgerRes.json.verification.checked >= 6);
  } finally {
    await srv.cleanup();
  }
});

test('02. Public referral redirect (/r/:code), signed HttpOnly cookie & bot-crawler filtering', async () => {
  const srv = await startTestServer();
  try {
    const humanRes = await fetch(`${srv.baseUrl}/r/SARAH?subid=blog-hero&utm_source=blog`, {
      redirect: 'manual',
      headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' }
    });
    assert.equal(humanRes.status, 302);
    const location = humanRes.headers.get('location');
    assert.ok(location.includes('via=SARAH'));
    assert.ok(location.includes('subid=blog-hero'));
    const setCookie = humanRes.headers.get('set-cookie');
    assert.ok(setCookie && setCookie.includes('af_ref=') && setCookie.includes('HttpOnly'));

    const botRes = await reqJson(srv.baseUrl, 'POST', '/api/track/click', {
      body: { code: 'SARAH', userAgent: 'AhrefsBot/7.0', ip: '54.36.148.1' }
    });
    assert.equal(botRes.status, 201);
    assert.equal(botRes.json.click.isBot, true);

    const analytics = await reqJson(srv.baseUrl, 'GET', '/api/analytics', { apiKey: ADMIN_KEY });
    assert.ok(analytics.json.analytics.summary.botClicksFiltered >= 2);
  } finally {
    await srv.cleanup();
  }
});

test('03. Dynamic 1-line embeddable tracker widget (/widget/:programKey.js) & CORS preflight', async () => {
  const srv = await startTestServer();
  try {
    const res = await fetch(`${srv.baseUrl}/widget/cloudscale-pro.js`);
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.ok(body.includes('window.__AFFILIATEFORGE_CONFIG__'));
    assert.ok(body.includes('"programId":"prog_cloudscale"'));
    assert.ok(body.includes('window.AffiliateForge'));

    const preflight = await fetch(`${srv.baseUrl}/api/track/click`, { method: 'OPTIONS' });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get('access-control-allow-origin'), '*');
  } finally {
    await srv.cleanup();
  }
});

test('04. First-Touch customer lock-in on renewals vs Last-Touch pre-conversion re-attribution', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    // CloudScale Pro is first_touch
    const clk1 = await reqJson(srv.baseUrl, 'POST', '/api/track/click', { body: { code: 'SARAH', ip: '198.51.100.70' } });
    const clk2 = await reqJson(srv.baseUrl, 'POST', '/api/track/click', { body: { code: 'MARCUS', ip: '198.51.100.70' } });

    const lead1 = await reqJson(srv.baseUrl, 'POST', '/api/track/lead', {
      body: { referralToken: clk1.json.referralToken, customerEmail: 'buyer@firsttouch.io', customerExternalId: 'cus_ft_1' }
    });
    assert.equal(lead1.json.referral.partnerId, 'prt_sarah');

    const lead2 = await reqJson(srv.baseUrl, 'POST', '/api/track/lead', {
      body: { referralToken: clk2.json.referralToken, customerEmail: 'buyer@firsttouch.io', customerExternalId: 'cus_ft_1' }
    });
    assert.equal(lead2.json.attributionLocked, true);
    assert.equal(lead2.json.referral.partnerId, 'prt_sarah');

    // Agency Pack is last_touch — add second partner to verify pre-conversion re-attribution
    await reqJson(srv.baseUrl, 'POST', '/api/partners', {
      apiKey: ADMIN_KEY,
      body: { programId: 'prog_agency_pack', name: 'Agency Two', email: 'two@agencytwo.io', code: 'AG2' }
    });
    const lt1 = await reqJson(srv.baseUrl, 'POST', '/api/track/lead', {
      body: { programId: 'prog_agency_pack', partnerCode: 'NORTHSTAR', customerEmail: 'lead@lasttouch.io' }
    });
    assert.equal(lt1.json.referral.partnerCode, 'NORTHSTAR');
    const lt2 = await reqJson(srv.baseUrl, 'POST', '/api/track/lead', {
      body: { programId: 'prog_agency_pack', partnerCode: 'AG2', customerEmail: 'lead@lasttouch.io' }
    });
    assert.equal(lt2.json.reattributed, true);
    assert.equal(lt2.json.referral.partnerCode, 'AG2');
  } finally {
    await srv.cleanup();
  }
});

test('05. Cookieless promo/coupon code attribution & expired cookie window rejection', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    const conv = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'ord_coupon_1',
        customerEmail: 'podcast@listener.io',
        amountCents: 20000,
        couponCode: 'sarah20'
      }
    });
    assert.equal(conv.status, 201);
    assert.equal(conv.json.conversion.partnerId, 'prt_sarah');
    assert.equal(conv.json.commissions[0].amountCents, 5000); // 25% Bronze

    // Expired cookie click (65 days ago > 60d cookie window)
    const oldTs = new Date(Date.now() - 65 * 86400 * 1000).toISOString();
    const oldClick = await reqJson(srv.baseUrl, 'POST', '/api/track/click', {
      body: { code: 'SARAH', nowIso: oldTs }
    });
    const expiredLead = await reqJson(srv.baseUrl, 'POST', '/api/track/lead', {
      body: { clickId: oldClick.json.click.id, customerEmail: 'late@buyer.io' }
    });
    assert.equal(expiredLead.status, 400);
    assert.equal(expiredLead.json.code, 'COOKIE_WINDOW_EXPIRED');
  } finally {
    await srv.cleanup();
  }
});

test('06. Integer-cent commission math, automatic Tier promotion & recurringMonths cap enforcement', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    // Create program with 2-month recurring cap & tier jump at 2 customers ($200)
    const progRes = await reqJson(srv.baseUrl, 'POST', '/api/programs', {
      apiKey: ADMIN_KEY,
      body: {
        name: 'Tiered Cap Test',
        key: 'tiered-cap',
        landingUrl: 'https://tier.example.com',
        commissionType: 'percentage',
        defaultCommissionBps: 2000,
        recurringMonths: 2,
        holdbackDays: 0,
        tiers: [
          { name: 'Starter', minCustomers: 0, minRevenueCents: 0, commissionType: 'percentage', commissionBps: 2000 },
          { name: 'Pro', minCustomers: 2, minRevenueCents: 20000, commissionType: 'percentage', commissionBps: 3333 }
        ]
      }
    });
    const progId = progRes.json.program.id;
    const partRes = await reqJson(srv.baseUrl, 'POST', '/api/partners', {
      apiKey: ADMIN_KEY,
      body: { programId: progId, name: 'Tier Tester', email: 'tier@partner.io', code: 'TIER1' }
    });
    const partnerId = partRes.json.partner.id;

    // Customer 1 M1 ($100.01 -> 20% = 2000c exact integer rounding)
    const c1 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: { programId: progId, externalOrderId: 'tc_1_m1', customerExternalId: 'c1', customerEmail: 'c1@cust.io', amountCents: 10001, partnerCode: 'TIER1' }
    });
    assert.equal(c1.json.commissions[0].amountCents, 2000);

    // Customer 2 M1 ($150.00 -> crosses 2 customers & $250 revenue, promoting to Pro)
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: { programId: progId, externalOrderId: 'tc_2_m1', customerExternalId: 'c2', customerEmail: 'c2@cust.io', amountCents: 15000, partnerCode: 'TIER1' }
    });

    // Customer 1 M2 ($100.00 -> now Pro 33.33% = 3333c)
    const c1m2 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: { programId: progId, externalOrderId: 'tc_1_m2', customerExternalId: 'c1', customerEmail: 'c1@cust.io', amountCents: 10000 }
    });
    assert.equal(c1m2.json.commissions[0].tierName, 'Pro');
    assert.equal(c1m2.json.commissions[0].amountCents, 3333);

    // Customer 1 M3 -> exceeds recurringMonths=2 cap -> 0 commissions created
    const c1m3 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: { programId: progId, externalOrderId: 'tc_1_m3', customerExternalId: 'c1', customerEmail: 'c1@cust.io', amountCents: 10000 }
    });
    assert.equal(c1m3.json.conversion.recurringCapReached, true);
    assert.equal(c1m3.json.commissions.length, 0);

    const pInfo = await reqJson(srv.baseUrl, 'GET', `/api/partners/${partnerId}`, { apiKey: ADMIN_KEY });
    assert.equal(pInfo.json.partner.tierName, 'Pro');
  } finally {
    await srv.cleanup();
  }
});

test('07. Two-Tier Sub-Affiliate Override accrual & proportional refund clawback', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    // Marcus is a sub-affiliate of Sarah; CloudScale Pro has 5% tier2OverrideBps
    const conv = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'sub_ord_1',
        customerEmail: 'team@subbuyer.io',
        amountCents: 40000,
        partnerCode: 'MARCUS',
        nowIso: new Date(Date.now() - 35 * 86400 * 1000).toISOString()
      }
    });
    assert.equal(conv.json.commissions.length, 2);
    const primary = conv.json.commissions.find((c) => c.kind === 'primary');
    const override = conv.json.commissions.find((c) => c.kind === 'tier2_override');
    assert.equal(primary.partnerId, 'prt_marcus');
    assert.equal(primary.amountCents, 10000); // 25% of $400
    assert.equal(override.partnerId, 'prt_sarah');
    assert.equal(override.amountCents, 2000); // 5% of $400

    await reqJson(srv.baseUrl, 'POST', '/api/commissions/mature', { apiKey: ADMIN_KEY, body: {} });

    // 50% partial refund -> claws back 5000c from Marcus AND 1000c from Sarah!
    const ref = await reqJson(srv.baseUrl, 'POST', '/api/refunds', {
      apiKey: ADMIN_KEY,
      body: { externalOrderId: 'sub_ord_1', refundAmountCents: 20000, reason: '50% partial refund' }
    });
    assert.equal(ref.status, 200);
    assert.equal(ref.json.clawbacks.length, 2);
    assert.equal(getPartnerBalance(srv.state, 'prt_marcus', 'USD').netPayableCents, 5000);
    assert.equal(getPartnerBalance(srv.state, 'prt_sarah', 'USD').netPayableCents, 1000);
  } finally {
    await srv.cleanup();
  }
});

test('08. Idempotent conversion ingestion prevents duplicate commissions on retry', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    const payload = {
      programId: 'prog_cloudscale',
      externalOrderId: 'idem_ord_777',
      customerEmail: 'ceo@idem.io',
      amountCents: 10000,
      partnerCode: 'SARAH'
    };
    const r1 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', { apiKey: TRACKER_KEY, body: payload });
    const r2 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', { apiKey: TRACKER_KEY, body: payload });
    assert.equal(r1.status, 201);
    assert.equal(r1.json.idempotentReplay, false);
    assert.equal(r2.status, 200);
    assert.equal(r2.json.idempotentReplay, true);
    assert.equal(r1.json.conversion.id, r2.json.conversion.id);
    assert.equal(srv.state.commissions.length, 1);
  } finally {
    await srv.cleanup();
  }
});

test('09. Stripe/Paddle inbound billing webhook normalizer (invoice.paid + charge.refunded)', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    const paid = await reqJson(srv.baseUrl, 'POST', '/api/webhooks/billing', {
      apiKey: TRACKER_KEY,
      body: {
        type: 'invoice.paid',
        data: {
          object: {
            id: 'in_stripe_991',
            customer: 'cus_stripe_991',
            customer_email: 'billing@stripebuyer.io',
            amount_paid: 20000,
            currency: 'usd',
            metadata: { programId: 'prog_cloudscale', partnerCode: 'SARAH' }
          }
        }
      }
    });
    assert.equal(paid.status, 201);
    assert.equal(paid.json.commissions[0].amountCents, 5000);

    const refunded = await reqJson(srv.baseUrl, 'POST', '/api/webhooks/billing', {
      apiKey: TRACKER_KEY,
      body: {
        type: 'charge.refunded',
        data: {
          object: {
            invoice: 'in_stripe_991',
            amount_refunded: 20000,
            reason: 'requested_by_customer'
          }
        }
      }
    });
    assert.equal(refunded.status, 200);
    assert.equal(refunded.json.conversion.status, 'refunded');
    assert.equal(refunded.json.clawbacks[0].newStatus, 'voided');
  } finally {
    await srv.cleanup();
  }
});

test('10. Holdback maturity posts balanced double-entry journal & ignores immature commissions', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    const now = Date.now();
    // Matured (35d ago > 30d holdback)
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'mat_old',
        customerEmail: 'old@cust.io',
        amountCents: 20000,
        partnerCode: 'SARAH',
        nowIso: new Date(now - 35 * 86400 * 1000).toISOString()
      }
    });
    // Immature (5d ago < 30d holdback)
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'mat_new',
        customerEmail: 'new@cust.io',
        amountCents: 20000,
        partnerCode: 'SARAH',
        nowIso: new Date(now - 5 * 86400 * 1000).toISOString()
      }
    });

    const mat = await reqJson(srv.baseUrl, 'POST', '/api/commissions/mature', { apiKey: ADMIN_KEY, body: {} });
    assert.equal(mat.json.maturedCount, 1);
    assert.equal(mat.json.totalMaturedCents, 5000);

    const bal = getPartnerBalance(srv.state, 'prt_sarah', 'USD');
    assert.equal(bal.availableForPayoutCents, 5000);
    assert.equal(bal.pendingCents, 5000);
  } finally {
    await srv.cleanup();
  }
});

test('11. Negative carry-forward clawback deficit after payout blocks next payout until recouped', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    // 1. Earn $100 commission (25% of $400), mature & pay out $100 to Sarah
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'cf_ord_1',
        customerEmail: 'cf1@cust.io',
        amountCents: 40000,
        partnerCode: 'SARAH',
        nowIso: new Date(Date.now() - 40 * 86400 * 1000).toISOString()
      }
    });
    await reqJson(srv.baseUrl, 'POST', '/api/commissions/mature', { apiKey: ADMIN_KEY, body: {} });
    const batch = await reqJson(srv.baseUrl, 'POST', '/api/payouts', {
      apiKey: ADMIN_KEY,
      body: { programId: 'prog_cloudscale' }
    });
    assert.equal(batch.json.batch.totalAmountCents, 10000);
    await reqJson(srv.baseUrl, 'POST', `/api/payouts/${batch.json.batch.id}/settle`, { apiKey: ADMIN_KEY, body: { externalReference: 'wise_cf_1' } });

    // 2. Customer chargebacks/refunds full $400 AFTER payout -> Sarah's balance goes to -$100 (-10000c)
    await reqJson(srv.baseUrl, 'POST', '/api/refunds', {
      apiKey: ADMIN_KEY,
      body: { externalOrderId: 'cf_ord_1', reason: 'Post-payout chargeback' }
    });
    let bal = getPartnerBalance(srv.state, 'prt_sarah', 'USD');
    assert.equal(bal.netPayableCents, -10000);
    assert.equal(bal.carryForwardDeficitCents, 10000);
    assert.equal(bal.availableForPayoutCents, 0);

    // 3. New $300 sale earns $75 -> still -$25 net payable, ineligible for payout!
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'cf_ord_2',
        customerEmail: 'cf2@cust.io',
        amountCents: 30000,
        partnerCode: 'SARAH',
        nowIso: new Date(Date.now() - 35 * 86400 * 1000).toISOString()
      }
    });
    await reqJson(srv.baseUrl, 'POST', '/api/commissions/mature', { apiKey: ADMIN_KEY, body: {} });
    bal = getPartnerBalance(srv.state, 'prt_sarah', 'USD');
    assert.equal(bal.netPayableCents, -2500);
    const pv1 = await reqJson(srv.baseUrl, 'GET', '/api/payouts/preview?programId=prog_cloudscale', { apiKey: ADMIN_KEY });
    assert.equal(pv1.json.preview.eligibleCount, 0);

    // 4. Another $400 sale earns $100 -> net payable is now +$75 (7500c >= $50 min), eligible!
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'cf_ord_3',
        customerEmail: 'cf3@cust.io',
        amountCents: 40000,
        partnerCode: 'SARAH',
        nowIso: new Date(Date.now() - 35 * 86400 * 1000).toISOString()
      }
    });
    await reqJson(srv.baseUrl, 'POST', '/api/commissions/mature', { apiKey: ADMIN_KEY, body: {} });
    const pv2 = await reqJson(srv.baseUrl, 'GET', '/api/payouts/preview?programId=prog_cloudscale', { apiKey: ADMIN_KEY });
    assert.equal(pv2.json.preview.eligibleCount, 1);
    assert.equal(pv2.json.preview.eligible[0].amountCents, 7500);

    const check = verifyLedgerChain(srv.state.ledgerEntries);
    assert.equal(check.valid, true);
    assert.equal(check.trialBalance.driftCents, 0);
  } finally {
    await srv.cleanup();
  }
});

test('12. Anti-Self-Referral Fraud Guard catches +alias email, corporate domain, same IP & disposable email', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    // 1. Alias self-referral (sarah+promo@saasbreakdown.io === sarah@saasbreakdown.io)
    const r1 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'frd_alias',
        customerEmail: 'sarah+promo@saasbreakdown.io',
        amountCents: 30000,
        partnerCode: 'SARAH'
      }
    });
    assert.equal(r1.json.conversion.fraudDecision, 'quarantine');
    assert.equal(r1.json.commissions[0].status, 'quarantined');
    assert.ok(r1.json.fraudAlerts[0].signals.some((s) => s.code === 'SELF_REFERRAL_EMAIL'));

    // 2. Same corporate domain (@saasbreakdown.io)
    const r2 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'frd_corp',
        customerEmail: 'finance@saasbreakdown.io',
        amountCents: 30000,
        partnerCode: 'SARAH'
      }
    });
    assert.equal(r2.json.conversion.fraudDecision, 'quarantine');
    assert.ok(r2.json.fraudAlerts[0].signals.some((s) => s.code === 'SELF_REFERRAL_DOMAIN'));

    // 3. Same IP cluster as Sarah's signup IP (203.0.113.10)
    const r3 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'frd_ip',
        customerEmail: 'legitlooking@gmail.com',
        amountCents: 20000,
        partnerCode: 'SARAH',
        ip: '203.0.113.10'
      }
    });
    assert.equal(r3.json.conversion.fraudDecision, 'quarantine');
    assert.ok(r3.json.fraudAlerts[0].signals.some((s) => s.code === 'SAME_IP_CLUSTER'));

    // 4. Disposable email domain -> review
    const r4 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'frd_disp',
        customerEmail: 'throwaway@mailinator.com',
        amountCents: 20000,
        partnerCode: 'SARAH',
        ip: '198.51.100.99'
      }
    });
    assert.equal(r4.json.conversion.fraudDecision, 'review');
    assert.ok(r4.json.fraudAlerts[0].signals.some((s) => s.code === 'DISPOSABLE_EMAIL_DOMAIN'));
  } finally {
    await srv.cleanup();
  }
});

test('13. Fraud Alert resolution: confirm_fraud voids commission & approve_override releases it', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    const f1 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'frd_res_1',
        customerEmail: 'sarah+1@saasbreakdown.io',
        amountCents: 20000,
        partnerCode: 'SARAH'
      }
    });
    const f2 = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'frd_res_2',
        customerEmail: 'colleague@saasbreakdown.io',
        amountCents: 20000,
        partnerCode: 'SARAH',
        nowIso: new Date(Date.now() - 40 * 86400 * 1000).toISOString()
      }
    });

    const c1 = await reqJson(srv.baseUrl, 'POST', `/api/fraud-alerts/${f1.json.fraudAlerts[0].id}/resolve`, {
      apiKey: ADMIN_KEY,
      body: { action: 'confirm_fraud', note: 'Confirmed self-purchase' }
    });
    assert.equal(c1.status, 200);
    assert.equal(c1.json.commission.status, 'voided');

    const c2 = await reqJson(srv.baseUrl, 'POST', `/api/fraud-alerts/${f2.json.fraudAlerts[0].id}/resolve`, {
      apiKey: ADMIN_KEY,
      body: { action: 'approve_override', note: 'Separate client entity approved' }
    });
    assert.equal(c2.status, 200);
    assert.equal(c2.json.commission.status, 'approved');
    assert.ok(c2.json.ledgerEntry);
  } finally {
    await srv.cleanup();
  }
});

test('14. Batch Payout lifecycle: create locks commissions, void unlocks, settle marks paid & exports CSV', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_agency_pack',
        externalOrderId: 'ag_pay_1',
        customerEmail: 'cfo@enterprise.io',
        amountCents: 199900,
        partnerCode: 'NORTHSTAR',
        nowIso: new Date(Date.now() - 20 * 86400 * 1000).toISOString()
      }
    });
    await reqJson(srv.baseUrl, 'POST', '/api/commissions/mature', { apiKey: ADMIN_KEY, body: {} });

    const b1 = await reqJson(srv.baseUrl, 'POST', '/api/payouts', {
      apiKey: ADMIN_KEY,
      body: { programId: 'prog_agency_pack', note: 'Batch 1' }
    });
    assert.equal(b1.status, 201);
    assert.equal(b1.json.batch.totalAmountCents, 15000);

    // Duplicate batch while processing should fail (partner already locked)
    const dup = await reqJson(srv.baseUrl, 'POST', '/api/payouts', {
      apiKey: ADMIN_KEY,
      body: { programId: 'prog_agency_pack' }
    });
    assert.equal(dup.status, 400);
    assert.equal(dup.json.code, 'NO_ELIGIBLE_PAYOUTS');

    // Void batch unlocks commissions
    const voided = await reqJson(srv.baseUrl, 'POST', `/api/payouts/${b1.json.batch.id}/void`, {
      apiKey: ADMIN_KEY,
      body: { reason: 'Re-running with updated FX' }
    });
    assert.equal(voided.json.batch.status, 'voided');

    // Create & settle
    const b2 = await reqJson(srv.baseUrl, 'POST', '/api/payouts', {
      apiKey: ADMIN_KEY,
      body: { programId: 'prog_agency_pack' }
    });
    const settled = await reqJson(srv.baseUrl, 'POST', `/api/payouts/${b2.json.batch.id}/settle`, {
      apiKey: ADMIN_KEY,
      body: { externalReference: 'ach_2026_88' }
    });
    assert.equal(settled.json.batch.status, 'paid');
    assert.equal(getPartnerBalance(srv.state, 'prt_elena', 'USD').paidCents, 15000);

    const csvRes = await fetch(`${srv.baseUrl}/api/payouts/${b2.json.batch.id}/export.csv`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    assert.ok(csvBuf.toString('utf8').includes('NORTHSTAR'));
    assert.ok(csvBuf.toString('utf8').includes('150.00'));
  } finally {
    await srv.cleanup();
  }
});

test('15. Balanced manual ledger adjustment & SHA-256 ledger tamper detection', async () => {
  const srv = await startTestServer();
  try {
    const adj = await reqJson(srv.baseUrl, 'POST', '/api/ledger/adjustments', {
      apiKey: ADMIN_KEY,
      body: { partnerId: 'prt_sarah', amountCents: 2500, memo: 'Q4 Top Creator Bonus' }
    });
    assert.equal(adj.status, 201);
    assert.equal(verifyLedgerChain(srv.state.ledgerEntries).valid, true);

    // Tamper 1 cent on first ledger entry -> verifyLedgerChain must catch immediately
    const clone = JSON.parse(JSON.stringify(srv.state.ledgerEntries));
    clone[0].lines[0].debitCents += 1;
    const tampered = verifyLedgerChain(clone);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, 'ENTRY_HASH_TAMPERED');
  } finally {
    await srv.cleanup();
  }
});

test('16. Zero-Leakage Partner Portal: PIN gate, strict scoping, payout update, A4 statement & JTI revocation', async () => {
  const srv = await startTestServer();
  try {
    // Sarah has portalPin = '2026'
    const linkRes = await reqJson(srv.baseUrl, 'POST', '/api/partners/prt_sarah/portal-link', {
      apiKey: ADMIN_KEY,
      body: { ttlDays: 7 }
    });
    assert.equal(linkRes.status, 201);
    assert.equal(linkRes.json.pinRequired, true);
    const { token, jti } = linkRes.json;

    // Without PIN -> 403 PORTAL_PIN_REQUIRED
    const noPin = await reqJson(srv.baseUrl, 'GET', '/api/portal/me', {
      headers: { Authorization: `Bearer ${token}` }
    });
    assert.equal(noPin.status, 403);
    assert.equal(noPin.json.code, 'PORTAL_PIN_REQUIRED');

    // Wrong PIN -> 403 INVALID_PIN
    const badPin = await reqJson(srv.baseUrl, 'POST', '/api/portal/verify-pin', {
      headers: { Authorization: `Bearer ${token}` },
      body: { pin: '9999' }
    });
    assert.equal(badPin.status, 403);

    // Valid PIN -> 200 and strictly zero-leakage
    const me = await reqJson(srv.baseUrl, 'GET', '/api/portal/me', {
      headers: { Authorization: `Bearer ${token}`, 'X-Portal-Pin': '2026' }
    });
    assert.equal(me.status, 200);
    assert.equal(me.json.partner.id, 'prt_sarah');
    const serialized = JSON.stringify(me.json);
    assert.ok(!serialized.includes('prt_marcus'), 'Must not leak other partner IDs');
    assert.ok(!serialized.includes('af_adm_'), 'Must not leak admin API keys');
    assert.ok(!serialized.includes('quarantineThreshold'), 'Must not leak internal fraud thresholds');
    assert.ok(!serialized.includes('portalPinHash'), 'Must not leak PIN hash');

    // Update payout destination via portal
    const upd = await reqJson(srv.baseUrl, 'PATCH', '/api/portal/payout-settings', {
      headers: { Authorization: `Bearer ${token}`, 'X-Portal-Pin': '2026' },
      body: { payoutMethod: 'wise', payoutDestination: 'treasury@saasbreakdown.io', taxId: 'US-EIN-NEW' }
    });
    assert.equal(upd.status, 200);
    assert.equal(upd.json.payoutDestination, 'treasury@saasbreakdown.io');

    // Printable A4 statement via portal
    const stmt = await fetch(`${srv.baseUrl}/api/portal/statement.html?token=${encodeURIComponent(token)}&pin=2026`);
    assert.equal(stmt.status, 200);
    const stmtHtml = await stmt.text();
    assert.ok(stmtHtml.includes('Partner Commission &amp; Tax Statement'));
    assert.ok(stmtHtml.includes('Sarah Lin'));

    // Revoke JTI -> immediate 401 TOKEN_REVOKED
    const rev = await reqJson(srv.baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: ADMIN_KEY,
      body: { jti }
    });
    assert.equal(rev.status, 200);
    const afterRev = await reqJson(srv.baseUrl, 'GET', '/api/portal/me', {
      headers: { Authorization: `Bearer ${token}`, 'X-Portal-Pin': '2026' }
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'TOKEN_REVOKED');
  } finally {
    await srv.cleanup();
  }
});

test('17. Scoped RBAC API Keys & Program-level isolation (PROGRAM_SCOPE_FORBIDDEN) + revocation', async () => {
  const srv = await startTestServer();
  try {
    // Observer cannot write conversions
    const obsWrite = await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: OBSERVER_KEY,
      body: { externalOrderId: 'x', amountCents: 1000, partnerCode: 'SARAH', customerEmail: 'a@b.io' }
    });
    assert.equal(obsWrite.status, 403);
    assert.equal(obsWrite.json.code, 'FORBIDDEN_ROLE');

    // Demo Manager key is scoped ONLY to prog_cloudscale -> cannot read prog_agency_pack
    const crossProg = await reqJson(srv.baseUrl, 'GET', '/api/programs/prog_agency_pack', { apiKey: MANAGER_KEY });
    assert.equal(crossProg.status, 403);
    assert.equal(crossProg.json.code, 'PROGRAM_SCOPE_FORBIDDEN');

    // Create new key & revoke it
    const created = await reqJson(srv.baseUrl, 'POST', '/api/api-keys', {
      apiKey: ADMIN_KEY,
      body: { name: 'Temp Tracker', role: 'tracker' }
    });
    assert.equal(created.status, 201);
    assert.ok(created.json.rawKey.startsWith('af_trk_'));

    await reqJson(srv.baseUrl, 'DELETE', `/api/api-keys/${created.json.apiKey.id}`, { apiKey: ADMIN_KEY });
    const afterRev = await reqJson(srv.baseUrl, 'GET', '/api/programs', { apiKey: created.json.rawKey });
    assert.equal(afterRev.status, 401);
  } finally {
    await srv.cleanup();
  }
});

test('18. SSRF Guard blocks localhost, cloud metadata & private IPv4/IPv6 ranges', async () => {
  const srv = await startTestServer({ allowLocalhostWebhooks: false });
  try {
    const blockedUrls = [
      'http://127.0.0.1:8080/hook',
      'http://localhost/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/internal',
      'http://192.168.1.10/admin',
      'http://[::ffff:127.0.0.1]/hook',
      'http://metadata.google.internal/computeMetadata/v1/'
    ];
    for (const url of blockedUrls) {
      const r = await reqJson(srv.baseUrl, 'POST', '/api/webhooks', {
        apiKey: ADMIN_KEY,
        body: { name: 'Evil', url }
      });
      assert.equal(r.status, 400, `Expected SSRF block for ${url}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  } finally {
    await srv.cleanup();
  }
});

test('19. Live Outbound Webhooks with Dual-Secret HMAC-SHA256 rotation & SDK verifier middleware', async () => {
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
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/webhook`;

  const srv = await startTestServer({ allowLocalhostWebhooks: true });
  try {
    const created = await reqJson(srv.baseUrl, 'POST', '/api/webhooks', {
      apiKey: ADMIN_KEY,
      body: { name: 'Local Sink', url: sinkUrl, events: ['*'] }
    });
    const oldSecret = created.json.signingSecret;
    const whId = created.json.webhook.id;

    // Rotate secret (24h dual-secret grace period)
    const rotated = await reqJson(srv.baseUrl, 'POST', `/api/webhooks/${whId}/rotate-secret`, {
      apiKey: ADMIN_KEY,
      body: { graceHours: 24 }
    });
    const newSecret = rotated.json.signingSecret;
    assert.notEqual(oldSecret, newSecret);

    const ping = await reqJson(srv.baseUrl, 'POST', `/api/webhooks/${whId}/test`, { apiKey: ADMIN_KEY, body: {} });
    assert.equal(ping.status, 200);
    assert.equal(ping.json.delivery.ok, true);
    assert.equal(received.length, 1);

    const evt = received[0];
    const sig = evt.headers['x-affiliateforge-signature'];
    const ts = evt.headers['x-affiliateforge-timestamp'];
    assert.equal(verifyWebhookSignature(evt.rawBody, sig, ts, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(evt.rawBody, sig, ts, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(evt.rawBody, sig, ts, 'wrong_secret').valid, false);

    // Express webhookVerifierMiddleware test
    let passed = false;
    const mw = webhookVerifierMiddleware(newSecret);
    mw({ rawBody: evt.rawBody, headers: evt.headers }, {}, () => { passed = true; });
    assert.equal(passed, true);
  } finally {
    await srv.cleanup();
    await new Promise((r) => sink.close(r));
  }
});

test('20. Public partner self-application & admin approval lifecycle', async () => {
  const srv = await startTestServer();
  try {
    const appRes = await reqJson(srv.baseUrl, 'POST', '/api/public/partners/apply', {
      body: {
        programKey: 'cloudscale-pro',
        name: 'New Creator Studio',
        email: 'hello@newcreator.io',
        code: 'CREATOR99'
      }
    });
    assert.equal(appRes.status, 201);
    assert.equal(appRes.json.partner.status, 'pending');

    // Pending partner click rejected until approved
    const preClick = await reqJson(srv.baseUrl, 'POST', '/api/track/click', { body: { code: 'CREATOR99' } });
    assert.equal(preClick.status, 403);
    assert.equal(preClick.json.code, 'PARTNER_NOT_ACTIVE');

    // Admin approves
    const approve = await reqJson(srv.baseUrl, 'PATCH', `/api/partners/${appRes.json.partner.id}`, {
      apiKey: ADMIN_KEY,
      body: { status: 'active' }
    });
    assert.equal(approve.status, 200);
    assert.equal(approve.json.partner.status, 'active');

    const postClick = await reqJson(srv.baseUrl, 'POST', '/api/track/click', { body: { code: 'CREATOR99' } });
    assert.equal(postClick.status, 201);
  } finally {
    await srv.cleanup();
  }
});

test('21. Live SSE stream (/api/stream) pushes real-time conversion.created events', async () => {
  const srv = await startTestServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${srv.baseUrl}/api/stream?apiKey=${ADMIN_KEY}`, { signal: controller.signal });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Read initial connected event
    const first = await reader.read();
    assert.ok(decoder.decode(first.value).includes('event: connected'));

    // Trigger conversion
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: 'sse_ord_1',
        customerEmail: 'sse@buyer.io',
        amountCents: 15000,
        partnerCode: 'SARAH'
      }
    });

    const next = await reader.read();
    const chunk = decoder.decode(next.value);
    assert.ok(chunk.includes('event: conversion.created'));
    controller.abort();
  } finally {
    await srv.cleanup();
  }
});

test('22. Formula-safe UTF-8 BOM CSV exports neutralize Excel formula injection', async () => {
  const srv = await startTestServer({ skipDemoActivity: true });
  try {
    await reqJson(srv.baseUrl, 'POST', '/api/partners', {
      apiKey: ADMIN_KEY,
      body: { programId: 'prog_cloudscale', name: '=CMD("calc")', email: 'safe@creator.io', code: 'EVILCSV' }
    });
    await reqJson(srv.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: '+HYPERLINK("http://evil")',
        customerEmail: 'ok@buyer.io',
        amountCents: 10000,
        partnerCode: 'EVILCSV'
      }
    });

    const commRes = await fetch(`${srv.baseUrl}/api/exports/commissions.csv`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    const buf = Buffer.from(await commRes.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const text = buf.toString('utf8');
    assert.ok(text.includes(`"'=CMD(""calc"")"`));
    assert.ok(text.includes(`"'+HYPERLINK(""http://evil"")"`));

    const auditRes = await fetch(`${srv.baseUrl}/api/exports/audit.csv`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    const abuf = Buffer.from(await auditRes.arrayBuffer());
    assert.equal(abuf[0], 0xef);
  } finally {
    await srv.cleanup();
  }
});

test('23. XSS-Safe A4 Executive HTML, Prometheus /metrics & Forensic Compliance Bundle JSON', async () => {
  const srv = await startTestServer();
  try {
    await reqJson(srv.baseUrl, 'POST', '/api/partners', {
      apiKey: ADMIN_KEY,
      body: { programId: 'prog_cloudscale', name: '<script>alert(1)</script>', email: 'xss@partner.io', code: 'XSSTEST' }
    });

    const htmlRes = await fetch(`${srv.baseUrl}/api/exports/executive-report.html`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    const html = await htmlRes.text();
    assert.equal(htmlRes.status, 200);
    assert.ok(!html.includes('<script>alert(1)</script>'));
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.includes('CRYPTOGRAPHIC INTEGRITY SEAL'));

    const metricsRes = await fetch(`${srv.baseUrl}/metrics`);
    const metrics = await metricsRes.text();
    assert.ok(metrics.includes('affiliateforge_net_revenue_cents'));
    assert.ok(metrics.includes('affiliateforge_ledger_balanced 1'));

    const bundleRes = await reqJson(srv.baseUrl, 'GET', '/api/exports/forensic-bundle.json', { apiKey: ADMIN_KEY });
    assert.equal(bundleRes.status, 200);
    assert.equal(bundleRes.json.auditVerification.valid, true);
    assert.equal(bundleRes.json.ledgerVerification.valid, true);
    assert.equal(bundleRes.json.ledgerVerification.trialBalance.driftCents, 0);
  } finally {
    await srv.cleanup();
  }
});

test('24. Tamper-evident SHA-256 Audit Chain detection & Prototype pollution sanitization', async () => {
  const srv = await startTestServer();
  try {
    const clean = sanitizeObject(JSON.parse('{"name":"ok","__proto__":{"polluted":true},"nested":{"constructor":"bad"}}'));
    assert.equal(clean.name, 'ok');
    assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false);
    assert.equal(({}).polluted, undefined);

    assert.equal(verifyAuditChain(srv.state.auditLog).valid, true);
    const tampered = JSON.parse(JSON.stringify(srv.state.auditLog));
    tampered[0].action = 'forged.action';
    assert.equal(verifyAuditChain(tampered).valid, false);
  } finally {
    await srv.cleanup();
  }
});

test('25. Atomic JSON persistence survives full server restart with intact ledger & audit chains', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'affiliateforge-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const srv1 = await startTestServer({ dataFile });
  let orderId = 'persist_ord_42';
  let expectedEntries = 0;
  try {
    await reqJson(srv1.baseUrl, 'POST', '/api/conversions', {
      apiKey: TRACKER_KEY,
      body: {
        programId: 'prog_cloudscale',
        externalOrderId: orderId,
        customerEmail: 'persist@buyer.io',
        amountCents: 25000,
        partnerCode: 'SARAH',
        nowIso: new Date(Date.now() - 35 * 86400 * 1000).toISOString()
      }
    });
    await reqJson(srv1.baseUrl, 'POST', '/api/commissions/mature', { apiKey: ADMIN_KEY, body: {} });
    expectedEntries = srv1.state.ledgerEntries.length;
  } finally {
    await srv1.close();
  }

  const srv2 = await startTestServer({ dataFile });
  try {
    assert.equal(srv2.state.ledgerEntries.length, expectedEntries);
    assert.ok(srv2.state.conversions.some((c) => c.externalOrderId === orderId));
    const check = await reqJson(srv2.baseUrl, 'GET', '/api/ledger/verify', { apiKey: ADMIN_KEY });
    assert.equal(check.json.verification.valid, true);
    assert.equal(check.json.verification.trialBalance.driftCents, 0);
  } finally {
    await srv2.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('26. Official Node.js SDK (AffiliateForgeClient & affiliateAttributionMiddleware)', async () => {
  const srv = await startTestServer();
  try {
    const client = new AffiliateForgeClient({ baseUrl: srv.baseUrl, apiKey: ADMIN_KEY });
    const h = await client.health();
    assert.equal(h.ok, true);
    const progs = await client.listPrograms();
    assert.ok(progs.programs.length >= 2);
    const ver = await client.verifyLedger();
    assert.equal(ver.verification.valid, true);

    const mw = affiliateAttributionMiddleware('af_ref');
    const fakeReq = { headers: { cookie: 'other=1; af_ref=tok_abc_123' } };
    let nextCalled = false;
    mw(fakeReq, {}, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(fakeReq.affiliateReferralToken, 'tok_abc_123');
  } finally {
    await srv.cleanup();
  }
});

test('27. Official CLI (bin/affiliateforge.js) async execution against live server', async () => {
  const srv = await startTestServer();
  try {
    const cliPath = path.join(__dirname, '..', 'bin', 'affiliateforge.js');
    const { stdout: healthOut } = await execFileAsync(process.execPath, [cliPath, 'health', '--url', srv.baseUrl, '--key', ADMIN_KEY]);
    const healthJson = JSON.parse(healthOut);
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.trialBalanceDriftCents, 0);

    const { stdout: verifyOut } = await execFileAsync(process.execPath, [cliPath, 'verify', '--url', srv.baseUrl, '--key', ADMIN_KEY]);
    const verifyJson = JSON.parse(verifyOut);
    assert.equal(verifyJson.ok, true);
    assert.equal(verifyJson.ledger.valid, true);
    assert.equal(verifyJson.audit.valid, true);
  } finally {
    await srv.cleanup();
  }
});

test('28. 100% UI-to-API route parity & static asset serving across Studio, Portal, and Widget', async () => {
  const srv = await startTestServer();
  try {
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const res = await fetch(`${srv.baseUrl}${asset}`);
      assert.equal(res.status, 200, `Expected 200 for ${asset}`);
    }

    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPathRegex = /['"`](\/api\/[a-zA-Z0-9_${}\/-]+(?:\.csv|\.html|\.json)?)['"`]/g;

    const checkedPaths = new Set();
    for (const file of uiFiles) {
      const content = fs.readFileSync(path.join(__dirname, '..', 'public', file), 'utf8');
      let m;
      while ((m = apiPathRegex.exec(content)) !== null) {
        // Strip query string and normalize template variables to check route prefix/pattern presence in server.js
        const raw = m[1].split('?')[0].replace(/\$\{[^}]+\}/g, ':param');
        if (raw.endsWith(':param') && !raw.includes('/:param')) continue;
        checkedPaths.add(raw);
      }
    }
    assert.ok(checkedPaths.size >= 20, `Expected >=20 UI API routes, found ${checkedPaths.size}`);
    for (const route of checkedPaths) {
      if (route.includes(':param')) {
        const prefix = route.split('/:param')[0];
        assert.ok(serverSrc.includes(prefix), `Server missing route prefix for UI route ${route}`);
      } else {
        assert.ok(serverSrc.includes(`'${route}'`), `Server missing exact route ${route}`);
      }
    }
  } finally {
    await srv.cleanup();
  }
});
