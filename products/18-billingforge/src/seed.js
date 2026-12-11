import {
  TOKEN_ROLES,
  generateEd25519Keypair,
  createKeyRecord,
  generateApiToken,
  appendAudit
} from './security.js';
import {
  createPlan,
  createCoupon,
  createCustomer,
  createSubscription,
  recordUsageEvent
} from './billing-engine.js';
import { DEFAULT_DUNNING_POLICY, triggerPaymentFailure } from './dunning-engine.js';
import { recognizeRevenueUpTo } from './revrec-engine.js';

export function createSeedState({ masterSecret, adminToken = 'bf_adm_demo_admin_token_2026' } = {}) {
  const keypair = generateEd25519Keypair('bfk_primary_01');
  const keyRecord = createKeyRecord(keypair, masterSecret);

  const adminTok = generateApiToken(TOKEN_ROLES.ADMIN, 'Default Admin Token', { rawOverride: adminToken });
  const financeTok = generateApiToken(TOKEN_ROLES.FINANCE, 'Finance Controller Token');
  const appTok = generateApiToken(TOKEN_ROLES.BILLING_APP, 'SaaS Backend Integration Token');
  const obsTok = generateApiToken(TOKEN_ROLES.OBSERVER, 'Board Analytics Read-Only Token');

  const state = {
    version: '1.0.0',
    createdAt: new Date().toISOString(),
    counters: { invoice: 0, creditNote: 0 },
    signingKeys: [keyRecord],
    apiTokens: [adminTok.record, financeTok.record, appTok.record, obsTok.record],
    revokedPortalJtis: [],
    dunningPolicy: { ...DEFAULT_DUNNING_POLICY },
    plans: [],
    coupons: [],
    customers: [],
    subscriptions: [],
    usageEvents: [],
    invoices: [],
    creditNotes: [],
    dunningCampaigns: [],
    revRecSchedules: [],
    journalEntries: [],
    mrrMovements: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: []
  };

  // 1. Seed Commercial SaaS Plans
  const starter = createPlan(state, {
    id: 'pln_starter_mo',
    code: 'starter-monthly',
    name: 'Starter Monthly',
    description: 'Flat monthly plan for indie teams & early startups',
    currency: 'USD',
    interval: 'monthly',
    billingModel: 'flat',
    unitAmountCents: 4900,
    trialDays: 0,
    entitlements: ['api_access', 'webhooks', 'email_support']
  }, 'seed');

  const growth = createPlan(state, {
    id: 'pln_growth_seat_mo',
    code: 'growth-per-seat',
    name: 'Growth Per-Seat',
    description: 'Per-seat B2B team plan with proration & priority support',
    currency: 'USD',
    interval: 'monthly',
    billingModel: 'per_seat',
    unitAmountCents: 2900,
    trialDays: 0,
    entitlements: ['api_access', 'webhooks', 'sso', 'priority_support']
  }, 'seed');

  const enterpriseAnnual = createPlan(state, {
    id: 'pln_enterprise_yr',
    code: 'enterprise-annual',
    name: 'Enterprise Annual',
    description: 'Annual enterprise platform license with ASC 606 straight-line recognition',
    currency: 'USD',
    interval: 'annual',
    billingModel: 'flat',
    unitAmountCents: 1200000, // $12,000/yr = $1,000/mo MRR
    trialDays: 0,
    entitlements: ['api_access', 'webhooks', 'sso', 'scim', 'audit_logs', 'dedicated_sla']
  }, 'seed');

  const aiHybrid = createPlan(state, {
    id: 'pln_ai_hybrid_mo',
    code: 'ai-hybrid-pro',
    name: 'AI Platform Hybrid',
    description: 'Base platform fee + metered token overage pricing',
    currency: 'USD',
    interval: 'monthly',
    billingModel: 'hybrid',
    baseAmountCents: 9900,
    unitAmountCents: 1500,
    meteredComponents: [
      {
        metricKey: 'ai_tokens_1k',
        name: 'AI Token Packs (per 1k tokens)',
        aggregation: 'sum',
        includedUnits: 100,
        blockSize: 1,
        unitAmountCents: 25
      }
    ],
    entitlements: ['api_access', 'ai_gateway', 'metered_billing']
  }, 'seed');

  // 2. Seed Coupons
  createCoupon(state, {
    id: 'cpn_launch20',
    code: 'LAUNCH20',
    name: '20% Off First 3 Months',
    type: 'percent',
    percentOffBps: 2000,
    duration: 'repeating',
    durationMonths: 3,
    maxRedemptions: 100
  }, 'seed');

  createCoupon(state, {
    id: 'cpn_credit50',
    code: 'WELCOME50',
    name: '$50 First Invoice Credit',
    type: 'amount',
    amountOffCents: 5000,
    currency: 'USD',
    duration: 'once'
  }, 'seed');

  // 3. Seed Customers
  const acme = createCustomer(state, {
    id: 'cus_acme_corp',
    name: 'Elena Vance',
    email: 'billing@acmecorp.example',
    company: 'Acme Cloud Corp',
    currency: 'USD',
    country: 'US',
    taxRateBps: 800, // 8% sales tax
    internalRiskNotes: 'VIP annual expansion target; executive sponsor is VP Eng'
  }, 'seed');

  const nordic = createCustomer(state, {
    id: 'cus_nordic_ai',
    name: 'Henrik Lindholm',
    email: 'finance@nordicai.example',
    company: 'Nordic AI Labs AB',
    currency: 'USD',
    country: 'SE',
    taxId: 'SE556703748501',
    reverseCharge: true,
    taxRateBps: 2500,
    internalRiskNotes: 'EU reverse charge verified — 0% VAT'
  }, 'seed');

  const nova = createCustomer(state, {
    id: 'cus_nova_dev',
    name: 'Minh Nguyen',
    email: 'ops@novadev.example',
    company: 'NovaDev Studio',
    currency: 'USD',
    country: 'VN',
    taxRateBps: 0,
    internalRiskNotes: 'Card flagged for retry monitoring'
  }, 'seed');

  // 4. Seed Active, Annual, Hybrid, and Past-Due Subscriptions
  const nowMs = Date.now();
  const sixtyDaysAgo = nowMs - 60 * 86400000;
  const tenDaysAgo = nowMs - 10 * 86400000;
  const fiveDaysAgo = nowMs - 5 * 86400000;

  createSubscription(state, {
    id: 'sub_acme_ent',
    customerId: acme.id,
    planId: enterpriseAnnual.id,
    quantity: 1,
    startDate: new Date(sixtyDaysAgo).toISOString(),
    markPaidImmediately: true
  }, { nowMs: sixtyDaysAgo, masterSecret, actor: 'seed' });

  const nordicSub = createSubscription(state, {
    id: 'sub_nordic_ai',
    customerId: nordic.id,
    planId: aiHybrid.id,
    quantity: 4,
    couponCode: 'LAUNCH20',
    startDate: new Date(tenDaysAgo).toISOString(),
    markPaidImmediately: true
  }, { nowMs: tenDaysAgo, masterSecret, actor: 'seed' });

  recordUsageEvent(state, {
    subscriptionId: nordicSub.subscription.id,
    metricKey: 'ai_tokens_1k',
    quantity: 240,
    idempotencyKey: 'seed-usage-nordic-1'
  }, 'seed');

  const novaSub = createSubscription(state, {
    id: 'sub_nova_growth',
    customerId: nova.id,
    planId: growth.id,
    quantity: 6,
    startDate: new Date(fiveDaysAgo).toISOString(),
    markPaidImmediately: false
  }, { nowMs: fiveDaysAgo, masterSecret, actor: 'seed' });

  // Trigger an active soft-decline dunning campaign on NovaDev's open invoice
  if (novaSub.invoice) {
    triggerPaymentFailure(state, novaSub.invoice.id, {
      failureCode: 'insufficient_funds',
      failureMessage: 'Issuing bank returned insufficient funds (soft decline)',
      nowMs: fiveDaysAgo + 3600000,
      actor: 'seed'
    });
  }

  // Recognize past ASC 606 revenue buckets up to today
  recognizeRevenueUpTo(state, new Date(nowMs).toISOString().slice(0, 10), 'seed');

  appendAudit(state, {
    actor: 'seed',
    action: 'factory.seeded',
    resourceType: 'system',
    resourceId: 'billingforge',
    details: { plans: state.plans.length, customers: state.customers.length, subscriptions: state.subscriptions.length }
  });

  // Unused variable warning avoidance
  void starter;
  return state;
}
