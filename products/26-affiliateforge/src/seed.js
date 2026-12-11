'use strict';

const crypto = require('node:crypto');
const { sha256Hex, hashPin, appendAudit } = require('./security');
const { recordClick, attributeLead } = require('./attribution-engine');
const { recordConversion, matureCommissions, recordRefund } = require('./commission-engine');
const { createPayoutBatch, settlePayoutBatch } = require('./ledger-engine');

function createInitialState(options = {}) {
  const signingSecret = options.signingSecret || `af_sec_${crypto.randomBytes(24).toString('hex')}`;
  const adminKeyRaw = options.adminApiKey || 'af_adm_demo_affiliateforge_admin_key_2026';
  const managerKeyRaw = 'af_mgr_demo_affiliateforge_manager_key_2026';
  const trackerKeyRaw = 'af_trk_demo_affiliateforge_tracker_key_2026';
  const observerKeyRaw = 'af_obs_demo_affiliateforge_observer_key_2026';

  const now = Date.now();
  const daysAgo = (d) => new Date(now - d * 86400 * 1000).toISOString();

  const state = {
    meta: {
      product: 'AffiliateForge',
      version: '1.0.0',
      signingSecret,
      createdAt: daysAgo(65)
    },
    apiKeys: [
      {
        id: 'key_adm_demo',
        name: 'Primary Admin Key',
        role: 'admin',
        prefix: adminKeyRaw.slice(0, 14),
        hash: sha256Hex(adminKeyRaw),
        allowedProgramIds: null,
        active: true,
        createdAt: daysAgo(65)
      },
      {
        id: 'key_mgr_demo',
        name: 'Partner Ops Manager Key',
        role: 'manager',
        prefix: managerKeyRaw.slice(0, 14),
        hash: sha256Hex(managerKeyRaw),
        allowedProgramIds: ['prog_cloudscale'],
        active: true,
        createdAt: daysAgo(60)
      },
      {
        id: 'key_trk_demo',
        name: 'Checkout & Stripe Tracker Key',
        role: 'tracker',
        prefix: trackerKeyRaw.slice(0, 14),
        hash: sha256Hex(trackerKeyRaw),
        allowedProgramIds: null,
        active: true,
        createdAt: daysAgo(60)
      },
      {
        id: 'key_obs_demo',
        name: 'Finance Auditor Read-Only Key',
        role: 'observer',
        prefix: observerKeyRaw.slice(0, 14),
        hash: sha256Hex(observerKeyRaw),
        allowedProgramIds: null,
        active: true,
        createdAt: daysAgo(60)
      }
    ],
    revokedJtis: [],
    programs: [
      {
        id: 'prog_cloudscale',
        key: 'cloudscale-pro',
        name: 'CloudScale Pro SaaS Partner Program',
        landingUrl: 'https://cloudscale.example.com/pricing',
        currency: 'USD',
        status: 'active',
        commissionType: 'percentage',
        defaultCommissionBps: 2500,
        defaultFlatCents: 0,
        recurringMonths: 12,
        cookieWindowDays: 60,
        holdbackDays: 30,
        minPayoutCents: 5000,
        attributionModel: 'first_touch',
        tier2OverrideBps: 500,
        tiers: [
          { name: 'Bronze', minCustomers: 0, minRevenueCents: 0, commissionType: 'percentage', commissionBps: 2500 },
          { name: 'Silver', minCustomers: 3, minRevenueCents: 50000, commissionType: 'percentage', commissionBps: 3000 },
          { name: 'Gold', minCustomers: 10, minRevenueCents: 250000, commissionType: 'percentage', commissionBps: 3500 }
        ],
        fraudSettings: {
          blockSelfReferral: true,
          blockSameCorporateDomain: true,
          blockSameIp: true,
          blockDisposableEmail: true,
          minClickToConvertSec: 2,
          maxIpVelocityPerHour: 15,
          quarantineThreshold: 60,
          reviewThreshold: 30
        },
        createdAt: daysAgo(65)
      },
      {
        id: 'prog_agency_pack',
        key: 'agency-pack',
        name: 'Agency Enterprise License Bounty',
        landingUrl: 'https://cloudscale.example.com/enterprise',
        currency: 'USD',
        status: 'active',
        commissionType: 'flat',
        defaultCommissionBps: 0,
        defaultFlatCents: 15000,
        recurringMonths: 1,
        cookieWindowDays: 90,
        holdbackDays: 14,
        minPayoutCents: 10000,
        attributionModel: 'last_touch',
        tier2OverrideBps: 0,
        tiers: [
          { name: 'Certified Partner', minCustomers: 0, minRevenueCents: 0, commissionType: 'flat', flatCents: 15000 },
          { name: 'Premier Agency', minCustomers: 5, minRevenueCents: 0, commissionType: 'flat', flatCents: 20000 }
        ],
        fraudSettings: {
          blockSelfReferral: true,
          blockSameCorporateDomain: true,
          blockSameIp: true,
          blockDisposableEmail: true,
          minClickToConvertSec: 2,
          maxIpVelocityPerHour: 15,
          quarantineThreshold: 60,
          reviewThreshold: 30
        },
        createdAt: daysAgo(50)
      }
    ],
    partners: [
      {
        id: 'prt_sarah',
        programId: 'prog_cloudscale',
        name: 'Sarah Lin (SaaS Breakdown YT)',
        email: 'sarah@saasbreakdown.io',
        company: 'SaaS Breakdown Media',
        code: 'SARAH',
        customSlugs: ['sarah-yt'],
        promoCodes: ['SARAH20'],
        status: 'active',
        tierName: 'Silver',
        pinnedTierName: null,
        parentPartnerId: null,
        payoutMethod: 'wise',
        payoutDestination: 'sarah@saasbreakdown.io',
        taxId: 'US-EIN-84-2910482',
        portalPinHash: hashPin('2026'),
        signupIpHash: sha256Hex('203.0.113.10'),
        knownIpHashes: [sha256Hex('203.0.113.10')],
        knownFingerprints: ['fp_sarah_mac'],
        createdAt: daysAgo(62)
      },
      {
        id: 'prt_marcus',
        programId: 'prog_cloudscale',
        name: 'Marcus Vance (DevOps Weekly)',
        email: 'marcus@devopsweekly.co',
        company: 'DevOps Weekly LLC',
        code: 'MARCUS',
        customSlugs: ['devops-weekly'],
        promoCodes: ['DEVOPS15'],
        status: 'active',
        tierName: 'Bronze',
        pinnedTierName: null,
        parentPartnerId: 'prt_sarah',
        payoutMethod: 'paypal',
        payoutDestination: 'payouts@devopsweekly.co',
        taxId: 'US-EIN-92-1044311',
        portalPinHash: null,
        signupIpHash: sha256Hex('203.0.113.20'),
        knownIpHashes: [sha256Hex('203.0.113.20')],
        knownFingerprints: ['fp_marcus_linux'],
        createdAt: daysAgo(55)
      },
      {
        id: 'prt_elena',
        programId: 'prog_agency_pack',
        name: 'Elena Rostova (NorthStar Agency)',
        email: 'elena@northstar.agency',
        company: 'NorthStar Digital',
        code: 'NORTHSTAR',
        customSlugs: ['ns-agency'],
        promoCodes: ['NORTHSTAR150'],
        status: 'active',
        tierName: 'Certified Partner',
        pinnedTierName: null,
        parentPartnerId: null,
        payoutMethod: 'ach',
        payoutDestination: 'ACH-ROUTING-021000021-ACCT-9981',
        taxId: 'EU-VAT-DE298114021',
        portalPinHash: null,
        signupIpHash: sha256Hex('203.0.113.30'),
        knownIpHashes: [sha256Hex('203.0.113.30')],
        knownFingerprints: ['fp_elena_win'],
        createdAt: daysAgo(45)
      },
      {
        id: 'prt_pending_kai',
        programId: 'prog_cloudscale',
        name: 'Kai Nakamura (Indie Founder Blog)',
        email: 'kai@indiebuilder.jp',
        company: 'IndieBuilder Studio',
        code: 'KAI',
        customSlugs: [],
        promoCodes: [],
        status: 'pending',
        tierName: 'Bronze',
        pinnedTierName: null,
        parentPartnerId: null,
        payoutMethod: 'wise',
        payoutDestination: 'kai@indiebuilder.jp',
        taxId: null,
        portalPinHash: null,
        signupIpHash: sha256Hex('203.0.113.40'),
        knownIpHashes: [sha256Hex('203.0.113.40')],
        knownFingerprints: [],
        createdAt: daysAgo(2)
      }
    ],
    clicks: [],
    referrals: [],
    conversions: [],
    commissions: [],
    fraudAlerts: [],
    ledgerEntries: [],
    payoutBatches: [],
    webhooks: [
      {
        id: 'wh_demo_slack',
        programId: null,
        name: 'Finance Payout & Fraud Webhook',
        url: 'https://hooks.example.com/affiliateforge-events',
        events: ['conversion.created', 'commission.clawed_back', 'fraud.flagged', 'payout.paid'],
        secret: `whsec_${crypto.randomBytes(16).toString('hex')}`,
        previousSecret: null,
        previousSecretExpiresAt: null,
        enabled: false,
        lastStatus: 'idle',
        lastDeliveryAt: null,
        createdAt: daysAgo(60)
      }
    ],
    webhookDeliveries: [],
    auditLog: []
  };

  if (options.skipDemoActivity) {
    appendAudit(state, {
      actor: 'system',
      action: 'factory.initialized',
      resourceType: 'system',
      details: { demoActivity: false }
    });
    return state;
  }

  // Seed realistic historical activity: clicks (including 1 bot click), recurring conversions, matured payouts, 1 partial refund, 1 quarantined self-referral
  const c1 = recordClick(state, {
    code: 'SARAH',
    subId: 'yt-q4-review',
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
    ip: '198.51.100.11',
    utmSource: 'youtube',
    utmCampaign: 'saas-review',
    nowIso: daysAgo(50)
  }, signingSecret);

  recordClick(state, {
    code: 'SARAH',
    subId: 'yt-q4-review',
    userAgent: 'Googlebot/2.1 (+http://www.google.com/bot.html)',
    ip: '66.249.66.1',
    nowIso: daysAgo(49)
  }, signingSecret);

  const c2 = recordClick(state, {
    code: 'SARAH',
    subId: 'newsletter-issue-42',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
    ip: '198.51.100.12',
    nowIso: daysAgo(45)
  }, signingSecret);

  const c3 = recordClick(state, {
    code: 'MARCUS',
    subId: 'devops-digest',
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64)',
    ip: '198.51.100.22',
    nowIso: daysAgo(40)
  }, signingSecret);

  // Customer 1 via Sarah -> Month 1 & Month 2 recurring ($299/mo = 29900c)
  attributeLead(state, {
    referralToken: c1.referralToken,
    customerExternalId: 'cus_acme_01',
    customerEmail: 'billing@acmecorp.example',
    customerName: 'Acme Corp',
    ip: '198.51.100.11',
    nowIso: daysAgo(49)
  }, signingSecret);

  recordConversion(state, {
    programId: 'prog_cloudscale',
    externalOrderId: 'inv_acme_m1',
    customerExternalId: 'cus_acme_01',
    customerEmail: 'billing@acmecorp.example',
    amountCents: 29900,
    ip: '198.51.100.11',
    nowIso: daysAgo(48)
  }, signingSecret);

  recordConversion(state, {
    programId: 'prog_cloudscale',
    externalOrderId: 'inv_acme_m2',
    customerExternalId: 'cus_acme_01',
    customerEmail: 'billing@acmecorp.example',
    amountCents: 29900,
    nowIso: daysAgo(18)
  }, signingSecret);

  // Customer 2 via Sarah -> $499 annual upgrade
  recordConversion(state, {
    programId: 'prog_cloudscale',
    externalOrderId: 'inv_globex_m1',
    referralToken: c2.referralToken,
    customerExternalId: 'cus_globex_02',
    customerEmail: 'ops@globex.example',
    customerName: 'Globex Inc',
    amountCents: 49900,
    ip: '198.51.100.12',
    nowIso: daysAgo(44)
  }, signingSecret);

  // Customer 3 via Sarah's cookieless coupon SARAH20 -> $399 (unlocks Silver 30% tier!)
  recordConversion(state, {
    programId: 'prog_cloudscale',
    externalOrderId: 'inv_initech_m1',
    couponCode: 'SARAH20',
    customerExternalId: 'cus_initech_03',
    customerEmail: 'finance@initech.example',
    customerName: 'Initech Systems',
    amountCents: 39900,
    ip: '198.51.100.13',
    nowIso: daysAgo(42)
  }, signingSecret);

  // Customer 4 via Marcus (sub-affiliate of Sarah -> triggers 5% Tier-2 Override for Sarah!)
  recordConversion(state, {
    programId: 'prog_cloudscale',
    externalOrderId: 'inv_umbrella_m1',
    referralToken: c3.referralToken,
    customerExternalId: 'cus_umbrella_04',
    customerEmail: 'cto@umbrellacloud.example',
    customerName: 'Umbrella Cloud',
    amountCents: 40000,
    ip: '198.51.100.22',
    nowIso: daysAgo(38)
  }, signingSecret);

  // Customer 5 via Elena (Agency Flat Bounty $150)
  recordConversion(state, {
    programId: 'prog_agency_pack',
    externalOrderId: 'inv_agency_01',
    partnerCode: 'NORTHSTAR',
    customerExternalId: 'cus_stark_05',
    customerEmail: 'procurement@starklabs.example',
    customerName: 'Stark Labs',
    amountCents: 199900,
    ip: '198.51.100.55',
    nowIso: daysAgo(25)
  }, signingSecret);

  // Mature everything past holdback window as of 10 days ago
  matureCommissions(state, { nowIso: daysAgo(10) });

  // Settle Payout Batch #1 for CloudScale Pro (Sarah + Marcus) 9 days ago
  const batch1 = createPayoutBatch(state, {
    programId: 'prog_cloudscale',
    currency: 'USD',
    note: 'Monthly Affiliate Payout — CloudScale Pro',
    actor: 'admin@cloudscale.io'
  });
  settlePayoutBatch(state, batch1.id, {
    externalReference: 'wise_batch_2026_11',
    actor: 'admin@cloudscale.io',
    nowIso: daysAgo(9)
  });

  // Recent conversion for Sarah (pending holdback) + Partial refund on Globex ($100 refund -> clawback debit!)
  recordConversion(state, {
    programId: 'prog_cloudscale',
    externalOrderId: 'inv_acme_m3',
    customerExternalId: 'cus_acme_01',
    customerEmail: 'billing@acmecorp.example',
    amountCents: 29900,
    nowIso: daysAgo(4)
  }, signingSecret);

  recordRefund(state, {
    programId: 'prog_cloudscale',
    externalOrderId: 'inv_globex_m1',
    refundAmountCents: 10000,
    reason: 'Prorated seat downgrade credit',
    nowIso: daysAgo(3)
  });

  // Self-referral attempt caught & quarantined by Anti-Self-Referral Fraud Guard!
  recordConversion(state, {
    programId: 'prog_cloudscale',
    externalOrderId: 'inv_selfref_blocked',
    partnerCode: 'MARCUS',
    customerExternalId: 'cus_marcus_self',
    customerEmail: 'marcus+personal@devopsweekly.co',
    customerName: 'Marcus Personal Test',
    amountCents: 49900,
    ip: '203.0.113.20',
    nowIso: daysAgo(1)
  }, signingSecret);

  appendAudit(state, {
    actor: 'system',
    action: 'factory.seeded',
    resourceType: 'system',
    details: { programs: state.programs.length, partners: state.partners.length, conversions: state.conversions.length }
  });

  return state;
}

module.exports = { createInitialState };
