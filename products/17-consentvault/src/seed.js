import {
  appendAudit,
  createKeyRecord,
  encryptSecret,
  generateApiToken,
  generateEd25519Keypair,
  TOKEN_ROLES
} from './security.js';
import { DEFAULT_CATEGORIES, publishNewPolicyVersion } from './policy-engine.js';
import { recordConsentReceipt } from './consent-engine.js';
import { createDsarRequest, updateDsarWorkflow } from './dsar-engine.js';

export function createInitialState(masterSecret = 'consentvault-master-secret-v1') {
  const nowIso = new Date().toISOString();
  const initialKp = generateEd25519Keypair('edk_primary_2026');
  const keyRecord = createKeyRecord(initialKp, masterSecret);

  const adminKeyRaw = process.env.CONSENTVAULT_ADMIN_KEY || 'cv_adm_demo_master_key_2026';
  const adminToken = generateApiToken(TOKEN_ROLES.ADMIN, 'Master Operations Admin', {
    rawOverride: adminKeyRaw
  });
  const pubToken = generateApiToken(TOKEN_ROLES.PUBLIC_SITE, 'Acme Cloud App Public Widget Key', {
    siteAllowlist: ['site_acme_saas'],
    rawOverride: 'cv_pub_acme_widget_demo_2026'
  });
  const dpoToken = generateApiToken(TOKEN_ROLES.DPO, 'Data Protection Officer (DPO)', {
    rawOverride: 'cv_dpo_privacy_officer_2026'
  });

  const state = {
    version: 1,
    privacySalt: 'consentvault-privacy-salt-2026',
    signingKeys: [keyRecord],
    tokens: [adminToken.record, pubToken.record, dpoToken.record],
    revokedPortalJtis: [],
    sites: [
      {
        id: 'site_acme_saas',
        siteKey: 'site_acme_saas',
        name: 'Acme Cloud SaaS (EU & Global)',
        domain: 'app.acmecloud.io',
        defaultJurisdiction: 'GDPR',
        consentTtlDays: 365,
        bannerTheme: {
          layout: 'bottom-bar',
          primaryColor: '#2563eb',
          backgroundColor: '#0f172a',
          textColor: '#f8fafc',
          locale: 'en',
          showPoweredBy: false
        },
        policies: [],
        createdAt: nowIso,
        updatedAt: nowIso
      },
      {
        id: 'site_saigon_pay',
        siteKey: 'site_saigon_pay',
        name: 'SaigonPay Fintech (VN Decree 13 PDPD)',
        domain: 'pay.saigonpay.vn',
        defaultJurisdiction: 'VN_PDPD',
        consentTtlDays: 180,
        bannerTheme: {
          layout: 'modal',
          primaryColor: '#059669',
          backgroundColor: '#064e3b',
          textColor: '#ecfdf5',
          locale: 'vi',
          showPoweredBy: false
        },
        policies: [],
        createdAt: nowIso,
        updatedAt: nowIso
      },
      {
        id: 'site_pacific_shop',
        siteKey: 'site_pacific_shop',
        name: 'Pacific Commerce (US California CCPA/CPRA)',
        domain: 'shop.pacificgoods.com',
        defaultJurisdiction: 'CCPA_CPRA',
        consentTtlDays: 365,
        bannerTheme: {
          layout: 'corner-card',
          primaryColor: '#7c3aed',
          backgroundColor: '#1e1b4b',
          textColor: '#f5f3ff',
          locale: 'en',
          showPoweredBy: false
        },
        policies: [],
        createdAt: nowIso,
        updatedAt: nowIso
      }
    ],
    receipts: [],
    dsars: [],
    webhooks: [
      {
        id: 'wh_crm_sync',
        name: 'Downstream CRM & Warehouse Sync',
        siteId: null,
        url: 'https://hooks.example.com/consentvault/events',
        events: ['consent.recorded', 'consent.withdrawn', 'dsar.fulfilled'],
        enabled: false,
        secretPrimaryEnc: encryptSecret('whsec_cv_primary_demo_2026', masterSecret, 'webhook:wh_crm_sync:primary'),
        secretSecondaryEnc: null,
        createdAt: nowIso,
        lastStatus: 'idle',
        lastDeliveredAt: null
      }
    ],
    webhookDeliveries: [],
    auditLog: []
  };

  // Publish initial policies for each seeded site
  publishNewPolicyVersion(state.sites[0], {
    title: 'Acme Cloud Privacy & Cookie Notice',
    summary: 'We use strictly necessary cookies to secure your workspace and optional analytics/marketing tools only with your explicit opt-in consent.',
    privacyPolicyUrl: 'https://app.acmecloud.io/privacy',
    requireReconsent: false,
    changeNotes: 'Initial GDPR & Google Consent Mode v2 baseline',
    categories: DEFAULT_CATEGORIES,
    vendors: [
      { id: 'vnd_session', name: 'Acme Auth Session', category: 'necessary', scriptPattern: 'auth.acmecloud.io', retention: 'Session' },
      { id: 'vnd_posthog', name: 'PostHog EU Analytics', category: 'analytics', scriptPattern: 'eu.posthog.com', retention: '12 months' },
      { id: 'vnd_meta', name: 'Meta Conversion Pixel', category: 'marketing', scriptPattern: 'connect.facebook.net', retention: '90 days' }
    ]
  });

  publishNewPolicyVersion(state.sites[1], {
    title: 'Thông báo Bảo vệ Dữ liệu Cá nhân (Nghị định 13/2023/NĐ-CP)',
    summary: 'SaigonPay chỉ thu thập và xử lý dữ liệu phân tích/tiếp thị khi Quý khách chủ động đồng ý. Sự im lặng không được coi là đồng ý; yêu cầu rút lại sự đồng ý được xử lý trong vòng 72 giờ.',
    privacyPolicyUrl: 'https://pay.saigonpay.vn/chinh-sach-bao-mat',
    requireReconsent: false,
    changeNotes: 'Baseline Nghị định 13/2023/NĐ-CP (PDPD)',
    categories: DEFAULT_CATEGORIES,
    vendors: [
      { id: 'vnd_ekyc', name: 'SaigonPay eKYC & Fraud Guard', category: 'necessary', scriptPattern: 'ekyc.saigonpay.vn', retention: '5 years (SBV)' },
      { id: 'vnd_ga4', name: 'Google Analytics 4', category: 'analytics', scriptPattern: 'googletagmanager.com', retention: '14 months' },
      { id: 'vnd_zalo', name: 'Zalo Ads Retargeting', category: 'marketing', scriptPattern: 'sp.zalo.me', retention: '90 days' }
    ]
  });

  publishNewPolicyVersion(state.sites[2], {
    title: 'Pacific Commerce Your Privacy Choices (CCPA / CPRA)',
    summary: 'We honor Global Privacy Control (GPC) browser signals automatically to opt you out of cross-context behavioral advertising.',
    privacyPolicyUrl: 'https://shop.pacificgoods.com/privacy-choices',
    requireReconsent: false,
    changeNotes: 'Initial CCPA/CPRA & GPC auto-honoring policy',
    categories: DEFAULT_CATEGORIES,
    vendors: [
      { id: 'vnd_cart', name: 'Shopify/Cart Core', category: 'necessary', scriptPattern: 'checkout.pacificgoods.com', retention: '30 days' },
      { id: 'vnd_klaviyo', name: 'Klaviyo Attribution', category: 'marketing', scriptPattern: 'static.klaviyo.com', retention: '180 days' }
    ]
  });

  const baseNow = Date.now() - 48 * 3600 * 1000;

  // Seed cryptographic Ed25519 receipts across jurisdictions
  recordConsentReceipt(
    state,
    {
      siteId: 'site_acme_saas',
      subjectId: 'usr_anna_berlin',
      country: 'DE',
      action: 'custom',
      categories: { functional: true, analytics: true, marketing: false, ai_training: false },
      source: 'banner',
      clientIp: '85.214.132.117',
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15'
    },
    { masterSecret, actor: 'banner', nowMs: baseNow }
  );

  recordConsentReceipt(
    state,
    {
      siteId: 'site_acme_saas',
      subjectId: 'usr_lucas_paris',
      country: 'FR',
      action: 'accept_all',
      source: 'banner',
      clientIp: '51.158.22.10',
      userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0'
    },
    { masterSecret, actor: 'banner', nowMs: baseNow + 3600 * 1000 }
  );

  recordConsentReceipt(
    state,
    {
      siteId: 'site_saigon_pay',
      subjectId: 'usr_minh_hcm',
      country: 'VN',
      action: 'custom',
      categories: { functional: true, analytics: false, marketing: false, ai_training: false },
      source: 'banner',
      clientIp: '113.161.72.44',
      userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4)'
    },
    { masterSecret, actor: 'banner', nowMs: baseNow + 7200 * 1000 }
  );

  recordConsentReceipt(
    state,
    {
      siteId: 'site_pacific_shop',
      subjectId: 'usr_chloe_sf',
      country: 'US',
      region: 'CA',
      gpcActive: true,
      action: 'custom',
      categories: { functional: true, analytics: true, marketing: true, ai_training: true }, // GPC auto-blocks marketing & ai_training!
      source: 'gpc_signal',
      clientIp: '198.51.100.42',
      userAgent: 'Mozilla/5.0 Firefox/128.0 (GPC)'
    },
    { masterSecret, actor: 'gpc_signal', nowMs: baseNow + 10800 * 1000 }
  );

  // Seed DSAR workflows (1 fulfilled GDPR erasure + 1 active VN PDPD 72h withdrawal)
  const gdprErasure = createDsarRequest(
    state,
    {
      siteId: 'site_acme_saas',
      subjectId: 'usr_former_trial',
      subjectEmail: 'former.trial@example.de',
      type: 'erasure',
      country: 'DE',
      reason: 'GDPR Art. 17 Right to Erasure after closing trial account',
      preVerified: true
    },
    { actor: 'subject', nowMs: baseNow + 12000 * 1000 }
  );
  updateDsarWorkflow(
    state,
    gdprErasure.id,
    { status: 'fulfilled', internalNotes: 'Purged across Postgres, HubSpot & PostHog EU.' },
    { masterSecret, actor: 'dpo_demo', nowMs: baseNow + 24000 * 1000 }
  );

  createDsarRequest(
    state,
    {
      siteId: 'site_saigon_pay',
      subjectId: 'usr_minh_hcm',
      subjectEmail: 'minh.nguyen@example.vn',
      type: 'withdraw_consent',
      country: 'VN',
      reason: 'Yêu cầu rút lại sự đồng ý xử lý dữ liệu theo Nghị định 13/2023/NĐ-CP (72h)',
      preVerified: true
    },
    { actor: 'subject', nowMs: Date.now() - 8 * 3600 * 1000 }
  );

  appendAudit(state, {
    actor: 'system',
    action: 'factory.initialized',
    resourceType: 'system',
    resourceId: 'consentvault',
    details: { seededSites: state.sites.length, seededReceipts: state.receipts.length, seededDsars: state.dsars.length }
  });

  return state;
}
