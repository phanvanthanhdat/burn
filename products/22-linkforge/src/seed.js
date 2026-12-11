import crypto from 'node:crypto';
import { appendAudit, hashSecret } from './security.js';
import {
  createLink,
  createUtmTemplate,
  createWorkspace,
  processLinkHit,
  recordConversion,
  registerDomain,
  verifyDomain
} from './link-engine.js';
import { createWebhookEndpoint } from './webhook-engine.js';

export function createInitialState(secrets) {
  const state = {
    meta: {
      schemaVersion: 1,
      createdAt: new Date().toISOString(),
      visitorSalt: secrets?.visitorSalt || crypto.randomBytes(24).toString('hex')
    },
    workspaces: [],
    domains: [],
    utmTemplates: [],
    links: [],
    clicks: [],
    conversions: [],
    apiTokens: [],
    portalTokens: [],
    revokedPortalJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: []
  };

  const now = Date.now();
  const daysAgo = (d) => new Date(now - d * 86400 * 1000).toISOString();

  // Workspace 1: Acme B2B SaaS Growth
  const wsAcme = createWorkspace(
    state,
    {
      id: 'ws_acme',
      name: 'Acme SaaS Growth',
      slug: 'acme-growth',
      defaultDomain: 'go.acme.io',
      brandColor: '#4f46e5',
      currency: 'USD',
      clientName: 'Acme Cloud Inc.',
      portalPin: '2026',
      internalAgencyNotes: 'CONFIDENTIAL: 45% agency margin on paid social media buy',
      agencyRetainerCents: 450000
    },
    'seed',
    daysAgo(14)
  );

  // Workspace 2: Saigon Retail Omnichannel
  const wsRetail = createWorkspace(
    state,
    {
      id: 'ws_vietretail',
      name: 'Saigon Retail Omnichannel',
      slug: 'saigon-retail',
      defaultDomain: 'qr.saigonretail.vn',
      brandColor: '#059669',
      currency: 'USD',
      clientName: 'Saigon Retail Group',
      portalPin: '8888',
      internalAgencyNotes: 'CONFIDENTIAL: Print vendor rebate 18% off Q4 flyers',
      agencyRetainerCents: 280000
    },
    'seed',
    daysAgo(12)
  );

  // Domains
  const domAcme = registerDomain(state, { workspaceId: wsAcme.id, domain: 'go.acme.io' }, 'seed', daysAgo(14));
  verifyDomain(state, domAcme.id, domAcme.txtValue, 'seed', daysAgo(13));
  const domRetail = registerDomain(state, { workspaceId: wsRetail.id, domain: 'qr.saigonretail.vn' }, 'seed', daysAgo(12));
  verifyDomain(state, domRetail.id, domRetail.txtValue, 'seed', daysAgo(11));

  // UTM Templates
  const tplPaid = createUtmTemplate(
    state,
    {
      workspaceId: wsAcme.id,
      name: 'LinkedIn ABM Q4',
      description: 'Enterprise SaaS decision-makers',
      utm: { utm_source: 'linkedin', utm_medium: 'paid_social', utm_campaign: 'q4_enterprise_abm' }
    },
    'seed',
    daysAgo(12)
  );
  createUtmTemplate(
    state,
    {
      workspaceId: wsRetail.id,
      name: 'Offline POS Flyer QR',
      description: 'In-store standee & receipt QR scans',
      utm: { utm_source: 'offline_qr', utm_medium: 'print_standee', utm_campaign: 'tet_loyalty_2027' }
    },
    'seed',
    daysAgo(10)
  );

  // Link 1: Weighted A/B Landing Page Experiment
  const linkAb = createLink(
    state,
    {
      id: 'lnk_ab_launch',
      workspaceId: wsAcme.id,
      domain: 'go.acme.io',
      slug: 'launch',
      title: 'Q4 Product Launch — A/B Pricing Test',
      campaign: 'q4_enterprise_abm',
      tags: ['ab-test', 'launch', 'paid'],
      destinationUrl: 'https://acme.io/launch',
      utmTemplateId: tplPaid.id,
      abVariants: [
        { id: 'var_control', label: 'Control — Classic Hero', url: 'https://acme.io/launch?v=control', weight: 50 },
        { id: 'var_roi', label: 'Challenger — Interactive ROI Calc', url: 'https://acme.io/launch?v=roi-calc', weight: 50 }
      ],
      socialPreview: {
        title: 'Acme Cloud 3.0 — Ship 4x Faster',
        description: 'Cut cloud infrastructure spend by 42% with automated edge routing.',
        image: 'https://acme.io/og/launch-3.png'
      },
      qrConfig: { ecLevel: 'H', darkColor: '#312e81', lightColor: '#ffffff', accentColor: '#4f46e5', moduleStyle: 'rounded', badgeText: 'ACME', frameLabel: 'SCAN FOR DEMO' },
      internalCostNotes: 'CPC target $3.20 — do not expose to client',
      adSpendCents: 120000,
      agencyMarginCents: 35000
    },
    'seed',
    daysAgo(10)
  );

  // Link 2: Geo + Device Smart Routing (App Download)
  const linkApp = createLink(
    state,
    {
      id: 'lnk_smart_app',
      workspaceId: wsAcme.id,
      domain: 'go.acme.io',
      slug: 'get-app',
      title: 'Smart App Download (iOS / Android / EU)',
      campaign: 'mobile_install',
      tags: ['mobile', 'smart-route'],
      destinationUrl: 'https://acme.io/download',
      routingRules: [
        { name: 'iOS App Store', oses: ['ios'], destinationUrl: 'https://apps.apple.com/app/acme-cloud' },
        { name: 'Android Play Store', oses: ['android'], destinationUrl: 'https://play.google.com/store/apps/details?id=io.acme' },
        { name: 'Vietnam Localized Page', countries: ['VN'], destinationUrl: 'https://acme.io/vi/download' }
      ],
      qrConfig: { ecLevel: 'Q', darkColor: '#0f172a', lightColor: '#ffffff', accentColor: '#4f46e5', moduleStyle: 'dots', frameLabel: 'GET THE APP' }
    },
    'seed',
    daysAgo(9)
  );

  // Link 3: Password-Gated VIP Investor Deck
  createLink(
    state,
    {
      id: 'lnk_vip_deck',
      workspaceId: wsAcme.id,
      domain: 'go.acme.io',
      slug: 'series-a-deck',
      title: 'Series A Confidential Data Room',
      campaign: 'investor_relations',
      tags: ['vip', 'protected'],
      destinationUrl: 'https://acme.io/ir/series-a-2026',
      password: 'acme-vip-2026'
    },
    'seed',
    daysAgo(8)
  );

  // Link 4: Saigon Retail Dynamic QR Menu / Loyalty Flyer
  const linkQr = createLink(
    state,
    {
      id: 'lnk_retail_qr',
      workspaceId: wsRetail.id,
      domain: 'qr.saigonretail.vn',
      slug: 'vip-voucher',
      title: 'In-Store Standee VIP Voucher QR',
      campaign: 'tet_loyalty_2027',
      tags: ['qr', 'offline', 'vietnam'],
      destinationUrl: 'https://saigonretail.vn/vip-voucher',
      utm: { utm_source: 'offline_qr', utm_medium: 'print_standee', utm_campaign: 'tet_loyalty_2027' },
      qrConfig: { ecLevel: 'H', darkColor: '#064e3b', lightColor: '#ffffff', accentColor: '#059669', moduleStyle: 'rounded', badgeText: 'VIP', frameLabel: 'SCAN FOR 20% OFF' },
      internalCostNotes: 'CONFIDENTIAL: Standee print cost 45k VND/unit',
      adSpendCents: 65000,
      agencyMarginCents: 18000
    },
    'seed',
    daysAgo(7)
  );

  // Seed realistic clicks + conversions across last 6 days
  const seedSecrets = {
    visitorSalt: state.meta.visitorSalt,
    signingSecret: secrets?.signingSecret || 'linkforge-seed-signing'
  };

  const sampleTraffic = [
    { link: linkAb, ip: '203.113.10.1', ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/126.0', country: 'US', ref: 'https://linkedin.com/feed', dayOffset: 5, conv: 19900 },
    { link: linkAb, ip: '203.113.10.2', ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0', country: 'US', ref: 'https://linkedin.com/feed', dayOffset: 4, conv: 0 },
    { link: linkAb, ip: '203.113.10.3', ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Safari/604.1', country: 'GB', ref: 'https://x.com/acme', dayOffset: 3, conv: 49900 },
    { link: linkAb, ip: '203.113.10.4', ua: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0', country: 'DE', ref: 'https://news.ycombinator.com', dayOffset: 2, conv: 29900 },
    { link: linkAb, ip: '203.113.10.5', ua: 'Googlebot/2.1 (+http://www.google.com/bot.html)', country: 'US', ref: '', dayOffset: 2, conv: 0 },
    { link: linkApp, ip: '118.69.12.1', ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) Mobile/15E148 Safari/604.1', country: 'VN', ref: 'https://facebook.com', dayOffset: 3, conv: 0, qr: true },
    { link: linkApp, ip: '118.69.12.2', ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/126.0 Mobile', country: 'SG', ref: '', dayOffset: 1, conv: 9900, qr: true },
    { link: linkQr, ip: '14.161.22.10', ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) Mobile Safari/604.1', country: 'VN', ref: '', dayOffset: 2, conv: 4500, qr: true },
    { link: linkQr, ip: '14.161.22.11', ua: 'Mozilla/5.0 (Linux; Android 13; SM-S918B) Chrome/125.0 Mobile', country: 'VN', ref: '', dayOffset: 1, conv: 6200, qr: true }
  ];

  sampleTraffic.forEach((t, idx) => {
    const tsMs = now - t.dayOffset * 86400 * 1000 + idx * 120000;
    const hit = processLinkHit(
      state,
      t.link,
      {
        ip: t.ip,
        isQrScan: Boolean(t.qr),
        headers: {
          'user-agent': t.ua,
          'x-linkforge-country': t.country,
          referer: t.ref
        }
      },
      seedSecrets,
      { nowMs: tsMs }
    );
    if (t.conv > 0 && hit.clickRecord) {
      recordConversion(
        state,
        {
          clickId: hit.clickRecord.id,
          eventName: 'purchase',
          valueCents: t.conv,
          currency: 'USD',
          orderId: `ord_seed_${idx + 1}`
        },
        seedSecrets,
        'seed',
        new Date(tsMs + 300000).toISOString()
      );
    }
  });

  createWebhookEndpoint(
    state,
    {
      workspaceId: wsAcme.id,
      name: 'Acme Slack Growth Alerts',
      url: 'https://hooks.slack.com/services/T000/B000/DEMO',
      format: 'slack',
      events: ['link.conversion', 'link.click_milestone', 'domain.verified']
    },
    { allowPrivateWebhooks: false },
    'seed',
    daysAgo(5)
  );

  // Ensure workspace portal pin hash works cleanly
  if (!wsAcme.portalPinHash) wsAcme.portalPinHash = hashSecret('2026');
  appendAudit(state.auditLog, {
    actor: 'system',
    action: 'factory.seeded',
    details: { workspaces: state.workspaces.length, links: state.links.length },
    ts: new Date(now).toISOString()
  });

  return state;
}
