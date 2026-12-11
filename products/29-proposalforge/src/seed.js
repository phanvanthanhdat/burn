'use strict';

const crypto = require('node:crypto');
const {
  sha256Hex,
  generateEd25519Keypair,
  appendAudit
} = require('./security');
const { createCatalogItem, createContentBlock, createProposalTemplate } = require('./catalog-engine');
const {
  createProposal,
  requestDealDeskApproval,
  sendProposal,
  acceptProposal,
  addProposalComment
} = require('./proposal-engine');
const { recordTelemetryEvent } = require('./telemetry-engine');

const DEMO_KEYS = {
  admin: 'pfg_adm_demo_master_key_2026_proposalforge',
  sales_rep: 'pfg_rep_demo_sales_key_2026_proposalforge',
  observer: 'pfg_obs_demo_readonly_key_2026_proposalforge'
};

function createInitialState() {
  const signingKey = generateEd25519Keypair('pfk_2026_primary');
  const signingSecret = crypto.randomBytes(32).toString('hex');
  const now = new Date().toISOString();

  const state = {
    workspace: {
      id: 'ws_proposalforge_main',
      name: 'Acme Cloud Solutions',
      tagline: 'Interactive B2B Commercial Deal Room',
      senderName: 'Elena Vance',
      senderEmail: 'elena@acmecloud.io',
      brandColor: '#4f46e5',
      defaultCurrency: 'USD',
      marginFloorBps: 3500, // 35.00% gross margin floor
      maxRepDiscountBps: 1500, // 15.00% max rep discount without Deal Desk approval
      createdAt: now,
      updatedAt: now
    },
    signingSecret,
    signingKeys: [signingKey],
    revokedJtis: [],
    apiKeys: [
      {
        id: 'key_demo_admin',
        name: 'Workspace Admin Master Key',
        role: 'admin',
        prefix: DEMO_KEYS.admin.slice(0, 15),
        hash: sha256Hex(DEMO_KEYS.admin),
        active: true,
        createdAt: now
      },
      {
        id: 'key_demo_rep',
        name: 'Account Executive Key',
        role: 'sales_rep',
        prefix: DEMO_KEYS.sales_rep.slice(0, 15),
        hash: sha256Hex(DEMO_KEYS.sales_rep),
        active: true,
        createdAt: now
      },
      {
        id: 'key_demo_obs',
        name: 'RevOps Observer Key',
        role: 'observer',
        prefix: DEMO_KEYS.observer.slice(0, 15),
        hash: sha256Hex(DEMO_KEYS.observer),
        active: true,
        createdAt: now
      }
    ],
    catalog: [],
    contentBlocks: [],
    templates: [],
    proposals: [],
    telemetry: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: []
  };

  // Seed CPQ Product Catalog with realistic unit prices, internal unit costs & volume tiers
  const skuCore = createCatalogItem(state, {
    sku: 'PLAT-CORE',
    name: 'Platform Enterprise Seat',
    description: 'Full access to core SaaS platform, APIs, and analytics workspace.',
    category: 'Software',
    billingCycle: 'monthly',
    unitLabel: 'seat',
    unitPriceCents: 4900,
    unitCostCents: 900,
    defaultQty: 25,
    minQty: 5,
    maxQty: 500,
    editableQty: true,
    allowOptional: false,
    volumeTiers: [
      { minQty: 25, discountBps: 1000 },
      { minQty: 50, discountBps: 1800 },
      { minQty: 100, discountBps: 2500 }
    ],
    internalNotes: 'COGS includes cloud infra + support allocation ($9/seat).'
  });

  const skuSso = createCatalogItem(state, {
    sku: 'SEC-SSO',
    name: 'Enterprise SSO & SCIM Directory Pack',
    description: 'SAML 2.0, OIDC, automated Okta/Entra ID SCIM provisioning, and audit exports.',
    category: 'Security',
    billingCycle: 'monthly',
    unitLabel: 'org',
    unitPriceCents: 45000,
    unitCostCents: 4500,
    defaultQty: 1,
    minQty: 1,
    maxQty: 5,
    editableQty: false,
    allowOptional: true,
    internalNotes: 'High-margin enterprise upsell (>90% GM).'
  });

  const skuOnboard = createCatalogItem(state, {
    sku: 'SVC-ONBOARD',
    name: 'White-Glove Migration & Architecture Setup',
    description: 'Dedicated solutions engineer, data migration, and team training workshops.',
    category: 'Services',
    billingCycle: 'one_time',
    unitLabel: 'engagement',
    unitPriceCents: 450000,
    unitCostCents: 220000,
    defaultQty: 1,
    minQty: 1,
    maxQty: 3,
    editableQty: false,
    allowOptional: true,
    internalNotes: '30 hrs SE effort @ $73/hr internal blended cost.'
  });

  const skuSla = createCatalogItem(state, {
    sku: 'SUP-247',
    name: '24/7 Priority SLA & Dedicated Slack Channel',
    description: '15-minute P1 response SLA, dedicated TAM, and quarterly architecture reviews.',
    category: 'Support',
    billingCycle: 'monthly',
    unitLabel: 'pack',
    unitPriceCents: 75000,
    unitCostCents: 21000,
    defaultQty: 1,
    minQty: 1,
    maxQty: 1,
    editableQty: false,
    allowOptional: true
  });

  const skuRetainer = createCatalogItem(state, {
    sku: 'AGY-RET',
    name: 'Senior Engineering Retainer Sprint',
    description: 'Dedicated senior fullstack & design pod delivering weekly production increments.',
    category: 'Agency',
    billingCycle: 'monthly',
    unitLabel: 'pod',
    unitPriceCents: 850000,
    unitCostCents: 480000,
    defaultQty: 1,
    minQty: 1,
    maxQty: 4,
    editableQty: true,
    allowOptional: false
  });

  const skuAudit = createCatalogItem(state, {
    sku: 'SVC-AUDIT',
    name: 'Performance & Security Readiness Audit',
    description: 'Comprehensive codebase, database, and cloud architecture benchmark report.',
    category: 'Services',
    billingCycle: 'one_time',
    unitLabel: 'audit',
    unitPriceCents: 280000,
    unitCostCents: 110000,
    defaultQty: 1,
    minQty: 1,
    maxQty: 1,
    editableQty: false,
    allowOptional: true
  });

  // Seed Reusable Content Blocks
  createContentBlock(state, {
    title: 'Executive Summary — SaaS Transformation',
    category: 'executive_summary',
    body: 'Prepared for {{client.company}}: Our platform consolidates fragmented workflows into a single auditable workspace, cutting operational overhead by 40% within 60 days.',
    tags: ['saas', 'enterprise']
  });
  createContentBlock(state, {
    title: 'Implementation Timeline (4-Week Rollout)',
    category: 'timeline',
    body: 'Week 1: Environment provisioning & SSO setup.\nWeek 2: Data import & pilot group onboarding.\nWeek 3: Security validation & team workshops.\nWeek 4: Full production cutover & executive review.',
    tags: ['onboarding', 'rollout']
  });
  createContentBlock(state, {
    title: 'Security & SOC2 Type II Commitment',
    category: 'security',
    body: 'All customer data is encrypted in transit (TLS 1.3) and at rest (AES-256-GCM). Dedicated single-tenant deployment and DPA included at no extra cost.',
    tags: ['security', 'compliance']
  });

  // Seed Proposal Templates
  const tplSaas = createProposalTemplate(state, {
    name: 'Enterprise SaaS Multi-Tier Annual Deal',
    description: 'Two interactive tiers (Growth vs Enterprise) with optional SSO and White-Glove Onboarding add-ons.',
    currency: 'USD',
    contractTermMonths: 12,
    taxBps: 800,
    validDays: 30,
    sections: [
      {
        id: 'sec_exec',
        title: 'Executive Summary',
        category: 'executive_summary',
        body: 'Dear {{client.name}},\n\nThank you for evaluating {{workspace.name}} for {{client.company}}. Below is an interactive commercial proposal tailored to your rollout goals.'
      },
      {
        id: 'sec_timeline',
        title: '30-Day Implementation Plan',
        category: 'timeline',
        body: 'Week 1: Workspace architecture & SSO.\nWeek 2: Workflow migration.\nWeek 3: Team enablement.\nWeek 4: Go-live & KPI sign-off.'
      }
    ],
    pricingOptions: [
      {
        id: 'opt_growth',
        name: 'Growth Plan',
        badge: 'Fast Start',
        summary: 'Ideal for core department rollout with self-serve onboarding.',
        recommended: false,
        items: [
          { catalogId: skuCore.id, qty: 20, editableQty: true },
          { catalogId: skuSso.id, qty: 1, optional: true, selected: false }
        ]
      },
      {
        id: 'opt_enterprise',
        name: 'Enterprise Scale',
        badge: 'Recommended',
        summary: 'Volume-discounted seats, optional SSO pack, White-Glove Migration & 24/7 Priority SLA.',
        recommended: true,
        items: [
          { catalogId: skuCore.id, qty: 40, editableQty: true },
          { catalogId: skuSso.id, qty: 1, optional: true, selected: true },
          { catalogId: skuOnboard.id, qty: 1, optional: true, selected: true },
          { catalogId: skuSla.id, qty: 1, optional: true, selected: false }
        ]
      }
    ],
    termsText: 'Master Subscription Agreement applies. Annual billing Net 30. 99.95% uptime SLA guaranteed.'
  });

  createProposalTemplate(state, {
    name: 'Digital Agency Retainer & Audit',
    description: 'Monthly dedicated engineering pod with optional upfront security & performance audit.',
    currency: 'USD',
    contractTermMonths: 6,
    taxBps: 0,
    validDays: 21,
    sections: [
      {
        id: 'sec_scope',
        title: 'Delivery Scope & Cadence',
        category: 'scope',
        body: 'Weekly sprint demos, full source code ownership for {{client.company}}, and zero-downtime CI/CD delivery.'
      }
    ],
    pricingOptions: [
      {
        id: 'opt_pod',
        name: 'Dedicated Product Pod',
        badge: 'Most Popular',
        summary: '1 Senior Fullstack + Architecture pod billed monthly over 6 months.',
        recommended: true,
        items: [
          { catalogId: skuRetainer.id, qty: 1, editableQty: true },
          { catalogId: skuAudit.id, qty: 1, optional: true, selected: true }
        ]
      }
    ],
    termsText: '6-month initial commitment. Monthly invoicing Net 15.'
  });

  // 1. Seeded ACCEPTED Proposal (with real Ed25519 Certificate!)
  const pWon = createProposal(
    state,
    {
      templateId: tplSaas.id,
      title: 'Northstar Logistics — Annual Enterprise Rollout',
      clientCompany: 'Northstar Logistics Inc.',
      clientName: 'Marcus Chen',
      clientEmail: 'marcus.chen@northstar.example',
      ownerName: 'Elena Vance',
      ownerEmail: 'elena@acmecloud.io',
      internalNotes: 'Champion confirmed Q4 budget; keep margin above 70%.'
    },
    'elena@acmecloud.io'
  );
  sendProposal(state, pWon.id, { ttlDays: 30 }, 'elena@acmecloud.io');
  // Backdate sentAt by 18 hours for realistic time-to-close metric
  pWon.sentAt = new Date(Date.now() - 18 * 3600 * 1000).toISOString();
  recordTelemetryEvent(state, pWon, {
    eventType: 'open',
    sectionId: 'sec_exec',
    sectionTitle: 'Executive Summary',
    durationMs: 42000,
    viewerEmail: 'marcus.chen@northstar.example',
    ip: '198.51.100.12'
  });
  recordTelemetryEvent(state, pWon, {
    eventType: 'section_dwell',
    sectionId: 'pricing_table',
    sectionTitle: 'Commercial Pricing',
    durationMs: 95000,
    viewerEmail: 'cfo@northstar.example',
    ip: '198.51.100.19'
  });
  acceptProposal(
    state,
    pWon,
    {
      signerName: 'Marcus Chen',
      signerEmail: 'marcus.chen@northstar.example',
      signerTitle: 'VP of Engineering',
      poNumber: 'PO-2026-8841',
      agreedToTerms: true
    },
    { ip: '198.51.100.12', userAgent: 'Mozilla/5.0' }
  );

  // 2. Seeded VIEWED Hot Deal (PIN-protected: 2026, rich multi-stakeholder telemetry)
  const pHot = createProposal(
    state,
    {
      templateId: tplSaas.id,
      title: 'Vanguard FinTech — Global Platform Expansion',
      clientCompany: 'Vanguard FinTech Group',
      clientName: 'Sophia Patel',
      clientEmail: 'sophia.patel@vanguardfin.example',
      ownerName: 'Elena Vance',
      ownerEmail: 'elena@acmecloud.io',
      pin: '2026',
      internalNotes: 'CFO is reviewing pricing table; do not exceed 12% extra discount.'
    },
    'elena@acmecloud.io'
  );
  sendProposal(state, pHot.id, { ttlDays: 30 }, 'elena@acmecloud.io');
  pHot.status = 'viewed';
  pHot.viewedAt = new Date(Date.now() - 25 * 60 * 1000).toISOString();
  recordTelemetryEvent(state, pHot, {
    eventType: 'open',
    sectionId: 'sec_exec',
    sectionTitle: 'Executive Summary',
    durationMs: 54000,
    viewerEmail: 'sophia.patel@vanguardfin.example',
    ip: '203.0.113.44'
  });
  recordTelemetryEvent(state, pHot, {
    eventType: 'section_dwell',
    sectionId: 'pricing_table',
    sectionTitle: 'Commercial Pricing',
    durationMs: 128000,
    viewerEmail: 'procurement@vanguardfin.example',
    ip: '203.0.113.89'
  });
  recordTelemetryEvent(state, pHot, {
    eventType: 'option_switch',
    sectionId: 'pricing_table',
    sectionTitle: 'Commercial Pricing',
    durationMs: 15000,
    viewerEmail: 'sophia.patel@vanguardfin.example',
    ip: '203.0.113.44',
    meta: { selectedOptionId: 'opt_enterprise' }
  });
  recordTelemetryEvent(state, pHot, {
    eventType: 'addon_toggle',
    sectionId: 'pricing_table',
    sectionTitle: 'Commercial Pricing',
    durationMs: 12000,
    viewerEmail: 'sophia.patel@vanguardfin.example',
    ip: '203.0.113.44',
    meta: { addon: 'SEC-SSO', selected: true }
  });
  addProposalComment(pHot, {
    authorName: 'Sophia Patel',
    authorEmail: 'sophia.patel@vanguardfin.example',
    body: 'Can we start onboarding the first Monday after signature? Our InfoSec team approved the SSO add-on.',
    visibility: 'external',
    sectionId: 'sec_timeline'
  });
  addProposalComment(pHot, {
    authorName: 'Elena Vance',
    authorEmail: 'elena@acmecloud.io',
    body: 'Internal note: SE capacity confirmed for Monday; margin is healthy at 74%.',
    visibility: 'internal'
  });

  // 3. Seeded PENDING_APPROVAL Proposal (breaches margin floor & rep discount limit!)
  const pApproval = createProposal(
    state,
    {
      title: 'Helios Retail — Custom Agency Retainer (Heavy Discount)',
      clientCompany: 'Helios Retail Corp',
      clientName: 'David Park',
      clientEmail: 'david@heliosretail.example',
      ownerName: 'Liam Torres',
      ownerEmail: 'liam@acmecloud.io',
      contractTermMonths: 6,
      taxBps: 0,
      pricingOptions: [
        {
          id: 'opt_retainer',
          name: '6-Month Retainer (Aggressive Logo Discount)',
          recommended: true,
          discountBps: 2500, // 25% discount => breaches 15% rep limit AND drops margin below 35% floor!
          items: [
            { catalogId: skuRetainer.id, qty: 1 },
            { catalogId: skuAudit.id, qty: 1, optional: true, selected: true }
          ]
        }
      ],
      internalNotes: 'Strategic retail logo; requesting Deal Desk exception for 25% discount.'
    },
    'liam@acmecloud.io'
  );
  requestDealDeskApproval(state, pApproval.id, 'Strategic enterprise logo — requesting margin exception.', 'liam@acmecloud.io');

  // 4. Seeded DRAFT Proposal
  createProposal(
    state,
    {
      templateId: tplSaas.id,
      title: 'Kestrel BioLabs — Pilot Workspace Quote',
      clientCompany: 'Kestrel BioLabs',
      clientName: 'Dr. Hannah Brooks',
      clientEmail: 'h.brooks@kestrelbio.example',
      ownerName: 'Liam Torres',
      ownerEmail: 'liam@acmecloud.io'
    },
    'liam@acmecloud.io'
  );

  appendAudit(state, {
    workspaceId: state.workspace.id,
    actor: 'system',
    action: 'workspace.initialized',
    resourceType: 'workspace',
    resourceId: state.workspace.id,
    details: {
      catalogCount: state.catalog.length,
      templateCount: state.templates.length,
      proposalCount: state.proposals.length
    }
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  createInitialState
};
