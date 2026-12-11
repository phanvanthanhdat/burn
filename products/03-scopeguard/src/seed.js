// ScopeGuard — Realistic Commercial Agency Seed Data (Cryptographically Valid Out-of-the-Box)

import crypto from 'node:crypto';
import {
  calculateChangeOrderFinancials,
  triageScopeRequest
} from './scope-engine.js';
import {
  generatePortalToken,
  createApprovalCertificate,
  sha256Hex
} from './crypto-portal.js';
import { createAuditEntry, GENESIS_HASH } from './audit-ledger.js';

export function buildInitialState() {
  const portalSecret = crypto.randomBytes(32).toString('hex');
  const webhookSecret = `whsec_${crypto.randomBytes(16).toString('hex')}`;

  const settings = {
    agencyName: 'Northstar Digital Studio',
    agencyInitials: 'NS',
    agencyEmail: 'ops@northstardigital.io',
    agencyWebsite: 'https://northstardigital.io',
    brandColor: '#10b981',
    defaultCurrency: 'USD',
    defaultHourlyRate: 165,
    defaultExpiryDays: 14,
    defaultTerms:
      'Work on this Change Order begins upon digital approval below. Approved fee adjustments are billed 50% upon approval and 50% upon milestone completion. Project delivery dates shift automatically by the stated business-day schedule impact.',
    webhookUrl: '',
    webhookSecret,
    portalSecret
  };

  const projects = [
    {
      id: 'prj_meridian',
      code: 'SOW-2026-014',
      name: 'Meridian Cloud — Marketing & Docs Replatform',
      clientName: 'Meridian Cloud Inc.',
      clientContactName: 'Elena Rostova',
      clientContactEmail: 'elena.rostova@meridiancloud.io',
      currency: 'USD',
      contractValue: 48000,
      hourlyRate: 165,
      blendedCostRate: 72,
      estimatedHours: 290,
      startDate: '2026-10-15',
      baselineEndDate: '2026-12-18',
      scopeCreepThresholdPct: 10,
      autoRequireApprovalAbove: 500,
      includedDeliverables: [
        'Information architecture and Figma design system for 12 marketing pages',
        'Next.js marketing site build with headless CMS integration',
        'Interactive pricing calculator component',
        'Technical SEO migration and 301 redirect map'
      ],
      exclusions: [
        'Custom CRM or HubSpot bi-directional API sync',
        'Multi-language localization (i18n) beyond English',
        'Custom customer portal or authenticated user dashboards',
        'Ongoing content copywriting or video production'
      ],
      status: 'ACTIVE',
      createdAt: '2026-10-15T09:00:00.000Z',
      updatedAt: '2026-12-02T14:20:00.000Z'
    },
    {
      id: 'prj_vaultpay',
      code: 'SOW-2026-019',
      name: 'VaultPay — Fintech Onboarding Web App MVP',
      clientName: 'VaultPay Financial Ltd.',
      clientContactName: 'Marcus Vance',
      clientContactEmail: 'm.vance@vaultpay.co',
      currency: 'USD',
      contractValue: 76000,
      hourlyRate: 185,
      blendedCostRate: 84,
      estimatedHours: 410,
      startDate: '2026-11-01',
      baselineEndDate: '2027-01-22',
      scopeCreepThresholdPct: 8,
      autoRequireApprovalAbove: 750,
      includedDeliverables: [
        'KYB onboarding wizard UI (5 steps) with form validation',
        'Document upload and status tracking dashboard',
        'REST API integration with existing VaultPay backend',
        'Role-based access control for Admin and Reviewer roles'
      ],
      exclusions: [
        'Enterprise SSO / SAML 2.0 identity provider integration',
        'Native iOS or Android mobile applications',
        'SOC 2 audit remediation or penetration testing',
        'Real-time Slack or webhook alert automation'
      ],
      status: 'ACTIVE',
      createdAt: '2026-11-01T10:30:00.000Z',
      updatedAt: '2026-12-03T16:45:00.000Z'
    },
    {
      id: 'prj_nordica',
      code: 'SOW-2026-022',
      name: 'Nordica Home — Headless Commerce Storefront',
      clientName: 'Nordica Home AB',
      clientContactName: 'Astrid Lindqvist',
      clientContactEmail: 'astrid@nordicahome.se',
      currency: 'EUR',
      contractValue: 34000,
      hourlyRate: 145,
      blendedCostRate: 64,
      estimatedHours: 235,
      startDate: '2026-11-12',
      baselineEndDate: '2027-01-15',
      scopeCreepThresholdPct: 10,
      autoRequireApprovalAbove: 450,
      includedDeliverables: [
        'Storefront catalog, PDP, and cart experience',
        'Stripe Checkout integration in EUR',
        'Responsive tablet and mobile layout optimization'
      ],
      exclusions: [
        'ERP inventory sync or SAP warehouse connectors',
        'Custom loyalty points engine',
        'B2B wholesale tiered pricing portal'
      ],
      status: 'ACTIVE',
      createdAt: '2026-11-12T08:15:00.000Z',
      updatedAt: '2026-12-04T08:00:00.000Z'
    }
  ];

  // Change Order 1: Approved with valid cryptographic certificate
  const co1Financials = calculateChangeOrderFinancials({
    currency: 'USD',
    defaultHourlyRate: 165,
    rushLevel: 'standard',
    discountPct: 0,
    taxPct: 0,
    items: [
      {
        title: 'Bi-directional HubSpot Lead & Attribution Sync',
        description: 'Custom webhook + OAuth middleware syncing demo requests and UTM tags into HubSpot CRM.',
        billingType: 'hourly',
        quantity: 28,
        unitRate: 165
      },
      {
        title: 'QA & Staging Load Verification',
        description: 'End-to-end replay testing for 5,000 synthetic form submissions.',
        billingType: 'fixed',
        quantity: 1,
        unitRate: 1200,
        estimatedHours: 8
      }
    ]
  });

  const co1Token = generatePortalToken(
    { changeOrderId: 'co_1001', version: 1, expiresInDays: 30 },
    portalSecret
  );

  const co1Base = {
    id: 'co_1001',
    code: 'CO-2026-001',
    projectId: 'prj_meridian',
    version: 1,
    title: 'HubSpot Bi-Directional CRM Integration',
    summary: 'Adds automated CRM lead routing and campaign attribution sync explicitly excluded from SOW-2026-014.',
    rationale: 'Client sales team requested live lead enrichment prior to Q1 launch.',
    sourceChannel: 'Slack #meridian-replatform',
    scheduleImpactDays: 4,
    rushLevel: 'standard',
    financials: co1Financials,
    terms: settings.defaultTerms,
    status: 'APPROVED',
    createdAt: '2026-11-20T11:00:00.000Z',
    sentAt: '2026-11-20T11:15:00.000Z',
    viewedAt: '2026-11-20T13:02:00.000Z',
    respondedAt: '2026-11-20T13:18:00.000Z',
    updatedAt: '2026-11-20T13:18:00.000Z',
    portalToken: co1Token.token,
    activeTokenHash: sha256Hex(co1Token.token),
    portalExpiresAt: co1Token.expiresAt,
    revisionNotes: [],
    sourceRequestId: null
  };

  co1Base.approvalCertificate = createApprovalCertificate({
    changeOrder: co1Base,
    project: projects[0],
    signerName: 'Elena Rostova',
    signerEmail: 'elena.rostova@meridiancloud.io',
    signerTitle: 'VP of Marketing',
    poNumber: 'PO-MC-8841',
    decision: 'APPROVED',
    comment: 'Approved — please prioritize before the Dec 10 board demo.',
    ipAddress: '203.0.113.42',
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) ScopeGuard-Seed',
    signedAt: '2026-11-20T13:18:00.000Z'
  });

  // Change Order 2: SENT awaiting 1-click client sign-off (live demo magic link!)
  const co2Financials = calculateChangeOrderFinancials({
    currency: 'USD',
    defaultHourlyRate: 185,
    rushLevel: 'priority',
    discountPct: 0,
    taxPct: 0,
    items: [
      {
        title: 'Enterprise SAML 2.0 / Okta SSO Integration',
        description: 'SP-initiated SAML handshake, JIT user provisioning, and group-to-role mapping.',
        billingType: 'hourly',
        quantity: 34,
        unitRate: 185
      },
      {
        title: 'Enterprise Security & Session Timeout Hardening',
        description: 'Configurable idle timeout and forced re-authentication hooks.',
        billingType: 'hourly',
        quantity: 10,
        unitRate: 185
      }
    ]
  });

  const co2Token = generatePortalToken(
    { changeOrderId: 'co_1002', version: 1, expiresInDays: 21 },
    portalSecret
  );

  const co2 = {
    id: 'co_1002',
    code: 'CO-2026-002',
    projectId: 'prj_vaultpay',
    version: 1,
    title: 'Enterprise Okta SAML 2.0 SSO Module',
    summary: 'Adds SAML 2.0 Single Sign-On required by VaultPay enterprise bank pilot customer.',
    rationale: 'Requested during Sprint 3 review; explicitly excluded in SOW-2026-019.',
    sourceChannel: 'Client Zoom Review',
    scheduleImpactDays: 5,
    rushLevel: 'priority',
    financials: co2Financials,
    terms: settings.defaultTerms,
    status: 'SENT',
    createdAt: '2026-12-03T15:00:00.000Z',
    sentAt: '2026-12-03T15:20:00.000Z',
    viewedAt: '2026-12-03T18:10:00.000Z',
    respondedAt: null,
    updatedAt: '2026-12-03T18:10:00.000Z',
    portalToken: co2Token.token,
    activeTokenHash: sha256Hex(co2Token.token),
    portalExpiresAt: co2Token.expiresAt,
    approvalCertificate: null,
    revisionNotes: [],
    sourceRequestId: null
  };

  // Change Order 3: Approved on Nordica Home
  const co3Financials = calculateChangeOrderFinancials({
    currency: 'EUR',
    defaultHourlyRate: 145,
    rushLevel: 'standard',
    discountPct: 5,
    taxPct: 0,
    items: [
      {
        title: 'B2B Wholesale Tiered Pricing Calculator',
        description: 'Volume break discounts and VAT-exempt invoice checkout toggle for trade buyers.',
        billingType: 'hourly',
        quantity: 22,
        unitRate: 145
      }
    ]
  });

  const co3Token = generatePortalToken(
    { changeOrderId: 'co_1003', version: 1, expiresInDays: 30 },
    portalSecret
  );

  const co3 = {
    id: 'co_1003',
    code: 'CO-2026-003',
    projectId: 'prj_nordica',
    version: 1,
    title: 'B2B Trade Buyer Pricing Tier Add-on',
    summary: 'Supports interior designer trade accounts with automated volume discount tiers.',
    rationale: 'Client opened wholesale sales channel ahead of Stockholm Design Week.',
    sourceChannel: 'Email',
    scheduleImpactDays: 3,
    rushLevel: 'standard',
    financials: co3Financials,
    terms: settings.defaultTerms,
    status: 'APPROVED',
    createdAt: '2026-11-28T09:00:00.000Z',
    sentAt: '2026-11-28T09:30:00.000Z',
    viewedAt: '2026-11-28T10:12:00.000Z',
    respondedAt: '2026-11-28T10:24:00.000Z',
    updatedAt: '2026-11-28T10:24:00.000Z',
    portalToken: co3Token.token,
    activeTokenHash: sha256Hex(co3Token.token),
    portalExpiresAt: co3Token.expiresAt,
    revisionNotes: [],
    sourceRequestId: null
  };

  co3.approvalCertificate = createApprovalCertificate({
    changeOrder: co3,
    project: projects[2],
    signerName: 'Astrid Lindqvist',
    signerEmail: 'astrid@nordicahome.se',
    signerTitle: 'Head of E-Commerce',
    poNumber: 'NH-2026-309',
    decision: 'APPROVED',
    comment: 'Looks clear and fair. Approved.',
    ipAddress: '198.51.100.19',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ScopeGuard-Seed',
    signedAt: '2026-11-28T10:24:00.000Z'
  });

  // Unconverted Scope Requests waiting in Triage Queue
  const req1Raw = {
    id: 'req_5001',
    projectId: 'prj_meridian',
    title: 'Add German & Japanese multi-language localization',
    description: 'Client asked in Slack if we can launch DE and JP localized versions of all 12 marketing pages with locale switcher.',
    requestedBy: 'Elena Rostova',
    sourceChannel: 'Slack #meridian-replatform',
    estimatedHours: 26,
    status: 'TRIAGED',
    convertedChangeOrderId: null,
    createdAt: '2026-12-04T07:45:00.000Z'
  };
  req1Raw.triage = triageScopeRequest(projects[0], req1Raw);

  const req2Raw = {
    id: 'req_5002',
    projectId: 'prj_vaultpay',
    title: 'Real-time Slack alert webhook when KYB review is rejected',
    description: 'Operations lead wants automatic Slack notifications and webhook retries whenever compliance rejects a merchant.',
    requestedBy: 'Marcus Vance',
    sourceChannel: 'Email',
    estimatedHours: 14,
    status: 'TRIAGED',
    convertedChangeOrderId: null,
    createdAt: '2026-12-04T08:30:00.000Z'
  };
  req2Raw.triage = triageScopeRequest(projects[1], req2Raw);

  const scopeRequests = [req1Raw, req2Raw];
  const changeOrders = [co1Base, co2, co3];

  // Build verifiable hash-chained audit trail for seed events
  const auditTrail = [];
  const append = (evt) => {
    const prevHash = auditTrail.length ? auditTrail[auditTrail.length - 1].entryHash : GENESIS_HASH;
    auditTrail.push(createAuditEntry(prevHash, evt));
  };

  append({
    eventType: 'PROJECT_CREATED',
    actorType: 'AGENCY',
    actorName: 'Northstar Ops',
    entityType: 'PROJECT',
    entityId: 'prj_meridian',
    projectId: 'prj_meridian',
    summary: 'Registered SOW baseline SOW-2026-014 ($48,000.00 / 290h).',
    timestamp: '2026-10-15T09:00:00.000Z'
  });
  append({
    eventType: 'CO_CREATED',
    actorType: 'AGENCY',
    actorName: 'Northstar PM',
    entityType: 'CHANGE_ORDER',
    entityId: 'co_1001',
    projectId: 'prj_meridian',
    summary: 'Created Change Order CO-2026-001 ($5,820.00, +4 business days).',
    timestamp: '2026-11-20T11:00:00.000Z'
  });
  append({
    eventType: 'CO_APPROVED',
    actorType: 'CLIENT',
    actorName: 'Elena Rostova',
    entityType: 'CHANGE_ORDER',
    entityId: 'co_1001',
    projectId: 'prj_meridian',
    summary: `Client approved CO-2026-001 v1 (Cert ${co1Base.approvalCertificate.certificateId}).`,
    metadata: { certificateHash: co1Base.approvalCertificate.certificateHash },
    timestamp: '2026-11-20T13:18:00.000Z'
  });
  append({
    eventType: 'CO_APPROVED',
    actorType: 'CLIENT',
    actorName: 'Astrid Lindqvist',
    entityType: 'CHANGE_ORDER',
    entityId: 'co_1003',
    projectId: 'prj_nordica',
    summary: `Client approved CO-2026-003 v1 (Cert ${co3.approvalCertificate.certificateId}).`,
    metadata: { certificateHash: co3.approvalCertificate.certificateHash },
    timestamp: '2026-11-28T10:24:00.000Z'
  });
  append({
    eventType: 'CO_SENT',
    actorType: 'AGENCY',
    actorName: 'Northstar PM',
    entityType: 'CHANGE_ORDER',
    entityId: 'co_1002',
    projectId: 'prj_vaultpay',
    summary: 'Issued 1-click magic approval link for CO-2026-002 v1 ($10,175.00, +5 business days).',
    timestamp: '2026-12-03T15:20:00.000Z'
  });
  append({
    eventType: 'REQUEST_LOGGED',
    actorType: 'AGENCY',
    actorName: 'Northstar PM',
    entityType: 'SCOPE_REQUEST',
    entityId: 'req_5001',
    projectId: 'prj_meridian',
    summary: `Triaged client request "${req1Raw.title}" as ${req1Raw.triage.classification}.`,
    timestamp: '2026-12-04T07:45:00.000Z'
  });

  return {
    schemaVersion: 1,
    counters: {
      projectSeq: 22,
      changeOrderSeq: 3,
      requestSeq: 5002
    },
    settings,
    projects,
    scopeRequests,
    changeOrders,
    auditTrail,
    webhookDeliveries: []
  };
}
