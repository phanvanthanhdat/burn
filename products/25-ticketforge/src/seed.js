'use strict';

const crypto = require('node:crypto');
const { sha256Hex, hashPin, appendAudit } = require('./security');
const { initializeTicketSla, recordFirstResponseSla, handleSlaStatusTransition } = require('./sla-engine');

function createInitialState(options = {}) {
  const portalSecret = options.portalSecret || crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  const isoAgo = (minutes) => new Date(now - minutes * 60000).toISOString();

  const workspace = {
    id: 'ws_acme',
    slug: 'acme-support',
    name: 'Acme Cloud Support Desk',
    ticketPrefix: 'TF',
    ticketSeq: 1004,
    publicKey: 'tf_pub_acme_widget_demo_key_01',
    roundRobinCursor: 1,
    portalPinEnabled: false,
    portalPinHash: null,
    branding: {
      accentColor: '#6366f1',
      supportEmail: 'support@acmecloud.io',
      portalTitle: 'Acme Cloud Help Center'
    },
    createdAt: isoAgo(1440 * 14)
  };

  // Pre-provisioned demo keys for seamless studio + test bootstrap
  const demoAdminRaw = options.adminKey || 'tf_adm_demo_admin_key_ticketforge_2026';
  const demoAgentRaw = options.agentKey || 'tf_agt_demo_agent_key_ticketforge_2026';
  const demoPublicRaw = options.publicKey || workspace.publicKey;
  const demoObserverRaw = options.observerKey || 'tf_obs_demo_observer_key_ticketforge_2026';

  const apiKeys = [
    {
      id: 'key_adm_1',
      workspaceId: workspace.id,
      name: 'Studio Admin Master Key',
      role: 'admin',
      prefix: demoAdminRaw.slice(0, 14),
      hash: sha256Hex(demoAdminRaw),
      active: true,
      createdAt: isoAgo(1440 * 14)
    },
    {
      id: 'key_agt_1',
      workspaceId: workspace.id,
      name: 'Support Agent Key (Maya)',
      role: 'agent',
      agentId: 'agt_maya',
      prefix: demoAgentRaw.slice(0, 14),
      hash: sha256Hex(demoAgentRaw),
      active: true,
      createdAt: isoAgo(1440 * 10)
    },
    {
      id: 'key_pub_1',
      workspaceId: workspace.id,
      name: 'Public Widget & Help Center Key',
      role: 'public',
      prefix: demoPublicRaw.slice(0, 14),
      hash: sha256Hex(demoPublicRaw),
      active: true,
      createdAt: isoAgo(1440 * 10)
    },
    {
      id: 'key_obs_1',
      workspaceId: workspace.id,
      name: 'Executive SLA Observer Key',
      role: 'observer',
      prefix: demoObserverRaw.slice(0, 14),
      hash: sha256Hex(demoObserverRaw),
      active: true,
      createdAt: isoAgo(1440 * 7)
    }
  ];

  const agents = [
    {
      id: 'agt_maya',
      workspaceId: workspace.id,
      name: 'Maya Chen',
      email: 'maya@acmecloud.io',
      role: 'lead',
      queues: ['general', 'billing', 'enterprise', 'technical'],
      weight: 2,
      active: true,
      createdAt: isoAgo(1440 * 14)
    },
    {
      id: 'agt_liam',
      workspaceId: workspace.id,
      name: 'Liam Patel',
      email: 'liam@acmecloud.io',
      role: 'agent',
      queues: ['general', 'technical', 'enterprise'],
      weight: 1,
      active: true,
      createdAt: isoAgo(1440 * 14)
    },
    {
      id: 'agt_sofia',
      workspaceId: workspace.id,
      name: 'Sofia Alvarez',
      email: 'sofia@acmecloud.io',
      role: 'agent',
      queues: ['general', 'billing'],
      weight: 1,
      active: true,
      createdAt: isoAgo(1440 * 14)
    }
  ];

  const slaPolicies = [
    {
      id: 'sla_ent_24x7',
      workspaceId: workspace.id,
      name: 'Enterprise 24/7 Mission-Critical SLA',
      tiers: ['enterprise', 'vip'],
      isDefault: false,
      active: true,
      warningPercent: 80,
      businessHours: {
        mode: '24x7',
        timeZone: 'UTC',
        holidays: []
      },
      targets: {
        urgent: { frtMinutes: 15, resolutionMinutes: 120 },
        high: { frtMinutes: 30, resolutionMinutes: 240 },
        normal: { frtMinutes: 60, resolutionMinutes: 480 },
        low: { frtMinutes: 240, resolutionMinutes: 1440 }
      },
      createdAt: isoAgo(1440 * 14)
    },
    {
      id: 'sla_std_biz',
      workspaceId: workspace.id,
      name: 'Standard Business Hours SLA (Mon-Fri 09:00-17:00 ET)',
      tiers: ['standard', 'starter'],
      isDefault: true,
      active: true,
      warningPercent: 80,
      businessHours: {
        mode: 'business_hours',
        timeZone: 'America/New_York',
        holidays: ['2026-12-25', '2027-01-01'],
        days: {
          1: [{ start: '09:00', end: '17:00' }],
          2: [{ start: '09:00', end: '17:00' }],
          3: [{ start: '09:00', end: '17:00' }],
          4: [{ start: '09:00', end: '17:00' }],
          5: [{ start: '09:00', end: '17:00' }]
        }
      },
      targets: {
        urgent: { frtMinutes: 30, resolutionMinutes: 240 },
        high: { frtMinutes: 60, resolutionMinutes: 480 },
        normal: { frtMinutes: 240, resolutionMinutes: 960 },
        low: { frtMinutes: 480, resolutionMinutes: 1920 }
      },
      createdAt: isoAgo(1440 * 14)
    }
  ];

  const triageRules = [
    {
      id: 'rule_ent_outage',
      workspaceId: workspace.id,
      name: 'Enterprise Outage -> Urgent + Enterprise Queue + Least Busy',
      order: 10,
      active: true,
      matchMode: 'all',
      stopOnMatch: true,
      conditions: [
        { field: 'customerTier', operator: 'eq', value: 'enterprise' },
        { field: 'subject', operator: 'regex', value: '(outage|down|503|production)' }
      ],
      actions: {
        setPriority: 'urgent',
        setQueue: 'enterprise',
        setSlaPolicyId: 'sla_ent_24x7',
        assignStrategy: 'least_busy',
        addTags: ['enterprise-p0', 'auto-triaged'],
        escalate: true
      },
      hitCount: 4,
      createdAt: isoAgo(1440 * 10)
    },
    {
      id: 'rule_billing_invoice',
      workspaceId: workspace.id,
      name: 'Billing & Invoice Inquiries -> Billing Queue (Sofia)',
      order: 20,
      active: true,
      matchMode: 'any',
      stopOnMatch: false,
      conditions: [
        { field: 'subject', operator: 'contains', value: 'invoice' },
        { field: 'subject', operator: 'contains', value: 'refund' },
        { field: 'body', operator: 'contains', value: 'billing' }
      ],
      actions: {
        setQueue: 'billing',
        assignAgentId: 'agt_sofia',
        addTags: ['billing']
      },
      hitCount: 9,
      createdAt: isoAgo(1440 * 10)
    },
    {
      id: 'rule_default_rr',
      workspaceId: workspace.id,
      name: 'Default Round-Robin Assignment',
      order: 99,
      active: true,
      matchMode: 'all',
      stopOnMatch: false,
      conditions: [
        { field: 'queue', operator: 'eq', value: 'general' }
      ],
      actions: {
        assignStrategy: 'round_robin',
        addTags: ['triaged']
      },
      hitCount: 15,
      createdAt: isoAgo(1440 * 10)
    }
  ];

  const macros = [
    {
      id: 'mac_ack_investigate',
      workspaceId: workspace.id,
      name: 'Acknowledge & Request HAR/Logs',
      shortcut: '/ack-logs',
      category: 'Technical',
      actions: {
        visibility: 'public',
        replyBody:
          'Hi {{customer.name|there}},\n\nThanks for reaching out about {{ticket.number}} ("{{ticket.subject}}"). I am {{agent.name}} on the {{workspace.name}} team and I am investigating this now.\n\nCould you attach your request ID or browser HAR log so we can isolate the root cause faster?\n\nBest,\n{{agent.name}}',
        setStatus: 'pending',
        addTags: ['awaiting-logs']
      },
      usageCount: 14,
      createdAt: isoAgo(1440 * 10)
    },
    {
      id: 'mac_billing_receipt',
      workspaceId: workspace.id,
      name: 'Billing Invoice Re-Send & Solve',
      shortcut: '/invoice-sent',
      category: 'Billing',
      actions: {
        visibility: 'public',
        replyBody:
          'Hi {{customer.name|there}},\n\nWe have re-issued the PDF invoice for {{customer.company|your account}} under ticket {{ticket.number}}. Please let us know if you need VAT/Tax ID updates!\n\nRegards,\n{{agent.name}}',
        setStatus: 'solved',
        addTags: ['invoice-sent']
      },
      usageCount: 8,
      createdAt: isoAgo(1440 * 10)
    },
    {
      id: 'mac_escalate_whisper',
      workspaceId: workspace.id,
      name: 'Internal Escalation Whisper to Eng',
      shortcut: '/esc-eng',
      category: 'Escalation',
      actions: {
        visibility: 'internal',
        replyBody:
          'INTERNAL WHISPER: Escalating {{ticket.number}} ({{customer.company|Unknown Account}}, tier={{customer.tier}}) to L2 Engineering. Current FRT due: {{sla.frtDueAt}}.',
        setPriority: 'urgent',
        addTags: ['escalated-l2']
      },
      usageCount: 5,
      createdAt: isoAgo(1440 * 10)
    },
    {
      id: 'mac_solve_csat',
      workspaceId: workspace.id,
      name: 'Mark Solved & Invite CSAT Feedback',
      shortcut: '/solve',
      category: 'Closing',
      actions: {
        visibility: 'public',
        replyBody:
          'Hi {{customer.name|there}},\n\nGlad we could resolve {{ticket.number}} for you! I am marking this ticket as solved. If anything else comes up, just reply to reopen.\n\n— {{agent.name}}',
        setStatus: 'solved',
        addTags: ['resolved']
      },
      usageCount: 21,
      createdAt: isoAgo(1440 * 10)
    }
  ];

  const kbArticles = [
    {
      id: 'kb_sso_setup',
      workspaceId: workspace.id,
      slug: 'configure-saml-oidc-sso',
      title: 'How to Configure SAML 2.0 & OIDC SSO for Enterprise Workspaces',
      category: 'Authentication',
      tags: ['sso', 'saml', 'oidc', 'okta', 'login'],
      body: 'To configure SAML 2.0 or OIDC SSO, open Admin Settings -> Identity Providers, upload your IdP Metadata XML, verify your domain DNS TXT record, and enable Enforce SSO. Role mappings sync automatically on login.',
      published: true,
      helpfulCount: 42,
      deflectedCount: 19,
      createdAt: isoAgo(1440 * 12)
    },
    {
      id: 'kb_webhook_hmac',
      workspaceId: workspace.id,
      slug: 'verify-webhook-hmac-signatures',
      title: 'Verifying Webhook HMAC-SHA256 Signatures & Secret Rotation',
      category: 'Developers',
      tags: ['webhook', 'hmac', 'signature', '401', 'rotation'],
      body: 'Every outbound webhook includes X-TicketForge-Signature: t=<unix>,v1=<hex>. Compute HMAC-SHA256 over `${t}.${rawBody}` using your active or previous signing secret and compare with timingSafeEqual.',
      published: true,
      helpfulCount: 31,
      deflectedCount: 14,
      createdAt: isoAgo(1440 * 11)
    },
    {
      id: 'kb_invoice_vat',
      workspaceId: workspace.id,
      slug: 'download-vat-invoices-and-receipts',
      title: 'How to Download VAT Invoices, Update Billing Email & Request Refunds',
      category: 'Billing',
      tags: ['invoice', 'billing', 'vat', 'receipt', 'refund'],
      body: 'Open Billing -> Invoices to download signed PDF receipts with your EU VAT or Tax ID. Changes to billing recipients take effect immediately for all upcoming renewals.',
      published: true,
      helpfulCount: 27,
      deflectedCount: 12,
      createdAt: isoAgo(1440 * 9)
    },
    {
      id: 'kb_rate_limits',
      workspaceId: workspace.id,
      slug: 'api-rate-limits-and-429-backoff',
      title: 'Understanding API Rate Limits (HTTP 429) and Retry-After Headers',
      category: 'Developers',
      tags: ['rate-limit', '429', 'api', 'quota', 'backoff'],
      body: 'Standard plans allow 600 requests/min and Enterprise plans allow 5,000 requests/min. Inspect RateLimit-Remaining and Retry-After headers and implement exponential backoff with jitter.',
      published: true,
      helpfulCount: 18,
      deflectedCount: 7,
      createdAt: isoAgo(1440 * 8)
    }
  ];

  const state = {
    meta: {
      version: '1.0.0',
      portalSecret,
      demoCredentials: {
        workspaceId: workspace.id,
        workspaceSlug: workspace.slug,
        adminKey: demoAdminRaw,
        agentKey: demoAgentRaw,
        publicKey: demoPublicRaw,
        observerKey: demoObserverRaw
      }
    },
    workspaces: [workspace],
    apiKeys,
    agents,
    slaPolicies,
    triageRules,
    macros,
    kbArticles,
    tickets: [],
    webhooks: [],
    webhookDeliveries: [],
    portalSessions: [],
    revokedJtis: [],
    presence: {},
    auditLog: []
  };

  // Seed 4 realistic tickets
  const t1 = {
    id: 'tkt_seed_1',
    workspaceId: workspace.id,
    number: 'TF-1001',
    subject: 'Production EU webhook signer returning 503 after deploy',
    status: 'open',
    priority: 'urgent',
    channel: 'email',
    queue: 'enterprise',
    assigneeId: 'agt_maya',
    slaPolicyId: 'sla_ent_24x7',
    customerTier: 'enterprise',
    customer: { name: 'Elena Rostova', email: 'elena@nordicpay.eu', company: 'NordicPay AB' },
    cc: ['ops@nordicpay.eu'],
    tags: ['enterprise-p0', 'webhooks'],
    customFields: { arrUsd: 48000, region: 'eu-central-1' },
    internalNotesSummary: 'VIP $48k ARR account - renewal in 30 days',
    idempotencyKey: null,
    externalThreadId: '<msg-nordic-001@nordicpay.eu>',
    triageMatchedRules: [{ id: 'rule_ent_outage', name: 'Enterprise Outage -> Urgent + Enterprise Queue + Least Busy' }],
    version: 2,
    mergedIntoTicketId: null,
    csat: null,
    createdAt: isoAgo(22),
    updatedAt: isoAgo(12),
    messages: [
      {
        id: 'msg_seed_1a',
        visibility: 'public',
        authorType: 'customer',
        authorId: null,
        authorName: 'Elena Rostova',
        authorEmail: 'elena@nordicpay.eu',
        body: 'Our production checkout webhook listener started seeing HTTP 503 spikes from eu-central-1 20 minutes ago. Please advise urgently.',
        emailMessageId: '<msg-nordic-001@nordicpay.eu>',
        createdAt: isoAgo(22)
      },
      {
        id: 'msg_seed_1b',
        visibility: 'internal',
        authorType: 'agent',
        authorId: 'agt_maya',
        authorName: 'Maya Chen',
        authorEmail: 'maya@acmecloud.io',
        body: 'INTERNAL WHISPER: Checking eu-central-1 ingress pool — DO NOT share internal cost rate or cluster node IP with customer.',
        emailMessageId: null,
        createdAt: isoAgo(12)
      }
    ]
  };
  initializeTicketSla(state, t1);
  // Note: internal whisper note did NOT clear FRT! So FRT is still open (and now breached after 22m > 15m)
  state.tickets.push(t1);

  const t2 = {
    id: 'tkt_seed_2',
    workspaceId: workspace.id,
    number: 'TF-1002',
    subject: 'Need updated VAT ID on Q4 Enterprise Invoice',
    status: 'pending',
    priority: 'normal',
    channel: 'portal',
    queue: 'billing',
    assigneeId: 'agt_sofia',
    slaPolicyId: 'sla_std_biz',
    customerTier: 'standard',
    customer: { name: 'Marcus Weber', email: 'marcus@kestrel.de', company: 'Kestrel GmbH' },
    cc: [],
    tags: ['billing', 'vat'],
    customFields: {},
    internalNotesSummary: '',
    idempotencyKey: null,
    externalThreadId: null,
    triageMatchedRules: [{ id: 'rule_billing_invoice', name: 'Billing & Invoice Inquiries -> Billing Queue (Sofia)' }],
    version: 2,
    mergedIntoTicketId: null,
    csat: null,
    createdAt: isoAgo(180),
    updatedAt: isoAgo(140),
    messages: [
      {
        id: 'msg_seed_2a',
        visibility: 'public',
        authorType: 'customer',
        authorId: null,
        authorName: 'Marcus Weber',
        authorEmail: 'marcus@kestrel.de',
        body: 'Could you reissue invoice #INV-9921 with our German VAT ID DE298341209?',
        emailMessageId: null,
        createdAt: isoAgo(180)
      },
      {
        id: 'msg_seed_2b',
        visibility: 'public',
        authorType: 'agent',
        authorId: 'agt_sofia',
        authorName: 'Sofia Alvarez',
        authorEmail: 'sofia@acmecloud.io',
        body: 'Hi Marcus, happy to update that! Can you confirm the registered Berlin street address to print on the revised PDF?',
        emailMessageId: null,
        createdAt: isoAgo(140)
      }
    ]
  };
  initializeTicketSla(state, t2);
  recordFirstResponseSla(state, t2, isoAgo(140));
  handleSlaStatusTransition(state, t2, 'open', 'pending', isoAgo(140));
  state.tickets.push(t2);

  const t3 = {
    id: 'tkt_seed_3',
    workspaceId: workspace.id,
    number: 'TF-1003',
    subject: 'Okta SAML assertion attribute mapping for admin role',
    status: 'solved',
    priority: 'high',
    channel: 'widget',
    queue: 'technical',
    assigneeId: 'agt_liam',
    slaPolicyId: 'sla_ent_24x7',
    customerTier: 'enterprise',
    customer: { name: 'Priya Nair', email: 'priya@vervehealth.com', company: 'Verve Health' },
    cc: [],
    tags: ['sso', 'resolved'],
    customFields: {},
    internalNotesSummary: '',
    idempotencyKey: null,
    externalThreadId: null,
    triageMatchedRules: [],
    version: 3,
    mergedIntoTicketId: null,
    csat: {
      rating: 5,
      comment: 'Liam solved our Okta group mapping in under 15 minutes!',
      submittedAt: isoAgo(30),
      submittedBy: 'priya@vervehealth.com'
    },
    createdAt: isoAgo(260),
    updatedAt: isoAgo(30),
    messages: [
      {
        id: 'msg_seed_3a',
        visibility: 'public',
        authorType: 'customer',
        authorId: null,
        authorName: 'Priya Nair',
        authorEmail: 'priya@vervehealth.com',
        body: 'Our Okta SAML login works, but users in the CloudAdmins group are landing as Viewer.',
        emailMessageId: null,
        createdAt: isoAgo(260)
      },
      {
        id: 'msg_seed_3b',
        visibility: 'public',
        authorType: 'agent',
        authorId: 'agt_liam',
        authorName: 'Liam Patel',
        authorEmail: 'liam@acmecloud.io',
        body: 'Hi Priya, map the Okta group attribute name to `groups` (case-sensitive) and add rule `CloudAdmins -> admin`. Tested and confirmed live!',
        emailMessageId: null,
        createdAt: isoAgo(248)
      }
    ]
  };
  initializeTicketSla(state, t3);
  recordFirstResponseSla(state, t3, isoAgo(248));
  handleSlaStatusTransition(state, t3, 'open', 'solved', isoAgo(200));
  state.tickets.push(t3);

  const t4 = {
    id: 'tkt_seed_4',
    workspaceId: workspace.id,
    number: 'TF-1004',
    subject: 'Question on API rate-limit burst allowance for Starter plan',
    status: 'open',
    priority: 'low',
    channel: 'api',
    queue: 'general',
    assigneeId: 'agt_liam',
    slaPolicyId: 'sla_std_biz',
    customerTier: 'standard',
    customer: { name: 'Devon Brooks', email: 'devon@indieforge.dev', company: 'IndieForge' },
    cc: [],
    tags: ['triaged', 'api'],
    customFields: {},
    internalNotesSummary: '',
    idempotencyKey: null,
    externalThreadId: null,
    triageMatchedRules: [{ id: 'rule_default_rr', name: 'Default Round-Robin Assignment' }],
    version: 1,
    mergedIntoTicketId: null,
    csat: null,
    createdAt: isoAgo(45),
    updatedAt: isoAgo(45),
    messages: [
      {
        id: 'msg_seed_4a',
        visibility: 'public',
        authorType: 'customer',
        authorId: null,
        authorName: 'Devon Brooks',
        authorEmail: 'devon@indieforge.dev',
        body: 'Does the Starter plan allow brief bursts above 600 req/min during nightly sync jobs?',
        emailMessageId: null,
        createdAt: isoAgo(45)
      }
    ]
  };
  initializeTicketSla(state, t4);
  state.tickets.push(t4);

  appendAudit(state, {
    workspaceId: workspace.id,
    actor: 'system',
    action: 'workspace.initialized',
    resourceType: 'workspace',
    resourceId: workspace.id,
    details: { slug: workspace.slug, seededTickets: state.tickets.length }
  });

  // Optional demo PIN helper exposed via API
  state._hashPin = undefined;
  void hashPin;

  return state;
}

module.exports = { createInitialState };
