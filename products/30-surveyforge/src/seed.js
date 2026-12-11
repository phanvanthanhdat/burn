'use strict';

const crypto = require('node:crypto');
const {
  sha256Hex,
  generateEd25519Keypair,
  signToken,
  hashPin,
  appendAudit
} = require('./security');
const { createSurvey, validateAndSubmitResponse } = require('./survey-engine');
const { maybeCreateFollowUpCase } = require('./workflow-engine');
const { recordFatigueEvent } = require('./targeting-engine');
const { issueAttestationCertificate } = require('./analytics-engine');

const DEMO_KEYS = {
  admin: 'sfg_adm_demo_master_key_2026_surveyforge',
  cs_pm: 'sfg_cs_demo_csm_key_2026_surveyforge',
  public_widget: 'sfg_pub_demo_widget_key_2026_surveyforge',
  observer: 'sfg_obs_demo_readonly_key_2026_surveyforge'
};

function createInitialState(options = {}) {
  const now = Date.now();
  const tokenSecret = options.tokenSecret || crypto.randomBytes(32).toString('hex');
  const primaryKeypair = generateEd25519Keypair('sfg_ed_primary_2026');

  const state = {
    workspace: {
      id: 'ws_surveyforge_prod',
      name: 'SurveyForge B2B Cloud',
      globalCooldownDays: 30,
      dismissCooldownDays: 14,
      defaultCsmOwner: 'maya.chen@surveyforge.local',
      slaHoursByPriority: { critical: 4, high: 12, normal: 48 },
      allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks),
      privacySalt: crypto.randomBytes(16).toString('hex'),
      tokenSecret,
      createdAt: new Date(now - 30 * 86400000).toISOString()
    },
    apiKeys: [
      {
        id: 'key_demo_admin',
        name: 'Master Admin Key (Demo)',
        role: 'admin',
        prefix: DEMO_KEYS.admin.slice(0, 15),
        hash: sha256Hex(DEMO_KEYS.admin),
        active: true,
        createdAt: new Date(now - 30 * 86400000).toISOString()
      },
      {
        id: 'key_demo_csm',
        name: 'CS & Product Manager Key (Demo)',
        role: 'cs_pm',
        prefix: DEMO_KEYS.cs_pm.slice(0, 15),
        hash: sha256Hex(DEMO_KEYS.cs_pm),
        active: true,
        createdAt: new Date(now - 30 * 86400000).toISOString()
      },
      {
        id: 'key_demo_pub',
        name: 'In-App Widget Public Key (Demo)',
        role: 'public_widget',
        prefix: DEMO_KEYS.public_widget.slice(0, 15),
        hash: sha256Hex(DEMO_KEYS.public_widget),
        active: true,
        createdAt: new Date(now - 30 * 86400000).toISOString()
      },
      {
        id: 'key_demo_obs',
        name: 'Executive Observer Key (Demo)',
        role: 'observer',
        prefix: DEMO_KEYS.observer.slice(0, 15),
        hash: sha256Hex(DEMO_KEYS.observer),
        active: true,
        createdAt: new Date(now - 30 * 86400000).toISOString()
      }
    ],
    signingKeys: [primaryKeypair],
    surveys: [],
    responses: [],
    followUps: [],
    fatigueLog: [],
    optOuts: [],
    customThemes: [
      {
        id: 'ai_copilot',
        label: 'AI & Automation',
        keywords: ['copilot', 'ai', 'automation', 'automate', 'workflow', 'summary']
      }
    ],
    portals: [],
    revokedJtis: [],
    usedInviteJtis: [],
    attestations: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: []
  };

  // Seed 4 production-grade B2B surveys
  const npsSurvey = createSurvey(state, {
    id: 'srv_nps_q4',
    slug: 'nps-q4-enterprise',
    title: 'Quarterly Relationship NPS',
    description: 'In-app quarterly Net Promoter Score for active B2B accounts (> 14 days old).',
    type: 'nps',
    status: 'active',
    targeting: {
      logic: 'AND',
      rules: [
        { field: 'daysSinceSignup', op: 'gte', value: 14 },
        { field: 'plan', op: 'in', value: ['growth', 'scale', 'enterprise'] }
      ],
      sampleRateBps: 10000,
      priority: 90,
      cooldownDays: 90,
      dismissCooldownDays: 14,
      allowMultiple: true
    },
    branding: {
      accentColor: '#6366f1',
      position: 'bottom-right',
      thankYouMessage: 'Thank you for rating us! Our product leadership reviews every single response.'
    }
  });

  const csatSurvey = createSurvey(state, {
    id: 'srv_csat_support',
    slug: 'csat-support-ticket',
    title: 'Post-Support Ticket CSAT',
    description: 'Triggered immediately after a customer support ticket is resolved.',
    type: 'csat',
    status: 'active',
    targeting: {
      logic: 'AND',
      rules: [
        { field: 'pageUrl', op: 'contains', value: '/support' }
      ],
      sampleRateBps: 10000,
      priority: 80,
      cooldownDays: 7,
      dismissCooldownDays: 3,
      allowMultiple: true,
      bypassGlobalCooldown: true
    },
    branding: { accentColor: '#10b981', position: 'bottom-right' }
  });

  const cesSurvey = createSurvey(state, {
    id: 'srv_ces_onboarding',
    slug: 'ces-onboarding-flow',
    title: 'Onboarding Effort Score (CES)',
    description: 'Measures friction immediately after workspace SSO & webhook onboarding.',
    type: 'ces',
    status: 'active',
    targeting: {
      logic: 'AND',
      rules: [
        { field: 'pageUrl', op: 'contains', value: '/onboarding' }
      ],
      sampleRateBps: 10000,
      priority: 75,
      cooldownDays: 60,
      allowMultiple: false
    },
    branding: { accentColor: '#0ea5e9', position: 'bottom-right' }
  });

  const churnSurvey = createSurvey(state, {
    id: 'srv_churn_exit',
    slug: 'churn-exit-save',
    title: 'Cancellation Exit & Retention Flow',
    description: 'Captures churn root cause and presents automated retention save offers.',
    type: 'churn_exit',
    status: 'active',
    saveOffers: [
      {
        id: 'off_price_30',
        triggerAnswer: 'too_expensive',
        headline: 'Keep your workspace for 30% off for the next 3 months',
        description: 'We value your team. Apply an instant 30% loyalty credit while keeping all history & integrations.',
        ctaLabel: 'Apply 30% Off & Stay',
        discountPercent: 30
      },
      {
        id: 'off_concierge_setup',
        triggerAnswer: 'reliability_issues',
        headline: 'Priority Engineering Triage + 1 Month Free Credit',
        description: 'Get a dedicated staff engineer review within 4 hours plus 1 month credited immediately.',
        ctaLabel: 'Claim Priority Fix & Credit',
        discountPercent: 100
      }
    ],
    targeting: {
      logic: 'AND',
      rules: [
        { field: 'pageUrl', op: 'contains', value: '/billing/cancel' }
      ],
      sampleRateBps: 10000,
      priority: 100,
      cooldownDays: 0,
      allowMultiple: true,
      bypassGlobalCooldown: true
    },
    branding: { accentColor: '#f43f5e', position: 'center' }
  });

  // Seed realistic B2B responses across promoters, passives, detractors, CSAT, CES, Churn-Exit
  const seededSubmissions = [
    {
      survey: npsSurvey,
      daysAgo: 9,
      payload: {
        answers: {
          nps_score: 10,
          promoter_highlight: 'Amazing API speed and super clean self-hosted security! Onboarding was effortless and support team is very helpful.'
        },
        respondent: { userId: 'u_acme_vp', name: 'Elena Vance', email: 'elena@acmecloud.io', role: 'VP Engineering', country: 'US' },
        account: { id: 'acct_acme', name: 'Acme Cloud Corp', plan: 'enterprise', arrCents: 12000000 },
        channel: 'in_app',
        publicTestimonialApproved: true
      }
    },
    {
      survey: npsSurvey,
      daysAgo: 8,
      payload: {
        answers: {
          nps_score: 9,
          promoter_highlight: 'Reliable webhooks and great integrations with Slack and HubSpot. Solid value for the enterprise plan.'
        },
        respondent: { userId: 'u_acme_pm', name: 'Marcus Reed', email: 'marcus@acmecloud.io', role: 'Product Manager', country: 'US' },
        account: { id: 'acct_acme', name: 'Acme Cloud Corp', plan: 'enterprise', arrCents: 12000000 },
        channel: 'in_app',
        publicTestimonialApproved: true
      }
    },
    {
      survey: npsSurvey,
      daysAgo: 6,
      payload: {
        answers: {
          nps_score: 4,
          detractor_reason: 'Great dashboard UI, but billing is overpriced and we hit two sluggish export timeouts during our audit.'
        },
        respondent: { userId: 'u_novapay_cto', name: 'Liam OConnor', email: 'liam@novapay.co.uk', role: 'CTO', country: 'UK' },
        account: { id: 'acct_novapay', name: 'NovaPay Fintech', plan: 'enterprise', arrCents: 8400000 },
        channel: 'email_invite'
      }
    },
    {
      survey: npsSurvey,
      daysAgo: 5,
      payload: {
        answers: {
          nps_score: 8,
          passive_improvement: 'Fast core engine, wish we had custom Salesforce reporting filters on the growth plan.'
        },
        respondent: { userId: 'u_orbit_ops', name: 'Kenji Sato', email: 'kenji@orbitlogistics.jp', role: 'Head of Ops', country: 'JP' },
        account: { id: 'acct_orbit', name: 'Orbit Logistics', plan: 'scale', arrCents: 4800000 },
        channel: 'in_app',
        publicTestimonialApproved: true
      }
    },
    {
      survey: npsSurvey,
      daysAgo: 3,
      payload: {
        answers: {
          nps_score: 10,
          promoter_highlight: 'Outstanding compliance controls and zero-leakage portals saved our team hours every week!'
        },
        respondent: { userId: 'u_vertex_ciso', name: 'Priya Nair', email: 'priya@vertexhealth.io', role: 'CISO', country: 'DE' },
        account: { id: 'acct_vertex', name: 'Vertex Health Systems', plan: 'enterprise', arrCents: 9600000 },
        channel: 'in_app',
        publicTestimonialApproved: true
      }
    },
    {
      survey: csatSurvey,
      daysAgo: 4,
      payload: {
        answers: {
          csat_score: 5,
          comment: 'Support agent resolved our SSO webhook ticket in 10 minutes. Very responsive and clear!'
        },
        respondent: { userId: 'u_orbit_dev', name: 'Hana Kim', email: 'hana@orbitlogistics.jp', role: 'Staff Engineer', country: 'JP' },
        account: { id: 'acct_orbit', name: 'Orbit Logistics', plan: 'scale', arrCents: 4800000 },
        channel: 'in_app',
        publicTestimonialApproved: true
      }
    },
    {
      survey: csatSurvey,
      daysAgo: 2,
      payload: {
        answers: {
          csat_score: 2,
          comment: 'Support reply was delayed and the CSV export bug is still not fixed.'
        },
        respondent: { userId: 'u_helix_admin', name: 'Devon Brooks', email: 'devon@helixlabs.io', role: 'Admin', country: 'US' },
        account: { id: 'acct_helix', name: 'Helix Analytics', plan: 'growth', arrCents: 1800000 },
        channel: 'email_invite'
      }
    },
    {
      survey: cesSurvey,
      daysAgo: 4,
      payload: {
        answers: {
          ces_score: 6,
          friction_note: ''
        },
        respondent: { userId: 'u_cloudnine_eng', name: 'Sofia Rossi', email: 'sofia@cloudnine.eu', role: 'Engineering Lead', country: 'DE' },
        account: { id: 'acct_cloudnine', name: 'CloudNine GmbH', plan: 'scale', arrCents: 3600000 },
        channel: 'in_app'
      }
    },
    {
      survey: churnSurvey,
      daysAgo: 1,
      payload: {
        answers: {
          exit_reason: 'too_expensive',
          comment: 'Tight Q4 budget cuts — love the product but per-seat renewal cost was too expensive.'
        },
        respondent: { userId: 'u_bright_fin', name: 'Carlos Mendez', email: 'carlos@brightops.io', role: 'Finance Lead', country: 'US' },
        account: { id: 'acct_bright', name: 'BrightOps Studio', plan: 'growth', arrCents: 2400000 },
        channel: 'in_app',
        saveOfferAccepted: true
      }
    }
  ];

  for (const item of seededSubmissions) {
    const tsMs = now - item.daysAgo * 86400000;
    const tsIso = new Date(tsMs).toISOString();
    const { response } = validateAndSubmitResponse(state, item.survey, item.payload, { nowIso: tsIso });
    recordFatigueEvent(state, {
      surveyId: item.survey.id,
      respondentKey: response.respondent.respondentKey,
      type: 'impression',
      nowIso: new Date(tsMs - 15000).toISOString()
    });
    recordFatigueEvent(state, {
      surveyId: item.survey.id,
      respondentKey: response.respondent.respondentKey,
      type: 'completed',
      nowIso: tsIso
    });
    maybeCreateFollowUpCase(state, response, { nowMs: tsMs });
  }

  // Seed a sample impression + dismiss for funnel visibility
  recordFatigueEvent(state, {
    surveyId: npsSurvey.id,
    respondentKey: 'u_busy_exec',
    type: 'impression',
    nowIso: new Date(now - 2 * 86400000).toISOString()
  });
  recordFatigueEvent(state, {
    surveyId: npsSurvey.id,
    respondentKey: 'u_busy_exec',
    type: 'dismissed',
    nowIso: new Date(now - 2 * 86400000 + 4000).toISOString()
  });

  // Mint 1 demo zero-leakage Feedback Portal link (open, no PIN) for instant exploration
  const demoPortal = signToken(
    { portalId: 'prt_demo_public', label: 'Q4 Customer Voice Public Summary', scope: 'portal_summary' },
    tokenSecret,
    86400 * 90,
    'SFPT1'
  );
  state.portals.push({
    id: 'prt_demo_public',
    jti: demoPortal.payload.jti,
    label: 'Q4 Customer Voice Public Summary',
    requirePin: false,
    pinHash: null,
    token: demoPortal.token,
    createdBy: 'system',
    createdAt: new Date(now - 86400000).toISOString(),
    expiresAt: new Date(demoPortal.payload.exp * 1000).toISOString()
  });

  // Also mint a PIN-gated demo portal (PIN: 2468)
  const pinPortal = signToken(
    { portalId: 'prt_demo_board', label: 'Board QBR Feedback Room (PIN: 2468)', scope: 'portal_summary' },
    tokenSecret,
    86400 * 90,
    'SFPT1'
  );
  state.portals.push({
    id: 'prt_demo_board',
    jti: pinPortal.payload.jti,
    label: 'Board QBR Feedback Room (PIN: 2468)',
    requirePin: true,
    pinHash: hashPin('2468'),
    token: pinPortal.token,
    createdBy: 'system',
    createdAt: new Date(now - 86400000).toISOString(),
    expiresAt: new Date(pinPortal.payload.exp * 1000).toISOString()
  });

  appendAudit(state, 'workspace.seeded', 'system', {
    surveys: state.surveys.length,
    responses: state.responses.length,
    followUps: state.followUps.length
  });

  // Issue initial Ed25519 Period Attestation Certificate
  issueAttestationCertificate(state, { periodLabel: 'Q4 2026 Baseline' });

  return state;
}

module.exports = {
  DEMO_KEYS,
  createInitialState
};
