'use strict';

const crypto = require('node:crypto');
const {
  sha256Hex,
  hashPin,
  generateEd25519Keypair,
  appendAudit
} = require('./security');
const { instantiatePlanFromPlaybook } = require('./playbook-engine');
const { signOffMilestone, transitionPlanStatus } = require('./plan-engine');

function createSeedState() {
  const now = new Date().toISOString();
  const signingKey = generateEd25519Keypair('obk_primary_v1');

  const demoAdminKey = 'ob_adm_demo_admin_key_onboardforge_2026';
  const demoCsmKey = 'ob_csm_demo_csm_key_onboardforge_2026';
  const demoPubKey = 'ob_pub_demo_pub_key_onboardforge_2026';
  const demoObsKey = 'ob_obs_demo_obs_key_onboardforge_2026';

  const workspaces = [
    {
      id: 'ws_acme_cs',
      key: 'acme-cloud-cs',
      name: 'Acme Cloud Customer Success',
      brandColor: '#4f46e5',
      supportEmail: 'onboarding@acmecloud.io',
      businessDays: [1, 2, 3, 4, 5],
      holidays: ['2026-12-25', '2027-01-01'],
      stalledDaysThreshold: 5,
      createdAt: now
    },
    {
      id: 'ws_apex_agency',
      key: 'apex-digital-agency',
      name: 'Apex Digital Agency Delivery',
      brandColor: '#0ea5e9',
      supportEmail: 'delivery@apexagency.co',
      businessDays: [1, 2, 3, 4, 5],
      holidays: ['2026-12-25'],
      stalledDaysThreshold: 4,
      createdAt: now
    }
  ];

  const playbooks = [
    {
      id: 'pbk_ent_saas_30d',
      workspaceId: 'ws_acme_cs',
      name: 'Enterprise SaaS 20-Day Go-Live',
      category: 'enterprise_saas',
      description: 'End-to-end B2B enterprise deployment with SSO intake, sandbox validation, team training, and Ed25519 Go-Live sign-off.',
      targetDurationBusinessDays: 20,
      version: 1,
      resources: [
        { title: 'Security & SOC2 Overview', url: 'https://docs.acmecloud.io/security' },
        { title: 'SSO SAML 2.0 Setup Guide', url: 'https://docs.acmecloud.io/sso-saml' }
      ],
      milestones: [
        { key: 'ms_kickoff', title: 'Phase 1: Kickoff & Discovery', description: 'Align stakeholders, success criteria, and timeline.', order: 1, requiresSignOff: true, targetOffsetBusinessDays: 4 },
        { key: 'ms_tech', title: 'Phase 2: Technical Integration & SSO', description: 'Provision workspace, configure SAML SSO, and migrate sample data.', order: 2, requiresSignOff: true, targetOffsetBusinessDays: 12 },
        { key: 'ms_golive', title: 'Phase 3: Enablement & Production Go-Live', description: 'Admin training, UAT acceptance, and production launch.', order: 3, requiresSignOff: true, targetOffsetBusinessDays: 20 }
      ],
      tasks: [
        {
          key: 't_kickoff_call',
          milestoneKey: 'ms_kickoff',
          title: 'Executive Kickoff & Success Criteria Alignment',
          description: 'Confirm target Go-Live date, business KPIs, and escalation contacts.',
          ownerRole: 'shared',
          durationBusinessDays: 2,
          offsetBusinessDays: 2,
          lagBusinessDays: 0,
          dependsOn: [],
          isClientVisible: true,
          priority: 'high',
          resourceUrl: 'https://docs.acmecloud.io/kickoff-deck',
          intakeSchema: []
        },
        {
          key: 't_internal_env_prep',
          milestoneKey: 'ms_kickoff',
          title: '[Internal] Provision Dedicated Production Cluster & License',
          description: 'Internal engineering checklist — never exposed to client portal.',
          ownerRole: 'vendor',
          durationBusinessDays: 2,
          offsetBusinessDays: 3,
          lagBusinessDays: 0,
          dependsOn: ['t_kickoff_call'],
          isClientVisible: false,
          priority: 'high',
          resourceUrl: '',
          intakeSchema: []
        },
        {
          key: 't_sso_intake',
          milestoneKey: 'ms_tech',
          title: 'Submit SSO IdP Metadata & IT Admin Contacts',
          description: 'Complete the technical intake form so our engineers can wire SAML 2.0 / OIDC.',
          ownerRole: 'client',
          durationBusinessDays: 3,
          offsetBusinessDays: 6,
          lagBusinessDays: 0,
          dependsOn: ['t_kickoff_call'],
          isClientVisible: true,
          priority: 'critical',
          resourceUrl: 'https://docs.acmecloud.io/sso-saml',
          intakeSchema: [
            { key: 'idpProvider', label: 'Identity Provider', type: 'select', required: true, options: ['Okta', 'Entra ID', 'Google Workspace', 'OneLogin'] },
            { key: 'metadataUrl', label: 'SAML Metadata URL', type: 'url', required: true, placeholder: 'https://idp.company.com/metadata.xml' },
            { key: 'itAdminEmail', label: 'IT Admin Email', type: 'email', required: true, placeholder: 'it-admin@company.com' },
            { key: 'enforceSso', label: 'Enforce SSO-Only Login', type: 'checkbox', required: false }
          ]
        },
        {
          key: 't_sandbox_verify',
          milestoneKey: 'ms_tech',
          title: 'Verify Sandbox Data Sync & Role Permissions',
          description: 'Validate imported users, roles, and webhook callbacks in staging.',
          ownerRole: 'vendor',
          durationBusinessDays: 3,
          offsetBusinessDays: 10,
          lagBusinessDays: 0,
          dependsOn: ['t_sso_intake', 't_internal_env_prep'],
          isClientVisible: true,
          priority: 'high',
          resourceUrl: '',
          intakeSchema: []
        },
        {
          key: 't_uat_training',
          milestoneKey: 'ms_golive',
          title: 'Admin Enablement Workshop & UAT Verification',
          description: 'Run 60-minute live training and verify production readiness checklist.',
          ownerRole: 'shared',
          durationBusinessDays: 3,
          offsetBusinessDays: 15,
          lagBusinessDays: 0,
          dependsOn: ['t_sandbox_verify'],
          isClientVisible: true,
          priority: 'high',
          resourceUrl: 'https://docs.acmecloud.io/training',
          intakeSchema: []
        },
        {
          key: 't_prod_cutover',
          milestoneKey: 'ms_golive',
          title: 'Production Cutover & Launch Verification',
          description: 'Switch DNS/webhooks to production and confirm zero error rate.',
          ownerRole: 'vendor',
          durationBusinessDays: 2,
          offsetBusinessDays: 18,
          lagBusinessDays: 0,
          dependsOn: ['t_uat_training'],
          isClientVisible: true,
          priority: 'critical',
          resourceUrl: '',
          intakeSchema: []
        }
      ],
      createdAt: now,
      updatedAt: now
    },
    {
      id: 'pbk_agency_retainer',
      workspaceId: 'ws_apex_agency',
      name: 'Agency Website & CRM Launch (15-Day)',
      category: 'agency_retainer',
      description: 'Client onboarding for retainer agencies collecting brand assets, analytics access, and campaign sign-off.',
      targetDurationBusinessDays: 15,
      version: 1,
      resources: [
        { title: 'Brand Asset Checklist', url: 'https://apexagency.co/brand-guide' }
      ],
      milestones: [
        { key: 'ms_assets', title: 'Phase 1: Brand & Access Collection', description: 'Gather logos, DNS access, and analytics properties.', order: 1, requiresSignOff: false, targetOffsetBusinessDays: 5 },
        { key: 'ms_launch', title: 'Phase 2: Staging QA & Go-Live', description: 'Client review and production launch sign-off.', order: 2, requiresSignOff: true, targetOffsetBusinessDays: 15 }
      ],
      tasks: [
        {
          key: 't_brand_intake',
          milestoneKey: 'ms_assets',
          title: 'Upload Brand Kit & Domain Access Details',
          description: 'Provide primary domain, brand guidelines URL, and marketing lead email.',
          ownerRole: 'client',
          durationBusinessDays: 3,
          offsetBusinessDays: 3,
          lagBusinessDays: 0,
          dependsOn: [],
          isClientVisible: true,
          priority: 'high',
          resourceUrl: '',
          intakeSchema: [
            { key: 'brandKitUrl', label: 'Brand Kit URL', type: 'url', required: true },
            { key: 'marketingEmail', label: 'Marketing Lead Email', type: 'email', required: true }
          ]
        },
        {
          key: 't_staging_build',
          milestoneKey: 'ms_launch',
          title: 'Build Staging Funnel & CRM Automations',
          description: 'Implement landing pages, form routing, and attribution pixels.',
          ownerRole: 'vendor',
          durationBusinessDays: 6,
          offsetBusinessDays: 10,
          lagBusinessDays: 0,
          dependsOn: ['t_brand_intake'],
          isClientVisible: true,
          priority: 'high',
          resourceUrl: '',
          intakeSchema: []
        },
        {
          key: 't_client_qa',
          milestoneKey: 'ms_launch',
          title: 'Client Staging Review & Launch Approval',
          description: 'Final QA walkthrough prior to DNS cutover.',
          ownerRole: 'client',
          durationBusinessDays: 2,
          offsetBusinessDays: 13,
          lagBusinessDays: 0,
          dependsOn: ['t_staging_build'],
          isClientVisible: true,
          priority: 'critical',
          resourceUrl: '',
          intakeSchema: []
        }
      ],
      createdAt: now,
      updatedAt: now
    }
  ];

  const state = {
    meta: {
      product: 'OnboardForge',
      version: '1.0.0',
      portalSecret: crypto.randomBytes(32).toString('hex'),
      createdAt: now
    },
    signingKeys: [signingKey],
    workspaces,
    apiKeys: [
      {
        id: 'key_demo_admin',
        name: 'Primary Studio Admin Key',
        role: 'admin',
        workspaceId: null,
        prefix: demoAdminKey.slice(0, 14),
        hash: sha256Hex(demoAdminKey),
        demoRaw: demoAdminKey,
        revoked: false,
        createdAt: now
      },
      {
        id: 'key_demo_csm',
        name: 'Acme CS Manager Key',
        role: 'csm',
        workspaceId: 'ws_acme_cs',
        prefix: demoCsmKey.slice(0, 14),
        hash: sha256Hex(demoCsmKey),
        demoRaw: demoCsmKey,
        revoked: false,
        createdAt: now
      },
      {
        id: 'key_demo_pub',
        name: 'Acme Public Widget Key',
        role: 'public',
        workspaceId: 'ws_acme_cs',
        prefix: demoPubKey.slice(0, 14),
        hash: sha256Hex(demoPubKey),
        demoRaw: demoPubKey,
        revoked: false,
        createdAt: now
      },
      {
        id: 'key_demo_obs',
        name: 'Acme Read-Only Observer Key',
        role: 'observer',
        workspaceId: 'ws_acme_cs',
        prefix: demoObsKey.slice(0, 14),
        hash: sha256Hex(demoObsKey),
        demoRaw: demoObsKey,
        revoked: false,
        createdAt: now
      }
    ],
    playbooks,
    plans: [],
    signOffs: [],
    nudges: [],
    webhooks: [],
    webhookDeliveries: [],
    revokedPortalJtis: [],
    auditLog: []
  };

  // Seed Plan 1: Active Enterprise Plan (Northstar FinTech — partially completed, awaiting client SSO intake)
  const plan1 = instantiatePlanFromPlaybook(
    playbooks[0],
    {
      clientName: 'Northstar FinTech',
      clientDomain: 'northstarfintech.io',
      clientContactName: 'Elena Rostova',
      clientContactEmail: 'elena@northstarfintech.io',
      csmName: 'Jordan Lee',
      csmEmail: 'jordan@acmecloud.io',
      arrCents: 4800000,
      kickoffDate: '2026-12-01',
      internalNotes: 'CONFIDENTIAL_ARR_NOTE: Strategic expansion candidate for Q2 ($120k upside).'
    },
    workspaces[0]
  );
  plan1.id = 'pln_northstar_ent';
  plan1.portalPinEnabled = true;
  plan1.portalPinHash = hashPin('2468');
  plan1.tasks[0].status = 'completed';
  plan1.tasks[0].completedAt = '2026-12-02T15:00:00.000Z';
  plan1.tasks[0].completedBy = 'jordan@acmecloud.io';
  plan1.tasks[0].comments.push(
    { id: 'cmt_seed_1', authorName: 'Jordan Lee', authorRole: 'vendor', visibility: 'public', body: 'Great kickoff call! Timeline locked for December Go-Live.', createdAt: '2026-12-02T15:05:00.000Z' },
    { id: 'cmt_seed_2', authorName: 'Jordan Lee', authorRole: 'vendor', visibility: 'internal', body: 'SECRET_CSM_WHISPER: Watch IT bandwidth on SAML setup.', createdAt: '2026-12-02T15:06:00.000Z' }
  );
  plan1.tasks[1].status = 'completed';
  plan1.tasks[1].completedAt = '2026-12-03T11:00:00.000Z';
  plan1.tasks[1].completedBy = 'infra@acmecloud.io';
  plan1.milestones[0].status = 'awaiting_signoff';
  signOffMilestone(
    state,
    plan1,
    plan1.milestones[0].id,
    {
      signerName: 'Elena Rostova',
      signerTitle: 'VP of Operations',
      signerEmail: 'elena@northstarfintech.io',
      notes: 'Kickoff scope and Go-Live target approved.'
    },
    { ipAddress: '203.0.113.10', userAgent: 'OnboardForge-Seed/1.0' }
  );

  // Seed Plan 2: Completed Plan (Meridian BioLabs — gives real TTV & On-Time Go-Live analytics)
  const plan2 = instantiatePlanFromPlaybook(
    playbooks[0],
    {
      clientName: 'Meridian BioLabs',
      clientDomain: 'meridianbio.com',
      clientContactName: 'Dr. Marcus Vance',
      clientContactEmail: 'mvance@meridianbio.com',
      csmName: 'Maya Patel',
      csmEmail: 'maya@acmecloud.io',
      arrCents: 3600000,
      kickoffDate: '2026-11-02',
      targetGoLiveDate: '2026-11-30',
      internalNotes: 'Reference customer willing to do case study.'
    },
    workspaces[0]
  );
  plan2.id = 'pln_meridian_done';
  for (const t of plan2.tasks) {
    t.status = 'completed';
    t.completedAt = '2026-11-24T17:00:00.000Z';
    t.completedBy = 'maya@acmecloud.io';
  }
  plan2.tasks[2].intakeSubmission = {
    values: {
      idpProvider: 'Okta',
      metadataUrl: 'https://meridianbio.okta.com/app/saml/metadata',
      itAdminEmail: 'secops@meridianbio.com',
      enforceSso: true
    },
    submittedAt: '2026-11-10T10:00:00.000Z',
    submittedBy: 'secops@meridianbio.com'
  };
  for (const ms of plan2.milestones) {
    ms.status = 'awaiting_signoff';
    if (ms.requiresSignOff) {
      signOffMilestone(
        state,
        plan2,
        ms.id,
        {
          signerName: 'Dr. Marcus Vance',
          signerTitle: 'CTO',
          signerEmail: 'mvance@meridianbio.com',
          notes: 'Approved and verified.'
        },
        { ipAddress: '203.0.113.20', userAgent: 'OnboardForge-Seed/1.0' }
      );
    }
  }
  transitionPlanStatus(plan2, 'completed');
  plan2.completedAt = '2026-11-25T16:00:00.000Z';

  // Seed Plan 3: Agency Plan in Workspace 2 (tests multi-workspace isolation & agency vertical)
  const plan3 = instantiatePlanFromPlaybook(
    playbooks[1],
    {
      clientName: 'Veloce Roasters',
      clientDomain: 'veloceroasters.com',
      clientContactName: 'Sofia Chen',
      clientContactEmail: 'sofia@veloceroasters.com',
      csmName: 'Alex Rivera',
      csmEmail: 'alex@apexagency.co',
      arrCents: 1440000,
      kickoffDate: '2026-11-20',
      internalNotes: 'Agency Q4 retainer launch.'
    },
    workspaces[1]
  );
  plan3.id = 'pln_veloce_agency';

  state.plans.push(plan1, plan2, plan3);

  appendAudit(state, {
    workspaceId: 'ws_acme_cs',
    actor: 'system:seed',
    action: 'factory.initialized',
    resourceType: 'system',
    resourceId: 'onboardforge',
    details: { workspaces: workspaces.length, playbooks: playbooks.length, plans: state.plans.length }
  });

  return state;
}

module.exports = { createSeedState };
