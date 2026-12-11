'use strict';

const {
  createFeature,
  createPlan,
  createAddon,
} = require('./catalog-engine');
const {
  createCustomer,
  consumeUsage,
  allocateSeat,
  issueEntitlementSnapshot,
} = require('./entitlement-engine');
const {
  requestOverride,
  approveOverride,
} = require('./override-engine');
const {
  issuePostureCertificate,
} = require('./radar-engine');
const {
  storeVaultArtifact,
  createCustomerPortal,
} = require('./vault-engine');

function seedDemoWorkspace(store) {
  if (store.state.features.length > 0 || store.state.plans.length > 0) {
    return null;
  }

  const adminActor = 'alice.chen@northstar.io';
  const revopsActor = 'marcus.lee@northstar.io';
  const financeActor = 'diana.patel@northstar.io';

  // 1. Default RBAC API Keys for demo & studio
  const adminKey = store.createApiKey({ name: 'Studio Master Admin Key', role: 'admin', createdBy: adminActor });
  const prodKey = store.createApiKey({ name: 'Product Manager Catalog Key', role: 'product_manager', createdBy: adminActor });
  const revKey = store.createApiKey({ name: 'RevOps & Deal Desk Key', role: 'revops', createdBy: adminActor });
  const finKey = store.createApiKey({ name: 'Finance SoD Approver Key', role: 'finance_approver', createdBy: adminActor });
  const appKey = store.createApiKey({ name: 'Production Runtime SDK Key', role: 'runtime_app', createdBy: adminActor });
  const obsKey = store.createApiKey({ name: 'Read-Only Observer Key', role: 'observer', createdBy: adminActor });

  // 2. 8 Commercial B2B SaaS Features (boolean, metered, seat)
  const featureDefs = [
    { key: 'sso_saml', name: 'SAML 2.0 / OIDC Enterprise SSO', type: 'boolean', category: 'security', description: 'Enterprise Okta/Azure AD single sign-on & SCIM provisioning' },
    { key: 'audit_log_export', name: 'Tamper-Evident Audit Log Export', type: 'boolean', category: 'compliance', description: 'SIEM streaming and CSV/JSON compliance audit exports' },
    { key: 'custom_domain', name: 'White-Label Custom Domain', type: 'boolean', category: 'branding', description: 'Serve customer portals on custom TLS domains' },
    { key: 'ai_copilot_queries', name: 'AI Copilot Queries', type: 'metered', unit: 'queries', resetPeriod: 'monthly', defaultOverageMode: 'grace_buffer', defaultGraceBufferPct: 10, defaultOverageUnitCents: 2, category: 'ai', description: 'Monthly LLM assistant & SQL generation queries' },
    { key: 'api_requests_monthly', name: 'REST API Requests', type: 'metered', unit: 'requests', resetPeriod: 'monthly', defaultOverageMode: 'hard_block', defaultGraceBufferPct: 0, defaultOverageUnitCents: 1, category: 'platform', description: 'Programmatic API calls per monthly billing cycle' },
    { key: 'webhook_events_monthly', name: 'Outbound Webhook Events', type: 'metered', unit: 'events', resetPeriod: 'monthly', defaultOverageMode: 'payg_overage', defaultGraceBufferPct: 0, defaultOverageUnitCents: 1, category: 'platform', description: 'Signed outbound webhook event deliveries' },
    { key: 'builder_seats', name: 'Builder Seats (Admin/Editor)', type: 'seat', unit: 'seats', defaultOverageMode: 'hard_block', defaultGraceBufferPct: 0, defaultOverageUnitCents: 2900, category: 'seats', description: 'Full interactive editor and workflow builder seats' },
    { key: 'viewer_seats', name: 'Viewer Seats (Read-Only)', type: 'seat', unit: 'seats', defaultOverageMode: 'grace_buffer', defaultGraceBufferPct: 20, defaultOverageUnitCents: 500, category: 'seats', description: 'Stakeholder read-only dashboard seats' },
  ];
  for (const def of featureDefs) {
    createFeature(store, def, adminActor);
  }

  // 3. 4 Versioned SaaS Plans with Inheritance (free -> starter -> growth -> enterprise)
  createPlan(store, {
    key: 'free',
    name: 'Free Sandbox',
    description: 'Self-serve developer sandbox for evaluation',
    tierRank: 1,
    monthlyPriceCents: 0,
    annualPriceCents: 0,
    entitlements: {
      sso_saml: { enabled: false },
      audit_log_export: { enabled: false },
      custom_domain: { enabled: false },
      ai_copilot_queries: { enabled: true, limit: 100, overageMode: 'hard_block', graceBufferPct: 0 },
      api_requests_monthly: { enabled: true, limit: 5000, overageMode: 'hard_block', graceBufferPct: 0 },
      webhook_events_monthly: { enabled: true, limit: 1000, overageMode: 'hard_block', graceBufferPct: 0 },
      builder_seats: { enabled: true, limit: 2, overageMode: 'hard_block', graceBufferPct: 0 },
      viewer_seats: { enabled: true, limit: 5, overageMode: 'hard_block', graceBufferPct: 0 },
    },
  }, adminActor);

  createPlan(store, {
    key: 'starter',
    name: 'Starter PLG',
    description: 'Growing SaaS teams shipping production analytics',
    tierRank: 2,
    extendsPlanKey: 'free',
    monthlyPriceCents: 4900,
    annualPriceCents: 49000,
    trialDays: 14,
    entitlements: {
      custom_domain: { enabled: true },
      ai_copilot_queries: { enabled: true, limit: 1000, overageMode: 'grace_buffer', graceBufferPct: 10, overageUnitCents: 2 },
      api_requests_monthly: { enabled: true, limit: 50000, overageMode: 'hard_block' },
      webhook_events_monthly: { enabled: true, limit: 10000, overageMode: 'payg_overage', overageUnitCents: 1 },
      builder_seats: { enabled: true, limit: 5, overageMode: 'hard_block' },
      viewer_seats: { enabled: true, limit: 15, overageMode: 'grace_buffer', graceBufferPct: 20 },
    },
  }, adminActor);

  createPlan(store, {
    key: 'growth',
    name: 'Growth Scale',
    description: 'Scaling B2B orgs with audit exports & higher AI throughput',
    tierRank: 3,
    extendsPlanKey: 'starter',
    monthlyPriceCents: 19900,
    annualPriceCents: 199000,
    trialDays: 14,
    entitlements: {
      audit_log_export: { enabled: true },
      ai_copilot_queries: { enabled: true, limit: 10000, overageMode: 'grace_buffer', graceBufferPct: 15, overageUnitCents: 2 },
      api_requests_monthly: { enabled: true, limit: 250000, overageMode: 'grace_buffer', graceBufferPct: 10 },
      webhook_events_monthly: { enabled: true, limit: 100000, overageMode: 'payg_overage', overageUnitCents: 1 },
      builder_seats: { enabled: true, limit: 20, overageMode: 'hard_block' },
      viewer_seats: { enabled: true, limit: 100, overageMode: 'grace_buffer', graceBufferPct: 20 },
    },
  }, adminActor);

  createPlan(store, {
    key: 'enterprise',
    name: 'Enterprise Annual',
    description: 'Full SSO/SCIM, unlimited API throughput & custom SLA contracts',
    tierRank: 4,
    extendsPlanKey: 'growth',
    monthlyPriceCents: 79900,
    annualPriceCents: 799000,
    entitlements: {
      sso_saml: { enabled: true },
      ai_copilot_queries: { enabled: true, limit: 50000, overageMode: 'payg_overage', overageUnitCents: 1 },
      api_requests_monthly: { enabled: true, unlimited: true, overageMode: 'soft_warn' },
      webhook_events_monthly: { enabled: true, unlimited: true, overageMode: 'soft_warn' },
      builder_seats: { enabled: true, limit: 50, overageMode: 'grace_buffer', graceBufferPct: 10 },
      viewer_seats: { enabled: true, unlimited: true, overageMode: 'soft_warn' },
    },
  }, adminActor);

  // 4. 2 Stackable Commercial Add-Ons
  createAddon(store, {
    key: 'addon_ai_pack_10k',
    name: 'AI Copilot +10k Query Pack',
    description: 'Adds 10,000 extra monthly AI Copilot queries (stackable)',
    monthlyPriceCents: 9900,
    stackable: true,
    grants: {
      ai_copilot_queries: { enabled: true, addLimit: 10000 },
    },
  }, adminActor);

  createAddon(store, {
    key: 'addon_enterprise_security',
    name: 'Enterprise SSO & Audit Pack',
    description: 'Unlocks SAML SSO and SIEM audit log export on lower tiers',
    monthlyPriceCents: 14900,
    stackable: false,
    grants: {
      sso_saml: { enabled: true },
      audit_log_export: { enabled: true },
    },
  }, adminActor);

  // 5. 4 Realistic B2B Customer Tenants
  createCustomer(store, {
    tenantId: 'acme-corp',
    companyName: 'Acme Financial Systems',
    contactEmail: 'it-admin@acme-fin.example',
    planKey: 'enterprise',
    billingCycle: 'annual',
    mrrCents: 119900,
    addons: [{ key: 'addon_ai_pack_10k', quantity: 2 }],
    internalNotes: 'Strategic FY26 anchor account — 38% net margin after dedicated support',
    internalDealCostCents: 32000,
    crmAccountId: 'SFDC-ACCT-00192',
  }, revopsActor);

  createCustomer(store, {
    tenantId: 'velox-labs',
    companyName: 'Velox BioAnalytics',
    contactEmail: 'platform@veloxlabs.example',
    planKey: 'growth',
    billingCycle: 'monthly',
    mrrCents: 19900,
    internalNotes: 'Hot expansion target — hitting AI Copilot 90% monthly cap',
    crmAccountId: 'SFDC-ACCT-00418',
  }, revopsActor);

  createCustomer(store, {
    tenantId: 'kestrel-ops',
    companyName: 'Kestrel Freight Tech',
    contactEmail: 'eng@kestrelops.example',
    planKey: 'starter',
    billingCycle: 'monthly',
    mrrCents: 4900,
    internalNotes: 'Evaluated SSO add-on during Q4 review',
    crmAccountId: 'SFDC-ACCT-00611',
  }, revopsActor);

  createCustomer(store, {
    tenantId: 'nova-trial',
    companyName: 'Nova Robotics Sandbox',
    contactEmail: 'founders@novarobotics.example',
    planKey: 'free',
    billingCycle: 'monthly',
    status: 'trialing',
    trialEndsAt: new Date(Date.now() + 10 * 86400 * 1000).toISOString(),
    mrrCents: 0,
  }, revopsActor);

  // 6. Seed realistic usage & seats
  consumeUsage(store, { tenantId: 'acme-corp', featureKey: 'ai_copilot_queries', amount: 42500, idempotencyKey: 'seed-acme-ai-1' }, appKey.key.name);
  consumeUsage(store, { tenantId: 'velox-labs', featureKey: 'ai_copilot_queries', amount: 9100, idempotencyKey: 'seed-velox-ai-1' }, appKey.key.name);
  consumeUsage(store, { tenantId: 'kestrel-ops', featureKey: 'ai_copilot_queries', amount: 860, idempotencyKey: 'seed-kestrel-ai-1' }, appKey.key.name);
  consumeUsage(store, { tenantId: 'kestrel-ops', featureKey: 'api_requests_monthly', amount: 41000, idempotencyKey: 'seed-kestrel-api-1' }, appKey.key.name);

  allocateSeat(store, 'acme-corp', { featureKey: 'builder_seats', userId: 'u_acme_01', userEmail: 'vp.eng@acme-fin.example', roleLabel: 'admin' }, revopsActor);
  allocateSeat(store, 'acme-corp', { featureKey: 'builder_seats', userId: 'u_acme_02', userEmail: 'lead.data@acme-fin.example', roleLabel: 'builder' }, revopsActor);
  allocateSeat(store, 'velox-labs', { featureKey: 'builder_seats', userId: 'u_velox_01', userEmail: 'cto@veloxlabs.example', roleLabel: 'admin' }, revopsActor);
  allocateSeat(store, 'kestrel-ops', { featureKey: 'builder_seats', userId: 'u_kestrel_01', userEmail: 'ops@kestrelops.example', roleLabel: 'admin' }, revopsActor);

  // 7. Seed 1 Approved Enterprise Custom-Contract Override (QFOV1) + 1 Pending Override
  const approvedOv = requestOverride(store, {
    tenantId: 'acme-corp',
    contractRef: 'SFDC-OPP-88412',
    title: 'Acme FY26 Order Form — 75 Builder Seats & Unlimited AI Copilot',
    overrideType: 'enterprise_contract',
    justification: 'Signed 24-month enterprise order form with custom seat tier and unlimited AI pilot clause',
    featureOverrides: {
      builder_seats: { enabled: true, limit: 75, overageMode: 'grace_buffer', graceBufferPct: 10 },
      ai_copilot_queries: { enabled: true, unlimited: true },
    },
    expiresAt: new Date(Date.now() + 180 * 86400 * 1000).toISOString(),
  }, revopsActor);
  approveOverride(store, approvedOv.id, { notes: 'Verified signed PDF countersigned by CFO' }, financeActor);

  requestOverride(store, {
    tenantId: 'velox-labs',
    contractRef: 'SFDC-OPP-90215',
    title: 'Velox 30-Day SSO Security Evaluation Unlock',
    overrideType: 'trial_extension',
    justification: 'Customer InfoSec team requires 30-day SAML SSO evaluation prior to Enterprise annual upgrade',
    featureOverrides: {
      sso_saml: { enabled: true },
      ai_copilot_queries: { enabled: true, limit: 25000 },
    },
    expiresAt: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
  }, revopsActor);

  // 8. Seed Encrypted Enterprise Order Form in Vault + Customer Plan Inspector Portal
  storeVaultArtifact(store, {
    title: 'Acme Financial Systems — Executed FY26 Order Form Schedule A',
    tenantId: 'acme-corp',
    contractRef: 'SFDC-OPP-88412',
    classification: 'confidential',
    content: 'ORDER FORM SFDC-OPP-88412\nCustomer: Acme Financial Systems\nPlan: Enterprise Annual + 2x AI Pack\nCustom Entitlements: 75 Builder Seats, Unlimited AI Copilot Queries\nACV: $14,388 USD\nApproved by CFO.',
  }, financeActor);

  storeVaultArtifact(store, {
    title: 'Acme Entitlement Summary Sheet (Customer Copy)',
    tenantId: 'acme-corp',
    contractRef: 'SFDC-OPP-88412',
    classification: 'customer_shared',
    content: 'Customer Entitlement Summary: Enterprise Annual Plan, 75 Builder Seats, Unlimited AI Copilot Queries, SAML 2.0 SSO Enabled.',
  }, revopsActor);

  createCustomerPortal(store, {
    tenantId: 'acme-corp',
    slug: 'acme-corp-plan',
    pin: '5519',
    title: 'Acme Financial Systems — Live Plan & Entitlements Inspector',
  }, revopsActor);

  // 9. Issue initial signed QFEN1 & QFPS1 certificates
  issueEntitlementSnapshot(store, 'acme-corp', 86400, adminActor);
  issuePostureCertificate(store, adminActor);

  return {
    adminKey: adminKey.plaintext,
    prodKey: prodKey.plaintext,
    revKey: revKey.plaintext,
    finKey: finKey.plaintext,
    appKey: appKey.plaintext,
    obsKey: obsKey.plaintext,
    demoPortalSlug: 'acme-corp-plan',
    demoPortalPin: '5519',
  };
}

module.exports = { seedDemoWorkspace };
