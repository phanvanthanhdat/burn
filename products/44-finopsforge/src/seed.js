'use strict';

const {
  MICROS_PER_USD,
  randomId,
  hashPin,
  signToken
} = require('./security');
const { ingestFocusItems, ingestAiUsageEvent } = require('./ingest-engine');
const { upsertAllocationRule } = require('./allocation-engine');
const { detectCostAnomalies, createBudget } = require('./anomaly-engine');
const { createSavingsRecommendation, markSavingsImplemented, verifySavingsRealized } = require('./savings-engine');
const { storeVaultDocument } = require('./vault-engine');

const USD = (amount) => Math.round(amount * MICROS_PER_USD);

/**
 * Seeds a realistic 14-day enterprise Cloud + AI FinOps dataset for NimbusAI Cloud:
 * - 6 RBAC API keys (admin, finops_lead, cfo_approver, eng_owner, auditor, observer)
 * - 5 B2B SaaS tenants (Enterprise healthy, Growth healthy, Scale watch, High-AI Underwater, Starter healthy)
 * - 14 days of AWS Cloud + OpenAI/Anthropic/H100 GPU spend + shared platform pool + untagged items
 * - Deliberate Day-14 runaway GPU/LLM inference spike for instant statistical anomaly detection
 * - 4 Budgets (workspace, ai-platform near threshold, underwater tenant kill-switch triggered, data-infra healthy)
 * - 3 Rightsizing recommendations (1 verified with Ed25519 FFSV1 cert, 1 implemented, 1 proposed)
 * - 1 AES-256-GCM encrypted AWS EDP Enterprise Discount Contract
 * - 1 PIN-gated Zero-Leakage Showback Portal (FFSP1)
 */
function seedWorkspace(store) {
  if (store.state.apiKeys.length > 0 && store.state.costItems.length > 0) {
    return { seeded: false, keys: null };
  }

  const demoKeys = {
    admin: store.registerApiKey({ label: 'Default Admin Key', role: 'admin', createdBy: 'seed', rawKeyOverride: 'ff_adm_demo_admin_key_nimbus_2026' }).rawKey,
    finops_lead: store.registerApiKey({ label: 'FinOps Lead Key', role: 'finops_lead', createdBy: 'seed', rawKeyOverride: 'ff_fin_demo_finops_key_nimbus_2026' }).rawKey,
    cfo_approver: store.registerApiKey({ label: 'CFO Approver Key', role: 'cfo_approver', createdBy: 'seed', rawKeyOverride: 'ff_cfo_demo_cfo_key_nimbus_2026' }).rawKey,
    eng_owner: store.registerApiKey({ label: 'Engineering Owner Key', role: 'eng_owner', createdBy: 'seed', rawKeyOverride: 'ff_eng_demo_eng_key_nimbus_2026' }).rawKey,
    auditor: store.registerApiKey({ label: 'External Auditor Key', role: 'auditor', createdBy: 'seed', rawKeyOverride: 'ff_aud_demo_auditor_key_nimbus_2026' }).rawKey,
    observer: store.registerApiKey({ label: 'Executive Observer Key', role: 'observer', createdBy: 'seed', rawKeyOverride: 'ff_obs_demo_observer_key_nimbus_2026' }).rawKey
  };

  store.state.tenants = [
    {
      id: 'tnt_acme_ent',
      name: 'Acme Global Corp',
      planTier: 'Enterprise',
      mrrMicros: USD(18000),
      activeUsers: 420,
      apiCalls: 2_800_000,
      aiRequests: 48_000
    },
    {
      id: 'tnt_nordic_fin',
      name: 'NordicPay Fintech',
      planTier: 'Enterprise',
      mrrMicros: USD(12500),
      activeUsers: 210,
      apiCalls: 1_900_000,
      aiRequests: 32_000
    },
    {
      id: 'tnt_kestrel_bio',
      name: 'Kestrel BioLabs',
      planTier: 'Growth',
      mrrMicros: USD(6200),
      activeUsers: 85,
      apiCalls: 940_000,
      aiRequests: 41_000
    },
    {
      id: 'tnt_hyperprompt_ai',
      name: 'HyperPrompt Agency',
      planTier: 'Growth (Unlimited AI Legacy)',
      mrrMicros: USD(2400),
      activeUsers: 35,
      apiCalls: 1_450_000,
      aiRequests: 118_000
    },
    {
      id: 'tnt_brightcart',
      name: 'BrightCart Commerce',
      planTier: 'Pro',
      mrrMicros: USD(4500),
      activeUsers: 110,
      apiCalls: 720_000,
      aiRequests: 14_000
    }
  ];

  upsertAllocationRule(store, {
    name: 'Route OpenAI & Anthropic to AI Platform',
    priority: 10,
    match: { workloadKind: 'ai' },
    assignCostCenter: 'ai-platform'
  }, 'finops@nimbusai.io');

  upsertAllocationRule(store, {
    name: 'Route Shared K8s & NAT Gateway to Shared Platform',
    priority: 20,
    match: { resourcePrefix: 'aws:shared-' },
    assignCostCenter: 'shared-platform'
  }, 'finops@nimbusai.io');

  store.state.sharedCostPolicies = [
    {
      id: 'scp_proportional_direct',
      name: 'Proportional Direct Spend Reallocation',
      sourceCostCenter: 'shared-platform',
      strategy: 'proportional_direct_spend',
      fixedWeights: {},
      enabled: true
    }
  ];

  // Generate 14 days of deterministic FOCUS 1.0 Cloud + AI spend (2026-12-01 .. 2026-12-14)
  const focusBatch = [];
  for (let day = 1; day <= 14; day += 1) {
    const d = `2026-12-${String(day).padStart(2, '0')}`;
    const jitter = ((day * 7) % 5) - 2; // small deterministic daily variance

    // Shared K8s + NAT Gateway + Observability pool (~$140/day)
    focusBatch.push({
      lineItemId: `shared-eks-${d}`,
      ChargePeriodStart: d,
      ProviderName: 'AWS',
      ServiceName: 'AmazonEKS',
      ServiceCategory: 'Compute',
      ResourceId: 'aws:shared-eks-prod-cluster',
      ResourceName: 'Prod EKS Shared Control & Nodes',
      RegionName: 'us-east-1',
      BilledCost: (118 + jitter * 2).toFixed(2),
      EffectiveCost: (106 + jitter * 2).toFixed(2),
      PricingQuantity: 24,
      PricingUnit: 'Hrs',
      Tags: { env: 'prod', owner: 'platform-sre', cost_center: 'shared-platform' }
    });

    focusBatch.push({
      lineItemId: `shared-nat-${d}`,
      ChargePeriodStart: d,
      ProviderName: 'AWS',
      ServiceName: 'AmazonVPC-NATGateway',
      ServiceCategory: 'Networking',
      ResourceId: 'aws:shared-nat-gw-us-east-1',
      ResourceName: 'Shared NAT Gateway Egress',
      RegionName: 'us-east-1',
      BilledCost: (34 + jitter).toFixed(2),
      EffectiveCost: (34 + jitter).toFixed(2),
      PricingQuantity: 420,
      PricingUnit: 'GB',
      Tags: { env: 'prod', owner: 'platform-sre', cost_center: 'shared-platform' }
    });

    // Per-tenant Cloud DB/Compute
    focusBatch.push({
      lineItemId: `rds-acme-${d}`,
      ChargePeriodStart: d,
      ProviderName: 'AWS',
      ServiceName: 'AmazonRDS',
      ServiceCategory: 'Databases',
      ResourceId: 'arn:aws:rds:us-east-1:acme-aurora-prod',
      ResourceName: 'Aurora Postgres (Acme)',
      RegionName: 'us-east-1',
      BilledCost: (110 + jitter).toFixed(2),
      EffectiveCost: (95 + jitter).toFixed(2),
      PricingQuantity: 24,
      PricingUnit: 'Hrs',
      Tags: { env: 'prod', owner: 'data-infra', cost_center: 'data-infra', tenant: 'tnt_acme_ent' }
    });

    focusBatch.push({
      lineItemId: `rds-nordic-${d}`,
      ChargePeriodStart: d,
      ProviderName: 'AWS',
      ServiceName: 'AmazonRDS',
      ServiceCategory: 'Databases',
      ResourceId: 'arn:aws:rds:eu-west-1:nordic-aurora-prod',
      ResourceName: 'Aurora Postgres (NordicPay)',
      RegionName: 'eu-west-1',
      BilledCost: (82 + jitter).toFixed(2),
      EffectiveCost: (74 + jitter).toFixed(2),
      PricingQuantity: 24,
      PricingUnit: 'Hrs',
      Tags: { env: 'prod', owner: 'data-infra', cost_center: 'data-infra', tenant: 'tnt_nordic_fin' }
    });

    focusBatch.push({
      lineItemId: `bq-kestrel-${d}`,
      ChargePeriodStart: d,
      ProviderName: 'Google Cloud',
      ServiceName: 'BigQuery',
      ServiceCategory: 'Analytics',
      ResourceId: 'gcp:bq:kestrel-analytics',
      ResourceName: 'BigQuery Warehouse (Kestrel)',
      RegionName: 'us-central1',
      BilledCost: (68 + jitter * 2).toFixed(2),
      EffectiveCost: (68 + jitter * 2).toFixed(2),
      PricingQuantity: 12,
      PricingUnit: 'TB',
      Tags: { env: 'prod', owner: 'analytics-eng', cost_center: 'engineering', tenant: 'tnt_kestrel_bio' }
    });

    focusBatch.push({
      lineItemId: `ec2-brightcart-${d}`,
      ChargePeriodStart: d,
      ProviderName: 'AWS',
      ServiceName: 'AmazonEC2',
      ServiceCategory: 'Compute',
      ResourceId: 'i-09brightcartprod',
      ResourceName: 'EC2 Workers (BrightCart)',
      RegionName: 'us-east-1',
      BilledCost: (32 + jitter).toFixed(2),
      EffectiveCost: (28 + jitter).toFixed(2),
      PricingQuantity: 24,
      PricingUnit: 'Hrs',
      Tags: { env: 'prod', owner: 'core-eng', cost_center: 'engineering', tenant: 'tnt_brightcart' }
    });

    // Untagged orphan EC2 dev box (~$18/day) for tag hygiene & savings discovery
    focusBatch.push({
      lineItemId: `orphan-dev-${d}`,
      ChargePeriodStart: d,
      ProviderName: 'AWS',
      ServiceName: 'AmazonEC2',
      ServiceCategory: 'Compute',
      ResourceId: 'i-0orphan-gpu-sandbox-99',
      ResourceName: 'Unlabeled Sandbox Instance',
      RegionName: 'us-west-2',
      BilledCost: '18.50',
      EffectiveCost: '18.50',
      PricingQuantity: 24,
      PricingUnit: 'Hrs',
      Tags: {}
    });
  }

  ingestFocusItems(store, { items: focusBatch, format: 'focus-1.0', actorEmail: 'finops@nimbusai.io' });

  // 14 days of metered AI LLM / GPU usage across tenants (with deliberate Day-14 runaway spike for HyperPrompt!)
  for (let day = 1; day <= 14; day += 1) {
    const d = `2026-12-${String(day).padStart(2, '0')}`;
    const isSpikeDay = day === 14;

    ingestAiUsageEvent(store, {
      idempotencyKey: `seed-ai-acme-${d}`,
      chargeDate: d,
      model: 'gemini-2.5-flash',
      inputTokens: 18_000_000,
      cachedInputTokens: 6_000_000,
      outputTokens: 4_200_000,
      tenantId: 'tnt_acme_ent',
      costCenter: 'ai-platform',
      feature: 'copilot-assist'
    }, 'ai-gateway@nimbusai.io');

    ingestAiUsageEvent(store, {
      idempotencyKey: `seed-ai-nordic-${d}`,
      chargeDate: d,
      model: 'claude-3-7-sonnet',
      inputTokens: 5_500_000,
      cachedInputTokens: 2_000_000,
      outputTokens: 1_800_000,
      tenantId: 'tnt_nordic_fin',
      costCenter: 'ai-platform',
      feature: 'compliance-reviewer'
    }, 'ai-gateway@nimbusai.io');

    ingestAiUsageEvent(store, {
      idempotencyKey: `seed-ai-kestrel-${d}`,
      chargeDate: d,
      model: 'gpt-4o',
      inputTokens: 12_000_000,
      cachedInputTokens: 0,
      outputTokens: 5_500_000,
      tenantId: 'tnt_kestrel_bio',
      costCenter: 'ai-platform',
      feature: 'molecule-rag'
    }, 'ai-gateway@nimbusai.io');

    // HyperPrompt heavy legacy unlimited-AI tenant (~$150/day baseline -> $640 spike on Day 14!)
    ingestAiUsageEvent(store, {
      idempotencyKey: `seed-ai-hyperprompt-${d}`,
      chargeDate: d,
      model: 'gpt-4o',
      inputTokens: isSpikeDay ? 88_000_000 : 20_000_000,
      cachedInputTokens: 0,
      outputTokens: isSpikeDay ? 42_000_000 : 10_000_000,
      tenantId: 'tnt_hyperprompt_ai',
      costCenter: 'ai-platform',
      feature: 'autonomous-agent-loop'
    }, 'ai-gateway@nimbusai.io');
  }

  // Run initial statistical anomaly scan so Day-14 spike is immediately visible
  detectCostAnomalies(store, { actorEmail: 'finops@nimbusai.io' });

  // Budgets & Kill-Switch guardrails
  createBudget(store, {
    name: 'Global Cloud & AI Monthly Cap',
    scopeType: 'workspace',
    scopeKey: '*',
    periodMonth: '2026-12',
    limitMicros: USD(20000),
    softThresholdPct: 75,
    hardKillSwitchPct: 100,
    killSwitchEnabled: false,
    ownerEmail: 'cfo@nimbusai.io'
  }, 'cfo@nimbusai.io');

  createBudget(store, {
    name: 'AI Platform Token Budget',
    scopeType: 'cost_center',
    scopeKey: 'ai-platform',
    periodMonth: '2026-12',
    limitMicros: USD(5000),
    softThresholdPct: 80,
    hardKillSwitchPct: 100,
    killSwitchEnabled: true,
    ownerEmail: 'ai-lead@nimbusai.io'
  }, 'finops@nimbusai.io');

  createBudget(store, {
    name: 'HyperPrompt Tenant AI Hard Cap',
    scopeType: 'tenant',
    scopeKey: 'tnt_hyperprompt_ai',
    periodMonth: '2026-12',
    limitMicros: USD(2000),
    softThresholdPct: 75,
    hardKillSwitchPct: 100,
    killSwitchEnabled: true,
    ownerEmail: 'eng-owner@nimbusai.io'
  }, 'finops@nimbusai.io');

  createBudget(store, {
    name: 'Data Infrastructure Monthly Budget',
    scopeType: 'cost_center',
    scopeKey: 'data-infra',
    periodMonth: '2026-12',
    limitMicros: USD(4500),
    softThresholdPct: 80,
    hardKillSwitchPct: 100,
    killSwitchEnabled: true,
    ownerEmail: 'data-lead@nimbusai.io'
  }, 'finops@nimbusai.io');

  // Rightsizing & AI optimization savings ledger (1 verified FFSV1, 1 implemented, 1 proposed)
  const sav1 = createSavingsRecommendation(store, {
    title: 'Migrate Aurora Read Replicas to Graviton4 r7g + 1-Yr Savings Plan',
    category: 'commitment_sp',
    provider: 'AWS',
    resourceId: 'arn:aws:rds:us-east-1:acme-aurora-prod',
    costCenter: 'data-infra',
    estimatedMonthlySavingsMicros: USD(840),
    effort: 'LOW'
  }, 'finops@nimbusai.io');
  markSavingsImplemented(store, sav1.id, {
    implementerEmail: 'sre-lead@nimbusai.io',
    notes: 'Switched db.r6i.2xlarge -> db.r7g.2xlarge and applied 1-yr Compute SP'
  });
  verifySavingsRealized(store, sav1.id, {
    verifierEmail: 'cfo@nimbusai.io',
    realizedMonthlySavingsMicros: USD(865),
    verificationNotes: 'Verified 21.4% net hourly effective cost reduction in CUR'
  });

  const sav2 = createSavingsRecommendation(store, {
    title: 'Enable Prompt Caching on Kestrel BioLabs Molecule RAG System Prompts',
    category: 'prompt_caching',
    provider: 'OpenAI',
    resourceId: 'ai:gpt-4o:molecule-rag',
    costCenter: 'ai-platform',
    estimatedMonthlySavingsMicros: USD(490),
    effort: 'LOW'
  }, 'finops@nimbusai.io');
  markSavingsImplemented(store, sav2.id, {
    implementerEmail: 'ml-eng@nimbusai.io',
    notes: 'Pinned static 14k-token system instructions for prefix cache hits'
  });

  createSavingsRecommendation(store, {
    title: 'Throttle HyperPrompt Legacy Unlimited-AI Plan or Route to gpt-4o-mini',
    category: 'ai_model_routing',
    provider: 'OpenAI',
    resourceId: 'ai:gpt-4o:autonomous-agent-loop',
    costCenter: 'ai-platform',
    estimatedMonthlySavingsMicros: USD(1650),
    effort: 'MEDIUM'
  }, 'finops@nimbusai.io');

  // Encrypted AWS EDP commitment document in AES-256-GCM vault
  storeVaultDocument(store, {
    title: 'AWS Enterprise Discount Program (EDP) 2026-2028 Addendum',
    docType: 'edp_contract',
    provider: 'AWS',
    commitmentAnnualMicros: USD(250000),
    expiresOn: '2028-12-31',
    content: JSON.stringify({
      agreementId: 'AWS-EDP-2026-NIMBUS-001',
      tierDiscountPct: 14.5,
      annualMinimumUsd: 250000,
      eligibleServices: ['AmazonEC2', 'AmazonRDS', 'AmazonEKS', 'AmazonBedrock', 'AmazonS3'],
      privatePricingNote: 'CONFIDENTIAL — CFO & FinOps Eyes Only'
    }, null, 2)
  }, 'cfo@nimbusai.io');

  // Default PIN-gated Showback Portal for Acme Global Corp (PIN: 4488)
  const portalId = randomId('shp');
  const signed = signToken({
    portalId,
    scopeType: 'tenant',
    scopeKey: 'tnt_acme_ent',
    label: 'Acme Global Corp — Monthly Cloud & AI Showback'
  }, store.state.workspace.portalSigningSecret, 86400 * 30, 'FFSP1');

  store.state.portals.push({
    id: portalId,
    label: 'Acme Global Corp — Monthly Cloud & AI Showback',
    scopeType: 'tenant',
    scopeKey: 'tnt_acme_ent',
    jti: signed.payload.jti,
    token: signed.token,
    pinRequired: true,
    pinHash: hashPin('4488'),
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    revoked: false,
    createdBy: 'finops@nimbusai.io',
    createdAt: new Date().toISOString()
  });

  store.save();
  return { seeded: true, keys: demoKeys, demoPortalToken: signed.token, demoPortalPin: '4488' };
}

module.exports = { seedWorkspace };
