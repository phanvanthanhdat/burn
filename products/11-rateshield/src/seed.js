export function seedDemoData(store) {
  // 1. Commercial Plans
  store.upsertPlan({
    id: 'starter',
    name: 'Starter API',
    monthlyPriceUsd: 39,
    includedMonthlyCredits: 500,
    monthlyQuotaCredits: 500,
    overagePolicy: 'hard_block',
    overageCapCredits: 0,
    overagePricePer1kCreditsUsd: 0,
    defaultRpm: 60,
    defaultConcurrency: 5
  }, 'seed');

  store.upsertPlan({
    id: 'growth-ai',
    name: 'Growth AI',
    monthlyPriceUsd: 149,
    includedMonthlyCredits: 5000,
    monthlyQuotaCredits: 5000,
    overagePolicy: 'soft_overage',
    overageCapCredits: 1000,
    overagePricePer1kCreditsUsd: 25,
    defaultRpm: 300,
    defaultConcurrency: 25
  }, 'seed');

  store.upsertPlan({
    id: 'enterprise-scale',
    name: 'Enterprise Scale',
    monthlyPriceUsd: 499,
    includedMonthlyCredits: 25000,
    monthlyQuotaCredits: 25000,
    overagePolicy: 'soft_overage',
    overageCapCredits: 10000,
    overagePricePer1kCreditsUsd: 18,
    defaultRpm: 1500,
    defaultConcurrency: 100
  }, 'seed');

  // 2. Demo AI SaaS Tenants
  store.upsertTenant({
    id: 'acme-ai',
    name: 'Acme AI Copilot',
    planId: 'enterprise-scale',
    email: 'billing@acme-ai.example',
    lowBalanceThresholdCredits: 1000
  }, 'seed');

  store.upsertTenant({
    id: 'novachat-labs',
    name: 'NovaChat Labs',
    planId: 'growth-ai',
    email: 'ops@novachat.example',
    lowBalanceThresholdCredits: 500
  }, 'seed');

  store.upsertTenant({
    id: 'finpulse-api',
    name: 'FinPulse Analytics',
    planId: 'growth-ai',
    email: 'platform@finpulse.example',
    lowBalanceThresholdCredits: 400
  }, 'seed');

  store.upsertTenant({
    id: 'indie-dev',
    name: 'Indie Dev Studio',
    planId: 'starter',
    email: 'founder@indiedev.example',
    lowBalanceThresholdCredits: 50
  }, 'seed');

  // 3. Multi-Algorithm Rate Limit Policies
  store.upsertPolicy({
    id: 'pol-global-burst',
    name: 'Global Burst Shield (Token Bucket)',
    scope: 'global',
    resourcePattern: '/v1/*',
    algorithm: 'token_bucket',
    limit: 120,
    burst: 180,
    windowSec: 60,
    priority: 10
  }, 'seed');

  store.upsertPolicy({
    id: 'pol-starter-rpm',
    name: 'Starter Plan Sliding Window',
    scope: 'plan',
    planId: 'starter',
    resourcePattern: '*',
    algorithm: 'sliding_window',
    limit: 60,
    windowSec: 60,
    priority: 20
  }, 'seed');

  store.upsertPolicy({
    id: 'pol-growth-llm-conc',
    name: 'Growth AI Streaming Concurrency',
    scope: 'plan',
    planId: 'growth-ai',
    resourcePattern: '/v1/chat/*',
    algorithm: 'concurrency',
    limit: 25,
    leaseTtlSec: 90,
    priority: 30
  }, 'seed');

  store.upsertPolicy({
    id: 'pol-ent-fixed',
    name: 'Enterprise High-Throughput Window',
    scope: 'plan',
    planId: 'enterprise-scale',
    resourcePattern: '*',
    algorithm: 'fixed_window',
    limit: 1500,
    windowSec: 60,
    priority: 25
  }, 'seed');

  // 4. Prepaid Credit Grants (Expiring Monthly Grants + Non-Expiring Paid Top-Ups)
  const in14Days = new Date(Date.now() + 14 * 86400_000).toISOString();
  const in30Days = new Date(Date.now() + 30 * 86400_000).toISOString();

  store.walletEngine.grantCredits({
    tenantId: 'acme-ai',
    credits: 5000,
    source: 'monthly_grant',
    expiresAt: in30Days,
    idempotencyKey: 'seed-acme-monthly',
    description: 'Enterprise monthly included credit grant'
  });
  store.walletEngine.grantCredits({
    tenantId: 'acme-ai',
    credits: 20000,
    source: 'paid',
    idempotencyKey: 'seed-acme-topup',
    reference: 'INV-2026-1001',
    description: 'Prepaid Enterprise credit pack top-up'
  });

  store.walletEngine.grantCredits({
    tenantId: 'novachat-labs',
    credits: 1500,
    source: 'promo',
    expiresAt: in14Days,
    idempotencyKey: 'seed-nova-promo',
    description: 'Launch partner promotional credits'
  });
  store.walletEngine.grantCredits({
    tenantId: 'novachat-labs',
    credits: 3500,
    source: 'paid',
    idempotencyKey: 'seed-nova-paid',
    reference: 'INV-2026-1002',
    description: 'Growth AI prepaid top-up'
  });

  store.walletEngine.grantCredits({
    tenantId: 'finpulse-api',
    credits: 2400,
    source: 'paid',
    idempotencyKey: 'seed-finpulse-paid',
    reference: 'INV-2026-1003',
    description: 'Growth AI prepaid wallet funding'
  });

  store.walletEngine.grantCredits({
    tenantId: 'indie-dev',
    credits: 500,
    source: 'monthly_grant',
    expiresAt: in30Days,
    idempotencyKey: 'seed-indie-monthly',
    description: 'Starter plan monthly included credits'
  });

  // 5. Realistic Metered AI Usage History
  const sampleUsage = [
    { tenantId: 'acme-ai', metric: 'llm_input_tokens', quantity: 240_000, key: 'seed-u-1' },
    { tenantId: 'acme-ai', metric: 'llm_output_tokens', quantity: 85_000, key: 'seed-u-2' },
    { tenantId: 'acme-ai', metric: 'api_requests', quantity: 4200, key: 'seed-u-3' },
    { tenantId: 'novachat-labs', metric: 'llm_input_tokens', quantity: 180_000, key: 'seed-u-4' },
    { tenantId: 'novachat-labs', metric: 'llm_output_tokens', quantity: 62_000, key: 'seed-u-5' },
    { tenantId: 'novachat-labs', metric: 'image_generations', quantity: 24, key: 'seed-u-6' },
    { tenantId: 'finpulse-api', metric: 'api_requests', quantity: 6800, key: 'seed-u-7' },
    { tenantId: 'indie-dev', metric: 'llm_input_tokens', quantity: 45_000, key: 'seed-u-8' },
    { tenantId: 'indie-dev', metric: 'llm_output_tokens', quantity: 15_000, key: 'seed-u-9' }
  ];

  for (const u of sampleUsage) {
    const t = store.getTenant(u.tenantId);
    const plan = store.getPlan(t.planId);
    store.meteringEngine.recordUsage({
      tenantId: u.tenantId,
      metric: u.metric,
      quantity: u.quantity,
      idempotencyKey: u.key,
      walletEngine: store.walletEngine,
      debitWallet: true,
      monthlyQuotaCredits: plan?.monthlyQuotaCredits || null,
      metadata: { seeded: true }
    });
  }

  // 6. Sample Decision History
  store.recordDecision({
    tenantId: 'acme-ai',
    identifier: 'key_acme_prod',
    resource: '/v1/chat/completions',
    cost: 1,
    allowed: true,
    limitingPolicy: { policyName: 'Global Burst Shield (Token Bucket)', algorithm: 'token_bucket', limit: 180, remaining: 179 }
  });
  store.recordDecision({
    tenantId: 'novachat-labs',
    identifier: 'key_nova_agent',
    resource: '/v1/chat/stream',
    cost: 1,
    allowed: true,
    limitingPolicy: { policyName: 'Growth AI Streaming Concurrency', algorithm: 'concurrency', limit: 25, remaining: 24 }
  });
}
