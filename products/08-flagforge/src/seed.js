import { sha256Hex } from './security.js';
import { appendAuditEntry } from './audit-chain.js';

/**
 * Generates realistic B2B SaaS seed data so FlagForge Operations Studio is immediately rich,
 * testable, and ready for commercial demos out of the box.
 */
export function createSeedState() {
  const now = new Date().toISOString();
  const staleDate = new Date(Date.now() - 45 * 86_400_000).toISOString();

  const environments = [
    { key: 'production', name: 'Production', color: '#ef4444', globalKillSwitch: false, createdAt: now },
    { key: 'staging', name: 'Staging', color: '#f59e0b', globalKillSwitch: false, createdAt: now },
    { key: 'development', name: 'Development', color: '#10b981', globalKillSwitch: false, createdAt: now }
  ];

  const segments = [
    {
      key: 'beta-testers',
      name: 'Internal & VIP Beta Testers',
      description: 'QA engineers and early-access design partner accounts.',
      salt: 'seg-beta-v1',
      includedKeys: ['user-qa-01', 'user-cto-demo', 'user-vip-99'],
      excludedKeys: ['user-blocked-01'],
      rules: [
        {
          id: 'seg-rule-1',
          clauses: [{ attribute: 'email', op: 'ends_with', values: ['@flagforge.dev', '@acme-partner.io'] }]
        }
      ],
      createdAt: now,
      updatedAt: now
    },
    {
      key: 'enterprise-orgs',
      name: 'Enterprise Plan Tenants',
      description: 'Customers on enterprise or annual scale plans with app >= 2.4.0.',
      salt: 'seg-ent-v1',
      includedKeys: [],
      excludedKeys: [],
      rules: [
        {
          id: 'seg-rule-ent',
          clauses: [
            { attribute: 'org.plan', op: 'in', values: ['enterprise', 'scale'] },
            { attribute: 'device.appVersion', op: 'semver_gte', values: ['2.4.0'] }
          ]
        }
      ],
      createdAt: now,
      updatedAt: now
    }
  ];

  const flags = [
    {
      key: 'ai-copilot-sidebar',
      name: 'AI Copilot Workspace Sidebar',
      description: 'Progressive canary rollout of the contextual AI assistant panel with tenant-sticky bucketing.',
      type: 'boolean',
      tags: ['ai', 'canary', 'core'],
      temporary: true,
      clientSideAvailable: true,
      salt: 'ff-copilot-2026',
      offVariation: 'off',
      variations: [
        { key: 'on', name: 'Enabled', value: true },
        { key: 'off', name: 'Disabled', value: false }
      ],
      version: 2,
      revisions: [],
      environments: {
        production: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [],
          targets: [{ variationKey: 'on', values: ['user-qa-01'] }],
          rules: [
            {
              id: 'rule-beta',
              name: 'Enable for Beta Testers Segment',
              clauses: [{ op: 'segment_match', values: ['beta-testers'] }],
              variationKey: 'on'
            },
            {
              id: 'rule-ent-canary',
              name: 'Enterprise 50% Org-Sticky Canary',
              clauses: [{ op: 'segment_match', values: ['enterprise-orgs'] }],
              rollout: {
                bucketBy: 'org.id',
                variations: [
                  { variationKey: 'on', weight: 5000 },
                  { variationKey: 'off', weight: 5000 }
                ]
              }
            }
          ],
          fallthrough: {
            rollout: {
              bucketBy: 'key',
              variations: [
                { variationKey: 'on', weight: 1500 },
                { variationKey: 'off', weight: 8500 }
              ]
            }
          }
        },
        staging: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'on' }
        },
        development: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'on' }
        }
      },
      createdAt: now,
      updatedAt: now
    },
    {
      key: 'checkout-flow-experiment',
      name: 'Checkout UX Layout A/B Test',
      description: '50/50 split test comparing classic 3-step checkout vs streamlined 1-page express checkout.',
      type: 'string',
      tags: ['growth', 'experiment', 'checkout'],
      temporary: true,
      clientSideAvailable: true,
      salt: 'ff-checkout-exp-1',
      offVariation: 'classic',
      variations: [
        { key: 'classic', name: 'Classic 3-Step', value: 'classic-3step' },
        { key: 'express', name: 'Express 1-Page', value: 'express-1page' }
      ],
      version: 1,
      revisions: [],
      environments: {
        production: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'classic',
          trackEvents: true,
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: {
            inExperiment: true,
            rollout: {
              bucketBy: 'key',
              variations: [
                { variationKey: 'classic', weight: 5000 },
                { variationKey: 'express', weight: 5000 }
              ]
            }
          }
        },
        staging: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'classic',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'express' }
        },
        development: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'classic',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'express' }
        }
      },
      createdAt: now,
      updatedAt: now
    },
    {
      key: 'ai-copilot-voice-mode',
      name: 'AI Copilot Realtime Voice Mode',
      description: 'Requires ai-copilot-sidebar=on prerequisite before enabling low-latency voice controls.',
      type: 'boolean',
      tags: ['ai', 'voice', 'prerequisite'],
      temporary: true,
      clientSideAvailable: true,
      salt: 'ff-voice-mode',
      offVariation: 'off',
      variations: [
        { key: 'on', name: 'Enabled', value: true },
        { key: 'off', name: 'Disabled', value: false }
      ],
      version: 1,
      revisions: [],
      environments: {
        production: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [{ flagKey: 'ai-copilot-sidebar', variationKey: 'on' }],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'on' }
        },
        staging: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [{ flagKey: 'ai-copilot-sidebar', variationKey: 'on' }],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'on' }
        },
        development: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'on' }
        }
      },
      createdAt: now,
      updatedAt: now
    },
    {
      key: 'billing-engine-v2-config',
      name: 'Server-Only Billing Engine Config',
      description: 'Internal backend JSON tuning config (NEVER exposed to browser ff_pub_ keys).',
      type: 'json',
      tags: ['backend', 'billing', 'internal'],
      temporary: false,
      clientSideAvailable: false,
      salt: 'ff-billing-v2',
      offVariation: 'legacy',
      variations: [
        { key: 'legacy', name: 'Legacy Stripe v1', value: { maxRetries: 2, provider: 'stripe-v1', batchSize: 50 } },
        { key: 'turbo', name: 'Turbo Async v2', value: { maxRetries: 5, provider: 'stripe-v2', batchSize: 250 } }
      ],
      version: 1,
      revisions: [],
      environments: {
        production: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'legacy',
          prerequisites: [],
          targets: [],
          rules: [
            {
              id: 'rule-high-vol',
              name: 'High-Volume Accounts (>500 seats)',
              clauses: [{ attribute: 'org.seats', op: 'gte', values: [500] }],
              variationKey: 'turbo'
            }
          ],
          fallthrough: { variationKey: 'legacy' }
        },
        staging: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'legacy',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'turbo' }
        },
        development: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'legacy',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'turbo' }
        }
      },
      createdAt: now,
      updatedAt: now
    },
    {
      key: 'legacy-holiday-banner-2025',
      name: 'Legacy Holiday Promo Banner (Stale Candidate)',
      description: 'Old seasonal banner left at 100% enabled for >45 days — surfaced by Stale Flag Detector.',
      type: 'boolean',
      tags: ['marketing', 'cleanup'],
      temporary: true,
      clientSideAvailable: true,
      salt: 'ff-holiday-2025',
      offVariation: 'off',
      variations: [
        { key: 'on', name: 'Show Banner', value: true },
        { key: 'off', name: 'Hidden', value: false }
      ],
      version: 1,
      revisions: [],
      environments: {
        production: {
          enabled: true,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'on' }
        },
        staging: {
          enabled: false,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'off' }
        },
        development: {
          enabled: false,
          killSwitchActive: false,
          killSwitchReason: '',
          offVariation: 'off',
          prerequisites: [],
          targets: [],
          rules: [],
          fallthrough: { variationKey: 'off' }
        }
      },
      createdAt: staleDate,
      updatedAt: staleDate
    }
  ];

  // Seed realistic A/B experiment with statistically significant lift for demo visibility
  const expId = 'exp_checkout_express_q4';
  const experiments = [
    {
      id: expId,
      name: 'Express 1-Page Checkout Conversion Lift',
      flagKey: 'checkout-flow-experiment',
      environment: 'production',
      metricKey: 'checkout_completed',
      controlVariation: 'classic',
      variations: ['classic', 'express'],
      expectedWeights: { classic: 5000, express: 5000 },
      confidenceLevel: 0.95,
      minSampleSize: 50,
      status: 'RUNNING',
      winnerVariation: null,
      createdAt: now,
      updatedAt: now
    }
  ];

  const exposures = [];
  const conversions = [];
  for (let i = 1; i <= 240; i++) {
    const varKey = i % 2 === 0 ? 'express' : 'classic';
    const ctxKey = `demo-shopper-${i}`;
    exposures.push({ experimentId: expId, flagKey: 'checkout-flow-experiment', environment: 'production', contextKey: ctxKey, variationKey: varKey, timestamp: now });
    // classic: ~12.5% conversion (15/120), express: ~25.0% conversion (30/120) -> clear significant win!
    const converted = varKey === 'classic' ? i % 16 === 1 : i % 8 === 0;
    if (converted) {
      conversions.push({
        experimentId: expId,
        flagKey: 'checkout-flow-experiment',
        environment: 'production',
        contextKey: ctxKey,
        variationKey: varKey,
        metricKey: 'checkout_completed',
        value: varKey === 'express' ? 99 : 89,
        timestamp: now
      });
    }
  }

  // Default demo SDK keys (hashes stored, plaintext shown once on creation; deterministic demo keys documented in README)
  const demoServerSdkKey = 'ff_sdk_demo_prod_server_9f8a7b6c5d4e3f2a1b0c9d8e';
  const demoClientPubKey = 'ff_pub_demo_prod_client_1a2b3c4d5e6f7a8b9c0d1e2f';
  const sdkKeys = [
    {
      id: 'key_prod_server',
      name: 'Production Backend SDK',
      type: 'server',
      environment: 'production',
      prefix: demoServerSdkKey.slice(0, 14),
      keyHash: sha256Hex(demoServerSdkKey),
      createdAt: now,
      lastUsedAt: null,
      usageCount: 0,
      revokedAt: null
    },
    {
      id: 'key_prod_client',
      name: 'Production Browser Client Key',
      type: 'client',
      environment: 'production',
      prefix: demoClientPubKey.slice(0, 14),
      keyHash: sha256Hex(demoClientPubKey),
      createdAt: now,
      lastUsedAt: null,
      usageCount: 0,
      revokedAt: null
    }
  ];

  const auditChain = [];
  appendAuditEntry(auditChain, {
    actor: 'system',
    action: 'workspace.initialized',
    resourceType: 'system',
    resourceId: 'flagforge',
    details: { seededFlags: flags.length, seededSegments: segments.length, seededExperiments: experiments.length }
  });

  return {
    version: 1,
    environments,
    flags,
    segments,
    experiments,
    exposures,
    conversions,
    sdkKeys,
    webhooks: [],
    webhookDeliveries: [],
    evaluationCounts: {
      'production:ai-copilot-sidebar': 1420,
      'production:checkout-flow-experiment': 240,
      'production:billing-engine-v2-config': 580
    },
    totalEvaluations: 2240,
    auditChain
  };
}
