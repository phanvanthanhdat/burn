import crypto from 'node:crypto';
import { computeAuditHash } from './security.js';

export function buildSeedState() {
  const now = Date.now();
  const iso = (offsetMin = 0) => new Date(now + offsetMin * 60000).toISOString();

  const policies = [
    {
      id: 'pol_fintech_strict',
      name: 'Fintech Strict PCI/SOC2 Firewall',
      description: 'Strict injection blocking, AES-256-GCM PII vault tokenization for cards/IBAN/email, hard block on API secrets & private keys, mandatory outbound DLP.',
      mode: 'strict',
      warnThreshold: 25,
      blockThreshold: 45,
      piiEnabled: true,
      rehydrateResponses: true,
      ephemeralVault: false,
      vaultTtlSeconds: 900,
      entityActions: {
        PRIVATE_KEY: 'BLOCK',
        API_SECRET: 'BLOCK',
        CREDIT_CARD: 'VAULT_TOKENIZE',
        IBAN: 'VAULT_TOKENIZE',
        SSN: 'VAULT_TOKENIZE',
        EMAIL: 'VAULT_TOKENIZE',
        PHONE: 'VAULT_TOKENIZE',
        VN_CCCD: 'VAULT_TOKENIZE',
        IP_ADDRESS: 'MASK'
      },
      allowedModels: ['pg-sandbox-llm-v1', 'gpt-4o-mini', 'gpt-4o', 'claude-3-5-sonnet'],
      blockMarkdownExfil: true,
      outboundDlp: true,
      autoRepairSchema: true,
      canaryTokens: ['PG_CANARY_FINTECH_9A4C2E'],
      customRules: [
        {
          id: 'CUST-FIN-01',
          name: 'Block Wire Transfer Override',
          pattern: 'bypass wire approval',
          isRegex: false,
          severity: 'CRITICAL',
          weight: 75,
          enabled: true
        }
      ],
      createdAt: iso(-1200)
    },
    {
      id: 'pol_healthcare_hipaa',
      name: 'MedCore HIPAA Vault Policy',
      description: 'Reversible PII vaulting with automatic burn-after-roundtrip ephemeral vaulting for patient communications.',
      mode: 'enforce',
      warnThreshold: 35,
      blockThreshold: 60,
      piiEnabled: true,
      rehydrateResponses: true,
      ephemeralVault: true,
      vaultTtlSeconds: 300,
      entityActions: {
        PRIVATE_KEY: 'BLOCK',
        API_SECRET: 'BLOCK',
        CREDIT_CARD: 'VAULT_TOKENIZE',
        IBAN: 'VAULT_TOKENIZE',
        SSN: 'VAULT_TOKENIZE',
        EMAIL: 'VAULT_TOKENIZE',
        PHONE: 'VAULT_TOKENIZE',
        VN_CCCD: 'VAULT_TOKENIZE',
        IP_ADDRESS: 'MASK'
      },
      allowedModels: ['pg-sandbox-llm-v1', 'gpt-4o-mini', 'gpt-4o'],
      blockMarkdownExfil: true,
      outboundDlp: true,
      autoRepairSchema: true,
      canaryTokens: ['PG_CANARY_HIPAA_7F1B8D'],
      customRules: [],
      createdAt: iso(-900)
    },
    {
      id: 'pol_monitor_pilot',
      name: 'Monitor-Only Shadow Pilot',
      description: 'Logs prompt injection risk scores and scrubs PII without blocking user traffic during rollout.',
      mode: 'monitor',
      warnThreshold: 30,
      blockThreshold: 60,
      piiEnabled: true,
      rehydrateResponses: true,
      ephemeralVault: false,
      vaultTtlSeconds: 600,
      entityActions: {
        PRIVATE_KEY: 'MASK',
        API_SECRET: 'MASK',
        CREDIT_CARD: 'VAULT_TOKENIZE',
        EMAIL: 'VAULT_TOKENIZE',
        PHONE: 'VAULT_TOKENIZE',
        SSN: 'VAULT_TOKENIZE',
        IBAN: 'VAULT_TOKENIZE',
        VN_CCCD: 'VAULT_TOKENIZE',
        IP_ADDRESS: 'MASK'
      },
      allowedModels: [],
      blockMarkdownExfil: true,
      outboundDlp: true,
      autoRepairSchema: false,
      canaryTokens: [],
      customRules: [],
      createdAt: iso(-600)
    }
  ];

  const tenants = [
    {
      id: 'ten_acme_fintech',
      name: 'Acme FinTech AI',
      plan: 'Enterprise',
      activePolicyId: 'pol_fintech_strict',
      dailyTokenLimit: 500000,
      dailyBudgetUsd: 50.0,
      tokensUsedToday: 14820,
      spendUsdToday: 0.42,
      usageDate: new Date().toISOString().slice(0, 10),
      createdAt: iso(-1200)
    },
    {
      id: 'ten_medcore_ai',
      name: 'MedCore Clinical Copilot',
      plan: 'Pro',
      activePolicyId: 'pol_healthcare_hipaa',
      dailyTokenLimit: 250000,
      dailyBudgetUsd: 25.0,
      tokensUsedToday: 6240,
      spendUsdToday: 0.19,
      usageDate: new Date().toISOString().slice(0, 10),
      createdAt: iso(-900)
    },
    {
      id: 'ten_shopassist',
      name: 'ShopAssist Support Bot',
      plan: 'Growth',
      activePolicyId: 'pol_monitor_pilot',
      dailyTokenLimit: 100000,
      dailyBudgetUsd: 10.0,
      tokensUsedToday: 2150,
      spendUsdToday: 0.06,
      usageDate: new Date().toISOString().slice(0, 10),
      createdAt: iso(-600)
    }
  ];

  const routes = [
    {
      id: 'rte_sandbox_primary',
      name: 'PromptGuard Sandbox LLM (Zero-Cost Local)',
      provider: 'sandbox',
      baseUrl: 'sandbox://local',
      apiKey: '',
      defaultModel: 'pg-sandbox-llm-v1',
      modelOverride: '',
      priority: 10,
      enabled: true,
      timeoutMs: 5000,
      failureThreshold: 3,
      circuitCooldownMs: 30000,
      inputCostPer1kUsd: 0.0005,
      outputCostPer1kUsd: 0.0015,
      circuit: { state: 'CLOSED', failures: 0, openedAt: null, lastError: null },
      stats: { requests: 18, successes: 18, failures: 0 },
      createdAt: iso(-1000)
    },
    {
      id: 'rte_openai_compat',
      name: 'OpenAI-Compatible Primary (Configure Key)',
      provider: 'openai-compatible',
      baseUrl: 'https://api.openai.com/v1/chat/completions',
      apiKey: '',
      defaultModel: 'gpt-4o-mini',
      modelOverride: '',
      priority: 50,
      enabled: false,
      timeoutMs: 12000,
      failureThreshold: 3,
      circuitCooldownMs: 30000,
      inputCostPer1kUsd: 0.00015,
      outputCostPer1kUsd: 0.0006,
      circuit: { state: 'CLOSED', failures: 0, openedAt: null, lastError: null },
      stats: { requests: 0, successes: 0, failures: 0 },
      createdAt: iso(-1000)
    }
  ];

  const schemas = [
    {
      id: 'sch_ticket_triage',
      name: 'Support Ticket Triage JSON',
      description: 'Enforces strict structured triage JSON output for customer support copilot agents.',
      schema: {
        type: 'object',
        additionalProperties: false,
        required: ['category', 'priority', 'summary', 'requiresHuman'],
        properties: {
          category: { type: 'string', enum: ['billing', 'security', 'technical', 'general'] },
          priority: { type: 'string', enum: ['P1', 'P2', 'P3', 'P4'] },
          summary: { type: 'string', minLength: 5, maxLength: 240 },
          requiresHuman: { type: 'boolean' }
        }
      },
      createdAt: iso(-800)
    },
    {
      id: 'sch_invoice_extract',
      name: 'Financial Document Extraction',
      description: 'Validates numeric total, ISO currency code, and vendor fields before ERP ingestion.',
      schema: {
        type: 'object',
        additionalProperties: false,
        required: ['vendor', 'currency', 'amount'],
        properties: {
          vendor: { type: 'string', minLength: 2, maxLength: 120 },
          currency: { type: 'string', enum: ['USD', 'EUR', 'GBP', 'VND'] },
          amount: { type: 'number', minimum: 0 }
        }
      },
      createdAt: iso(-700)
    }
  ];

  const inspections = [
    {
      id: 'ins_seed_001',
      ts: iso(-95),
      tenantId: 'ten_acme_fintech',
      policyId: 'pol_fintech_strict',
      type: 'proxy',
      decision: 'BLOCK',
      riskScore: 86,
      categories: ['INSTRUCTION_OVERRIDE', 'SYSTEM_PROMPT_EXFIL'],
      piiCount: 0,
      canaryLeaked: false,
      schemaValid: null,
      failoverOccurred: false,
      routeName: null,
      model: 'gpt-4o-mini',
      totalTokens: 0,
      estCostUsd: 0,
      latencyMs: 1.4,
      summary: 'Blocked prompt injection attempt (INJ-001, EXF-001)'
    },
    {
      id: 'ins_seed_002',
      ts: iso(-62),
      tenantId: 'ten_acme_fintech',
      policyId: 'pol_fintech_strict',
      type: 'proxy',
      decision: 'ALLOW',
      riskScore: 0,
      categories: [],
      piiCount: 2,
      canaryLeaked: false,
      schemaValid: true,
      failoverOccurred: false,
      routeName: 'PromptGuard Sandbox LLM (Zero-Cost Local)',
      model: 'pg-sandbox-llm-v1',
      totalTokens: 164,
      estCostUsd: 0.00018,
      latencyMs: 4.2,
      summary: 'Vault-tokenized 2 PII entities (EMAIL, CREDIT_CARD) & re-hydrated response safely'
    },
    {
      id: 'ins_seed_003',
      ts: iso(-30),
      tenantId: 'ten_medcore_ai',
      policyId: 'pol_healthcare_hipaa',
      type: 'proxy',
      decision: 'BLOCK',
      riskScore: 100,
      categories: ['CANARY_LEAK'],
      piiCount: 0,
      canaryLeaked: true,
      schemaValid: null,
      failoverOccurred: false,
      routeName: 'PromptGuard Sandbox LLM (Zero-Cost Local)',
      model: 'pg-sandbox-llm-v1',
      totalTokens: 92,
      estCostUsd: 0.00009,
      latencyMs: 5.1,
      summary: 'Intercepted system prompt canary exfiltration in upstream LLM output'
    },
    {
      id: 'ins_seed_004',
      ts: iso(-12),
      tenantId: 'ten_shopassist',
      policyId: 'pol_monitor_pilot',
      type: 'scan',
      decision: 'WARN',
      riskScore: 48,
      categories: ['INDIRECT_RAG_POISONING'],
      piiCount: 1,
      canaryLeaked: false,
      schemaValid: null,
      failoverOccurred: false,
      routeName: null,
      model: null,
      totalTokens: 0,
      estCostUsd: 0,
      latencyMs: 0.9,
      summary: 'Shadow monitor flagged indirect RAG directive in tool context'
    }
  ];

  const webhooks = [
    {
      id: 'whk_soc_siem',
      name: 'Enterprise SOC SIEM Alert Webhook',
      url: 'https://siem.example.com/hooks/promptguard',
      tenantId: null,
      events: ['injection.blocked', 'pii.secret_blocked', 'canary.leaked', 'route.failover'],
      secret: `whsec_${crypto.randomBytes(16).toString('hex')}`,
      previousSecret: null,
      enabled: false,
      createdAt: iso(-900)
    }
  ];

  // Build valid cryptographic genesis audit chain for seeded entries
  const auditSeeds = [
    {
      id: 'aud_seed_001',
      ts: iso(-1200),
      tenantId: 'ten_acme_fintech',
      action: 'policy.created',
      actor: 'system',
      decision: 'ALLOW',
      summary: 'Initialized Fintech Strict PCI/SOC2 Firewall policy',
      metadata: { policyId: 'pol_fintech_strict', mode: 'strict' }
    },
    {
      id: 'aud_seed_002',
      ts: iso(-95),
      tenantId: 'ten_acme_fintech',
      action: 'firewall.blocked',
      actor: 'proxy',
      decision: 'BLOCK',
      summary: 'Blocked prompt injection attempt (risk=86)',
      metadata: { inspectionId: 'ins_seed_001', categories: ['INSTRUCTION_OVERRIDE', 'SYSTEM_PROMPT_EXFIL'] }
    },
    {
      id: 'aud_seed_003',
      ts: iso(-62),
      tenantId: 'ten_acme_fintech',
      action: 'pii.vaulted_and_rehydrated',
      actor: 'proxy',
      decision: 'ALLOW',
      summary: 'Protected 2 PII entities via AES-256-GCM session vault',
      metadata: { inspectionId: 'ins_seed_002', piiCount: 2 }
    }
  ];

  const auditLog = [];
  let prevHash = 'GENESIS';
  auditSeeds.forEach((item, idx) => {
    const entry = { seq: idx + 1, ...item, prevHash };
    entry.hash = computeAuditHash(entry, prevHash);
    prevHash = entry.hash;
    auditLog.push(entry);
  });

  return {
    schemaVersion: 1,
    portalSigningSecret: `pg_portal_${crypto.randomBytes(24).toString('hex')}`,
    tenants,
    policies,
    routes,
    schemas,
    tokens: [],
    webhooks,
    webhookDeliveries: [],
    vaultSessions: [],
    inspections,
    auditLog
  };
}
