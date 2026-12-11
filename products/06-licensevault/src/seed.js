import crypto from 'node:crypto';
import {
  generateEd25519KeyPair,
  generateLicenseKey,
  hashLicenseKey,
  maskLicenseKey,
  normalizeMachineFingerprint
} from './crypto-engine.js';
import { appendAuditEntry } from './audit-chain.js';

export function buildSeedState(nowMs = Date.now()) {
  const nowIso = new Date(nowMs).toISOString();
  const daysFromNow = (d) => new Date(nowMs + d * 86400 * 1000).toISOString();
  const minsAgo = (m) => new Date(nowMs - m * 60 * 1000).toISOString();

  // Dogfood our AI Product Factory commercial products with real native Ed25519 keypairs
  const prodAgentGate = {
    id: 'prod_agentgate',
    slug: 'agentgate-enterprise',
    name: 'AgentGate Enterprise',
    description: 'Human-in-the-Loop AI Agent Approval, Policy Engine & Tamper-Evident Audit Middleware',
    keyPrefix: 'AGPRO',
    signingKey: generateEd25519KeyPair('AgentGate Primary 2026'),
    previousKeys: [],
    createdAt: nowIso,
    updatedAt: nowIso
  };

  const prodWebhookVault = {
    id: 'prod_webhookvault',
    slug: 'webhookvault-pro',
    name: 'WebhookVault Self-Hosted Pro',
    description: 'Self-Hosted Webhook Delivery Gateway, Exponential Retry Queue & DLQ Replay Studio',
    keyPrefix: 'WHPRO',
    signingKey: generateEd25519KeyPair('WebhookVault Primary 2026'),
    previousKeys: [],
    createdAt: nowIso,
    updatedAt: nowIso
  };

  const prodSlaPulse = {
    id: 'prod_slapulse',
    slug: 'slapulse-agency',
    name: 'SLAPulse Agency Pack',
    description: 'White-Label API/SSL/Heartbeat Uptime Monitor & Automated SLA Credit Calculator',
    keyPrefix: 'SLPRO',
    signingKey: generateEd25519KeyPair('SLAPulse Primary 2026'),
    previousKeys: [],
    createdAt: nowIso,
    updatedAt: nowIso
  };

  const policies = [
    {
      id: 'pol_ag_floating',
      productId: prodAgentGate.id,
      slug: 'enterprise-floating',
      name: 'Enterprise Floating Cluster',
      model: 'FLOATING',
      maxMachines: 5,
      durationDays: 365,
      gracePeriodDays: 7,
      offlineLeaseTtlSec: 7 * 86400,
      leaseTtlSec: 900,
      heartbeatIntervalSec: 300,
      priceCents: 19900,
      billingInterval: 'monthly',
      entitlements: {
        sso: true,
        airgapOfflineCert: true,
        maxAgents: 50,
        customPolicyHooks: true,
        auditRetentionDays: 365
      },
      createdAt: nowIso
    },
    {
      id: 'pol_wh_perpetual',
      productId: prodWebhookVault.id,
      slug: 'self-hosted-perpetual',
      name: 'Self-Hosted Pro (Perpetual + 1yr Updates)',
      model: 'PERPETUAL_WITH_UPDATES',
      maxMachines: 3,
      durationDays: 365,
      gracePeriodDays: 0,
      offlineLeaseTtlSec: 30 * 86400,
      leaseTtlSec: 0,
      heartbeatIntervalSec: 0,
      priceCents: 24900,
      billingInterval: 'one_time',
      entitlements: {
        dlqBulkReplay: true,
        dualSecretRotation: true,
        prometheusMetrics: true,
        maxEndpoints: 100
      },
      createdAt: nowIso
    },
    {
      id: 'pol_sla_agency',
      productId: prodSlaPulse.id,
      slug: 'agency-retainer-pro',
      name: 'Agency Retainer Pro (Node-Locked)',
      model: 'NODE_LOCKED',
      maxMachines: 2,
      durationDays: 30,
      gracePeriodDays: 5,
      offlineLeaseTtlSec: 14 * 86400,
      leaseTtlSec: 0,
      heartbeatIntervalSec: 0,
      priceCents: 5900,
      billingInterval: 'monthly',
      entitlements: {
        whiteLabelStatusPages: true,
        slaCreditCertificates: true,
        maxMonitors: 250,
        customDomain: true
      },
      createdAt: nowIso
    }
  ];

  const key1 = generateLicenseKey(prodAgentGate.keyPrefix);
  const key2 = generateLicenseKey(prodWebhookVault.keyPrefix);
  const key3 = generateLicenseKey(prodSlaPulse.keyPrefix);

  const licenses = [
    {
      id: 'lic_demo_ag_01',
      productId: prodAgentGate.id,
      policyId: 'pol_ag_floating',
      keyHash: hashLicenseKey(key1),
      maskedKey: maskLicenseKey(key1),
      demoKey: key1,
      status: 'active',
      customerName: 'Apex FinTech AI Labs',
      customerEmail: 'platform@apexfintech.io',
      maxMachines: 5,
      priceCents: 19900,
      billingInterval: 'monthly',
      billingExternalId: 'sub_stripe_apex_001',
      gracePeriodDays: 7,
      expiresAt: daysFromNow(320),
      updatesUntil: null,
      maxAllowedVersion: null,
      entitlementOverrides: { maxAgents: 100 },
      adminNotes: 'Enterprise annual prepayment customer — priority SLA.',
      revokedReason: null,
      suspendedReason: null,
      createdAt: nowIso,
      updatedAt: nowIso
    },
    {
      id: 'lic_demo_wh_02',
      productId: prodWebhookVault.id,
      policyId: 'pol_wh_perpetual',
      keyHash: hashLicenseKey(key2),
      maskedKey: maskLicenseKey(key2),
      demoKey: key2,
      status: 'active',
      customerName: 'Nordic Commerce Engineering',
      customerEmail: 'devops@nordiccommerce.dev',
      maxMachines: 3,
      priceCents: 24900,
      billingInterval: 'one_time',
      billingExternalId: 'cs_live_nordic_002',
      gracePeriodDays: 0,
      expiresAt: null,
      updatesUntil: daysFromNow(350),
      maxAllowedVersion: '2.9.9',
      entitlementOverrides: {},
      adminNotes: 'Perpetual self-hosted deployment in EU-West VPC.',
      revokedReason: null,
      suspendedReason: null,
      createdAt: nowIso,
      updatedAt: nowIso
    },
    {
      id: 'lic_demo_sla_03',
      productId: prodSlaPulse.id,
      policyId: 'pol_sla_agency',
      keyHash: hashLicenseKey(key3),
      maskedKey: maskLicenseKey(key3),
      demoKey: key3,
      status: 'active',
      customerName: 'BrightPixel Digital Agency',
      customerEmail: 'ops@brightpixel.agency',
      maxMachines: 2,
      priceCents: 5900,
      billingInterval: 'monthly',
      billingExternalId: 'sub_stripe_bright_003',
      gracePeriodDays: 5,
      expiresAt: daysFromNow(28),
      updatesUntil: null,
      maxAllowedVersion: null,
      entitlementOverrides: {},
      adminNotes: 'Uses white-label client status portals for 14 retainers.',
      revokedReason: null,
      suspendedReason: null,
      createdAt: nowIso,
      updatedAt: nowIso
    }
  ];

  const machines = [
    {
      id: 'mch_demo_01',
      licenseId: 'lic_demo_ag_01',
      fingerprint: normalizeMachineFingerprint('apex-k8s-prod-node-01'),
      machineName: 'apex-k8s-prod-node-01',
      platform: 'linux-x64',
      appVersion: '1.4.2',
      status: 'active',
      activatedAt: minsAgo(120),
      lastHeartbeatAt: minsAgo(2),
      deactivatedAt: null,
      metadata: { region: 'us-east-1' }
    },
    {
      id: 'mch_demo_02',
      licenseId: 'lic_demo_ag_01',
      fingerprint: normalizeMachineFingerprint('apex-ephemeral-ci-runner-99'),
      machineName: 'apex-ephemeral-ci-runner-99',
      platform: 'linux-arm64',
      appVersion: '1.4.2',
      status: 'active',
      activatedAt: minsAgo(90),
      lastHeartbeatAt: minsAgo(45), // Stale > 15m leaseTtlSec, ready to demo reap!
      deactivatedAt: null,
      metadata: { ephemeral: true }
    },
    {
      id: 'mch_demo_03',
      licenseId: 'lic_demo_wh_02',
      fingerprint: normalizeMachineFingerprint('nordic-eu-west-gateway-01'),
      machineName: 'nordic-eu-west-gateway-01',
      platform: 'linux-x64',
      appVersion: '2.1.0',
      status: 'active',
      activatedAt: minsAgo(300),
      lastHeartbeatAt: minsAgo(5),
      deactivatedAt: null,
      metadata: { cluster: 'eu-west-1' }
    }
  ];

  const auditChain = [];
  appendAuditEntry(auditChain, {
    action: 'system.seeded',
    actor: 'system',
    resourceType: 'system',
    resourceId: 'licensevault',
    details: { products: 3, policies: 3, licenses: 3 },
    timestamp: nowIso
  });

  return {
    schemaVersion: 1,
    createdAt: nowIso,
    updatedAt: nowIso,
    products: [prodAgentGate, prodWebhookVault, prodSlaPulse],
    policies,
    licenses,
    machines,
    webhooks: [],
    webhookDeliveries: [],
    billingConfig: {
      stripeSecret: process.env.LICENSEVAULT_STRIPE_SECRET || `whsec_demo_${crypto.randomBytes(8).toString('hex')}`,
      paddleSecret: process.env.LICENSEVAULT_PADDLE_SECRET || `pdl_demo_${crypto.randomBytes(8).toString('hex')}`,
      genericSecret: process.env.LICENSEVAULT_BILLING_SECRET || `lv_bill_${crypto.randomBytes(8).toString('hex')}`
    },
    processedBillingEvents: [],
    billingHistory: [],
    counters: {
      validationsPassed: 18,
      validationsFailed: 1,
      activationsTotal: 3,
      deactivationsTotal: 0,
      leasesReaped: 0,
      offlineCertsIssued: 3
    },
    auditChain
  };
}
