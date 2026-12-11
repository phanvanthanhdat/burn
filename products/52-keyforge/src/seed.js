'use strict';

const { hashPin, randomId } = require('./security');
const { createOwner, createIdentity } = require('./nhi-engine');
const { initiateRotation, requestWaiver } = require('./rotation-engine');
const { storeVaultDocument } = require('./vault-engine');
const { issuePostureCertificate } = require('./gate-engine');

function daysAgoIso(days) {
  return new Date(Date.now() - days * 86400 * 1000).toISOString();
}

function seedDemoWorkspace(store) {
  if (store.state.identities.length > 0) {
    return { seeded: false, adminToken: null };
  }

  const adminKey = store.createApiKey({ name: 'Default Admin Key', role: 'admin', createdBy: 'seed@nexacloud.io' });
  const secKey = store.createApiKey({ name: 'Security Lead Key', role: 'security_lead', createdBy: 'seed@nexacloud.io' });
  const pltKey = store.createApiKey({ name: 'Platform Lead Key', role: 'platform_lead', createdBy: 'seed@nexacloud.io' });
  const devKey = store.createApiKey({
    name: 'Payments Team Owner Key',
    role: 'service_owner',
    allowedTeams: ['payments'],
    createdBy: 'seed@nexacloud.io',
  });
  const obsKey = store.createApiKey({ name: 'Compliance Observer Key', role: 'observer', createdBy: 'seed@nexacloud.io' });

  const elena = createOwner(
    store,
    {
      name: 'Elena Rostova',
      email: 'elena.rostova@nexacloud.io',
      department: 'Security Engineering',
      team: 'security',
      roleTitle: 'Staff Security Architect',
      status: 'active',
      hrEmployeeId: 'EMP-1001',
    },
    'seed@nexacloud.io'
  );
  const marcus = createOwner(
    store,
    {
      name: 'Marcus Vance',
      email: 'marcus.vance@nexacloud.io',
      department: 'Payments Platform',
      team: 'payments',
      roleTitle: 'Principal Backend Engineer',
      status: 'active',
      hrEmployeeId: 'EMP-1014',
    },
    'seed@nexacloud.io'
  );
  const priya = createOwner(
    store,
    {
      name: 'Priya Nair',
      email: 'priya.nair@nexacloud.io',
      department: 'Core Infrastructure',
      team: 'platform',
      roleTitle: 'Senior SRE',
      status: 'active',
      hrEmployeeId: 'EMP-1022',
    },
    'seed@nexacloud.io'
  );
  const derek = createOwner(
    store,
    {
      name: 'Derek Lin (Offboarded)',
      email: 'derek.lin@nexacloud.io',
      department: 'Data Engineering',
      team: 'data',
      roleTitle: 'Former Staff Data Engineer',
      status: 'offboarded',
      hrEmployeeId: 'EMP-0891',
    },
    'seed@nexacloud.io'
  );
  const partnerOwner = createOwner(
    store,
    {
      name: 'Claire Dubois (FinBridge Partner)',
      email: 'claire.dubois@finbridge-partner.example',
      department: 'External Integration',
      team: 'partners',
      roleTitle: 'Partner Integration Lead',
      status: 'external_partner',
    },
    'seed@nexacloud.io'
  );

  // 1. Healthy production Stripe billing key
  createIdentity(
    store,
    {
      name: 'stripe-live-settlement-key',
      type: 'api_key',
      provider: 'stripe',
      environment: 'production',
      team: 'payments',
      ownerId: marcus.id,
      scopes: ['billing', 'read', 'write'],
      dependentServices: ['billing-worker', 'checkout-api'],
      rotationSlaDays: 30,
      graceWindowHours: 24,
      rawSecret: 'sk_live_' + 'Nx9P4mK7qR2vT8wZ5bL3cY6fJ1hD0gS4uA8eM2pX9nQ',
      lastRotatedAt: daysAgoIso(10),
      lastUsedAt: daysAgoIso(0),
      internalNotes: 'Restricted Stripe key for settlement reconciliation only. Vault ticket SEC-441.',
    },
    'elena.rostova@nexacloud.io'
  );

  // 2. Overdue production AWS KMS deployer (will have a pending SoD waiver)
  const awsDeploy = createIdentity(
    store,
    {
      name: 'aws-prod-kms-deployer',
      type: 'service_account',
      provider: 'aws',
      environment: 'production',
      team: 'platform',
      ownerId: priya.id,
      scopes: ['kms_sign', 'deploy_prod'],
      dependentServices: ['release-pipeline', 'ledger-signer'],
      rotationSlaDays: 30,
      graceWindowHours: 48,
      rawSecret: 'AKIAQ7X9M4L2P8V5N3K1_extra_secret_entropy_9482716354',
      lastRotatedAt: daysAgoIso(47),
      lastUsedAt: daysAgoIso(1),
      internalNotes: 'Legacy HSM migration scheduled next sprint; pending KFEX1 waiver.',
    },
    'elena.rostova@nexacloud.io'
  );

  // 3. Orphaned production data warehouse credential owned by offboarded Derek
  createIdentity(
    store,
    {
      name: 'snowflake-etl-prod-token',
      type: 'db_credential',
      provider: 'snowflake',
      environment: 'production',
      team: 'data',
      ownerId: derek.id,
      scopes: ['pii_access', 'db_write'],
      dependentServices: ['analytics-etl', 'risk-scoring-job'],
      rotationSlaDays: 30,
      graceWindowHours: 24,
      rawSecret: 'sf_prod_7H2kM9pW4xQ6vB1nR8tY3cZ5jF0dL2sG7uE4aK9m',
      lastRotatedAt: daysAgoIso(39),
      lastUsedAt: daysAgoIso(2),
      internalNotes: 'CRITICAL: Derek left 9 days ago; escalate to Data VP for immediate cutover.',
    },
    'elena.rostova@nexacloud.io'
  );

  // 4. Partner webhook secret scoped to FinBridge Corp (for Partner Portal demo)
  const partnerKey = createIdentity(
    store,
    {
      name: 'finbridge-ach-webhook-secret',
      type: 'partner_token',
      provider: 'partner',
      environment: 'production',
      team: 'partners',
      ownerId: partnerOwner.id,
      partnerOrg: 'FinBridge Clearing Corp',
      scopes: ['read', 'write'],
      dependentServices: ['ach-webhook-gateway'],
      rotationSlaDays: 90,
      graceWindowHours: 72,
      rawSecret: 'whsec_Fb9K3mP7xV2qR8nT5cW1zL4jD6hS0gY8uA3eN7pM2kQ',
      lastRotatedAt: daysAgoIso(81),
      lastUsedAt: daysAgoIso(0),
      internalNotes: 'Partner SLA requires 72h dual-secret overlap window before retiring primary.',
    },
    'elena.rostova@nexacloud.io'
  );

  // 5. Dormant staging GitHub PAT
  createIdentity(
    store,
    {
      name: 'github-staging-release-pat',
      type: 'ci_pat',
      provider: 'github',
      environment: 'staging',
      team: 'platform',
      ownerId: priya.id,
      scopes: ['read', 'write'],
      dependentServices: ['docs-preview-ci'],
      rotationSlaDays: 180,
      graceWindowHours: 24,
      rawSecret: 'ghp_' + '9K3mP7xV2qR8nT5cW1zL4jD6hS0gY8uA3eN7pM2kQ4x',
      lastRotatedAt: daysAgoIso(110),
      lastUsedAt: daysAgoIso(88),
      internalNotes: 'Candidate for automated decommission if unused for 90 days.',
    },
    'priya.nair@nexacloud.io'
  );

  // 6. Active dual-stage rotating OpenAI inference key
  const openaiKey = createIdentity(
    store,
    {
      name: 'openai-fraud-classifier-key',
      type: 'api_key',
      provider: 'openai',
      environment: 'production',
      team: 'payments',
      ownerId: marcus.id,
      scopes: ['read'],
      dependentServices: ['fraud-inference-svc'],
      rotationSlaDays: 90,
      graceWindowHours: 24,
      rawSecret: 'sk-proj-8M4kR2xT7qV9pL1nW5cZ3jF6hD0gY4uB8eN2aK7mQ9',
      lastRotatedAt: daysAgoIso(85),
      lastUsedAt: daysAgoIso(0),
      internalNotes: 'Quarterly rotation currently in dual_active grace stage.',
    },
    'marcus.vance@nexacloud.io'
  );

  // Initiate active dual-stage rotation on OpenAI key
  initiateRotation(
    store,
    openaiKey.id,
    {
      newSecret: 'sk-proj-2Z9nW5qK8xR4mP1vT7cL3jF6hB0gY9uD4eM8aS2kQ5',
      graceWindowHours: 24,
      reason: 'quarterly_sla_rotation',
    },
    'marcus.vance@nexacloud.io'
  );

  // Pending Dual-Control SoD Waiver for AWS KMS Deployer
  requestWaiver(
    store,
    {
      identityId: awsDeploy.id,
      reason: 'Hardware HSM firmware upgrade requires 14-day freeze before KMS key rollover.',
      compensatingControls: 'CloudTrail real-time KMS anomaly alerts + VPC endpoint CIDR allowlist + MFA break-glass.',
      durationDays: 14,
      requestedBy: 'priya.nair@nexacloud.io',
    },
    'priya.nair@nexacloud.io'
  );

  // Encrypted Vault Runbook
  storeVaultDocument(
    store,
    {
      title: 'SOC2 CC6.1 — Emergency NHI Kill-Switch & Partner Rollover Runbook',
      docType: 'rotation_runbook',
      classification: 'confidential',
      identityId: partnerKey.id,
      content: '1. Verify blast-radius consumers.\n2. Issue dual-active replacement credential via Partner Portal.\n3. Confirm zero traffic on legacy fingerprint.\n4. Complete rotation to mint Ed25519 KFRO1 certificate.',
    },
    'elena.rostova@nexacloud.io'
  );

  // Seed Partner Credential Rotation Portal (PIN: 774291)
  store.state.portals.push({
    id: randomId('prt_', 8),
    slug: 'finbridge-clearing',
    partnerOrg: 'FinBridge Clearing Corp',
    contactEmail: 'claire.dubois@finbridge-partner.example',
    identityIds: [partnerKey.id],
    pinHash: hashPin('774291'),
    active: true,
    createdBy: 'elena.rostova@nexacloud.io',
    createdAt: new Date().toISOString(),
  });

  // Initial Workspace Posture Certificate
  issuePostureCertificate(store, 'elena.rostova@nexacloud.io');

  store.save();
  return {
    seeded: true,
    adminToken: adminKey.token,
    tokens: {
      admin: adminKey.token,
      security_lead: secKey.token,
      platform_lead: pltKey.token,
      service_owner: devKey.token,
      observer: obsKey.token,
    },
  };
}

module.exports = { seedDemoWorkspace };
