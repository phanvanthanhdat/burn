'use strict';

const crypto = require('node:crypto');
const {
  sha256Hex,
  generateEd25519Keypair,
  generateVaultKey,
  appendAudit
} = require('./security');
const { createService, createRunbook } = require('./service-engine');
const {
  createDrill,
  startDrill,
  updateDrillStep,
  finishDrillExecution,
  createActionItem,
  certifyDrillSignOff
} = require('./drill-engine');
const { logBackupRestoreTest, certifyBackupRestore } = require('./restore-engine');
const { issuePostureCertificate } = require('./compliance-engine');

const DEMO_KEYS = {
  admin: 'bf_adm_demo_00000000000000000000000000000001',
  sre_lead: 'bf_sre_demo_00000000000000000000000000000002',
  compliance_officer: 'bf_cmp_demo_00000000000000000000000000000003',
  dr_coordinator: 'bf_ops_demo_00000000000000000000000000000004',
  observer: 'bf_obs_demo_00000000000000000000000000000005'
};

function createSeedState() {
  const signingKey = generateEd25519Keypair('bfk_primary_01');
  const vaultKey = generateVaultKey('bfv_primary_01');
  const now = new Date().toISOString();

  const state = {
    schemaVersion: '1.0.0',
    workspace: {
      name: 'AegisPay Cloud Infrastructure',
      domain: 'aegispay.io',
      complianceContact: 'ciso@aegispay.io',
      publicBadgeEnabled: true,
      createdAt: now
    },
    tokenSecret: crypto.randomBytes(32).toString('hex'),
    activeSigningKid: signingKey.kid,
    signingKeys: [signingKey],
    activeVaultKid: vaultKey.kid,
    vaultKeys: [vaultKey],
    apiKeys: [
      { id: 'key_demo_adm', label: 'Demo Workspace Admin', role: 'admin', prefix: DEMO_KEYS.admin.slice(0, 15), hash: sha256Hex(DEMO_KEYS.admin), active: true, createdAt: now },
      { id: 'key_demo_sre', label: 'Demo Principal SRE', role: 'sre_lead', prefix: DEMO_KEYS.sre_lead.slice(0, 15), hash: sha256Hex(DEMO_KEYS.sre_lead), active: true, createdAt: now },
      { id: 'key_demo_cmp', label: 'Demo Compliance Officer', role: 'compliance_officer', prefix: DEMO_KEYS.compliance_officer.slice(0, 15), hash: sha256Hex(DEMO_KEYS.compliance_officer), active: true, createdAt: now },
      { id: 'key_demo_ops', label: 'Demo DR Coordinator', role: 'dr_coordinator', prefix: DEMO_KEYS.dr_coordinator.slice(0, 15), hash: sha256Hex(DEMO_KEYS.dr_coordinator), active: true, createdAt: now },
      { id: 'key_demo_obs', label: 'Demo External Auditor', role: 'observer', prefix: DEMO_KEYS.observer.slice(0, 15), hash: sha256Hex(DEMO_KEYS.observer), active: true, createdAt: now }
    ],
    revokedJtis: [],
    portalSessions: [],
    services: [],
    runbooks: [],
    drills: [],
    restores: [],
    actionItems: [],
    waivers: [],
    vaultItems: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    lastSweepAt: null,
    auditLog: []
  };

  // 1. Seed Critical Business Services (Tier 0 -> Tier 3)
  const svcPg = createService(state, {
    id: 'svc_pg_primary',
    code: 'CORE-PG-01',
    name: 'Primary PostgreSQL Ledger Cluster',
    description: 'Multi-AZ transactional PostgreSQL cluster with synchronous standby and continuous WAL archiving to immutable S3 Object Lock',
    tier: 'TIER_0_MISSION_CRITICAL',
    ownerName: 'Elena Vance',
    ownerEmail: 'elena.sre@aegispay.io',
    backupOwnerEmail: 'marcus.dba@aegispay.io',
    primaryRegion: 'us-east-1',
    failoverRegion: 'us-west-2',
    targetRtoMinutes: 15,
    targetRpoMinutes: 5,
    drillCadenceDays: 90,
    restoreCadenceDays: 30,
    downtimeCostPerHourCents: 4500000, // $45,000/hr
    backupStrategy: 'Continuous WAL streaming (60s archive) + Hourly Cross-Region Encrypted Snapshots'
  });

  const svcPayments = createService(state, {
    id: 'svc_payments_api',
    code: 'PAY-API-01',
    name: 'Core Payments Settlement API',
    description: 'High-throughput payment authorization and settlement gateway serving merchant checkouts',
    tier: 'TIER_0_MISSION_CRITICAL',
    ownerName: 'Elena Vance',
    ownerEmail: 'elena.sre@aegispay.io',
    backupOwnerEmail: 'kai.platform@aegispay.io',
    primaryRegion: 'us-east-1',
    failoverRegion: 'us-west-2',
    targetRtoMinutes: 15,
    targetRpoMinutes: 5,
    drillCadenceDays: 90,
    restoreCadenceDays: 30,
    downtimeCostPerHourCents: 8200000, // $82,000/hr
    backupStrategy: 'Immutable container artifacts + Multi-region active-passive Terraform state',
    upstreamDependencies: [svcPg.id]
  });

  const svcAuth = createService(state, {
    id: 'svc_auth_sso',
    code: 'IAM-SSO-01',
    name: 'Customer Identity & SSO Broker',
    description: 'OAuth2/OIDC/SAML enterprise authentication and session token broker',
    tier: 'TIER_1_BUSINESS_CRITICAL',
    ownerName: 'Devon Brooks',
    ownerEmail: 'devon.sec@aegispay.io',
    backupOwnerEmail: 'elena.sre@aegispay.io',
    primaryRegion: 'us-east-1',
    failoverRegion: 'eu-central-1',
    targetRtoMinutes: 45,
    targetRpoMinutes: 15,
    drillCadenceDays: 180,
    restoreCadenceDays: 30,
    downtimeCostPerHourCents: 2100000, // $21,000/hr
    backupStrategy: 'Encrypted KMS key escrow + 15-min replica sync'
  });

  const svcWebhooks = createService(state, {
    id: 'svc_webhook_worker',
    code: 'WHK-WRK-02',
    name: 'Merchant Webhook Dispatch Worker',
    description: 'Asynchronous outbound webhook delivery fleet and dead-letter replay queue',
    tier: 'TIER_2_OPERATIONAL',
    ownerName: 'Priya Nair',
    ownerEmail: 'priya.eng@aegispay.io',
    backupOwnerEmail: 'kai.platform@aegispay.io',
    primaryRegion: 'us-east-1',
    failoverRegion: 'us-west-2',
    targetRtoMinutes: 180,
    targetRpoMinutes: 60,
    drillCadenceDays: 365,
    restoreCadenceDays: 90,
    downtimeCostPerHourCents: 450000, // $4,500/hr
    backupStrategy: 'Hourly queue checkpoint snapshot to S3'
  });

  // 2. Seed Recovery Runbooks
  const rbkPg = createRunbook(state, {
    id: 'rbk_pg_failover',
    serviceId: svcPg.id,
    title: 'PostgreSQL Cross-Region Standby Promotion (us-east-1 -> us-west-2)',
    scenario: 'SCENARIO_REGION_OUTAGE',
    summary: 'Promote warm PostgreSQL replica in us-west-2, verify LSN replay lag <= 5m, and cut over Route53 writer CNAME.',
    prerequisites: ['AWS Break-Glass IAM role verified', 'Route53 DNS TTL <= 30s', 'Secondary KMS key active'],
    authorEmail: 'elena.sre@aegispay.io',
    steps: [
      { title: 'Confirm us-east-1 outage & freeze primary writer fencing', role: 'Incident Commander', expectedMinutes: 3, verificationCheck: 'Zero active write locks on us-east-1 primary' },
      { title: 'Promote us-west-2 standby cluster to read-write primary', role: 'Lead DBA', expectedMinutes: 6, verificationCheck: 'pg_is_in_recovery() returns false' },
      { title: 'Update internal DNS writer endpoint & verify transaction integrity', role: 'SRE Lead', expectedMinutes: 4, verificationCheck: 'Canary ledger insert commits with <20ms p95' }
    ]
  });

  const rbkPay = createRunbook(state, {
    id: 'rbk_pay_region',
    serviceId: svcPayments.id,
    title: 'Payments Settlement API Regional Cutover',
    scenario: 'SCENARIO_REGION_OUTAGE',
    summary: 'Scale warm EKS node group in us-west-2, point secrets to promoted DB writer, and shift CloudFront origin.',
    prerequisites: ['Primary PostgreSQL Ledger Cluster promoted in us-west-2'],
    authorEmail: 'elena.sre@aegispay.io',
    steps: [
      { title: 'Scale us-west-2 EKS settlement deployment to 12 replicas', role: 'SRE Lead', expectedMinutes: 5, verificationCheck: '12/12 pods Ready' },
      { title: 'Shift global ingress traffic weight 100% to us-west-2', role: 'Platform Engineer', expectedMinutes: 4, verificationCheck: 'Synthetic checkout returns HTTP 200' },
      { title: 'Verify idempotency store & settlement queue parity', role: 'Payments Lead', expectedMinutes: 4, verificationCheck: 'Zero duplicate authorization events' }
    ]
  });

  createRunbook(state, {
    id: 'rbk_auth_ransomware',
    serviceId: svcAuth.id,
    title: 'SSO Broker Clean-Room Rebuild After Credential Compromise',
    scenario: 'SCENARIO_RANSOMWARE',
    summary: 'Isolate compromised VPC, rotate OIDC signing JWKS from offline HSM escrow, and restore clean identity store.',
    prerequisites: ['Offline HSM recovery quorum (2-of-3)'],
    authorEmail: 'devon.sec@aegispay.io',
    steps: [
      { title: 'Revoke compromised cloud IAM sessions & quarantine VPC', role: 'Security Lead', expectedMinutes: 10, verificationCheck: 'Active token sessions invalidated' },
      { title: 'Provision clean-room cluster via signed Terraform artifacts', role: 'SRE Lead', expectedMinutes: 20, verificationCheck: 'Clean cluster passes CIS benchmark' },
      { title: 'Restore immutable identity snapshot & rotate signing keys', role: 'Security Lead', expectedMinutes: 15, verificationCheck: 'Test SAML & OIDC login succeeds' }
    ]
  });

  // 3. Seed 1 Certified Passing Drill (Tier-0 PostgreSQL)
  const drillPass = createDrill(state, {
    id: 'drl_pg_q4_failover',
    serviceId: svcPg.id,
    runbookId: rbkPg.id,
    title: 'Q4 Live Regional Standby Failover Drill — Primary PostgreSQL',
    scenario: 'SCENARIO_REGION_OUTAGE',
    mode: 'LIVE_REGION_FAILOVER',
    facilitatorEmail: 'elena.sre@aegispay.io',
    participants: [
      { email: 'marcus.dba@aegispay.io', name: 'Marcus Chen', role: 'Lead DBA' },
      { email: 'sarah.cmp@aegispay.io', name: 'Sarah Jenkins', role: 'SOC2 Observer' }
    ],
    summaryNotes: 'Planned Q4 cross-region promotion drill executed in production-equivalent failover window.'
  });
  startDrill(state, drillPass.id);
  for (const st of drillPass.stepLogs) {
    updateDrillStep(state, drillPass.id, st.stepId, {
      status: 'COMPLETED',
      durationSeconds: st.expectedMinutes * 45,
      actorEmail: 'marcus.dba@aegispay.io',
      notes: 'Verified clean execution under target time.'
    });
  }
  finishDrillExecution(state, drillPass.id, {
    measuredRtoSeconds: 690, // 11.5 min <= 15 min target
    measuredRpoSeconds: 48,  // 0.8 min <= 5 min target
    summaryNotes: 'All recovery targets met ahead of SLA (RTO 11.5m vs 15m, RPO 0.8m vs 5m).'
  });
  certifyDrillSignOff(state, drillPass.id, {
    approverEmail: 'sarah.cmp@aegispay.io',
    approvalNotes: 'Independent compliance observation complete. SOC2 A1.3 & DORA Art. 24 evidence verified.'
  });

  // 4. Seed 1 Certified RTO-Breach Drill with Linked Remediation Action (Payments API)
  const drillBreach = createDrill(state, {
    id: 'drl_pay_tabletop',
    serviceId: svcPayments.id,
    runbookId: rbkPay.id,
    title: 'Payments API Multi-Region Cutover Tabletop',
    scenario: 'SCENARIO_REGION_OUTAGE',
    mode: 'SIMULATED_FAILOVER',
    facilitatorEmail: 'elena.sre@aegispay.io',
    participants: [
      { email: 'kai.platform@aegispay.io', name: 'Kai Patel', role: 'Platform Engineer' },
      { email: 'sarah.cmp@aegispay.io', name: 'Sarah Jenkins', role: 'Compliance Officer' }
    ]
  });
  startDrill(state, drillBreach.id);
  updateDrillStep(state, drillBreach.id, drillBreach.stepLogs[0].stepId, {
    status: 'COMPLETED',
    durationSeconds: 780,
    actorEmail: 'kai.platform@aegispay.io',
    notes: 'Warm node pool autoscaler took 13m due to cold container image pull.'
  });
  updateDrillStep(state, drillBreach.id, drillBreach.stepLogs[1].stepId, {
    status: 'COMPLETED',
    durationSeconds: 300,
    actorEmail: 'kai.platform@aegispay.io',
    notes: 'DNS cutover completed cleanly.'
  });
  updateDrillStep(state, drillBreach.id, drillBreach.stepLogs[2].stepId, {
    status: 'COMPLETED',
    durationSeconds: 240,
    actorEmail: 'elena.sre@aegispay.io',
    notes: 'Idempotency parity confirmed.'
  });
  finishDrillExecution(state, drillBreach.id, {
    measuredRtoSeconds: 1320, // 22 min > 15 min target (BREACH!)
    measuredRpoSeconds: 120,  // 2 min <= 5 min target
    summaryNotes: 'RTO breached by 7m because secondary region lacked pre-warmed container image cache.'
  });
  createActionItem(state, {
    id: 'act_prewarm_eks_images',
    drillId: drillBreach.id,
    serviceId: svcPayments.id,
    title: 'Pre-bake settlement container images in us-west-2 AMI warm pool',
    description: 'Eliminate 8-minute cold ECR pull during regional failover so Payments API consistently recovers under 12m RTO.',
    severity: 'P1_HIGH',
    ownerEmail: 'kai.platform@aegispay.io',
    dueAt: new Date(Date.now() + 10 * 86400000).toISOString()
  });
  certifyDrillSignOff(state, drillBreach.id, {
    approverEmail: 'sarah.cmp@aegispay.io',
    approvalNotes: 'RTO breach documented with mandatory P1 remediation action linked prior to sign-off.'
  });

  // 5. Seed Verified Backup Restore Tests (Encrypted inside AES-256-GCM Vault)
  const rstPg = logBackupRestoreTest(state, {
    id: 'rst_pg_pitr_01',
    serviceId: svcPg.id,
    restoreType: 'PITR_WAL_REPLAY',
    targetEnvironment: 'isolated-dr-sandbox-usw2',
    backupSnapshotId: 'pg-wal-2026-12-05T2300Z',
    backupSizeGb: 412.5,
    restoreDurationSeconds: 540, // 9m <= 15m RTO
    backupAgeSeconds: 95,        // 1.58m <= 5m RPO
    expectedChecksum: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    restoredChecksum: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    expectedRowCount: 18450200,
    restoredRowCount: 18450200,
    operatorEmail: 'marcus.dba@aegispay.io',
    evidenceLabel: 'pgBackRest PITR Sandbox Restore & Checksum Verification Log',
    evidenceTranscript: 'pgbackrest --stanza=ledger restore --type=time\nWAL replay complete at LSN 4A/9100F240.\nSELECT count(*) FROM ledger_entries -> 18450200.\nSHA256 ledger digest MATCHED: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.'
  });
  certifyBackupRestore(state, rstPg.id, {
    verifierEmail: 'sarah.cmp@aegispay.io',
    verificationNotes: 'Verified checksum parity and isolated sandbox row counts.'
  });

  const rstPay = logBackupRestoreTest(state, {
    id: 'rst_pay_iac_01',
    serviceId: svcPayments.id,
    restoreType: 'CONFIG_IAC_REBUILD',
    targetEnvironment: 'isolated-dr-sandbox-usw2',
    backupSnapshotId: 'tf-state-pay-2026-12-05-v48',
    backupSizeGb: 1.8,
    restoreDurationSeconds: 420,
    backupAgeSeconds: 180,
    expectedChecksum: '3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b',
    restoredChecksum: '3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b',
    operatorEmail: 'kai.platform@aegispay.io',
    evidenceLabel: 'Terraform Clean-Room State Rebuild Output',
    evidenceTranscript: 'terraform apply -var-file=dr-sandbox.tfvars\nApply complete! Resources: 42 added, 0 changed, 0 destroyed.\nHealth check /readyz returned 200 OK.'
  });
  certifyBackupRestore(state, rstPay.id, {
    verifierEmail: 'elena.sre@aegispay.io',
    verificationNotes: 'IaC clean-room rebuild verified against immutable state hash.'
  });

  // Note: svcAuth & svcWebhooks intentionally have no recent certified drills/restores yet
  // so Governance Sweep & Cadence Radar surface real actionable compliance gaps immediately.

  issuePostureCertificate(state, 'sarah.cmp@aegispay.io');
  appendAudit(state, 'workspace.initialized', 'system', 'workspace', state.workspace.name, {
    services: state.services.length,
    drills: state.drills.length,
    restores: state.restores.length
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  createSeedState
};
