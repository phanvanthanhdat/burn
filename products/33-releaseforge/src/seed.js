'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  sha256Hex,
  hashPin,
  generateEd25519Keypair,
  generateVaultKey,
  encryptVaultBlob,
  appendAudit
} = require('./security');
const { computeReleaseRisk, buildDefaultChecklist, computeCabQuorum, issueReleaseCertificate } = require('./gate-engine');

function createInitialState(options = {}) {
  const now = Date.now();
  const hoursAgo = (h) => new Date(now - h * 3600 * 1000).toISOString();
  const hoursFromNow = (h) => new Date(now + h * 3600 * 1000).toISOString();

  const adminRawKey = options.adminKey || 'rlf_adm_demo_releaseforge_master_key_0001';
  const cabRawKey = options.cabKey || 'rlf_cab_demo_releaseforge_approver_key_0002';
  const relRawKey = options.releaseManagerKey || 'rlf_rel_demo_releaseforge_manager_key_0003';
  const ciRawKey = options.ciKey || 'rlf_ci_demo_releaseforge_pipeline_key_0004';
  const obsRawKey = options.observerKey || 'rlf_obs_demo_releaseforge_auditor_key_0005';

  const signingKey = generateEd25519Keypair('rfk_primary_01');
  const vaultKey = generateVaultKey('rvk_primary_01');
  const portalPin = options.portalPin || '2026';

  const services = [
    {
      id: 'svc_payments_api',
      name: 'Payments API',
      slug: 'payments-api',
      tier: 'tier0_critical',
      ownerTeam: 'Core Payments',
      repoUrl: 'https://github.com/acme-cloud/payments-api',
      currentProdVersion: 'v4.12.0',
      incidentLock: false,
      createdAt: hoursAgo(720)
    },
    {
      id: 'svc_auth_core',
      name: 'Auth & Identity Core',
      slug: 'auth-core',
      tier: 'tier0_critical',
      ownerTeam: 'Platform Security',
      repoUrl: 'https://github.com/acme-cloud/auth-core',
      currentProdVersion: 'v3.8.1',
      incidentLock: false,
      createdAt: hoursAgo(700)
    },
    {
      id: 'svc_web_dashboard',
      name: 'Customer Web Dashboard',
      slug: 'web-dashboard',
      tier: 'tier1_standard',
      ownerTeam: 'Product Engineering',
      repoUrl: 'https://github.com/acme-cloud/web-dashboard',
      currentProdVersion: 'v2.24.0',
      incidentLock: false,
      createdAt: hoursAgo(680)
    },
    {
      id: 'svc_billing_worker',
      name: 'Invoice & Metering Worker',
      slug: 'billing-worker',
      tier: 'tier1_standard',
      ownerTeam: 'Revenue Infra',
      repoUrl: 'https://github.com/acme-cloud/billing-worker',
      currentProdVersion: 'v1.19.4',
      incidentLock: false,
      createdAt: hoursAgo(650)
    }
  ];

  const freezeWindows = [
    {
      id: 'frz_weekend_prod',
      name: 'Weekend Production Change Freeze',
      type: 'recurring_weekly',
      severity: 'hard_block',
      reason: 'SOC2 CC8.1 no-Friday-evening/weekend production deploys unless emergency break-glass',
      environments: ['production'],
      serviceIds: ['*'],
      startAt: null,
      endAt: null,
      startDayUtc: 5,
      startTimeUtc: '20:00',
      endDayUtc: 0,
      endTimeUtc: '23:59',
      enabled: false,
      createdBy: 'secops@acme.io',
      createdAt: hoursAgo(500)
    },
    {
      id: 'frz_q4_peak',
      name: 'Year-End Peak Traffic Blackout',
      type: 'scheduled',
      severity: 'hard_block',
      reason: 'Peak seasonal checkout volume freeze for tier-0 services',
      environments: ['production'],
      serviceIds: ['svc_payments_api', 'svc_auth_core'],
      startAt: hoursFromNow(120),
      endAt: hoursFromNow(192),
      startDayUtc: null,
      startTimeUtc: null,
      endDayUtc: null,
      endTimeUtc: null,
      enabled: true,
      createdBy: 'vp-eng@acme.io',
      createdAt: hoursAgo(240)
    }
  ];

  const state = {
    workspace: {
      name: 'Acme Cloud Release Engineering',
      slug: 'acme-cloud',
      tokenSecret: crypto.randomBytes(32).toString('hex'),
      allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks),
      portalPinEnabled: false,
      portalPinHash: hashPin(portalPin),
      cabSlaHours: 24,
      createdAt: hoursAgo(720)
    },
    apiKeys: [
      { id: 'key_adm_1', name: 'Workspace Admin Master', role: 'admin', prefix: adminRawKey.slice(0, 15), hash: sha256Hex(adminRawKey), scopedServiceIds: ['*'], enabled: true, createdAt: hoursAgo(720) },
      { id: 'key_cab_1', name: 'CAB Approver Token', role: 'cab_approver', prefix: cabRawKey.slice(0, 15), hash: sha256Hex(cabRawKey), scopedServiceIds: ['*'], enabled: true, createdAt: hoursAgo(720) },
      { id: 'key_rel_1', name: 'Release Manager Token', role: 'release_manager', prefix: relRawKey.slice(0, 15), hash: sha256Hex(relRawKey), scopedServiceIds: ['*'], enabled: true, createdAt: hoursAgo(720) },
      { id: 'key_ci_1', name: 'GitHub Actions CI Gate', role: 'ci_gate', prefix: ciRawKey.slice(0, 15), hash: sha256Hex(ciRawKey), scopedServiceIds: ['*'], enabled: true, createdAt: hoursAgo(720) },
      { id: 'key_obs_1', name: 'SOC2 External Auditor Read-Only', role: 'observer', prefix: obsRawKey.slice(0, 15), hash: sha256Hex(obsRawKey), scopedServiceIds: ['*'], enabled: true, createdAt: hoursAgo(720) }
    ],
    signingKeys: [signingKey],
    vaultKeys: [vaultKey],
    revokedJtis: [],
    services,
    freezeWindows,
    breakGlassOverrides: [],
    releases: [],
    gateEvaluations: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    auditLog: []
  };

  // Seed 4 realistic releases across DORA timeline
  const r1Checklist = buildDefaultChecklist('feature', 'production').map((c) => ({ ...c, status: 'passed', updatedAt: hoursAgo(96), updatedBy: 'ci-bot@acme.io' }));
  const rel1 = {
    id: 'rel_demo_001',
    serviceId: 'svc_payments_api',
    version: 'v4.12.0',
    title: 'Idempotent SEPA Instant Settlement Engine',
    environment: 'production',
    changeType: 'feature',
    blastRadius: 'single_service',
    linesChanged: 640,
    breakingChange: false,
    commitSha: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678',
    authorEmail: 'dev.linh@acme.io',
    createdBy: 'dev.linh@acme.io',
    revision: 1,
    status: 'deployed',
    rollbackPlan: 'Run helm rollback payments-api 411 && flip flag sepa_instant_v2=off',
    internalWhisperNotes: 'Internal perf note: watched Redis p99 climb 4ms during soak; safe under 5k RPS.',
    publicReleaseNotes: 'Added instant SEPA settlement confirmation with zero-downtime idempotency guarantees.',
    customerNotesPublished: true,
    checklist: r1Checklist,
    cabApprovals: [
      { id: 'cab_seed_1', revision: 1, approver: 'Sarah Chen', approverEmail: 'sarah.cab@acme.io', approverRole: 'engineering', decision: 'approved', comment: 'Load tests verified', decidedAt: hoursAgo(94) },
      { id: 'cab_seed_2', revision: 1, approver: 'Marcus Vance', approverEmail: 'marcus.sec@acme.io', approverRole: 'security', decision: 'approved', comment: 'SAST & PCI scope clean', decidedAt: hoursAgo(93) }
    ],
    evidenceItems: [],
    firstCommitAt: hoursAgo(102),
    createdAt: hoursAgo(98),
    updatedAt: hoursAgo(91),
    approvedAt: hoursAgo(93),
    deployStartedAt: hoursAgo(92),
    deployedAt: hoursAgo(91),
    causedIncident: false,
    incidentDetectedAt: null,
    restoredAt: null,
    rollbackVerifiedAt: null,
    rollbackDurationSec: null,
    certificate: null
  };
  rel1.risk = computeReleaseRisk(rel1, services[0], []);
  rel1.certificate = issueReleaseCertificate(state, rel1, rel1.risk, computeCabQuorum(rel1, rel1.risk));

  // Attach an encrypted SAST scan evidence artifact to rel1
  const sastPayload = 'SAST Scan Summary: 0 Critical, 0 High, 2 Low (informational). Signed by CI runner #412.';
  const evId = 'evd_seed_001';
  rel1.evidenceItems.push({
    id: evId,
    label: 'SAST & Dependency Audit Report (v4.12.0)',
    kind: 'sast_report',
    sha256: sha256Hex(sastPayload),
    envelope: encryptVaultBlob(sastPayload, vaultKey, `release:${rel1.id}:evidence:${evId}`),
    uploadedBy: 'ci-bot@acme.io',
    uploadedAt: hoursAgo(95)
  });

  const r2Checklist = buildDefaultChecklist('feature', 'production').map((c) => ({ ...c, status: 'passed', updatedAt: hoursAgo(50), updatedBy: 'ci-bot@acme.io' }));
  const rel2 = {
    id: 'rel_demo_002',
    serviceId: 'svc_web_dashboard',
    version: 'v2.24.0',
    title: 'Real-Time Usage Forecasting Charts',
    environment: 'production',
    changeType: 'standard',
    blastRadius: 'single_service',
    linesChanged: 220,
    breakingChange: false,
    commitSha: '9f8e7d6c5b4a3210fedcba9876543210abcdef12',
    authorEmail: 'dev.alex@acme.io',
    createdBy: 'dev.alex@acme.io',
    revision: 1,
    status: 'deployed',
    rollbackPlan: 'Revert CDN bundle pointer to v2.23.9 via deploy script',
    internalWhisperNotes: 'Watch Safari SVG resize observer on legacy iOS.',
    publicReleaseNotes: 'Launched interactive 90-day usage forecasting charts in the Analytics tab.',
    customerNotesPublished: true,
    checklist: r2Checklist,
    cabApprovals: [
      { id: 'cab_seed_3', revision: 1, approver: 'Elena Rostova', approverEmail: 'elena.cab@acme.io', approverRole: 'engineering', decision: 'approved', comment: 'Clean UI regression run', decidedAt: hoursAgo(49) }
    ],
    evidenceItems: [],
    firstCommitAt: hoursAgo(56),
    createdAt: hoursAgo(52),
    updatedAt: hoursAgo(48),
    approvedAt: hoursAgo(49),
    deployStartedAt: hoursAgo(48.5),
    deployedAt: hoursAgo(48),
    causedIncident: false,
    incidentDetectedAt: null,
    restoredAt: null,
    rollbackVerifiedAt: null,
    rollbackDurationSec: null,
    certificate: null
  };
  rel2.risk = computeReleaseRisk(rel2, services[2], [rel1]);
  rel2.certificate = issueReleaseCertificate(state, rel2, rel2.risk, computeCabQuorum(rel2, rel2.risk));

  const r3Checklist = buildDefaultChecklist('db_migration', 'production').map((c) => ({ ...c, status: 'passed', updatedAt: hoursAgo(30), updatedBy: 'ci-bot@acme.io' }));
  const rel3 = {
    id: 'rel_demo_003',
    serviceId: 'svc_billing_worker',
    version: 'v1.19.5-rc1',
    title: 'Partitioned Invoice Ledger Index Migration',
    environment: 'production',
    changeType: 'db_migration',
    blastRadius: 'multi_service',
    linesChanged: 980,
    breakingChange: false,
    commitSha: '11223344556677889900aabbccddeeff00112233',
    authorEmail: 'dev.minh@acme.io',
    createdBy: 'dev.minh@acme.io',
    revision: 1,
    status: 'rolled_back',
    rollbackPlan: 'Drop concurrent index & switch worker pool back to v1.19.4 image digest',
    internalWhisperNotes: 'Lock contention spike on replica 2 during backfill; rolled back in 18 minutes.',
    publicReleaseNotes: '',
    customerNotesPublished: false,
    checklist: r3Checklist,
    cabApprovals: [
      { id: 'cab_seed_4', revision: 1, approver: 'Sarah Chen', approverEmail: 'sarah.cab@acme.io', approverRole: 'engineering', decision: 'approved', comment: 'Expand-contract reviewed', decidedAt: hoursAgo(29) },
      { id: 'cab_seed_5', revision: 1, approver: 'Marcus Vance', approverEmail: 'marcus.sec@acme.io', approverRole: 'security', decision: 'approved', comment: 'No PII exposure', decidedAt: hoursAgo(29) }
    ],
    evidenceItems: [],
    firstCommitAt: hoursAgo(40),
    createdAt: hoursAgo(32),
    updatedAt: hoursAgo(27),
    approvedAt: hoursAgo(29),
    deployStartedAt: hoursAgo(28),
    deployedAt: hoursAgo(27.8),
    causedIncident: true,
    incidentDetectedAt: hoursAgo(27.7),
    restoredAt: hoursAgo(27.4),
    rollbackVerifiedAt: hoursAgo(27.3),
    rollbackDurationSec: 1080,
    certificate: null
  };
  rel3.risk = computeReleaseRisk(rel3, services[3], [rel1, rel2]);
  rel3.certificate = issueReleaseCertificate(state, rel3, rel3.risk, computeCabQuorum(rel3, rel3.risk));

  // Pending CAB high-risk release ready for live demo
  const r4Checklist = buildDefaultChecklist('infra_security', 'production').map((c, idx) => ({
    ...c,
    status: idx < 3 ? 'passed' : 'pending',
    updatedAt: idx < 3 ? hoursAgo(2) : null,
    updatedBy: idx < 3 ? 'ci-bot@acme.io' : null
  }));
  const rel4 = {
    id: 'rel_demo_004',
    serviceId: 'svc_auth_core',
    version: 'v3.9.0',
    title: 'Hardware WebAuthn Passkey Enforcement & Token Rotation',
    environment: 'production',
    changeType: 'infra_security',
    blastRadius: 'core_platform',
    linesChanged: 1420,
    breakingChange: false,
    commitSha: 'deadbeef00112233445566778899aabbccddeeff',
    authorEmail: 'dev.linh@acme.io',
    createdBy: 'dev.linh@acme.io',
    revision: 1,
    status: 'pending_cab',
    rollbackPlan: 'Toggle auth.passkey_enforce=false in Consul & roll back auth-core deployment to v3.8.1',
    internalWhisperNotes: 'Awaiting final Security + QA sign-off before Q4 peak freeze.',
    publicReleaseNotes: 'Enterprise workspaces can now require hardware WebAuthn passkeys for all admin sessions.',
    customerNotesPublished: false,
    checklist: r4Checklist,
    cabApprovals: [
      { id: 'cab_seed_6', revision: 1, approver: 'Sarah Chen', approverEmail: 'sarah.cab@acme.io', approverRole: 'engineering', decision: 'approved', comment: 'Architecture & failover verified', decidedAt: hoursAgo(1) }
    ],
    evidenceItems: [],
    firstCommitAt: hoursAgo(18),
    createdAt: hoursAgo(4),
    updatedAt: hoursAgo(1),
    approvedAt: null,
    deployStartedAt: null,
    deployedAt: null,
    causedIncident: false,
    incidentDetectedAt: null,
    restoredAt: null,
    rollbackVerifiedAt: null,
    rollbackDurationSec: null,
    certificate: null
  };
  rel4.risk = computeReleaseRisk(rel4, services[1], [rel1, rel2, rel3]);

  state.releases = [rel1, rel2, rel3, rel4];

  appendAudit(state, 'workspace.initialized', 'system', 'workspace', state.workspace.slug, {
    services: services.length,
    releases: state.releases.length,
    signingKid: signingKey.kid,
    vaultKid: vaultKey.kid
  });

  return state;
}

module.exports = { createInitialState };
