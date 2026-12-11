'use strict';

const { hashPin, randomId } = require('./security');
const { registerService, createRunbook, verifyRunbookFreshness } = require('./runbook-engine');
const {
  startExecution,
  requestStepApproval,
  decideStepApproval,
  executeStep,
  completeExecution,
} = require('./execution-engine');
const { storeVaultDocument } = require('./vault-engine');
const { issuePostureCertificate } = require('./radar-engine');

function seedDemoData(store) {
  if (store.state.services.length > 0) {
    return { alreadySeeded: true, keys: {} };
  }

  const adminKey = store.createApiKey({
    name: 'Platform Admin Master Key',
    role: 'admin',
    createdBy: 'bootstrap@vanguardpay.io',
  });
  const icKey = store.createApiKey({
    name: 'Incident Commander Key',
    role: 'incident_commander',
    createdBy: 'bootstrap@vanguardpay.io',
  });
  const sreKey = store.createApiKey({
    name: 'Staff SRE Approver Key',
    role: 'sre_lead',
    createdBy: 'bootstrap@vanguardpay.io',
  });
  const opsKey = store.createApiKey({
    name: 'On-Call Operator Key',
    role: 'operator',
    createdBy: 'bootstrap@vanguardpay.io',
  });
  const auditorKey = store.createApiKey({
    name: 'SOC2 External Auditor Key',
    role: 'auditor',
    createdBy: 'bootstrap@vanguardpay.io',
  });
  const observerKey = store.createApiKey({
    name: 'Read-Only Dashboard Key',
    role: 'observer',
    createdBy: 'bootstrap@vanguardpay.io',
  });

  // 1. Register 4 production services
  const svcPayments = registerService(
    store,
    {
      slug: 'payments-ledger-api',
      name: 'Payments Ledger API',
      tier: 'tier0',
      team: 'core-payments-sre',
      ownerEmail: 'payments-sre@vanguardpay.io',
      environments: ['prod', 'staging', 'dr'],
      rtoMinutes: 10,
    },
    'elena.chen@vanguardpay.io'
  );

  const svcPostgres = registerService(
    store,
    {
      slug: 'postgres-primary-cluster',
      name: 'PostgreSQL Primary Cluster',
      tier: 'tier0',
      team: 'database-reliability',
      ownerEmail: 'dba-oncall@vanguardpay.io',
      environments: ['prod', 'staging', 'dr'],
      rtoMinutes: 15,
    },
    'elena.chen@vanguardpay.io'
  );

  const svcAuth = registerService(
    store,
    {
      slug: 'auth-edge-gateway',
      name: 'Auth Edge Gateway',
      tier: 'tier1',
      team: 'identity-security',
      ownerEmail: 'iam-oncall@vanguardpay.io',
      environments: ['prod', 'staging'],
      rtoMinutes: 20,
    },
    'elena.chen@vanguardpay.io'
  );

  const svcWebhooks = registerService(
    store,
    {
      slug: 'webhook-dispatcher',
      name: 'Merchant Webhook Dispatcher',
      tier: 'tier2',
      team: 'integrations-platform',
      ownerEmail: 'integrations-sre@vanguardpay.io',
      environments: ['prod', 'staging'],
      rtoMinutes: 45,
    },
    'elena.chen@vanguardpay.io'
  );

  const nowMs = Date.now();
  const isoDaysAgo = (d) => new Date(nowMs - d * 86400 * 1000).toISOString();

  // 2. Create 5 version-locked runbooks with varied freshness states
  const rbPgFailover = createRunbook(
    store,
    {
      slug: 'pg-primary-failover-promotion',
      title: 'PostgreSQL Primary Failover & Read-Replica Promotion',
      description: 'Controlled Patroni primary failover to standby replica with dual-control promotion gate and PgBouncer drain.',
      serviceId: svcPostgres.id,
      category: 'database_failover',
      severityLevels: ['sev1', 'sev2'],
      environments: ['prod', 'staging', 'dr'],
      ownerEmail: 'dba-oncall@vanguardpay.io',
      reviewCadenceDays: 90,
      status: 'published',
      lastVerifiedAt: isoDaysAgo(12),
      parameters: [
        { name: 'cluster_name', label: 'Patroni Cluster', type: 'identifier', required: true, defaultValue: 'pg-prod-us-east-1' },
        { name: 'target_replica', label: 'Target Replica Node', type: 'identifier', required: true, defaultValue: 'pg-node-02' },
      ],
      steps: [
        {
          id: 'check_replication_lag',
          title: 'Verify Replica LSN & Replication Lag (< 100ms)',
          kind: 'diagnostic',
          blastRadius: 'low',
          commandTemplate: 'patronictl -c /etc/patroni.yml list {{cluster_name}}',
          expectedOutput: 'Lag in MB == 0 and State == streaming for {{target_replica}}',
          timeoutSec: 120,
          checklistItems: ['Confirm primary unreachable or degraded > 60s', 'Confirm zero WAL replay lag on target replica'],
        },
        {
          id: 'pause_write_pool',
          title: 'Pause PgBouncer Write Pool During Cutover',
          kind: 'mitigation',
          blastRadius: 'high',
          requiresDualControl: false,
          rollbackStepId: 'rollback_resume_pool',
          commandTemplate: 'pgbouncer-admin --cluster {{cluster_name}} --action pause-writes',
          expectedOutput: 'PAUSE acknowledged on ledger_rw pool',
          timeoutSec: 60,
        },
        {
          id: 'promote_replica_break_glass',
          title: 'Promote Standby Replica to Primary Leader (Break-Glass)',
          kind: 'break_glass_mutation',
          blastRadius: 'critical',
          requiresDualControl: true,
          rollbackStepId: 'rollback_resume_pool',
          commandTemplate: 'patronictl -c /etc/patroni.yml failover {{cluster_name}} --candidate {{target_replica}} --force',
          expectedOutput: 'Successfully failed over to {{target_replica}}',
          timeoutSec: 180,
          checklistItems: ['Verify dual-control RFAP1 signed', 'Verify old leader fenced via STONITH'],
        },
        {
          id: 'verify_rw_canary',
          title: 'Resume Pool & Verify Read/Write Ledger Canary',
          kind: 'verification',
          blastRadius: 'low',
          commandTemplate: 'pgbouncer-admin --cluster {{cluster_name}} --action resume-and-probe',
          expectedOutput: 'Write probe latency < 15ms and 0 replication errors',
          timeoutSec: 120,
        },
        {
          id: 'rollback_resume_pool',
          title: 'Rollback: Resume Write Pool on Existing Leader',
          kind: 'rollback',
          blastRadius: 'medium',
          commandTemplate: 'pgbouncer-admin --cluster {{cluster_name}} --action resume-writes',
          expectedOutput: 'RESUME completed on existing primary',
          timeoutSec: 90,
        },
      ],
    },
    'elena.chen@vanguardpay.io'
  );

  const rbPaymentsCircuit = createRunbook(
    store,
    {
      slug: 'payments-ledger-circuit-reset',
      title: 'Payments Ledger Circuit-Breaker Reset & Settlement Reconcile',
      description: 'Safely inspect stuck settlement batches, flush circuit-breaker state, and verify idempotent replay.',
      serviceId: svcPayments.id,
      category: 'incident_response',
      severityLevels: ['sev1', 'sev2'],
      environments: ['prod', 'staging'],
      ownerEmail: 'payments-sre@vanguardpay.io',
      reviewCadenceDays: 90,
      status: 'published',
      lastVerifiedAt: isoDaysAgo(18),
      parameters: [
        { name: 'region', label: 'AWS Region', type: 'enum', required: true, defaultValue: 'us-east-1', enumValues: ['us-east-1', 'eu-west-1', 'ap-southeast-1'] },
        { name: 'batch_window', label: 'Batch Window', type: 'identifier', required: true, defaultValue: '15m' },
      ],
      steps: [
        {
          id: 'inspect_circuit_state',
          title: 'Inspect Payment Gateway Circuit-Breaker Metrics',
          kind: 'diagnostic',
          blastRadius: 'low',
          commandTemplate: 'vpay-ops circuit status --region {{region}} --window {{batch_window}}',
          expectedOutput: 'Displays OPEN circuits and error ratios per acquirer',
          timeoutSec: 120,
        },
        {
          id: 'reset_circuit_break_glass',
          title: 'Reset Circuit Breaker & Re-Enable Settlement Queue',
          kind: 'break_glass_mutation',
          blastRadius: 'critical',
          requiresDualControl: true,
          rollbackStepId: 'rollback_trip_circuit',
          commandTemplate: 'vpay-ops circuit reset --region {{region}} --mode half-open',
          expectedOutput: 'Circuit transitioned to HALF_OPEN with 5% canary traffic',
          timeoutSec: 120,
        },
        {
          id: 'verify_settlement_slo',
          title: 'Verify Settlement Error Rate < 0.1%',
          kind: 'verification',
          blastRadius: 'low',
          commandTemplate: 'vpay-ops settlement probe --region {{region}} --samples 50',
          expectedOutput: '50/50 probes OK, p99 < 180ms',
          timeoutSec: 180,
        },
        {
          id: 'rollback_trip_circuit',
          title: 'Rollback: Re-Open Circuit Breaker to Protect Ledger',
          kind: 'rollback',
          blastRadius: 'medium',
          commandTemplate: 'vpay-ops circuit trip --region {{region}}',
          expectedOutput: 'Circuit forced OPEN; traffic routed to fallback acquirer',
          timeoutSec: 60,
        },
      ],
    },
    'elena.chen@vanguardpay.io'
  );

  createRunbook(
    store,
    {
      slug: 'auth-edge-jwks-emergency-revoke',
      title: 'Auth Edge Gateway Compromised Signing Key Emergency Revocation',
      description: 'Revoke compromised JWT signing KID at edge and force token refresh without global lockout.',
      serviceId: svcAuth.id,
      category: 'security_containment',
      severityLevels: ['sev1', 'sev2'],
      environments: ['prod', 'staging'],
      ownerEmail: 'iam-oncall@vanguardpay.io',
      reviewCadenceDays: 90,
      status: 'published',
      // Expiring in 7 days (verified 83 days ago)
      lastVerifiedAt: isoDaysAgo(83),
      parameters: [
        { name: 'compromised_kid', label: 'Compromised KID', type: 'identifier', required: true, defaultValue: 'jwt-2026-q4-a' },
      ],
      steps: [
        {
          id: 'publish_standby_key',
          title: 'Promote Pre-Warmed Standby Ed25519 Key in JWKS',
          kind: 'mitigation',
          blastRadius: 'high',
          rollbackStepId: 'rollback_restore_kid',
          commandTemplate: 'auth-edge-ctl jwks promote-standby',
          expectedOutput: 'New active KID propagated to edge PoPs',
          timeoutSec: 120,
        },
        {
          id: 'revoke_compromised_kid',
          title: 'Revoke Compromised Signing KID Globally',
          kind: 'break_glass_mutation',
          blastRadius: 'critical',
          requiresDualControl: true,
          rollbackStepId: 'rollback_restore_kid',
          commandTemplate: 'auth-edge-ctl jwks revoke --kid {{compromised_kid}}',
          expectedOutput: 'KID removed from active verifier set across all edge nodes',
          timeoutSec: 120,
        },
        {
          id: 'verify_login_health',
          title: 'Verify OIDC Login & Refresh Token Success Rate',
          kind: 'verification',
          blastRadius: 'low',
          commandTemplate: 'auth-edge-ctl probe-auth --expected-rate 99.9',
          expectedOutput: 'Auth probe >= 99.9% success',
          timeoutSec: 90,
        },
        {
          id: 'rollback_restore_kid',
          title: 'Rollback: Re-Admit Verification-Only Key During Migration',
          kind: 'rollback',
          blastRadius: 'high',
          commandTemplate: 'auth-edge-ctl jwks verify-only --kid {{compromised_kid}}',
          expectedOutput: 'KID restored in verify-only mode',
          timeoutSec: 90,
        },
      ],
    },
    'marcus.vance@vanguardpay.io'
  );

  createRunbook(
    store,
    {
      slug: 'webhook-dlq-drain-replay',
      title: 'Merchant Webhook Dead-Letter Queue Controlled Drain & Replay',
      description: 'Drain rate-limited merchant webhook DLQ safely with concurrency throttling.',
      serviceId: svcWebhooks.id,
      category: 'incident_response',
      severityLevels: ['sev2', 'sev3'],
      environments: ['prod', 'staging'],
      ownerEmail: 'integrations-sre@vanguardpay.io',
      reviewCadenceDays: 90,
      status: 'published',
      // Stale (verified 108 days ago -> 18 days overdue)
      lastVerifiedAt: isoDaysAgo(108),
      parameters: [
        { name: 'merchant_id', label: 'Merchant ID', type: 'identifier', required: true, defaultValue: 'merch_global_01' },
        { name: 'rate_limit', label: 'Replay Rate (req/s)', type: 'number', required: true, defaultValue: '25' },
      ],
      steps: [
        {
          id: 'check_dlq_depth',
          title: 'Inspect DLQ Depth & Error Signatures',
          kind: 'diagnostic',
          blastRadius: 'low',
          commandTemplate: 'wh-ctl dlq stats --merchant {{merchant_id}}',
          expectedOutput: 'Reports queued DLQ messages and HTTP status histogram',
          timeoutSec: 60,
        },
        {
          id: 'replay_dlq_throttled',
          title: 'Replay DLQ Batch with Rate Limit',
          kind: 'mitigation',
          blastRadius: 'medium',
          commandTemplate: 'wh-ctl dlq replay --merchant {{merchant_id}} --rps {{rate_limit}}',
          expectedOutput: 'DLQ replay worker started with throttle cap',
          timeoutSec: 300,
        },
        {
          id: 'verify_dlq_empty',
          title: 'Verify DLQ Depth Returning to Zero',
          kind: 'verification',
          blastRadius: 'low',
          commandTemplate: 'wh-ctl dlq stats --merchant {{merchant_id}}',
          expectedOutput: 'DLQ depth == 0 and 2xx delivery rate > 99%',
          timeoutSec: 120,
        },
      ],
    },
    'priya.patel@vanguardpay.io'
  );

  // 3. Seed one verified drill attestation on pg-primary-failover-promotion
  verifyRunbookFreshness(
    store,
    rbPgFailover.id,
    {
      drillMode: 'staging_dry_run',
      notes: 'Q4 DR tabletop + staging failover completed in 4m12s with zero lost transactions.',
    },
    'elena.chen@vanguardpay.io'
  );

  // 4. Seed one completed incident execution with full Dual-Control RFAP1 + RFEX1 certificates
  const execDone = startExecution(
    store,
    {
      runbookId: rbPaymentsCircuit.id,
      incidentId: 'INC-4821',
      incidentTitle: 'US-East-1 Acquirer Timeout Spike & Circuit Breaker Reset',
      environment: 'prod',
      severity: 'sev1',
      mode: 'live_incident',
      parameters: { region: 'us-east-1', batch_window: '15m' },
    },
    'alex.rivera@vanguardpay.io',
    'operator'
  );
  executeStep(
    store,
    execDone.id,
    'inspect_circuit_state',
    { status: 'completed', durationSec: 45, outputSummary: 'Acquirer-A circuit OPEN (error ratio 18.4%); fallback healthy.' },
    'alex.rivera@vanguardpay.io'
  );
  const aprDone = requestStepApproval(
    store,
    execDone.id,
    'reset_circuit_break_glass',
    { justification: 'Acquirer-A confirmed upstream recovery; ready for 5% half-open canary reset.', ttlMinutes: 30 },
    'alex.rivera@vanguardpay.io'
  );
  decideStepApproval(
    store,
    aprDone.id,
    'approve',
    { notes: 'Verified Acquirer-A status page green; approved half-open canary.' },
    'elena.chen@vanguardpay.io',
    'sre_lead'
  );
  executeStep(
    store,
    execDone.id,
    'reset_circuit_break_glass',
    { status: 'completed', durationSec: 38, outputSummary: 'Circuit set to HALF_OPEN; 5% canary traffic flowing cleanly.' },
    'alex.rivera@vanguardpay.io'
  );
  executeStep(
    store,
    execDone.id,
    'verify_settlement_slo',
    { status: 'completed', durationSec: 62, outputSummary: '50/50 settlement probes OK; p99 latency 112ms.' },
    'alex.rivera@vanguardpay.io'
  );
  completeExecution(
    store,
    execDone.id,
    { outcome: 'succeeded', outcomeSummary: 'Circuit restored to CLOSED; zero duplicate settlements.' },
    'alex.rivera@vanguardpay.io'
  );

  // 5. Seed one active GameDay execution awaiting break-glass approval so console is immediately interactive
  const execActive = startExecution(
    store,
    {
      runbookId: rbPgFailover.id,
      incidentId: 'GD-2026-Q4',
      incidentTitle: 'Q4 DORA Resilience GameDay — Staging Primary Failover',
      environment: 'staging',
      severity: 'sev2',
      mode: 'gameday_drill',
      parameters: { cluster_name: 'pg-staging-us-east-1', target_replica: 'pg-stg-node-02' },
    },
    'alex.rivera@vanguardpay.io',
    'operator'
  );
  executeStep(
    store,
    execActive.id,
    'check_replication_lag',
    { status: 'completed', durationSec: 28, outputSummary: 'pg-stg-node-02 streaming cleanly; replication lag 0 MB.' },
    'alex.rivera@vanguardpay.io'
  );
  executeStep(
    store,
    execActive.id,
    'pause_write_pool',
    { status: 'completed', durationSec: 19, outputSummary: 'PgBouncer write pool paused for staging failover test.' },
    'alex.rivera@vanguardpay.io'
  );
  requestStepApproval(
    store,
    execActive.id,
    'promote_replica_break_glass',
    { justification: 'Staging Q4 GameDay replica promotion test under SOC2 CC7.4 / DORA evidence plan.', ttlMinutes: 60 },
    'alex.rivera@vanguardpay.io'
  );

  // 6. Seed encrypted RCA artifact in AES-256-GCM vault
  storeVaultDocument(
    store,
    {
      title: 'INC-4821 Post-Incident RCA & Acquirer Telemetry Transcript',
      docType: 'post_incident_rca',
      classification: 'confidential',
      executionId: execDone.id,
      runbookId: rbPaymentsCircuit.id,
      content:
        'Root Cause: Upstream TLS handshake pool saturation at Acquirer-A caused 18.4% 504 errors for 6 minutes.\nMitigation: Executed payments-ledger-circuit-reset v1 under dual-control approval (RFAP1).\nAction Items: Added automated circuit half-open jitter and reduced probe timeout to 2s.',
    },
    'elena.chen@vanguardpay.io'
  );

  // 7. Issue initial Workspace Posture Certificate (RFPS1)
  issuePostureCertificate(store, 'elena.chen@vanguardpay.io');

  // 8. Seed Zero-Leakage PIN-gated External Auditor & Stakeholder Portal
  store.state.portals.push({
    id: randomId('prtl_', 8),
    slug: 'vanguard-soc2-audit',
    title: 'VanguardPay SOC2 CC7.4 & DORA Incident Evidence Portal',
    recipientOrg: 'Deloitte / Enterprise Security Assurance',
    pinHash: hashPin('8842'),
    allowedServiceIds: [svcPayments.id, svcPostgres.id],
    includeExecutions: true,
    includeCertificates: true,
    active: true,
    createdBy: 'elena.chen@vanguardpay.io',
    createdAt: new Date().toISOString(),
  });
  store.save();

  return {
    alreadySeeded: false,
    keys: {
      admin: adminKey.token,
      incident_commander: icKey.token,
      sre_lead: sreKey.token,
      operator: opsKey.token,
      auditor: auditorKey.token,
      observer: observerKey.token,
    },
    portalSlug: 'vanguard-soc2-audit',
    portalPin: '8842',
  };
}

module.exports = { seedDemoData };
