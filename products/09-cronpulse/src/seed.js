import { computeNextExpectedAt } from './cron-parser.js';
import { computeDurationStats } from './anomaly-engine.js';
import { createAuditEntry } from './audit-chain.js';
import { sha256Hex } from './security.js';

export function buildSeedData() {
  const now = Date.now();
  const isoAgo = (minutes) => new Date(now - minutes * 60_000).toISOString();
  const isoAhead = (minutes) => new Date(now + minutes * 60_000).toISOString();

  const monitors = [
    {
      id: 'mon_pg_backup',
      name: 'PostgreSQL Nightly Backup (Primary)',
      slug: 'postgres-nightly-backup',
      description: 'Logical pg_dump + Zstd compression + S3 Glacier upload with checksum verification',
      environment: 'production',
      tags: ['database', 'critical', 'backup'],
      scheduleType: 'cron',
      cronExpression: '0 2 * * *',
      intervalSec: null,
      timezone: 'UTC',
      gracePeriodSec: 300,
      maxRunDurationSec: 1800,
      minDurationMs: 10_000,
      maxDurationMs: 300_000,
      allowOverlap: false,
      failureThreshold: 1,
      expectedOutputKeyword: 'UPLOAD_VERIFIED',
      forbiddenOutputKeyword: 'FATAL:',
      anomalyConfig: { enabled: true, minBaselineSamples: 5, spikeMultiplier: 2.2, dropRatio: 0.25, zScoreThreshold: 3.0 },
      publicVisible: true,
      paused: false,
      pingKey: 'cp_ping_seed_pgbackup_01a2b3c4d5e6f708',
      status: 'up',
      lastPingAt: isoAgo(180),
      lastStartedAt: isoAgo(181),
      lastCompletedAt: isoAgo(180),
      lastDurationMs: 42_310,
      lastExitCode: 0,
      activeRunId: null,
      consecutiveFailures: 0,
      baselineStats: null,
      nextExpectedAt: null,
      createdAt: isoAgo(14_400),
      updatedAt: isoAgo(180)
    },
    {
      id: 'mon_stripe_recon',
      name: 'Stripe Subscription & Invoice Reconciler',
      slug: 'stripe-invoice-reconcile',
      description: 'Syncs unpaid invoices, proration webhooks, and MRR ledger every 15 minutes',
      environment: 'production',
      tags: ['billing', 'critical', 'saas'],
      scheduleType: 'cron',
      cronExpression: '*/15 * * * *',
      intervalSec: null,
      timezone: 'UTC',
      gracePeriodSec: 120,
      maxRunDurationSec: 300,
      minDurationMs: null,
      maxDurationMs: 60_000,
      allowOverlap: false,
      failureThreshold: 1,
      expectedOutputKeyword: 'reconciled=',
      forbiddenOutputKeyword: 'StripeAPIError',
      anomalyConfig: { enabled: true, minBaselineSamples: 5, spikeMultiplier: 2.5, dropRatio: 0.2, zScoreThreshold: 3.0 },
      publicVisible: true,
      paused: false,
      pingKey: 'cp_ping_seed_stripe_1122334455667788',
      status: 'up',
      lastPingAt: isoAgo(6),
      lastStartedAt: isoAgo(6.1),
      lastCompletedAt: isoAgo(6),
      lastDurationMs: 3_420,
      lastExitCode: 0,
      activeRunId: null,
      consecutiveFailures: 0,
      baselineStats: null,
      nextExpectedAt: null,
      createdAt: isoAgo(14_400),
      updatedAt: isoAgo(6)
    },
    {
      id: 'mon_warehouse_etl',
      name: 'Analytics Warehouse Hourly ETL',
      slug: 'warehouse-etl-hourly',
      description: 'Aggregates raw event partitions into daily funnel & cohort materialized tables',
      environment: 'production',
      tags: ['analytics', 'etl'],
      scheduleType: 'cron',
      cronExpression: '5 * * * *',
      intervalSec: null,
      timezone: 'UTC',
      gracePeriodSec: 180,
      maxRunDurationSec: 900,
      minDurationMs: null,
      maxDurationMs: null,
      allowOverlap: false,
      failureThreshold: 1,
      expectedOutputKeyword: '',
      forbiddenOutputKeyword: 'OutOfMemory',
      anomalyConfig: { enabled: true, minBaselineSamples: 5, spikeMultiplier: 2.2, dropRatio: 0.25, zScoreThreshold: 2.8 },
      publicVisible: true,
      paused: false,
      pingKey: 'cp_ping_seed_etl_2233445566778899',
      status: 'anomaly',
      lastPingAt: isoAgo(22),
      lastStartedAt: isoAgo(23),
      lastCompletedAt: isoAgo(22),
      lastDurationMs: 38_900,
      lastExitCode: 0,
      activeRunId: null,
      consecutiveFailures: 0,
      baselineStats: null,
      nextExpectedAt: null,
      createdAt: isoAgo(10_000),
      updatedAt: isoAgo(22)
    },
    {
      id: 'mon_ssl_renew',
      name: 'ACME TLS Certificate Auto-Renewer',
      slug: 'ssl-cert-renewer',
      description: 'Checks Let\'s Encrypt domains and reloads edge Nginx TLS certs',
      environment: 'production',
      tags: ['security', 'infra'],
      scheduleType: 'cron',
      cronExpression: '0 4 * * 1,4',
      intervalSec: null,
      timezone: 'UTC',
      gracePeriodSec: 600,
      maxRunDurationSec: 600,
      minDurationMs: null,
      maxDurationMs: null,
      allowOverlap: false,
      failureThreshold: 1,
      expectedOutputKeyword: '',
      forbiddenOutputKeyword: '',
      anomalyConfig: { enabled: true, minBaselineSamples: 5, spikeMultiplier: 2.5, dropRatio: 0.25, zScoreThreshold: 3.0 },
      publicVisible: true,
      paused: false,
      pingKey: 'cp_ping_seed_ssl_33445566778899aa',
      status: 'up',
      lastPingAt: isoAgo(720),
      lastStartedAt: isoAgo(720.2),
      lastCompletedAt: isoAgo(720),
      lastDurationMs: 1_840,
      lastExitCode: 0,
      activeRunId: null,
      consecutiveFailures: 0,
      baselineStats: null,
      nextExpectedAt: null,
      createdAt: isoAgo(20_000),
      updatedAt: isoAgo(720)
    },
    {
      id: 'mon_worker_heartbeat',
      name: 'Queue Worker Dead-Man\'s-Switch',
      slug: 'queue-worker-heartbeat',
      description: 'Interval heartbeat emitted every 60s by the main background job processor',
      environment: 'production',
      tags: ['workers', 'heartbeat'],
      scheduleType: 'interval',
      cronExpression: null,
      intervalSec: 300,
      timezone: 'UTC',
      gracePeriodSec: 90,
      maxRunDurationSec: 120,
      minDurationMs: null,
      maxDurationMs: null,
      allowOverlap: true,
      failureThreshold: 1,
      expectedOutputKeyword: '',
      forbiddenOutputKeyword: '',
      anomalyConfig: { enabled: false, minBaselineSamples: 5, spikeMultiplier: 2.5, dropRatio: 0.25, zScoreThreshold: 3.0 },
      publicVisible: false,
      paused: false,
      pingKey: 'cp_ping_seed_worker_445566778899aabb',
      status: 'up',
      lastPingAt: isoAgo(1),
      lastStartedAt: isoAgo(1),
      lastCompletedAt: isoAgo(1),
      lastDurationMs: 42,
      lastExitCode: 0,
      activeRunId: null,
      consecutiveFailures: 0,
      baselineStats: null,
      nextExpectedAt: null,
      createdAt: isoAgo(8_000),
      updatedAt: isoAgo(1)
    },
    {
      id: 'mon_staging_seed',
      name: 'Staging Demo DB Nightly Refresh',
      slug: 'staging-db-refresh',
      description: 'Anonymizes and refreshes staging database snapshot from sanitized fixture',
      environment: 'staging',
      tags: ['staging', 'database'],
      scheduleType: 'cron',
      cronExpression: '30 3 * * *',
      intervalSec: null,
      timezone: 'Asia/Ho_Chi_Minh',
      gracePeriodSec: 300,
      maxRunDurationSec: 1200,
      minDurationMs: null,
      maxDurationMs: null,
      allowOverlap: false,
      failureThreshold: 2,
      expectedOutputKeyword: '',
      forbiddenOutputKeyword: '',
      anomalyConfig: { enabled: true, minBaselineSamples: 5, spikeMultiplier: 2.5, dropRatio: 0.25, zScoreThreshold: 3.0 },
      publicVisible: false,
      paused: true,
      pingKey: 'cp_ping_seed_staging_5566778899aabbcc',
      status: 'paused',
      lastPingAt: isoAgo(1500),
      lastStartedAt: isoAgo(1501),
      lastCompletedAt: isoAgo(1500),
      lastDurationMs: 14_200,
      lastExitCode: 0,
      activeRunId: null,
      consecutiveFailures: 0,
      baselineStats: null,
      nextExpectedAt: null,
      createdAt: isoAgo(9_000),
      updatedAt: isoAgo(1500)
    }
  ];

  const runs = [];
  const seedSeries = [
    { monitorId: 'mon_pg_backup', durations: [41200, 42800, 40950, 43100, 41900, 42310], stepMin: 1440, out: 'pg_dump completed: 4.18GB -> s3://prod-backups/pg.zst [UPLOAD_VERIFIED]' },
    { monitorId: 'mon_stripe_recon', durations: [3150, 3290, 3410, 3220, 3380, 3420], stepMin: 15, out: 'Stripe sync complete: reconciled=184 invoices, discrepancies=0' },
    { monitorId: 'mon_warehouse_etl', durations: [11200, 11850, 12100, 11400, 11950, 11600], stepMin: 60, out: 'ETL partition load ok: rows=248190' },
    { monitorId: 'mon_ssl_renew', durations: [1790, 1820, 1910, 1805, 1840], stepMin: 4320, out: 'All 12 certificates valid (>30d remaining)' },
    { monitorId: 'mon_worker_heartbeat', durations: [38, 44, 41, 39, 42], stepMin: 5, out: 'queue_depth=4 workers=8 ok' }
  ];

  let runCounter = 1;
  for (const s of seedSeries) {
    s.durations.forEach((dur, idx) => {
      const ago = (s.durations.length - idx) * s.stepMin;
      runs.push({
        id: `run_seed_${String(runCounter++).padStart(3, '0')}`,
        monitorId: s.monitorId,
        status: 'success',
        startedAt: isoAgo(ago + dur / 60_000),
        finishedAt: isoAgo(ago),
        durationMs: dur,
        exitCode: 0,
        host: 'prod-cron-01.internal',
        output: s.out,
        anomalies: []
      });
    });
  }

  // Add one realistic recent duration spike anomaly on warehouse ETL
  runs.unshift({
    id: 'run_seed_anomaly_01',
    monitorId: 'mon_warehouse_etl',
    status: 'anomaly',
    startedAt: isoAgo(23),
    finishedAt: isoAgo(22),
    durationMs: 38_900,
    exitCode: 0,
    host: 'prod-etl-02.internal',
    output: 'ETL partition load ok: rows=912440 (slow index rebuild detected)',
    anomalies: [
      {
        type: 'DURATION_SPIKE',
        severity: 'high',
        message: 'Runtime spike detected: 38900ms vs p95 12062ms (median 11725ms, z=79.55)',
        metric: 38_900,
        baseline: 12_062,
        zScore: 79.55
      }
    ]
  });

  // Sort runs newest first
  runs.sort((a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime());

  // Compute baseline stats & nextExpectedAt for all seeded monitors
  for (const m of monitors) {
    const durs = runs.filter((r) => r.monitorId === m.id && r.status === 'success').map((r) => r.durationMs);
    m.baselineStats = computeDurationStats(durs);
    m.nextExpectedAt = computeNextExpectedAt(m, new Date(now));
  }

  const incidents = [
    {
      id: 'inc_seed_etl_spike',
      monitorId: 'mon_warehouse_etl',
      monitorName: 'Analytics Warehouse Hourly ETL',
      environment: 'production',
      type: 'DURATION_SPIKE',
      severity: 'high',
      status: 'open',
      acknowledged: false,
      acknowledgedAt: null,
      acknowledgedBy: null,
      summary: 'Anomaly on "Analytics Warehouse Hourly ETL": Runtime spike detected: 38900ms vs p95 12062ms',
      details: { runId: 'run_seed_anomaly_01', durationMs: 38_900, baselineP95Ms: 12_062 },
      occurrences: 1,
      openedAt: isoAgo(22),
      lastSeenAt: isoAgo(22),
      resolvedAt: null,
      resolutionNote: null,
      mttrSec: null
    },
    {
      id: 'inc_seed_stripe_resolved',
      monitorId: 'mon_stripe_recon',
      monitorName: 'Stripe Subscription & Invoice Reconciler',
      environment: 'production',
      type: 'MISSED_RUN',
      severity: 'critical',
      status: 'resolved',
      acknowledged: true,
      acknowledgedAt: isoAgo(415),
      acknowledgedBy: 'admin',
      summary: 'Dead-man\'s-switch triggered: missed expected check-in by 145s during deploy restart',
      details: { overdueSec: 145 },
      occurrences: 1,
      openedAt: isoAgo(420),
      lastSeenAt: isoAgo(420),
      resolvedAt: isoAgo(412),
      resolutionNote: 'Recovered cleanly after container restart',
      mttrSec: 480
    }
  ];

  const maintenanceWindows = [
    {
      id: 'mnt_seed_sunday_db',
      name: 'Sunday Scheduled RDS Vacuum & Patching',
      reason: 'Monthly PostgreSQL minor version upgrade window',
      scope: 'tag',
      environment: 'production',
      monitorIds: [],
      tags: ['database'],
      startsAt: isoAhead(2880),
      endsAt: isoAhead(2940),
      enabled: true,
      createdAt: isoAgo(1440)
    }
  ];

  const webhooks = [
    {
      id: 'whk_seed_ops_slack',
      name: 'Ops Pager & Slack #cron-alerts',
      url: 'https://hooks.example.com/services/T0000/B0000/CRONPULSE_DEMO',
      format: 'slack',
      environment: '*',
      events: ['incident.opened', 'incident.resolved', 'anomaly.detected'],
      enabled: false,
      secret: 'whsec_seed_demo_signing_key_9f8e7d6c5b4a3210',
      previousSecret: null,
      previousSecretExpiresAt: null,
      createdAt: isoAgo(14_400)
    }
  ];

  const tokens = [
    {
      id: 'tok_seed_readonly_ci',
      name: 'Grafana & CI Read-Only Reader',
      prefix: 'cp_tok_seed_ro...',
      tokenHash: sha256Hex('cp_tok_seed_readonly_demo_token_0001'),
      scopes: ['read'],
      environment: 'production',
      createdAt: isoAgo(7200),
      expiresAt: null,
      revokedAt: null,
      lastUsedAt: isoAgo(45),
      usageCount: 128
    }
  ];

  const auditEntries = [];
  const a1 = createAuditEntry(null, {
    actor: 'system',
    action: 'workspace.initialized',
    resourceType: 'system',
    resourceId: 'cronpulse',
    summary: 'Initialized CronPulse commercial workspace with 6 production & staging monitors'
  });
  auditEntries.push(a1);
  const a2 = createAuditEntry(a1, {
    actor: 'evaluator',
    action: 'incident.anomaly',
    resourceType: 'monitor',
    resourceId: 'mon_warehouse_etl',
    summary: 'Runtime anomaly (DURATION_SPIKE) detected on "Analytics Warehouse Hourly ETL"'
  });
  auditEntries.push(a2);

  return {
    schemaVersion: 1,
    monitors,
    runs,
    incidents,
    maintenanceWindows,
    webhooks,
    webhookDeliveries: [],
    tokens,
    auditEntries
  };
}
