'use strict';

const { randomId, hashPin, signToken } = require('./security');
const { registerService } = require('./topology-engine');
const {
  createScenario,
  createGameDay,
  startGameDay,
  ingestTelemetrySample,
  completeGameDay,
} = require('./gameday-engine');
const {
  requestBlastRadiusWaiver,
  decideBlastRadiusWaiver,
} = require('./gate-engine');
const { storeVaultDocument } = require('./vault-engine');

function seedDemoWorkspace(store) {
  if (!store || !store.state) {
    throw new Error('ChaosStore instance is required for seeding');
  }
  if (Array.isArray(store.state.apiKeys) && store.state.apiKeys.length > 0) {
    return { seeded: false, keys: {}, demoPortal: null };
  }

  // 1. Seed 6 RBAC API Keys
  const roleSpecs = [
    { role: 'admin', name: 'AegisPay Platform Admin', email: 'admin@aegispay.io' },
    { role: 'sre_lead', name: 'Core SRE Incident Commander', email: 'sre-lead@aegispay.io' },
    { role: 'security_lead', name: 'DORA Security & Risk Lead', email: 'security-lead@aegispay.io' },
    { role: 'chaos_engineer', name: 'Staff Chaos Engineer', email: 'chaos-eng@aegispay.io' },
    { role: 'auditor', name: 'External DORA / SOC2 Auditor', email: 'auditor@aegispay.io' },
    { role: 'observer', name: 'Executive Observer (Read-Only)', email: 'observer@aegispay.io' },
  ];

  const keys = {};
  const actors = {};
  for (const spec of roleSpecs) {
    const { record, rawKey } = store.addApiKey({
      name: spec.name,
      role: spec.role,
      email: spec.email,
      createdBy: 'bootstrap@aegispay.io',
    });
    keys[spec.role] = rawKey;
    actors[spec.role] = {
      id: record.id,
      name: record.name,
      role: record.role,
      email: record.email,
    };
  }

  // 2. Seed 4 AegisPay Core Infrastructure Services
  registerService(
    store,
    {
      name: 'Payments Ledger Core',
      slug: 'payments-ledger',
      tier: 'tier-0',
      environment: 'production',
      ownerTeam: 'Core Ledger SRE',
      ownerEmail: 'sre-lead@aegispay.io',
      dependsOn: [],
      criticalCustomersCount: 420000,
      rtoTargetMinutes: 5,
      rpoTargetMinutes: 0,
      description: 'Double-entry settlement ledger processing real-time SEPA & card clearing.',
    },
    actors.admin
  );

  registerService(
    store,
    {
      name: 'Checkout Gateway API',
      slug: 'checkout-gateway',
      tier: 'tier-0',
      environment: 'production',
      ownerTeam: 'Checkout Reliability',
      ownerEmail: 'sre-lead@aegispay.io',
      dependsOn: ['payments-ledger'],
      criticalCustomersCount: 380000,
      rtoTargetMinutes: 5,
      rpoTargetMinutes: 1,
      description: 'Merchant checkout orchestration edge API with idempotent authorization.',
    },
    actors.admin
  );

  registerService(
    store,
    {
      name: 'Real-Time Fraud Scorer',
      slug: 'fraud-scorer',
      tier: 'tier-1',
      environment: 'production',
      ownerTeam: 'Risk & ML Platform',
      ownerEmail: 'security-lead@aegispay.io',
      dependsOn: ['payments-ledger'],
      criticalCustomersCount: 250000,
      rtoTargetMinutes: 15,
      rpoTargetMinutes: 5,
      description: 'Low-latency ML fraud inference pipeline scoring live payment authorizations.',
    },
    actors.admin
  );

  registerService(
    store,
    {
      name: 'Sandbox Payment Simulator',
      slug: 'sandbox-simulator',
      tier: 'tier-2',
      environment: 'staging',
      ownerTeam: 'Developer Experience',
      ownerEmail: 'chaos-eng@aegispay.io',
      dependsOn: [],
      criticalCustomersCount: 1500,
      rtoTargetMinutes: 60,
      rpoTargetMinutes: 30,
      description: 'Non-production staging simulator for merchant webhook & failover drills.',
    },
    actors.admin
  );

  // 3. Seed 3 Reusable Fault Scenarios
  const azFailoverScenario = createScenario(
    store,
    {
      code: 'DORA_AZ_FAILOVER_T0',
      name: 'Availability Zone Blackhole Failover',
      faultType: 'az_failover',
      targetTier: 'tier-0',
      defaultParameters: {
        targetZone: 'eu-central-1a',
        drainMode: 'immediate_route_evacuation',
        durationSeconds: 300,
      },
      hypothesisTemplate:
        'Cross-AZ load balancers drain eu-central-1a within 60s; error rate stays <= 1.5% and p99 latency stays <= 600ms.',
      rollbackRunbookTemplate:
        '1. Re-enable eu-central-1a ingress routes. 2. Restore Envoy locality weights. 3. Confirm zero ledger replication lag.',
      doraControls: ['DORA-ART24', 'DORA-ART25', 'DORA-ART26-TLPT', 'SOC2-A1.3'],
    },
    actors.chaos_engineer
  );

  const dbLatencyScenario = createScenario(
    store,
    {
      code: 'DB_PRIMARY_LATENCY_SPIKE',
      name: 'Database Primary Latency Spike (+900ms)',
      faultType: 'latency_injection',
      targetTier: 'tier-0',
      defaultParameters: {
        injectedLatencyMs: 900,
        jitterMs: 180,
        targetDependency: 'postgres-primary-pool',
      },
      hypothesisTemplate:
        'Circuit breakers shed slow DB reads to read-replicas; checkout-gateway p99 latency stays <= 650ms and error rate <= 2.0%.',
      rollbackRunbookTemplate:
        '1. Flush tc/netem latency qdisc on DB proxy. 2. Reset PgBouncer connection pools. 3. Verify checkout SLO green.',
      doraControls: ['DORA-ART24', 'DORA-ART25', 'SOC2-A1.2'],
    },
    actors.chaos_engineer
  );

  createScenario(
    store,
    {
      code: 'K8S_STATELESS_POD_KILL',
      name: 'Kubernetes Stateless Replica Pod Kill (33%)',
      faultType: 'pod_kill',
      targetTier: 'tier-1',
      defaultParameters: {
        killRatioPct: 33,
        gracePeriodSeconds: 0,
        namespace: 'aegispay-prod',
      },
      hypothesisTemplate:
        'PodDisruptionBudget preserves minimum healthy replicas and HPA replaces terminated pods within 90s with zero dropped transactions.',
      rollbackRunbookTemplate:
        '1. Pause chaos-mesh PodChaos schedule. 2. Confirm ReplicaSet ready == desired. 3. Inspect dead-letter queue.',
      doraControls: ['DORA-ART24', 'SOC2-A1.3'],
    },
    actors.chaos_engineer
  );

  // 4. GameDay #1: Completed payments-ledger AZ Failover with Dual-Control CFWA1 + CFGD1
  const gd1 = createGameDay(
    store,
    {
      serviceSlug: 'payments-ledger',
      scenarioId: azFailoverScenario.id,
      title: 'Q4 DORA TLPT — Payments Ledger EU-Central AZ Failover',
      faultType: 'az_failover',
      injectedPct: 50,
      faultParameters: {
        targetZone: 'eu-central-1a',
        drainMode: 'immediate_route_evacuation',
        durationSeconds: 300,
      },
      guardrails: {
        maxErrorRatePct: 2.0,
        maxP99LatencyMs: 750,
        minAvailabilityPct: 99.5,
        maxDurationMinutes: 25,
      },
      doraControls: ['DORA-ART24', 'DORA-ART25', 'DORA-ART26-TLPT', 'SOC2-A1.3'],
    },
    actors.chaos_engineer
  );

  const wav1 = requestBlastRadiusWaiver(
    store,
    {
      gameDayId: gd1.id,
      justification:
        'Approved Q4 DORA Art. 26 Tier-0 AZ failover verification during low-volume European settlement window with SRE on-call bridge active.',
      ttlHours: 24,
    },
    actors.chaos_engineer
  );
  decideBlastRadiusWaiver(
    store,
    wav1.id,
    {
      decision: 'approved',
      decisionNotes: 'Independent Security Lead sign-off verified rollback runbook and guardrails.',
    },
    actors.security_lead
  );

  startGameDay(store, gd1.id, {}, actors.sre_lead);
  ingestTelemetrySample(
    store,
    gd1.id,
    {
      phase: 'baseline',
      errorRatePct: 0.08,
      p99LatencyMs: 112,
      availabilityPct: 99.99,
      saturationPct: 34,
      note: 'Pre-injection steady-state baseline across 3 AZs.',
    },
    actors.sre_lead
  );
  ingestTelemetrySample(
    store,
    gd1.id,
    {
      phase: 'injection',
      errorRatePct: 0.64,
      p99LatencyMs: 428,
      availabilityPct: 99.82,
      saturationPct: 68,
      note: 'eu-central-1a blackholed; automatic DNS + Envoy failover active within SLO.',
    },
    actors.sre_lead
  );
  ingestTelemetrySample(
    store,
    gd1.id,
    {
      phase: 'recovery',
      errorRatePct: 0.11,
      p99LatencyMs: 129,
      availabilityPct: 99.98,
      saturationPct: 39,
      note: 'Steady-state fully restored with zero ledger reconciliation discrepancies.',
    },
    actors.sre_lead
  );

  completeGameDay(
    store,
    gd1.id,
    {
      mttdSeconds: 38,
      mttrSeconds: 142,
      steadyStateRecovered: true,
      rollbackVerified: true,
      summary:
        'Payments Ledger sustained EU-Central AZ failover with MTTD 38s and MTTR 142s (RTO target 300s). Zero lost settlements; rollback verified.',
    },
    actors.sre_lead
  );

  // 5. GameDay #2: Auto-aborted checkout-gateway DB Latency Spike (CFAB1 + 1 open high finding)
  const gd2 = createGameDay(
    store,
    {
      serviceSlug: 'checkout-gateway',
      scenarioId: dbLatencyScenario.id,
      title: 'Checkout Gateway — DB Primary Latency Spike Guardrail Drill',
      faultType: 'latency_injection',
      injectedPct: 30,
      faultParameters: {
        injectedLatencyMs: 900,
        jitterMs: 180,
        targetDependency: 'postgres-primary-pool',
      },
      guardrails: {
        maxErrorRatePct: 2.0,
        maxP99LatencyMs: 650,
        minAvailabilityPct: 99.5,
        maxDurationMinutes: 20,
      },
      doraControls: ['DORA-ART24', 'DORA-ART25', 'SOC2-A1.2'],
    },
    actors.chaos_engineer
  );

  const wav2 = requestBlastRadiusWaiver(
    store,
    {
      gameDayId: gd2.id,
      justification:
        'Controlled DB latency injection drill on checkout-gateway to validate adaptive circuit breaker thresholds under DORA Art. 25.',
      ttlHours: 24,
    },
    actors.chaos_engineer
  );
  decideBlastRadiusWaiver(
    store,
    wav2.id,
    {
      decision: 'approved',
      decisionNotes: 'Approved with strict 650ms p99 auto-abort guardrail enabled.',
    },
    actors.security_lead
  );

  startGameDay(store, gd2.id, {}, actors.sre_lead);
  ingestTelemetrySample(
    store,
    gd2.id,
    {
      phase: 'baseline',
      errorRatePct: 0.14,
      p99LatencyMs: 162,
      availabilityPct: 99.97,
      saturationPct: 41,
      note: 'Baseline checkout throughput healthy at 1,420 TPS.',
    },
    actors.sre_lead
  );
  // Breach guardrail -> automatically aborts, seals CFAB1, and opens 1 high severity Action Item
  ingestTelemetrySample(
    store,
    gd2.id,
    {
      phase: 'injection',
      errorRatePct: 4.35,
      p99LatencyMs: 1680,
      availabilityPct: 97.9,
      saturationPct: 92,
      note: 'Connection pool exhaustion triggered automated ChaosForge guardrail abort.',
    },
    actors.sre_lead
  );

  // 6. GameDay #3: Scheduled high-blast-radius payments-ledger DB Failover (awaiting Dual-Control SoD waiver)
  const gd3 = createGameDay(
    store,
    {
      serviceSlug: 'payments-ledger',
      title: 'Payments Ledger — Primary PostgreSQL Cluster Failover (High Blast Radius)',
      faultType: 'db_failover',
      injectedPct: 100,
      faultParameters: {
        cluster: 'pg-ledger-eu-prod-01',
        promoteStandby: 'pg-ledger-eu-prod-02',
        simulateSplitBrainFence: true,
      },
      steadyStateHypothesis:
        'Patroni automatic leader election promotes synchronous standby in < 45s with zero committed transaction loss.',
      rollbackRunbook:
        '1. Fence old primary via STONITH. 2. Verify PgBouncer points to promoted leader. 3. Rewind former primary as replica.',
      guardrails: {
        maxErrorRatePct: 1.5,
        maxP99LatencyMs: 600,
        minAvailabilityPct: 99.7,
        maxDurationMinutes: 20,
      },
      doraControls: ['DORA-ART24', 'DORA-ART25', 'DORA-ART26-TLPT', 'SOC2-A1.3'],
    },
    actors.chaos_engineer
  );

  requestBlastRadiusWaiver(
    store,
    {
      gameDayId: gd3.id,
      justification:
        'Awaiting independent Security Lead Dual-Control SoD approval before executing Tier-0 100% DB failover exercise.',
      ttlHours: 72,
    },
    actors.chaos_engineer
  );

  // 7. Seed 1 AES-256-GCM Encrypted Vault Evidence Bundle
  storeVaultDocument(
    store,
    {
      title: 'DORA TLPT Runbook & Payments Ledger Failover Logs (Q4)',
      docType: 'dora_tlpt_evidence',
      scopeRef: 'payments-ledger',
      content: JSON.stringify(
        {
          classification: 'CONFIDENTIAL — DORA ART. 26 EVIDENCE',
          serviceSlug: 'payments-ledger',
          gameDayId: gd1.id,
          referenceCode: gd1.referenceCode,
          certId: gd1.completionCertId,
          mttdSeconds: 38,
          mttrSeconds: 142,
          failoverLogs: [
            '00:00:00Z [INJECT] Blackholed eu-central-1a ingress routes via ChaosForge controller',
            '00:00:38Z [DETECT] Prometheus alert LedgerAzImbalance fired; Envoy outlier eviction active',
            '00:02:22Z [RECOVER] 100% settlement traffic served from eu-central-1b/1c; p99=129ms',
            '00:04:10Z [SEAL] Ed25519 CFGD1 certificate issued and archived',
          ],
        },
        null,
        2
      ),
    },
    actors.admin
  );

  // 8. Seed 1 PIN-Gated Auditor Portal (PIN: 405199) scoped to payments-ledger
  const demoPin = '405199';
  const portalId = randomId('prt', 8);
  const portalJti = randomId('jti', 10);
  const ttlSeconds = 30 * 86400;
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();

  const portalToken = signToken(
    {
      portalId,
      jti: portalJti,
      serviceSlug: 'payments-ledger',
      auditorEmail: 'external.auditor@big4-assurance.eu',
      label: 'DORA Art. 24–26 External Auditor Portal (Payments Ledger)',
    },
    store.state.workspace.portalSigningSecret,
    { typ: 'CFEP1', ttlSeconds }
  );

  const portalRecord = {
    id: portalId,
    jti: portalJti,
    label: 'DORA Art. 24–26 External Auditor Portal (Payments Ledger)',
    auditorEmail: 'external.auditor@big4-assurance.eu',
    serviceSlug: 'payments-ledger',
    pinHash: hashPin(demoPin),
    token: portalToken,
    expiresAt,
    revoked: false,
    revokedAt: null,
    createdBy: actors.security_lead.email,
    createdAt: new Date().toISOString(),
  };

  store.state.portals.push(portalRecord);
  store.appendAudit('AUDITOR_PORTAL_CREATED', actors.security_lead, {
    portalId: portalRecord.id,
    serviceSlug: portalRecord.serviceSlug,
    auditorEmail: portalRecord.auditorEmail,
    expiresAt: portalRecord.expiresAt,
  });
  store.save();

  const demoPortal = {
    portalId: portalRecord.id,
    portalUrl: `/portal?token=${encodeURIComponent(portalToken)}`,
    pin: demoPin,
    token: portalToken,
    serviceSlug: 'payments-ledger',
  };

  return {
    seeded: true,
    keys,
    demoPortal,
  };
}

module.exports = {
  seedDemoWorkspace,
};
