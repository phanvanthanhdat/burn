import { appendAuditEvent, generateApiToken } from './security.js';

export function seedDemoState(state, nowMs = Date.now()) {
  const isoAgo = (minutes) => new Date(nowMs - minutes * 60_000).toISOString();
  const isoAhead = (minutes) => new Date(nowMs + minutes * 60_000).toISOString();

  state.teams = [
    { id: 'team_sre', name: 'Core Platform SRE', slug: 'core-sre', description: 'Infrastructure, Kubernetes, Databases & Edge Routing' },
    { id: 'team_pay', name: 'Payments & Checkout', slug: 'payments', description: 'Stripe/VietQR Billing, Ledger & Order APIs' }
  ];

  state.responders = [
    { id: 'rsp_linh', name: 'Linh Tran', email: 'linh.tran@acme.dev', role: 'Staff SRE', teamId: 'team_sre', timeZone: 'Asia/Ho_Chi_Minh', channels: ['slack', 'sms', 'webhook'] },
    { id: 'rsp_marcus', name: 'Marcus Chen', email: 'marcus.chen@acme.dev', role: 'Senior Platform Eng', teamId: 'team_sre', timeZone: 'America/New_York', channels: ['slack', 'email', 'webhook'] },
    { id: 'rsp_elena', name: 'Elena Rostova', email: 'elena.rostova@acme.dev', role: 'Engineering Manager', teamId: 'team_sre', timeZone: 'Europe/Berlin', channels: ['sms', 'slack', 'webhook'] },
    { id: 'rsp_david', name: 'David Park', email: 'david.park@acme.dev', role: 'Lead Payments Eng', teamId: 'team_pay', timeZone: 'America/Los_Angeles', channels: ['slack', 'webhook'] },
    { id: 'rsp_anh', name: 'Anh Nguyen', email: 'anh.nguyen@acme.dev', role: 'Backend Engineer', teamId: 'team_pay', timeZone: 'Asia/Ho_Chi_Minh', channels: ['slack', 'email'] }
  ];

  state.schedules = [
    {
      id: 'sch_sre_primary',
      name: 'Core SRE Primary (24/7 Weekly)',
      teamId: 'team_sre',
      timeZone: 'Asia/Ho_Chi_Minh',
      description: 'Follow-the-sun primary weekly rotation for core infrastructure',
      layers: [
        {
          id: 'lyr_sre_1',
          name: 'Weekly Base Rotation',
          rotationType: 'weekly',
          startTime: '2026-01-05T09:00:00Z',
          responderIds: ['rsp_linh', 'rsp_marcus', 'rsp_elena'],
          restrictions: []
        }
      ]
    },
    {
      id: 'sch_pay_primary',
      name: 'Payments On-Call (Daily Shift)',
      teamId: 'team_pay',
      timeZone: 'UTC',
      description: 'Daily rotating on-call for Checkout & Billing APIs',
      layers: [
        {
          id: 'lyr_pay_1',
          name: 'Daily Rotation',
          rotationType: 'daily',
          startTime: '2026-01-01T00:00:00Z',
          responderIds: ['rsp_david', 'rsp_anh'],
          restrictions: []
        }
      ]
    }
  ];

  state.overrides = [
    {
      id: 'ovr_demo_1',
      scheduleId: 'sch_pay_primary',
      responderId: 'rsp_anh',
      startAt: isoAhead(24 * 60),
      endAt: isoAhead(36 * 60),
      reason: 'PTO coverage swap for David Park',
      createdBy: 'rsp_david',
      createdAt: isoAgo(120),
      cancelled: false
    }
  ];

  state.escalationPolicies = [
    {
      id: 'pol_sre_3tier',
      name: 'Core SRE 3-Tier Critical Escalation',
      teamId: 'team_sre',
      repeatCount: 1,
      steps: [
        { delayMinutes: 5, targets: [{ type: 'schedule', id: 'sch_sre_primary' }] },
        { delayMinutes: 10, targets: [{ type: 'responder', id: 'rsp_marcus' }] },
        { delayMinutes: 15, targets: [{ type: 'responder', id: 'rsp_elena' }] }
      ]
    },
    {
      id: 'pol_pay_2tier',
      name: 'Payments 2-Tier Escalation',
      teamId: 'team_pay',
      repeatCount: 1,
      steps: [
        { delayMinutes: 5, targets: [{ type: 'schedule', id: 'sch_pay_primary' }] },
        { delayMinutes: 10, targets: [{ type: 'responder', id: 'rsp_elena' }] }
      ]
    }
  ];

  state.services = [
    { id: 'svc_checkout', name: 'Checkout API', slug: 'checkout-api', teamId: 'team_pay', escalationPolicyId: 'pol_pay_2tier', tier: 'critical', runbookUrl: 'https://runbooks.acme.dev/checkout' },
    { id: 'svc_auth', name: 'Auth Gateway', slug: 'auth-gateway', teamId: 'team_sre', escalationPolicyId: 'pol_sre_3tier', tier: 'critical', runbookUrl: 'https://runbooks.acme.dev/auth' },
    { id: 'svc_pg_primary', name: 'PostgreSQL Primary', slug: 'postgres-primary', teamId: 'team_sre', escalationPolicyId: 'pol_sre_3tier', tier: 'critical', runbookUrl: 'https://runbooks.acme.dev/postgres' },
    { id: 'svc_billing', name: 'Billing Worker', slug: 'billing-worker', teamId: 'team_pay', escalationPolicyId: 'pol_pay_2tier', tier: 'standard', runbookUrl: 'https://runbooks.acme.dev/billing' }
  ];

  state.routingRules = [
    {
      id: 'rul_suppress_dev',
      name: 'Suppress Non-Prod Heartbeat Noise',
      priority: 10,
      enabled: true,
      matchMode: 'all',
      stopOnMatch: true,
      conditions: [
        { field: 'labels.env', op: 'eq', value: 'dev' },
        { field: 'severity', op: 'in', value: ['P3', 'P4'] }
      ],
      actions: {
        suppress: true,
        suppressReason: 'Non-production dev P3/P4 alerts are auto-suppressed'
      }
    },
    {
      id: 'rul_pg_p1',
      name: 'Upgrade PostgreSQL Replication Lag to P1',
      priority: 20,
      enabled: true,
      matchMode: 'all',
      stopOnMatch: true,
      conditions: [
        { field: 'serviceId', op: 'eq', value: 'svc_pg_primary' },
        { field: 'title', op: 'contains', value: 'replication' }
      ],
      actions: {
        setSeverity: 'P1',
        routeEscalationPolicyId: 'pol_sre_3tier',
        addTags: ['database', 'replication-critical']
      }
    }
  ];

  state.maintenanceWindows = [
    {
      id: 'mw_planned_pg',
      title: 'Scheduled PostgreSQL Minor Patch Window',
      serviceIds: ['svc_pg_primary'],
      startAt: isoAhead(48 * 60),
      endAt: isoAhead(50 * 60),
      createdBy: 'rsp_linh',
      cancelled: false
    }
  ];

  // Seed 2 realistic incidents (1 resolved with postmortem, 1 active acknowledged)
  state.incidents = [
    {
      id: 'inc_seed_0001',
      incidentKey: 'INC-0001',
      number: 1,
      title: 'Checkout API 502 spike on EU-West ingress',
      description: 'Upstream connection pool saturated during flash sale traffic surge.',
      serviceId: 'svc_checkout',
      teamId: 'team_pay',
      severity: 'P1',
      status: 'resolved',
      source: 'alertmanager',
      dedupKey: 'am_checkout_502_eu_west',
      labels: { env: 'prod', region: 'eu-west-1', alertname: 'High5xxRate' },
      details: {},
      tags: ['ingress', 'flash-sale'],
      matchedRules: [],
      escalationPolicyId: 'pol_pay_2tier',
      currentStepIndex: 0,
      repeatCycle: 0,
      nextEscalationAt: null,
      assignedResponderIds: ['rsp_david'],
      alertCount: 7,
      triggeredAt: isoAgo(180),
      lastAlertAt: isoAgo(168),
      acknowledgedAt: isoAgo(177),
      acknowledgedBy: 'rsp_david',
      resolvedAt: isoAgo(142),
      resolvedBy: 'rsp_david',
      autoResolved: false,
      snoozeUntil: null,
      mttaSeconds: 180,
      mttrSeconds: 2280,
      ackSlaDueAt: isoAgo(175),
      resolveSlaDueAt: isoAgo(120),
      postmortemId: 'pm_seed_0001',
      notes: [
        { id: 'note_1', timestamp: isoAgo(170), author: 'rsp_david', text: 'Scaled checkout pods from 6 -> 12 and bumped PgBouncer max_client_conn.' }
      ],
      notifications: [
        { id: 'ntf_seed_1', sentAt: isoAgo(180), stepIndex: 0, repeatCycle: 0, responderId: 'rsp_david', responderName: 'David Park', channel: 'slack', via: 'schedule:Payments On-Call (layer)', status: 'dispatched' }
      ],
      timeline: [
        { id: 'tl_s1', timestamp: isoAgo(180), type: 'triggered', actor: 'alertmanager', message: 'Incident INC-0001 triggered [P1] via alertmanager: Checkout API 502 spike on EU-West ingress' },
        { id: 'tl_s2', timestamp: isoAgo(180), type: 'paged_tier_1', actor: 'escalation-engine', message: 'Policy "Payments 2-Tier Escalation" Step 1: paged David Park' },
        { id: 'tl_s3', timestamp: isoAgo(177), type: 'acknowledged', actor: 'rsp_david', message: 'Acknowledged by David Park (MTTA 180s)' },
        { id: 'tl_s4', timestamp: isoAgo(142), type: 'resolved', actor: 'rsp_david', message: 'Resolved after PgBouncer pool tuning and HPA scale-out (MTTR 2280s)' }
      ]
    },
    {
      id: 'inc_seed_0002',
      incidentKey: 'INC-0002',
      number: 2,
      title: 'Auth Gateway JWKS cache latency > 450ms',
      description: 'p99 token verification latency elevated due to Redis cold failover.',
      serviceId: 'svc_auth',
      teamId: 'team_sre',
      severity: 'P2',
      status: 'acknowledged',
      source: 'api',
      dedupKey: 'fp_auth_jwks_p99',
      labels: { env: 'prod', component: 'jwks-cache' },
      details: {},
      tags: ['latency'],
      matchedRules: [],
      escalationPolicyId: 'pol_sre_3tier',
      currentStepIndex: 0,
      repeatCycle: 0,
      nextEscalationAt: null,
      assignedResponderIds: ['rsp_linh'],
      alertCount: 4,
      triggeredAt: isoAgo(25),
      lastAlertAt: isoAgo(18),
      acknowledgedAt: isoAgo(21),
      acknowledgedBy: 'rsp_linh',
      resolvedAt: null,
      resolvedBy: null,
      autoResolved: false,
      snoozeUntil: null,
      mttaSeconds: 240,
      mttrSeconds: null,
      ackSlaDueAt: isoAgo(10),
      resolveSlaDueAt: isoAhead(215),
      postmortemId: null,
      notes: [
        { id: 'note_2', timestamp: isoAgo(19), author: 'rsp_linh', text: 'Warming local in-process JWKS LRU cache; monitoring p99 recovery.' }
      ],
      notifications: [
        { id: 'ntf_seed_2', sentAt: isoAgo(25), stepIndex: 0, repeatCycle: 0, responderId: 'rsp_linh', responderName: 'Linh Tran', channel: 'slack', via: 'schedule:Core SRE Primary (layer)', status: 'dispatched' }
      ],
      timeline: [
        { id: 'tl_s5', timestamp: isoAgo(25), type: 'triggered', actor: 'api', message: 'Incident INC-0002 triggered [P2] via api: Auth Gateway JWKS cache latency > 450ms' },
        { id: 'tl_s6', timestamp: isoAgo(25), type: 'paged_tier_1', actor: 'escalation-engine', message: 'Policy "Core SRE 3-Tier Critical Escalation" Step 1: paged Linh Tran' },
        { id: 'tl_s7', timestamp: isoAgo(21), type: 'acknowledged', actor: 'rsp_linh', message: 'Acknowledged by Linh Tran (MTTA 240s)' }
      ]
    }
  ];

  state.postmortems = [
    {
      id: 'pm_seed_0001',
      incidentId: 'inc_seed_0001',
      incidentKey: 'INC-0001',
      serviceId: 'svc_checkout',
      serviceName: 'Checkout API',
      severity: 'P1',
      title: 'Postmortem: INC-0001 — Checkout API 502 Spike During Flash Sale',
      status: 'published',
      createdAt: isoAgo(120),
      updatedAt: isoAgo(90),
      publishedAt: isoAgo(90),
      author: 'rsp_david',
      summary: 'A 38-minute 502 error spike impacted EU-West checkout traffic during a promotional flash sale. Alert deduplication compressed 7 Alertmanager alerts into 1 actionable incident.',
      impact: 'Approximately 4.2% of EU-West checkout requests returned HTTP 502 between T-180m and T-142m.',
      rootCause: 'PgBouncer max_client_conn cap (400) was reached before Kubernetes HPA could scale out worker pods.',
      contributingFactors: ['HPA cooldown window was set to 300s.', 'Load test did not simulate simultaneous flash-sale webhooks.'],
      whatWentWell: ['MTTA was 3 minutes (within 5m P1 SLA).', 'Noise deduplication eliminated 6 redundant pages.'],
      whatWentWrong: ['PgBouncer saturation alert fired after customer-facing 502s began.'],
      lessonsLearned: ['Alert proactively at 75% PgBouncer pool saturation.'],
      timelineSnapshot: state.incidents[0].timeline,
      metrics: { triggeredAt: isoAgo(180), acknowledgedAt: isoAgo(177), resolvedAt: isoAgo(142), mttaSeconds: 180, mttrSeconds: 2280, alertCount: 7, escalationsCount: 1 },
      actionItems: [
        { id: 'act_seed_1', title: 'Increase PgBouncer max_client_conn to 1200 & add 75% saturation alert', ownerId: 'rsp_david', priority: 'P1', dueDate: new Date(nowMs + 3 * 86400_000).toISOString().slice(0, 10), status: 'done' },
        { id: 'act_seed_2', title: 'Add pre-event k6 flash-sale load test to CI pipeline', ownerId: 'rsp_anh', priority: 'P2', dueDate: new Date(nowMs + 7 * 86400_000).toISOString().slice(0, 10), status: 'in_progress' }
      ]
    }
  ];

  state.counters = {
    incidentSeq: 2,
    alertsIngested: 13,
    alertsDeduplicated: 9,
    alertsSuppressed: 2,
    escalationsTriggered: 2,
    notificationsDispatched: 2
  };

  // Seed one scoped ingest token for convenience (hash stored only)
  const ing = generateApiToken('ingest');
  state.apiTokens.push({
    id: 'tok_seed_ingest',
    name: 'Prometheus Alertmanager Default Key',
    role: 'ingest',
    prefix: ing.prefix,
    hash: ing.hash,
    serviceIds: ['*'],
    createdAt: isoAgo(300),
    revoked: false
  });

  appendAuditEvent(state, {
    action: 'system.seeded',
    actor: 'system',
    resourceType: 'system',
    resourceId: 'incidentdock',
    details: { teams: state.teams.length, responders: state.responders.length, services: state.services.length },
    timestamp: isoAgo(300)
  });
}
