import crypto from 'node:crypto';
import { appendAuditEntry, generateId, sha256Hex } from './security.js';
import { addDaysYmd, getZonedParts, zonedDateTimeToUtcMs } from './availability-engine.js';

export function createInitialState(options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const signingSecret = options.signingSecret || crypto.randomBytes(32).toString('hex');
  const adminKeyPlain = options.adminApiKey || 'cf_adm_demo_master_key_calforge_2026';

  const workspaceId = 'ws_acme_rev';
  const schedUsId = 'sch_us_east';
  const schedEuId = 'sch_eu_london';
  const schedApacId = 'sch_apac_vn';

  const hostAliceId = 'hst_alice';
  const hostBobId = 'hst_bob';
  const hostMinhId = 'hst_minh';

  const etDemoId = 'et_sales_demo';
  const etArchId = 'et_arch_review';
  const etConsultId = 'et_paid_consult';

  const rfInboundId = 'rf_b2b_inbound';

  const standardWeek = {
    '0': [],
    '1': [{ start: '09:00', end: '17:00' }],
    '2': [{ start: '09:00', end: '17:00' }],
    '3': [{ start: '09:00', end: '17:00' }],
    '4': [{ start: '09:00', end: '17:00' }],
    '5': [{ start: '09:00', end: '17:00' }],
    '6': []
  };

  // Pick a deterministic future weekday for seeded sample bookings
  const todayUtc = getZonedParts(nowMs, 'UTC').dateStr;
  let sampleDay = addDaysYmd(todayUtc, 3);
  for (let i = 0; i < 7; i++) {
    const d = new Date(`${sampleDay}T12:00:00Z`).getUTCDay();
    if (d >= 1 && d <= 5) break;
    sampleDay = addDaysYmd(sampleDay, 1);
  }
  const [sy, sm, sd] = sampleDay.split('-').map(Number);
  const sampleStart1 = new Date(zonedDateTimeToUtcMs(sy, sm, sd, 14, 0, 'UTC')).toISOString();
  const sampleEnd1 = new Date(Date.parse(sampleStart1) + 30 * 60000).toISOString();

  const pastStart = new Date(nowMs - 48 * 3600000).toISOString();
  const pastEnd = new Date(nowMs - 48 * 3600000 + 60 * 60000).toISOString();

  const state = {
    version: 1,
    config: {
      signingSecret,
      allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks),
      createdAt: nowIso
    },
    workspaces: [
      {
        id: workspaceId,
        slug: 'acme-rev',
        name: 'Acme Revenue & Solutions',
        brandColor: '#4f46e5',
        defaultTimeZone: 'America/New_York',
        widgetKey: 'wgt_acme_rev_live',
        portalPinHash: null,
        createdAt: nowIso
      }
    ],
    schedules: [
      {
        id: schedUsId,
        workspaceId,
        name: 'US East Business Hours',
        timeZone: 'America/New_York',
        isDefault: true,
        weekly: JSON.parse(JSON.stringify(standardWeek)),
        dateOverrides: {},
        createdAt: nowIso
      },
      {
        id: schedEuId,
        workspaceId,
        name: 'UK / EMEA Business Hours',
        timeZone: 'Europe/London',
        isDefault: false,
        weekly: JSON.parse(JSON.stringify(standardWeek)),
        dateOverrides: {},
        createdAt: nowIso
      },
      {
        id: schedApacId,
        workspaceId,
        name: 'APAC / Vietnam Business Hours',
        timeZone: 'Asia/Ho_Chi_Minh',
        isDefault: false,
        weekly: JSON.parse(JSON.stringify(standardWeek)),
        dateOverrides: {},
        createdAt: nowIso
      }
    ],
    hosts: [
      {
        id: hostAliceId,
        workspaceId,
        slug: 'alice-chen',
        name: 'Alice Chen',
        email: 'alice@acme-rev.example',
        title: 'Senior Enterprise AE',
        timeZone: 'America/New_York',
        scheduleId: schedUsId,
        weight: 2,
        priority: 1,
        active: true,
        createdAt: nowIso
      },
      {
        id: hostBobId,
        workspaceId,
        slug: 'bob-wright',
        name: 'Bob Wright',
        email: 'bob@acme-rev.example',
        title: 'Account Executive (EMEA)',
        timeZone: 'Europe/London',
        scheduleId: schedEuId,
        weight: 1,
        priority: 2,
        active: true,
        createdAt: nowIso
      },
      {
        id: hostMinhId,
        workspaceId,
        slug: 'minh-nguyen',
        name: 'Minh Nguyen',
        email: 'minh@acme-rev.example',
        title: 'Principal Solutions Architect',
        timeZone: 'Asia/Ho_Chi_Minh',
        scheduleId: schedApacId,
        weight: 1,
        priority: 3,
        active: true,
        createdAt: nowIso
      }
    ],
    eventTypes: [
      {
        id: etDemoId,
        workspaceId,
        slug: 'product-demo-30m',
        title: '30-Min Product Demo (Round-Robin)',
        description: 'Live walkthrough tailored to your team workflow with automatic AE round-robin assignment.',
        durationMinutes: 30,
        slotIntervalMinutes: 30,
        bufferBeforeMinutes: 10,
        bufferAfterMinutes: 10,
        minNoticeMinutes: 60,
        maxFutureDays: 45,
        maxBookingsPerDay: 6,
        maxBookingsPerWeek: 25,
        assignmentMode: 'round_robin',
        roundRobinStrategy: 'weighted_fair',
        hostIds: [hostAliceId, hostBobId],
        lastAssignedHostId: hostAliceId,
        requiresConfirmation: false,
        locationType: 'video',
        locationValue: 'https://meet.calforge.local/acme-demo',
        priceCents: 0,
        currency: 'USD',
        reminderMinutesBefore: [1440, 60],
        customQuestions: [
          { key: 'company', label: 'Company Name', type: 'text', required: true },
          { key: 'team_size', label: 'Team Size', type: 'text', required: false }
        ],
        active: true,
        createdAt: nowIso
      },
      {
        id: etArchId,
        workspaceId,
        slug: 'architecture-review-45m',
        title: '45-Min Collective Solutions Architecture',
        description: 'Joint technical deep-dive requiring BOTH Enterprise AE (US) and EMEA/Solutions Engineer availability.',
        durationMinutes: 45,
        slotIntervalMinutes: 15,
        bufferBeforeMinutes: 15,
        bufferAfterMinutes: 15,
        minNoticeMinutes: 120,
        maxFutureDays: 30,
        maxBookingsPerDay: 4,
        maxBookingsPerWeek: 15,
        assignmentMode: 'collective',
        roundRobinStrategy: 'weighted_fair',
        hostIds: [hostAliceId, hostBobId],
        lastAssignedHostId: null,
        requiresConfirmation: true,
        locationType: 'video',
        locationValue: 'https://meet.calforge.local/acme-arch',
        priceCents: 0,
        currency: 'USD',
        reminderMinutesBefore: [1440, 60],
        customQuestions: [
          { key: 'stack', label: 'Current Tech Stack', type: 'text', required: true }
        ],
        active: true,
        createdAt: nowIso
      },
      {
        id: etConsultId,
        workspaceId,
        slug: 'executive-advisory-60m',
        title: '60-Min Paid Architecture Advisory',
        description: 'Direct 1-on-1 consulting session with our Principal Solutions Architect.',
        durationMinutes: 60,
        slotIntervalMinutes: 30,
        bufferBeforeMinutes: 0,
        bufferAfterMinutes: 15,
        minNoticeMinutes: 60,
        maxFutureDays: 60,
        maxBookingsPerDay: 3,
        maxBookingsPerWeek: 10,
        assignmentMode: 'solo',
        roundRobinStrategy: 'weighted_fair',
        hostIds: [hostMinhId],
        lastAssignedHostId: hostMinhId,
        requiresConfirmation: false,
        locationType: 'video',
        locationValue: 'https://meet.calforge.local/acme-advisory',
        priceCents: 15000,
        currency: 'USD',
        reminderMinutesBefore: [1440, 60],
        customQuestions: [],
        active: true,
        createdAt: nowIso
      }
    ],
    routingForms: [
      {
        id: rfInboundId,
        workspaceId,
        slug: 'inbound-sales-router',
        name: 'B2B Inbound Lead Router',
        description: 'Instantly qualify leads by company size & domain and route to the right AE or architecture team.',
        fields: [
          { key: 'email', label: 'Work Email', type: 'email', required: true, options: [] },
          { key: 'company_size', label: 'Employees', type: 'number', required: true, options: [] },
          { key: 'region', label: 'Region', type: 'select', required: false, options: ['NA', 'EMEA', 'APAC'] }
        ],
        rules: [
          {
            id: 'rule_vip_domain',
            name: 'VIP Named Account Domain',
            priority: 10,
            matchMode: 'all',
            conditions: [{ field: 'email', operator: 'domain_eq', value: ['enterprise-vip.example', 'megacorp.io'] }],
            action: { type: 'route_host', eventTypeId: etDemoId, hostId: hostAliceId }
          },
          {
            id: 'rule_enterprise',
            name: 'Enterprise 200+ Collective Review',
            priority: 20,
            matchMode: 'all',
            conditions: [{ field: 'company_size', operator: 'gte', value: 200 }],
            action: { type: 'route_event_type', eventTypeId: etArchId }
          },
          {
            id: 'rule_midmarket',
            name: 'Mid-Market Round-Robin Demo',
            priority: 30,
            matchMode: 'all',
            conditions: [{ field: 'company_size', operator: 'gte', value: 10 }],
            action: { type: 'route_event_type', eventTypeId: etDemoId }
          }
        ],
        fallbackAction: {
          type: 'disqualify',
          message: 'Teams under 10 seats can start instantly with our self-serve Free Plan!'
        },
        active: true,
        createdAt: nowIso
      }
    ],
    busyBlocks: [],
    slotHolds: [],
    bookings: [
      {
        id: 'bkg_seed_demo_01',
        icsUid: 'bkg_seed_demo_01@calforge.local',
        workspaceId,
        eventTypeId: etDemoId,
        hostId: hostAliceId,
        hostIds: [hostAliceId],
        status: 'confirmed',
        attendanceStatus: 'scheduled',
        startAt: sampleStart1,
        endAt: sampleEnd1,
        inviteeName: 'Jordan Lee',
        inviteeEmail: 'jordan@northstar.example',
        inviteeTimeZone: 'America/Los_Angeles',
        locationType: 'video',
        locationValue: 'https://meet.calforge.local/acme-demo',
        notes: 'Evaluating CalForge to replace 25 Calendly seats.',
        customAnswers: { company: 'Northstar Cloud', team_size: '45' },
        internalHostNotes: 'High-intent outbound prospect — mention Self-Hosted Pro tier.',
        routingSubmissionId: null,
        priceCents: 0,
        currency: 'USD',
        paymentStatus: 'free',
        idempotencyKey: 'seed-demo-1',
        manageTokenJti: generateId('jti', 6),
        sequence: 0,
        remindersSent: [],
        cancelReason: null,
        rescheduleHistory: [],
        createdAt: nowIso,
        updatedAt: nowIso
      },
      {
        id: 'bkg_seed_paid_02',
        icsUid: 'bkg_seed_paid_02@calforge.local',
        workspaceId,
        eventTypeId: etConsultId,
        hostId: hostMinhId,
        hostIds: [hostMinhId],
        status: 'confirmed',
        attendanceStatus: 'completed',
        startAt: pastStart,
        endAt: pastEnd,
        inviteeName: 'Linh Pham',
        inviteeEmail: 'linh@saigontech.example',
        inviteeTimeZone: 'Asia/Ho_Chi_Minh',
        locationType: 'video',
        locationValue: 'https://meet.calforge.local/acme-advisory',
        notes: 'Database scaling review.',
        customAnswers: {},
        internalHostNotes: 'Paid invoice #INV-2026-08 via Stripe.',
        routingSubmissionId: null,
        priceCents: 15000,
        currency: 'USD',
        paymentStatus: 'paid',
        idempotencyKey: 'seed-paid-2',
        manageTokenJti: generateId('jti', 6),
        sequence: 0,
        remindersSent: ['1440m', '60m'],
        cancelReason: null,
        rescheduleHistory: [],
        createdAt: new Date(nowMs - 96 * 3600000).toISOString(),
        updatedAt: pastEnd
      }
    ],
    routingSubmissions: [],
    apiKeys: [
      {
        id: 'key_master_admin',
        name: 'Master Admin Key',
        role: 'admin',
        prefix: adminKeyPlain.slice(0, 14),
        keyHash: sha256Hex(adminKeyPlain),
        workspaceId: null,
        hostId: null,
        revoked: false,
        createdAt: nowIso
      }
    ],
    revokedJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: []
  };

  appendAuditEntry(state.auditLog, {
    timestamp: nowIso,
    workspaceId,
    actor: 'system',
    action: 'factory.initialized',
    entityType: 'workspace',
    entityId: workspaceId,
    details: { name: 'Acme Revenue & Solutions', hosts: 3, eventTypes: 3, routingForms: 1 }
  });

  return state;
}
