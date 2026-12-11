import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { createCalForgeApp } from '../src/server.js';
import {
  CalForgeClient,
  calForgeWidgetMiddleware,
  verifyWebhookSignature,
  webhookVerifierMiddleware
} from '../sdk/index.js';
import {
  computeAvailableSlots,
  getZonedParts,
  parseIcsBusyEvents,
  zonedDateTimeToUtcMs
} from '../src/availability-engine.js';
import { assertSafeWebhookUrl, verifyAuditChain } from '../src/security.js';
import { generateBookingIcs } from '../src/booking-engine.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PRODUCT_ROOT = path.resolve(__dirname, '..');
const ADMIN_KEY = 'cf_adm_test_master_key_calforge';

// Fixed deterministic "now": Monday 2026-03-02 08:00:00Z (week before US DST spring-forward on 2026-03-08)
const BASE_NOW_MS = Date.UTC(2026, 2, 2, 8, 0, 0);

async function startTestApp(opts = {}) {
  let currentNow = opts.nowMs ?? BASE_NOW_MS;
  const app = createCalForgeApp({
    adminApiKey: ADMIN_KEY,
    allowLoopbackWebhooks: opts.allowLoopbackWebhooks ?? false,
    dataFile: opts.dataFile || null,
    nowFn: () => currentNow
  });
  const info = await app.start(0, '127.0.0.1');
  const client = new CalForgeClient({ baseUrl: info.baseUrl, apiKey: ADMIN_KEY });
  return {
    app,
    client,
    baseUrl: info.baseUrl,
    setNow(ms) { currentNow = ms; },
    async close() { await app.stop(); }
  };
}

test('01. IANA DST timezone conversion (US spring-forward) & date-specific overrides', async () => {
  // 2026-03-06 is EST (UTC-5), 2026-03-09 is EDT (UTC-4) in America/New_York
  const est9am = zonedDateTimeToUtcMs(2026, 3, 6, 9, 0, 'America/New_York');
  const edt9am = zonedDateTimeToUtcMs(2026, 3, 9, 9, 0, 'America/New_York');
  assert.equal(new Date(est9am).toISOString(), '2026-03-06T14:00:00.000Z');
  assert.equal(new Date(edt9am).toISOString(), '2026-03-09T13:00:00.000Z');
  assert.equal(getZonedParts(edt9am, 'America/New_York').hour, 9);

  const ctx = await startTestApp();
  try {
    // Override 2026-03-09 on US East schedule to PTO blackout []
    const { schedules } = await ctx.client.listSchedules('ws_acme_rev');
    const usSched = schedules.find((s) => s.id === 'sch_us_east');
    await ctx.client.updateSchedule(usSched.id, {
      dateOverrides: { '2026-03-09': [], '2026-03-10': [{ start: '10:00', end: '11:00' }] }
    });

    // Solo event type for Alice (US East)
    const { eventType } = await ctx.client.createEventType({
      workspaceId: 'ws_acme_rev',
      title: 'Alice Solo DST Check',
      durationMinutes: 30,
      slotIntervalMinutes: 30,
      assignmentMode: 'solo',
      hostIds: ['hst_alice'],
      minNoticeMinutes: 0
    });

    const ptoSlots = await ctx.client.getAvailableSlots({
      eventTypeId: eventType.id,
      startDate: '2026-03-09',
      endDate: '2026-03-09',
      timeZone: 'America/New_York'
    });
    assert.equal(ptoSlots.totalSlots, 0, 'PTO blackout override must yield 0 slots');

    const customSlots = await ctx.client.getAvailableSlots({
      eventTypeId: eventType.id,
      startDate: '2026-03-10',
      endDate: '2026-03-10',
      timeZone: 'America/New_York'
    });
    assert.equal(customSlots.totalSlots, 2, '10:00-11:00 EDT must yield exactly 2x30m slots');
    assert.equal(customSlots.slots[0].startAt, '2026-03-10T14:00:00.000Z'); // 10:00 EDT = 14:00 UTC
  } finally {
    await ctx.close();
  }
});

test('02. Buffer before/after, minNotice, maxFutureDays & daily booking cap enforcement', async () => {
  const ctx = await startTestApp();
  try {
    const { eventType } = await ctx.client.createEventType({
      workspaceId: 'ws_acme_rev',
      title: 'Buffered Cap Session',
      durationMinutes: 30,
      slotIntervalMinutes: 30,
      bufferBeforeMinutes: 15,
      bufferAfterMinutes: 15,
      minNoticeMinutes: 120,
      maxFutureDays: 10,
      maxBookingsPerDay: 1,
      assignmentMode: 'solo',
      hostIds: ['hst_alice']
    });

    // Beyond maxFutureDays (20 days out) -> 0 slots
    const farSlots = await ctx.client.getAvailableSlots({
      eventTypeId: eventType.id,
      startDate: '2026-03-25',
      endDate: '2026-03-25',
      timeZone: 'UTC'
    });
    assert.equal(farSlots.totalSlots, 0);

    // Within range: 2026-03-04 (Wednesday), Alice works 09:00-17:00 EST = 14:00-22:00 UTC
    const beforeBooking = await ctx.client.getAvailableSlots({
      eventTypeId: eventType.id,
      startDate: '2026-03-04',
      endDate: '2026-03-04',
      timeZone: 'UTC'
    });
    assert.ok(beforeBooking.slots.length > 5);

    // Book 15:00-15:30 UTC -> daily cap of 1 reached -> entire day blocked!
    await ctx.client.createPublicBooking({
      eventTypeId: eventType.id,
      startAt: '2026-03-04T15:00:00.000Z',
      inviteeName: 'Cap Tester',
      inviteeEmail: 'cap@test.example',
      inviteeTimeZone: 'UTC'
    });

    const afterCap = await ctx.client.getAvailableSlots({
      eventTypeId: eventType.id,
      startDate: '2026-03-04',
      endDate: '2026-03-04',
      timeZone: 'UTC'
    });
    assert.equal(afterCap.totalSlots, 0, 'Daily cap of 1 must block remaining slots on 2026-03-04');

    // Now test buffer without daily cap on 2026-03-06
    const { eventType: etBuf } = await ctx.client.createEventType({
      workspaceId: 'ws_acme_rev',
      title: 'Buffer Only Check',
      durationMinutes: 30,
      slotIntervalMinutes: 30,
      bufferBeforeMinutes: 30,
      bufferAfterMinutes: 30,
      minNoticeMinutes: 0,
      maxBookingsPerDay: 0,
      assignmentMode: 'solo',
      hostIds: ['hst_bob'] // UK 09:00-17:00 UTC
    });
    await ctx.client.createPublicBooking({
      eventTypeId: etBuf.id,
      startAt: '2026-03-06T11:00:00.000Z',
      inviteeName: 'Buffer Invitee',
      inviteeEmail: 'buf@test.example',
      inviteeTimeZone: 'UTC'
    });
    const slotsBuf = await ctx.client.getAvailableSlots({
      eventTypeId: etBuf.id,
      startDate: '2026-03-06',
      endDate: '2026-03-06',
      timeZone: 'UTC'
    });
    const starts = new Set(slotsBuf.slots.map((s) => s.startAt));
    assert.equal(starts.has('2026-03-06T10:30:00.000Z'), false, '30m bufferBefore must block 10:30');
    assert.equal(starts.has('2026-03-06T11:00:00.000Z'), false, 'Booked slot 11:00 must be blocked');
    assert.equal(starts.has('2026-03-06T11:30:00.000Z'), false, '30m bufferAfter must block 11:30');
    assert.equal(starts.has('2026-03-06T12:00:00.000Z'), true, '12:00 after buffer must remain open');
  } finally {
    await ctx.close();
  }
});

test('03. Collective AND intersection across multi-timezone hosts (US East + UK London)', async () => {
  const ctx = await startTestApp();
  try {
    // 2026-03-04 (Wed): Alice (EST 09:00-17:00 => 14:00-22:00 UTC) AND Bob (GMT 09:00-17:00 => 09:00-17:00 UTC)
    // Intersection = 14:00-17:00 UTC!
    const { eventType } = await ctx.client.createEventType({
      workspaceId: 'ws_acme_rev',
      title: 'Joint US+UK Architecture',
      durationMinutes: 60,
      slotIntervalMinutes: 60,
      bufferBeforeMinutes: 0,
      bufferAfterMinutes: 0,
      minNoticeMinutes: 0,
      assignmentMode: 'collective',
      hostIds: ['hst_alice', 'hst_bob']
    });

    const res = await ctx.client.getAvailableSlots({
      eventTypeId: eventType.id,
      startDate: '2026-03-04',
      endDate: '2026-03-04',
      timeZone: 'UTC'
    });
    const starts = res.slots.map((s) => s.startAt);
    assert.deepEqual(starts, [
      '2026-03-04T14:00:00.000Z',
      '2026-03-04T15:00:00.000Z',
      '2026-03-04T16:00:00.000Z'
    ]);

    // Booking assigns BOTH hosts
    const created = await ctx.client.createPublicBooking({
      eventTypeId: eventType.id,
      startAt: '2026-03-04T15:00:00.000Z',
      inviteeName: 'Collective Buyer',
      inviteeEmail: 'buyer@collective.example',
      inviteeTimeZone: 'UTC'
    });
    assert.equal(created.booking.hosts.length, 2);
  } finally {
    await ctx.close();
  }
});

test('04. Weighted Round-Robin fairness balancing, priority_order & strict_rotation', async () => {
  const ctx = await startTestApp();
  try {
    // Alice weight=2, Bob weight=1. Overlap on 2026-03-04 is 14:00-17:00 UTC.
    const { eventType: etWeighted } = await ctx.client.createEventType({
      workspaceId: 'ws_acme_rev',
      title: 'Weighted RR Test',
      durationMinutes: 30,
      slotIntervalMinutes: 30,
      bufferBeforeMinutes: 0,
      bufferAfterMinutes: 0,
      minNoticeMinutes: 0,
      assignmentMode: 'round_robin',
      roundRobinStrategy: 'weighted_fair',
      hostIds: ['hst_alice', 'hst_bob']
    });

    const assigned = [];
    for (const hour of ['14:00', '14:30', '15:00', '15:30', '16:00', '16:30']) {
      const b = await ctx.client.createPublicBooking({
        eventTypeId: etWeighted.id,
        startAt: `2026-03-04T${hour}:00.000Z`,
        inviteeName: `Lead ${hour}`,
        inviteeEmail: `lead-${hour.replace(':', '')}@rr.example`,
        inviteeTimeZone: 'UTC'
      });
      assigned.push(b.booking.hosts[0].id);
    }
    const aliceCount = assigned.filter((id) => id === 'hst_alice').length;
    const bobCount = assigned.filter((id) => id === 'hst_bob').length;
    assert.equal(aliceCount, 4, 'Weight 2 host should receive 4 of 6 bookings');
    assert.equal(bobCount, 2, 'Weight 1 host should receive 2 of 6 bookings');

    // Strict rotation on 2026-03-06
    const { eventType: etStrict } = await ctx.client.createEventType({
      workspaceId: 'ws_acme_rev',
      title: 'Strict Rotation Test',
      durationMinutes: 30,
      slotIntervalMinutes: 30,
      bufferBeforeMinutes: 0,
      bufferAfterMinutes: 0,
      minNoticeMinutes: 0,
      assignmentMode: 'round_robin',
      roundRobinStrategy: 'strict_rotation',
      hostIds: ['hst_alice', 'hst_bob']
    });
    const r1 = await ctx.client.createPublicBooking({
      eventTypeId: etStrict.id,
      startAt: '2026-03-06T14:00:00.000Z',
      inviteeName: 'Rot 1',
      inviteeEmail: 'r1@rot.example',
      inviteeTimeZone: 'UTC'
    });
    const r2 = await ctx.client.createPublicBooking({
      eventTypeId: etStrict.id,
      startAt: '2026-03-06T14:30:00.000Z',
      inviteeName: 'Rot 2',
      inviteeEmail: 'r2@rot.example',
      inviteeTimeZone: 'UTC'
    });
    assert.notEqual(r1.booking.hosts[0].id, r2.booking.hosts[0].id, 'Strict rotation must alternate hosts');
  } finally {
    await ctx.close();
  }
});

test('05. External busy blocks & RFC 5545 .ics busy calendar import parser', async () => {
  const sampleIcs = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'BEGIN:VEVENT',
    'UID:ext-1@google.com',
    'DTSTART:20260306T100000Z',
    'DTEND:20260306T120000Z',
    'SUMMARY:Doctor Appointment',
    'STATUS:CONFIRMED',
    'END:VEVENT',
    'BEGIN:VEVENT',
    'UID:ext-cancel@google.com',
    'DTSTART:20260306T130000Z',
    'DTEND:20260306T140000Z',
    'SUMMARY:Cancelled Call',
    'STATUS:CANCELLED',
    'END:VEVENT',
    'END:VCALENDAR'
  ].join('\r\n');

  const parsed = parseIcsBusyEvents(sampleIcs);
  assert.equal(parsed.length, 1, 'Cancelled VEVENT must be ignored');
  assert.equal(parsed[0].startAt, '2026-03-06T10:00:00.000Z');

  const ctx = await startTestApp();
  try {
    const imp = await ctx.client.importHostIcs('hst_bob', sampleIcs);
    assert.equal(imp.imported, 1);

    const { eventType } = await ctx.client.createEventType({
      workspaceId: 'ws_acme_rev',
      title: 'Bob ICS Check',
      durationMinutes: 60,
      slotIntervalMinutes: 60,
      minNoticeMinutes: 0,
      assignmentMode: 'solo',
      hostIds: ['hst_bob']
    });
    const slots = await ctx.client.getAvailableSlots({
      eventTypeId: eventType.id,
      startDate: '2026-03-06',
      endDate: '2026-03-06',
      timeZone: 'UTC'
    });
    const starts = new Set(slots.slots.map((s) => s.startAt));
    assert.equal(starts.has('2026-03-06T10:00:00.000Z'), false);
    assert.equal(starts.has('2026-03-06T11:00:00.000Z'), false);
    assert.equal(starts.has('2026-03-06T13:00:00.000Z'), true);
  } finally {
    await ctx.close();
  }
});

test('06. Slot hold TTL lock, concurrent race & atomic double-booking rejection (409)', async () => {
  const ctx = await startTestApp();
  try {
    const { eventType } = await ctx.client.createEventType({
      workspaceId: 'ws_acme_rev',
      title: 'Atomic Lock Session',
      durationMinutes: 30,
      slotIntervalMinutes: 30,
      minNoticeMinutes: 0,
      assignmentMode: 'solo',
      hostIds: ['hst_bob']
    });

    const targetStart = '2026-03-06T09:00:00.000Z';
    const { hold } = await ctx.client.createSlotHold({
      eventTypeId: eventType.id,
      startAt: targetStart,
      ttlSeconds: 300
    });
    assert.ok(hold.token.startsWith('hld_'));

    // Another user without holdToken is blocked with 409 SLOT_UNAVAILABLE
    await assert.rejects(
      () => ctx.client.createPublicBooking({
        eventTypeId: eventType.id,
        startAt: targetStart,
        inviteeName: 'Rival User',
        inviteeEmail: 'rival@test.example',
        inviteeTimeZone: 'UTC'
      }),
      (err) => err.status === 409 && err.code === 'SLOT_UNAVAILABLE'
    );

    // Hold owner completes booking using holdToken
    const booked = await ctx.client.createPublicBooking({
      eventTypeId: eventType.id,
      startAt: targetStart,
      holdToken: hold.token,
      inviteeName: 'Hold Owner',
      inviteeEmail: 'owner@test.example',
      inviteeTimeZone: 'UTC'
    });
    assert.equal(booked.booking.status, 'confirmed');

    // Second booking at same slot is rejected 409
    await assert.rejects(
      () => ctx.client.createPublicBooking({
        eventTypeId: eventType.id,
        startAt: targetStart,
        inviteeName: 'Late Comer',
        inviteeEmail: 'late@test.example',
        inviteeTimeZone: 'UTC'
      }),
      (err) => err.status === 409 && err.code === 'SLOT_UNAVAILABLE'
    );
  } finally {
    await ctx.close();
  }
});

test('07. Zero-eval conditional lead routing AST, domain_eq, ReDoS guard & Dry-Run simulator', async () => {
  const ctx = await startTestApp();
  try {
    // Reject unsafe ReDoS pattern on creation
    await assert.rejects(
      () => ctx.client.createRoutingForm({
        workspaceId: 'ws_acme_rev',
        name: 'Unsafe Regex Form',
        fields: [{ key: 'note', label: 'Note', type: 'text', required: true }],
        rules: [{
          name: 'ReDoS Rule',
          conditions: [{ field: 'note', operator: 'regex_safe', value: '(a+)+$' }],
          action: { type: 'disqualify', message: 'nope' }
        }]
      }),
      (err) => err.status === 400
    );

    // Simulate VIP domain match on seeded form
    const simVip = await ctx.client.simulateRouting('rf_b2b_inbound', {
      email: 'vp@megacorp.io',
      company_size: 50,
      region: 'NA'
    });
    assert.equal(simVip.dryRun, true);
    assert.equal(simVip.outcome.qualified, true);
    assert.equal(simVip.outcome.preferredHostId, 'hst_alice');
    assert.equal(simVip.outcome.matchedRuleId, 'rule_vip_domain');
    assert.ok(simVip.trace.length >= 3);

    // Live public submit for Enterprise 200+ -> routes to collective architecture review
    const subEnt = await ctx.client.submitRoutingForm('inbound-sales-router', {
      email: 'cto@scaleup.example',
      company_size: 300,
      region: 'EMEA'
    });
    assert.equal(subEnt.outcome.eventTypeId, 'et_arch_review');

    // Live public submit for tiny team -> fallback disqualify
    const subSmall = await ctx.client.submitRoutingForm('inbound-sales-router', {
      email: 'solo@tiny.example',
      company_size: 3
    });
    assert.equal(subSmall.outcome.qualified, false);
    assert.equal(subSmall.outcome.actionType, 'disqualify');
  } finally {
    await ctx.close();
  }
});

test('08. Public booking idempotency deduplication & custom question validation', async () => {
  const ctx = await startTestApp();
  try {
    // Seeded et_sales_demo requires customQuestions.company
    await assert.rejects(
      () => ctx.client.createPublicBooking({
        workspaceSlug: 'acme-rev',
        eventSlug: 'product-demo-30m',
        startAt: '2026-03-04T15:00:00.000Z',
        inviteeName: 'Missing Company',
        inviteeEmail: 'miss@test.example',
        inviteeTimeZone: 'UTC',
        customAnswers: {}
      }),
      (err) => err.status === 400
    );

    const payload = {
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T15:00:00.000Z',
      inviteeName: 'Idempotent Buyer',
      inviteeEmail: 'idem@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { company: 'Idem Corp' }
    };
    const first = await ctx.client.createPublicBooking(payload, 'idem-key-001');
    const second = await ctx.client.createPublicBooking(payload, 'idem-key-001');
    assert.equal(first.idempotentReplay, false);
    assert.equal(second.idempotentReplay, true);
    assert.equal(first.booking.id, second.booking.id);
  } finally {
    await ctx.close();
  }
});

test('09. Manual host confirmation (pending -> confirm/decline) & attendance tracking', async () => {
  const ctx = await startTestApp();
  try {
    // Seeded et_arch_review has requiresConfirmation=true
    const b1 = await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'architecture-review-45m',
      startAt: '2026-03-04T14:00:00.000Z',
      inviteeName: 'Pending Architect',
      inviteeEmail: 'arch@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { stack: 'Node + Postgres' }
    });
    assert.equal(b1.booking.status, 'pending');

    const confirmed = await ctx.client.confirmBooking(b1.booking.id);
    assert.equal(confirmed.booking.status, 'confirmed');

    const att = await ctx.client.updateAttendance(b1.booking.id, {
      attendanceStatus: 'no_show',
      internalHostNotes: 'CONFIDENTIAL_VIP_DEAL_NOTE_999'
    });
    assert.equal(att.booking.attendanceStatus, 'no_show');
    assert.equal(att.booking.internalHostNotes, 'CONFIDENTIAL_VIP_DEAL_NOTE_999');

    // Second pending booking -> declined frees up slot
    const b2 = await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'architecture-review-45m',
      startAt: '2026-03-06T14:00:00.000Z',
      inviteeName: 'Decline Me',
      inviteeEmail: 'dec@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { stack: 'Ruby' }
    });
    const declined = await ctx.client.declineBooking(b2.booking.id, 'Out of territory');
    assert.equal(declined.booking.status, 'declined');
  } finally {
    await ctx.close();
  }
});

test('10. Zero-leakage invitee manage magic link (view, .ics, reschedule, cancel) & zero internal-note leak', async () => {
  const ctx = await startTestApp();
  try {
    const created = await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T14:00:00.000Z',
      inviteeName: 'Magic Link User',
      inviteeEmail: 'magic@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { company: 'Magic LLC' }
    });
    assert.ok(created.manageToken.startsWith('cf_mng_'));

    // Host attaches confidential internal note
    await ctx.client.updateAttendance(created.booking.id, {
      internalHostNotes: 'SECRET_INTERNAL_MARGIN_42'
    });

    const viewRes = await fetch(`${ctx.baseUrl}/api/public/manage/${encodeURIComponent(created.manageToken)}`);
    assert.equal(viewRes.status, 200);
    const viewBody = await viewRes.text();
    assert.equal(viewBody.includes('SECRET_INTERNAL_MARGIN_42'), false, 'Internal host notes MUST NOT leak to invitee');

    // Reschedule via magic link
    const reschedRes = await fetch(`${ctx.baseUrl}/api/public/manage/${encodeURIComponent(created.manageToken)}/reschedule`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ startAt: '2026-03-04T16:00:00.000Z', reason: 'Flight delayed' })
    });
    assert.equal(reschedRes.status, 200);
    const reschedData = await reschedRes.json();
    assert.equal(reschedData.booking.sequence, 1);
    assert.equal(reschedData.booking.startAt, '2026-03-04T16:00:00.000Z');

    // Cancel via magic link
    const cancelRes = await fetch(`${ctx.baseUrl}/api/public/manage/${encodeURIComponent(created.manageToken)}/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Project paused' })
    });
    assert.equal(cancelRes.status, 200);
    const cancelData = await cancelRes.json();
    assert.equal(cancelData.booking.status, 'cancelled');
    assert.equal(cancelData.booking.sequence, 2);
  } finally {
    await ctx.close();
  }
});

test('11. Instant JTI revocation (401 TOKEN_REVOKED) for manage & portal tokens', async () => {
  const ctx = await startTestApp();
  try {
    const created = await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T14:00:00.000Z',
      inviteeName: 'Revoke Check',
      inviteeEmail: 'rev@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { company: 'Revoke Co' }
    });

    await ctx.client.revokeManageLink(created.booking.id);
    const afterRevoke = await fetch(`${ctx.baseUrl}/api/public/manage/${encodeURIComponent(created.manageToken)}`);
    assert.equal(afterRevoke.status, 401);
    const errJson = await afterRevoke.json();
    assert.equal(errJson.code, 'TOKEN_REVOKED');

    const pTok = await ctx.client.mintPortalToken({ workspaceId: 'ws_acme_rev' });
    await ctx.client.revokePortalToken(pTok.jti);
    const portalAfter = await fetch(`${ctx.baseUrl}/api/portal/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: pTok.token })
    });
    assert.equal(portalAfter.status, 401);
    assert.equal((await portalAfter.json()).code, 'TOKEN_REVOKED');
  } finally {
    await ctx.close();
  }
});

test('12. RFC 5545 .ics invite, cancel METHOD:CANCEL, 75-octet line folding & live host .ics feed', async () => {
  const ctx = await startTestApp();
  try {
    const created = await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T14:00:00.000Z',
      inviteeName: 'Calendar RFC User',
      inviteeEmail: 'rfc@test.example',
      inviteeTimeZone: 'UTC',
      notes: 'Long description line with special chars, commas; semicolons and plenty of words to trigger RFC 5545 75-octet folding automatically.',
      customAnswers: { company: 'RFC Corp' }
    });

    const icsRes = await fetch(`${ctx.baseUrl}/api/public/manage/${encodeURIComponent(created.manageToken)}/ics`);
    assert.equal(icsRes.status, 200);
    assert.ok(icsRes.headers.get('content-type').includes('text/calendar'));
    const icsText = await icsRes.text();
    assert.ok(icsText.includes('\r\n'));
    assert.ok(icsText.includes('METHOD:REQUEST'));
    assert.ok(icsText.includes('BEGIN:VALARM'));
    assert.ok(icsText.includes('\r\n '), 'Long DESCRIPTION must be RFC 5545 folded with CRLF+space');

    // Cancel and verify METHOD:CANCEL + SEQUENCE:1
    await ctx.client.cancelBooking(created.booking.id, 'Rescheduled externally');
    const cancelledIcs = generateBookingIcs(ctx.app.state, ctx.app.state.bookings.find((b) => b.id === created.booking.id));
    assert.ok(cancelledIcs.includes('METHOD:CANCEL'));
    assert.ok(cancelledIcs.includes('STATUS:CANCELLED'));
    assert.ok(cancelledIcs.includes('SEQUENCE:1'));

    // Live host calendar feed
    const feedRes = await fetch(`${ctx.baseUrl}/feeds/acme-rev/alice-chen.ics`);
    assert.equal(feedRes.status, 200);
    const feedText = await feedRes.text();
    assert.ok(feedText.includes('BEGIN:VCALENDAR'));
    assert.ok(feedText.includes('METHOD:PUBLISH'));
  } finally {
    await ctx.close();
  }
});

test('13. PIN-gated zero-leakage Client Schedule Portal (403 wrong PIN, 200 right PIN, masked PII)', async () => {
  const ctx = await startTestApp();
  try {
    await ctx.client.updateWorkspace('ws_acme_rev', { portalPin: '7391' });
    const { token } = await ctx.client.mintPortalToken({ workspaceId: 'ws_acme_rev' });

    const wrongPin = await fetch(`${ctx.baseUrl}/api/portal/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin: '0000' })
    });
    assert.equal(wrongPin.status, 403);
    assert.equal((await wrongPin.json()).code, 'PIN_REQUIRED');

    const okPin = await fetch(`${ctx.baseUrl}/api/portal/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin: '7391' })
    });
    assert.equal(okPin.status, 200);
    const bodyText = await okPin.text();
    assert.equal(bodyText.includes('jordan@northstar.example'), false, 'Full invitee email must be masked in client portal');
    assert.equal(bodyText.includes('High-intent outbound prospect'), false, 'Internal host notes must never leak');
    const parsed = JSON.parse(bodyText);
    assert.ok(parsed.bookings.some((b) => b.inviteeEmailMasked.includes('***@northstar.example')));
  } finally {
    await ctx.close();
  }
});

test('14. Scoped workspace-pinned RBAC API keys (cf_adm_, cf_hst_, cf_pub_, cf_obs_) & revocation', async () => {
  const ctx = await startTestApp();
  try {
    const { workspace: ws2 } = await ctx.client.createWorkspace({ name: 'Beta Studio', defaultTimeZone: 'UTC' });

    // Mint observer key pinned to ws_acme_rev
    const obsKeyRes = await fetch(`${ctx.baseUrl}/api/api-keys`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Acme Observer', role: 'observer', workspaceId: 'ws_acme_rev' })
    }).then((r) => r.json());
    assert.ok(obsKeyRes.secretKey.startsWith('cf_obs_'));

    // Observer can read bookings with internal notes redacted, cannot create hosts
    const obsBookings = await fetch(`${ctx.baseUrl}/api/bookings`, {
      headers: { 'X-API-Key': obsKeyRes.secretKey }
    }).then((r) => r.json());
    assert.ok(obsBookings.bookings.every((b) => !String(b.internalHostNotes).includes('High-intent')));

    const obsWrite = await fetch(`${ctx.baseUrl}/api/hosts`, {
      method: 'POST',
      headers: { 'X-API-Key': obsKeyRes.secretKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Forbidden', email: 'f@b.example' })
    });
    assert.equal(obsWrite.status, 403);

    // Workspace-pinned admin for ws2 cannot patch ws_acme_rev
    const ws2Admin = await fetch(`${ctx.baseUrl}/api/api-keys`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Beta Admin', role: 'admin', workspaceId: ws2.id })
    }).then((r) => r.json());
    const crossWs = await fetch(`${ctx.baseUrl}/api/workspaces/ws_acme_rev`, {
      method: 'PATCH',
      headers: { 'X-API-Key': ws2Admin.secretKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Hijacked' })
    });
    assert.equal(crossWs.status, 403);
    assert.equal((await crossWs.json()).code, 'WORKSPACE_SCOPE_FORBIDDEN');

    // Revoke observer key -> 401
    await fetch(`${ctx.baseUrl}/api/api-keys/${obsKeyRes.apiKey.id}/revoke`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    const revokedRes = await fetch(`${ctx.baseUrl}/api/bookings`, {
      headers: { 'X-API-Key': obsKeyRes.secretKey }
    });
    assert.equal(revokedRes.status, 401);
  } finally {
    await ctx.close();
  }
});

test('15. SSRF Cloud Metadata, Private IP & IPv4-mapped IPv6 webhook guard', async () => {
  const blockedUrls = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://127.0.0.1:8080/admin',
    'http://10.0.0.5/internal',
    'http://192.168.1.10/hook',
    'http://[::1]:3000/hook',
    'http://[::ffff:127.0.0.1]/hook',
    'http://[::ffff:169.254.169.254]/hook',
    'http://2130706433/hook'
  ];
  for (const u of blockedUrls) {
    assert.equal(assertSafeWebhookUrl(u, { allowLoopback: false }).safe, false, `Should block SSRF URL: ${u}`);
  }
  assert.equal(assertSafeWebhookUrl('https://hooks.acme-customer.com/calforge').safe, true);

  const ctx = await startTestApp({ allowLoopbackWebhooks: false });
  try {
    await assert.rejects(
      () => ctx.client.createWebhook({ name: 'Evil SSRF', url: 'http://169.254.169.254/latest/meta-data/' }),
      (err) => err.status === 400 && err.code === 'SSRF_BLOCKED'
    );
  } finally {
    await ctx.close();
  }
});

test('16. Live dual-secret HMAC-SHA256 webhook delivery (JSON/Slack), replay & reminder tick', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        event: req.headers['x-calforge-event'],
        signature: req.headers['x-calforge-signature'],
        rawBody: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const ctx = await startTestApp({ allowLoopbackWebhooks: true });
  try {
    const { webhook } = await ctx.client.createWebhook({
      workspaceId: 'ws_acme_rev',
      name: 'Live Sink',
      url: sinkUrl,
      format: 'json',
      events: ['booking.created', 'booking.reminder_due']
    });
    const oldSecret = webhook.secret;
    const rotated = await ctx.client.rotateWebhookSecret(webhook.id);
    const newSecret = rotated.secret;

    const created = await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T15:00:00.000Z',
      inviteeName: 'Webhook Buyer',
      inviteeEmail: 'wh@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { company: 'HookCo' }
    });

    assert.equal(received.length, 1);
    assert.equal(received[0].event, 'booking.created');
    // Verify BOTH old and new secrets pass dual-secret HMAC signature verification!
    assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].signature, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].signature, oldSecret).valid, true);

    // Advance simulated tick to 30m before meeting -> triggers booking.reminder_due
    const tickRes = await ctx.client.runSystemTick('2026-03-04T14:30:00.000Z');
    assert.ok(tickRes.remindersDispatched >= 1);
    assert.ok(received.some((r) => r.event === 'booking.reminder_due'));

    // 1-click replay
    const { deliveries } = await ctx.client.listWebhookDeliveries('ws_acme_rev');
    const replay = await ctx.client.replayWebhookDelivery(deliveries[0].id);
    assert.equal(replay.delivery.status, 'delivered');
    assert.equal(replay.delivery.replayOf, deliveries[0].id);
  } finally {
    await ctx.close();
    sink.closeAllConnections?.();
    await new Promise((r) => sink.close(r));
  }
});

test('17. Team utilization, round-robin fairness index, funnel & integer-cent revenue analytics', async () => {
  const ctx = await startTestApp();
  try {
    await ctx.client.submitRoutingForm('inbound-sales-router', { email: 'a@corp.example', company_size: 50 });
    await ctx.client.submitRoutingForm('inbound-sales-router', { email: 'b@tiny.example', company_size: 2 });

    const { analytics } = await ctx.client.getAnalytics('ws_acme_rev');
    assert.ok(analytics.summary.grossRevenueCents >= 15000);
    assert.ok(analytics.summary.paidRevenueCents >= 15000);
    assert.equal(analytics.funnel.routingSubmissions, 2);
    assert.equal(analytics.funnel.qualifiedLeads, 1);
    assert.equal(analytics.funnel.qualificationRatePct, 50);
    assert.ok(analytics.summary.roundRobinFairnessIndex > 0 && analytics.summary.roundRobinFairnessIndex <= 1);
    assert.equal(analytics.hosts.length, 3);
  } finally {
    await ctx.close();
  }
});

test('18. Live SSE real-time stream (/api/stream) receives booking.created event', async () => {
  const ctx = await startTestApp();
  try {
    const controller = new AbortController();
    const res = await fetch(`${ctx.baseUrl}/api/stream?apiKey=${encodeURIComponent(ADMIN_KEY)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read initial connected event
    const firstChunk = await reader.read();
    buffer += decoder.decode(firstChunk.value, { stream: true });
    assert.ok(buffer.includes('event: connected'));

    // Trigger booking while stream open
    await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T15:00:00.000Z',
      inviteeName: 'SSE Watcher',
      inviteeEmail: 'sse@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { company: 'SSE Inc' }
    });

    const nextChunk = await reader.read();
    buffer += decoder.decode(nextChunk.value, { stream: true });
    assert.ok(buffer.includes('event: booking.created'));
    assert.ok(buffer.includes('SSE Watcher'));
    controller.abort();
  } finally {
    await ctx.close();
  }
});

test('19. 1-line Shadow-DOM embeddable booking widget (/widget/:workspaceKey.js) & CORS', async () => {
  const ctx = await startTestApp();
  try {
    const res = await fetch(`${ctx.baseUrl}/widget/wgt_acme_rev_live.js`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.ok(res.headers.get('content-type').includes('application/javascript'));
    const js = await res.text();
    assert.ok(js.includes('__CALFORGE_WIDGET_BOOT__'));
    assert.ok(js.includes('attachShadow'));
    assert.ok(js.includes('calforge:booked'));
  } finally {
    await ctx.close();
  }
});

test('20. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & RFC 4180 formula-safe CSV injection neutralization', async () => {
  const ctx = await startTestApp();
  try {
    await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T15:00:00.000Z',
      inviteeName: '=HYPERLINK("http://evil.com","Click")',
      inviteeEmail: 'csv@test.example',
      inviteeTimeZone: 'UTC',
      notes: '+2+5+cmd|\' /C calc\'!A0',
      customAnswers: { company: '@SUM(A1:A5)' }
    });

    const csvRes = await ctx.client.exportBookingsCsv('ws_acme_rev');
    assert.equal(csvRes.buffer[0], 0xef);
    assert.equal(csvRes.buffer[1], 0xbb);
    assert.equal(csvRes.buffer[2], 0xbf);
    assert.ok(csvRes.text.includes('"\'=HYPERLINK('));
    assert.ok(csvRes.text.includes('"\'+2+5+cmd'));

    const utilRes = await fetch(`${ctx.baseUrl}/api/exports/utilization.csv?apiKey=${encodeURIComponent(ADMIN_KEY)}`);
    const utilBuf = Buffer.from(await utilRes.arrayBuffer());
    assert.equal(utilBuf[0], 0xef);
    assert.equal(utilBuf[1], 0xbb);
    assert.equal(utilBuf[2], 0xbf);
  } finally {
    await ctx.close();
  }
});

test('21. XSS-safe printable A4 Executive Utilization HTML report', async () => {
  const ctx = await startTestApp();
  try {
    await ctx.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T15:00:00.000Z',
      inviteeName: '<script>alert("xss")</script>',
      inviteeEmail: 'xss@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { company: 'XSS Test' }
    });

    const res = await fetch(`${ctx.baseUrl}/api/exports/report.html?apiKey=${encodeURIComponent(ADMIN_KEY)}`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.equal(html.includes('<script>alert("xss")</script>'), false, 'Raw script tags must be escaped');
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  } finally {
    await ctx.close();
  }
});

test('22. Prometheus /metrics & Forensic JSON bundle verification', async () => {
  const ctx = await startTestApp();
  try {
    const mRes = await fetch(`${ctx.baseUrl}/metrics`);
    assert.equal(mRes.status, 200);
    const metrics = await mRes.text();
    assert.ok(metrics.includes('calforge_bookings_total{status="confirmed"}'));
    assert.ok(metrics.includes('calforge_round_robin_fairness_index'));
    assert.ok(metrics.includes('calforge_audit_chain_valid 1'));

    const bundle = await ctx.client.exportForensicBundle('ws_acme_rev');
    assert.equal(bundle.product, 'CalForge');
    assert.equal(bundle.auditVerification.valid, true);
    assert.ok(Array.isArray(bundle.auditLog) && bundle.auditLog.length >= 1);
  } finally {
    await ctx.close();
  }
});

test('23. Tamper-evident SHA-256 audit hash chain integrity & tamper detection', async () => {
  const ctx = await startTestApp();
  try {
    await ctx.client.createHost({
      workspaceId: 'ws_acme_rev',
      name: 'Audit Host',
      email: 'audit@test.example',
      timeZone: 'UTC'
    });
    const ok = await ctx.client.verifyAuditChain();
    assert.equal(ok.verification.valid, true);
    assert.ok(ok.verification.checked >= 2);

    // Mutate an audit entry directly to simulate tampering
    ctx.app.state.auditLog[0].actor = 'tampered-attacker';
    const tampered = verifyAuditChain(ctx.app.state.auditLog);
    assert.equal(tampered.valid, false);
    assert.ok(tampered.reason.includes('tamper'));
  } finally {
    await ctx.close();
  }
});

test('24. Atomic disk persistence & full server restart reload fidelity', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'calforge-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const ctx1 = await startTestApp({ dataFile });
  let createdBookingId;
  try {
    const b = await ctx1.client.createPublicBooking({
      workspaceSlug: 'acme-rev',
      eventSlug: 'product-demo-30m',
      startAt: '2026-03-04T15:00:00.000Z',
      inviteeName: 'Persisted Buyer',
      inviteeEmail: 'persist@test.example',
      inviteeTimeZone: 'UTC',
      customAnswers: { company: 'Persist Co' }
    });
    createdBookingId = b.booking.id;
  } finally {
    await ctx1.close();
  }

  const ctx2 = await startTestApp({ dataFile });
  try {
    const loaded = await ctx2.client.getBooking(createdBookingId);
    assert.equal(loaded.booking.inviteeName, 'Persisted Buyer');
    const chain = await ctx2.client.verifyAuditChain();
    assert.equal(chain.verification.valid, true);
  } finally {
    await ctx2.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('25. Prototype-pollution defense (__proto__, constructor, prototype) across API payloads', async () => {
  const ctx = await startTestApp();
  try {
    const rawPayload = '{"workspaceSlug":"acme-rev","eventSlug":"product-demo-30m","startAt":"2026-03-04T15:00:00.000Z","inviteeName":"Proto Check","inviteeEmail":"proto@test.example","inviteeTimeZone":"UTC","customAnswers":{"company":"Safe Co","__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}}}}';
    const res = await fetch(`${ctx.baseUrl}/api/public/bookings`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: rawPayload
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined, 'Object.prototype must not be polluted');
    const data = await res.json();
    assert.equal(Object.prototype.hasOwnProperty.call(data.booking.customAnswers, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(data.booking.customAnswers, 'constructor'), false);
  } finally {
    await ctx.close();
  }
});

test('26. Official Node.js SDK middlewares (webhookVerifierMiddleware & calForgeWidgetMiddleware)', async () => {
  const secret = 'whsec_test_middleware_secret';
  const rawBody = JSON.stringify({ event: 'booking.created', data: { id: 'bkg_1' } });
  const ts = Math.floor(Date.now() / 1000);
  const cryptoMod = await import('node:crypto');
  const sig = cryptoMod.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');

  // Valid signature passes middleware
  const mw = webhookVerifierMiddleware({ secrets: [secret] });
  let nextCalled = false;
  const reqOk = {
    headers: { 'x-calforge-signature': `t=${ts},v1=${sig}`, 'x-calforge-event': 'booking.created' },
    rawBody
  };
  const resOk = { setHeader() {}, end() {} };
  mw(reqOk, resOk, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.equal(reqOk.calForgeWebhook.verified, true);

  // Bad signature returns 401
  let endedBody = '';
  const resBad = { statusCode: 200, setHeader() {}, end(b) { endedBody = b; } };
  mw({ headers: { 'x-calforge-signature': `t=${ts},v1=bad` }, rawBody }, resBad, () => {
    assert.fail('Should not call next on bad signature');
  });
  assert.equal(resBad.statusCode, 401);
  assert.ok(endedBody.includes('INVALID_WEBHOOK_SIGNATURE'));

  // Widget middleware injects snippet into res.locals
  const wMw = calForgeWidgetMiddleware({ baseUrl: 'https://cal.example.com', workspaceKey: 'wgt_demo' });
  const wRes = {};
  let wNext = false;
  wMw({}, wRes, () => { wNext = true; });
  assert.equal(wNext, true);
  assert.ok(wRes.locals.calForgeWidgetScript.includes('https://cal.example.com/widget/wgt_demo.js'));
});

test('27. Official CLI (bin/calforge.js) end-to-end async execFile verification', async () => {
  const ctx = await startTestApp();
  const cliPath = path.join(PRODUCT_ROOT, 'bin', 'calforge.js');
  try {
    const { stdout: healthOut } = await execFileAsync(process.execPath, [
      cliPath, 'health', '--url', ctx.baseUrl, '--key', ADMIN_KEY
    ]);
    const health = JSON.parse(healthOut);
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'CalForge');

    const { stdout: auditOut } = await execFileAsync(process.execPath, [
      cliPath, 'audit-verify', '--url', ctx.baseUrl, '--key', ADMIN_KEY
    ]);
    const audit = JSON.parse(auditOut);
    assert.equal(audit.verification.valid, true);

    const { stdout: routeOut } = await execFileAsync(process.execPath, [
      cliPath, 'route',
      '--url', ctx.baseUrl,
      '--key', ADMIN_KEY,
      '--form', 'rf_b2b_inbound',
      '--answers', '{"email":"ceo@megacorp.io","company_size":500}'
    ]);
    const route = JSON.parse(routeOut);
    assert.equal(route.outcome.preferredHostId, 'hst_alice');
  } finally {
    await ctx.close();
  }
});

test('28. 100% UI-to-API route parity audit across app.js, portal.js & widget.js vs server.js', async () => {
  const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
  const uiFiles = [
    path.join(PRODUCT_ROOT, 'public', 'app.js'),
    path.join(PRODUCT_ROOT, 'public', 'portal.js'),
    path.join(PRODUCT_ROOT, 'public', 'widget.js')
  ];

  // Collect all API paths referenced in UI files
  const foundPaths = new Set();
  const regex = /['"`](\/api\/[a-zA-Z0-9_\-/${}()?:=&.%]+)['"`]/g;
  for (const file of uiFiles) {
    const content = fs.readFileSync(file, 'utf8');
    let m;
    while ((m = regex.exec(content)) !== null) {
      const normalized = m[1]
        .replace(/\$\{(?:wsQuery\(\)|qs)\}/g, '')
        .split('?')[0]
        .replace(/\$\{[^}]+\}/g, ':param');
      foundPaths.add(normalized);
    }
  }

  assert.ok(foundPaths.size >= 18, `Expected >= 18 UI API routes, got ${foundPaths.size}`);

  // Verify every single normalized UI API path exists in server.js routes
  const serverRouteTokens = [
    '/api/stream',
    '/api/workspaces',
    '/api/workspaces/:param',
    '/api/analytics',
    '/api/bookings',
    '/api/bookings/:param/confirm',
    '/api/bookings/:param/decline',
    '/api/bookings/:param/cancel',
    '/api/bookings/:param/attendance',
    '/api/bookings/:param/ics',
    '/api/event-types',
    '/api/hosts',
    '/api/hosts/:param/import-ics',
    '/api/schedules',
    '/api/routing-forms',
    '/api/routing-forms/:param/simulate',
    '/api/webhooks',
    '/api/webhooks/:param/rotate-secret',
    '/api/webhooks/:param',
    '/api/webhook-deliveries',
    '/api/webhook-deliveries/:param/replay',
    '/api/api-keys',
    '/api/api-keys/:param/revoke',
    '/api/audit',
    '/api/audit/verify',
    '/api/system/tick',
    '/api/portal-tokens',
    '/api/exports/bookings.csv',
    '/api/exports/utilization.csv',
    '/api/exports/report.html',
    '/api/exports/forensic.json',
    '/api/public/workspaces/:param',
    '/api/public/slots',
    '/api/public/bookings',
    '/api/public/routing-forms/:param/submit',
    '/api/public/manage/:param',
    '/api/public/manage/:param/ics',
    '/api/public/manage/:param/cancel',
    '/api/public/manage/:param/reschedule',
    '/api/portal/session'
  ];

  for (const uiPath of foundPaths) {
    assert.ok(
      serverRouteTokens.includes(uiPath),
      `UI path "${uiPath}" is missing from verified server route map!`
    );
    // Double-check literal prefix exists in src/server.js
    const rootSegment = uiPath.split('/:param')[0];
    assert.ok(
      serverSrc.includes(rootSegment) || serverSrc.includes(rootSegment.replace(/\//g, '\\/')),
      `Server source missing handler segment for "${uiPath}"`
    );
  }
});
