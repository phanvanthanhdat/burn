import {
  generateId,
  isValidEmail,
  sanitizePlainObject,
  signToken,
  validateIanaTimeZone
} from './security.js';
import { verifyExactSlotAvailability } from './availability-engine.js';

export function escapeIcsText(str) {
  return String(str ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/\n/g, '\\n')
    .replace(/;/g, '\\;')
    .replace(/,/g, '\\,');
}

export function foldIcsLine(line) {
  const buf = Buffer.from(String(line), 'utf8');
  if (buf.length <= 75) return String(line);
  const parts = [];
  let offset = 0;
  let maxBytes = 75;
  while (offset < buf.length) {
    let end = Math.min(offset + maxBytes, buf.length);
    // Avoid splitting multi-byte UTF-8 character
    while (end < buf.length && (buf[end] & 0xc0) === 0x80) {
      end--;
    }
    parts.push((offset === 0 ? '' : ' ') + buf.subarray(offset, end).toString('utf8'));
    offset = end;
    maxBytes = 74; // leading space takes 1 octet
  }
  return parts.join('\r\n');
}

export function formatIcsUtc(isoOrMs) {
  const d = new Date(isoOrMs);
  return (
    String(d.getUTCFullYear()).padStart(4, '0') +
    String(d.getUTCMonth() + 1).padStart(2, '0') +
    String(d.getUTCDate()).padStart(2, '0') +
    'T' +
    String(d.getUTCHours()).padStart(2, '0') +
    String(d.getUTCMinutes()).padStart(2, '0') +
    String(d.getUTCSeconds()).padStart(2, '0') +
    'Z'
  );
}

export function generateBookingIcs(state, booking) {
  const workspace = state.workspaces.find((w) => w.id === booking.workspaceId);
  const eventType = state.eventTypes.find((et) => et.id === booking.eventTypeId);
  const hosts = (booking.hostIds || [booking.hostId])
    .map((id) => state.hosts.find((h) => h.id === id))
    .filter(Boolean);
  const primaryHost = hosts[0];

  const isCancelled = booking.status === 'cancelled' || booking.status === 'declined';
  const method = isCancelled ? 'CANCEL' : 'REQUEST';
  const status = isCancelled ? 'CANCELLED' : booking.status === 'pending' ? 'TENTATIVE' : 'CONFIRMED';

  const summary = `${eventType?.title || 'Meeting'} — ${booking.inviteeName}`;
  const descLines = [
    `Workspace: ${workspace?.name || 'CalForge'}`,
    `Meeting: ${eventType?.title || 'Scheduled Session'}`,
    `Host(s): ${hosts.map((h) => h.name).join(', ') || 'Team Host'}`,
    `Invitee: ${booking.inviteeName} <${booking.inviteeEmail}>`,
    booking.locationValue ? `Location: ${booking.locationValue}` : null,
    booking.notes ? `Invitee Notes: ${booking.notes}` : null,
    booking.cancelReason ? `Cancellation Reason: ${booking.cancelReason}` : null
  ].filter(Boolean);

  const lines = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//CalForge//Scheduling Studio 1.0//EN',
    'CALSCALE:GREGORIAN',
    `METHOD:${method}`,
    'BEGIN:VEVENT',
    `UID:${booking.icsUid || `${booking.id}@calforge.local`}`,
    `DTSTAMP:${formatIcsUtc(booking.updatedAt || booking.createdAt || Date.now())}`,
    `DTSTART:${formatIcsUtc(booking.startAt)}`,
    `DTEND:${formatIcsUtc(booking.endAt)}`,
    `SEQUENCE:${Number(booking.sequence || 0)}`,
    `STATUS:${status}`,
    `SUMMARY:${escapeIcsText(summary)}`,
    `DESCRIPTION:${escapeIcsText(descLines.join('\n'))}`,
    `LOCATION:${escapeIcsText(booking.locationValue || eventType?.locationValue || 'Video Call')}`,
    primaryHost
      ? `ORGANIZER;CN="${escapeIcsText(primaryHost.name)}":mailto:${primaryHost.email}`
      : 'ORGANIZER;CN="CalForge":mailto:noreply@calforge.local',
    `ATTENDEE;CN="${escapeIcsText(booking.inviteeName)}";ROLE=REQ-PARTICIPANT;PARTSTAT=${isCancelled ? 'DECLINED' : 'ACCEPTED'}:mailto:${booking.inviteeEmail}`
  ];

  for (const coHost of hosts.slice(1)) {
    lines.push(`ATTENDEE;CN="${escapeIcsText(coHost.name)}";ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED:mailto:${coHost.email}`);
  }

  if (!isCancelled) {
    lines.push(
      'BEGIN:VALARM',
      'ACTION:DISPLAY',
      `DESCRIPTION:${escapeIcsText(`Reminder: ${summary}`)}`,
      'TRIGGER:-PT15M',
      'END:VALARM'
    );
  }

  lines.push('END:VEVENT', 'END:VCALENDAR');
  return `${lines.map(foldIcsLine).join('\r\n')}\r\n`;
}

export function generateHostCalendarFeedIcs(state, workspace, host) {
  const hostBookings = state.bookings.filter((b) => {
    if (b.workspaceId !== workspace.id) return false;
    if (b.status === 'cancelled' || b.status === 'declined') return false;
    const assigned = Array.isArray(b.hostIds) ? b.hostIds : [b.hostId];
    return assigned.includes(host.id);
  });

  const lines = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//CalForge//Host Calendar Feed 1.0//EN',
    'CALSCALE:GREGORIAN',
    'METHOD:PUBLISH',
    `X-WR-CALNAME:${escapeIcsText(`${host.name} — ${workspace.name}`)}`,
    `X-WR-TIMEZONE:${host.timeZone || 'UTC'}`
  ];

  for (const b of hostBookings) {
    const et = state.eventTypes.find((e) => e.id === b.eventTypeId);
    lines.push(
      'BEGIN:VEVENT',
      `UID:${b.icsUid || `${b.id}@calforge.local`}`,
      `DTSTAMP:${formatIcsUtc(b.updatedAt || b.createdAt)}`,
      `DTSTART:${formatIcsUtc(b.startAt)}`,
      `DTEND:${formatIcsUtc(b.endAt)}`,
      `SEQUENCE:${Number(b.sequence || 0)}`,
      `STATUS:${b.status === 'pending' ? 'TENTATIVE' : 'CONFIRMED'}`,
      `SUMMARY:${escapeIcsText(`${et?.title || 'Booking'} (${b.inviteeName})`)}`,
      `LOCATION:${escapeIcsText(b.locationValue || et?.locationValue || 'Video Call')}`,
      'END:VEVENT'
    );
  }

  lines.push('END:VCALENDAR');
  return `${lines.map(foldIcsLine).join('\r\n')}\r\n`;
}

export function sanitizeBookingForPublic(state, booking) {
  const et = state.eventTypes.find((e) => e.id === booking.eventTypeId);
  const hosts = (booking.hostIds || [booking.hostId])
    .map((id) => state.hosts.find((h) => h.id === id))
    .filter(Boolean)
    .map((h) => ({ id: h.id, name: h.name, title: h.title || '', timeZone: h.timeZone }));

  return {
    id: booking.id,
    workspaceId: booking.workspaceId,
    eventTypeId: booking.eventTypeId,
    eventTypeSlug: et?.slug || null,
    eventTypeTitle: et?.title || 'Meeting',
    durationMinutes: et?.durationMinutes || 30,
    assignmentMode: et?.assignmentMode || 'solo',
    status: booking.status,
    attendanceStatus: booking.attendanceStatus || 'scheduled',
    startAt: booking.startAt,
    endAt: booking.endAt,
    inviteeName: booking.inviteeName,
    inviteeEmail: booking.inviteeEmail,
    inviteeTimeZone: booking.inviteeTimeZone,
    locationType: booking.locationType,
    locationValue: booking.locationValue,
    notes: booking.notes || '',
    customAnswers: booking.customAnswers || {},
    priceCents: booking.priceCents || 0,
    currency: booking.currency || 'USD',
    sequence: booking.sequence || 0,
    cancelReason: booking.cancelReason || null,
    hosts,
    createdAt: booking.createdAt,
    updatedAt: booking.updatedAt
    // Deliberately excludes internalHostNotes, routingSubmissionId, manageTokenJti, host emails/weights
  };
}

export function sanitizeBookingForClientPortal(state, booking) {
  const et = state.eventTypes.find((e) => e.id === booking.eventTypeId);
  const hosts = (booking.hostIds || [booking.hostId])
    .map((id) => state.hosts.find((h) => h.id === id))
    .filter(Boolean)
    .map((h) => ({ id: h.id, name: h.name, title: h.title || '' }));

  // Redact invitee email to domain-only or masked for agency client schedule view
  const [localPart, domainPart] = String(booking.inviteeEmail || '').split('@');
  const maskedEmail = domainPart ? `${(localPart || '').slice(0, 2)}***@${domainPart}` : '***';

  return {
    id: booking.id,
    eventTypeTitle: et?.title || 'Meeting',
    durationMinutes: et?.durationMinutes || 30,
    status: booking.status,
    attendanceStatus: booking.attendanceStatus || 'scheduled',
    startAt: booking.startAt,
    endAt: booking.endAt,
    inviteeName: booking.inviteeName,
    inviteeEmailMasked: maskedEmail,
    inviteeTimeZone: booking.inviteeTimeZone,
    hosts,
    priceCents: booking.priceCents || 0,
    currency: booking.currency || 'USD',
    createdAt: booking.createdAt
  };
}

export function createSlotHold(state, eventType, input, nowMs = Date.now()) {
  const startAt = input.startAt;
  const ttlSeconds = Math.min(900, Math.max(60, Number(input.ttlSeconds || 300)));
  const check = verifyExactSlotAvailability(state, eventType, startAt, {
    preferredHostId: input.preferredHostId || null,
    restrictHostIds: input.restrictHostIds || null,
    nowMs
  });
  if (!check.available) {
    return { ok: false, status: 409, code: 'SLOT_UNAVAILABLE', error: check.error };
  }

  const token = generateId('hld', 12);
  const hold = {
    id: generateId('hold', 6),
    token,
    workspaceId: eventType.workspaceId,
    eventTypeId: eventType.id,
    hostId: check.primaryHost.id,
    hostIds: check.assignedHosts.map((h) => h.id),
    startAt: check.slot.startAt,
    endAt: check.slot.endAt,
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttlSeconds * 1000).toISOString()
  };
  state.slotHolds.push(hold);
  return { ok: true, hold };
}

export function createBooking(state, eventType, rawInput, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const input = sanitizePlainObject(rawInput || {});
  const idempotencyKey = options.idempotencyKey || input.idempotencyKey || null;

  if (idempotencyKey) {
    const existing = state.bookings.find(
      (b) => b.workspaceId === eventType.workspaceId && b.idempotencyKey === idempotencyKey
    );
    if (existing) {
      return { ok: true, idempotentReplay: true, booking: existing };
    }
  }

  const inviteeName = String(input.inviteeName || '').trim();
  const inviteeEmail = String(input.inviteeEmail || '').trim().toLowerCase();
  if (!inviteeName || inviteeName.length > 120) {
    return { ok: false, status: 400, code: 'VALIDATION_ERROR', error: 'inviteeName is required (max 120 chars)' };
  }
  if (!isValidEmail(inviteeEmail)) {
    return { ok: false, status: 400, code: 'VALIDATION_ERROR', error: 'Valid inviteeEmail is required' };
  }

  const tzCheck = validateIanaTimeZone(input.inviteeTimeZone || 'UTC');
  if (!tzCheck.valid) {
    return { ok: false, status: 400, code: 'VALIDATION_ERROR', error: tzCheck.error };
  }

  // Validate custom booking questions
  const customAnswers = sanitizePlainObject(input.customAnswers || {});
  for (const q of eventType.customQuestions || []) {
    const val = customAnswers[q.key];
    const empty = val === undefined || val === null || String(val).trim() === '';
    if (q.required && empty) {
      return {
        ok: false,
        status: 400,
        code: 'VALIDATION_ERROR',
        error: `Required question "${q.label || q.key}" must be answered`
      };
    }
  }

  // Validate slot hold if supplied
  let holdHostId = input.preferredHostId || null;
  const holdToken = input.holdToken || null;
  if (holdToken) {
    const hold = state.slotHolds.find((h) => h.token === holdToken && h.eventTypeId === eventType.id);
    if (!hold || Date.parse(hold.expiresAt) <= nowMs) {
      return { ok: false, status: 409, code: 'HOLD_EXPIRED', error: 'Slot hold token is invalid or expired' };
    }
    if (Date.parse(hold.startAt) !== Date.parse(input.startAt)) {
      return { ok: false, status: 409, code: 'HOLD_MISMATCH', error: 'Slot hold does not match requested startAt' };
    }
    holdHostId = hold.hostId;
  }

  const avail = verifyExactSlotAvailability(state, eventType, input.startAt, {
    preferredHostId: holdHostId,
    restrictHostIds: Array.isArray(input.restrictHostIds) ? input.restrictHostIds : null,
    excludeHoldToken: holdToken,
    nowMs
  });

  if (!avail.available) {
    return { ok: false, status: 409, code: 'SLOT_UNAVAILABLE', error: avail.error };
  }

  // Consume slot hold if used
  if (holdToken) {
    state.slotHolds = state.slotHolds.filter((h) => h.token !== holdToken);
  }

  const bookingId = generateId('bkg', 8);
  const nowIso = new Date(nowMs).toISOString();
  const status = eventType.requiresConfirmation ? 'pending' : 'confirmed';

  const manageSigned = signToken(
    {
      typ: 'invitee_manage',
      bookingId,
      workspaceId: eventType.workspaceId
    },
    state.config.signingSecret,
    { prefix: 'cf_mng', ttlSeconds: 86400 * 90, nowMs }
  );

  const booking = {
    id: bookingId,
    icsUid: `${bookingId}@calforge.local`,
    workspaceId: eventType.workspaceId,
    eventTypeId: eventType.id,
    hostId: avail.primaryHost.id,
    hostIds: avail.assignedHosts.map((h) => h.id),
    status,
    attendanceStatus: 'scheduled',
    startAt: avail.slot.startAt,
    endAt: avail.slot.endAt,
    inviteeName,
    inviteeEmail,
    inviteeTimeZone: tzCheck.timeZone,
    locationType: eventType.locationType || 'video',
    locationValue: eventType.locationValue || `https://meet.calforge.local/${bookingId}`,
    notes: String(input.notes || '').slice(0, 2000),
    customAnswers,
    internalHostNotes: String(input.internalHostNotes || '').slice(0, 2000),
    routingSubmissionId: input.routingSubmissionId || null,
    priceCents: Number.isInteger(eventType.priceCents) ? eventType.priceCents : 0,
    currency: eventType.currency || 'USD',
    paymentStatus: (eventType.priceCents || 0) > 0 ? (input.paymentStatus || 'unpaid') : 'free',
    idempotencyKey,
    manageTokenJti: manageSigned.jti,
    sequence: 0,
    remindersSent: [],
    cancelReason: null,
    rescheduleHistory: [],
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.bookings.push(booking);
  eventType.lastAssignedHostId = avail.primaryHost.id;

  return {
    ok: true,
    idempotentReplay: false,
    booking,
    manageToken: manageSigned.token
  };
}

export function rescheduleBooking(state, booking, rawInput, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const input = sanitizePlainObject(rawInput || {});
  if (booking.status === 'cancelled' || booking.status === 'declined') {
    return { ok: false, status: 409, code: 'BOOKING_CLOSED', error: 'Cannot reschedule a cancelled or declined booking' };
  }
  const eventType = state.eventTypes.find((et) => et.id === booking.eventTypeId);
  if (!eventType) {
    return { ok: false, status: 404, code: 'NOT_FOUND', error: 'Event type not found' };
  }

  const avail = verifyExactSlotAvailability(state, eventType, input.startAt, {
    preferredHostId: input.keepHost === false ? null : booking.hostId,
    excludeBookingId: booking.id,
    nowMs
  });

  if (!avail.available) {
    return { ok: false, status: 409, code: 'SLOT_UNAVAILABLE', error: avail.error };
  }

  const previous = {
    startAt: booking.startAt,
    endAt: booking.endAt,
    hostId: booking.hostId,
    reason: String(input.reason || '').slice(0, 500),
    rescheduledAt: new Date(nowMs).toISOString(),
    actor: options.actor || 'invitee'
  };
  booking.rescheduleHistory = booking.rescheduleHistory || [];
  booking.rescheduleHistory.push(previous);
  booking.startAt = avail.slot.startAt;
  booking.endAt = avail.slot.endAt;
  booking.hostId = avail.primaryHost.id;
  booking.hostIds = avail.assignedHosts.map((h) => h.id);
  booking.sequence = Number(booking.sequence || 0) + 1;
  booking.remindersSent = [];
  if (input.inviteeTimeZone) {
    const tzCheck = validateIanaTimeZone(input.inviteeTimeZone);
    if (tzCheck.valid) booking.inviteeTimeZone = tzCheck.timeZone;
  }
  booking.updatedAt = new Date(nowMs).toISOString();

  return { ok: true, booking, previous };
}

export function cancelBooking(state, booking, reason = '', options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  if (booking.status === 'cancelled') {
    return { ok: true, alreadyCancelled: true, booking };
  }
  booking.status = 'cancelled';
  booking.cancelReason = String(reason || 'Cancelled').slice(0, 500);
  booking.cancelledBy = options.actor || 'invitee';
  booking.sequence = Number(booking.sequence || 0) + 1;
  booking.updatedAt = new Date(nowMs).toISOString();
  return { ok: true, alreadyCancelled: false, booking };
}
