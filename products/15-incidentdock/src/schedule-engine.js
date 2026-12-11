const HOUR_MS = 3600_000;
const DAY_MS = 24 * HOUR_MS;
const WEEK_MS = 7 * DAY_MS;

const WEEKDAY_MAP = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6
};

export function getZonedParts(ms, timeZone = 'UTC') {
  const safeTz = validateTimeZone(timeZone);
  const dtf = new Intl.DateTimeFormat('en-US', {
    timeZone: safeTz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    weekday: 'short',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23'
  });
  const parts = {};
  for (const p of dtf.formatToParts(new Date(ms))) {
    if (p.type !== 'literal') parts[p.type] = p.value;
  }
  const hour = Number(parts.hour) % 24;
  return {
    year: Number(parts.year),
    month: Number(parts.month),
    day: Number(parts.day),
    weekday: WEEKDAY_MAP[parts.weekday] ?? 0,
    hour,
    minute: Number(parts.minute),
    second: Number(parts.second),
    timeZone: safeTz
  };
}

export function validateTimeZone(tz) {
  if (!tz || typeof tz !== 'string') return 'UTC';
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz }).format(new Date(0));
    return tz;
  } catch {
    return 'UTC';
  }
}

export function getTimeZoneOffsetMs(ms, timeZone = 'UTC') {
  const p = getZonedParts(ms, timeZone);
  const asUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
  return asUtc - Math.floor(ms / 1000) * 1000;
}

function matchesRestrictions(restrictions, ms, timeZone) {
  if (!Array.isArray(restrictions) || restrictions.length === 0) return true;
  const p = getZonedParts(ms, timeZone);
  const minuteOfDay = p.hour * 60 + p.minute;
  for (const r of restrictions) {
    const days = Array.isArray(r.daysOfWeek) ? r.daysOfWeek : [0, 1, 2, 3, 4, 5, 6];
    const startMin = (Number(r.startHour) || 0) * 60 + (Number(r.startMinute) || 0);
    const endMin = (Number(r.endHour) ?? 24) * 60 + (Number(r.endMinute) || 0);
    if (startMin < endMin) {
      if (days.includes(p.weekday) && minuteOfDay >= startMin && minuteOfDay < endMin) {
        return true;
      }
    } else if (startMin > endMin) {
      // Overnight restriction (e.g. 18:00 to 09:00 next morning)
      const prevDay = (p.weekday + 6) % 7;
      if ((days.includes(p.weekday) && minuteOfDay >= startMin) || (days.includes(prevDay) && minuteOfDay < endMin)) {
        return true;
      }
    } else if (days.includes(p.weekday)) {
      return true;
    }
  }
  return false;
}

function getLayerRotationLengthMs(layer) {
  const type = layer.rotationType || 'weekly';
  if (type === 'daily') return DAY_MS;
  if (type === 'custom_hours') {
    const hours = Math.max(1, Number(layer.rotationHours) || 12);
    return hours * HOUR_MS;
  }
  return WEEK_MS;
}

function resolveLayerAt(layer, atMs, scheduleTimeZone) {
  const users = Array.isArray(layer.responderIds) ? layer.responderIds.filter(Boolean) : [];
  if (!users.length) return null;

  const tz = validateTimeZone(layer.timeZone || scheduleTimeZone || 'UTC');
  const startMs = new Date(layer.startTime || '2026-01-05T09:00:00Z').getTime();
  if (!Number.isFinite(startMs) || atMs < startMs) return null;
  if (layer.endTime) {
    const endMs = new Date(layer.endTime).getTime();
    if (Number.isFinite(endMs) && atMs >= endMs) return null;
  }
  if (!matchesRestrictions(layer.restrictions, atMs, tz)) {
    return null;
  }

  const lengthMs = getLayerRotationLengthMs(layer);
  // Adjust for DST shift relative to startTime so local handoff hour stays stable
  const startOffset = getTimeZoneOffsetMs(startMs, tz);
  const currentOffset = getTimeZoneOffsetMs(atMs, tz);
  const adjustedElapsed = (atMs + currentOffset) - (startMs + startOffset);
  if (adjustedElapsed < 0) return null;

  const shiftIndex = Math.floor(adjustedElapsed / lengthMs);
  const responderId = users[shiftIndex % users.length];
  const shiftStartWall = (startMs + startOffset) + shiftIndex * lengthMs;
  const shiftEndWall = shiftStartWall + lengthMs;

  return {
    responderId,
    sourceType: 'layer',
    sourceName: layer.name || layer.id || 'Primary Rotation',
    layerId: layer.id || null,
    shiftStartAt: new Date(shiftStartWall - currentOffset).toISOString(),
    shiftEndAt: new Date(shiftEndWall - currentOffset).toISOString(),
    timeZone: tz
  };
}

export function resolveScheduleOnCall(schedule, overrides = [], atMs = Date.now(), respondersMap = null) {
  if (!schedule) return null;
  const tz = validateTimeZone(schedule.timeZone || 'UTC');

  // 1. Overrides always take highest precedence (latest created wins on overlap)
  const matchingOverrides = (overrides || [])
    .filter((o) => o.scheduleId === schedule.id && !o.cancelled)
    .filter((o) => {
      const s = new Date(o.startAt).getTime();
      const e = new Date(o.endAt).getTime();
      return Number.isFinite(s) && Number.isFinite(e) && atMs >= s && atMs < e;
    })
    .sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime());

  if (matchingOverrides.length > 0) {
    const ov = matchingOverrides[0];
    const responder = respondersMap ? respondersMap.get(ov.responderId) || null : null;
    return {
      scheduleId: schedule.id,
      scheduleName: schedule.name,
      at: new Date(atMs).toISOString(),
      timeZone: tz,
      responderId: ov.responderId,
      responderName: responder ? responder.name : ov.responderId,
      responderEmail: responder ? responder.email : null,
      sourceType: 'override',
      sourceName: ov.reason || 'Shift Override',
      overrideId: ov.id,
      shiftStartAt: ov.startAt,
      shiftEndAt: ov.endAt
    };
  }

  // 2. Layers evaluated in reverse order (higher layer overrides lower base layer, standard PagerDuty/Opsgenie semantics)
  const layers = Array.isArray(schedule.layers) ? schedule.layers : [];
  for (let i = layers.length - 1; i >= 0; i -= 1) {
    const match = resolveLayerAt(layers[i], atMs, tz);
    if (match) {
      const responder = respondersMap ? respondersMap.get(match.responderId) || null : null;
      return {
        scheduleId: schedule.id,
        scheduleName: schedule.name,
        at: new Date(atMs).toISOString(),
        timeZone: match.timeZone,
        responderId: match.responderId,
        responderName: responder ? responder.name : match.responderId,
        responderEmail: responder ? responder.email : null,
        sourceType: match.sourceType,
        sourceName: match.sourceName,
        layerId: match.layerId,
        shiftStartAt: match.shiftStartAt,
        shiftEndAt: match.shiftEndAt
      };
    }
  }

  return {
    scheduleId: schedule.id,
    scheduleName: schedule.name,
    at: new Date(atMs).toISOString(),
    timeZone: tz,
    responderId: null,
    responderName: 'Unassigned',
    responderEmail: null,
    sourceType: 'gap',
    sourceName: 'No active coverage',
    shiftStartAt: null,
    shiftEndAt: null
  };
}

export function generateScheduleTimeline(schedule, overrides = [], fromMs, toMs, respondersMap = null, stepMinutes = 60) {
  const start = Number(fromMs);
  const end = Number(toMs);
  if (!schedule || !Number.isFinite(start) || !Number.isFinite(end) || end <= start) {
    return [];
  }

  // Collect exact boundary points (overrides + step grid) for crisp shift edges
  const stepMs = Math.max(15, Number(stepMinutes) || 60) * 60_000;
  const boundaries = new Set([start, end]);
  for (let t = start; t < end; t += stepMs) {
    boundaries.add(t);
  }
  for (const ov of overrides || []) {
    if (ov.scheduleId !== schedule.id || ov.cancelled) continue;
    const s = new Date(ov.startAt).getTime();
    const e = new Date(ov.endAt).getTime();
    if (s > start && s < end) boundaries.add(s);
    if (e > start && e < end) boundaries.add(e);
  }
  const sorted = Array.from(boundaries).sort((a, b) => a - b);
  const segments = [];

  for (let i = 0; i < sorted.length - 1; i += 1) {
    const segStart = sorted[i];
    const segEnd = sorted[i + 1];
    if (segEnd <= segStart) continue;
    const resolved = resolveScheduleOnCall(schedule, overrides, segStart, respondersMap);
    const prev = segments[segments.length - 1];
    if (
      prev &&
      prev.responderId === resolved.responderId &&
      prev.sourceType === resolved.sourceType &&
      prev.sourceName === resolved.sourceName
    ) {
      prev.endAt = new Date(segEnd).toISOString();
      prev.durationHours = Number(((segEnd - new Date(prev.startAt).getTime()) / HOUR_MS).toFixed(2));
    } else {
      segments.push({
        startAt: new Date(segStart).toISOString(),
        endAt: new Date(segEnd).toISOString(),
        durationHours: Number(((segEnd - segStart) / HOUR_MS).toFixed(2)),
        responderId: resolved.responderId,
        responderName: resolved.responderName,
        sourceType: resolved.sourceType,
        sourceName: resolved.sourceName
      });
    }
  }
  return segments;
}

function formatIcsUtc(iso) {
  const d = new Date(iso);
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `T${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`
  );
}

function escapeIcsText(text) {
  return String(text ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/;/g, '\\;')
    .replace(/,/g, '\\,')
    .replace(/\r?\n/g, '\\n');
}

export function exportScheduleIcs(schedule, overrides = [], respondersMap = null, fromMs = Date.now(), days = 14) {
  const toMs = fromMs + Math.max(1, Math.min(90, Number(days) || 14)) * DAY_MS;
  const segments = generateScheduleTimeline(schedule, overrides, fromMs, toMs, respondersMap, 60);
  const nowStamp = formatIcsUtc(new Date().toISOString());
  const lines = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//IncidentDock//On-Call Rotation Engine 1.0//EN',
    'CALSCALE:GREGORIAN',
    'METHOD:PUBLISH',
    `X-WR-CALNAME:${escapeIcsText(`IncidentDock: ${schedule.name}`)}`,
    `X-WR-TIMEZONE:${escapeIcsText(schedule.timeZone || 'UTC')}`
  ];

  segments.forEach((seg, idx) => {
    if (!seg.responderId) return;
    const uid = `${schedule.id}-${idx}-${Date.parse(seg.startAt)}@incidentdock.local`;
    lines.push('BEGIN:VEVENT');
    lines.push(`UID:${uid}`);
    lines.push(`DTSTAMP:${nowStamp}`);
    lines.push(`DTSTART:${formatIcsUtc(seg.startAt)}`);
    lines.push(`DTEND:${formatIcsUtc(seg.endAt)}`);
    lines.push(`SUMMARY:${escapeIcsText(`[On-Call] ${seg.responderName} — ${schedule.name}`)}`);
    lines.push(`DESCRIPTION:${escapeIcsText(`Source: ${seg.sourceType} (${seg.sourceName}) | Duration: ${seg.durationHours}h`)}`);
    lines.push('END:VEVENT');
  });

  lines.push('END:VCALENDAR');
  return `${lines.join('\r\n')}\r\n`;
}
