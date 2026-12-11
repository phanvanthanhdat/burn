import { validateIanaTimeZone } from './security.js';

const FMT_CACHE = new Map();

function getFormatter(timeZone) {
  let fmt = FMT_CACHE.get(timeZone);
  if (!fmt) {
    fmt = new Intl.DateTimeFormat('en-US', {
      timeZone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      weekday: 'short',
      hourCycle: 'h23'
    });
    FMT_CACHE.set(timeZone, fmt);
  }
  return fmt;
}

const WEEKDAY_MAP = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };

export function getZonedParts(utcMs, timeZone) {
  const parts = getFormatter(timeZone).formatToParts(new Date(utcMs));
  const out = {};
  for (const p of parts) {
    if (p.type !== 'literal') out[p.type] = p.value;
  }
  const year = Number(out.year);
  const month = Number(out.month);
  const day = Number(out.day);
  let hour = Number(out.hour);
  if (hour === 24) hour = 0;
  const minute = Number(out.minute);
  const second = Number(out.second);
  const weekday = WEEKDAY_MAP[out.weekday] ?? new Date(utcMs).getUTCDay();
  const dateStr = `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  return { year, month, day, hour, minute, second, weekday, dateStr };
}

export function zonedDateTimeToUtcMs(year, month, day, hour, minute, timeZone) {
  let targetUtcWall = Date.UTC(year, month - 1, day, hour, minute, 0, 0);
  let guess = targetUtcWall;
  for (let i = 0; i < 3; i++) {
    const p = getZonedParts(guess, timeZone);
    const actualWall = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second, 0);
    const diff = actualWall - targetUtcWall;
    if (diff === 0) return guess;
    guess -= diff;
  }
  return guess;
}

export function parseDateYmd(dateStr) {
  const m = String(dateStr || '').trim().match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  const check = new Date(Date.UTC(year, month - 1, day));
  if (check.getUTCFullYear() !== year || check.getUTCMonth() + 1 !== month || check.getUTCDate() !== day) {
    return null;
  }
  return { year, month, day };
}

export function addDaysYmd(dateStr, deltaDays) {
  const parsed = parseDateYmd(dateStr);
  if (!parsed) return null;
  const dt = new Date(Date.UTC(parsed.year, parsed.month - 1, parsed.day + deltaDays));
  return `${dt.getUTCFullYear()}-${String(dt.getUTCMonth() + 1).padStart(2, '0')}-${String(dt.getUTCDate()).padStart(2, '0')}`;
}

export function parseTimeHm(hm) {
  const m = String(hm || '').trim().match(/^(\d{2}):(\d{2})$/);
  if (!m) return null;
  const hour = Number(m[1]);
  const minute = Number(m[2]);
  if (hour === 24 && minute === 0) return { hour: 24, minute: 0, totalMinutes: 1440 };
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59) return null;
  return { hour, minute, totalMinutes: hour * 60 + minute };
}

export function validateScheduleInput(schedule) {
  const tzCheck = validateIanaTimeZone(schedule.timeZone || 'UTC');
  if (!tzCheck.valid) return { valid: false, error: tzCheck.error };

  const weekly = schedule.weekly || {};
  const normalizedWeekly = {};
  for (let d = 0; d <= 6; d++) {
    const key = String(d);
    const rawRanges = Array.isArray(weekly[key]) ? weekly[key] : Array.isArray(weekly[d]) ? weekly[d] : [];
    const cleaned = [];
    for (const r of rawRanges) {
      const start = parseTimeHm(r?.start);
      const end = parseTimeHm(r?.end);
      if (!start || !end || end.totalMinutes <= start.totalMinutes) {
        return { valid: false, error: `Invalid weekly time window on weekday ${d}: ${JSON.stringify(r)}` };
      }
      cleaned.push({ start: r.start.trim(), end: r.end.trim() });
    }
    normalizedWeekly[key] = cleaned;
  }

  const overrides = schedule.dateOverrides || {};
  const normalizedOverrides = {};
  for (const [dateStr, ranges] of Object.entries(overrides)) {
    if (!parseDateYmd(dateStr)) {
      return { valid: false, error: `Invalid date override key "${dateStr}" (expected YYYY-MM-DD)` };
    }
    if (!Array.isArray(ranges)) {
      return { valid: false, error: `Date override for "${dateStr}" must be an array of {start,end} ranges` };
    }
    const cleaned = [];
    for (const r of ranges) {
      const start = parseTimeHm(r?.start);
      const end = parseTimeHm(r?.end);
      if (!start || !end || end.totalMinutes <= start.totalMinutes) {
        return { valid: false, error: `Invalid override range on ${dateStr}` };
      }
      cleaned.push({ start: r.start.trim(), end: r.end.trim() });
    }
    normalizedOverrides[dateStr] = cleaned;
  }

  return {
    valid: true,
    timeZone: tzCheck.timeZone,
    weekly: normalizedWeekly,
    dateOverrides: normalizedOverrides
  };
}

export function mergeIntervals(intervals) {
  if (!intervals || intervals.length === 0) return [];
  const valid = intervals
    .filter((iv) => Number.isFinite(iv.startMs) && Number.isFinite(iv.endMs) && iv.endMs > iv.startMs)
    .sort((a, b) => a.startMs - b.startMs);
  if (valid.length === 0) return [];
  const merged = [{ startMs: valid[0].startMs, endMs: valid[0].endMs }];
  for (let i = 1; i < valid.length; i++) {
    const prev = merged[merged.length - 1];
    const curr = valid[i];
    if (curr.startMs <= prev.endMs) {
      if (curr.endMs > prev.endMs) prev.endMs = curr.endMs;
    } else {
      merged.push({ startMs: curr.startMs, endMs: curr.endMs });
    }
  }
  return merged;
}

export function subtractIntervals(available, busy) {
  const avail = mergeIntervals(available);
  const blockers = mergeIntervals(busy);
  if (avail.length === 0 || blockers.length === 0) return avail;
  const result = [];
  for (const seg of avail) {
    let cursor = seg.startMs;
    for (const b of blockers) {
      if (b.endMs <= cursor) continue;
      if (b.startMs >= seg.endMs) break;
      if (b.startMs > cursor) {
        result.push({ startMs: cursor, endMs: Math.min(b.startMs, seg.endMs) });
      }
      cursor = Math.max(cursor, b.endMs);
      if (cursor >= seg.endMs) break;
    }
    if (cursor < seg.endMs) {
      result.push({ startMs: cursor, endMs: seg.endMs });
    }
  }
  return result;
}

export function intersectIntervals(listA, listB) {
  const a = mergeIntervals(listA);
  const b = mergeIntervals(listB);
  const out = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const startMs = Math.max(a[i].startMs, b[j].startMs);
    const endMs = Math.min(a[i].endMs, b[j].endMs);
    if (endMs > startMs) out.push({ startMs, endMs });
    if (a[i].endMs < b[j].endMs) i++;
    else j++;
  }
  return out;
}

export function parseIcsBusyEvents(icsText) {
  const unfolded = String(icsText || '').replace(/\r\n[ \t]/g, '').replace(/\n[ \t]/g, '');
  const lines = unfolded.split(/\r?\n/);
  const blocks = [];
  let inEvent = false;
  let current = {};

  function parseIcsDate(rawVal) {
    if (!rawVal) return null;
    const val = rawVal.trim();
    const utcMatch = val.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/);
    if (utcMatch) {
      return Date.UTC(
        Number(utcMatch[1]),
        Number(utcMatch[2]) - 1,
        Number(utcMatch[3]),
        Number(utcMatch[4]),
        Number(utcMatch[5]),
        Number(utcMatch[6])
      );
    }
    const localMatch = val.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/);
    if (localMatch) {
      return Date.UTC(
        Number(localMatch[1]),
        Number(localMatch[2]) - 1,
        Number(localMatch[3]),
        Number(localMatch[4]),
        Number(localMatch[5]),
        Number(localMatch[6])
      );
    }
    const dateOnly = val.match(/^(\d{4})(\d{2})(\d{2})$/);
    if (dateOnly) {
      return Date.UTC(Number(dateOnly[1]), Number(dateOnly[2]) - 1, Number(dateOnly[3]), 0, 0, 0);
    }
    return null;
  }

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === 'BEGIN:VEVENT') {
      inEvent = true;
      current = {};
      continue;
    }
    if (trimmed === 'END:VEVENT') {
      inEvent = false;
      if (current.status !== 'CANCELLED' && current.transp !== 'TRANSPARENT' && current.startMs && current.endMs > current.startMs) {
        blocks.push({
          uid: current.uid || null,
          summary: current.summary || 'External Busy Block',
          startAt: new Date(current.startMs).toISOString(),
          endAt: new Date(current.endMs).toISOString(),
          startMs: current.startMs,
          endMs: current.endMs
        });
      }
      current = {};
      continue;
    }
    if (!inEvent) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;
    const propPart = trimmed.slice(0, colonIdx);
    const valPart = trimmed.slice(colonIdx + 1);
    const propName = propPart.split(';')[0].toUpperCase();
    const tzParamMatch = propPart.match(/TZID=([^;]+)/i);
    const tzId = tzParamMatch ? tzParamMatch[1].replace(/^"|"$/g, '') : null;

    if (propName === 'DTSTART' || propName === 'DTEND') {
      let ms = null;
      if (tzId && !valPart.endsWith('Z')) {
        const m = valPart.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/);
        const tzCheck = validateIanaTimeZone(tzId);
        if (m && tzCheck.valid) {
          ms = zonedDateTimeToUtcMs(
            Number(m[1]),
            Number(m[2]),
            Number(m[3]),
            Number(m[4]),
            Number(m[5]),
            tzCheck.timeZone
          );
        }
      }
      if (ms === null) ms = parseIcsDate(valPart);
      if (propName === 'DTSTART') current.startMs = ms;
      else current.endMs = ms;
    } else if (propName === 'SUMMARY') {
      current.summary = valPart.replace(/\\,/g, ',').replace(/\\;/g, ';').replace(/\\n/gi, ' ');
    } else if (propName === 'UID') {
      current.uid = valPart;
    } else if (propName === 'STATUS') {
      current.status = valPart.toUpperCase();
    } else if (propName === 'TRANSP') {
      current.transp = valPart.toUpperCase();
    }
  }
  return blocks;
}

export function buildHostRawWindows(schedule, rangeStartMs, rangeEndMs) {
  if (!schedule) return [];
  const tz = schedule.timeZone || 'UTC';
  const startParts = getZonedParts(rangeStartMs - 86400000, tz);
  const endParts = getZonedParts(rangeEndMs + 86400000, tz);
  const windows = [];

  let cursorDate = startParts.dateStr;
  let guard = 0;
  while (cursorDate <= endParts.dateStr && guard < 120) {
    guard++;
    const parsed = parseDateYmd(cursorDate);
    if (!parsed) break;
    const noonMs = zonedDateTimeToUtcMs(parsed.year, parsed.month, parsed.day, 12, 0, tz);
    const weekday = getZonedParts(noonMs, tz).weekday;
    const hasOverride = Object.prototype.hasOwnProperty.call(schedule.dateOverrides || {}, cursorDate);
    const dayRanges = hasOverride
      ? schedule.dateOverrides[cursorDate]
      : (schedule.weekly?.[String(weekday)] || []);

    for (const r of dayRanges) {
      const s = parseTimeHm(r.start);
      const e = parseTimeHm(r.end);
      if (!s || !e || e.totalMinutes <= s.totalMinutes) continue;
      const startMs = zonedDateTimeToUtcMs(parsed.year, parsed.month, parsed.day, s.hour, s.minute, tz);
      const endMs = e.hour === 24
        ? zonedDateTimeToUtcMs(parsed.year, parsed.month, parsed.day + 1, 0, 0, tz)
        : zonedDateTimeToUtcMs(parsed.year, parsed.month, parsed.day, e.hour, e.minute, tz);
      if (endMs > rangeStartMs && startMs < rangeEndMs && endMs > startMs) {
        windows.push({
          startMs: Math.max(startMs, rangeStartMs),
          endMs: Math.min(endMs, rangeEndMs)
        });
      }
    }
    cursorDate = addDaysYmd(cursorDate, 1);
  }
  return mergeIntervals(windows);
}

function getIsoWeekKey(dateStr) {
  const parsed = parseDateYmd(dateStr);
  if (!parsed) return dateStr;
  const d = new Date(Date.UTC(parsed.year, parsed.month - 1, parsed.day));
  const dayNum = d.getUTCDay() || 7;
  d.setUTCDate(d.getUTCDate() + 4 - dayNum);
  const yearStart = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
  const weekNo = Math.ceil((((d - yearStart) / 86400000) + 1) / 7);
  return `${d.getUTCFullYear()}-W${String(weekNo).padStart(2, '0')}`;
}

export function getHostBusyIntervals(state, hostId, eventType, options = {}) {
  const { excludeBookingId = null, excludeHoldToken = null, nowMs = Date.now() } = options;
  const busy = [];
  const newBufBefore = (eventType?.bufferBeforeMinutes || 0) * 60000;
  const newBufAfter = (eventType?.bufferAfterMinutes || 0) * 60000;

  for (const b of state.bookings) {
    if (b.id === excludeBookingId) continue;
    if (b.status !== 'confirmed' && b.status !== 'pending') continue;
    const assigned = Array.isArray(b.hostIds) ? b.hostIds : [b.hostId];
    if (!assigned.includes(hostId)) continue;
    const bStart = Date.parse(b.startAt);
    const bEnd = Date.parse(b.endAt);
    const existingEt = state.eventTypes.find((et) => et.id === b.eventTypeId);
    const existBufBefore = (existingEt?.bufferBeforeMinutes || 0) * 60000;
    const existBufAfter = (existingEt?.bufferAfterMinutes || 0) * 60000;
    busy.push({
      startMs: bStart - Math.max(existBufBefore, newBufAfter),
      endMs: bEnd + Math.max(existBufAfter, newBufBefore)
    });
  }

  for (const ext of state.busyBlocks || []) {
    if (ext.hostId !== hostId) continue;
    const s = Date.parse(ext.startAt);
    const e = Date.parse(ext.endAt);
    if (Number.isFinite(s) && Number.isFinite(e) && e > s) {
      busy.push({ startMs: s - newBufAfter, endMs: e + newBufBefore });
    }
  }

  for (const h of state.slotHolds || []) {
    if (excludeHoldToken && h.token === excludeHoldToken) continue;
    if (Date.parse(h.expiresAt) <= nowMs) continue;
    const heldHosts = Array.isArray(h.hostIds) ? h.hostIds : [h.hostId];
    if (!heldHosts.includes(hostId)) continue;
    const s = Date.parse(h.startAt);
    const e = Date.parse(h.endAt);
    if (Number.isFinite(s) && Number.isFinite(e) && e > s) {
      busy.push({ startMs: s - newBufAfter, endMs: e + newBufBefore });
    }
  }

  return mergeIntervals(busy);
}

function checkHostCaps(state, host, schedule, eventType, slotStartMs, excludeBookingId = null) {
  const maxDay = Number(eventType.maxBookingsPerDay || 0);
  const maxWeek = Number(eventType.maxBookingsPerWeek || 0);
  if (maxDay <= 0 && maxWeek <= 0) return true;

  const tz = schedule?.timeZone || host.timeZone || 'UTC';
  const slotDate = getZonedParts(slotStartMs, tz).dateStr;
  const slotWeek = getIsoWeekKey(slotDate);
  let dayCount = 0;
  let weekCount = 0;

  for (const b of state.bookings) {
    if (b.id === excludeBookingId) continue;
    if (b.status !== 'confirmed' && b.status !== 'pending') continue;
    if (b.eventTypeId !== eventType.id) continue;
    const assigned = Array.isArray(b.hostIds) ? b.hostIds : [b.hostId];
    if (!assigned.includes(host.id)) continue;
    const bDate = getZonedParts(Date.parse(b.startAt), tz).dateStr;
    if (bDate === slotDate) dayCount++;
    if (getIsoWeekKey(bDate) === slotWeek) weekCount++;
  }

  if (maxDay > 0 && dayCount >= maxDay) return false;
  if (maxWeek > 0 && weekCount >= maxWeek) return false;
  return true;
}

export function selectRoundRobinHost(state, eventType, candidateHosts) {
  if (!candidateHosts || candidateHosts.length === 0) return null;
  if (candidateHosts.length === 1) return candidateHosts[0];

  const strategy = eventType.roundRobinStrategy || 'weighted_fair';

  if (strategy === 'priority_order') {
    const sorted = [...candidateHosts].sort((a, b) => {
      const pa = Number(a.priority ?? 100);
      const pb = Number(b.priority ?? 100);
      if (pa !== pb) return pa - pb;
      return a.id.localeCompare(b.id);
    });
    return sorted[0];
  }

  if (strategy === 'strict_rotation') {
    const order = (eventType.hostIds || []).filter((id) => candidateHosts.some((h) => h.id === id));
    const lastId = eventType.lastAssignedHostId || null;
    if (lastId && order.includes(lastId)) {
      const idx = order.indexOf(lastId);
      for (let step = 1; step <= order.length; step++) {
        const nextId = order[(idx + step) % order.length];
        const found = candidateHosts.find((h) => h.id === nextId);
        if (found) return found;
      }
    }
    return candidateHosts.find((h) => h.id === order[0]) || candidateHosts[0];
  }

  // Default: weighted_fair (lowest active_count / weight, tie-break oldest lastAssignedAt, then id)
  const counts = new Map();
  const lastAssigned = new Map();
  for (const h of candidateHosts) {
    counts.set(h.id, 0);
    lastAssigned.set(h.id, 0);
  }
  for (const b of state.bookings) {
    if (b.eventTypeId !== eventType.id) continue;
    if (b.status === 'cancelled' || b.status === 'declined') continue;
    if (counts.has(b.hostId)) {
      counts.set(b.hostId, counts.get(b.hostId) + 1);
      const t = Date.parse(b.createdAt) || 0;
      if (t > lastAssigned.get(b.hostId)) lastAssigned.set(b.hostId, t);
    }
  }

  const ranked = [...candidateHosts].sort((a, b) => {
    const wa = Math.max(0.1, Number(a.weight || 1));
    const wb = Math.max(0.1, Number(b.weight || 1));
    const ratioA = (counts.get(a.id) || 0) / wa;
    const ratioB = (counts.get(b.id) || 0) / wb;
    if (Math.abs(ratioA - ratioB) > 1e-9) return ratioA - ratioB;
    const la = lastAssigned.get(a.id) || 0;
    const lb = lastAssigned.get(b.id) || 0;
    if (la !== lb) return la - lb;
    return a.id.localeCompare(b.id);
  });

  return ranked[0];
}

export function computeAvailableSlots(state, eventType, options = {}) {
  const {
    startDate,
    endDate,
    inviteeTimeZone = 'UTC',
    preferredHostId = null,
    restrictHostIds = null,
    excludeBookingId = null,
    excludeHoldToken = null,
    nowMs = Date.now()
  } = options;

  const tzCheck = validateIanaTimeZone(inviteeTimeZone);
  if (!tzCheck.valid) {
    return { error: tzCheck.error, slots: [], slotsByDate: {} };
  }
  const parsedStart = parseDateYmd(startDate);
  const parsedEnd = parseDateYmd(endDate || startDate);
  if (!parsedStart || !parsedEnd) {
    return { error: 'startDate and endDate must be valid YYYY-MM-DD strings', slots: [], slotsByDate: {} };
  }

  const reqStartMs = zonedDateTimeToUtcMs(parsedStart.year, parsedStart.month, parsedStart.day, 0, 0, tzCheck.timeZone);
  const reqEndMs = zonedDateTimeToUtcMs(parsedEnd.year, parsedEnd.month, parsedEnd.day + 1, 0, 0, tzCheck.timeZone);
  if (reqEndMs <= reqStartMs || (reqEndMs - reqStartMs) > 65 * 86400000) {
    return { error: 'Date range must be positive and at most 62 days', slots: [], slotsByDate: {} };
  }

  const minNoticeMs = nowMs + Math.max(0, Number(eventType.minNoticeMinutes || 0)) * 60000;
  const maxFutureMs = eventType.maxFutureDays > 0
    ? nowMs + Number(eventType.maxFutureDays) * 86400000
    : reqEndMs;

  const effectiveStartMs = Math.max(reqStartMs, minNoticeMs);
  const effectiveEndMs = Math.min(reqEndMs, maxFutureMs);
  const emptyResult = {
    timeZone: tzCheck.timeZone,
    eventTypeId: eventType.id,
    assignmentMode: eventType.assignmentMode,
    durationMinutes: eventType.durationMinutes,
    totalSlots: 0,
    slots: [],
    slotsByDate: {}
  };

  if (effectiveEndMs <= effectiveStartMs) {
    return emptyResult;
  }

  const durationMs = Math.max(5, Number(eventType.durationMinutes || 30)) * 60000;
  const intervalMs = Math.max(5, Number(eventType.slotIntervalMinutes || eventType.durationMinutes || 30)) * 60000;

  let assignedHostIds = Array.isArray(eventType.hostIds) ? [...eventType.hostIds] : [];
  if (Array.isArray(restrictHostIds) && restrictHostIds.length > 0 && eventType.assignmentMode !== 'collective') {
    const allowSet = new Set(restrictHostIds);
    assignedHostIds = assignedHostIds.filter((id) => allowSet.has(id));
  }
  if (preferredHostId && eventType.assignmentMode !== 'collective' && assignedHostIds.includes(preferredHostId)) {
    assignedHostIds = [preferredHostId];
  }

  const hosts = assignedHostIds
    .map((id) => state.hosts.find((h) => h.id === id && h.active !== false))
    .filter(Boolean);

  if (hosts.length === 0) {
    return emptyResult;
  }
  if (eventType.assignmentMode === 'collective' && hosts.length < eventType.hostIds.length) {
    // All hosts are required for collective availability
    return emptyResult;
  }

  const hostFreeMap = new Map();
  const hostSchedMap = new Map();
  for (const host of hosts) {
    const sched = state.schedules.find((s) => s.id === host.scheduleId)
      || state.schedules.find((s) => s.workspaceId === eventType.workspaceId && s.isDefault);
    hostSchedMap.set(host.id, sched);
    const raw = buildHostRawWindows(sched, effectiveStartMs - durationMs, effectiveEndMs + durationMs);
    const busy = getHostBusyIntervals(state, host.id, eventType, {
      excludeBookingId,
      excludeHoldToken,
      nowMs
    });
    hostFreeMap.set(host.id, subtractIntervals(raw, busy));
  }

  const slots = [];
  const slotsByDate = {};

  const pushSlot = (slotStartMs, availableHosts) => {
    const slotEndMs = slotStartMs + durationMs;
    if (slotStartMs < effectiveStartMs || slotEndMs > effectiveEndMs) return;
    const startLocal = getZonedParts(slotStartMs, tzCheck.timeZone);
    if (startLocal.dateStr < startDate || startLocal.dateStr > (endDate || startDate)) return;
    const endLocal = getZonedParts(slotEndMs, tzCheck.timeZone);
    const slotObj = {
      startAt: new Date(slotStartMs).toISOString(),
      endAt: new Date(slotEndMs).toISOString(),
      date: startLocal.dateStr,
      localStart: `${String(startLocal.hour).padStart(2, '0')}:${String(startLocal.minute).padStart(2, '0')}`,
      localEnd: `${String(endLocal.hour).padStart(2, '0')}:${String(endLocal.minute).padStart(2, '0')}`,
      availableHostIds: availableHosts.map((h) => h.id)
    };
    slots.push(slotObj);
    if (!slotsByDate[startLocal.dateStr]) slotsByDate[startLocal.dateStr] = [];
    slotsByDate[startLocal.dateStr].push(slotObj);
  };

  if (eventType.assignmentMode === 'collective') {
    let common = hostFreeMap.get(hosts[0].id) || [];
    for (let i = 1; i < hosts.length; i++) {
      common = intersectIntervals(common, hostFreeMap.get(hosts[i].id) || []);
    }
    for (const seg of common) {
      let cursor = Math.ceil(Math.max(seg.startMs, effectiveStartMs) / intervalMs) * intervalMs;
      // Align cleanly to interval grid relative to segment start if needed
      if (seg.startMs % intervalMs !== 0 && seg.startMs >= effectiveStartMs) {
        cursor = seg.startMs;
      }
      while (cursor + durationMs <= seg.endMs && cursor + durationMs <= effectiveEndMs) {
        const allUnderCap = hosts.every((h) =>
          checkHostCaps(state, h, hostSchedMap.get(h.id), eventType, cursor, excludeBookingId)
        );
        if (allUnderCap) {
          pushSlot(cursor, hosts);
        }
        cursor += intervalMs;
      }
    }
  } else {
    // solo or round_robin: union of host intervals, tracking which hosts cover each slot
    const allSegs = [];
    for (const host of hosts) {
      for (const seg of hostFreeMap.get(host.id) || []) {
        allSegs.push(seg);
      }
    }
    const union = mergeIntervals(allSegs);
    for (const seg of union) {
      let cursor = Math.ceil(Math.max(seg.startMs, effectiveStartMs) / intervalMs) * intervalMs;
      if (seg.startMs % intervalMs !== 0 && seg.startMs >= effectiveStartMs) {
        cursor = seg.startMs;
      }
      while (cursor + durationMs <= seg.endMs && cursor + durationMs <= effectiveEndMs) {
        const coveringHosts = hosts.filter((h) => {
          const free = hostFreeMap.get(h.id) || [];
          const fits = free.some((f) => f.startMs <= cursor && f.endMs >= cursor + durationMs);
          if (!fits) return false;
          return checkHostCaps(state, h, hostSchedMap.get(h.id), eventType, cursor, excludeBookingId);
        });
        if (coveringHosts.length > 0) {
          pushSlot(cursor, coveringHosts);
        }
        cursor += intervalMs;
      }
    }
  }

  return {
    timeZone: tzCheck.timeZone,
    eventTypeId: eventType.id,
    assignmentMode: eventType.assignmentMode,
    durationMinutes: eventType.durationMinutes,
    totalSlots: slots.length,
    slots,
    slotsByDate
  };
}

export function verifyExactSlotAvailability(state, eventType, startAtIso, options = {}) {
  const startMs = Date.parse(startAtIso);
  if (!Number.isFinite(startMs)) {
    return { available: false, error: 'Invalid startAt ISO timestamp' };
  }
  const nowMs = options.nowMs ?? Date.now();
  const dateStr = getZonedParts(startMs, 'UTC').dateStr;
  const prevDay = addDaysYmd(dateStr, -1);
  const nextDay = addDaysYmd(dateStr, 1);

  const computed = computeAvailableSlots(state, eventType, {
    startDate: prevDay,
    endDate: nextDay,
    inviteeTimeZone: 'UTC',
    preferredHostId: options.preferredHostId || null,
    restrictHostIds: options.restrictHostIds || null,
    excludeBookingId: options.excludeBookingId || null,
    excludeHoldToken: options.excludeHoldToken || null,
    nowMs
  });

  const match = computed.slots.find((s) => Date.parse(s.startAt) === startMs);
  if (!match) {
    return { available: false, error: 'Requested time slot is no longer available' };
  }
  const availableHosts = match.availableHostIds
    .map((id) => state.hosts.find((h) => h.id === id))
    .filter(Boolean);

  if (eventType.assignmentMode === 'collective') {
    return {
      available: true,
      slot: match,
      primaryHost: availableHosts[0],
      assignedHosts: availableHosts
    };
  }

  const chosen = options.preferredHostId && availableHosts.some((h) => h.id === options.preferredHostId)
    ? availableHosts.find((h) => h.id === options.preferredHostId)
    : selectRoundRobinHost(state, eventType, availableHosts);

  if (!chosen) {
    return { available: false, error: 'No eligible host available for selected slot' };
  }

  return {
    available: true,
    slot: match,
    primaryHost: chosen,
    assignedHosts: [chosen]
  };
}
