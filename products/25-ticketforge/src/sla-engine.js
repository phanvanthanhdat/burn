'use strict';

/**
 * TicketForge Business-Hours & SLA Engine
 * - Native Intl IANA timezone-aware DST-safe business minute arithmetic
 * - Supports 24/7 calendar OR Mon-Fri custom working hours + holiday exclusions
 * - Tracks separate First Response Time (FRT) and Resolution SLA clocks
 * - Automatic SLA pause during `pending` / `on_hold` statuses
 */

const WEEKDAY_MAP = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6
};

const FORMATTER_CACHE = new Map();

function getFormatter(timeZone) {
  const tz = timeZone || 'UTC';
  if (!FORMATTER_CACHE.has(tz)) {
    FORMATTER_CACHE.set(
      tz,
      new Intl.DateTimeFormat('en-US', {
        timeZone: tz,
        weekday: 'short',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hourCycle: 'h23'
      })
    );
  }
  return FORMATTER_CACHE.get(tz);
}

function getLocalParts(ms, timeZone) {
  const fmt = getFormatter(timeZone);
  const parts = fmt.formatToParts(new Date(ms));
  const map = {};
  for (const p of parts) {
    if (p.type !== 'literal') map[p.type] = p.value;
  }
  const hour = Number(map.hour) === 24 ? 0 : Number(map.hour);
  const minute = Number(map.minute);
  const dateStr = `${map.year}-${map.month}-${map.day}`;
  return {
    weekday: WEEKDAY_MAP[map.weekday] ?? 0,
    dateStr,
    minuteOfDay: hour * 60 + minute
  };
}

function parseTimeToMinutes(hhmm) {
  const m = String(hhmm || '09:00').match(/^(\d{1,2}):(\d{2})$/);
  if (!m) return 540;
  return Math.min(1440, Math.max(0, Number(m[1]) * 60 + Number(m[2])));
}

function normalizeSchedule(schedule) {
  if (!schedule || schedule.mode === '24x7') {
    return { mode: '24x7', timeZone: schedule?.timeZone || 'UTC', holidays: new Set() };
  }
  const holidays = new Set(Array.isArray(schedule.holidays) ? schedule.holidays : []);
  const days = {};
  const rawDays = schedule.days || {
    1: [{ start: '09:00', end: '17:00' }],
    2: [{ start: '09:00', end: '17:00' }],
    3: [{ start: '09:00', end: '17:00' }],
    4: [{ start: '09:00', end: '17:00' }],
    5: [{ start: '09:00', end: '17:00' }]
  };
  for (let d = 0; d <= 6; d += 1) {
    const wins = Array.isArray(rawDays[d]) ? rawDays[d] : Array.isArray(rawDays[String(d)]) ? rawDays[String(d)] : [];
    days[d] = wins
      .map((w) => ({
        start: parseTimeToMinutes(w.start),
        end: parseTimeToMinutes(w.end)
      }))
      .filter((w) => w.end > w.start)
      .sort((a, b) => a.start - b.start);
  }
  return {
    mode: 'business_hours',
    timeZone: schedule.timeZone || 'UTC',
    holidays,
    days
  };
}

function isMinuteOpen(ms, normSchedule) {
  if (normSchedule.mode === '24x7') return true;
  const local = getLocalParts(ms, normSchedule.timeZone);
  if (normSchedule.holidays.has(local.dateStr)) return false;
  const windows = normSchedule.days[local.weekday] || [];
  for (const w of windows) {
    if (local.minuteOfDay >= w.start && local.minuteOfDay < w.end) {
      return true;
    }
  }
  return false;
}

/**
 * Computes exact business minutes between startMs and endMs.
 * Uses coarse day/hour stepping when closed and 1-minute precision near boundaries
 * so DST spring-forward/fall-back transitions are handled with exact fidelity.
 */
function elapsedBusinessMinutes(startIso, endIso, schedule) {
  const startMs = typeof startIso === 'number' ? startIso : Date.parse(startIso);
  const endMs = typeof endIso === 'number' ? endIso : Date.parse(endIso);
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) return 0;

  const norm = normalizeSchedule(schedule);
  if (norm.mode === '24x7') {
    return Math.round(((endMs - startMs) / 60000) * 100) / 100;
  }

  let cursor = Math.floor(startMs / 60000) * 60000;
  const endMinute = Math.floor(endMs / 60000) * 60000;
  let openMinutes = 0;
  const maxIterations = 60 * 24 * 365; // safety cap 1 year
  let iter = 0;

  while (cursor < endMinute && iter < maxIterations) {
    iter += 1;
    const local = getLocalParts(cursor, norm.timeZone);
    if (norm.holidays.has(local.dateStr) || (norm.days[local.weekday] || []).length === 0) {
      // Skip ahead in 60-minute chunks safely until local date changes (DST safe)
      const step = Math.min(60 * 60000, endMinute - cursor);
      const nextLocal = getLocalParts(cursor + step, norm.timeZone);
      if (nextLocal.dateStr === local.dateStr && step === 60 * 60000) {
        cursor += step;
        continue;
      }
      cursor += 60000;
      continue;
    }

    const windows = norm.days[local.weekday];
    let matchedWindow = null;
    for (const w of windows) {
      if (local.minuteOfDay >= w.start && local.minuteOfDay < w.end) {
        matchedWindow = w;
        break;
      }
    }

    if (matchedWindow) {
      // Jump up to 15 minutes at a time inside open window (DST changes happen at top of hour, keep safe)
      const remainInWin = matchedWindow.end - local.minuteOfDay;
      const remainToEnd = Math.floor((endMinute - cursor) / 60000);
      const jumpMin = Math.max(1, Math.min(15, remainInWin, remainToEnd));
      // Verify jump doesn't cross DST wall-clock jump unexpectedly
      if (jumpMin > 1) {
        const afterLocal = getLocalParts(cursor + (jumpMin - 1) * 60000, norm.timeZone);
        if (
          afterLocal.dateStr === local.dateStr &&
          afterLocal.minuteOfDay >= matchedWindow.start &&
          afterLocal.minuteOfDay < matchedWindow.end
        ) {
          openMinutes += jumpMin;
          cursor += jumpMin * 60000;
          continue;
        }
      }
      openMinutes += 1;
      cursor += 60000;
    } else {
      cursor += 60000;
    }
  }

  return openMinutes;
}

/**
 * Adds `targetMinutes` of business time to `startIso` and returns ISO timestamp.
 */
function addBusinessMinutes(startIso, targetMinutes, schedule) {
  const startMs = typeof startIso === 'number' ? startIso : Date.parse(startIso);
  const mins = Math.max(0, Math.round(Number(targetMinutes) || 0));
  if (!Number.isFinite(startMs)) return new Date().toISOString();
  if (mins === 0) return new Date(startMs).toISOString();

  const norm = normalizeSchedule(schedule);
  if (norm.mode === '24x7') {
    return new Date(startMs + mins * 60000).toISOString();
  }

  let cursor = Math.floor(startMs / 60000) * 60000;
  let remaining = mins;
  const maxIterations = 60 * 24 * 365;
  let iter = 0;

  while (remaining > 0 && iter < maxIterations) {
    iter += 1;
    const local = getLocalParts(cursor, norm.timeZone);
    if (norm.holidays.has(local.dateStr) || (norm.days[local.weekday] || []).length === 0) {
      const nextLocal = getLocalParts(cursor + 60 * 60000, norm.timeZone);
      if (nextLocal.dateStr === local.dateStr) {
        cursor += 60 * 60000;
        continue;
      }
      cursor += 60000;
      continue;
    }

    const windows = norm.days[local.weekday];
    let matchedWindow = null;
    for (const w of windows) {
      if (local.minuteOfDay >= w.start && local.minuteOfDay < w.end) {
        matchedWindow = w;
        break;
      }
    }

    if (matchedWindow) {
      const remainInWin = matchedWindow.end - local.minuteOfDay;
      const jumpMin = Math.max(1, Math.min(15, remainInWin, remaining));
      if (jumpMin > 1) {
        const afterLocal = getLocalParts(cursor + (jumpMin - 1) * 60000, norm.timeZone);
        if (
          afterLocal.dateStr === local.dateStr &&
          afterLocal.minuteOfDay >= matchedWindow.start &&
          afterLocal.minuteOfDay < matchedWindow.end
        ) {
          remaining -= jumpMin;
          cursor += jumpMin * 60000;
          continue;
        }
      }
      remaining -= 1;
      cursor += 60000;
    } else {
      cursor += 60000;
    }
  }

  return new Date(cursor).toISOString();
}

function resolveSlaPolicy(state, workspaceId, ticket) {
  const policies = state.slaPolicies.filter((p) => p.workspaceId === workspaceId && p.active !== false);
  if (ticket.slaPolicyId) {
    const exact = policies.find((p) => p.id === ticket.slaPolicyId);
    if (exact) return exact;
  }
  const tier = (ticket.customerTier || 'standard').toLowerCase();
  const byTier = policies.find((p) => Array.isArray(p.tiers) && p.tiers.map((t) => t.toLowerCase()).includes(tier));
  if (byTier) return byTier;
  return policies.find((p) => p.isDefault) || policies[0] || null;
}

function getTargetsForPriority(policy, priority) {
  const p = String(priority || 'normal').toLowerCase();
  const defaults = {
    urgent: { frtMinutes: 30, resolutionMinutes: 240 },
    high: { frtMinutes: 60, resolutionMinutes: 480 },
    normal: { frtMinutes: 240, resolutionMinutes: 1440 },
    low: { frtMinutes: 480, resolutionMinutes: 2880 }
  };
  const target = policy?.targets?.[p] || defaults[p] || defaults.normal;
  return {
    frtMinutes: Math.max(1, Number(target.frtMinutes) || 60),
    resolutionMinutes: Math.max(1, Number(target.resolutionMinutes) || 480)
  };
}

function initializeTicketSla(state, ticket) {
  const policy = resolveSlaPolicy(state, ticket.workspaceId, ticket);
  const targets = getTargetsForPriority(policy, ticket.priority);
  const schedule = policy?.businessHours || { mode: '24x7', timeZone: 'UTC' };
  const createdAt = ticket.createdAt || new Date().toISOString();

  ticket.slaPolicyId = policy ? policy.id : null;
  ticket.sla = {
    policyId: policy ? policy.id : null,
    policyName: policy ? policy.name : 'Default 24/7',
    calendarMode: schedule.mode || '24x7',
    timeZone: schedule.timeZone || 'UTC',
    warningPercent: policy?.warningPercent || 80,
    frtTargetMinutes: targets.frtMinutes,
    resolutionTargetMinutes: targets.resolutionMinutes,
    frtDueAt: addBusinessMinutes(createdAt, targets.frtMinutes, schedule),
    resolutionDueAt: addBusinessMinutes(createdAt, targets.resolutionMinutes, schedule),
    firstResponseAt: null,
    firstResponseBusinessMinutes: null,
    frtMet: null,
    frtStatus: 'active',
    resolvedAt: null,
    resolutionBusinessMinutes: null,
    resolutionMet: null,
    resolutionStatus: 'active',
    pausedAt: null,
    pausedBusinessMinutes: 0,
    frtWarnedAt: null,
    frtBreachedAt: null,
    resolutionWarnedAt: null,
    resolutionBreachedAt: null
  };
  return ticket.sla;
}

function getPolicySchedule(state, ticket) {
  const policy = state.slaPolicies.find((p) => p.id === (ticket.sla?.policyId || ticket.slaPolicyId));
  return policy?.businessHours || { mode: ticket.sla?.calendarMode || '24x7', timeZone: ticket.sla?.timeZone || 'UTC' };
}

function handleSlaStatusTransition(state, ticket, prevStatus, nextStatus, nowIso) {
  if (!ticket.sla) initializeTicketSla(state, ticket);
  const schedule = getPolicySchedule(state, ticket);
  const isPausedStatus = (s) => s === 'pending' || s === 'on_hold';
  const wasPaused = isPausedStatus(prevStatus);
  const willPause = isPausedStatus(nextStatus);

  if (!wasPaused && willPause) {
    ticket.sla.pausedAt = nowIso;
  } else if (wasPaused && !willPause && ticket.sla.pausedAt) {
    const pauseDelta = elapsedBusinessMinutes(ticket.sla.pausedAt, nowIso, schedule);
    ticket.sla.pausedBusinessMinutes = Math.round((ticket.sla.pausedBusinessMinutes + pauseDelta) * 100) / 100;
    ticket.sla.pausedAt = null;
    // Push resolution due deadline forward by paused business minutes
    const effectiveTarget = ticket.sla.resolutionTargetMinutes + ticket.sla.pausedBusinessMinutes;
    ticket.sla.resolutionDueAt = addBusinessMinutes(ticket.createdAt, effectiveTarget, schedule);
  }

  if ((nextStatus === 'solved' || nextStatus === 'closed') && !ticket.sla.resolvedAt) {
    // If solving directly from paused state, settle pause window first
    if (ticket.sla.pausedAt) {
      const pauseDelta = elapsedBusinessMinutes(ticket.sla.pausedAt, nowIso, schedule);
      ticket.sla.pausedBusinessMinutes = Math.round((ticket.sla.pausedBusinessMinutes + pauseDelta) * 100) / 100;
      ticket.sla.pausedAt = null;
    }
    const rawElapsed = elapsedBusinessMinutes(ticket.createdAt, nowIso, schedule);
    const netElapsed = Math.max(0, Math.round((rawElapsed - ticket.sla.pausedBusinessMinutes) * 100) / 100);
    ticket.sla.resolvedAt = nowIso;
    ticket.sla.resolutionBusinessMinutes = netElapsed;
    ticket.sla.resolutionMet = netElapsed <= ticket.sla.resolutionTargetMinutes;
    ticket.sla.resolutionStatus = ticket.sla.resolutionMet ? 'met' : 'breached';
  } else if (prevStatus === 'solved' && nextStatus === 'open') {
    ticket.sla.resolvedAt = null;
    ticket.sla.resolutionMet = null;
    ticket.sla.resolutionStatus = 'active';
  }
}

function recordFirstResponseSla(state, ticket, nowIso) {
  if (!ticket.sla) initializeTicketSla(state, ticket);
  if (ticket.sla.firstResponseAt) return;
  const schedule = getPolicySchedule(state, ticket);
  const elapsed = elapsedBusinessMinutes(ticket.createdAt, nowIso, schedule);
  ticket.sla.firstResponseAt = nowIso;
  ticket.sla.firstResponseBusinessMinutes = elapsed;
  ticket.sla.frtMet = elapsed <= ticket.sla.frtTargetMinutes;
  ticket.sla.frtStatus = ticket.sla.frtMet ? 'met' : 'breached';
}

function evaluateTicketSla(state, ticket, nowIso = new Date().toISOString()) {
  if (!ticket.sla) initializeTicketSla(state, ticket);
  const schedule = getPolicySchedule(state, ticket);
  const warnRatio = (ticket.sla.warningPercent || 80) / 100;
  const events = [];

  // 1. Evaluate FRT if no public agent reply yet & ticket not closed/solved
  let frtElapsed = ticket.sla.firstResponseBusinessMinutes;
  if (!ticket.sla.firstResponseAt && ticket.status !== 'solved' && ticket.status !== 'closed') {
    frtElapsed = elapsedBusinessMinutes(ticket.createdAt, nowIso, schedule);
    if (frtElapsed > ticket.sla.frtTargetMinutes) {
      ticket.sla.frtStatus = 'breached';
      ticket.sla.frtMet = false;
      if (!ticket.sla.frtBreachedAt) {
        ticket.sla.frtBreachedAt = nowIso;
        events.push({ type: 'sla.breached', metric: 'frt', ticketId: ticket.id, ticketNumber: ticket.number, elapsed: frtElapsed, target: ticket.sla.frtTargetMinutes });
      }
    } else if (frtElapsed >= ticket.sla.frtTargetMinutes * warnRatio) {
      ticket.sla.frtStatus = 'at_risk';
      if (!ticket.sla.frtWarnedAt) {
        ticket.sla.frtWarnedAt = nowIso;
        events.push({ type: 'sla.warning', metric: 'frt', ticketId: ticket.id, ticketNumber: ticket.number, elapsed: frtElapsed, target: ticket.sla.frtTargetMinutes });
      }
    } else {
      ticket.sla.frtStatus = 'active';
    }
  }

  // 2. Evaluate Resolution SLA if not solved/closed
  let resNetElapsed = ticket.sla.resolutionBusinessMinutes;
  if (ticket.status !== 'solved' && ticket.status !== 'closed') {
    const rawElapsed = elapsedBusinessMinutes(ticket.createdAt, nowIso, schedule);
    const livePause = ticket.sla.pausedAt ? elapsedBusinessMinutes(ticket.sla.pausedAt, nowIso, schedule) : 0;
    resNetElapsed = Math.max(0, Math.round((rawElapsed - ticket.sla.pausedBusinessMinutes - livePause) * 100) / 100);
    if (ticket.sla.pausedAt) {
      ticket.sla.resolutionStatus = 'paused';
    } else if (resNetElapsed > ticket.sla.resolutionTargetMinutes) {
      ticket.sla.resolutionStatus = 'breached';
      ticket.sla.resolutionMet = false;
      if (!ticket.sla.resolutionBreachedAt) {
        ticket.sla.resolutionBreachedAt = nowIso;
        events.push({ type: 'sla.breached', metric: 'resolution', ticketId: ticket.id, ticketNumber: ticket.number, elapsed: resNetElapsed, target: ticket.sla.resolutionTargetMinutes });
      }
    } else if (resNetElapsed >= ticket.sla.resolutionTargetMinutes * warnRatio) {
      ticket.sla.resolutionStatus = 'at_risk';
      if (!ticket.sla.resolutionWarnedAt) {
        ticket.sla.resolutionWarnedAt = nowIso;
        events.push({ type: 'sla.warning', metric: 'resolution', ticketId: ticket.id, ticketNumber: ticket.number, elapsed: resNetElapsed, target: ticket.sla.resolutionTargetMinutes });
      }
    } else {
      ticket.sla.resolutionStatus = 'active';
    }
  }

  return {
    ticketId: ticket.id,
    frtElapsed,
    frtStatus: ticket.sla.frtStatus,
    resolutionElapsed: resNetElapsed,
    resolutionStatus: ticket.sla.resolutionStatus,
    events
  };
}

module.exports = {
  normalizeSchedule,
  isMinuteOpen,
  elapsedBusinessMinutes,
  addBusinessMinutes,
  resolveSlaPolicy,
  getTargetsForPriority,
  initializeTicketSla,
  handleSlaStatusTransition,
  recordFirstResponseSla,
  evaluateTicketSla
};
