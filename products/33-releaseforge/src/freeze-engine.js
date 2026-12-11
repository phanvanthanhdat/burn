'use strict';

const { randomId } = require('./security');

function parseHourMinute(hhmm, fallback = 0) {
  if (typeof hhmm !== 'string') return fallback;
  const m = hhmm.trim().match(/^(\d{1,2}):(\d{2})$/);
  if (!m) return fallback;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (h < 0 || h > 23 || min < 0 || min > 59) return fallback;
  return h * 60 + min;
}

function matchesEnvironment(windowEnv, targetEnv) {
  const list = Array.isArray(windowEnv) ? windowEnv : [windowEnv || 'production'];
  if (list.includes('*') || list.includes('all')) return true;
  return list.includes(String(targetEnv || 'production'));
}

function matchesService(windowServices, targetServiceId) {
  if (!Array.isArray(windowServices) || windowServices.length === 0) return true;
  if (windowServices.includes('*') || windowServices.includes('all')) return true;
  return windowServices.includes(String(targetServiceId || ''));
}

function isWindowActiveAt(freeze, atDate) {
  if (!freeze || freeze.enabled === false) return false;
  const nowMs = atDate.getTime();
  if (freeze.type === 'recurring_weekly') {
    const day = atDate.getUTCDay(); // 0=Sun .. 6=Sat
    const minuteOfDay = atDate.getUTCHours() * 60 + atDate.getUTCMinutes();
    const startDay = Number(freeze.startDayUtc ?? 5); // Friday
    const endDay = Number(freeze.endDayUtc ?? 0); // Sunday
    const startMin = parseHourMinute(freeze.startTimeUtc || '18:00', 18 * 60);
    const endMin = parseHourMinute(freeze.endTimeUtc || '23:59', 23 * 60 + 59);

    const curWeekMin = day * 1440 + minuteOfDay;
    const startWeekMin = startDay * 1440 + startMin;
    const endWeekMin = endDay * 1440 + endMin;

    if (startWeekMin <= endWeekMin) {
      return curWeekMin >= startWeekMin && curWeekMin <= endWeekMin;
    }
    // Wraps across Saturday -> Sunday boundary
    return curWeekMin >= startWeekMin || curWeekMin <= endWeekMin;
  }

  // One-off scheduled range
  const startMs = Date.parse(freeze.startAt);
  const endMs = Date.parse(freeze.endAt);
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) return false;
  return nowMs >= startMs && nowMs <= endMs;
}

function evaluateFreezeStatus(state, { environment = 'production', serviceId = null, releaseId = null, at = null } = {}) {
  const atDate = at ? new Date(at) : new Date();
  const nowMs = atDate.getTime();
  const freezes = Array.isArray(state.freezeWindows) ? state.freezeWindows : [];

  const activeFreezes = [];
  for (const fw of freezes) {
    if (!fw.enabled) continue;
    if (!matchesEnvironment(fw.environments, environment)) continue;
    if (serviceId && !matchesService(fw.serviceIds, serviceId)) continue;
    if (isWindowActiveAt(fw, atDate)) {
      activeFreezes.push({
        id: fw.id,
        name: fw.name,
        type: fw.type,
        severity: fw.severity || 'hard_block',
        reason: fw.reason || '',
        startAt: fw.startAt || null,
        endAt: fw.endAt || null,
        startDayUtc: fw.startDayUtc ?? null,
        startTimeUtc: fw.startTimeUtc || null,
        endDayUtc: fw.endDayUtc ?? null,
        endTimeUtc: fw.endTimeUtc || null
      });
    }
  }

  const hardFreezes = activeFreezes.filter((f) => f.severity !== 'soft_warn');
  const softFreezes = activeFreezes.filter((f) => f.severity === 'soft_warn');

  const overrides = Array.isArray(state.breakGlassOverrides) ? state.breakGlassOverrides : [];
  const activeOverride = overrides.find((ov) => {
    if (ov.revokedAt) return false;
    const expMs = Date.parse(ov.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) return false;
    const envOk = !ov.environment || ov.environment === '*' || ov.environment === environment;
    const svcOk = !ov.serviceId || ov.serviceId === '*' || (serviceId && ov.serviceId === serviceId);
    const relOk = !ov.releaseId || (releaseId && ov.releaseId === releaseId);
    return envOk && svcOk && relOk;
  }) || null;

  return {
    evaluatedAt: atDate.toISOString(),
    environment,
    serviceId,
    frozen: hardFreezes.length > 0 && !activeOverride,
    rawFrozen: hardFreezes.length > 0,
    bypassedByOverride: hardFreezes.length > 0 && Boolean(activeOverride),
    activeOverride: activeOverride
      ? {
          id: activeOverride.id,
          grantedBy: activeOverride.grantedBy,
          incidentRef: activeOverride.incidentRef,
          justification: activeOverride.justification,
          expiresAt: activeOverride.expiresAt
        }
      : null,
    hardFreezes,
    softFreezes,
    activeFreezes
  };
}

function createFreezeWindow(state, input, actor = 'admin') {
  const type = input.type === 'recurring_weekly' ? 'recurring_weekly' : 'scheduled';
  if (!input.name || String(input.name).trim().length < 2) {
    const err = new Error('Freeze window name is required');
    err.statusCode = 400;
    err.code = 'INVALID_FREEZE';
    throw err;
  }
  if (type === 'scheduled') {
    const s = Date.parse(input.startAt);
    const e = Date.parse(input.endAt);
    if (!Number.isFinite(s) || !Number.isFinite(e) || e <= s) {
      const err = new Error('Scheduled freeze requires valid startAt < endAt ISO timestamps');
      err.statusCode = 400;
      err.code = 'INVALID_FREEZE_RANGE';
      throw err;
    }
  }
  const envs = Array.isArray(input.environments) && input.environments.length > 0
    ? input.environments.map((v) => String(v))
    : [String(input.environment || 'production')];
  const serviceIds = Array.isArray(input.serviceIds) && input.serviceIds.length > 0
    ? input.serviceIds.map((v) => String(v))
    : ['*'];

  const fw = {
    id: randomId('frz'),
    name: String(input.name).trim(),
    type,
    severity: input.severity === 'soft_warn' ? 'soft_warn' : 'hard_block',
    reason: String(input.reason || '').trim(),
    environments: envs,
    serviceIds,
    startAt: type === 'scheduled' ? new Date(input.startAt).toISOString() : null,
    endAt: type === 'scheduled' ? new Date(input.endAt).toISOString() : null,
    startDayUtc: type === 'recurring_weekly' ? Number(input.startDayUtc ?? 5) : null,
    startTimeUtc: type === 'recurring_weekly' ? String(input.startTimeUtc || '18:00') : null,
    endDayUtc: type === 'recurring_weekly' ? Number(input.endDayUtc ?? 0) : null,
    endTimeUtc: type === 'recurring_weekly' ? String(input.endTimeUtc || '23:59') : null,
    enabled: input.enabled !== false,
    createdBy: actor,
    createdAt: new Date().toISOString()
  };
  if (!Array.isArray(state.freezeWindows)) state.freezeWindows = [];
  state.freezeWindows.push(fw);
  return fw;
}

function grantBreakGlassOverride(state, input, actor = 'admin') {
  const justification = String(input.justification || '').trim();
  const incidentRef = String(input.incidentRef || '').trim();
  if (justification.length < 10) {
    const err = new Error('Break-glass override requires written justification (min 10 chars)');
    err.statusCode = 400;
    err.code = 'JUSTIFICATION_REQUIRED';
    throw err;
  }
  if (!incidentRef) {
    const err = new Error('Break-glass override requires an incident or change ticket reference');
    err.statusCode = 400;
    err.code = 'INCIDENT_REF_REQUIRED';
    throw err;
  }
  const durationMinutes = Math.min(24 * 60, Math.max(15, Number(input.durationMinutes) || 120));
  const nowMs = input.now ? Date.parse(input.now) : Date.now();
  const expiresAt = new Date(nowMs + durationMinutes * 60 * 1000).toISOString();
  const override = {
    id: randomId('bgo'),
    releaseId: input.releaseId ? String(input.releaseId) : null,
    serviceId: input.serviceId ? String(input.serviceId) : '*',
    environment: String(input.environment || 'production'),
    incidentRef,
    justification,
    durationMinutes,
    grantedBy: actor,
    grantedAt: new Date(nowMs).toISOString(),
    expiresAt,
    revokedAt: null
  };
  if (!Array.isArray(state.breakGlassOverrides)) state.breakGlassOverrides = [];
  state.breakGlassOverrides.push(override);
  return override;
}

module.exports = {
  evaluateFreezeStatus,
  createFreezeWindow,
  grantBreakGlassOverride,
  isWindowActiveAt
};
