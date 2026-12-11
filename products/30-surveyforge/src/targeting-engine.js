'use strict';

const { sha256Hex } = require('./security');

const ALLOWED_OPERATORS = new Set([
  'eq', 'neq', 'gt', 'gte', 'lt', 'lte',
  'contains', 'not_contains', 'starts_with', 'ends_with',
  'in', 'not_in', 'exists', 'regex'
]);

const FORBIDDEN_PATH_PARTS = new Set(['__proto__', 'constructor', 'prototype']);

function getPathValue(obj, dotPath) {
  if (!obj || typeof obj !== 'object' || typeof dotPath !== 'string') return undefined;
  const parts = dotPath.split('.');
  let cur = obj;
  for (const part of parts) {
    if (!part || FORBIDDEN_PATH_PARTS.has(part)) return undefined;
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = cur[part];
  }
  return cur;
}

function isSafeRegexPattern(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 120) return false;
  // Reject classic nested quantifier ReDoS constructions like (a+)+, (a*)*, (a|aa)+
  if (/\([^)]*[+*][^)]*\)[+*?]/.test(pattern)) return false;
  if (/(\.\*){3,}/.test(pattern)) return false;
  try {
    // eslint-disable-next-line no-new
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

function evaluateCondition(condition, context) {
  if (!condition || typeof condition !== 'object') return true;
  const { field, op, value } = condition;
  if (!ALLOWED_OPERATORS.has(op)) return false;
  const actual = getPathValue(context, String(field || ''));

  switch (op) {
    case 'exists': {
      const wantExists = value === undefined ? true : Boolean(value);
      const present = actual !== undefined && actual !== null && actual !== '';
      return wantExists ? present : !present;
    }
    case 'eq':
      return String(actual ?? '').toLowerCase() === String(value ?? '').toLowerCase();
    case 'neq':
      return String(actual ?? '').toLowerCase() !== String(value ?? '').toLowerCase();
    case 'gt':
      return typeof actual === 'number' || !Number.isNaN(Number(actual))
        ? Number(actual) > Number(value)
        : false;
    case 'gte':
      return typeof actual === 'number' || !Number.isNaN(Number(actual))
        ? Number(actual) >= Number(value)
        : false;
    case 'lt':
      return typeof actual === 'number' || !Number.isNaN(Number(actual))
        ? Number(actual) < Number(value)
        : false;
    case 'lte':
      return typeof actual === 'number' || !Number.isNaN(Number(actual))
        ? Number(actual) <= Number(value)
        : false;
    case 'contains':
      if (Array.isArray(actual)) {
        return actual.map((v) => String(v).toLowerCase()).includes(String(value ?? '').toLowerCase());
      }
      return String(actual ?? '').toLowerCase().includes(String(value ?? '').toLowerCase());
    case 'not_contains':
      if (Array.isArray(actual)) {
        return !actual.map((v) => String(v).toLowerCase()).includes(String(value ?? '').toLowerCase());
      }
      return !String(actual ?? '').toLowerCase().includes(String(value ?? '').toLowerCase());
    case 'starts_with':
      return String(actual ?? '').toLowerCase().startsWith(String(value ?? '').toLowerCase());
    case 'ends_with':
      return String(actual ?? '').toLowerCase().endsWith(String(value ?? '').toLowerCase());
    case 'in': {
      const list = Array.isArray(value) ? value : String(value ?? '').split(',').map((s) => s.trim());
      return list.map((v) => String(v).toLowerCase()).includes(String(actual ?? '').toLowerCase());
    }
    case 'not_in': {
      const list = Array.isArray(value) ? value : String(value ?? '').split(',').map((s) => s.trim());
      return !list.map((v) => String(v).toLowerCase()).includes(String(actual ?? '').toLowerCase());
    }
    case 'regex': {
      if (!isSafeRegexPattern(String(value || ''))) return false;
      const re = new RegExp(String(value), 'i');
      return re.test(String(actual ?? '').slice(0, 500));
    }
    default:
      return false;
  }
}

function evaluateRuleGroup(targeting, context) {
  if (!targeting || typeof targeting !== 'object') return { matched: true, reasons: [] };
  const rules = Array.isArray(targeting.rules) ? targeting.rules : [];
  if (rules.length === 0) return { matched: true, reasons: [] };
  const logic = String(targeting.logic || 'AND').toUpperCase() === 'OR' ? 'OR' : 'AND';

  if (logic === 'AND') {
    for (const rule of rules) {
      if (!evaluateCondition(rule, context)) {
        return { matched: false, reasons: [`Failed rule: ${rule.field} ${rule.op} ${JSON.stringify(rule.value)}`] };
      }
    }
    return { matched: true, reasons: [] };
  }

  for (const rule of rules) {
    if (evaluateCondition(rule, context)) {
      return { matched: true, reasons: [] };
    }
  }
  return { matched: false, reasons: ['No OR targeting rule matched'] };
}

function deterministicSampleMatch(surveyId, respondentKey, sampleRateBps = 10000) {
  const rate = Math.max(0, Math.min(10000, Math.round(Number(sampleRateBps ?? 10000))));
  if (rate >= 10000) return true;
  if (rate <= 0) return false;
  const hash = sha256Hex(`${surveyId}:${respondentKey}`);
  const bucket = parseInt(hash.slice(0, 8), 16) % 10000;
  return bucket < rate;
}

function checkScheduleWindow(survey, nowMs) {
  const targeting = survey.targeting || {};
  if (targeting.startsAt) {
    const startMs = Date.parse(targeting.startsAt);
    if (!Number.isNaN(startMs) && nowMs < startMs) {
      return { active: false, reason: 'SURVEY_NOT_STARTED', nextEligibleAt: new Date(startMs).toISOString() };
    }
  }
  if (targeting.endsAt) {
    const endMs = Date.parse(targeting.endsAt);
    if (!Number.isNaN(endMs) && nowMs > endMs) {
      return { active: false, reason: 'SURVEY_ENDED', nextEligibleAt: null };
    }
  }
  return { active: true };
}

function checkFatigueGuard(state, survey, respondentKey, nowMs) {
  if (!respondentKey) return { allowed: true };
  const normalizedKey = String(respondentKey).trim().toLowerCase();

  // 1. Global Opt-Out check
  const optOuts = Array.isArray(state.optOuts) ? state.optOuts : [];
  const optedOut = optOuts.find((o) => o.respondentKey === normalizedKey);
  if (optedOut) {
    return {
      allowed: false,
      reason: 'RESPONDENT_OPTED_OUT',
      detail: `Respondent opted out at ${optedOut.optedOutAt}`,
      nextEligibleAt: null
    };
  }

  const events = (state.fatigueLog || []).filter((e) => e.respondentKey === normalizedKey);
  const wsCooldownDays = Number(state.workspace?.globalCooldownDays ?? 30);
  const surveyCooldownDays = Number(survey.targeting?.cooldownDays ?? 90);
  const dismissCooldownDays = Number(survey.targeting?.dismissCooldownDays ?? state.workspace?.dismissCooldownDays ?? 14);
  const allowMultiple = Boolean(survey.targeting?.allowMultiple);

  // 2. Per-survey completion / repeat suppression
  const surveyCompletions = events
    .filter((e) => e.surveyId === survey.id && e.type === 'completed')
    .sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));

  if (surveyCompletions.length > 0) {
    if (!allowMultiple) {
      return {
        allowed: false,
        reason: 'ALREADY_COMPLETED',
        detail: `Survey ${survey.slug} already completed and allowMultiple is false`,
        nextEligibleAt: null
      };
    }
    const lastCompMs = Date.parse(surveyCompletions[0].ts);
    const unlockMs = lastCompMs + surveyCooldownDays * 86400000;
    if (nowMs < unlockMs) {
      return {
        allowed: false,
        reason: 'SURVEY_COOLDOWN_ACTIVE',
        detail: `Survey cooldown (${surveyCooldownDays}d) active`,
        nextEligibleAt: new Date(unlockMs).toISOString()
      };
    }
  }

  // 3. Per-survey dismissal snooze backoff
  const surveyDismissals = events
    .filter((e) => e.surveyId === survey.id && e.type === 'dismissed')
    .sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));

  if (surveyDismissals.length > 0 && dismissCooldownDays > 0) {
    const lastDismissMs = Date.parse(surveyDismissals[0].ts);
    const unlockMs = lastDismissMs + dismissCooldownDays * 86400000;
    if (nowMs < unlockMs) {
      return {
        allowed: false,
        reason: 'DISMISS_COOLDOWN_ACTIVE',
        detail: `Dismiss snooze (${dismissCooldownDays}d) active`,
        nextEligibleAt: new Date(unlockMs).toISOString()
      };
    }
  }

  // 4. Global workspace anti-fatigue cooldown (across ALL surveys)
  const bypassGlobal = Boolean(survey.targeting?.bypassGlobalCooldown);
  if (!bypassGlobal && wsCooldownDays > 0) {
    const globalTouches = events
      .filter((e) => e.type === 'completed' || e.type === 'dismissed')
      .sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));
    if (globalTouches.length > 0) {
      const lastTouchMs = Date.parse(globalTouches[0].ts);
      const unlockMs = lastTouchMs + wsCooldownDays * 86400000;
      if (nowMs < unlockMs) {
        return {
          allowed: false,
          reason: 'GLOBAL_FATIGUE_COOLDOWN',
          detail: `Global fatigue guard (${wsCooldownDays}d) active from survey ${globalTouches[0].surveyId}`,
          nextEligibleAt: new Date(unlockMs).toISOString()
        };
      }
    }
  }

  return { allowed: true };
}

function evaluateEligibility(state, params = {}, options = {}) {
  const nowMs = options.nowMs ? Number(options.nowMs) : Date.now();
  const respondentKey = String(params.respondentKey || params.userId || params.email || '').trim().toLowerCase();
  const requestedSlug = params.surveySlug ? String(params.surveySlug).trim() : null;
  const traits = {
    ...(params.traits || {}),
    pageUrl: params.pageUrl ?? params.traits?.pageUrl ?? '',
    channel: params.channel ?? params.traits?.channel ?? 'in_app',
    locale: params.locale ?? params.traits?.locale ?? 'en'
  };

  let candidates = (state.surveys || []).filter((s) => s.status === 'active');
  if (requestedSlug) {
    candidates = candidates.filter((s) => s.slug === requestedSlug || s.id === requestedSlug);
  }
  // Highest priority first, then newest updated
  candidates.sort((a, b) => (Number(b.targeting?.priority ?? 50) - Number(a.targeting?.priority ?? 50)));

  const evaluations = [];
  for (const survey of candidates) {
    const sched = checkScheduleWindow(survey, nowMs);
    if (!sched.active) {
      evaluations.push({ surveyId: survey.id, slug: survey.slug, eligible: false, reason: sched.reason, nextEligibleAt: sched.nextEligibleAt });
      continue;
    }

    // Global opt-out always takes precedence across every survey
    const optOuts = Array.isArray(state.optOuts) ? state.optOuts : [];
    const optedOut = respondentKey ? optOuts.find((o) => o.respondentKey === respondentKey) : null;
    if (optedOut) {
      evaluations.push({
        surveyId: survey.id,
        slug: survey.slug,
        eligible: false,
        reason: 'RESPONDENT_OPTED_OUT',
        detail: `Respondent opted out at ${optedOut.optedOutAt}`,
        nextEligibleAt: null
      });
      continue;
    }

    // Evaluate targeting rules before fatigue so unrelated page-specific surveys
    // do not mask fatigue/cooldown diagnostics for surveys that actually match.
    const ruleRes = evaluateRuleGroup(survey.targeting, traits);
    if (!ruleRes.matched) {
      evaluations.push({
        surveyId: survey.id,
        slug: survey.slug,
        eligible: false,
        reason: 'TARGETING_MISMATCH',
        detail: ruleRes.reasons.join('; ')
      });
      continue;
    }

    const fatigue = checkFatigueGuard(state, survey, respondentKey, nowMs);
    if (!fatigue.allowed) {
      evaluations.push({
        surveyId: survey.id,
        slug: survey.slug,
        eligible: false,
        reason: fatigue.reason,
        detail: fatigue.detail,
        nextEligibleAt: fatigue.nextEligibleAt
      });
      continue;
    }

    const sampleBps = Number(survey.targeting?.sampleRateBps ?? 10000);
    if (respondentKey && !deterministicSampleMatch(survey.id, respondentKey, sampleBps)) {
      evaluations.push({
        surveyId: survey.id,
        slug: survey.slug,
        eligible: false,
        reason: 'SAMPLING_EXCLUDED',
        detail: `Respondent outside deterministic ${sampleBps / 100}% sample`
      });
      continue;
    }

    evaluations.push({ surveyId: survey.id, slug: survey.slug, eligible: true, reason: 'MATCHED' });
    return {
      eligible: true,
      survey,
      reason: 'MATCHED',
      evaluations
    };
  }

  // Prefer actionable fatigue/opt-out/sampling/schedule diagnostics from targeting-matched surveys
  const prioritized = evaluations.find((e) => e.reason === 'RESPONDENT_OPTED_OUT')
    || evaluations.find((e) => e.reason !== 'TARGETING_MISMATCH')
    || evaluations[0]
    || { reason: 'NO_ACTIVE_SURVEY', nextEligibleAt: null };
  return {
    eligible: false,
    survey: null,
    reason: prioritized.reason,
    detail: prioritized.detail || null,
    nextEligibleAt: prioritized.nextEligibleAt || null,
    evaluations
  };
}

function recordFatigueEvent(state, { surveyId, respondentKey, type, metadata = {}, nowIso = null }) {
  if (!respondentKey) return null;
  if (!Array.isArray(state.fatigueLog)) state.fatigueLog = [];
  const entry = {
    id: `ftg_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`,
    surveyId,
    respondentKey: String(respondentKey).trim().toLowerCase(),
    type, // 'impression' | 'dismissed' | 'completed' | 'fatigue_blocked'
    ts: nowIso || new Date().toISOString(),
    metadata
  };
  state.fatigueLog.push(entry);
  return entry;
}

module.exports = {
  ALLOWED_OPERATORS,
  getPathValue,
  isSafeRegexPattern,
  evaluateCondition,
  evaluateRuleGroup,
  deterministicSampleMatch,
  checkFatigueGuard,
  evaluateEligibility,
  recordFatigueEvent
};
