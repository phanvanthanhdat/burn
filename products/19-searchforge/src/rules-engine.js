import { foldAccents } from './analyzer.js';
import { generateId } from './security.js';
import { extractFieldValue } from './index-engine.js';

// =========================================================================
// SearchForge Merchandising & Query Rules Engine (Zero-Eval)
// Supports: pin, hide, boost, rewriteQuery, addFilter, banner + schedules
// =========================================================================

export const RULE_MATCH_TYPES = Object.freeze(['exact', 'contains', 'starts_with', 'any']);

export function validateRuleInput(input = {}) {
  const name = String(input.name || '').trim();
  if (!name) {
    throw Object.assign(new Error('Rule name is required'), { statusCode: 400, code: 'INVALID_RULE' });
  }
  const condition = input.condition || {};
  const matchType = RULE_MATCH_TYPES.includes(condition.matchType) ? condition.matchType : 'contains';
  const pattern = String(condition.pattern ?? '').trim();
  if (matchType !== 'any' && !pattern) {
    throw Object.assign(new Error('Rule condition.pattern is required unless matchType is "any"'), {
      statusCode: 400,
      code: 'INVALID_RULE'
    });
  }
  const consequence = input.consequence || {};
  const pins = Array.isArray(consequence.pins)
    ? consequence.pins
        .filter((p) => p && p.docId)
        .map((p) => ({ docId: String(p.docId), position: Math.max(0, Number(p.position || 0)) }))
    : [];
  const hides = Array.isArray(consequence.hides) ? consequence.hides.map(String).filter(Boolean) : [];
  const boosts = Array.isArray(consequence.boosts)
    ? consequence.boosts
        .filter((b) => b && b.field && b.value !== undefined)
        .map((b) => ({
          field: String(b.field),
          value: b.value,
          factor: Math.max(0.1, Math.min(Number(b.factor || 2.0), 20.0))
        }))
    : [];

  return {
    id: input.id ? String(input.id) : generateId('rule'),
    name: name.slice(0, 140),
    enabled: input.enabled !== false,
    priority: Number.isFinite(Number(input.priority)) ? Number(input.priority) : 10,
    startsAt: input.startsAt ? String(input.startsAt) : null,
    endsAt: input.endsAt ? String(input.endsAt) : null,
    condition: {
      matchType,
      pattern: foldAccents(pattern),
      context: condition.context ? String(condition.context).trim() : null
    },
    consequence: {
      pins,
      hides,
      boosts,
      rewriteQuery: consequence.rewriteQuery ? String(consequence.rewriteQuery).trim() : null,
      addFilter: consequence.addFilter ? String(consequence.addFilter).trim() : null,
      banner: consequence.banner && typeof consequence.banner === 'object'
        ? {
            title: String(consequence.banner.title || '').slice(0, 160),
            subtitle: String(consequence.banner.subtitle || '').slice(0, 260),
            ctaLabel: String(consequence.banner.ctaLabel || '').slice(0, 60),
            ctaUrl: String(consequence.banner.ctaUrl || '').slice(0, 300),
            badge: String(consequence.banner.badge || '').slice(0, 40)
          }
        : null
    },
    updatedAt: new Date().toISOString()
  };
}

export function isRuleActive(rule, nowMs = Date.now()) {
  if (!rule || rule.enabled === false) return false;
  if (rule.startsAt) {
    const startMs = Date.parse(rule.startsAt);
    if (!Number.isNaN(startMs) && nowMs < startMs) return false;
  }
  if (rule.endsAt) {
    const endMs = Date.parse(rule.endsAt);
    if (!Number.isNaN(endMs) && nowMs > endMs) return false;
  }
  return true;
}

export function matchRuleCondition(rule, queryStr, context = null, nowMs = Date.now()) {
  if (!isRuleActive(rule, nowMs)) return false;
  const cond = rule.condition || {};
  if (cond.context && String(cond.context) !== String(context || '')) {
    return false;
  }
  const q = foldAccents(queryStr || '').trim();
  const pat = foldAccents(cond.pattern || '').trim();

  if (cond.matchType === 'any') return true;
  if (!pat) return false;
  if (cond.matchType === 'exact') return q === pat;
  if (cond.matchType === 'starts_with') return q.startsWith(pat);
  return q.includes(pat);
}

/**
 * Evaluate all matching rules in priority order (lower priority number runs first).
 */
export function evaluateQueryRules(rules = [], { query = '', context = null, nowMs = Date.now() } = {}) {
  const sorted = [...(rules || [])].sort((a, b) => (a.priority ?? 10) - (b.priority ?? 10));
  const matchedRules = [];
  const pins = [];
  const hides = new Set();
  const boosts = [];
  const addedFilters = [];
  const banners = [];
  let effectiveQuery = String(query || '');

  for (const rule of sorted) {
    if (!matchRuleCondition(rule, effectiveQuery, context, nowMs)) continue;
    matchedRules.push({ id: rule.id, name: rule.name, priority: rule.priority });
    const c = rule.consequence || {};
    if (c.rewriteQuery) effectiveQuery = c.rewriteQuery;
    if (c.addFilter) addedFilters.push(c.addFilter);
    if (Array.isArray(c.pins)) {
      for (const p of c.pins) pins.push({ ...p, ruleId: rule.id });
    }
    if (Array.isArray(c.hides)) {
      for (const h of c.hides) hides.add(String(h));
    }
    if (Array.isArray(c.boosts)) {
      for (const b of c.boosts) boosts.push({ ...b, ruleId: rule.id });
    }
    if (c.banner && c.banner.title) {
      banners.push({ ...c.banner, ruleId: rule.id });
    }
  }

  return {
    matchedRules,
    effectiveQuery,
    pins,
    hides,
    boosts,
    addedFilters,
    banners
  };
}

export function computeDocBoostMultiplier(doc, boosts = []) {
  let mult = 1.0;
  for (const b of boosts) {
    const val = extractFieldValue(doc, b.field);
    if (Array.isArray(val)) {
      if (val.map((v) => foldAccents(v)).includes(foldAccents(b.value))) {
        mult *= b.factor;
      }
    } else if (val !== undefined && foldAccents(val) === foldAccents(b.value)) {
      mult *= b.factor;
    }
  }
  return mult;
}
