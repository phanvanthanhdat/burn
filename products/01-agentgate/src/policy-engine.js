/**
 * Declarative Policy Engine for AgentGate.
 * Evaluates AI agent actions against workspace rules and computes baseline risk scores.
 */

const HIGH_RISK_TOOL_PATTERNS = [
  /delete/i,
  /drop/i,
  /refund/i,
  /transfer/i,
  /wire/i,
  /charge/i,
  /email_blast/i,
  /send_bulk/i,
  /update_permission/i,
  /grant_admin/i,
  /sql_exec/i
];

const LOW_RISK_TOOL_PATTERNS = [
  /^get_/i,
  /^read_/i,
  /^list_/i,
  /^search_/i,
  /^fetch_/i,
  /^summarize_/i
];

/**
 * Resolves a dot-delimited field path on an object (e.g. "payload.amount").
 */
export function resolveField(obj, path) {
  if (!path || typeof path !== 'string') return undefined;
  const segments = path.split('.');
  let current = obj;
  for (const seg of segments) {
    if (current === null || current === undefined || typeof current !== 'object') {
      return undefined;
    }
    current = current[seg];
  }
  return current;
}

/**
 * Evaluates a single condition against an action context.
 */
export function evaluateCondition(action, condition) {
  const { field, op, value } = condition;
  const actual = resolveField(action, field);

  switch (op) {
    case 'eq':
      return actual === value;
    case 'neq':
      return actual !== value;
    case 'gt':
      return typeof actual === 'number' && actual > Number(value);
    case 'gte':
      return typeof actual === 'number' && actual >= Number(value);
    case 'lt':
      return typeof actual === 'number' && actual < Number(value);
    case 'lte':
      return typeof actual === 'number' && actual <= Number(value);
    case 'in':
      return Array.isArray(value) && value.includes(actual);
    case 'not_in':
      return Array.isArray(value) && !value.includes(actual);
    case 'contains':
      if (typeof actual === 'string') return actual.toLowerCase().includes(String(value).toLowerCase());
      if (Array.isArray(actual)) return actual.includes(value);
      return false;
    case 'regex': {
      if (typeof actual !== 'string') return false;
      try {
        return new RegExp(String(value), 'i').test(actual);
      } catch {
        return false;
      }
    }
    default:
      return false;
  }
}

/**
 * Computes a deterministic risk score (0-100) for an AI action if not explicitly provided.
 */
export function calculateRiskScore(action) {
  if (typeof action.risk_score === 'number' && Number.isFinite(action.risk_score)) {
    return Math.max(0, Math.min(100, Math.round(action.risk_score)));
  }

  let score = 20;
  const tool = String(action.tool_name || '');
  const env = String(action.environment || 'production').toLowerCase();
  const cost = Number(action.estimated_cost_usd || 0);

  if (HIGH_RISK_TOOL_PATTERNS.some((rx) => rx.test(tool))) {
    score += 40;
  } else if (LOW_RISK_TOOL_PATTERNS.some((rx) => rx.test(tool))) {
    score -= 12;
  }

  if (env === 'production' || env === 'prod') {
    score += 15;
  } else if (env === 'staging') {
    score += 5;
  } else if (env === 'sandbox' || env === 'dev' || env === 'development') {
    score -= 10;
  }

  if (cost >= 1000) score += 30;
  else if (cost >= 250) score += 20;
  else if (cost >= 50) score += 10;

  return Math.max(0, Math.min(100, Math.round(score)));
}

const ACTION_PRIORITY_WEIGHT = {
  AUTO_REJECT: 3,
  REQUIRE_APPROVAL: 2,
  AUTO_APPROVE: 1
};

/**
 * Evaluates all enabled policies against an action.
 * Rules are sorted by explicit priority (desc), then safety-first precedence (AUTO_REJECT > REQUIRE_APPROVAL > AUTO_APPROVE).
 */
export function evaluatePolicies(action, policies = []) {
  const risk_score = calculateRiskScore(action);
  const context = { ...action, risk_score };

  const activePolicies = policies
    .filter((p) => p && p.enabled !== false)
    .sort((a, b) => {
      const pDiff = (b.priority ?? 50) - (a.priority ?? 50);
      if (pDiff !== 0) return pDiff;
      return (ACTION_PRIORITY_WEIGHT[b.decision] || 0) - (ACTION_PRIORITY_WEIGHT[a.decision] || 0);
    });

  for (const policy of activePolicies) {
    const conditions = Array.isArray(policy.conditions) ? policy.conditions : [];
    const matched = conditions.length > 0 && conditions.every((cond) => evaluateCondition(context, cond));
    if (matched) {
      const decision = policy.decision || 'REQUIRE_APPROVAL';
      const status =
        decision === 'AUTO_APPROVE'
          ? 'AUTO_APPROVED'
          : decision === 'AUTO_REJECT'
            ? 'AUTO_REJECTED'
            : 'PENDING_REVIEW';

      return {
        decision,
        status,
        risk_score,
        matched_policy_id: policy.id,
        matched_policy_name: policy.name,
        sla_minutes: policy.sla_minutes || (risk_score >= 75 ? 30 : 120),
        reason: policy.description || `Matched policy "${policy.name}"`
      };
    }
  }

  // Default fallback: auto-approve very low risk, require human review otherwise.
  if (risk_score <= 20) {
    return {
      decision: 'AUTO_APPROVE',
      status: 'AUTO_APPROVED',
      risk_score,
      matched_policy_id: null,
      matched_policy_name: 'Default Low-Risk Fallback',
      sla_minutes: 0,
      reason: `Risk score ${risk_score} is within default auto-approve threshold (<= 20)`
    };
  }

  return {
    decision: 'REQUIRE_APPROVAL',
    status: 'PENDING_REVIEW',
    risk_score,
    matched_policy_id: null,
    matched_policy_name: 'Default Safety Fallback',
    sla_minutes: risk_score >= 75 ? 30 : 120,
    reason: `Risk score ${risk_score} requires human-in-the-loop review`
  };
}
