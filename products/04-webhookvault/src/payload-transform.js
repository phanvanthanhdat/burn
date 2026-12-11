/**
 * Safe, zero-eval declarative Payload Filter & Transformation engine.
 * Supports dot-path filtering and zero-code payload formatting (passthrough, pick, rename, envelope, slack_card).
 */

export function getByPath(obj, dotPath) {
  if (!obj || typeof obj !== 'object' || !dotPath) return undefined;
  const parts = String(dotPath).split('.').filter(Boolean);
  let cursor = obj;
  for (const part of parts) {
    if (cursor === null || cursor === undefined || typeof cursor !== 'object') {
      return undefined;
    }
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') {
      return undefined;
    }
    cursor = cursor[part];
  }
  return cursor;
}

function setByPath(target, dotPath, value) {
  const parts = String(dotPath).split('.').filter(Boolean);
  if (parts.length === 0) return;
  let cursor = target;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') return;
    if (!cursor[key] || typeof cursor[key] !== 'object') {
      cursor[key] = {};
    }
    cursor = cursor[key];
  }
  const leaf = parts[parts.length - 1];
  if (leaf === '__proto__' || leaf === 'constructor' || leaf === 'prototype') return;
  cursor[leaf] = value;
}

/**
 * Evaluate declarative payload filter rules (AND logic across all rules).
 * Each rule: { path: "data.currency", op: "eq"|"neq"|"gt"|"gte"|"lt"|"lte"|"in"|"contains"|"exists", value }
 */
export function evaluatePayloadFilters(payload, filters) {
  if (!Array.isArray(filters) || filters.length === 0) {
    return { matched: true, failedRule: null };
  }

  for (const rule of filters) {
    if (!rule || !rule.path) continue;
    const actual = getByPath(payload, rule.path);
    const op = String(rule.op || 'eq').toLowerCase();
    const expected = rule.value;

    let pass = false;
    switch (op) {
      case 'exists':
        pass = expected === false ? actual === undefined : actual !== undefined;
        break;
      case 'eq':
        pass = actual === expected;
        break;
      case 'neq':
        pass = actual !== expected;
        break;
      case 'gt':
        pass = typeof actual === 'number' && typeof expected === 'number' && actual > expected;
        break;
      case 'gte':
        pass = typeof actual === 'number' && typeof expected === 'number' && actual >= expected;
        break;
      case 'lt':
        pass = typeof actual === 'number' && typeof expected === 'number' && actual < expected;
        break;
      case 'lte':
        pass = typeof actual === 'number' && typeof expected === 'number' && actual <= expected;
        break;
      case 'in':
        pass = Array.isArray(expected) && expected.includes(actual);
        break;
      case 'contains':
        pass = typeof actual === 'string' && typeof expected === 'string' && actual.includes(expected);
        break;
      default:
        pass = actual === expected;
        break;
    }

    if (!pass) {
      return { matched: false, failedRule: rule };
    }
  }

  return { matched: true, failedRule: null };
}

/**
 * Transform an event payload declaratively without eval/vm.
 * Modes:
 * - "passthrough": sends `{ id, type, created_at, data: payload }` (or raw payload if raw=true)
 * - "pick": extracts listed dot-paths into a clean object
 * - "rename": maps `{ "source.path": "target.path" }`
 * - "envelope": wraps payload with static metadata fields
 * - "slack_card": formats event cleanly for Slack/Discord incoming webhooks
 */
export function transformPayload(event, transformConfig = null) {
  const baseEnvelope = {
    id: event.id,
    type: event.eventType,
    app_id: event.appId,
    created_at: event.createdAt,
    data: event.payload
  };

  if (!transformConfig || !transformConfig.mode || transformConfig.mode === 'passthrough') {
    return transformConfig?.raw ? event.payload : baseEnvelope;
  }

  const mode = String(transformConfig.mode).toLowerCase();

  if (mode === 'pick') {
    const fields = Array.isArray(transformConfig.fields) ? transformConfig.fields : [];
    const picked = {};
    for (const fieldPath of fields) {
      const val = getByPath(baseEnvelope, fieldPath);
      const fallbackVal = val !== undefined ? val : getByPath(event.payload, fieldPath);
      if (fallbackVal !== undefined) {
        setByPath(picked, fieldPath, fallbackVal);
      }
    }
    return {
      id: event.id,
      type: event.eventType,
      data: picked
    };
  }

  if (mode === 'rename') {
    const mapping = transformConfig.mapping && typeof transformConfig.mapping === 'object'
      ? transformConfig.mapping
      : {};
    const out = {};
    for (const [srcPath, destPath] of Object.entries(mapping)) {
      const val = getByPath(baseEnvelope, srcPath);
      const resolved = val !== undefined ? val : getByPath(event.payload, srcPath);
      if (resolved !== undefined) {
        setByPath(out, destPath, resolved);
      }
    }
    return out;
  }

  if (mode === 'envelope') {
    const extra = transformConfig.staticFields && typeof transformConfig.staticFields === 'object'
      ? transformConfig.staticFields
      : {};
    return {
      ...extra,
      event_id: event.id,
      event_type: event.eventType,
      timestamp: event.createdAt,
      payload: event.payload
    };
  }

  if (mode === 'slack_card') {
    const summaryKeys = Object.entries(event.payload || {})
      .slice(0, 6)
      .map(([k, v]) => `• *${k}*: \`${typeof v === 'object' ? JSON.stringify(v) : String(v)}\``)
      .join('\n');
    return {
      text: `[WebhookVault] ${event.eventType} (${event.id})`,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `Webhook Event: ${event.eventType}` }
        },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*Event ID:* \`${event.id}\`\n*Timestamp:* ${event.createdAt}\n${summaryKeys || '_No payload fields_'}`
          }
        }
      ]
    };
  }

  return baseEnvelope;
}
