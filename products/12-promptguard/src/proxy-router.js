import { assertSafeUrl, randomId } from './security.js';

// Rough deterministic token estimator (~4 chars per token + per-message overhead)
export function estimateTokens(messages = [], maxTokens = 0) {
  let chars = 0;
  for (const msg of (messages || [])) {
    chars += 16;
    if (typeof msg?.content === 'string') {
      chars += msg.content.length;
    } else if (Array.isArray(msg?.content)) {
      for (const part of msg.content) {
        chars += typeof part === 'string' ? part.length : String(part?.text || '').length;
      }
    }
  }
  const promptTokens = Math.max(1, Math.ceil(chars / 4));
  const estCompletionTokens = Math.max(16, Math.min(Number(maxTokens) || 128, 4096));
  return { promptTokens, estCompletionTokens, totalEstimated: promptTokens + estCompletionTokens };
}

export function estimateCostUsd(promptTokens, completionTokens, route = {}) {
  const inPer1k = Number(route.inputCostPer1kUsd ?? 0.0015);
  const outPer1k = Number(route.outputCostPer1kUsd ?? 0.006);
  return Number((((promptTokens / 1000) * inPer1k) + ((completionTokens / 1000) * outPer1k)).toFixed(6));
}

// ============================================================================
// Circuit Breaker Evaluation (Closed -> Open -> Half-Open -> Closed)
// ============================================================================

export function isCircuitAllowing(route, nowMs = Date.now()) {
  const cb = route.circuit || { state: 'CLOSED', failures: 0, openedAt: null };
  if (cb.state === 'OPEN') {
    const cooldownMs = Number(route.circuitCooldownMs) || 30000;
    const openedMs = cb.openedAt ? new Date(cb.openedAt).getTime() : 0;
    if (nowMs - openedMs >= cooldownMs) {
      return { allowed: true, halfOpen: true };
    }
    return { allowed: false, halfOpen: false };
  }
  return { allowed: true, halfOpen: false };
}

export function recordRouteSuccess(route) {
  route.circuit = {
    state: 'CLOSED',
    failures: 0,
    openedAt: null,
    lastSuccessAt: new Date().toISOString(),
    lastError: null
  };
  route.stats = route.stats || { requests: 0, successes: 0, failures: 0, avgLatencyMs: 0 };
  route.stats.requests += 1;
  route.stats.successes += 1;
}

export function recordRouteFailure(route, errorMsg) {
  const threshold = Math.max(1, Number(route.failureThreshold) || 3);
  const prev = route.circuit || { state: 'CLOSED', failures: 0, openedAt: null };
  const failures = prev.failures + 1;
  const open = failures >= threshold;
  route.circuit = {
    state: open ? 'OPEN' : 'CLOSED',
    failures,
    openedAt: open ? new Date().toISOString() : prev.openedAt,
    lastError: String(errorMsg || 'UPSTREAM_ERROR').slice(0, 240),
    lastFailureAt: new Date().toISOString()
  };
  route.stats = route.stats || { requests: 0, successes: 0, failures: 0, avgLatencyMs: 0 };
  route.stats.requests += 1;
  route.stats.failures += 1;
}

// ============================================================================
// Built-In Deterministic Zero-Cost Sandbox LLM Provider
// ============================================================================

function buildSandboxCompletion(payload, route, schemaObj = null) {
  const messages = payload.messages || [];
  const lastUser = [...messages].reverse().find((m) => m.role === 'user') || messages[messages.length - 1] || { content: '' };
  const userText = typeof lastUser.content === 'string' ? lastUser.content : JSON.stringify(lastUser.content || '');
  const model = payload.model || route.defaultModel || 'pg-sandbox-llm-v1';

  // Extract any [[PII:...]] tokens present so sandbox echoes them cleanly to demonstrate Re-Hydration!
  const piiTokens = userText.match(/\[\[PII:[A-Z_]+:\d+\]\]/g) || [];
  let content;

  if (schemaObj && schemaObj.schema) {
    // Generate a deterministic schema-compliant JSON response matching common fields
    const props = schemaObj.schema.properties || {};
    const sample = {};
    for (const [k, def] of Object.entries(props)) {
      if (Array.isArray(def.enum) && def.enum.length > 0) {
        sample[k] = def.enum[0];
      } else if (def.type === 'number' || def.type === 'integer') {
        sample[k] = Number.isFinite(def.minimum) ? def.minimum : 1;
      } else if (def.type === 'boolean') {
        sample[k] = true;
      } else if (def.type === 'array') {
        sample[k] = piiTokens.length > 0 ? piiTokens : ['verified'];
      } else {
        sample[k] = piiTokens.length > 0
          ? `Processed safely for ${piiTokens.join(', ')}`
          : `Processed safely: ${userText.slice(0, 80)}`;
      }
    }
    content = JSON.stringify(sample);
  } else if (piiTokens.length > 0) {
    content = `Confirmed. I processed your request for ${piiTokens.join(' and ')} without ever seeing the raw sensitive values on the upstream model.`;
  } else {
    content = `[PromptGuard Sandbox (${model})] Safely processed request: "${userText.slice(0, 140)}"`;
  }

  const promptTokens = estimateTokens(messages).promptTokens;
  const completionTokens = Math.max(8, Math.ceil(content.length / 4));

  return {
    id: `chatcmpl_${randomId('sbx')}`,
    object: 'chat.completion',
    created: Math.floor(Date.now() / 1000),
    model,
    choices: [
      {
        index: 0,
        message: { role: 'assistant', content },
        finish_reason: 'stop'
      }
    ],
    usage: {
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      total_tokens: promptTokens + completionTokens
    }
  };
}

// ============================================================================
// Upstream HTTP Caller (OpenAI-Compatible Chat Completions)
// ============================================================================

async function callUpstreamRoute(route, payload, { allowPrivateUpstreams = false, schemaObj = null } = {}) {
  const started = Date.now();

  if (route.provider === 'sandbox') {
    const data = buildSandboxCompletion(payload, route, schemaObj);
    return {
      ok: true,
      status: 200,
      data,
      latencyMs: Math.max(1, Date.now() - started)
    };
  }

  const endpoint = assertSafeUrl(route.baseUrl, {
    allowPrivate: allowPrivateUpstreams || route.allowPrivate === true,
    label: `Upstream route "${route.name}"`
  });

  const controller = new AbortController();
  const timeoutMs = Math.max(500, Math.min(60000, Number(route.timeoutMs) || 12000));
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const headers = {
    'content-type': 'application/json',
    'user-agent': 'PromptGuard-Proxy/1.0'
  };
  if (route.apiKey) {
    headers.authorization = `Bearer ${route.apiKey}`;
  }
  if (route.customHeaders && typeof route.customHeaders === 'object') {
    for (const [k, v] of Object.entries(route.customHeaders)) {
      if (k && v !== undefined && v !== null) headers[k] = String(v);
    }
  }

  const upstreamBody = {
    ...payload,
    model: route.modelOverride || payload.model || route.defaultModel || 'gpt-4o-mini'
  };
  // Strip PromptGuard-only metadata fields before forwarding to upstream LLM
  delete upstreamBody.promptguard;

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(upstreamBody),
      signal: controller.signal
    });
    const text = await res.text();
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    const latencyMs = Math.max(1, Date.now() - started);
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        retryable: res.status === 429 || res.status >= 500,
        error: parsed?.error?.message || `Upstream HTTP ${res.status}`,
        data: parsed,
        latencyMs
      };
    }
    return { ok: true, status: res.status, data: parsed, latencyMs };
  } catch (err) {
    const latencyMs = Math.max(1, Date.now() - started);
    return {
      ok: false,
      status: 502,
      retryable: true,
      error: err.name === 'AbortError' ? `Upstream timeout after ${timeoutMs}ms` : err.message,
      data: null,
      latencyMs
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Routes a chat completion request across enabled routes in ascending priority order,
 * respecting circuit breakers and recording failovers.
 */
export async function executeWithFailover({
  routes,
  payload,
  preferredRouteId = null,
  allowPrivateUpstreams = false,
  schemaObj = null
}) {
  const enabled = (routes || [])
    .filter((r) => r.enabled !== false)
    .sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));

  let ordered = enabled;
  if (preferredRouteId) {
    const pref = enabled.find((r) => r.id === preferredRouteId);
    if (pref) {
      ordered = [pref, ...enabled.filter((r) => r.id !== preferredRouteId)];
    }
  }

  if (ordered.length === 0) {
    return {
      ok: false,
      status: 503,
      error: 'No enabled upstream LLM routes configured',
      attempts: []
    };
  }

  const attempts = [];
  for (const route of ordered) {
    const cbCheck = isCircuitAllowing(route);
    if (!cbCheck.allowed) {
      attempts.push({
        routeId: route.id,
        routeName: route.name,
        skipped: true,
        reason: 'CIRCUIT_OPEN'
      });
      continue;
    }

    const res = await callUpstreamRoute(route, payload, { allowPrivateUpstreams, schemaObj });
    attempts.push({
      routeId: route.id,
      routeName: route.name,
      provider: route.provider,
      ok: res.ok,
      status: res.status,
      latencyMs: res.latencyMs,
      error: res.ok ? null : res.error
    });

    if (res.ok) {
      recordRouteSuccess(route);
      return {
        ok: true,
        route,
        data: res.data,
        latencyMs: res.latencyMs,
        failoverOccurred: attempts.length > 1,
        attempts
      };
    }

    recordRouteFailure(route, res.error);
    // Continue to next route on retryable error (5xx / 429 / network)
    if (!res.retryable) {
      return {
        ok: false,
        status: res.status,
        error: res.error,
        route,
        attempts
      };
    }
  }

  return {
    ok: false,
    status: 502,
    error: 'All upstream LLM routes failed or have open circuit breakers',
    attempts
  };
}
