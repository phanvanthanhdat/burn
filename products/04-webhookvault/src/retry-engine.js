/**
 * Retry Engine: Glob event matching, exponential backoff with jitter,
 * Retry-After parsing, HTTP outcome classification, per-endpoint Circuit Breaker,
 * and Token-Bucket rate limiter.
 */

export const DEFAULT_RETRY_POLICY = {
  maxAttempts: 5,
  baseDelayMs: 2000,
  backoffFactor: 2,
  maxDelayMs: 300000,
  jitterRatio: 0.15,
  retryOn4xx: false
};

export const DEFAULT_CIRCUIT_CONFIG = {
  enabled: true,
  failureThreshold: 5,
  cooldownMs: 60000
};

/**
 * Match an event type (e.g., "invoice.payment_failed") against glob patterns
 * (e.g., ["*"], ["invoice.*"], ["*.payment_failed"], ["order.created"]).
 */
export function matchesEventFilter(eventType, patterns) {
  if (!eventType || typeof eventType !== 'string') return false;
  if (!Array.isArray(patterns) || patterns.length === 0) return true;

  for (const rawPattern of patterns) {
    const pattern = String(rawPattern || '').trim();
    if (!pattern) continue;
    if (pattern === '*' || pattern === '**') return true;
    if (pattern === eventType) return true;

    const escaped = pattern
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*');
    const regex = new RegExp(`^${escaped}$`);
    if (regex.test(eventType)) return true;
  }
  return false;
}

/**
 * Parse an HTTP Retry-After header (either delta-seconds or HTTP-date) into milliseconds.
 */
export function parseRetryAfterMs(retryAfterHeader, nowMs = Date.now()) {
  if (retryAfterHeader === undefined || retryAfterHeader === null) return null;
  const raw = String(retryAfterHeader).trim();
  if (!raw) return null;

  if (/^\d+(\.\d+)?$/.test(raw)) {
    const seconds = Number(raw);
    return Number.isFinite(seconds) && seconds >= 0 ? Math.round(seconds * 1000) : null;
  }

  const parsedDate = Date.parse(raw);
  if (!Number.isNaN(parsedDate)) {
    return Math.max(0, parsedDate - nowMs);
  }
  return null;
}

/**
 * Compute next retry delay using exponential backoff with symmetric jitter.
 * Respects `Retry-After` if present, clamped to `maxDelayMs`.
 */
export function computeBackoffMs(attemptNumber, policy = {}, { retryAfterMs = null, randomFn = Math.random } = {}) {
  const cfg = { ...DEFAULT_RETRY_POLICY, ...policy };
  const attempt = Math.max(1, Number(attemptNumber) || 1);
  const maxDelayMs = Math.max(100, Number(cfg.maxDelayMs) || DEFAULT_RETRY_POLICY.maxDelayMs);

  if (typeof retryAfterMs === 'number' && Number.isFinite(retryAfterMs) && retryAfterMs >= 0) {
    return Math.min(maxDelayMs, Math.round(retryAfterMs));
  }

  const base = Math.max(50, Number(cfg.baseDelayMs) || DEFAULT_RETRY_POLICY.baseDelayMs);
  const factor = Math.max(1, Number(cfg.backoffFactor) || DEFAULT_RETRY_POLICY.backoffFactor);
  const jitterRatio = Math.min(0.5, Math.max(0, Number(cfg.jitterRatio ?? DEFAULT_RETRY_POLICY.jitterRatio)));

  const rawDelay = Math.min(maxDelayMs, base * Math.pow(factor, attempt - 1));
  if (jitterRatio === 0) return Math.round(rawDelay);

  // Symmetric jitter in range [1 - jitterRatio, 1 + jitterRatio]
  const r = Math.min(1, Math.max(0, Number(randomFn())));
  const multiplier = 1 - jitterRatio + r * (2 * jitterRatio);
  return Math.min(maxDelayMs, Math.max(50, Math.round(rawDelay * multiplier)));
}

/**
 * Classify HTTP response or network error into DELIVERED, RETRYABLE, or PERMANENT_FAIL.
 */
export function classifyDeliveryOutcome({ statusCode = null, error = null, retryOn4xx = false }) {
  if (error) {
    return {
      category: 'RETRYABLE',
      success: false,
      reason: error.name === 'TimeoutError' || error.name === 'AbortError'
        ? 'REQUEST_TIMEOUT'
        : 'NETWORK_ERROR'
    };
  }

  const code = Number(statusCode);
  if (code >= 200 && code < 300) {
    return { category: 'DELIVERED', success: true, reason: 'HTTP_2XX' };
  }

  if (code === 408 || code === 425 || code === 429 || (code >= 500 && code <= 599)) {
    return {
      category: 'RETRYABLE',
      success: false,
      reason: code === 429 ? 'RATE_LIMITED_429' : `HTTP_${code}`
    };
  }

  if (code >= 400 && code < 500) {
    if (retryOn4xx) {
      return { category: 'RETRYABLE', success: false, reason: `HTTP_${code}_RETRY_ENABLED` };
    }
    return { category: 'PERMANENT_FAIL', success: false, reason: `HTTP_${code}_NON_RETRYABLE` };
  }

  return { category: 'RETRYABLE', success: false, reason: `HTTP_${code || 'UNKNOWN'}` };
}

/**
 * Evaluate current circuit breaker state before attempting a delivery.
 * Returns { allowed, state, retryAt }
 */
export function evaluateCircuitBreaker(endpoint, nowMs = Date.now()) {
  const cb = endpoint.circuitBreaker || {
    ...DEFAULT_CIRCUIT_CONFIG,
    state: 'CLOSED',
    consecutiveFailures: 0,
    openedAt: null,
    nextProbeAt: null
  };

  if (cb.enabled === false) {
    return { allowed: true, state: 'CLOSED', retryAt: null };
  }

  if (cb.state === 'OPEN') {
    const nextProbeMs = cb.nextProbeAt ? Date.parse(cb.nextProbeAt) : 0;
    if (nowMs >= nextProbeMs) {
      // Transition to HALF_OPEN for a single probe
      cb.state = 'HALF_OPEN';
      endpoint.circuitBreaker = cb;
      return { allowed: true, state: 'HALF_OPEN', retryAt: null, transitionedToHalfOpen: true };
    }
    return {
      allowed: false,
      state: 'OPEN',
      retryAt: cb.nextProbeAt
    };
  }

  return { allowed: true, state: cb.state || 'CLOSED', retryAt: null };
}

/**
 * Update endpoint circuit breaker state after a delivery attempt completes.
 */
export function recordCircuitOutcome(endpoint, { success, nowMs = Date.now() }) {
  const cb = endpoint.circuitBreaker || {
    ...DEFAULT_CIRCUIT_CONFIG,
    state: 'CLOSED',
    consecutiveFailures: 0,
    openedAt: null,
    nextProbeAt: null,
    tripCount: 0
  };
  endpoint.circuitBreaker = cb;

  const threshold = Math.max(1, Number(cb.failureThreshold) || DEFAULT_CIRCUIT_CONFIG.failureThreshold);
  const cooldownMs = Math.max(1000, Number(cb.cooldownMs) || DEFAULT_CIRCUIT_CONFIG.cooldownMs);
  const prevState = cb.state || 'CLOSED';

  if (cb.enabled === false) {
    cb.state = 'CLOSED';
    return { prevState, nextState: 'CLOSED', tripped: false, recovered: false };
  }

  if (success) {
    const recovered = prevState === 'HALF_OPEN' || prevState === 'OPEN';
    cb.state = 'CLOSED';
    cb.consecutiveFailures = 0;
    cb.openedAt = null;
    cb.nextProbeAt = null;
    if (recovered) {
      cb.lastRecoveredAt = new Date(nowMs).toISOString();
    }
    return { prevState, nextState: 'CLOSED', tripped: false, recovered };
  }

  // Failure path
  cb.consecutiveFailures = (cb.consecutiveFailures || 0) + 1;

  if (prevState === 'HALF_OPEN' || cb.consecutiveFailures >= threshold) {
    cb.state = 'OPEN';
    cb.openedAt = new Date(nowMs).toISOString();
    cb.nextProbeAt = new Date(nowMs + cooldownMs).toISOString();
    cb.tripCount = (cb.tripCount || 0) + 1;
    return {
      prevState,
      nextState: 'OPEN',
      tripped: prevState !== 'OPEN',
      recovered: false,
      nextProbeAt: cb.nextProbeAt
    };
  }

  return { prevState, nextState: cb.state, tripped: false, recovered: false };
}

/**
 * In-memory per-endpoint token bucket rate limiter.
 */
export class TokenBucketLimiter {
  constructor() {
    this.buckets = new Map();
  }

  consume(endpointId, ratePerSec, nowMs = Date.now()) {
    const limit = Number(ratePerSec);
    if (!Number.isFinite(limit) || limit <= 0) {
      return { allowed: true, retryAfterMs: 0 };
    }

    const capacity = Math.max(1, limit);
    let bucket = this.buckets.get(endpointId);
    if (!bucket) {
      bucket = { tokens: capacity, lastRefillMs: nowMs };
      this.buckets.set(endpointId, bucket);
    }

    const elapsedSec = Math.max(0, (nowMs - bucket.lastRefillMs) / 1000);
    bucket.tokens = Math.min(capacity, bucket.tokens + elapsedSec * limit);
    bucket.lastRefillMs = nowMs;

    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true, retryAfterMs: 0 };
    }

    const needed = 1 - bucket.tokens;
    const waitMs = Math.ceil((needed / limit) * 1000);
    return { allowed: false, retryAfterMs: Math.max(50, waitMs) };
  }

  reset(endpointId) {
    if (endpointId) this.buckets.delete(endpointId);
    else this.buckets.clear();
  }
}
