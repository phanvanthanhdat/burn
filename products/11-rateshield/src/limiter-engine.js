import crypto from 'node:crypto';

/**
 * RateShield Multi-Algorithm Rate Limiting & Concurrency Engine
 * Algorithms:
 *  - token_bucket: Smooth refill rate with burst capacity (fractional precision)
 *  - sliding_window: Weighted two-bucket sliding window counter (O(1) memory, prevents boundary spikes)
 *  - fixed_window: Deterministic fixed-interval window counter
 *  - concurrency: In-flight lease semaphore with TTL auto-reaping
 *
 * Supports atomic multi-policy evaluation (all-or-nothing rollback if any policy rejects)
 * and generates IETF draft-ietf-httpapi-ratelimit-headers compliant headers.
 */

export const VALID_ALGORITHMS = ['token_bucket', 'sliding_window', 'fixed_window', 'concurrency'];

export function normalizePolicy(input) {
  const algorithm = VALID_ALGORITHMS.includes(input.algorithm) ? input.algorithm : 'sliding_window';
  const limit = Math.max(1, Math.floor(Number(input.limit) || 60));
  const windowSec = Math.max(1, Math.floor(Number(input.windowSec) || 60));
  const burst = algorithm === 'token_bucket'
    ? Math.max(limit, Math.floor(Number(input.burst) || limit))
    : limit;
  const refillPerSec = algorithm === 'token_bucket'
    ? (Number(input.refillPerSec) > 0 ? Number(input.refillPerSec) : limit / windowSec)
    : limit / windowSec;

  return {
    id: input.id || `pol_${crypto.randomBytes(6).toString('hex')}`,
    name: String(input.name || 'Default Policy').trim().slice(0, 120),
    scope: input.scope || 'global', // 'global' | 'plan' | 'tenant'
    planId: input.planId || null,
    tenantId: input.tenantId || null,
    resourcePattern: String(input.resourcePattern || '*').trim(),
    algorithm,
    limit,
    burst,
    windowSec,
    refillPerSec,
    leaseTtlSec: Math.max(1, Math.floor(Number(input.leaseTtlSec) || 60)),
    costMultiplier: Math.max(0.001, Number(input.costMultiplier) || 1),
    enabled: input.enabled !== false,
    priority: Number.isFinite(Number(input.priority)) ? Number(input.priority) : 100,
    createdAt: input.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
}

export function matchResourcePattern(pattern, resource) {
  const pat = String(pattern || '*').trim();
  const res = String(resource || '/').trim();
  if (pat === '*' || pat === '**') return true;
  if (pat === res) return true;
  if (pat.endsWith('*')) {
    const prefix = pat.slice(0, -1);
    return res.startsWith(prefix);
  }
  return false;
}

export class RateLimiterEngine {
  constructor(initialState = {}) {
    this.tokenBuckets = new Map(Object.entries(initialState.tokenBuckets || {}));
    this.slidingWindows = new Map(Object.entries(initialState.slidingWindows || {}));
    this.fixedWindows = new Map(Object.entries(initialState.fixedWindows || {}));
    this.concurrencyLeases = new Map(Object.entries(initialState.concurrencyLeases || {}));
  }

  exportState() {
    return {
      tokenBuckets: Object.fromEntries(this.tokenBuckets),
      slidingWindows: Object.fromEntries(this.slidingWindows),
      fixedWindows: Object.fromEntries(this.fixedWindows),
      concurrencyLeases: Object.fromEntries(this.concurrencyLeases)
    };
  }

  resetKey(keyPrefix = null) {
    if (!keyPrefix) {
      this.tokenBuckets.clear();
      this.slidingWindows.clear();
      this.fixedWindows.clear();
      this.concurrencyLeases.clear();
      return;
    }
    for (const map of [this.tokenBuckets, this.slidingWindows, this.fixedWindows, this.concurrencyLeases]) {
      for (const key of map.keys()) {
        if (key.includes(keyPrefix)) map.delete(key);
      }
    }
  }

  _buildStateKey(policy, tenantId, identifier, resource) {
    const keyTarget = identifier || tenantId || 'anonymous';
    const resKey = policy.resourcePattern === '*' ? '*' : policy.resourcePattern;
    return `${policy.id}::${tenantId || '*'}::${keyTarget}::${resKey}`;
  }

  _evalTokenBucket(policy, stateKey, cost, nowMs, dryRun) {
    const capacity = policy.burst || policy.limit;
    const refillPerMs = (policy.refillPerSec || policy.limit / policy.windowSec) / 1000;
    const existing = this.tokenBuckets.get(stateKey);
    const prevTokens = existing ? existing.tokens : capacity;
    const prevMs = existing ? existing.lastRefillMs : nowMs;
    const elapsedMs = Math.max(0, nowMs - prevMs);
    const refilled = Math.min(capacity, prevTokens + elapsedMs * refillPerMs);

    const allowed = refilled >= cost;
    const newTokens = allowed ? refilled - cost : refilled;

    if (!dryRun) {
      this.tokenBuckets.set(stateKey, {
        tokens: newTokens,
        lastRefillMs: nowMs
      });
    }

    const remaining = Math.max(0, Math.floor(newTokens));
    const deficit = allowed ? 0 : Math.max(0, cost - refilled);
    const retryAfterSec = allowed ? 0 : Math.max(1, Math.ceil(deficit / (refillPerMs * 1000)));
    const fullRefillSec = Math.ceil((capacity - newTokens) / (refillPerMs * 1000));

    return {
      policyId: policy.id,
      policyName: policy.name,
      algorithm: 'token_bucket',
      allowed,
      limit: capacity,
      remaining,
      cost,
      windowSec: policy.windowSec,
      resetAfterSec: allowed ? Math.max(0, fullRefillSec) : retryAfterSec,
      retryAfterSec,
      stateKey,
      previousState: existing ? { ...existing } : null
    };
  }

  _evalSlidingWindow(policy, stateKey, cost, nowMs, dryRun) {
    const windowMs = policy.windowSec * 1000;
    const currentBucketId = Math.floor(nowMs / windowMs);
    const elapsedInBucket = nowMs - currentBucketId * windowMs;
    const prevWeight = Math.max(0, (windowMs - elapsedInBucket) / windowMs);

    const existing = this.slidingWindows.get(stateKey);
    let prevCount = 0;
    let currCount = 0;

    if (existing) {
      if (existing.bucketId === currentBucketId) {
        prevCount = existing.prevCount;
        currCount = existing.currCount;
      } else if (existing.bucketId === currentBucketId - 1) {
        prevCount = existing.currCount;
        currCount = 0;
      }
    }

    const effectiveCount = prevCount * prevWeight + currCount;
    const allowed = effectiveCount + cost <= policy.limit;
    const nextCurrCount = allowed ? currCount + cost : currCount;
    const nextEffective = prevCount * prevWeight + nextCurrCount;

    if (!dryRun) {
      this.slidingWindows.set(stateKey, {
        bucketId: currentBucketId,
        prevCount,
        currCount: nextCurrCount,
        updatedAtMs: nowMs
      });
    }

    const remaining = Math.max(0, Math.floor(policy.limit - nextEffective));
    const msUntilNextBucket = Math.max(1, (currentBucketId + 1) * windowMs - nowMs);
    let retryAfterSec = 0;
    if (!allowed) {
      if (prevCount > 0 && currCount + cost <= policy.limit) {
        const neededWeight = (policy.limit - currCount - cost) / prevCount;
        const targetElapsed = windowMs * (1 - Math.max(0, neededWeight));
        const waitMs = Math.max(1000, targetElapsed - elapsedInBucket);
        retryAfterSec = Math.max(1, Math.ceil(waitMs / 1000));
      } else {
        retryAfterSec = Math.max(1, Math.ceil(msUntilNextBucket / 1000));
      }
    }

    return {
      policyId: policy.id,
      policyName: policy.name,
      algorithm: 'sliding_window',
      allowed,
      limit: policy.limit,
      remaining,
      cost,
      windowSec: policy.windowSec,
      resetAfterSec: Math.max(1, Math.ceil(msUntilNextBucket / 1000)),
      retryAfterSec,
      stateKey,
      previousState: existing ? { ...existing } : null
    };
  }

  _evalFixedWindow(policy, stateKey, cost, nowMs, dryRun) {
    const windowMs = policy.windowSec * 1000;
    const currentBucketId = Math.floor(nowMs / windowMs);
    const existing = this.fixedWindows.get(stateKey);
    const currCount = existing && existing.bucketId === currentBucketId ? existing.count : 0;

    const allowed = currCount + cost <= policy.limit;
    const nextCount = allowed ? currCount + cost : currCount;

    if (!dryRun) {
      this.fixedWindows.set(stateKey, {
        bucketId: currentBucketId,
        count: nextCount,
        updatedAtMs: nowMs
      });
    }

    const remaining = Math.max(0, Math.floor(policy.limit - nextCount));
    const msUntilReset = Math.max(1, (currentBucketId + 1) * windowMs - nowMs);
    const resetAfterSec = Math.max(1, Math.ceil(msUntilReset / 1000));

    return {
      policyId: policy.id,
      policyName: policy.name,
      algorithm: 'fixed_window',
      allowed,
      limit: policy.limit,
      remaining,
      cost,
      windowSec: policy.windowSec,
      resetAfterSec,
      retryAfterSec: allowed ? 0 : resetAfterSec,
      stateKey,
      previousState: existing ? { ...existing } : null
    };
  }

  _evalConcurrency(policy, stateKey, cost, nowMs, dryRun, leaseId = null) {
    const existing = this.concurrencyLeases.get(stateKey) || {};
    const active = {};
    for (const [lid, lease] of Object.entries(existing)) {
      if (lease.expiresAtMs > nowMs) {
        active[lid] = lease;
      }
    }

    const inFlight = Object.values(active).reduce((sum, l) => sum + (l.cost || 1), 0);
    const allowed = inFlight + cost <= policy.limit;
    const assignedLeaseId = allowed ? (leaseId || `lse_${crypto.randomBytes(8).toString('hex')}`) : null;

    if (!dryRun) {
      const nextMap = { ...active };
      if (allowed) {
        nextMap[assignedLeaseId] = {
          cost,
          acquiredAtMs: nowMs,
          expiresAtMs: nowMs + (policy.leaseTtlSec || 60) * 1000
        };
      }
      this.concurrencyLeases.set(stateKey, nextMap);
    }

    const nextInFlight = allowed ? inFlight + cost : inFlight;
    const earliestExpiryMs = Object.values(active).reduce(
      (min, l) => Math.min(min, l.expiresAtMs),
      nowMs + (policy.leaseTtlSec || 60) * 1000
    );
    const resetAfterSec = Math.max(1, Math.ceil((earliestExpiryMs - nowMs) / 1000));

    return {
      policyId: policy.id,
      policyName: policy.name,
      algorithm: 'concurrency',
      allowed,
      limit: policy.limit,
      remaining: Math.max(0, Math.floor(policy.limit - nextInFlight)),
      cost,
      windowSec: policy.leaseTtlSec || 60,
      resetAfterSec,
      retryAfterSec: allowed ? 0 : Math.min(5, resetAfterSec),
      leaseId: assignedLeaseId,
      stateKey,
      previousState: existing ? JSON.parse(JSON.stringify(existing)) : null
    };
  }

  releaseConcurrencyLease(leaseId) {
    if (!leaseId) return { released: false, reason: 'Missing leaseId' };
    for (const [stateKey, leases] of this.concurrencyLeases.entries()) {
      if (leases && Object.prototype.hasOwnProperty.call(leases, leaseId)) {
        const removed = leases[leaseId];
        delete leases[leaseId];
        this.concurrencyLeases.set(stateKey, leases);
        return { released: true, leaseId, stateKey, cost: removed.cost };
      }
    }
    return { released: false, reason: 'Lease not found or already released' };
  }

  _rollback(evaluations) {
    for (const ev of evaluations) {
      if (!ev.stateKey) continue;
      let map;
      if (ev.algorithm === 'token_bucket') map = this.tokenBuckets;
      else if (ev.algorithm === 'sliding_window') map = this.slidingWindows;
      else if (ev.algorithm === 'fixed_window') map = this.fixedWindows;
      else if (ev.algorithm === 'concurrency') map = this.concurrencyLeases;
      if (!map) continue;

      if (ev.previousState === null) {
        map.delete(ev.stateKey);
      } else {
        map.set(ev.stateKey, ev.previousState);
      }
    }
  }

  /**
   * Atomically evaluate all applicable policies for a request.
   * If any policy rejects, mutations from earlier policies are rolled back so
   * blocked requests never burn quota on sibling policies.
   */
  evaluate({
    policies,
    tenantId,
    identifier = null,
    resource = '/',
    cost = 1,
    nowMs = Date.now(),
    dryRun = false,
    leaseId = null
  }) {
    const baseCost = Math.max(1, Number(cost) || 1);
    const activePolicies = (policies || [])
      .filter((p) => p.enabled !== false && matchResourcePattern(p.resourcePattern, resource))
      .sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));

    if (activePolicies.length === 0) {
      return {
        allowed: true,
        matchedPolicies: 0,
        limitingPolicy: null,
        evaluations: [],
        leaseIds: [],
        headers: {
          'RateLimit-Policy': 'unlimited'
        }
      };
    }

    const evaluations = [];
    let blockedEval = null;

    for (const policy of activePolicies) {
      const effectiveCost = Math.max(1, Math.round(baseCost * (policy.costMultiplier || 1)));
      const stateKey = this._buildStateKey(policy, tenantId, identifier, resource);
      let res;
      if (policy.algorithm === 'token_bucket') {
        res = this._evalTokenBucket(policy, stateKey, effectiveCost, nowMs, dryRun);
      } else if (policy.algorithm === 'fixed_window') {
        res = this._evalFixedWindow(policy, stateKey, effectiveCost, nowMs, dryRun);
      } else if (policy.algorithm === 'concurrency') {
        res = this._evalConcurrency(policy, stateKey, effectiveCost, nowMs, dryRun, leaseId);
      } else {
        res = this._evalSlidingWindow(policy, stateKey, effectiveCost, nowMs, dryRun);
      }
      evaluations.push(res);
      if (!res.allowed && !blockedEval) {
        blockedEval = res;
      }
    }

    // Atomic all-or-nothing rollback on rejection
    if (blockedEval && !dryRun) {
      this._rollback(evaluations);
    }

    // Pick the strictest (most constraining) policy for IETF RateLimit headers
    const primary = blockedEval || evaluations.reduce((strictest, curr) => {
      if (!strictest) return curr;
      const ratioCurr = curr.remaining / Math.max(1, curr.limit);
      const ratioBest = strictest.remaining / Math.max(1, strictest.limit);
      return ratioCurr < ratioBest ? curr : strictest;
    }, null);

    const policyHeader = evaluations
      .map((e) => `${e.limit};w=${e.windowSec};comment="${e.algorithm}"`)
      .join(', ');

    const headers = {
      'RateLimit-Limit': String(primary.limit),
      'RateLimit-Remaining': String(primary.remaining),
      'RateLimit-Reset': String(primary.resetAfterSec),
      'RateLimit-Policy': policyHeader,
      'X-RateLimit-Limit': String(primary.limit),
      'X-RateLimit-Remaining': String(primary.remaining),
      'X-RateLimit-Reset': String(Math.floor(nowMs / 1000) + primary.resetAfterSec)
    };

    if (blockedEval) {
      headers['Retry-After'] = String(blockedEval.retryAfterSec);
    }

    const leaseIds = blockedEval
      ? []
      : evaluations.filter((e) => e.leaseId).map((e) => e.leaseId);

    return {
      allowed: !blockedEval,
      matchedPolicies: activePolicies.length,
      limitingPolicy: {
        policyId: primary.policyId,
        policyName: primary.policyName,
        algorithm: primary.algorithm,
        limit: primary.limit,
        remaining: primary.remaining,
        resetAfterSec: primary.resetAfterSec,
        retryAfterSec: primary.retryAfterSec
      },
      leaseIds,
      evaluations: evaluations.map(({ previousState, ...pub }) => pub),
      headers
    };
  }
}
