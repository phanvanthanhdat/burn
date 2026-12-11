import { verifyWebhookSignature } from '../src/security.js';

/**
 * Official RateShield Node.js SDK + Express/HTTP Rate-Limit & Credit Gate Middleware
 * Zero dependencies — uses native Node 18+ fetch.
 */

export class RateShieldClient {
  constructor({ baseUrl = 'http://127.0.0.1:4110', apiKey = '', timeoutMs = 5000 } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = String(apiKey || '');
    this.timeoutMs = timeoutMs;
  }

  async _request(method, route, body = null, extraHeaders = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers = {
        'Content-Type': 'application/json',
        ...extraHeaders
      };
      if (this.apiKey) headers['x-api-key'] = this.apiKey;

      const res = await fetch(`${this.baseUrl}${route}`, {
        method,
        headers,
        body: body !== null ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { raw: text };
      }

      if (!res.ok && res.status !== 402 && res.status !== 429) {
        const err = new Error(data?.error || `RateShield HTTP ${res.status}`);
        err.status = res.status;
        err.body = data;
        throw err;
      }
      return { status: res.status, data, headers: Object.fromEntries(res.headers.entries()) };
    } finally {
      clearTimeout(timer);
    }
  }

  async health() {
    return (await this._request('GET', '/api/health')).data;
  }

  async check({ tenantId, identifier = null, resource = '/', cost = 1, requireCredits = 0, deductCredits = false, dryRun = false, idempotencyKey = null }) {
    const hdrs = idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {};
    const { data } = await this._request(
      'POST',
      '/api/check',
      { tenantId, identifier, resource, cost, requireCredits, deductCredits, dryRun, idempotencyKey },
      hdrs
    );
    return data;
  }

  async checkBatch(items) {
    const { data } = await this._request('POST', '/api/check/batch', { items });
    return data;
  }

  async releaseLease(leaseId) {
    const { data } = await this._request('POST', '/api/concurrency/release', { leaseId });
    return data;
  }

  async meter({ tenantId, metric, quantity, idempotencyKey = null, debitWallet = true, metadata = {} }) {
    const hdrs = idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {};
    const { data } = await this._request(
      'POST',
      '/api/meter',
      { tenantId, metric, quantity, idempotencyKey, debitWallet, metadata },
      hdrs
    );
    return data;
  }

  async meterBatch(events) {
    const { data } = await this._request('POST', '/api/meter/batch', { events });
    return data;
  }

  async getWallet(tenantId) {
    const { data } = await this._request('GET', `/api/wallets/${encodeURIComponent(tenantId)}`);
    return data.wallet;
  }

  async grantCredits({ tenantId, credits, source = 'paid', expiresAt = null, idempotencyKey = null, reference = null, description = '' }) {
    const { data } = await this._request('POST', `/api/wallets/${encodeURIComponent(tenantId)}/grant`, {
      credits,
      source,
      expiresAt,
      idempotencyKey,
      reference,
      description
    });
    return data;
  }

  async debitCredits({ tenantId, credits, idempotencyKey = null, reference = null, description = '' }) {
    const { data } = await this._request('POST', `/api/wallets/${encodeURIComponent(tenantId)}/debit`, {
      credits,
      idempotencyKey,
      reference,
      description
    });
    return data;
  }

  async reserveCredits({ tenantId, estimatedCredits, ttlSec = 300, idempotencyKey = null, reference = null, metadata = {} }) {
    const { data } = await this._request('POST', `/api/wallets/${encodeURIComponent(tenantId)}/reserve`, {
      estimatedCredits,
      ttlSec,
      idempotencyKey,
      reference,
      metadata
    });
    return data;
  }

  async settleReservation({ tenantId, reservationId, actualCredits, description = '' }) {
    const { data } = await this._request(
      'POST',
      `/api/wallets/${encodeURIComponent(tenantId)}/reservations/${encodeURIComponent(reservationId)}/settle`,
      { actualCredits, description }
    );
    return data;
  }

  async releaseReservation({ tenantId, reservationId, reason = '' }) {
    const { data } = await this._request(
      'POST',
      `/api/wallets/${encodeURIComponent(tenantId)}/reservations/${encodeURIComponent(reservationId)}/release`,
      { reason }
    );
    return data;
  }

  /**
   * Two-phase AI inference helper:
   * 1) Reserves `estimatedCredits` up front
   * 2) Runs `fn(reservation)` which returns `{ result, actualCredits }`
   * 3) Settles exact `actualCredits` (auto-refunding unused credits) OR releases full hold if `fn` throws!
   */
  async withCreditReservation({ tenantId, estimatedCredits, ttlSec = 300, idempotencyKey = null, reference = null }, fn) {
    const hold = await this.reserveCredits({ tenantId, estimatedCredits, ttlSec, idempotencyKey, reference });
    if (!hold.allowed) {
      const err = new Error(hold.reason || 'Insufficient credits to reserve');
      err.code = 'INSUFFICIENT_CREDITS';
      err.wallet = hold.wallet;
      throw err;
    }

    const reservationId = hold.reservation.id;
    try {
      const outcome = await fn(hold.reservation);
      const actualCredits = outcome && typeof outcome === 'object' && 'actualCredits' in outcome
        ? Number(outcome.actualCredits)
        : estimatedCredits;
      const settlement = await this.settleReservation({ tenantId, reservationId, actualCredits });
      return {
        result: outcome && typeof outcome === 'object' && 'result' in outcome ? outcome.result : outcome,
        reservation: settlement.reservation,
        wallet: settlement.wallet
      };
    } catch (err) {
      try {
        await this.releaseReservation({ tenantId, reservationId, reason: `Auto-released on error: ${err?.message || 'unknown'}` });
      } catch {
        // best-effort release
      }
      throw err;
    }
  }

  async verifyLedger() {
    const { data } = await this._request('GET', '/api/ledger/verify');
    return data;
  }

  async mintPortalToken({ tenantId, ttlSec = 3600, allowExport = true, brandingName = '', accentColor = '' }) {
    const { data } = await this._request('POST', '/api/portal/tokens', {
      tenantId,
      ttlSec,
      allowExport,
      brandingName,
      accentColor
    });
    return data;
  }

  static verifyWebhookSignature(bodyString, signatureHeader, timestampHeader, secrets, options = {}) {
    return verifyWebhookSignature(bodyString, signatureHeader, timestampHeader, secrets, options);
  }
}

/**
 * Drop-in Express / Connect / Node HTTP Middleware
 * Evaluates RateShield policies, forwards IETF RateLimit-* headers, enforces 429 / 402 blocks,
 * automatically releases concurrency leases on `res.on('finish')`, and supports fail-open resilience.
 */
export function rateShieldMiddleware(options = {}) {
  const client = options.client instanceof RateShieldClient
    ? options.client
    : new RateShieldClient({ baseUrl: options.baseUrl, apiKey: options.apiKey, timeoutMs: options.timeoutMs || 2500 });

  const getTenantId = options.getTenantId || ((req) => req.headers['x-tenant-id'] || 'default');
  const getIdentifier = options.getIdentifier || ((req) => req.headers['x-forwarded-for'] || req.socket?.remoteAddress || null);
  const getResource = options.getResource || ((req) => (req.url || '/').split('?')[0]);
  const getCost = options.getCost || (() => 1);
  const getRequiredCredits = options.getRequiredCredits || (() => 0);
  const deductCredits = Boolean(options.deductCredits);
  const failOpen = options.failOpen !== false;

  return async function rateShieldHandler(req, res, next) {
    try {
      const tenantId = String(getTenantId(req) || 'default');
      const identifier = getIdentifier(req);
      const resource = String(getResource(req) || '/');
      const cost = Number(getCost(req)) || 1;
      const requireCredits = Number(getRequiredCredits(req)) || 0;

      const decision = await client.check({
        tenantId,
        identifier,
        resource,
        cost,
        requireCredits,
        deductCredits
      });

      if (decision.headers && typeof decision.headers === 'object') {
        for (const [k, v] of Object.entries(decision.headers)) {
          res.setHeader(k, v);
        }
      }

      if (!decision.allowed) {
        const status = decision.httpStatusRecommended || (decision.code === 'INSUFFICIENT_CREDITS' ? 402 : 429);
        res.statusCode = status;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({
          error: decision.code === 'INSUFFICIENT_CREDITS' ? 'Payment Required — Credit wallet depleted' : 'Too Many Requests',
          code: decision.code || 'RATE_LIMIT_EXCEEDED',
          retryAfterSec: decision.limitingPolicy?.retryAfterSec || null
        }));
        return;
      }

      // Auto-release any acquired concurrency leases when response finishes
      if (Array.isArray(decision.leaseIds) && decision.leaseIds.length > 0) {
        const cleanup = () => {
          for (const lid of decision.leaseIds) {
            client.releaseLease(lid).catch(() => {});
          }
        };
        res.once('finish', cleanup);
        res.once('close', cleanup);
      }

      req.rateShield = decision;
      return next();
    } catch (err) {
      if (failOpen) {
        req.rateShieldError = err;
        return next();
      }
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'RateShield unavailable (fail-closed mode)' }));
    }
  };
}

export default RateShieldClient;
