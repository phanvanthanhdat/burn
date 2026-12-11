import crypto from 'node:crypto';
import { canonicalJson, verifyWebhookSignature } from '../src/security.js';

export class BillingForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3018', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = String(apiKey);
  }

  async _request(method, route, body = null) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${route}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(parsed?.error || `BillingForge HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = parsed?.code || 'HTTP_ERROR';
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  health() { return this._request('GET', '/api/health'); }
  getJwks() { return this._request('GET', '/.well-known/billingforge-keys.json'); }
  getAnalytics() { return this._request('GET', '/api/analytics'); }

  listPlans() { return this._request('GET', '/api/plans'); }
  createPlan(input) { return this._request('POST', '/api/plans', input); }

  listCoupons() { return this._request('GET', '/api/coupons'); }
  createCoupon(input) { return this._request('POST', '/api/coupons', input); }

  listCustomers() { return this._request('GET', '/api/customers'); }
  createCustomer(input) { return this._request('POST', '/api/customers', input); }
  createPortalLink(customerId, ttlMinutes = 1440) {
    return this._request('POST', `/api/customers/${encodeURIComponent(customerId)}/portal-link`, { ttlMinutes });
  }
  getEntitlements(customerId) {
    return this._request('GET', `/api/customers/${encodeURIComponent(customerId)}/entitlements`);
  }

  listSubscriptions() { return this._request('GET', '/api/subscriptions'); }
  createSubscription(input) { return this._request('POST', '/api/subscriptions', input); }
  previewProration(subscriptionId, input) {
    return this._request('POST', `/api/subscriptions/${encodeURIComponent(subscriptionId)}/proration-preview`, input);
  }
  changeSubscription(subscriptionId, input) {
    return this._request('POST', `/api/subscriptions/${encodeURIComponent(subscriptionId)}/change`, input);
  }
  cancelSubscription(subscriptionId, atPeriodEnd = true) {
    return this._request('POST', `/api/subscriptions/${encodeURIComponent(subscriptionId)}/cancel`, { atPeriodEnd });
  }
  pauseSubscription(subscriptionId) {
    return this._request('POST', `/api/subscriptions/${encodeURIComponent(subscriptionId)}/pause`, {});
  }
  resumeSubscription(subscriptionId) {
    return this._request('POST', `/api/subscriptions/${encodeURIComponent(subscriptionId)}/resume`, {});
  }

  recordUsage(input) { return this._request('POST', '/api/usage', input); }
  runBillingTick(nowIso = null) { return this._request('POST', '/api/billing/tick', nowIso ? { nowIso } : {}); }

  listInvoices() { return this._request('GET', '/api/invoices'); }
  payInvoice(invoiceId, input = {}) {
    return this._request('POST', `/api/invoices/${encodeURIComponent(invoiceId)}/pay`, input);
  }
  failInvoicePayment(invoiceId, input = {}) {
    return this._request('POST', `/api/invoices/${encodeURIComponent(invoiceId)}/fail-payment`, input);
  }
  issueCreditNote(invoiceId, input = {}) {
    return this._request('POST', `/api/invoices/${encodeURIComponent(invoiceId)}/credit-note`, input);
  }
  verifyInvoice(invoiceId) {
    return this._request('GET', `/api/invoices/${encodeURIComponent(invoiceId)}/verify`);
  }

  getDunning() { return this._request('GET', '/api/dunning'); }
  updateDunningPolicy(patch) { return this._request('PUT', '/api/dunning/policy', patch); }
  runDunningTick(input = {}) { return this._request('POST', '/api/dunning/tick', input); }

  getRevRec() { return this._request('GET', '/api/revrec'); }
  recognizeRevenue(asOfDate) { return this._request('POST', '/api/revrec/recognize', { asOfDate }); }

  getAudit() { return this._request('GET', '/api/audit'); }
}

// =========================================================================
// Offline Ed25519 Invoice Receipt Verification (Zero Network Calls)
// =========================================================================
export function verifyInvoiceReceiptOffline(receipt, publicKeyOrJwks) {
  if (!receipt || !receipt.payload || !receipt.signature) {
    return { valid: false, reason: 'Invalid receipt structure' };
  }
  let publicKeyObj = null;
  if (typeof publicKeyOrJwks === 'string') {
    publicKeyObj = crypto.createPublicKey(publicKeyOrJwks);
  } else if (publicKeyOrJwks && Array.isArray(publicKeyOrJwks.keys)) {
    const matched = publicKeyOrJwks.keys.find((k) => (k.keyId || k.kid) === receipt.keyId);
    if (!matched) return { valid: false, reason: `Key ${receipt.keyId} not found in JWKS` };
    publicKeyObj = matched.publicKeyPem
      ? crypto.createPublicKey(matched.publicKeyPem)
      : crypto.createPublicKey({ key: matched, format: 'jwk' });
  } else {
    return { valid: false, reason: 'Provide PEM string or JWKS object' };
  }

  try {
    const canonical = canonicalJson(receipt.payload);
    const sigBuf = Buffer.from(String(receipt.signature), 'base64url');
    const valid = crypto.verify(null, Buffer.from(canonical, 'utf8'), publicKeyObj, sigBuf);
    return { valid, keyId: receipt.keyId, reason: valid ? null : 'Signature verification failed' };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

// =========================================================================
// Express/HTTP Entitlement Guard Middleware (Enforces Active Subscription)
// =========================================================================
export function entitlementGuardMiddleware({
  client,
  requiredFeature = null,
  allowPastDueGrace = true,
  extractCustomerId = (req) => req.headers['x-customer-id'] || req.customerId
} = {}) {
  return async function billingForgeEntitlementGuard(req, res, next) {
    try {
      const customerId = extractCustomerId(req);
      if (!customerId) {
        res.statusCode = 401;
        return res.end(JSON.stringify({ error: 'Missing customer identifier', code: 'CUSTOMER_ID_REQUIRED' }));
      }
      const ent = await client.getEntitlements(customerId);
      const allowedStatuses = allowPastDueGrace ? ['active', 'trialing', 'past_due'] : ['active', 'trialing'];
      const hasValidStatus = (ent.statuses || []).some((s) => allowedStatuses.includes(s));
      const hasFeature = !requiredFeature || (ent.entitlements || []).includes(requiredFeature);

      if (!hasValidStatus || !hasFeature) {
        res.statusCode = 402;
        res.setHeader?.('Content-Type', 'application/json');
        return res.end(JSON.stringify({
          error: !hasValidStatus ? 'Active subscription required' : `Plan missing required entitlement: ${requiredFeature}`,
          code: 'PAYMENT_REQUIRED',
          customerId,
          entitlements: ent.entitlements
        }));
      }
      req.billingEntitlements = ent;
      return next();
    } catch (err) {
      res.statusCode = err.statusCode || 503;
      return res.end(JSON.stringify({ error: err.message, code: 'ENTITLEMENT_CHECK_FAILED' }));
    }
  };
}

// =========================================================================
// Express/HTTP Dual-Secret HMAC-SHA256 Webhook Verifier Middleware
// =========================================================================
export function webhookVerifierMiddleware({ secrets, toleranceSec = 300 } = {}) {
  return function billingForgeWebhookVerifier(req, res, next) {
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : JSON.stringify(req.body || {}));
    const sig = req.headers['x-billingforge-signature'];
    const ts = req.headers['x-billingforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader?.('Content-Type', 'application/json');
      return res.end(JSON.stringify({ error: check.reason, code: 'INVALID_WEBHOOK_SIGNATURE' }));
    }
    req.billingForgeWebhook = check;
    return next();
  };
}
