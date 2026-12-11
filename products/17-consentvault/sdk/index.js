import { verifyWebhookSignature } from '../src/security.js';
import { verifyConsentReceipt } from '../src/consent-engine.js';

export { verifyWebhookSignature, verifyConsentReceipt };

export class ConsentVaultClient {
  constructor({ baseUrl = 'http://127.0.0.1:4017', apiKey, timeoutMs = 10000 } = {}) {
    if (!apiKey) throw new Error('ConsentVaultClient requires apiKey');
    this.baseUrl = String(baseUrl).replace(/\/$/, '');
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
    this._cachedKeys = null;
  }

  async _request(method, endpoint, body = null, extraHeaders = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers = {
        Authorization: `Bearer ${this.apiKey}`,
        Accept: 'application/json',
        ...extraHeaders
      };
      const init = { method, headers, signal: controller.signal };
      if (body !== null && method !== 'GET' && method !== 'HEAD') {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      const res = await fetch(`${this.baseUrl}${endpoint}`, init);
      const text = await res.text();
      let data;
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { raw: text };
      }
      if (!res.ok) {
        const err = new Error(data.error || `ConsentVault HTTP ${res.status}`);
        err.statusCode = res.status;
        err.data = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/health');
  }

  async getPublicKeys({ refresh = false } = {}) {
    if (this._cachedKeys && !refresh) return this._cachedKeys;
    const res = await fetch(`${this.baseUrl}/.well-known/consentvault-keys.json`);
    if (!res.ok) throw new Error(`Failed to fetch public keys: HTTP ${res.status}`);
    const data = await res.json();
    this._cachedKeys = data.keys || [];
    return this._cachedKeys;
  }

  listSites() {
    return this._request('GET', '/api/sites');
  }

  createSite(site) {
    return this._request('POST', '/api/sites', site);
  }

  publishPolicy(siteId, policy) {
    return this._request('POST', `/api/sites/${encodeURIComponent(siteId)}/policies`, policy);
  }

  recordConsent(payload, { gpcHeader = false } = {}) {
    const headers = gpcHeader ? { 'Sec-GPC': '1' } : {};
    return this._request('POST', '/api/consents', payload, headers);
  }

  evaluateConsent(payload, { gpcHeader = false } = {}) {
    const headers = gpcHeader ? { 'Sec-GPC': '1' } : {};
    return this._request('POST', '/api/consents/evaluate', payload, headers);
  }

  verifyReceiptOnline({ receiptId = null, receipt = null } = {}) {
    return this._request('POST', '/api/receipts/verify', { receiptId, receipt });
  }

  async verifyReceiptOffline(receipt, publicKeys = null) {
    const keys = publicKeys || (await this.getPublicKeys());
    return verifyConsentReceipt(receipt, keys);
  }

  createDsar(dsar) {
    return this._request('POST', '/api/dsars', dsar);
  }

  listDsars(query = {}) {
    const params = new URLSearchParams();
    if (query.siteId) params.set('siteId', query.siteId);
    if (query.status) params.set('status', query.status);
    const qs = params.toString() ? `?${params.toString()}` : '';
    return this._request('GET', `/api/dsars${qs}`);
  }

  verifyDsar(dsarId, code) {
    return this._request('POST', `/api/dsars/${encodeURIComponent(dsarId)}/verify`, { code });
  }

  updateDsar(dsarId, patch) {
    return this._request('PATCH', `/api/dsars/${encodeURIComponent(dsarId)}`, patch);
  }

  createPortalLink(siteId, subjectId, ttlSec = 86400 * 7) {
    return this._request('POST', '/api/portal-links', { siteId, subjectId, ttlSec });
  }

  revokePortalLink(jti) {
    return this._request('POST', '/api/portal-links/revoke', { jti });
  }

  getAnalytics(siteId = null) {
    const qs = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this._request('GET', `/api/analytics${qs}`);
  }

  verifyAudit() {
    return this._request('GET', '/api/audit/verify');
  }
}

export function consentGuardMiddleware(client, { siteId, requiredCategory = 'analytics', subjectExtractor = null, enforceBlock = true } = {}) {
  return async function consentVaultExpressMiddleware(req, res, next) {
    try {
      const subjectId = typeof subjectExtractor === 'function'
        ? subjectExtractor(req)
        : (req.headers['x-subject-id'] || req.user?.id || '');
      const gpcActive = String(req.headers['sec-gpc'] || '').trim() === '1';
      const result = await client.evaluateConsent({
        siteId,
        subjectId,
        country: req.headers['x-country-code'] || '',
        gpcActive
      }, { gpcHeader: gpcActive });

      const permitted = Boolean(result.evaluation?.effectiveCategories?.[requiredCategory]);
      req.consentEvaluation = result.evaluation;
      req.consentPermitted = permitted;

      if (enforceBlock && !permitted) {
        res.statusCode = 403;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({
          error: `Consent required for category '${requiredCategory}'`,
          code: 'CONSENT_REQUIRED',
          gpcDetected: Boolean(result.evaluation?.gpcDetected),
          shouldPrompt: Boolean(result.evaluation?.shouldPrompt)
        }));
        return;
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}

export function webhookVerifierMiddleware({ secrets, toleranceSec = 300 } = {}) {
  return function verifyConsentVaultWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sig = req.headers['x-consentvault-signature'];
    const ts = req.headers['x-consentvault-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid ConsentVault webhook signature', reason: check.reason }));
      return;
    }
    req.consentVaultWebhook = check;
    next();
  };
}
