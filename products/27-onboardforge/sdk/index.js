'use strict';

const crypto = require('node:crypto');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { verifyMilestoneCertificate } = require('../src/security');

class OnboardForgeClient {
  constructor({ baseUrl, apiKey }) {
    if (!baseUrl) throw new Error('baseUrl is required');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
  }

  async _request(method, endpoint, body = null, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (this.apiKey && !headers['X-API-Key'] && !headers['X-Portal-Token']) {
      headers['X-API-Key'] = this.apiKey;
    }
    const opts = { method, headers };
    if (body !== null && body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${endpoint}`, opts);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const err = new Error((typeof data === 'object' && data.error) || `HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = typeof data === 'object' ? data.code : 'HTTP_ERROR';
      err.data = data;
      throw err;
    }
    return data;
  }

  health() {
    return this._request('GET', '/health');
  }

  fetchJwks() {
    return this._request('GET', '/.well-known/onboardforge-keys.json');
  }

  listWorkspaces() {
    return this._request('GET', '/api/workspaces');
  }

  listPlaybooks(workspaceId) {
    const qs = workspaceId ? `?workspaceId=${encodeURIComponent(workspaceId)}` : '';
    return this._request('GET', `/api/playbooks${qs}`);
  }

  createPlaybook(payload) {
    return this._request('POST', '/api/playbooks', payload);
  }

  listPlans(workspaceId) {
    const qs = workspaceId ? `?workspaceId=${encodeURIComponent(workspaceId)}` : '';
    return this._request('GET', `/api/plans${qs}`);
  }

  createPlan(payload) {
    return this._request('POST', '/api/plans', payload);
  }

  getPlan(planId) {
    return this._request('GET', `/api/plans/${encodeURIComponent(planId)}`);
  }

  updatePlan(planId, payload) {
    return this._request('PATCH', `/api/plans/${encodeURIComponent(planId)}`, payload);
  }

  updateTask(planId, taskId, payload) {
    return this._request('PATCH', `/api/plans/${encodeURIComponent(planId)}/tasks/${encodeURIComponent(taskId)}`, payload);
  }

  submitIntake(planId, taskId, values, autoComplete = true) {
    return this._request('POST', `/api/plans/${encodeURIComponent(planId)}/tasks/${encodeURIComponent(taskId)}/intake`, {
      values,
      autoComplete
    });
  }

  cascadeDueDates(planId, taskId, newDueDate, cascadeMode = 'push_only') {
    return this._request('POST', `/api/plans/${encodeURIComponent(planId)}/tasks/${encodeURIComponent(taskId)}/cascade`, {
      newDueDate,
      cascadeMode
    });
  }

  signOffMilestone(planId, milestoneId, payload) {
    return this._request('POST', `/api/plans/${encodeURIComponent(planId)}/milestones/${encodeURIComponent(milestoneId)}/signoff`, payload);
  }

  issuePortalLink(planId, payload = {}) {
    return this._request('POST', `/api/plans/${encodeURIComponent(planId)}/portal-link`, payload);
  }

  revokePortalToken(tokenOrJti) {
    const body = String(tokenOrJti).includes('.') ? { token: tokenOrJti } : { jti: tokenOrJti };
    return this._request('POST', '/api/portal/revoke', body);
  }

  runNudgeTick(payload = {}) {
    return this._request('POST', '/api/nudges/tick', payload);
  }

  getAnalytics(workspaceId) {
    const qs = workspaceId ? `?workspaceId=${encodeURIComponent(workspaceId)}` : '';
    return this._request('GET', `/api/analytics${qs}`);
  }

  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }
}

function verifySignOffCertificateOffline(certificate, jwksOrKeys) {
  const keys = Array.isArray(jwksOrKeys) ? jwksOrKeys : jwksOrKeys?.keys || [];
  return verifyMilestoneCertificate(certificate, keys);
}

function webhookVerifierMiddleware(secret, options = {}) {
  const toleranceSec = Number(options.toleranceSec || 300);
  return function verifyOnboardForgeWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const sig = req.headers['x-onboardforge-signature'];
    const ts = req.headers['x-onboardforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secret, toleranceSec);
    if (!result.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid OnboardForge webhook signature', reason: result.reason }));
      return;
    }
    req.onboardForgeEvent = req.headers['x-onboardforge-event'] || null;
    req.onboardForgeDeliveryId = req.headers['x-onboardforge-delivery-id'] || null;
    if (typeof next === 'function') next();
  };
}

function onboardForgeWidgetMiddleware({ baseUrl, workspaceKey }) {
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
  const cleanKey = encodeURIComponent(String(workspaceKey || ''));
  return function injectOnboardForgeWidget(req, res, next) {
    res.locals = res.locals || {};
    res.locals.onboardForgeWidgetTag = (portalToken = '') => {
      const safeToken = String(portalToken || '').replace(/"/g, '&quot;');
      return `<script src="${cleanBase}/widget/${cleanKey}.js" data-portal-token="${safeToken}" defer></script>`;
    };
    if (typeof next === 'function') next();
  };
}

module.exports = {
  OnboardForgeClient,
  verifyWebhookSignature,
  verifySignOffCertificateOffline,
  webhookVerifierMiddleware,
  onboardForgeWidgetMiddleware,
  crypto
};
