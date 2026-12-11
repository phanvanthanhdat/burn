import { verifyWebhookSignatureHeader } from '../src/security.js';

export { verifyWebhookSignatureHeader as verifyWebhookSignature };

export class FormVaultClient {
  constructor({ baseUrl = 'http://127.0.0.1:3210', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async request(method, pathname, { body = undefined, headers = {}, raw = false } = {}) {
    const reqHeaders = {
      Accept: 'application/json',
      ...headers
    };
    if (this.apiKey && !reqHeaders.Authorization) {
      reqHeaders.Authorization = `Bearer ${this.apiKey}`;
    }
    let payload;
    if (body !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const resp = await fetch(`${this.baseUrl}${pathname}`, {
      method,
      headers: reqHeaders,
      body: payload
    });
    if (raw) {
      const buf = Buffer.from(await resp.arrayBuffer());
      if (!resp.ok) {
        const err = new Error(`FormVault HTTP ${resp.status}`);
        err.statusCode = resp.status;
        throw err;
      }
      return { status: resp.status, headers: resp.headers, buffer: buf };
    }
    const text = await resp.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { raw: text };
    }
    if (!resp.ok) {
      const err = new Error((json && json.error) || `FormVault HTTP ${resp.status}`);
      err.statusCode = resp.status;
      err.code = json && json.code;
      err.details = json && json.details;
      throw err;
    }
    return json;
  }

  health() {
    return this.request('GET', '/api/health');
  }

  overview() {
    return this.request('GET', '/api/overview');
  }

  listForms() {
    return this.request('GET', '/api/forms');
  }

  createForm(payload) {
    return this.request('POST', '/api/forms', { body: payload });
  }

  updateForm(formId, payload) {
    return this.request('PUT', `/api/forms/${encodeURIComponent(formId)}`, { body: payload });
  }

  getRenderToken(formKey) {
    return this.request('GET', `/f/${encodeURIComponent(formKey)}/token`);
  }

  submitPublic(formKey, payload, { origin = null } = {}) {
    const headers = origin ? { Origin: origin } : {};
    return this.request('POST', `/f/${encodeURIComponent(formKey)}`, { body: payload, headers });
  }

  listSubmissions({ formId, status, verdict, q, decrypt = true } = {}) {
    const params = new URLSearchParams();
    if (formId) params.set('formId', formId);
    if (status) params.set('status', status);
    if (verdict) params.set('verdict', verdict);
    if (q) params.set('q', q);
    if (decrypt) params.set('decrypt', 'true');
    const qs = params.toString() ? `?${params.toString()}` : '';
    return this.request('GET', `/api/submissions${qs}`);
  }

  getSubmission(submissionId) {
    return this.request('GET', `/api/submissions/${encodeURIComponent(submissionId)}`);
  }

  updateSubmission(submissionId, payload) {
    return this.request('PATCH', `/api/submissions/${encodeURIComponent(submissionId)}`, { body: payload });
  }

  reclassifySubmission(submissionId, verdict) {
    return this.request('POST', `/api/submissions/${encodeURIComponent(submissionId)}/reclassify`, {
      body: { verdict }
    });
  }

  shredSubmissionPii(submissionId, reason = 'gdpr_erasure') {
    return this.request('POST', `/api/submissions/${encodeURIComponent(submissionId)}/shred-pii`, {
      body: { reason }
    });
  }

  listWorkflows() {
    return this.request('GET', '/api/workflows');
  }

  createWorkflow(payload) {
    return this.request('POST', '/api/workflows', { body: payload });
  }

  simulateWorkflows(formId, payload, utm = {}) {
    return this.request('POST', '/api/workflows/simulate', { body: { formId, payload, utm } });
  }

  deleteWorkflow(ruleId) {
    return this.request('DELETE', `/api/workflows/${encodeURIComponent(ruleId)}`);
  }

  issuePortalLink({ formId, clientLabel, pin, ttlSeconds, canUpdateStatus = true, canExportCsv = true }) {
    return this.request('POST', '/api/portal/link', {
      body: { formId, clientLabel, pin, ttlSeconds, canUpdateStatus, canExportCsv }
    });
  }

  revokePortalToken(jti, reason = 'manual_revoke') {
    return this.request('POST', '/api/portal/revoke', { body: { jti, reason } });
  }

  listKeys() {
    return this.request('GET', '/api/keys');
  }

  rotateVaultKey() {
    return this.request('POST', '/api/keys/rotate', { body: {} });
  }

  listTokens() {
    return this.request('GET', '/api/tokens');
  }

  createToken(payload) {
    return this.request('POST', '/api/tokens', { body: payload });
  }

  revokeToken(tokenId) {
    return this.request('POST', `/api/tokens/${encodeURIComponent(tokenId)}/revoke`, { body: {} });
  }

  listWebhooks() {
    return this.request('GET', '/api/webhooks');
  }

  createWebhook(payload) {
    return this.request('POST', '/api/webhooks', { body: payload });
  }

  rotateWebhookSecret(webhookId) {
    return this.request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate`, { body: {} });
  }

  replayWebhookDelivery(deliveryId) {
    return this.request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, { body: {} });
  }

  verifyAuditChain() {
    return this.request('GET', '/api/audit/verify');
  }

  runRetentionSweep(simulatedNow = null) {
    return this.request('POST', '/api/maintenance/sweep', {
      body: simulatedNow ? { simulatedNow } : {}
    });
  }

  exportSubmissionsCsv(formId = null) {
    const qs = formId ? `?formId=${encodeURIComponent(formId)}` : '';
    return this.request('GET', `/api/exports/submissions.csv${qs}`, { raw: true });
  }
}

export function webhookVerifierMiddleware({ secrets, toleranceSec = 300 } = {}) {
  return (req, res, next) => {
    const sigHeader = req.headers && req.headers['x-formvault-signature'];
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : Buffer.isBuffer(req.rawBody)
        ? req.rawBody.toString('utf8')
        : typeof req.body === 'string'
          ? req.body
          : JSON.stringify(req.body || {});
    const check = verifyWebhookSignatureHeader(rawBody, sigHeader, secrets, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid FormVault webhook signature', reason: check.reason }));
      return;
    }
    req.formVaultWebhook = { verified: true, timestamp: check.timestamp };
    if (typeof next === 'function') next();
  };
}

export function formProxyMiddleware({ baseUrl, formKey }) {
  const client = new FormVaultClient({ baseUrl });
  return async (req, res) => {
    try {
      const payload = req.body || {};
      const out = await client.submitPublic(formKey, payload, { origin: req.headers?.origin || null });
      res.statusCode = 201;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(out));
    } catch (err) {
      res.statusCode = err.statusCode || 500;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: err.message, code: err.code || 'PROXY_ERROR', details: err.details }));
    }
  };
}
