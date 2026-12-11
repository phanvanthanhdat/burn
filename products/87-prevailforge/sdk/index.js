'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

class PrevailForgeClient {
  constructor({ baseUrl = 'http://localhost:3087', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async _request(method, route, body = null) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${route}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = text;
    try {
      data = JSON.parse(text);
    } catch {
      // plain text response
    }
    if (!res.ok) {
      const err = new Error(data?.message || `PrevailForge HTTP ${res.status}`);
      err.status = res.status;
      err.code = data?.error || 'REQUEST_FAILED';
      err.data = data;
      throw err;
    }
    return data;
  }

  getHealth() {
    return this._request('GET', '/api/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  listProjects() {
    return this._request('GET', '/api/projects');
  }

  listPayrolls(projectId = '') {
    const q = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
    return this._request('GET', `/api/payrolls${q}`);
  }

  submitPayroll(payload) {
    return this._request('POST', '/api/payrolls', payload);
  }

  recordRestitution(payrollId, payload) {
    return this._request('POST', `/api/payrolls/${encodeURIComponent(payrollId)}/restitution`, payload);
  }

  certifyPayroll(payrollId) {
    return this._request('POST', `/api/payrolls/${encodeURIComponent(payrollId)}/certify`, {});
  }

  calculateAnnualizedFringe(payload) {
    return this._request('POST', '/api/calculators/annualize-fringe', payload);
  }

  calculateWageLine(payload) {
    return this._request('POST', '/api/calculators/wage-line', payload);
  }

  calculateIraCure(payload) {
    return this._request('POST', '/api/calculators/ira-cure', payload);
  }

  getComplianceGate({ projectId, projectCode, subcontractorId, requireIraPwa } = {}) {
    const params = new URLSearchParams();
    if (projectId) params.set('projectId', projectId);
    if (projectCode) params.set('projectCode', projectCode);
    if (subcontractorId) params.set('subcontractorId', subcontractorId);
    if (requireIraPwa !== undefined) params.set('requireIraPwa', String(requireIraPwa));
    return this._request('GET', `/api/gate/compliance?${params.toString()}`);
  }

  verifyCertificateOnline(token, expectedPrefix = null) {
    return this._request('POST', '/api/certificates/verify', { token, expectedPrefix });
  }
}

function verifyWageCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'PFWG1');
}

function verifyPayrollCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'PFPR1');
}

function verifyIraCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'PFAP1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'PFWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'PFPS1');
}

function verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secrets, toleranceSeconds = 300 }) {
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  if (secretList.length === 0 || !signatureHeader || !timestamp) {
    return { valid: false, reason: 'MISSING_SIGNATURE_INPUTS' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - Number(timestamp)) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const receivedSigs = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));

  for (const sec of secretList) {
    const expected = crypto.createHmac('sha256', sec).update(`${timestamp}.${rawBody}`).digest('hex');
    const expBuf = Buffer.from(expected, 'hex');
    for (const got of receivedSigs) {
      if (!/^[0-9a-f]+$/i.test(got)) continue;
      const gotBuf = Buffer.from(got, 'hex');
      if (gotBuf.length === expBuf.length && crypto.timingSafeEqual(gotBuf, expBuf)) {
        return { valid: true };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function prevailForgeWebhookMiddleware({ secrets, toleranceSeconds = 300 } = {}) {
  return (req, res, next) => {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const timestamp = req.headers['x-prevailforge-timestamp'];
    const signatureHeader = req.headers['x-prevailforge-signature'];
    const result = verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secrets, toleranceSeconds });
    if (!result.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: result.reason }));
      return;
    }
    next();
  };
}

function requirePrevailingWageCleared({ client, getProjectQuery } = {}) {
  return async (req, res, next) => {
    try {
      const q = typeof getProjectQuery === 'function' ? getProjectQuery(req) : req.query || {};
      const gate = await client.getComplianceGate(q);
      req.prevailForgeGate = gate;
      if (gate.decision !== 'PASS') {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            error: 'PREVAILING_WAGE_GATE_BLOCKED',
            decision: gate.decision,
            projectCode: gate.projectCode,
            blockers: gate.blockers,
          })
        );
        return;
      }
      next();
    } catch (err) {
      res.statusCode = err.status || 502;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: err.code || 'GATE_CHECK_ERROR', message: err.message }));
    }
  };
}

module.exports = {
  PrevailForgeClient,
  verifyWageCertificate,
  verifyPayrollCertificate,
  verifyIraCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  prevailForgeWebhookMiddleware,
  requirePrevailingWageCleared,
};
