'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class BreachForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || process.env.BREACHFORGE_URL || 'http://127.0.0.1:3941').replace(/\/+$/, '');
    this.apiKey = options.apiKey || process.env.BREACHFORGE_API_KEY || '';
    this.timeoutMs = Number(options.timeoutMs) || 8000;
  }

  async _request(method, pathname, body = undefined, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (this.apiKey && !opts.skipAuth) {
      headers['X-API-Key'] = this.apiKey;
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${pathname}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      const buf = Buffer.from(await res.arrayBuffer());
      const contentType = res.headers.get('content-type') || '';
      const isJson = contentType.includes('application/json');
      const parsed = isJson && buf.length > 0 ? JSON.parse(buf.toString('utf8')) : null;
      if (!res.ok) {
        const msg = (parsed && (parsed.message || parsed.error)) || `HTTP_${res.status}`;
        const err = new Error(msg);
        err.statusCode = res.status;
        err.code = (parsed && parsed.error) || `HTTP_${res.status}`;
        err.details = parsed;
        throw err;
      }
      if (opts.rawBuffer) return buf;
      if (isJson) return parsed;
      // Preserve leading UTF-8 BOM (0xEF 0xBB 0xBF -> \uFEFF) by decoding directly from Buffer
      return buf.toString('utf8');
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/health', undefined, { skipAuth: true });
  }

  getJwks() {
    return this._request('GET', '/.well-known/breachforge-keys.json', undefined, { skipAuth: true });
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  listJurisdictions() {
    return this._request('GET', '/api/jurisdictions');
  }

  simulateRisk(payload) {
    return this._request('POST', '/api/risk/simulate', payload);
  }

  listIncidents(status = null) {
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    return this._request('GET', `/api/incidents${qs}`);
  }

  createIncident(payload) {
    return this._request('POST', '/api/incidents', payload);
  }

  getIncident(incidentId) {
    return this._request('GET', `/api/incidents/${encodeURIComponent(incidentId)}`);
  }

  reassessIncident(incidentId, payload) {
    return this._request('PATCH', `/api/incidents/${encodeURIComponent(incidentId)}/reassess`, payload);
  }

  appendTimeline(incidentId, payload) {
    return this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/timeline`, payload);
  }

  proposeNonReportable(incidentId, payload) {
    return this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/non-reportable/propose`, payload);
  }

  approveNonReportable(incidentId, payload = {}) {
    return this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/non-reportable/approve`, payload);
  }

  fileRegulatorNotification(incidentId, payload) {
    return this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/filings`, payload);
  }

  recordSubjectNoticeBatch(incidentId, payload) {
    return this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/subject-notices`, payload);
  }

  addForensicEvidence(incidentId, payload) {
    return this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/evidence`, payload);
  }

  transferCustody(evidenceId, payload) {
    return this._request('POST', `/api/evidence/${encodeURIComponent(evidenceId)}/transfer`, payload);
  }

  decryptEvidence(evidenceId, purpose = 'SDK authorized review') {
    return this._request('POST', `/api/evidence/${encodeURIComponent(evidenceId)}/decrypt`, { purpose });
  }

  issueCounselPortal(incidentId, payload) {
    return this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/portals`, payload);
  }

  revokeCounselPortal(portalId) {
    return this._request('POST', `/api/portals/${encodeURIComponent(portalId)}/revoke`, {});
  }

  getPosture() {
    return this._request('GET', '/api/compliance/posture');
  }

  evaluateReadinessGate(incidentId = null) {
    const qs = incidentId ? `?incidentId=${encodeURIComponent(incidentId)}` : '';
    return this._request('GET', `/api/compliance/readiness-gate${qs}`);
  }

  certifyPosture() {
    return this._request('POST', '/api/compliance/certify', {});
  }

  runGovernanceSweep(force = false) {
    return this._request('POST', '/api/compliance/sweep', { force });
  }

  exportIncidentDossierHtml(incidentId) {
    return this._request('GET', `/api/incidents/${encodeURIComponent(incidentId)}/dossier.html`);
  }

  exportIncidentFilingBundle(incidentId) {
    return this._request('GET', `/api/incidents/${encodeURIComponent(incidentId)}/filing-bundle.json`);
  }

  exportRegisterHtml() {
    return this._request('GET', '/api/exports/register.html');
  }

  exportIncidentsCsv() {
    return this._request('GET', '/api/exports/incidents.csv');
  }

  exportDeadlinesCsv() {
    return this._request('GET', '/api/exports/deadlines.csv');
  }

  exportCustodyCsv() {
    return this._request('GET', '/api/exports/custody.csv');
  }

  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }
}

function verifyCertificateOffline(certificateString, jwks, expectedTyp = null) {
  return verifyEd25519Certificate(certificateString, jwks, expectedTyp);
}

function requireBreachReadinessGate(client, incidentId = null, options = {}) {
  const failClosed = options.failClosed !== false;
  return async function breachForgeGateMiddleware(req, res, next) {
    try {
      const gate = await client.evaluateReadinessGate(incidentId);
      req.breachForgeGate = gate;
      if (!gate.allowed) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({
          error: 'BREACH_READINESS_GATE_BLOCKED',
          scope: gate.scope,
          readinessScore: gate.readinessScore,
          blockers: gate.blockers
        }));
        return;
      }
      return next();
    } catch (err) {
      if (!failClosed) return next();
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'BREACH_READINESS_GATE_UNAVAILABLE', message: err.message }));
    }
  };
}

function breachForgeWebhookMiddleware(secret, options = {}) {
  const toleranceSec = Number(options.toleranceSec) || 300;
  return function verifyBreachForgeWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.breachForgeWebhook = check;
    return next();
  };
}

module.exports = {
  BreachForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireBreachReadinessGate,
  breachForgeWebhookMiddleware
};
