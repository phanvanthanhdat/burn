'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class SBOMForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || process.env.SBOMFORGE_URL || 'http://127.0.0.1:3940').replace(/\/+$/, '');
    this.apiKey = options.apiKey || process.env.SBOMFORGE_API_KEY || '';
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
      // Preserve leading UTF-8 BOM (0xEF 0xBB 0xBF -> \uFEFF) by decoding from Buffer directly
      return buf.toString('utf8');
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/health', undefined, { skipAuth: true });
  }

  getJwks() {
    return this._request('GET', '/.well-known/sbomforge-keys.json', undefined, { skipAuth: true });
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  getPosture() {
    return this._request('GET', '/api/compliance/posture');
  }

  listProducts() {
    return this._request('GET', '/api/products');
  }

  createProduct(payload) {
    return this._request('POST', '/api/products', payload);
  }

  evaluateReleaseGate(productId, sbomId = null) {
    const qs = sbomId ? `?sbomId=${encodeURIComponent(sbomId)}` : '';
    return this._request('GET', `/api/products/${encodeURIComponent(productId)}/release-gate${qs}`);
  }

  ingestSbom(payload) {
    return this._request('POST', '/api/sboms/ingest', payload);
  }

  getSbom(sbomId) {
    return this._request('GET', `/api/sboms/${encodeURIComponent(sbomId)}`);
  }

  diffSboms(fromSbomId, toSbomId) {
    return this._request('GET', `/api/sboms/diff?from=${encodeURIComponent(fromSbomId)}&to=${encodeURIComponent(toSbomId)}`);
  }

  attestSbom(sbomId, payload = {}) {
    return this._request('POST', `/api/sboms/${encodeURIComponent(sbomId)}/attest`, payload);
  }

  exportSbom(sbomId, format = 'cyclonedx') {
    return this._request('GET', `/api/sboms/${encodeURIComponent(sbomId)}/export/${encodeURIComponent(format)}`);
  }

  requestLicenseWaiver(payload) {
    return this._request('POST', '/api/license-waivers', payload);
  }

  decideLicenseWaiver(waiverId, payload) {
    return this._request('POST', `/api/license-waivers/${encodeURIComponent(waiverId)}/decision`, payload);
  }

  ingestVulnerability(payload) {
    return this._request('POST', '/api/vulnerabilities', payload);
  }

  createVex(payload) {
    return this._request('POST', '/api/vex', payload);
  }

  sealVex(vexId, payload = {}) {
    return this._request('POST', `/api/vex/${encodeURIComponent(vexId)}/seal`, payload);
  }

  exportOpenVex(productId = null) {
    const qs = productId ? `?productId=${encodeURIComponent(productId)}` : '';
    return this._request('GET', `/api/vex/openvex.json${qs}`);
  }

  exportComponentsCsv(sbomId = null) {
    const qs = sbomId ? `?sbomId=${encodeURIComponent(sbomId)}` : '';
    return this._request('GET', `/api/exports/components.csv${qs}`);
  }

  exportDossierHtml() {
    return this._request('GET', '/api/exports/dossier.html');
  }

  certifyPosture() {
    return this._request('POST', '/api/compliance/certify', {});
  }

  runGovernanceSweep(force = false) {
    return this._request('POST', '/api/compliance/sweep', { force });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }
}

function verifyCertificateOffline(certificateString, jwks, expectedTyp = null) {
  return verifyEd25519Certificate(certificateString, jwks, expectedTyp);
}

function requireSupplyChainGate(client, productId, options = {}) {
  const failClosed = options.failClosed !== false;
  return async function sbomForgeGateMiddleware(req, res, next) {
    try {
      const gate = await client.evaluateReleaseGate(productId);
      req.sbomForgeGate = gate;
      if (!gate.allowed) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({
          error: 'SUPPLY_CHAIN_GATE_BLOCKED',
          productId,
          releaseVersion: gate.releaseVersion,
          blockers: gate.blockers
        }));
        return;
      }
      return next();
    } catch (err) {
      if (!failClosed) return next();
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'SUPPLY_CHAIN_GATE_UNAVAILABLE', message: err.message }));
    }
  };
}

function sbomForgeWebhookMiddleware(secret, options = {}) {
  const toleranceSec = Number(options.toleranceSec) || 300;
  return function verifySbomForgeWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.sbomForgeWebhook = check;
    return next();
  };
}

module.exports = {
  SBOMForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireSupplyChainGate,
  sbomForgeWebhookMiddleware
};
