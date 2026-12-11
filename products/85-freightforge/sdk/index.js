'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

class FreightForgeClient {
  constructor({ baseUrl, apiKey }) {
    this.baseUrl = String(baseUrl || 'http://localhost:3085').replace(/\/$/, '');
    this.apiKey = apiKey || '';
  }

  async _request(method, endpoint, body = null, { raw = false } = {}) {
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    if (raw) {
      const text = Buffer.from(await res.arrayBuffer()).toString('utf8');
      if (!res.ok) {
        const err = new Error(text || `HTTP ${res.status}`);
        err.status = res.status;
        throw err;
      }
      return text;
    }
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.message || data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data.error;
      err.details = data.details;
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

  listStatutes() {
    return this._request('GET', '/api/statutes');
  }

  calculateDimNmfc(input) {
    return this._request('POST', '/api/tariffs/calc-dim-nmfc', input);
  }

  checkOsra(input) {
    return this._request('POST', '/api/tariffs/osra-check', input);
  }

  lintInvoice(input) {
    return this._request('POST', '/api/tariffs/lint-invoice', input);
  }

  createRateCard(input) {
    return this._request('POST', '/api/rate-cards', input);
  }

  registerShipment(input) {
    return this._request('POST', '/api/shipments', input);
  }

  auditInvoice(input) {
    return this._request('POST', '/api/invoices/audit', input);
  }

  certifyInvoice(invoiceId) {
    return this._request('POST', `/api/invoices/${encodeURIComponent(invoiceId)}/certify`, {});
  }

  createClaim(input) {
    return this._request('POST', '/api/claims', input);
  }

  submitClaim(claimId, opts = {}) {
    return this._request('POST', `/api/claims/${encodeURIComponent(claimId)}/submit`, opts);
  }

  resolveClaim(claimId, input) {
    return this._request('POST', `/api/claims/${encodeURIComponent(claimId)}/resolve`, input);
  }

  prepareSettlement(input) {
    return this._request('POST', '/api/settlements/prepare', input);
  }

  certifySettlement(settlementId) {
    return this._request('POST', `/api/settlements/${encodeURIComponent(settlementId)}/certify`, {});
  }

  getApReleaseGate({ invoiceId, invoiceNumber } = {}) {
    const q = new URLSearchParams();
    if (invoiceId) q.set('invoiceId', invoiceId);
    if (invoiceNumber) q.set('invoiceNumber', invoiceNumber);
    return this._request('GET', `/api/gate/ap-release?${q.toString()}`);
  }

  runRadar(opts = {}) {
    return this._request('POST', '/api/radar/run', opts);
  }

  exportInvoicesCsv() {
    return this._request('GET', '/api/exports/invoices.csv', null, { raw: true });
  }

  exportClaimDossier(claimId) {
    return this._request('GET', `/api/exports/claim-dossier/${encodeURIComponent(claimId)}`, null, { raw: true });
  }
}

function verifyAuditCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'FFAU1');
}

function verifyClaimCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'FFCL1');
}

function verifySettlementCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'FFST1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'FFWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'FFPS1');
}

function verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secret, toleranceSeconds = 300 }) {
  if (!rawBody || !timestamp || !signatureHeader || !secret) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSeconds) {
    return false;
  }
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest();
  const candidates = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));
  for (const hex of candidates) {
    const actual = Buffer.from(hex, 'hex');
    if (actual.length === expected.length && crypto.timingSafeEqual(actual, expected)) {
      return true;
    }
  }
  return false;
}

function freightForgeWebhookMiddleware({ secret, toleranceSeconds = 300 }) {
  return (req, res, next) => {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const ok = verifyWebhookSignature({
      rawBody,
      timestamp: req.headers['x-freightforge-timestamp'],
      signatureHeader: req.headers['x-freightforge-signature'],
      secret,
      toleranceSeconds,
    });
    if (!ok) {
      res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE' });
      return;
    }
    next();
  };
}

function requireFreightAuditCleared({ baseUrl, apiKey, resolveTarget }) {
  const client = new FreightForgeClient({ baseUrl, apiKey });
  return async (req, res, next) => {
    try {
      const target =
        typeof resolveTarget === 'function'
          ? resolveTarget(req)
          : {
              invoiceId: req.query?.invoiceId || req.body?.invoiceId,
              invoiceNumber: req.query?.invoiceNumber || req.body?.invoiceNumber,
            };
      const gate = await client.getApReleaseGate(target);
      req.freightForgeGate = gate;
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: 'FREIGHT_AP_RELEASE_BLOCKED',
          message: 'ERP freight invoice payment blocked until FreightForge audit, POD, and OSRA/dual-control clearance pass.',
          gate,
        });
        return;
      }
      next();
    } catch (err) {
      res.status(502).json({ error: 'FREIGHTFORGE_GATE_ERROR', message: err.message });
    }
  };
}

module.exports = {
  FreightForgeClient,
  verifyAuditCertificate,
  verifyClaimCertificate,
  verifySettlementCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  freightForgeWebhookMiddleware,
  requireFreightAuditCleared,
};
