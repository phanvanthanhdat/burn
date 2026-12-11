'use strict';

const crypto = require('node:crypto');
const { verifyCertificateOffline } = require('../src/security');

class CSDDDForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3095').replace(/\/+$/, '');
    this.role = options.role || 'ADMIN';
    this.actorId = options.actorId || 'sdk_client';
    this.memberStateScope = options.memberStateScope || null;
  }

  async request(method, reqPath, body) {
    const headers = {
      'x-role': this.role,
      'x-actor-id': this.actorId,
    };
    if (this.memberStateScope) headers['x-member-state-scope'] = this.memberStateScope;
    const init = { method, headers };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${reqPath}`, init);
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(parsed.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = parsed.code;
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  health() {
    return this.request('GET', '/api/health');
  }

  jwks() {
    return this.request('GET', '/.well-known/csdddforge-keys.json');
  }

  overview() {
    return this.request('GET', '/api/overview');
  }

  evaluateGate(entityId, supplierId) {
    const qs = new URLSearchParams({ entityId });
    if (supplierId) qs.set('supplierId', supplierId);
    return this.request('GET', `/api/csddd-gate?${qs.toString()}`);
  }

  registerSupplier(input) {
    return this.request('POST', '/api/suppliers', input);
  }

  registerImpact(input) {
    return this.request('POST', '/api/impacts', input);
  }

  verifyImpact(impactId, input = {}) {
    return this.request('POST', `/api/impacts/${encodeURIComponent(impactId)}/verify`, input);
  }

  certifyClimatePlan(planId) {
    return this.request('POST', `/api/climate-plans/${encodeURIComponent(planId)}/certify`, {});
  }

  sealStatement(statementId) {
    return this.request('POST', `/api/statements/${encodeURIComponent(statementId)}/seal`, {});
  }

  runRadar(force = false) {
    return this.request('POST', '/api/radar/run', { force });
  }
}

function verifyRemediationCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CSDD1', jwks);
}

function verifyStatementCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CSST1', jwks);
}

function verifyClimatePlanCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CSCT1', jwks);
}

function verifyWaiverCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CSWA1', jwks);
}

function verifyPostureCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CSPS1', jwks);
}

function requireCsdddCompliant(options = {}) {
  const client = options.client || new CSDDDForgeClient(options);
  const resolveTarget =
    options.resolveTarget ||
    ((req) => ({
      entityId: req.headers['x-csddd-entity-id'] || options.entityId,
      supplierId: req.headers['x-csddd-supplier-id'] || options.supplierId || null,
    }));

  return async function csdddComplianceMiddleware(req, res, next) {
    try {
      const target = resolveTarget(req);
      const gate = await client.evaluateGate(target.entityId, target.supplierId);
      if (gate.decision !== 'PASS') {
        const isFrozen = gate.blockers.some((b) =>
          b.code === 'SUPERVISORY_FREEZE_ACTIVE' || b.code === 'MEMBER_STATE_FREEZE_ACTIVE'
        );
        return res.status(isFrozen ? 423 : 451).json({
          error: 'EU CSDDD / LkSG compliance gate blocked supplier/procurement action',
          code: isFrozen ? 'SUPERVISORY_FREEZE_ACTIVE' : 'CSDDD_COMPLIANCE_BLOCKED',
          gate,
        });
      }
      req.csdddGate = gate;
      return next();
    } catch (err) {
      return res.status(err.status || 502).json({
        error: err.message,
        code: err.code || 'CSDDD_GATE_UNAVAILABLE',
      });
    }
  };
}

function verifyWebhookSignature(rawBody, signatureHeader, secrets = []) {
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  const parts = Object.fromEntries(
    String(signatureHeader || '')
      .split(',')
      .map((kv) => kv.split('='))
      .filter((pair) => pair.length === 2)
  );
  if (!parts.t || (!parts.v1 && !parts.v1_prev)) return false;
  const sigCandidates = [parts.v1, parts.v1_prev].filter(Boolean);
  for (const secret of secretList) {
    const expected = crypto
      .createHmac('sha256', secret)
      .update(`${parts.t}.${rawBody}`)
      .digest('hex');
    const expBuf = Buffer.from(expected, 'hex');
    for (const candidate of sigCandidates) {
      if (!/^[0-9a-f]+$/i.test(candidate)) continue;
      const candBuf = Buffer.from(candidate, 'hex');
      if (candBuf.length === expBuf.length && crypto.timingSafeEqual(candBuf, expBuf)) {
        return true;
      }
    }
  }
  return false;
}

function csdddForgeWebhookMiddleware(options = {}) {
  const getSecrets = typeof options.secrets === 'function' ? options.secrets : () => options.secrets || [];
  return function webhookVerify(req, res, next) {
    const sig = req.headers['x-csdddforge-signature'] || '';
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    if (!verifyWebhookSignature(rawBody, sig, getSecrets(req))) {
      return res.status(401).json({
        error: 'Invalid CSDDDForge HMAC webhook signature',
        code: 'INVALID_WEBHOOK_SIGNATURE',
      });
    }
    return next();
  };
}

module.exports = {
  CSDDDForgeClient,
  verifyRemediationCertificate,
  verifyStatementCertificate,
  verifyClimatePlanCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireCsdddCompliant,
  verifyWebhookSignature,
  csdddForgeWebhookMiddleware,
};
