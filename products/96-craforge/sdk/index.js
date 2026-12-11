'use strict';

const crypto = require('node:crypto');
const { verifyCertificateOffline } = require('../src/security');

class CRAForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3096').replace(/\/+$/, '');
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
    return this.request('GET', '/.well-known/craforge-keys.json');
  }

  overview() {
    return this.request('GET', '/api/overview');
  }

  evaluateGate(productId, releaseId) {
    const qs = new URLSearchParams({ productId });
    if (releaseId) qs.set('releaseId', releaseId);
    return this.request('GET', `/api/cra-gate?${qs.toString()}`);
  }

  registerProduct(input) {
    return this.request('POST', '/api/products', input);
  }

  createAssessment(input) {
    return this.request('POST', '/api/assessments', input);
  }

  verifyAssessment(assessmentId, input = {}) {
    return this.request('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/verify`, input);
  }

  registerRelease(input) {
    return this.request('POST', '/api/releases', input);
  }

  sealReleaseDoc(releaseId, input = {}) {
    return this.request('POST', `/api/releases/${encodeURIComponent(releaseId)}/seal`, input);
  }

  openEnisaReport(input) {
    return this.request('POST', '/api/enisa-reports', input);
  }

  runRadar(force = false) {
    return this.request('POST', '/api/radar/run', { force });
  }
}

function verifyAnnex1Certificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CRAS1', jwks);
}

function verifyDocCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CRDC1', jwks);
}

function verifyEnisaReportCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CREN1', jwks);
}

function verifyWaiverCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CRWA1', jwks);
}

function verifyPostureCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'CRPS1', jwks);
}

function requireCraCompliant(options = {}) {
  const client = options.client || new CRAForgeClient(options);
  const resolveTarget =
    options.resolveTarget ||
    ((req) => ({
      productId: req.headers['x-cra-product-id'] || options.productId,
      releaseId: req.headers['x-cra-release-id'] || options.releaseId || null,
    }));

  return async function craComplianceMiddleware(req, res, next) {
    try {
      const target = resolveTarget(req);
      const gate = await client.evaluateGate(target.productId, target.releaseId);
      if (gate.decision !== 'PASS') {
        const isFrozen = gate.blockers.some(
          (b) => b.code === 'MSA_FREEZE_ACTIVE' || b.code === 'MEMBER_STATE_FREEZE_ACTIVE'
        );
        return res.status(isFrozen ? 423 : 451).json({
          error: 'EU Cyber Resilience Act (EU 2024/2847) compliance gate blocked market placement/release',
          code: isFrozen ? 'MSA_FREEZE_ACTIVE' : 'CRA_COMPLIANCE_BLOCKED',
          gate,
        });
      }
      req.craGate = gate;
      return next();
    } catch (err) {
      return res.status(err.status || 502).json({
        error: err.message,
        code: err.code || 'CRA_GATE_UNAVAILABLE',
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

function craForgeWebhookMiddleware(options = {}) {
  const getSecrets = typeof options.secrets === 'function' ? options.secrets : () => options.secrets || [];
  return function webhookVerify(req, res, next) {
    const sig = req.headers['x-craforge-signature'] || '';
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    if (!verifyWebhookSignature(rawBody, sig, getSecrets(req))) {
      return res.status(401).json({
        error: 'Invalid CRAForge HMAC webhook signature',
        code: 'INVALID_WEBHOOK_SIGNATURE',
      });
    }
    return next();
  };
}

module.exports = {
  CRAForgeClient,
  verifyAnnex1Certificate,
  verifyDocCertificate,
  verifyEnisaReportCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireCraCompliant,
  verifyWebhookSignature,
  craForgeWebhookMiddleware,
};
