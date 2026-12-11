'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  FTL_CATEGORIES,
  BIG_9_ALLERGENS,
  computeGs1CheckDigit,
  validateGtin14,
  validateSscc18,
  validateGln13,
  validateFdaFfrn,
  validateDunsNumber,
  validateTlc,
  classifyFoodProduct,
  validateCteKdeEvent,
  traceLotGenealogy,
  scanLabelForUndeclaredAllergens,
  evaluateHaccpCcp,
  evaluateRecallClock,
  computeRecallExposure,
  scanFoodTextForPii,
} = require('../src/fsma-engine');

class FSMAForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3107').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
  }

  async request(method, routePath, body) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${routePath}`, init);
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      const err = new Error((json && json.message) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = json && json.error;
      err.body = json;
      throw err;
    }
    return json;
  }

  health() {
    return this.request('GET', '/api/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }

  listProducts() {
    return this.request('GET', '/api/products');
  }

  createProduct(payload) {
    return this.request('POST', '/api/products', payload);
  }

  getReleaseGate(productId) {
    return this.request('GET', `/api/products/${encodeURIComponent(productId)}/release-gate`);
  }

  certifyTraceabilityPlan(productId, payload) {
    return this.request('POST', `/api/products/${encodeURIComponent(productId)}/certify`, payload);
  }

  recordCteEvent(payload) {
    return this.request('POST', '/api/cte-events', payload);
  }

  traceLot(tlc) {
    return this.request('GET', `/api/lots/${encodeURIComponent(tlc)}/trace`);
  }

  certifyLotRelease(tlc, payload) {
    return this.request('POST', `/api/lots/${encodeURIComponent(tlc)}/certify`, payload);
  }

  getFdaSortableJson(params = {}) {
    const qs = new URLSearchParams();
    if (params.productId) qs.set('productId', params.productId);
    if (params.tlc) qs.set('tlc', params.tlc);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request('GET', `/api/fda-sortable${suffix}`);
  }

  getEu178Dossier(productId) {
    return this.request('GET', `/api/products/${encodeURIComponent(productId)}/eu-178`);
  }

  recordCcpCheck(payload) {
    return this.request('POST', '/api/ccp-checks', payload);
  }

  dispositionCcp(ccpId, payload) {
    return this.request('POST', `/api/ccp-checks/${encodeURIComponent(ccpId)}/disposition`, payload);
  }

  registerFsvpSupplier(payload) {
    return this.request('POST', '/api/fsvp-suppliers', payload);
  }

  approveFsvpSupplier(supplierId, payload) {
    return this.request('POST', `/api/fsvp-suppliers/${encodeURIComponent(supplierId)}/approve`, payload);
  }

  createRecall(payload) {
    return this.request('POST', '/api/recalls', payload);
  }

  closeRecall(recallId, payload) {
    return this.request('POST', `/api/recalls/${encodeURIComponent(recallId)}/close`, payload);
  }

  runPostureRadar(force = false) {
    return this.request('POST', '/api/radar/run', { force });
  }
}

// 8 Offline Ed25519 Certificate Verifiers
const verifyTraceabilityPlanCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'FSTP1', jwks);
const verifyLotReleaseCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'FSLT1', jwks);
const verifyCcpDispositionCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'FSCP1', jwks);
const verifyFsvpApprovalCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'FSFV1', jwks);
const verifyRecallClosureCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'FSRC1', jwks);
const verifyMockRecallCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'FSMR1', jwks);
const verifyWaiverCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'FSWA1', jwks);
const verifyPostureCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'FSPS1', jwks);

function requireLotCleared(options = {}) {
  const client = new FSMAForgeClient({
    baseUrl: options.baseUrl,
    apiKey: options.apiKey,
  });
  return async function fsmaGateMiddleware(req, res, next) {
    try {
      const productId =
        typeof options.resolveProductId === 'function'
          ? options.resolveProductId(req)
          : options.productId ||
            (req.params && req.params.productId) ||
            (req.headers && req.headers['x-product-id']);
      const gate = await client.getReleaseGate(productId);
      req.fsmaGate = gate;
      if (gate.freezeActive || gate.decision === 'FROZEN') {
        res.status(423).json({
          error: 'INSPECTION_FREEZE_ACTIVE',
          message: 'Shipment blocked: FDA / EU Food Safety Inspection Freeze active',
          gate,
        });
        return;
      }
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: 'FSMA_RELEASE_GATE_BLOCKED',
          message: 'Food lot blocked from commercial shipment under FDA FSMA 204 / HACCP gate',
          gate,
        });
        return;
      }
      next();
    } catch (err) {
      res.status(err.status || 503).json({
        error: err.code || 'FSMA_GATE_UNAVAILABLE',
        message: err.message,
      });
    }
  };
}

function fsmaForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyFsmaWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : typeof req.body === 'string'
          ? req.body
          : JSON.stringify(req.body || {});
    const sig = req.headers['x-fsmaforge-signature'];
    const ts = req.headers['x-fsmaforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!check.valid) {
      res.status(401).json({
        error: 'INVALID_WEBHOOK_SIGNATURE',
        reason: check.reason,
      });
      return;
    }
    req.fsmaWebhookVerified = check;
    next();
  };
}

module.exports = {
  FSMAForgeClient,
  verifyTraceabilityPlanCertificate,
  verifyLotReleaseCertificate,
  verifyCcpDispositionCertificate,
  verifyFsvpApprovalCertificate,
  verifyRecallClosureCertificate,
  verifyMockRecallCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireLotCleared,
  fsmaForgeWebhookMiddleware,
  verifyWebhookSignature,
  FTL_CATEGORIES,
  BIG_9_ALLERGENS,
  computeGs1CheckDigit,
  validateGtin14,
  validateSscc18,
  validateGln13,
  validateFdaFfrn,
  validateDunsNumber,
  validateTlc,
  classifyFoodProduct,
  validateCteKdeEvent,
  traceLotGenealogy,
  scanLabelForUndeclaredAllergens,
  evaluateHaccpCcp,
  evaluateRecallClock,
  computeRecallExposure,
  scanFoodTextForPii,
};
