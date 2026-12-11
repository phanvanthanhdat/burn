'use strict';

const crypto = require('node:crypto');
const { verifyCertificateToken } = require('../src/security');

class PayrollForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3079').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
  }

  async request(method, pathStr, body = null) {
    const headers = { 'Accept': 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const init = { method, headers };
    if (body !== null && body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${pathStr}`, init);
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
    return { status: res.status, ok: res.ok, data: json, headers: res.headers };
  }

  health() { return this.request('GET', '/api/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this.request('GET', '/api/overview'); }
  listContractors() { return this.request('GET', '/api/contractors'); }
  createContractor(payload) { return this.request('POST', '/api/contractors', payload); }
  lintContract(payload) { return this.request('POST', '/api/misclass/lint-contract', payload); }
  simulateMisclass(payload) { return this.request('POST', '/api/misclass/simulate', payload); }
  createAssessment(payload) { return this.request('POST', '/api/misclass/assessments', payload); }
  certifyAssessment(id, decisionNote = '') { return this.request('POST', `/api/misclass/assessments/${encodeURIComponent(id)}/certify`, { decisionNote }); }
  submitTaxForm(contractorId, payload) { return this.request('POST', `/api/contractors/${encodeURIComponent(contractorId)}/tax-form`, payload); }
  calcWithholding(payload) { return this.request('POST', '/api/tax/calc-withholding', payload); }
  get1099Summary(taxYear = 2026) { return this.request('GET', `/api/tax/1099-summary?taxYear=${encodeURIComponent(taxYear)}`); }
  prepareTaxFiling(payload) { return this.request('POST', '/api/tax/filings', payload); }
  certifyTaxFiling(id) { return this.request('POST', `/api/tax/filings/${encodeURIComponent(id)}/certify`, {}); }
  ingestInvoice(payload) { return this.request('POST', '/api/invoices', payload); }
  createPayoutBatch(payload) { return this.request('POST', '/api/payouts/batches', payload); }
  certifyPayoutBatch(id) { return this.request('POST', `/api/payouts/batches/${encodeURIComponent(id)}/certify`, {}); }
  checkPayoutGate(contractorId, period = null) {
    const q = new URLSearchParams({ contractorId });
    if (period) q.set('period', period);
    return this.request('GET', `/api/payouts/gate?${q.toString()}`);
  }
  runRadarSweep(payload = {}) { return this.request('POST', '/api/radar/sweep', payload); }
  verifyCertOnline(token, expectedPrefix = null) { return this.request('POST', '/api/certs/verify', { token, expectedPrefix }); }
}

// Offline Ed25519 Certificate Verifiers
function verifyMisclassCert(token, jwks) { return verifyCertificateToken(token, jwks, 'PFMC1'); }
function verifyPayoutCert(token, jwks) { return verifyCertificateToken(token, jwks, 'PFPY1'); }
function verify1099Cert(token, jwks) { return verifyCertificateToken(token, jwks, 'PF1099'); }
function verifyWaiverCert(token, jwks) { return verifyCertificateToken(token, jwks, 'PFWA1'); }
function verifyPostureCert(token, jwks) { return verifyCertificateToken(token, jwks, 'PFPS1'); }

// Express ERP / Bank Disbursement Compliance Gate Middleware (HTTP 451 on BLOCK)
function requireContractorPayoutCleared({ client, getContractorId, getPeriod } = {}) {
  if (!client) throw new Error('PayrollForgeClient instance is required');
  return async function payrollForgeGateMiddleware(req, res, next) {
    try {
      const contractorId = getContractorId
        ? getContractorId(req)
        : (req.body?.contractorId || req.query?.contractorId || req.params?.contractorId);
      const period = getPeriod ? getPeriod(req) : (req.body?.period || req.query?.period || null);
      if (!contractorId) {
        return res.status(400).json({ error: 'CONTRACTOR_ID_REQUIRED' });
      }
      const result = await client.checkPayoutGate(contractorId, period);
      if (result.status === 200 && result.data && result.data.cleared) {
        req.contractorPayoutGate = result.data;
        return next();
      }
      return res.status(451).json({
        error: 'CONTRACTOR_PAYOUT_GATE_BLOCKED',
        gate: result.data,
      });
    } catch (err) {
      return res.status(502).json({ error: 'PAYROLLFORGE_GATE_UNAVAILABLE', message: err.message });
    }
  };
}

// Dual-Secret HMAC-SHA256 Webhook Verifier Middleware
function verifyWebhookSignatureHeader(secrets, timestamp, rawBody, signatureHeader) {
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  const sigTokens = String(signatureHeader || '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));

  for (const secret of secretList) {
    const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
    const expBuf = Buffer.from(expected, 'utf8');
    for (const candidate of sigTokens) {
      const candBuf = Buffer.from(candidate, 'utf8');
      if (expBuf.length === candBuf.length && crypto.timingSafeEqual(expBuf, candBuf)) {
        return true;
      }
    }
  }
  return false;
}

function payrollForgeWebhookMiddleware({ secrets, toleranceSeconds = 300 } = {}) {
  return function verifyPayrollForgeWebhook(req, res, next) {
    const ts = req.headers['x-payrollforge-timestamp'];
    const sig = req.headers['x-payrollforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    if (!ts || !sig) {
      return res.status(401).json({ error: 'MISSING_WEBHOOK_SIGNATURE' });
    }
    const age = Math.abs(Math.floor(Date.now() / 1000) - Number(ts));
    if (!Number.isFinite(age) || age > toleranceSeconds) {
      return res.status(401).json({ error: 'WEBHOOK_TIMESTAMP_OUT_OF_RANGE' });
    }
    if (!verifyWebhookSignatureHeader(secrets, ts, rawBody, sig)) {
      return res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE' });
    }
    return next();
  };
}

module.exports = {
  PayrollForgeClient,
  verifyMisclassCert,
  verifyPayoutCert,
  verify1099Cert,
  verifyWaiverCert,
  verifyPostureCert,
  requireContractorPayoutCleared,
  verifyWebhookSignatureHeader,
  payrollForgeWebhookMiddleware,
};
