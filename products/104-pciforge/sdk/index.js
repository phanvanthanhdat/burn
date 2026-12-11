'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { verifyCertificateOffline } = require('../src/security');

function httpRequestJson(baseUrl, pathStr, options = {}) {
  return new Promise((resolve, reject) => {
    const urlObj = new URL(pathStr, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);
    const transport = urlObj.protocol === 'https:' ? https : http;
    const bodyStr = options.body !== undefined ? JSON.stringify(options.body) : null;
    const headers = {
      Accept: 'application/json',
      ...(options.apiKey ? { 'X-API-Key': options.apiKey } : {}),
      ...(bodyStr ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(bodyStr) } : {}),
      ...(options.headers || {}),
    };

    const req = transport.request(
      {
        hostname: urlObj.hostname,
        port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
        path: urlObj.pathname + urlObj.search,
        method: options.method || 'GET',
        headers,
        timeout: options.timeoutMs || 8000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let parsed = raw;
          if ((res.headers['content-type'] || '').includes('application/json')) {
            try {
              parsed = JSON.parse(raw);
            } catch {
              // keep raw
            }
          }
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(parsed);
          } else {
            const err = new Error((parsed && parsed.error) || `PCIForge HTTP ${res.statusCode}`);
            err.status = res.statusCode;
            err.code = (parsed && parsed.code) || 'HTTP_ERROR';
            err.body = parsed;
            reject(err);
          }
        });
      }
    );
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('PCIForge SDK request timeout'));
    });
    req.on('error', reject);
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

class PCIForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3104', apiKey = 'pci_adm_demo_001', timeoutMs = 8000 } = {}) {
    this.baseUrl = baseUrl;
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
  }

  request(method, pathStr, body) {
    return httpRequestJson(this.baseUrl, pathStr, {
      method,
      apiKey: this.apiKey,
      body,
      timeoutMs: this.timeoutMs,
    });
  }

  getHealth() { return this.request('GET', '/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this.request('GET', '/api/overview'); }
  listCdes() { return this.request('GET', '/api/cdes'); }
  createCde(input) { return this.request('POST', '/api/cdes', input); }
  getPciGate(cdeId) { return this.request('GET', `/api/cdes/${encodeURIComponent(cdeId)}/pci-gate`); }
  getAocDossier(cdeId) { return this.request('GET', `/api/cdes/${encodeURIComponent(cdeId)}/aoc-dossier`); }
  certifyAoc(cdeId) { return this.request('POST', `/api/cdes/${encodeURIComponent(cdeId)}/certify-aoc`, {}); }
  listControls(cdeId) {
    return this.request('GET', cdeId ? `/api/controls?cdeId=${encodeURIComponent(cdeId)}` : '/api/controls');
  }
  updateControl(controlId, patch) { return this.request('PATCH', `/api/controls/${encodeURIComponent(controlId)}`, patch); }
  createPaymentPage(input) { return this.request('POST', '/api/payment-pages', input); }
  monitorPaymentPage(pageId, snapshot) {
    return this.request('POST', `/api/payment-pages/${encodeURIComponent(pageId)}/monitor`, snapshot);
  }
  attestPaymentPage(pageId) { return this.request('POST', `/api/payment-pages/${encodeURIComponent(pageId)}/attest`, {}); }
  recordScan(input) { return this.request('POST', '/api/scans', input); }
  attestScan(scanId) { return this.request('POST', `/api/scans/${encodeURIComponent(scanId)}/attest`, {}); }
  createTra(input) { return this.request('POST', '/api/tras', input); }
  approveTra(traId) { return this.request('POST', `/api/tras/${encodeURIComponent(traId)}/approve`, {}); }
  createTpsp(input) { return this.request('POST', '/api/tpsps', input); }
  attestTpsp(tpspId) { return this.request('POST', `/api/tpsps/${encodeURIComponent(tpspId)}/attest`, {}); }
  validatePan(pan) { return this.request('POST', '/api/tools/validate-pan', { pan }); }
  scanChd(text) { return this.request('POST', '/api/tools/scan-chd', { text }); }
}

// Offline Ed25519 Verifiers for all 8 PCIForge Certificate Prefixes
function verifyAocCertificate(cert, jwks) { return verifyCertificateOffline(cert, 'PCAO1', jwks); }
function verifyScriptCertificate(cert, jwks) { return verifyCertificateOffline(cert, 'PCIS1', jwks); }
function verifyAsvCertificate(cert, jwks) { return verifyCertificateOffline(cert, 'PCAV1', jwks); }
function verifyTraCertificate(cert, jwks) { return verifyCertificateOffline(cert, 'PCTR1', jwks); }
function verifyTpspCertificate(cert, jwks) { return verifyCertificateOffline(cert, 'PCTP1', jwks); }
function verifyRemediationCertificate(cert, jwks) { return verifyCertificateOffline(cert, 'PCRM1', jwks); }
function verifyWaiverCertificate(cert, jwks) { return verifyCertificateOffline(cert, 'PCWA1', jwks); }
function verifyPostureCertificate(cert, jwks) { return verifyCertificateOffline(cert, 'PCPS1', jwks); }

function verifyWebhookSignature(rawBody, signatureHeader, secrets, maxAgeSeconds = 300) {
  const secretList = Array.isArray(secrets) ? secrets : [secrets];
  const headerStr = String(signatureHeader || '');
  const parts = {};
  for (const item of headerStr.split(',')) {
    const [k, v] = item.trim().split('=');
    if (k && v) parts[k] = v;
  }
  const timestamp = parts.t;
  if (!timestamp || (!parts.v1 && !parts.v1_prev)) {
    return { valid: false, error: 'MISSING_SIGNATURE_COMPONENTS' };
  }
  const age = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp));
  if (Number.isFinite(maxAgeSeconds) && age > maxAgeSeconds) {
    return { valid: false, error: 'WEBHOOK_TIMESTAMP_OUT_OF_WINDOW' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  const candidates = [parts.v1, parts.v1_prev].filter(Boolean);
  for (const secret of secretList) {
    if (!secret) continue;
    const expectedHex = crypto.createHmac('sha256', String(secret)).update(`${timestamp}.${bodyStr}`).digest('hex');
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    for (const cand of candidates) {
      try {
        const candBuf = Buffer.from(cand, 'hex');
        if (candBuf.length === expectedBuf.length && crypto.timingSafeEqual(candBuf, expectedBuf)) {
          return { valid: true, timestamp: Number(timestamp) };
        }
      } catch {
        // continue
      }
    }
  }
  return { valid: false, error: 'INVALID_HMAC_SIGNATURE' };
}

// Express Middleware: PCI-DSS v4.0.1 Release / Checkout Deployment Gate (HTTP 451 when blocked, HTTP 423 on PFI Freeze)
function requirePciCompliant({ baseUrl, apiKey, cdeId }) {
  const client = new PCIForgeClient({ baseUrl, apiKey });
  return async function pciGateMiddleware(req, res, next) {
    try {
      const targetCdeId = typeof cdeId === 'function' ? cdeId(req) : cdeId;
      const gate = await client.getPciGate(targetCdeId);
      req.pciGate = gate;
      if (gate.frozen) {
        return res.status(423).json({
          error: 'Checkout / payment deployment blocked by active Acquirer / Card-Brand PFI Forensic Freeze',
          code: 'ACQUIRER_FREEZE_ACTIVE',
          gate,
        });
      }
      if (gate.decision !== 'PASS') {
        return res.status(451).json({
          error: 'Unavailable For Legal/Compliance Reasons: PCI-DSS v4.0.1 gate blocked',
          code: 'PCI_GATE_BLOCKED',
          gate,
        });
      }
      return next();
    } catch (err) {
      return res.status(503).json({ error: `PCIForge Gate unreachable: ${err.message}`, code: 'PCI_GATE_UNAVAILABLE' });
    }
  };
}

// Express Middleware: Dual-Secret HMAC Webhook Receiver Guard (HTTP 401 on invalid signature)
function pciForgeWebhookMiddleware({ secrets, maxAgeSeconds = 300 }) {
  return function verifyPciWebhook(req, res, next) {
    const sig = req.headers['x-pciforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secrets, maxAgeSeconds);
    if (!check.valid) {
      return res.status(401).json({ error: 'Invalid PCIForge webhook signature', code: check.error });
    }
    req.pciWebhookVerified = check;
    return next();
  };
}

module.exports = {
  PCIForgeClient,
  verifyCertificateOffline,
  verifyAocCertificate,
  verifyScriptCertificate,
  verifyAsvCertificate,
  verifyTraCertificate,
  verifyTpspCertificate,
  verifyRemediationCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requirePciCompliant,
  pciForgeWebhookMiddleware,
};
