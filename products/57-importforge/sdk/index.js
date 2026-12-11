'use strict';

const http = require('http');
const https = require('https');
const {
  verifyEd25519Certificate,
  verifyWebhookSignatureHeader,
} = require('../src/security');

function rawHttpRequest(urlStr, { method = 'GET', headers = {}, body = null, timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (err) {
      return reject(err);
    }
    const lib = parsed.protocol === 'https:' ? https : http;
    const reqHeaders = { ...headers };
    let payloadBuf = null;
    if (body !== null && body !== undefined) {
      payloadBuf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
      if (!reqHeaders['Content-Type']) reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = payloadBuf.length;
    }

    const req = lib.request({
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers: reqHeaders,
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buffer = Buffer.concat(chunks);
        const text = buffer.toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          json = null;
        }
        resolve({
          status: res.statusCode,
          headers: res.headers,
          buffer,
          text,
          json,
        });
      });
    });
    req.on('timeout', () => req.destroy(new Error('ImportForge SDK request timed out')));
    req.on('error', (err) => reject(err));
    if (payloadBuf) req.write(payloadBuf);
    req.end();
  });
}

class ImportForgeClient {
  constructor({ baseUrl, apiKey = null, timeoutMs = 8000 } = {}) {
    if (!baseUrl) throw new Error('ImportForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
  }

  request(method, endpoint, body = null, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (this.apiKey && !headers.Authorization) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    return rawHttpRequest(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body,
      timeoutMs: this.timeoutMs,
    });
  }

  health() {
    return this.request('GET', '/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  listBlueprints() {
    return this.request('GET', '/api/blueprints');
  }

  createBlueprint(blueprint) {
    return this.request('POST', '/api/blueprints', blueprint);
  }

  lintBlueprint(blueprint) {
    return this.request('POST', '/api/blueprints/lint', blueprint);
  }

  previewAutoMap(payload) {
    return this.request('POST', '/api/mapper/preview', payload);
  }

  createSession(payload) {
    return this.request('POST', '/api/sessions', payload);
  }

  getSession(sessionId) {
    return this.request('GET', `/api/sessions/${encodeURIComponent(sessionId)}`);
  }

  patchQuarantine(sessionId, patches) {
    return this.request('POST', `/api/sessions/${encodeURIComponent(sessionId)}/quarantine/patch`, { patches });
  }

  commitSession(sessionId, options = {}) {
    return this.request('POST', `/api/sessions/${encodeURIComponent(sessionId)}/commit`, options);
  }

  rollbackCommit(commitId, reason) {
    return this.request('POST', `/api/commits/${encodeURIComponent(commitId)}/rollback`, { reason });
  }

  evaluateGate({ sessionId, blueprintKey, strictZeroQuarantine = false }) {
    return this.request('POST', '/api/gate/evaluate', { sessionId, blueprintKey, strictZeroQuarantine });
  }

  exportSessionsCsv() {
    return this.request('GET', '/api/exports/sessions.csv');
  }

  exportCommitsCsv() {
    return this.request('GET', '/api/exports/commits.csv');
  }
}

function verifyCertificateOffline(certOrToken, jwks) {
  return verifyEd25519Certificate(certOrToken, jwks);
}

function verifyWebhookSignature(headerValue, rawBody, secret, opts = {}) {
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody ?? '');
  return verifyWebhookSignatureHeader(headerValue, bodyStr, secret, opts);
}

function importForgeWebhookMiddleware({ secret, toleranceSeconds = 300 } = {}) {
  return function verifyImportForgeWebhook(req, res, next) {
    const sigHeader = req.headers['x-importforge-signature'];
    const rawBody = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const verified = verifyWebhookSignature(sigHeader, rawBody, secret, { toleranceSeconds });
    if (!verified.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid ImportForge webhook signature', reason: verified.reason }));
      return;
    }
    req.importForgeWebhook = verified;
    if (typeof next === 'function') next();
  };
}

function requireCleanImportSession({ client, blueprintKey = null, strictZeroQuarantine = false, sessionIdSelector = null } = {}) {
  if (!client) throw new Error('requireCleanImportSession requires a configured ImportForgeClient');
  return async function importGateMiddleware(req, res, next) {
    try {
      const sessionId = typeof sessionIdSelector === 'function'
        ? sessionIdSelector(req)
        : (req.headers['x-import-session-id'] || req.query?.sessionId || req.body?.sessionId || null);
      const gateRes = await client.evaluateGate({
        sessionId,
        blueprintKey,
        strictZeroQuarantine,
      });
      const decision = gateRes.json?.decision || 'BLOCK';
      res.setHeader('X-ImportForge-Gate', decision);
      if (decision === 'BLOCK') {
        res.statusCode = gateRes.status === 423 ? 423 : 409;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({
          error: 'Import gate blocked operation',
          code: gateRes.json?.code || 'IMPORT_GATE_BLOCKED',
          reasons: gateRes.json?.reasons || [],
        }));
        return;
      }
      req.importForgeGate = gateRes.json;
      if (typeof next === 'function') next();
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'ImportForge gate unavailable', detail: err.message }));
    }
  };
}

module.exports = {
  ImportForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  importForgeWebhookMiddleware,
  requireCleanImportSession,
};
