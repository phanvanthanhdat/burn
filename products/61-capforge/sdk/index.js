'use strict';

const http = require('http');
const https = require('https');
const {
  verifyCertificateWithJwks,
  verifyWebhookSignature,
} = require('../src/security');

class CapForgeClient {
  constructor({ baseUrl, apiKey = '', actorId = null, timeoutMs = 10000 } = {}) {
    if (!baseUrl) throw new Error('CapForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.actorId = actorId || null;
    this.timeoutMs = timeoutMs;
  }

  _request(method, routePath, { body = null, headers = {}, rawBuffer = false } = {}) {
    return new Promise((resolve, reject) => {
      const target = new URL(`${this.baseUrl}${routePath}`);
      const lib = target.protocol === 'https:' ? https : http;
      const bodyStr = body !== null && body !== undefined ? JSON.stringify(body) : null;
      const reqHeaders = { ...headers };
      if (this.apiKey && !reqHeaders.Authorization) {
        reqHeaders.Authorization = `Bearer ${this.apiKey}`;
      }
      if (this.actorId && !reqHeaders['X-Actor-Id']) {
        reqHeaders['X-Actor-Id'] = this.actorId;
      }
      if (bodyStr !== null) {
        reqHeaders['Content-Type'] = 'application/json';
        reqHeaders['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
      }

      const req = lib.request(
        {
          hostname: target.hostname,
          port: target.port || (target.protocol === 'https:' ? 443 : 80),
          path: `${target.pathname}${target.search}`,
          method,
          headers: reqHeaders,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const buf = Buffer.concat(chunks);
            if (rawBuffer) {
              return resolve({ status: res.statusCode, headers: res.headers, buffer: buf });
            }
            const text = buf.toString('utf8');
            let json = null;
            try {
              json = text ? JSON.parse(text) : {};
            } catch (_) {
              json = { raw: text };
            }
            resolve({ status: res.statusCode, headers: res.headers, data: json, raw: text, buffer: buf });
          });
        }
      );
      req.on('timeout', () => req.destroy(new Error('Request timeout')));
      req.on('error', reject);
      if (bodyStr !== null) req.write(bodyStr);
      req.end();
    });
  }

  health() { return this._request('GET', '/health'); }
  publicSummary() { return this._request('GET', '/api/public/summary'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getSummary(asOf = null) {
    const q = asOf ? `?asOf=${encodeURIComponent(asOf)}` : '';
    return this._request('GET', `/api/summary${q}`);
  }

  listShareClasses() { return this._request('GET', '/api/share-classes'); }
  createShareClass(spec) { return this._request('POST', '/api/share-classes', { body: spec }); }
  configureOptionPool(spec) { return this._request('POST', '/api/option-pool', { body: spec }); }

  listStakeholders() { return this._request('GET', '/api/stakeholders'); }
  createStakeholder(spec) { return this._request('POST', '/api/stakeholders', { body: spec }); }
  setStakeholderLegalHold(id, legalHold, reason = '') {
    return this._request('POST', `/api/stakeholders/${encodeURIComponent(id)}/legal-hold`, {
      body: { legalHold, reason },
    });
  }

  listValuations409a() { return this._request('GET', '/api/valuations-409a'); }
  record409aValuation(spec) { return this._request('POST', '/api/valuations-409a', { body: spec }); }
  invalidate409aValuation(id, reason) {
    return this._request('POST', `/api/valuations-409a/${encodeURIComponent(id)}/invalidate`, { body: { reason } });
  }

  listHoldings() { return this._request('GET', '/api/holdings'); }
  issueStock(spec) { return this._request('POST', '/api/holdings', { body: spec }); }

  listOptions(asOf = null) {
    const q = asOf ? `?asOf=${encodeURIComponent(asOf)}` : '';
    return this._request('GET', `/api/options${q}`);
  }
  grantOptions(spec) { return this._request('POST', '/api/options', { body: spec }); }
  getOptionSchedule(grantId, asOf = null) {
    const q = asOf ? `?asOf=${encodeURIComponent(asOf)}` : '';
    return this._request('GET', `/api/options/${encodeURIComponent(grantId)}/schedule${q}`);
  }
  exerciseOptions(grantId, payload) {
    return this._request('POST', `/api/options/${encodeURIComponent(grantId)}/exercise`, { body: payload });
  }
  terminateOptionGrant(grantId, payload) {
    return this._request('POST', `/api/options/${encodeURIComponent(grantId)}/terminate`, { body: payload });
  }

  listConvertibles(asOf = null) {
    const q = asOf ? `?asOf=${encodeURIComponent(asOf)}` : '';
    return this._request('GET', `/api/convertibles${q}`);
  }
  registerConvertible(spec) { return this._request('POST', '/api/convertibles', { body: spec }); }
  lintRound(spec) { return this._request('POST', '/api/modeling/lint-round', { body: spec }); }
  modelDilution(spec) { return this._request('POST', '/api/modeling/dilution', { body: spec }); }
  modelWaterfall(spec) { return this._request('POST', '/api/modeling/waterfall', { body: spec }); }
  listModelSnapshots() { return this._request('GET', '/api/modeling/snapshots'); }

  listBoardConsents() { return this._request('GET', '/api/board-consents'); }
  proposeBoardConsent(spec) { return this._request('POST', '/api/board-consents', { body: spec }); }
  voteBoardConsent(id, payload) {
    return this._request('POST', `/api/board-consents/${encodeURIComponent(id)}/vote`, { body: payload });
  }

  listWaivers() { return this._request('GET', '/api/waivers'); }
  requestWaiver(spec) { return this._request('POST', '/api/waivers', { body: spec }); }
  decideWaiver(id, decision, notes = '') {
    return this._request('POST', `/api/waivers/${encodeURIComponent(id)}/decide`, { body: { decision, notes } });
  }

  evaluateGate(payload = {}, { strict = false } = {}) {
    const q = strict ? '?strict=1' : '';
    return this._request('POST', `/api/gate/evaluate${q}`, { body: payload });
  }
  setWorkspaceFreeze(frozen, reason = '') {
    return this._request('POST', '/api/freeze/workspace', { body: { frozen, reason } });
  }
  setClassFreeze(shareClassId, frozen, reason = '') {
    return this._request('POST', `/api/freeze/share-classes/${encodeURIComponent(shareClassId)}`, {
      body: { frozen, reason },
    });
  }

  listVaultArtifacts() { return this._request('GET', '/api/vault'); }
  storeVaultArtifact(spec) { return this._request('POST', '/api/vault', { body: spec }); }
  decryptVaultArtifact(id, reason) {
    return this._request('POST', `/api/vault/${encodeURIComponent(id)}/decrypt`, { body: { reason } });
  }
  shredVaultArtifact(id, reason = 'Retention expiry') {
    return this._request('POST', `/api/vault/${encodeURIComponent(id)}/shred`, { body: { reason } });
  }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', { body: {} }); }

  createPortal(spec) { return this._request('POST', '/api/portals', { body: spec }); }
  unlockPortal(slug, pin) {
    return this._request('POST', `/api/portals/${encodeURIComponent(slug)}/unlock`, { body: { pin } });
  }
  getPortalBundle(slug, portalToken) {
    return this._request('GET', `/api/portals/${encodeURIComponent(slug)}/bundle`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
  }
  revokePortalToken(jti) { return this._request('POST', '/api/portals/tokens/revoke', { body: { jti } }); }

  runRadarSweep(nowIso = null) { return this._request('POST', '/api/radar/sweep', { body: nowIso ? { nowIso } : {} }); }
  rotateSigningKey() { return this._request('POST', '/api/signing-keys/rotate', { body: {} }); }
  verifyCertificate(certificate) { return this._request('POST', '/api/certs/verify', { body: { certificate } }); }

  registerWebhook(spec) { return this._request('POST', '/api/webhooks', { body: spec }); }
  listWebhooks() { return this._request('GET', '/api/webhooks'); }
  rotateWebhookSecret(id) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { body: {} }); }
  replayWebhookDelivery(deliveryId) {
    return this._request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, { body: {} });
  }

  getAudit(limit = 50) { return this._request('GET', `/api/audit?limit=${limit}`); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }

  exportCapTableCsv() { return this._request('GET', '/api/exports/cap-table.csv', { rawBuffer: true }); }
  exportVestingLedgerCsv() { return this._request('GET', '/api/exports/vesting-ledger.csv', { rawBuffer: true }); }
  exportConvertiblesCsv() { return this._request('GET', '/api/exports/convertibles.csv', { rawBuffer: true }); }
  exportAuditCsv() { return this._request('GET', '/api/exports/audit-log.csv', { rawBuffer: true }); }
  exportDueDiligencePackHtml() { return this._request('GET', '/api/exports/due-diligence-pack.html'); }
}

function verifyCertificateOffline(cert, jwks, expectedType = null) {
  if (expectedType && (!cert || cert.certType !== expectedType)) {
    return { valid: false, error: `EXPECTED_CERT_TYPE_${expectedType}` };
  }
  return verifyCertificateWithJwks(cert, jwks);
}

const verifyGrantCertificate = (cert, jwks) => verifyCertificateOffline(cert, jwks, 'CFGR1');
const verifyWaterfallCertificate = (cert, jwks) => verifyCertificateOffline(cert, jwks, 'CFWR1');
const verifyBoardConsentCertificate = (cert, jwks) => verifyCertificateOffline(cert, jwks, 'CFBC1');
const verifyPostureCertificate = (cert, jwks) => verifyCertificateOffline(cert, jwks, 'CFPS1');

// Express / Connect Equity Closing Gate Middleware (returns HTTP 451 when blocked)
function requireEquityGate({ baseUrl, apiKey, shareClassId = null, strictWarn = false } = {}) {
  const client = new CapForgeClient({ baseUrl, apiKey });
  return async function capForgeGateMiddleware(req, res, next) {
    try {
      const result = await client.evaluateGate({ shareClassId, strictWarn });
      if (result.status !== 200 || !result.data || !result.data.allowed) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({
          error: 'Equity closing compliance gate blocked this operation',
          code: 'EQUITY_GATE_BLOCKED',
          gate: result.data,
        }));
        return;
      }
      req.capForgeGate = result.data;
      next();
    } catch (err) {
      res.statusCode = 502;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: `CapForge gate unreachable: ${err.message}`, code: 'GATE_UNREACHABLE' }));
    }
  };
}

// Express / Connect Webhook Signature Verification Middleware
function capForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSeconds = 300 } = {}) {
  return function verifyCapForgeWebhook(req, res, next) {
    const sigHeader = req.headers['x-capforge-signature'] || req.headers['X-CapForge-Signature'];
    const rawBody = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, sigHeader, secret, { previousSecret, toleranceSeconds });
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Invalid CapForge webhook signature', code: check.error }));
      return;
    }
    req.capForgeWebhook = {
      verified: true,
      event: req.headers['x-capforge-event'] || null,
      deliveryId: req.headers['x-capforge-delivery'] || null,
      timestamp: check.timestamp,
    };
    next();
  };
}

module.exports = {
  CapForgeClient,
  verifyCertificateOffline,
  verifyGrantCertificate,
  verifyWaterfallCertificate,
  verifyBoardConsentCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireEquityGate,
  capForgeWebhookMiddleware,
};
