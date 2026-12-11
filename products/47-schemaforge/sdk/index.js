'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { diffContracts, lintContract, normalizeSpecInput } = require('../src/schema-engine');

class SchemaForgeClient {
  constructor({ baseUrl, apiKey, actorEmail = 'sdk@workspace' } = {}) {
    if (!baseUrl) throw new Error('SchemaForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/$/, '');
    this.apiKey = apiKey || '';
    this.actorEmail = actorEmail;
  }

  async _request(method, routePath, { body = null, headers = {}, rawText = false } = {}) {
    const reqHeaders = {
      ...(this.apiKey ? { 'x-api-key': this.apiKey } : {}),
      ...(this.actorEmail ? { 'x-actor-email': this.actorEmail } : {}),
      ...headers
    };
    const fetchOpts = { method, headers: reqHeaders };
    if (body !== null && body !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      fetchOpts.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${routePath}`, fetchOpts);
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');
    const ct = res.headers.get('content-type') || '';
    const parsed = !rawText && ct.includes('application/json') ? JSON.parse(text || '{}') : text;
    if (!res.ok) {
      const msg = (parsed && typeof parsed === 'object' && parsed.error) ? parsed.error : `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.code = parsed && typeof parsed === 'object' ? parsed.code : 'HTTP_ERROR';
      err.details = parsed && typeof parsed === 'object' ? parsed.details : undefined;
      throw err;
    }
    return parsed;
  }

  getOverview() { return this._request('GET', '/api/overview'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  rotateJwks() { return this._request('POST', '/api/jwks/rotate', { body: {} }); }

  listApis() { return this._request('GET', '/api/apis'); }
  registerApi(input) { return this._request('POST', '/api/apis', { body: input }); }
  listVersions(slug) { return this._request('GET', `/api/apis/${encodeURIComponent(slug)}/versions`); }
  publishVersion(slug, input) { return this._request('POST', `/api/apis/${encodeURIComponent(slug)}/versions`, { body: input }); }
  diffApi(slug, input) { return this._request('POST', `/api/apis/${encodeURIComponent(slug)}/diff`, { body: input }); }
  adhocDiff(input) { return this._request('POST', '/api/diff/adhoc', { body: input }); }
  lintSpec(spec) { return this._request('POST', '/api/lint', { body: { spec } }); }

  listWaivers() { return this._request('GET', '/api/waivers'); }
  requestWaiver(input) { return this._request('POST', '/api/waivers', { body: input }); }
  decideWaiver(waiverId, input) { return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/decide`, { body: input }); }

  listConsumers() { return this._request('GET', '/api/consumers'); }
  registerConsumer(input) { return this._request('POST', '/api/consumers', { body: input }); }
  computeBlastRadius(apiSlug, endpoints = []) {
    return this._request('POST', '/api/consumers/blast-radius', { body: { apiSlug, endpoints } });
  }

  listDeprecations(apiSlug = null) {
    const q = apiSlug ? `?apiSlug=${encodeURIComponent(apiSlug)}` : '';
    return this._request('GET', `/api/deprecations${q}`);
  }
  createDeprecation(input) { return this._request('POST', '/api/deprecations', { body: input }); }
  getDeprecationHeaders(deprecationId) {
    return this._request('GET', `/api/deprecations/${encodeURIComponent(deprecationId)}/headers`);
  }
  updateConsumerMigration(deprecationId, consumerId, input) {
    return this._request('POST', `/api/deprecations/${encodeURIComponent(deprecationId)}/migrations/${encodeURIComponent(consumerId)}`, { body: input });
  }
  decommissionDeprecation(deprecationId, input = {}) {
    return this._request('POST', `/api/deprecations/${encodeURIComponent(deprecationId)}/decommission`, { body: input });
  }

  evaluateCiGate(input) { return this._request('POST', '/api/gate/evaluate', { body: input }); }
  runSweep(input = {}) { return this._request('POST', '/api/radar/sweep', { body: input }); }

  listVaultDocuments() { return this._request('GET', '/api/vault/documents'); }
  storeVaultDocument(input) { return this._request('POST', '/api/vault/documents', { body: input }); }
  revealVaultDocument(docId, reason) {
    return this._request('POST', `/api/vault/documents/${encodeURIComponent(docId)}/reveal`, { body: { reason } });
  }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', { body: {} }); }

  listPortals() { return this._request('GET', '/api/portals'); }
  createPortal(input) { return this._request('POST', '/api/portals', { body: input }); }
  revokePortal(portalId) { return this._request('POST', `/api/portals/${encodeURIComponent(portalId)}/revoke`, { body: {} }); }
  verifyPortal(token, pin) { return this._request('POST', `/api/portal/${encodeURIComponent(token)}/verify`, { body: { pin } }); }
  acknowledgePortalMigration(token, input) {
    return this._request('POST', `/api/portal/${encodeURIComponent(token)}/acknowledge`, { body: input });
  }

  listCertificates() { return this._request('GET', '/api/certificates'); }
  issuePostureCertificate() { return this._request('POST', '/api/certificates/posture', { body: {} }); }
  verifyCertificateRemote(token, expectedType = null) {
    return this._request('POST', '/api/certificates/verify', { body: { token, expectedType } });
  }

  listWebhooks() { return this._request('GET', '/api/webhooks'); }
  registerWebhook(input) { return this._request('POST', '/api/webhooks', { body: input }); }
  rotateWebhookSecret(webhookId) { return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate`, { body: {} }); }
  testWebhook(webhookId) { return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/test`, { body: {} }); }

  createApiKey(input) { return this._request('POST', '/api/keys', { body: input }); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }

  exportApisCsv() { return this._request('GET', '/api/exports/apis.csv', { rawText: true }); }
  exportDiffsCsv() { return this._request('GET', '/api/exports/diffs.csv', { rawText: true }); }
  exportSunsetsCsv() { return this._request('GET', '/api/exports/sunsets.csv', { rawText: true }); }
  exportNginxSunsetConfig(apiSlug = null) {
    const q = apiSlug ? `?apiSlug=${encodeURIComponent(apiSlug)}` : '';
    return this._request('GET', `/api/exports/nginx-sunset.conf${q}`, { rawText: true });
  }
  exportExecutiveHtml() { return this._request('GET', '/api/exports/executive-report.html', { rawText: true }); }
}

function verifyContractCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'SFCR1');
}
function verifyWaiverCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'SFDW1');
}
function verifySunsetCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'SFDS1');
}
function verifyPostureCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'SFPS1');
}

/**
 * Express/Connect middleware: automatically injects live RFC 8594 Sunset & RFC 9745 Deprecation headers
 * onto matching deprecated API endpoints with lightweight in-memory TTL caching.
 */
function rfc8594SunsetMiddleware(client, { apiSlug, cacheTtlMs = 60_000 } = {}) {
  let cachedAt = 0;
  let activeDeps = [];

  return async function schemaForgeSunsetMiddleware(req, res, next) {
    try {
      const now = Date.now();
      if (now - cachedAt > cacheTtlMs) {
        const data = await client.listDeprecations(apiSlug);
        activeDeps = (data.deprecations || []).filter((d) => d.status === 'ACTIVE');
        cachedAt = now;
      }
      const reqMethod = String(req.method || 'GET').toUpperCase();
      const reqPath = String(req.path || (req.url || '').split('?')[0]);
      const routeKey = `${reqMethod} ${reqPath}`;
      const match = activeDeps.find((d) => d.endpoint === routeKey || d.endpoint === reqPath);
      if (match && match.rfc8594Headers) {
        for (const [k, v] of Object.entries(match.rfc8594Headers)) {
          res.setHeader(k, v);
        }
      }
    } catch {
      // Never break live customer traffic if telemetry/sunset cache refresh fails
    }
    if (typeof next === 'function') next();
  };
}

/**
 * Express/Connect compliance gate middleware: responds with HTTP 451 if the API contract fails governance gate.
 */
function requireContractComplianceGate(client, { apiSlug, failClosed = true } = {}) {
  return async function schemaForgeGateMiddleware(req, res, next) {
    try {
      const result = await client.evaluateCiGate({ apiSlug });
      if (!result.passed) {
        res.statusCode = 451;
        if (typeof res.setHeader === 'function') res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({
          error: 'API blocked by SchemaForge contract governance gate',
          code: 'CONTRACT_GOVERNANCE_BLOCKED',
          reasons: result.reasons
        }));
        return;
      }
      if (typeof next === 'function') next();
    } catch (err) {
      if (failClosed) {
        res.statusCode = 503;
        if (typeof res.setHeader === 'function') res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({
          error: `SchemaForge gate unreachable: ${err.message}`,
          code: 'CONTRACT_GATE_UNAVAILABLE'
        }));
        return;
      }
      if (typeof next === 'function') next();
    }
  };
}

/**
 * Express/Connect webhook verifier middleware supporting dual-secret rotation (secret + previousSecret).
 */
function schemaForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSeconds = 300 } = {}) {
  return function verifyIncomingSchemaForgeWebhook(req, res, next) {
    const header = (req.headers && (req.headers['x-schemaforge-signature'] || req.headers['X-SchemaForge-Signature'])) || '';
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body || {});

    let check = verifyWebhookSignature(rawBody, header, secret, toleranceSeconds);
    if (!check.valid && previousSecret) {
      check = verifyWebhookSignature(rawBody, header, previousSecret, toleranceSeconds);
    }
    if (!check.valid) {
      res.statusCode = 401;
      if (typeof res.setHeader === 'function') res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: check.error, code: check.code }));
      return;
    }
    req.schemaForgeWebhook = check;
    if (typeof next === 'function') next();
  };
}

module.exports = {
  SchemaForgeClient,
  verifyCertificate: verifyEd25519Certificate,
  verifyContractCertificate,
  verifyWaiverCertificate,
  verifySunsetCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  diffContracts,
  lintContract,
  normalizeSpecInput,
  rfc8594SunsetMiddleware,
  requireContractComplianceGate,
  schemaForgeWebhookMiddleware
};
