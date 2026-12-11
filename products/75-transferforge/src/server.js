'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const {
  assertNoPrototypePollution,
  hashApiKey,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  verifyPortalToken,
  verifyAuditChain,
} = require('./security');
const { registerEntity, updateFxRate, computeCbcrSummary, getFxRates } = require('./entity-engine');
const { createBenchmarkStudy, sealBenchmarkStudy, computeIqrStats } = require('./benchmark-engine');
const {
  lintAgreement,
  createAgreement,
  recordIntercompanyTransaction,
  applyTrueUpAdjustment,
  computeEliminationAndNetting,
  computePortfolioSummary,
} = require('./tp-engine');
const {
  toggleGlobalAuditFreeze,
  submitLocalFileForReview,
  certifyAndLockLocalFile,
  evaluateCloseGate,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  runRadarSweep,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalInvite,
  buildAuditorPortalDossier,
  submitIdrQuestion,
  respondIdrQuestion,
} = require('./governance-engine');
const {
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
} = require('./vault-engine');
const { registerWebhook, rotateWebhookSecret, dispatchEvent, replayDelivery } = require('./webhook-engine');
const {
  exportTransactionsCsv,
  exportEliminationsCsv,
  exportCbcrCsv,
  exportLocalFileHtml,
  buildPrometheusMetrics,
} = require('./exporters');
const { SseHub } = require('./sse-hub');
const { createSeedState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  TAX_DIRECTOR: new Set([
    'read',
    'entity:write',
    'benchmark:write',
    'benchmark:seal',
    'agreement:write',
    'tx:write',
    'localfile:submit',
    'localfile:certify',
    'waiver:request',
    'waiver:approve',
    'waiver:revoke',
    'gate:evaluate',
    'radar:run',
    'freeze:toggle',
    'vault:write',
    'vault:read',
    'vault:hold',
    'portal:manage',
    'webhook:manage',
  ]),
  CONTROLLER: new Set([
    'read',
    'agreement:write',
    'tx:write',
    'localfile:submit',
    'waiver:request',
    'gate:evaluate',
    'vault:write',
    'vault:read',
    'portal:manage',
  ]),
  TP_ANALYST: new Set([
    'read',
    'benchmark:write',
    'agreement:write',
    'tx:write',
    'localfile:submit',
    'waiver:request',
    'gate:evaluate',
    'vault:write',
  ]),
  EXTERNAL_AUDITOR: new Set(['read', 'gate:evaluate', 'vault:read']),
  ENTITY_OBSERVER: new Set(['read']),
};

function hasPermission(actor, perm) {
  if (!actor) return false;
  const set = ROLE_PERMISSIONS[actor.role];
  if (!set) return false;
  return set.has('*') || set.has(perm);
}

function setSecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendError(res, err) {
  const status = Number(err.status) || 500;
  sendJson(res, status, {
    error: err.message || 'Internal Server Error',
    code: err.code || 'INTERNAL_ERROR',
    details: err.details || undefined,
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 2MB limit');
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (e) {
        if (e.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(e);
          return;
        }
        const err = new Error('Malformed JSON request body');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(res, filePath, contentType) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Asset not found', code: 'NOT_FOUND' });
    return;
  }
  const buf = fs.readFileSync(filePath);
  setSecurityHeaders(res);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
  });
  res.end(buf);
}

function extractBearer(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
  const qKey = urlObj.searchParams.get('apiKey') || urlObj.searchParams.get('token');
  return qKey ? qKey.trim() : '';
}

function createServer(options = {}) {
  const store = new AtomicStore(options.dataFile || null, createSeedState);
  const sseHub = new SseHub();
  const webhookOptions = { allowLocalhost: Boolean(options.allowLocalhostWebhooks) };

  function authenticateApiKey(req, urlObj) {
    const raw = extractBearer(req, urlObj);
    if (!raw) {
      const err = new Error('Missing Bearer API key');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    const hashed = hashApiKey(raw);
    const keyRec = (store.getState().apiKeys || []).find((k) => k.active && k.keyHash === hashed);
    if (!keyRec) {
      const err = new Error('Invalid API key');
      err.status = 401;
      err.code = 'INVALID_API_KEY';
      throw err;
    }
    return {
      id: keyRec.id,
      name: keyRec.name,
      role: keyRec.role,
      entityIds: Array.isArray(keyRec.entityIds) ? keyRec.entityIds : null,
    };
  }

  function requirePerm(actor, perm) {
    if (!hasPermission(actor, perm)) {
      const err = new Error(`Role ${actor.role} lacks required permission: ${perm}`);
      err.status = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
  }

  function checkEntityAccess(actor, entityId) {
    if (actor.entityIds && entityId && !actor.entityIds.includes(entityId)) {
      const err = new Error(`Actor ${actor.name} is not authorized for entity ${entityId}`);
      err.status = 403;
      err.code = 'ENTITY_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  async function emitDomainEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    await dispatchEvent(store.getState(), eventType, payload, webhookOptions);
    store.persist();
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, 'http://127.0.0.1');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static public studio, auditor portal & Shadow-DOM widget
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        serveStatic(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
        return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        serveStatic(res, path.join(PUBLIC_DIR, 'portal.html'), 'text/html; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/styles.css') {
        serveStatic(res, path.join(PUBLIC_DIR, 'styles.css'), 'text/css; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/app.js') {
        serveStatic(res, path.join(PUBLIC_DIR, 'app.js'), 'application/javascript; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/portal.js') {
        serveStatic(res, path.join(PUBLIC_DIR, 'portal.js'), 'application/javascript; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/widget.js') {
        serveStatic(res, path.join(PUBLIC_DIR, 'widget.js'), 'application/javascript; charset=utf-8');
        return;
      }

      // Public Discovery, Health, Metrics & Posture Badge
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        sendJson(res, 200, {
          status: 'ok',
          product: 'TransferForge',
          version: st.version || '1.0.0',
          entities: (st.entities || []).length,
          transactions: (st.transactions || []).length,
          ts: new Date().toISOString(),
        });
        return;
      }
      if (method === 'GET' && pathname === '/.well-known/transferforge-keys.json') {
        sendJson(res, 200, getJwks(store.getState()));
        return;
      }
      if (method === 'GET' && pathname === '/api/public/posture') {
        const summary = computePortfolioSummary(store.getState());
        sendJson(res, 200, {
          product: 'TransferForge',
          entityCount: summary.entityCount,
          complianceScoreBps: summary.complianceScoreBps,
          armsLengthCount: summary.armsLengthCount,
          outOfRangeCount: summary.outOfRangeCount,
          certifiedPeriodsCount: summary.certifiedPeriodsCount,
          globalAuditFreeze: summary.globalAuditFreeze,
        });
        return;
      }
      if (method === 'GET' && pathname === '/metrics') {
        const metricsText = buildPrometheusMetrics(store.getState());
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
          'Content-Length': Buffer.byteLength(metricsText, 'utf8'),
        });
        res.end(metricsText);
        return;
      }

      // External Tax Auditor Portal Public Auth & Scoped Endpoints
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const result = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        sendJson(res, 200, result);
        return;
      }
      if (pathname === '/api/portal/dossier' || pathname === '/api/portal/idr') {
        const token = extractBearer(req, urlObj);
        const check = verifyPortalToken(store.getState(), token);
        if (!check.valid) {
          sendJson(res, 401, { error: 'Invalid or revoked portal token', code: check.code });
          return;
        }
        if (method === 'GET' && pathname === '/api/portal/dossier') {
          sendJson(res, 200, buildAuditorPortalDossier(store.getState(), check.payload));
          return;
        }
        if (method === 'POST' && pathname === '/api/portal/idr') {
          const body = await readJsonBody(req);
          const idr = store.mutate((st) => submitIdrQuestion(st, check.payload, body));
          await emitDomainEvent('portal.idr_submitted', { idrId: idr.id, period: idr.period, subject: idr.subject });
          sendJson(res, 201, idr);
          return;
        }
      }

      // All remaining /api/* routes require RBAC API Key authentication
      if (!pathname.startsWith('/api/')) {
        sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
        return;
      }

      const actor = authenticateApiKey(req, urlObj);

      // Actor identity
      if (method === 'GET' && pathname === '/api/me') {
        sendJson(res, 200, actor);
        return;
      }

      // Live SSE stream
      if (method === 'GET' && pathname === '/api/events') {
        requirePerm(actor, 'read');
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, { actorId: actor.id, entityIds: actor.entityIds });
        return;
      }

      // Portfolio Summary & CbCR
      if (method === 'GET' && pathname === '/api/portfolio/summary') {
        requirePerm(actor, 'read');
        const requestedEntity = urlObj.searchParams.get('entityId');
        let scope = actor.entityIds;
        if (requestedEntity) {
          checkEntityAccess(actor, requestedEntity);
          scope = [requestedEntity];
        }
        sendJson(res, 200, computePortfolioSummary(store.getState(), scope));
        return;
      }

      if (method === 'GET' && pathname === '/api/cbcr') {
        requirePerm(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q3';
        sendJson(res, 200, computeCbcrSummary(store.getState(), period, actor.entityIds));
        return;
      }

      // Entities & FX Rates
      if (method === 'GET' && pathname === '/api/entities') {
        requirePerm(actor, 'read');
        const entities = (store.getState().entities || []).filter(
          (e) => !actor.entityIds || actor.entityIds.includes(e.id)
        );
        sendJson(res, 200, { entities, fxRates: getFxRates(store.getState()) });
        return;
      }
      if (method === 'POST' && pathname === '/api/entities') {
        requirePerm(actor, 'entity:write');
        const body = await readJsonBody(req);
        const entity = store.mutate((st) => registerEntity(st, body, actor));
        await emitDomainEvent('entity.registered', { entityId: entity.id, country: entity.country });
        sendJson(res, 201, entity);
        return;
      }
      if (method === 'POST' && pathname === '/api/fx-rates') {
        requirePerm(actor, 'entity:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => updateFxRate(st, body.currency, body.fxToUsdMicros, actor));
        sendJson(res, 200, updated);
        return;
      }

      // Benchmarks (OECD IQR + Dual-Control TPBM1 Sealing)
      if (method === 'GET' && pathname === '/api/benchmarks') {
        requirePerm(actor, 'read');
        sendJson(res, 200, { benchmarks: store.getState().benchmarks || [] });
        return;
      }
      if (method === 'POST' && pathname === '/api/benchmarks/iqr-preview') {
        requirePerm(actor, 'read');
        const body = await readJsonBody(req);
        sendJson(res, 200, computeIqrStats(body.comparables || []));
        return;
      }
      if (method === 'POST' && pathname === '/api/benchmarks') {
        requirePerm(actor, 'benchmark:write');
        const body = await readJsonBody(req);
        const study = store.mutate((st) => createBenchmarkStudy(st, body, actor));
        await emitDomainEvent('benchmark.created', { benchmarkId: study.id, method: study.method });
        sendJson(res, 201, study);
        return;
      }
      const bmSealMatch = pathname.match(/^\/api\/benchmarks\/([^/]+)\/seal$/);
      if (method === 'POST' && bmSealMatch) {
        requirePerm(actor, 'benchmark:seal');
        const body = await readJsonBody(req);
        const study = store.mutate((st) => sealBenchmarkStudy(st, bmSealMatch[1], actor, body.notes));
        await emitDomainEvent('benchmark.sealed', { benchmarkId: study.id, kid: study.sealCert.kid });
        sendJson(res, 200, study);
        return;
      }

      // Intercompany Agreements & Zero-Eval Linter
      if (method === 'GET' && pathname === '/api/agreements') {
        requirePerm(actor, 'read');
        const list = (store.getState().agreements || []).filter(
          (a) => !actor.entityIds || actor.entityIds.includes(a.providerEntityId) || actor.entityIds.includes(a.recipientEntityId)
        );
        sendJson(res, 200, { agreements: list });
        return;
      }
      if (method === 'POST' && pathname === '/api/agreements/lint') {
        requirePerm(actor, 'read');
        const body = await readJsonBody(req);
        sendJson(res, 200, lintAgreement(store.getState(), body));
        return;
      }
      if (method === 'POST' && pathname === '/api/agreements') {
        requirePerm(actor, 'agreement:write');
        const body = await readJsonBody(req);
        checkEntityAccess(actor, body.providerEntityId);
        const agreement = store.mutate((st) => createAgreement(st, body, actor));
        await emitDomainEvent('agreement.created', {
          agreementId: agreement.id,
          providerEntityId: agreement.providerEntityId,
          recipientEntityId: agreement.recipientEntityId,
        });
        sendJson(res, 201, agreement);
        return;
      }

      // Intercompany Transactions & Automated Median True-Up
      if (method === 'GET' && pathname === '/api/transactions') {
        requirePerm(actor, 'read');
        const period = urlObj.searchParams.get('period');
        const entityId = urlObj.searchParams.get('entityId');
        if (entityId) checkEntityAccess(actor, entityId);
        const txs = (store.getState().transactions || []).filter((t) => {
          if (period && t.period !== period) return false;
          if (entityId && t.providerEntityId !== entityId && t.recipientEntityId !== entityId) return false;
          if (actor.entityIds && !actor.entityIds.includes(t.providerEntityId) && !actor.entityIds.includes(t.recipientEntityId)) return false;
          return true;
        });
        sendJson(res, 200, { transactions: txs });
        return;
      }
      if (method === 'POST' && pathname === '/api/transactions') {
        requirePerm(actor, 'tx:write');
        const body = await readJsonBody(req);
        const tx = store.mutate((st) => recordIntercompanyTransaction(st, body, actor));
        await emitDomainEvent('transaction.recorded', {
          txId: tx.id,
          period: tx.period,
          providerEntityId: tx.providerEntityId,
          recipientEntityId: tx.recipientEntityId,
          verdict: tx.benchmarkEval.verdict,
        });
        sendJson(res, 201, tx);
        return;
      }
      const trueUpMatch = pathname.match(/^\/api\/transactions\/([^/]+)\/true-up$/);
      if (method === 'POST' && trueUpMatch) {
        requirePerm(actor, 'tx:write');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => applyTrueUpAdjustment(st, trueUpMatch[1], actor, body.reason));
        await emitDomainEvent('transaction.true_up_applied', {
          txId: result.transaction.id,
          period: result.transaction.period,
          trueUpUsdCents: result.transaction.trueUpUsdCents,
        });
        sendJson(res, 200, result);
        return;
      }

      // Consolidation Elimination & Multilateral Netting
      if (method === 'GET' && pathname === '/api/eliminations') {
        requirePerm(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q3';
        sendJson(res, 200, computeEliminationAndNetting(store.getState(), period, actor.entityIds));
        return;
      }

      // Local Files (Dual-Control TPLC1 Certification & Period Lock)
      if (method === 'GET' && pathname === '/api/local-files') {
        requirePerm(actor, 'read');
        sendJson(res, 200, { localFiles: store.getState().localFiles || [] });
        return;
      }
      if (method === 'POST' && pathname === '/api/local-files/submit') {
        requirePerm(actor, 'localfile:submit');
        const body = await readJsonBody(req);
        const lf = store.mutate((st) => submitLocalFileForReview(st, body.period, actor, body.notes));
        await emitDomainEvent('local_file.submitted', { localFileId: lf.id, period: lf.period });
        sendJson(res, 201, lf);
        return;
      }
      if (method === 'POST' && pathname === '/api/local-files/certify') {
        requirePerm(actor, 'localfile:certify');
        const body = await readJsonBody(req);
        const lf = store.mutate((st) => certifyAndLockLocalFile(st, body.period, actor, body.notes));
        await emitDomainEvent('local_file.certified_locked', { localFileId: lf.id, period: lf.period, kid: lf.certificate.kid });
        sendJson(res, 200, lf);
        return;
      }

      // Close / ERP Posting Release Gate
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        requirePerm(actor, 'gate:evaluate');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => evaluateCloseGate(st, body.period || '2026-Q3', actor));
        sendJson(res, result.httpStatus === 423 ? 423 : 200, result);
        return;
      }

      // Global Tax Audit Freeze
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'freeze:toggle');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => toggleGlobalAuditFreeze(st, body.frozen, body.reason, actor));
        await emitDomainEvent('governance.audit_freeze_changed', result);
        sendJson(res, 200, result);
        return;
      }

      // Exception Waivers (Dual-Control TPWA1)
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'read');
        sendJson(res, 200, { waivers: store.getState().waivers || [] });
        return;
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waiver:request');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => requestWaiver(st, body, actor));
        await emitDomainEvent('waiver.requested', { waiverId: waiver.id, period: waiver.period });
        sendJson(res, 201, waiver);
        return;
      }
      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        requirePerm(actor, 'waiver:approve');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => approveWaiver(st, waiverApproveMatch[1], actor, body.notes));
        await emitDomainEvent('waiver.approved', { waiverId: waiver.id, period: waiver.period });
        sendJson(res, 200, waiver);
        return;
      }
      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        requirePerm(actor, 'waiver:revoke');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => revokeWaiver(st, waiverRevokeMatch[1], actor, body.reason));
        await emitDomainEvent('waiver.revoked', { waiverId: waiver.id, period: waiver.period });
        sendJson(res, 200, waiver);
        return;
      }

      // 24h-Cooldown Posture Radar Sweep (TPPS1)
      if (method === 'GET' && pathname === '/api/radar/sweeps') {
        requirePerm(actor, 'read');
        sendJson(res, 200, { sweeps: store.getState().radarSweeps || [] });
        return;
      }
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requirePerm(actor, 'radar:run');
        const body = await readJsonBody(req);
        const force = Boolean(body.force) && actor.role === 'ADMIN';
        const sweep = store.mutate((st) => runRadarSweep(st, actor, { force }));
        await emitDomainEvent('radar.sweep_executed', { sweepId: sweep.id, complianceScoreBps: sweep.complianceScoreBps });
        sendJson(res, 201, sweep);
        return;
      }

      // Encrypted Intercompany Vault (AES-256-GCM AAD + KEK Rotation + 10-Yr Legal Hold + Crypto-Shred)
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        requirePerm(actor, 'read');
        const entityId = urlObj.searchParams.get('entityId');
        if (entityId) checkEntityAccess(actor, entityId);
        const artifacts = listVaultArtifacts(store.getState(), {
          entityId: entityId || null,
          entityIds: actor.entityIds,
        });
        sendJson(res, 200, {
          activeKekId: store.getState().vault.activeKekId,
          artifacts,
        });
        return;
      }
      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        checkEntityAccess(actor, body.entityId);
        const meta = store.mutate((st) => storeVaultArtifact(st, body, actor));
        sendJson(res, 201, meta);
        return;
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requirePerm(actor, 'vault:read');
        const body = await readJsonBody(req);
        const target = (store.getState().vault.artifacts || []).find((a) => a.id === vaultDecryptMatch[1]);
        if (target) checkEntityAccess(actor, target.entityId);
        const doc = store.mutate((st) => decryptVaultArtifact(st, vaultDecryptMatch[1], actor, body.reason));
        sendJson(res, 200, doc);
        return;
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requirePerm(actor, 'vault:hold');
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => setLegalHold(st, vaultHoldMatch[1], body.legalHold, actor, body.reason));
        sendJson(res, 200, meta);
        return;
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requirePerm(actor, 'vault:hold');
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => shredVaultArtifact(st, vaultShredMatch[1], actor, body.reason));
        sendJson(res, 200, meta);
        return;
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, '*');
        const rotated = store.mutate((st) => rotateVaultKek(st, actor));
        sendJson(res, 200, rotated);
        return;
      }

      // Portal Invites & IDR Responses (Admin/Tax Director/Controller)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'read');
        const invites = (store.getState().portalInvites || []).map((i) => ({
          id: i.id,
          auditorName: i.auditorName,
          auditorFirm: i.auditorFirm,
          period: i.period,
          entityIds: i.entityIds,
          status: i.status,
          expiresAt: i.expiresAt,
          createdAt: i.createdAt,
        }));
        sendJson(res, 200, { invites, idrRequests: store.getState().idrRequests || [] });
        return;
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:manage');
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        sendJson(res, 201, invite);
        return;
      }
      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        requirePerm(actor, 'portal:manage');
        const result = store.mutate((st) => revokePortalInvite(st, inviteRevokeMatch[1], actor));
        sendJson(res, 200, result);
        return;
      }
      const idrRespondMatch = pathname.match(/^\/api\/portal\/idr\/([^/]+)\/respond$/);
      if (method === 'POST' && idrRespondMatch) {
        requirePerm(actor, 'portal:manage');
        const body = await readJsonBody(req);
        const idr = store.mutate((st) => respondIdrQuestion(st, idrRespondMatch[1], body.response, actor));
        sendJson(res, 200, idr);
        return;
      }

      // Signing Keys & Offline Certificate Verification
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm(actor, '*');
        const result = store.mutate((st) => rotateSigningKeys(st, actor));
        sendJson(res, 200, result);
        return;
      }
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requirePerm(actor, 'read');
        const body = await readJsonBody(req);
        const verdict = verifyCertificateWithJwks(body.token, getJwks(store.getState()), body.expectedPrefix || null);
        sendJson(res, 200, verdict);
        return;
      }

      // Webhooks (SSRF Guard + Dual-Secret Rotation + Replay)
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'read');
        const hooks = (store.getState().webhooks || []).map((w) => ({
          id: w.id,
          url: w.url,
          events: w.events,
          entityId: w.entityId,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          rotatedAt: w.rotatedAt,
          createdAt: w.createdAt,
        }));
        sendJson(res, 200, {
          webhooks: hooks,
          deliveries: store.getState().webhookDeliveries || [],
        });
        return;
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhook:manage');
        const body = await readJsonBody(req);
        const wh = store.mutate((st) => registerWebhook(st, body, actor, webhookOptions));
        sendJson(res, 201, wh);
        return;
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        requirePerm(actor, 'webhook:manage');
        const rotated = store.mutate((st) => rotateWebhookSecret(st, whRotateMatch[1], actor));
        sendJson(res, 200, rotated);
        return;
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requirePerm(actor, 'webhook:manage');
        const dlv = await replayDelivery(store.getState(), whReplayMatch[1], actor, webhookOptions);
        store.persist();
        sendJson(res, 200, dlv);
        return;
      }

      // Exports (UTF-8 BOM CSV + XSS-Safe A4 Local File HTML)
      if (method === 'GET' && pathname === '/api/exports/transactions.csv') {
        requirePerm(actor, 'read');
        const period = urlObj.searchParams.get('period') || null;
        const buf = exportTransactionsCsv(store.getState(), period, actor.entityIds);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="transferforge-transactions.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/eliminations.csv') {
        requirePerm(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q3';
        const buf = exportEliminationsCsv(store.getState(), period, actor.entityIds);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="transferforge-eliminations-${period}.csv"`,
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/cbcr.csv') {
        requirePerm(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q3';
        const buf = exportCbcrCsv(store.getState(), period, actor.entityIds);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="transferforge-cbcr-${period}.csv"`,
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/local-file.html') {
        requirePerm(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q3';
        const html = exportLocalFileHtml(store.getState(), period, actor.entityIds);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(html, 'utf8'),
        });
        res.end(html);
        return;
      }

      // Audit Log & Hash Chain Verification
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'read');
        const logs = store.getState().auditLog || [];
        sendJson(res, 200, {
          verification: verifyAuditChain(logs),
          entries: logs.slice(-100).reverse(),
        });
        return;
      }

      sendJson(res, 404, { error: 'API route not found', code: 'NOT_FOUND' });
    } catch (err) {
      sendError(res, err);
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  server.shutdown = async () => {
    sseHub.closeAll();
    await new Promise((resolve) => server.close(resolve));
  };

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3075);
  const dataFile = process.env.TRANSFERFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'transferforge-state.json');
  const allowLocalhostWebhooks = process.env.TRANSFERFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true';
  const srv = createServer({ dataFile, allowLocalhostWebhooks });
  srv.listen(port, '0.0.0.0', () => {
    process.stdout.write(`TransferForge listening on http://127.0.0.1:${port}\n`);
  });
}

module.exports = { createServer };
