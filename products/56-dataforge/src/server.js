'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const { URL } = require('url');
const {
  sha256Hex,
  sanitizeObject,
  buildJwks,
  verifyCertificateWithJwks,
  KEY_PREFIX_TO_ROLE,
} = require('./security');
const { DataForgeStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  registerWebhook,
  rotateWebhookSecret,
  deleteWebhook,
  dispatchWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  lintContract,
  diffSchemas,
  createContract,
  updateContract,
  exportOdcsYaml,
} = require('./contract-engine');
const {
  addLineageEdge,
  deleteLineageEdge,
  computeBlastRadius,
} = require('./lineage-engine');
const {
  ingestQualityRun,
  evaluateDataGate,
  resolveIncident,
} = require('./quality-engine');
const {
  requestWaiver,
  approveWaiver,
  rejectWaiver,
  revokeWaiver,
} = require('./waiver-engine');
const {
  getWorkspaceSummary,
  runRadarSweep,
  certifyMonthlySla,
  certifyWorkspacePosture,
} = require('./radar-engine');
const {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  createPortalShare,
  authenticatePortalShare,
  verifyPortalAccess,
  getZeroLeakagePortalPayload,
  revokePortalTokens,
} = require('./vault-engine');
const {
  exportCsv,
  renderGovernancePackHtml,
  renderPrometheusMetrics,
} = require('./exporters');
const { registerApiKey, seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const CSP_HEADER =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'";

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendSecurityHeaders(res) {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('content-security-policy', CSP_HEADER);
}

function sendJson(res, statusCode, payload) {
  sendSecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  sendSecurityHeaders(res);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(statusCode, {
    'content-type': contentType,
    'content-length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload too large');
        err.statusCode = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        const err = new Error('Malformed JSON request body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req) {
  const headerKey = req.headers['x-api-key'];
  if (typeof headerKey === 'string' && headerKey.trim()) return headerKey.trim();
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7).trim();
    if (!token.startsWith('DFCP1.')) return token;
  }
  return null;
}

function extractPortalToken(req) {
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  const h = req.headers['x-portal-token'];
  return typeof h === 'string' ? h.trim() : null;
}

function projectContractForActor(contract, actor) {
  if (actor.role !== 'observer') return contract;
  return {
    ...contract,
    internalNotes: '[REDACTED_FOR_OBSERVER]',
    warehouseConnectionHint: '[REDACTED_FOR_OBSERVER]',
  };
}

function projectIncidentForActor(incident, actor) {
  if (actor.role !== 'observer') return incident;
  return {
    ...incident,
    internalPostmortemNotes: '[REDACTED_FOR_OBSERVER]',
  };
}

function checkKeyScope(actor, contract) {
  if (!contract) return true;
  if (Array.isArray(actor.allowedDomains) && actor.allowedDomains.length > 0) {
    if (!actor.allowedDomains.includes(contract.domain)) {
      const err = new Error(`API key is not authorized for domain "${contract.domain}"`);
      err.statusCode = 403;
      err.code = 'KEY_SCOPE_FORBIDDEN';
      throw err;
    }
  }
  if (Array.isArray(actor.allowedDatasets) && actor.allowedDatasets.length > 0) {
    if (!actor.allowedDatasets.includes(contract.datasetKey)) {
      const err = new Error(`API key is not authorized for dataset "${contract.datasetKey}"`);
      err.statusCode = 403;
      err.code = 'KEY_SCOPE_FORBIDDEN';
      throw err;
    }
  }
  return true;
}

function requireRole(actor, allowedRoles) {
  if (!allowedRoles.includes(actor.role)) {
    const err = new Error(`Role "${actor.role}" is not permitted for this operation`);
    err.statusCode = 403;
    err.code = 'ROLE_FORBIDDEN';
    throw err;
  }
}

function createServer(options = {}) {
  const dataFile = options.dataFile === undefined ? process.env.DATAFORGE_DATA_FILE || null : options.dataFile;
  const allowLocalhostWebhooks = Boolean(
    options.allowLocalhostWebhooks ?? (process.env.DATAFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true')
  );
  const store = new DataForgeStore({ filePath: dataFile });
  const sseHub = new SseHub();
  const startedAt = Date.now();
  let bootstrapKeys = null;

  if (options.seed !== false && store.state.contracts.length === 0) {
    bootstrapKeys = seedDemoWorkspace(store);
  }

  function authenticate(req, parsedUrl) {
    const rawKey = extractApiKey(req) || parsedUrl.searchParams.get('apiKey');
    if (!rawKey) {
      const err = new Error('Missing API key (provide X-API-Key or Authorization: Bearer)');
      err.statusCode = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    const keyHash = sha256Hex(rawKey);
    const keyRec = (store.state.apiKeys || []).find((k) => k.active && k.keyHash === keyHash);
    if (!keyRec) {
      const err = new Error('Invalid or revoked API key');
      err.statusCode = 401;
      err.code = 'INVALID_API_KEY';
      throw err;
    }
    return {
      id: keyRec.id,
      label: `${keyRec.name} (${keyRec.role})`,
      role: keyRec.role,
      allowedDomains: keyRec.allowedDomains || [],
      allowedDatasets: keyRec.allowedDatasets || [],
    };
  }

  function serveStatic(res, relFile) {
    const safePath = path.normalize(relFile).replace(/^(\.\.[/\\])+/, '');
    const fullPath = path.join(PUBLIC_DIR, safePath);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
    }
    const ext = path.extname(fullPath).toLowerCase();
    const mime = STATIC_MIME[ext] || 'application/octet-stream';
    const content = fs.readFileSync(fullPath);
    sendSecurityHeaders(res);
    res.writeHead(200, {
      'content-type': mime,
      'content-length': content.length,
      'cache-control': 'no-cache',
    });
    res.end(content);
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    // Public discovery & static assets
    if (method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, {
        ok: true,
        service: 'dataforge',
        version: '1.0.0',
        uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
      });
    }
    if (method === 'GET' && pathname === '/.well-known/jwks.json') {
      return sendJson(res, 200, buildJwks(store.state.signingKeys));
    }
    if (method === 'GET' && pathname === '/metrics') {
      return sendText(res, 200, renderPrometheusMetrics(store), 'text/plain; version=0.0.4; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/api/public/summary') {
      const s = getWorkspaceSummary(store);
      return sendJson(res, 200, {
        workspaceName: s.workspaceName,
        workspaceSlug: s.workspaceSlug,
        frozen: s.frozen,
        totalContracts: s.totalContracts,
        healthyCount: s.healthyCount,
        failingCount: s.failingCount,
        avgHealthScore: s.avgHealthScore,
        openIncidents: s.openIncidents,
        evaluatedAt: s.evaluatedAt,
      });
    }
    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return serveStatic(res, 'index.html');
    }
    if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
      return serveStatic(res, pathname.slice(1));
    }
    if (method === 'GET' && /^\/portal\/[a-z0-9_-]+$/i.test(pathname)) {
      return serveStatic(res, 'portal.html');
    }

    // Zero-Leakage Consumer Portal APIs
    const portalAuthMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/auth$/i);
    if (method === 'POST' && portalAuthMatch) {
      const body = await readJsonBody(req);
      const authRes = authenticatePortalShare(store, portalAuthMatch[1], body.pin);
      return sendJson(res, 200, authRes);
    }
    const portalDataMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/data$/i);
    if (method === 'GET' && portalDataMatch) {
      const token = extractPortalToken(req);
      const { share } = verifyPortalAccess(store, token, portalDataMatch[1]);
      return sendJson(res, 200, getZeroLeakagePortalPayload(store, share));
    }
    const portalCertMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/certify-sla$/i);
    if (method === 'POST' && portalCertMatch) {
      const token = extractPortalToken(req);
      const { share } = verifyPortalAccess(store, token, portalCertMatch[1]);
      const body = await readJsonBody(req);
      const cert = certifyMonthlySla(
        store,
        { period: body.period, datasetKey: body.datasetKey || null },
        `portal:${share.slug}`
      );
      return sendJson(res, 201, { certificate: cert });
    }

    // Authenticated API routes
    const actor = authenticate(req, parsedUrl);

    if (method === 'GET' && pathname === '/api/summary') {
      return sendJson(res, 200, {
        summary: getWorkspaceSummary(store),
        auditChain: store.verifyAuditChain(),
        activeKid: store.state.signingKeys.activeKid,
        activeKekId: store.state.vault.activeKekId,
        actor: { role: actor.role, label: actor.label },
      });
    }

    if (method === 'GET' && pathname === '/api/stream') {
      sendSecurityHeaders(res);
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        connection: 'keep-alive',
      });
      res.write(`event: connected\ndata: ${JSON.stringify({ workspace: store.state.workspace.slug, role: actor.role })}\n\n`);
      sseHub.addClient(res, {
        domain: parsedUrl.searchParams.get('domain'),
        datasetKey: parsedUrl.searchParams.get('datasetKey'),
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/workspace/freeze') {
      requireRole(actor, ['admin']);
      const body = await readJsonBody(req);
      const frozen = Boolean(body.frozen);
      store.state.workspace.frozen = frozen;
      store.state.workspace.freezeReason = frozen ? String(body.reason || 'Emergency pipeline freeze').trim() : null;
      store.state.workspace.frozenAt = frozen ? new Date().toISOString() : null;
      store.state.workspace.frozenBy = frozen ? actor.label : null;
      store.appendAudit({
        action: frozen ? 'workspace.frozen' : 'workspace.unfrozen',
        actor: actor.label,
        resourceType: 'workspace',
        resourceId: store.state.workspace.slug,
        details: { frozen, reason: store.state.workspace.freezeReason },
      });
      store.save();
      sseHub.broadcast('workspace.frozen', { frozen, reason: store.state.workspace.freezeReason });
      await dispatchWebhookEvent(
        store,
        frozen ? 'workspace.frozen' : 'workspace.unfrozen',
        { frozen, reason: store.state.workspace.freezeReason },
        { allowLocalhost: allowLocalhostWebhooks }
      );
      return sendJson(res, 200, { workspace: store.state.workspace });
    }

    if (method === 'POST' && pathname === '/api/keys/rotate-signing') {
      requireRole(actor, ['admin']);
      const nextKey = store.rotateSigningKey(actor.label);
      return sendJson(res, 200, {
        activeKid: nextKey.kid,
        jwks: buildJwks(store.state.signingKeys),
      });
    }

    if (method === 'GET' && pathname === '/api/api-keys') {
      requireRole(actor, ['admin']);
      return sendJson(res, 200, {
        apiKeys: store.state.apiKeys.map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          masked: k.masked,
          allowedDomains: k.allowedDomains,
          allowedDatasets: k.allowedDatasets,
          active: k.active,
          createdAt: k.createdAt,
        })),
      });
    }

    if (method === 'POST' && pathname === '/api/api-keys') {
      requireRole(actor, ['admin']);
      const body = await readJsonBody(req);
      const role = String(body.role || 'observer').trim();
      if (!Object.values(KEY_PREFIX_TO_ROLE).includes(role)) {
        return sendJson(res, 400, { error: 'INVALID_ROLE', message: `Unsupported role "${role}"` });
      }
      const created = registerApiKey(
        store,
        {
          name: String(body.name || `${role} key`).trim(),
          role,
          allowedDomains: Array.isArray(body.allowedDomains) ? body.allowedDomains : [],
          allowedDatasets: Array.isArray(body.allowedDatasets) ? body.allowedDatasets : [],
        },
        actor.label
      );
      store.appendAudit({
        action: 'api_key.created',
        actor: actor.label,
        resourceType: 'api_key',
        resourceId: created.record.id,
        details: { role, allowedDomains: created.record.allowedDomains, allowedDatasets: created.record.allowedDatasets },
      });
      store.save();
      return sendJson(res, 201, {
        apiKey: created.plaintext,
        record: {
          id: created.record.id,
          name: created.record.name,
          role: created.record.role,
          masked: created.record.masked,
          allowedDomains: created.record.allowedDomains,
          allowedDatasets: created.record.allowedDatasets,
        },
      });
    }

    const delKeyMatch = pathname.match(/^\/api\/api-keys\/([a-z0-9_]+)$/i);
    if (method === 'DELETE' && delKeyMatch) {
      requireRole(actor, ['admin']);
      const rec = store.state.apiKeys.find((k) => k.id === delKeyMatch[1]);
      if (!rec) return sendJson(res, 404, { error: 'KEY_NOT_FOUND', message: 'API key not found' });
      rec.active = false;
      store.appendAudit({
        action: 'api_key.revoked',
        actor: actor.label,
        resourceType: 'api_key',
        resourceId: rec.id,
        details: { role: rec.role },
      });
      store.save();
      return sendJson(res, 200, { revoked: true, id: rec.id });
    }

    // Contracts
    if (method === 'POST' && pathname === '/api/contracts/lint') {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer', 'data_governance', 'pipeline_runtime', 'observer']);
      const body = await readJsonBody(req);
      const lint = lintContract(body);
      return sendJson(res, 200, { lint });
    }

    if (method === 'GET' && pathname === '/api/contracts') {
      const domainFilter = parsedUrl.searchParams.get('domain');
      const tierFilter = parsedUrl.searchParams.get('tier');
      const list = (store.state.contracts || [])
        .filter((c) => {
          if (actor.allowedDomains.length > 0 && !actor.allowedDomains.includes(c.domain)) return false;
          if (actor.allowedDatasets.length > 0 && !actor.allowedDatasets.includes(c.datasetKey)) return false;
          if (domainFilter && c.domain !== domainFilter.toLowerCase()) return false;
          if (tierFilter && c.tier !== tierFilter.toLowerCase()) return false;
          return true;
        })
        .map((c) => projectContractForActor(c, actor));
      return sendJson(res, 200, { contracts: list });
    }

    if (method === 'POST' && pathname === '/api/contracts') {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer']);
      const body = await readJsonBody(req);
      if (actor.allowedDomains.length > 0 && body.domain && !actor.allowedDomains.includes(String(body.domain).toLowerCase())) {
        return sendJson(res, 403, { error: 'KEY_SCOPE_FORBIDDEN', message: 'Key cannot create contract in this domain' });
      }
      const { contract, lint } = createContract(store, body, actor.label);
      sseHub.broadcast('contract.created', { datasetKey: contract.datasetKey, version: contract.version }, { domain: contract.domain, datasetKey: contract.datasetKey });
      return sendJson(res, 201, { contract, lint });
    }

    const contractMatch = pathname.match(/^\/api\/contracts\/([a-z0-9_.-]+)$/i);
    if (contractMatch && method === 'GET') {
      const contract = store.state.contracts.find((c) => c.datasetKey === contractMatch[1].toLowerCase());
      if (!contract) return sendJson(res, 404, { error: 'CONTRACT_NOT_FOUND', message: 'Contract not found' });
      checkKeyScope(actor, contract);
      return sendJson(res, 200, {
        contract: projectContractForActor(contract, actor),
        blastRadius: computeBlastRadius(store, contract.datasetKey),
      });
    }

    if (contractMatch && method === 'PATCH') {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer']);
      const existing = store.state.contracts.find((c) => c.datasetKey === contractMatch[1].toLowerCase());
      if (!existing) return sendJson(res, 404, { error: 'CONTRACT_NOT_FOUND', message: 'Contract not found' });
      checkKeyScope(actor, existing);
      const body = await readJsonBody(req);
      const resUpdate = updateContract(store, existing.datasetKey, body, actor.label);
      sseHub.broadcast('contract.updated', { datasetKey: resUpdate.contract.datasetKey, version: resUpdate.contract.version }, { domain: resUpdate.contract.domain, datasetKey: resUpdate.contract.datasetKey });
      return sendJson(res, 200, resUpdate);
    }

    const contractFreezeMatch = pathname.match(/^\/api\/contracts\/([a-z0-9_.-]+)\/freeze$/i);
    if (contractFreezeMatch && method === 'POST') {
      requireRole(actor, ['admin', 'data_engineer', 'data_governance']);
      const contract = store.state.contracts.find((c) => c.datasetKey === contractFreezeMatch[1].toLowerCase());
      if (!contract) return sendJson(res, 404, { error: 'CONTRACT_NOT_FOUND', message: 'Contract not found' });
      checkKeyScope(actor, contract);
      const body = await readJsonBody(req);
      contract.frozen = Boolean(body.frozen);
      contract.freezeReason = contract.frozen ? String(body.reason || 'Dataset quarantined').trim() : null;
      store.appendAudit({
        action: contract.frozen ? 'contract.frozen' : 'contract.unfrozen',
        actor: actor.label,
        resourceType: 'contract',
        resourceId: contract.datasetKey,
        details: { frozen: contract.frozen, reason: contract.freezeReason },
      });
      store.save();
      return sendJson(res, 200, { datasetKey: contract.datasetKey, frozen: contract.frozen, freezeReason: contract.freezeReason });
    }

    const contractDiffMatch = pathname.match(/^\/api\/contracts\/([a-z0-9_.-]+)\/diff-schema$/i);
    if (contractDiffMatch && method === 'POST') {
      const contract = store.state.contracts.find((c) => c.datasetKey === contractDiffMatch[1].toLowerCase());
      if (!contract) return sendJson(res, 404, { error: 'CONTRACT_NOT_FOUND', message: 'Contract not found' });
      checkKeyScope(actor, contract);
      const body = await readJsonBody(req);
      const diff = diffSchemas(contract.columns, body.observedSchema || body.columns || [], { tier: contract.tier });
      return sendJson(res, 200, { datasetKey: contract.datasetKey, contractVersion: contract.version, diff });
    }

    const contractOdcsMatch = pathname.match(/^\/api\/contracts\/([a-z0-9_.-]+)\/odcs$/i);
    if (contractOdcsMatch && method === 'GET') {
      const contract = store.state.contracts.find((c) => c.datasetKey === contractOdcsMatch[1].toLowerCase());
      if (!contract) return sendJson(res, 404, { error: 'CONTRACT_NOT_FOUND', message: 'Contract not found' });
      checkKeyScope(actor, contract);
      return sendText(res, 200, exportOdcsYaml(contract), 'application/yaml; charset=utf-8');
    }

    // Lineage
    if (method === 'GET' && pathname === '/api/lineage') {
      return sendJson(res, 200, { edges: store.state.lineageEdges || [] });
    }

    if (method === 'POST' && pathname === '/api/lineage') {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer']);
      const body = await readJsonBody(req);
      const edge = addLineageEdge(store, body, actor.label);
      return sendJson(res, 201, { edge });
    }

    const delLinMatch = pathname.match(/^\/api\/lineage\/([a-z0-9_]+)$/i);
    if (method === 'DELETE' && delLinMatch) {
      requireRole(actor, ['admin', 'data_engineer']);
      const removed = deleteLineageEdge(store, delLinMatch[1], actor.label);
      return sendJson(res, 200, { deleted: true, edge: removed });
    }

    const blastMatch = pathname.match(/^\/api\/lineage\/([a-z0-9_.-]+)\/blast-radius$/i);
    if (method === 'GET' && blastMatch) {
      const contract = store.state.contracts.find((c) => c.datasetKey === blastMatch[1].toLowerCase());
      if (!contract) return sendJson(res, 404, { error: 'CONTRACT_NOT_FOUND', message: 'Contract not found' });
      checkKeyScope(actor, contract);
      const col = parsedUrl.searchParams.get('column') || null;
      return sendJson(res, 200, { blastRadius: computeBlastRadius(store, contract.datasetKey, { column: col }) });
    }

    // Quality Runs
    if (method === 'GET' && pathname === '/api/quality/runs') {
      const dsFilter = parsedUrl.searchParams.get('datasetKey');
      const runs = (store.state.qualityRuns || []).filter((r) => {
        if (actor.allowedDomains.length > 0 && !actor.allowedDomains.includes(r.domain)) return false;
        if (actor.allowedDatasets.length > 0 && !actor.allowedDatasets.includes(r.datasetKey)) return false;
        if (dsFilter && r.datasetKey !== dsFilter.toLowerCase()) return false;
        return true;
      });
      return sendJson(res, 200, { runs: runs.slice(0, 100) });
    }

    if (method === 'POST' && pathname === '/api/quality/runs') {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer', 'pipeline_runtime']);
      const body = await readJsonBody(req);
      const targetContract = store.state.contracts.find((c) => c.datasetKey === String(body.datasetKey || '').trim().toLowerCase());
      if (targetContract) checkKeyScope(actor, targetContract);
      const result = ingestQualityRun(store, body, actor);
      if (!result.deduplicated) {
        sseHub.broadcast(
          'quality.run',
          { runId: result.run.id, datasetKey: result.run.datasetKey, status: result.run.status, healthScore: result.run.healthScore },
          { domain: result.run.domain, datasetKey: result.run.datasetKey }
        );
        await dispatchWebhookEvent(
          store,
          result.run.status === 'FAIL' ? 'quality.run.failed' : 'quality.run.completed',
          {
            runId: result.run.id,
            datasetKey: result.run.datasetKey,
            status: result.run.status,
            healthScore: result.run.healthScore,
            openedIncidents: result.openedIncidents.map((i) => i.id),
          },
          { allowLocalhost: allowLocalhostWebhooks }
        );
      }
      return sendJson(res, result.deduplicated ? 200 : 201, result);
    }

    // CI/CD Data Gate
    if (method === 'POST' && pathname === '/api/gate/evaluate') {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer', 'data_governance', 'pipeline_runtime', 'observer']);
      const body = await readJsonBody(req);
      const targetContract = store.state.contracts.find((c) => c.datasetKey === String(body.datasetKey || '').trim().toLowerCase());
      if (targetContract) checkKeyScope(actor, targetContract);
      const gate = evaluateDataGate(store, body);
      return sendJson(res, gate.httpStatus, gate);
    }

    // Incidents
    if (method === 'GET' && pathname === '/api/incidents') {
      const statusFilter = parsedUrl.searchParams.get('status');
      const list = (store.state.incidents || [])
        .filter((i) => {
          if (actor.allowedDomains.length > 0 && !actor.allowedDomains.includes(i.domain)) return false;
          if (actor.allowedDatasets.length > 0 && !actor.allowedDatasets.includes(i.datasetKey)) return false;
          if (statusFilter && i.status !== statusFilter.toLowerCase()) return false;
          return true;
        })
        .map((i) => projectIncidentForActor(i, actor));
      return sendJson(res, 200, { incidents: list });
    }

    const incAckMatch = pathname.match(/^\/api\/incidents\/([a-z0-9_]+)\/acknowledge$/i);
    if (method === 'POST' && incAckMatch) {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer', 'data_governance']);
      const body = await readJsonBody(req);
      const inc = resolveIncident(store, incAckMatch[1], 'acknowledge', actor, body.note);
      return sendJson(res, 200, { incident: inc });
    }

    const incResMatch = pathname.match(/^\/api\/incidents\/([a-z0-9_]+)\/resolve$/i);
    if (method === 'POST' && incResMatch) {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer', 'data_governance']);
      const body = await readJsonBody(req);
      const inc = resolveIncident(store, incResMatch[1], 'resolve', actor, body.note);
      return sendJson(res, 200, { incident: inc });
    }

    // Dual-Control Waivers
    if (method === 'GET' && pathname === '/api/waivers') {
      const list = (store.state.waivers || []).filter((w) => {
        if (actor.allowedDomains.length > 0 && !actor.allowedDomains.includes(w.domain)) return false;
        if (actor.allowedDatasets.length > 0 && !actor.allowedDatasets.includes(w.datasetKey)) return false;
        return true;
      });
      return sendJson(res, 200, { waivers: list });
    }

    if (method === 'POST' && pathname === '/api/waivers') {
      requireRole(actor, ['admin', 'data_engineer', 'analytics_engineer']);
      const body = await readJsonBody(req);
      const targetContract = store.state.contracts.find((c) => c.datasetKey === String(body.datasetKey || '').trim().toLowerCase());
      if (targetContract) checkKeyScope(actor, targetContract);
      const waiver = requestWaiver(store, body, actor);
      return sendJson(res, 201, { waiver });
    }

    const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([a-z0-9_]+)\/approve$/i);
    if (method === 'POST' && waiverApproveMatch) {
      requireRole(actor, ['admin', 'data_governance']);
      const body = await readJsonBody(req);
      const waiver = approveWaiver(store, waiverApproveMatch[1], actor, body.note);
      sseHub.broadcast('waiver.approved', { waiverId: waiver.id, datasetKey: waiver.datasetKey, certId: waiver.certificate?.certId });
      return sendJson(res, 200, { waiver });
    }

    const waiverRejectMatch = pathname.match(/^\/api\/waivers\/([a-z0-9_]+)\/reject$/i);
    if (method === 'POST' && waiverRejectMatch) {
      requireRole(actor, ['admin', 'data_governance']);
      const body = await readJsonBody(req);
      const waiver = rejectWaiver(store, waiverRejectMatch[1], actor, body.reason);
      return sendJson(res, 200, { waiver });
    }

    const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([a-z0-9_]+)\/revoke$/i);
    if (method === 'POST' && waiverRevokeMatch) {
      requireRole(actor, ['admin', 'data_governance']);
      const body = await readJsonBody(req);
      const waiver = revokeWaiver(store, waiverRevokeMatch[1], actor, body.reason);
      return sendJson(res, 200, { waiver });
    }

    // Radar & Certificates
    if (method === 'POST' && pathname === '/api/radar/sweep') {
      requireRole(actor, ['admin', 'data_engineer', 'data_governance', 'pipeline_runtime']);
      const body = await readJsonBody(req);
      const report = runRadarSweep(store, body, actor);
      return sendJson(res, 200, report);
    }

    if (method === 'GET' && pathname === '/api/radar/alerts') {
      return sendJson(res, 200, { alerts: store.state.radarAlerts || [] });
    }

    if (method === 'POST' && pathname === '/api/certificates/sla') {
      requireRole(actor, ['admin', 'data_governance']);
      const body = await readJsonBody(req);
      const cert = certifyMonthlySla(store, body, actor);
      return sendJson(res, 201, { certificate: cert });
    }

    if (method === 'POST' && pathname === '/api/certificates/posture') {
      requireRole(actor, ['admin', 'data_governance']);
      const cert = certifyWorkspacePosture(store, actor);
      return sendJson(res, 201, { certificate: cert });
    }

    if (method === 'GET' && pathname === '/api/certificates') {
      return sendJson(res, 200, { certificates: (store.state.certificates || []).slice(0, 100) });
    }

    if (method === 'POST' && pathname === '/api/certificates/verify') {
      const body = await readJsonBody(req);
      const verify = verifyCertificateWithJwks(body.certificate || body, buildJwks(store.state.signingKeys));
      return sendJson(res, 200, verify);
    }

    // AES-256-GCM Quarantine Vault
    if (method === 'GET' && pathname === '/api/vault/artifacts') {
      requireRole(actor, ['admin', 'data_engineer', 'data_governance']);
      return sendJson(res, 200, {
        activeKekId: store.state.vault.activeKekId,
        artifacts: (store.state.vault.artifacts || []).map((a) => ({
          id: a.id,
          datasetKey: a.datasetKey,
          title: a.title,
          classification: a.classification,
          kekId: a.kekId,
          plaintextSha256: a.plaintextSha256,
          byteLength: a.byteLength,
          redactedSecretCount: a.redactedSecretCount,
          createdBy: a.createdBy,
          createdAt: a.createdAt,
        })),
      });
    }

    if (method === 'POST' && pathname === '/api/vault/artifacts') {
      requireRole(actor, ['admin', 'data_engineer', 'data_governance']);
      const body = await readJsonBody(req);
      const artifact = storeVaultArtifact(store, body, actor);
      return sendJson(res, 201, { artifact });
    }

    const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([a-z0-9_]+)\/decrypt$/i);
    if (method === 'POST' && vaultDecryptMatch) {
      requireRole(actor, ['admin', 'data_governance']);
      const decrypted = decryptVaultArtifact(store, vaultDecryptMatch[1], actor);
      return sendJson(res, 200, { artifact: decrypted });
    }

    if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
      requireRole(actor, ['admin']);
      const result = rotateVaultKek(store, actor);
      return sendJson(res, 200, result);
    }

    // Consumer Portals Management
    if (method === 'GET' && pathname === '/api/portals') {
      requireRole(actor, ['admin', 'data_governance', 'data_engineer']);
      return sendJson(res, 200, {
        portals: (store.state.portalShares || []).map((p) => ({
          id: p.id,
          slug: p.slug,
          consumerName: p.consumerName,
          allowedDomains: p.allowedDomains,
          allowedDatasets: p.allowedDatasets,
          active: p.active,
          portalPath: `/portal/${p.slug}`,
          createdAt: p.createdAt,
        })),
      });
    }

    if (method === 'POST' && pathname === '/api/portals') {
      requireRole(actor, ['admin', 'data_governance']);
      const body = await readJsonBody(req);
      const portal = createPortalShare(store, body, actor);
      return sendJson(res, 201, { portal });
    }

    const portalRevokeMatch = pathname.match(/^\/api\/portals\/([a-z0-9_-]+)\/revoke$/i);
    if (method === 'POST' && portalRevokeMatch) {
      requireRole(actor, ['admin', 'data_governance']);
      const resRevoke = revokePortalTokens(store, portalRevokeMatch[1], actor);
      return sendJson(res, 200, resRevoke);
    }

    // Webhooks
    if (method === 'GET' && pathname === '/api/webhooks') {
      requireRole(actor, ['admin', 'data_engineer']);
      return sendJson(res, 200, {
        webhooks: (store.state.webhooks || []).map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          createdAt: w.createdAt,
          rotatedAt: w.rotatedAt,
        })),
      });
    }

    if (method === 'POST' && pathname === '/api/webhooks') {
      requireRole(actor, ['admin']);
      const body = await readJsonBody(req);
      const hook = registerWebhook(store, body, actor, { allowLocalhost: allowLocalhostWebhooks });
      return sendJson(res, 201, { webhook: hook });
    }

    const hookRotateMatch = pathname.match(/^\/api\/webhooks\/([a-z0-9_]+)\/rotate-secret$/i);
    if (method === 'POST' && hookRotateMatch) {
      requireRole(actor, ['admin']);
      const hook = rotateWebhookSecret(store, hookRotateMatch[1], actor);
      return sendJson(res, 200, { webhook: hook });
    }

    const hookDelMatch = pathname.match(/^\/api\/webhooks\/([a-z0-9_]+)$/i);
    if (method === 'DELETE' && hookDelMatch) {
      requireRole(actor, ['admin']);
      const removed = deleteWebhook(store, hookDelMatch[1], actor);
      return sendJson(res, 200, { deleted: true, id: removed.id });
    }

    if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
      requireRole(actor, ['admin', 'data_engineer']);
      return sendJson(res, 200, { deliveries: (store.state.webhookDeliveries || []).slice(0, 100) });
    }

    const replayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([a-z0-9_]+)\/replay$/i);
    if (method === 'POST' && replayMatch) {
      requireRole(actor, ['admin', 'data_engineer']);
      const replayed = await replayDelivery(store, replayMatch[1], actor, { allowLocalhost: allowLocalhostWebhooks });
      return sendJson(res, 200, { delivery: replayed });
    }

    // Audit & Exports
    if (method === 'GET' && pathname === '/api/audit') {
      return sendJson(res, 200, {
        integrity: store.verifyAuditChain(),
        entries: (store.state.auditLog || []).slice(-100).reverse(),
      });
    }

    if (method === 'GET' && pathname === '/api/exports/csv') {
      const kind = parsedUrl.searchParams.get('kind') || 'contracts';
      const csv = exportCsv(store, kind);
      return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
        'content-disposition': `attachment; filename="dataforge-${kind}.csv"`,
      });
    }

    if (method === 'GET' && pathname === '/api/exports/governance-pack') {
      const html = renderGovernancePackHtml(store);
      return sendText(res, 200, html, 'text/html; charset=utf-8');
    }

    return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      const status = err.statusCode || 500;
      const code = err.code || 'INTERNAL_ERROR';
      sendJson(res, status, {
        error: code,
        message: err.message || 'Internal server error',
        ...(err.details ? { details: err.details } : {}),
      });
    });
  });

  function start(port = Number(process.env.DATAFORGE_PORT || process.env.PORT || 4056), host = '127.0.0.1') {
    return new Promise((resolve) => {
      server.listen(port, host, () => {
        const addr = server.address();
        resolve({ port: addr.port, host, bootstrapKeys });
      });
    });
  }

  function stop() {
    return new Promise((resolve) => {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      server.close(() => resolve());
    });
  }

  return {
    server,
    store,
    sseHub,
    bootstrapKeys,
    start,
    stop,
  };
}

if (require.main === module) {
  const app = createServer();
  app.start().then(({ port, host, bootstrapKeys }) => {
    console.log(`DataForge running at http://${host}:${port}/`);
    if (bootstrapKeys?.adminApiKey) {
      console.log(`Demo Admin API Key: ${bootstrapKeys.adminApiKey}`);
      console.log(`Demo Consumer Portal: http://${host}:${port}/portal/acme-analytics-sla (PIN: 5619)`);
    }
  });
}

module.exports = {
  createServer,
  CSP_HEADER,
};
