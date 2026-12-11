'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const {
  randomId,
  sanitizeObject,
  hashPin,
  verifyPin,
  signToken,
  verifyToken,
  signEd25519Certificate,
  verifyEd25519Certificate,
  buildJwks,
  parseUsdToMicros
} = require('./security');
const { FinOpsStore } = require('./store');
const { seedWorkspace } = require('./seed');
const { ingestFocusItems, ingestAiUsageEvent, calculateAiUsageMicros } = require('./ingest-engine');
const {
  resolveItemAllocations,
  computeAllocationReport,
  computeTenantUnitEconomics,
  upsertAllocationRule
} = require('./allocation-engine');
const {
  detectCostAnomalies,
  evaluateBudget,
  evaluateAllBudgets,
  evaluateBudgetGate,
  createBudget,
  approveBudgetOverride
} = require('./anomaly-engine');
const {
  createSavingsRecommendation,
  discoverSavingsOpportunities,
  markSavingsImplemented,
  verifySavingsRealized,
  runGovernanceSweep
} = require('./savings-engine');
const { storeVaultDocument, revealVaultDocument, rotateVaultKey } = require('./vault-engine');
const { registerWebhook, rotateWebhookSecret, dispatchWebhookEvent } = require('./webhook-engine');
const { exportFocusCsv, exportMarginsCsv, exportSavingsCsv, exportBoardPackHtml } = require('./exporters');
const { SseHub } = require('./sse-hub');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 5 * 1024 * 1024; // 5 MB for large CUR/FOCUS CSV batches

const STRICT_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function setSecurityHeaders(res, contentType = null, { allowWidgetCrossOrigin = false } = {}) {
  if (contentType) res.setHeader('Content-Type', contentType);
  res.setHeader('Content-Security-Policy', STRICT_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (allowWidgetCrossOrigin) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  }
}

function sendJson(res, status, data, opts = {}) {
  const payload = JSON.stringify(data);
  setSecurityHeaders(res, 'application/json; charset=utf-8', opts);
  res.statusCode = status;
  res.end(payload);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  setSecurityHeaders(res, contentType);
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.statusCode = status;
  res.end(text);
}

function sendError(res, err) {
  const status = err.status || 400;
  sendJson(res, status, {
    error: err.message || 'Request failed',
    code: err.code || `HTTP_${status}`
  });
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Payload exceeds maximum 5MB limit');
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  const raw = await readRawBody(req);
  if (!raw || !raw.trim()) return {};
  try {
    return sanitizeObject(JSON.parse(raw));
  } catch {
    const err = new Error('Malformed JSON request body');
    err.status = 400;
    err.code = 'INVALID_JSON';
    throw err;
  }
}

function buildPublicPosture(store) {
  const alloc = computeAllocationReport(store.state);
  const budgets = evaluateAllBudgets(store.state);
  const audit = store.verifyAuditChain();
  const verifiedAnnualMicros = (store.state.savings || [])
    .filter((s) => s.status === 'VERIFIED')
    .reduce((acc, s) => acc + s.realizedAnnualSavingsMicros, 0);

  const triggeredKillSwitches = budgets.filter((b) => b.killSwitchState === 'TRIGGERED_HARD_STOP').length;
  const openAnomalies = (store.state.anomalies || []).filter((a) => a.status === 'OPEN').length;

  let postureGrade = 'EXCELLENT';
  if (triggeredKillSwitches > 0 || alloc.allocationCoveragePct < 80) {
    postureGrade = 'ATTENTION_REQUIRED';
  } else if (openAnomalies > 0 || alloc.allocationCoveragePct < 95) {
    postureGrade = 'GUARDED';
  }

  const signingKey = store.getActiveSigningKey();
  const claims = {
    workspaceName: store.state.workspace.name,
    postureGrade,
    allocationCoveragePct: alloc.allocationCoveragePct,
    tagCompliancePct: alloc.tagCompliancePct,
    activeBudgetsCount: budgets.length,
    triggeredKillSwitches,
    openAnomaliesCount: openAnomalies,
    verifiedSavingsCount: (store.state.savings || []).filter((s) => s.status === 'VERIFIED').length,
    verifiedAnnualSavingsMicros: verifiedAnnualMicros,
    auditChainValid: audit.valid,
    focusStandard: 'FOCUS 1.0'
  };
  const attestation = signEd25519Certificate('FFPS1', claims, signingKey);

  return {
    ...claims,
    jwksKid: signingKey.kid,
    attestation
  };
}

function buildSummary(store) {
  const alloc = computeAllocationReport(store.state);
  const margins = computeTenantUnitEconomics(store.state);
  const budgets = evaluateAllBudgets(store.state);
  const audit = store.verifyAuditChain();
  const openAnomalies = store.state.anomalies.filter((a) => a.status === 'OPEN');
  const verifiedSavings = store.state.savings.filter((s) => s.status === 'VERIFIED');
  const proposedSavings = store.state.savings.filter((s) => s.status === 'PROPOSED' || s.status === 'IMPLEMENTED');

  return {
    workspace: {
      id: store.state.workspace.id,
      name: store.state.workspace.name,
      currency: store.state.workspace.currency,
      fiscalMonth: store.state.workspace.fiscalMonth,
      activeSigningKid: store.state.signingKeys.activeKid,
      activeVaultKeyId: store.state.vaultKeys.activeKeyId
    },
    kpis: {
      totalSpendMicros: alloc.totalMicros,
      cloudSpendMicros: alloc.cloudMicros,
      aiSpendMicros: alloc.aiMicros,
      aiSharePct: alloc.aiSharePct,
      allocationCoveragePct: alloc.allocationCoveragePct,
      tagCompliancePct: alloc.tagCompliancePct,
      reconciliationDriftMicros: alloc.reconciliationDriftMicros,
      portfolioMrrMicros: margins.portfolioMrrMicros,
      portfolioCogsMicros: margins.portfolioCogsMicros,
      portfolioGrossMarginPct: margins.portfolioGrossMarginPct,
      underwaterTenantsCount: margins.underwaterCount,
      openAnomaliesCount: openAnomalies.length,
      budgetsCount: budgets.length,
      triggeredKillSwitchesCount: budgets.filter((b) => b.killSwitchState === 'TRIGGERED_HARD_STOP').length,
      verifiedAnnualSavingsMicros: verifiedSavings.reduce((acc, s) => acc + s.realizedAnnualSavingsMicros, 0),
      pipelineAnnualSavingsMicros: proposedSavings.reduce((acc, s) => acc + s.estimatedAnnualSavingsMicros, 0),
      vaultDocumentsCount: store.state.vaultDocuments.length,
      activePortalsCount: store.state.portals.filter((p) => !p.revoked).length,
      auditEntriesCount: audit.count,
      auditChainValid: audit.valid
    },
    costCenters: alloc.costCenters,
    byProvider: alloc.byProvider,
    topAnomalies: openAnomalies.slice(0, 5),
    budgets,
    underwaterTenants: margins.tenants.filter((t) => t.marginStatus === 'UNDERWATER'),
    lastSweepAt: store.state.sweepState.lastSweepAt
  };
}

function buildScopedPortalPayload(store, portal) {
  const resolved = resolveItemAllocations(store.state);
  const scopedItems = resolved.filter((item) => {
    if (portal.scopeType === 'tenant') return item.effectiveTenantId === portal.scopeKey;
    if (portal.scopeType === 'cost_center') return item.effectiveCostCenter === portal.scopeKey;
    return false;
  });

  let directMicros = 0;
  let cloudMicros = 0;
  let aiMicros = 0;
  const byService = {};
  const byModel = {};
  const dailyMap = {};

  for (const item of scopedItems) {
    directMicros += item.effectiveCostMicros;
    if (item.workloadKind === 'ai') aiMicros += item.effectiveCostMicros;
    else cloudMicros += item.effectiveCostMicros;

    const svc = `${item.provider}:${item.serviceName}`;
    byService[svc] = (byService[svc] || 0) + item.effectiveCostMicros;
    if (item.aiModel) {
      byModel[item.aiModel] = (byModel[item.aiModel] || 0) + item.effectiveCostMicros;
    }
    dailyMap[item.chargeDate] = (dailyMap[item.chargeDate] || 0) + item.effectiveCostMicros;
  }

  let sharedAllocatedMicros = 0;
  let unitEconomics = null;
  if (portal.scopeType === 'tenant') {
    const margins = computeTenantUnitEconomics(store.state);
    const match = margins.tenants.find((t) => t.tenantId === portal.scopeKey);
    if (match) {
      sharedAllocatedMicros = match.sharedCogsMicros;
      // Zero-leakage: expose ONLY this tenant's usage efficiency (no internal company MRR/margin secrets if external)
      unitEconomics = {
        tenantName: match.tenantName,
        planTier: match.planTier,
        activeUsers: match.activeUsers,
        apiCalls: match.apiCalls,
        aiRequests: match.aiRequests,
        costPerUserMicros: match.costPerUserMicros,
        aiCostPerRequestMicros: match.aiCostPerRequestMicros
      };
    }
  } else if (portal.scopeType === 'cost_center') {
    const alloc = computeAllocationReport(store.state);
    const cc = alloc.costCenters.find((c) => c.costCenter === portal.scopeKey);
    if (cc) sharedAllocatedMicros = cc.sharedAllocatedMicros;
  }

  const fullyLoadedMicros = directMicros + sharedAllocatedMicros;

  // Strictly scoped budgets only (never leak peer tenants' or global budgets)
  const scopedBudgets = evaluateAllBudgets(store.state)
    .filter((b) => b.scopeType === portal.scopeType && b.scopeKey === portal.scopeKey)
    .map((b) => ({
      name: b.name,
      limitMicros: b.limitMicros,
      actualMicros: b.actualMicros,
      utilizationPct: b.utilizationPct,
      status: b.status,
      killSwitchState: b.killSwitchState
    }));

  // Strictly scoped open anomalies only
  const scopedAnomalies = store.state.anomalies
    .filter((a) => a.scopeType === portal.scopeType && a.scopeKey === portal.scopeKey)
    .map((a) => ({
      id: a.id,
      chargeDate: a.chargeDate,
      actualMicros: a.actualMicros,
      baselineMeanMicros: a.baselineMeanMicros,
      pctIncrease: a.pctIncrease,
      severity: a.severity,
      status: a.status
    }));

  const dailySeries = Object.entries(dailyMap)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, micros]) => ({ date, micros }));

  const certifiedStatement = (store.state.certificates || [])
    .filter((c) => c.certType === 'FFSH1' && c.payload && c.payload.scopeType === portal.scopeType && c.payload.scopeKey === portal.scopeKey)
    .slice(-1)[0] || null;

  return {
    portalId: portal.id,
    label: portal.label,
    workspaceName: store.state.workspace.name,
    fiscalMonth: store.state.workspace.fiscalMonth,
    scopeType: portal.scopeType,
    scopeKey: portal.scopeKey,
    expiresAt: portal.expiresAt,
    spend: {
      directMicros,
      sharedAllocatedMicros,
      fullyLoadedMicros,
      cloudMicros,
      aiMicros,
      aiSharePct: directMicros > 0 ? Number(((aiMicros / directMicros) * 100).toFixed(2)) : 0,
      lineItemCount: scopedItems.length
    },
    unitEconomics,
    byService,
    byModel,
    dailySeries,
    budgets: scopedBudgets,
    anomalies: scopedAnomalies,
    certifiedStatement
  };
}

function createApp(options = {}) {
  const dataFile = options.dataFile === undefined
    ? path.join(__dirname, '..', 'data', 'finopsforge-state.json')
    : options.dataFile;
  const allowLocalTestWebhooks = Boolean(options.allowLocalTestWebhooks);
  const store = new FinOpsStore(dataFile);
  const seedInfo = options.skipSeed ? { seeded: false } : seedWorkspace(store);
  const sseHub = new SseHub();

  const emitEvent = async (eventType, payload) => {
    sseHub.broadcast(eventType, { event: eventType, timestamp: new Date().toISOString(), data: payload });
    await dispatchWebhookEvent(store, eventType, payload, { allowLocalTestWebhooks });
  };

  function authenticate(req, urlObj, allowedRoles = null) {
    const rawKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '') ||
      urlObj.searchParams.get('apiKey') ||
      '';

    const keyRec = store.authenticateApiKey(rawKey);
    if (!keyRec) {
      const err = new Error('Missing or invalid X-API-Key');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (allowedRoles && !allowedRoles.includes(keyRec.role)) {
      const err = new Error(`Role "${keyRec.role}" is not permitted for this operation`);
      err.status = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
    const actorEmail = String(req.headers['x-actor-email'] || `${keyRec.role}@${store.state.workspace.name.toLowerCase().replace(/[^a-z0-9]/g, '')}.local`).trim();
    return { keyRec, role: keyRec.role, actorEmail };
  }

  function authenticatePortal(req, urlObj, body = null) {
    const token =
      req.headers['x-portal-token'] ||
      urlObj.searchParams.get('token') ||
      (body && body.token) ||
      '';

    const check = verifyToken(token, store.state.workspace.portalSigningSecret, store.state.revokedJtis, 'FFSP1');
    if (!check.valid) {
      const err = new Error(check.error);
      err.status = 401;
      err.code = check.code;
      throw err;
    }
    const portal = store.state.portals.find((p) => p.id === check.payload.portalId);
    if (!portal || portal.revoked) {
      const err = new Error('Showback portal link has been revoked');
      err.status = 401;
      err.code = 'TOKEN_REVOKED';
      throw err;
    }
    if (portal.pinRequired) {
      const pin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || (body && body.pin) || '';
      if (!pin) {
        const err = new Error('PIN is required to access this showback portal');
        err.status = 403;
        err.code = 'PIN_REQUIRED';
        throw err;
      }
      if (!verifyPin(pin, portal.pinHash)) {
        const err = new Error('Invalid portal PIN');
        err.status = 403;
        err.code = 'PIN_INVALID';
        throw err;
      }
    }
    return { portal, tokenPayload: check.payload };
  }

  function serveStatic(res, filePath, opts = {}) {
    const resolved = path.resolve(filePath);
    if (!resolved.startsWith(path.resolve(PUBLIC_DIR))) {
      sendJson(res, 403, { error: 'Forbidden path', code: 'PATH_FORBIDDEN' });
      return;
    }
    if (!fs.existsSync(resolved)) {
      sendJson(res, 404, { error: 'Asset not found', code: 'NOT_FOUND' });
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(resolved);
    setSecurityHeaders(res, mime, opts);
    res.statusCode = 200;
    res.end(content);
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static UI, Portal & 1-Line Shadow-DOM Widget
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStatic(res, path.join(PUBLIC_DIR, 'widget.js'), { allowWidgetCrossOrigin: true });
      }
      if (method === 'GET' && (pathname === '/app.js' || pathname === '/portal.js' || pathname === '/styles.css')) {
        return serveStatic(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }

      // Public / Unauthenticated Endpoints
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'FinOpsForge',
          version: '1.0.0',
          workspace: store.state.workspace.name,
          uptimeSec: Math.round(process.uptime())
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, buildJwks(store.state.signingKeys.keys), { allowWidgetCrossOrigin: true });
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        return sendJson(res, 200, buildPublicPosture(store), { allowWidgetCrossOrigin: true });
      }

      // Zero-Leakage PIN-Gated Showback Portal Endpoints
      if (method === 'GET' && pathname === '/api/portal/showback') {
        const { portal } = authenticatePortal(req, urlObj);
        return sendJson(res, 200, buildScopedPortalPayload(store, portal));
      }

      if (method === 'GET' && pathname === '/api/portal/export.csv') {
        const { portal } = authenticatePortal(req, urlObj);
        const csv = exportFocusCsv(store.state, {
          costCenter: portal.scopeType === 'cost_center' ? portal.scopeKey : null,
          tenantId: portal.scopeType === 'tenant' ? portal.scopeKey : null
        });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': `attachment; filename="finopsforge-showback-${portal.scopeKey}.csv"`
        });
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        authenticate(req, urlObj);
        return sseHub.addClient(res);
      }

      // Executive Summary
      if (method === 'GET' && pathname === '/api/summary') {
        authenticate(req, urlObj);
        return sendJson(res, 200, buildSummary(store));
      }

      // FOCUS / CUR Cost Items & Ingest
      if (method === 'GET' && pathname === '/api/costs') {
        authenticate(req, urlObj);
        let items = resolveItemAllocations(store.state);
        const provider = urlObj.searchParams.get('provider');
        const costCenter = urlObj.searchParams.get('costCenter');
        const tenantId = urlObj.searchParams.get('tenantId');
        const workloadKind = urlObj.searchParams.get('workloadKind');
        const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit') || 150)));
        if (provider) items = items.filter((i) => i.provider.toLowerCase() === provider.toLowerCase());
        if (costCenter) items = items.filter((i) => i.effectiveCostCenter === costCenter);
        if (tenantId) items = items.filter((i) => i.effectiveTenantId === tenantId);
        if (workloadKind) items = items.filter((i) => i.workloadKind === workloadKind);
        items.sort((a, b) => b.chargeDate.localeCompare(a.chargeDate) || b.effectiveCostMicros - a.effectiveCostMicros);
        return sendJson(res, 200, {
          totalCount: items.length,
          totalMicros: items.reduce((acc, i) => acc + i.effectiveCostMicros, 0),
          items: items.slice(0, limit)
        });
      }

      if (method === 'POST' && pathname === '/api/ingest/focus') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'eng_owner']);
        const body = await readJsonBody(req);
        const result = ingestFocusItems(store, {
          items: body.items,
          csv: body.csv,
          format: 'focus-1.0',
          actorEmail: auth.actorEmail
        });
        await emitEvent('cost.ingested', result);
        return sendJson(res, 201, result);
      }

      if (method === 'POST' && pathname === '/api/ingest/cur') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'eng_owner']);
        const body = await readJsonBody(req);
        const result = ingestFocusItems(store, {
          items: body.items,
          csv: body.csv,
          format: 'aws-cur',
          actorEmail: auth.actorEmail
        });
        await emitEvent('cost.ingested', result);
        return sendJson(res, 201, result);
      }

      // AI Model Rate Card & Token/GPU Metering
      if (method === 'GET' && pathname === '/api/ai/rates') {
        authenticate(req, urlObj);
        return sendJson(res, 200, { rates: store.state.aiModelRates });
      }

      if (method === 'POST' && pathname === '/api/ai/rates') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead']);
        const body = await readJsonBody(req);
        if (!body.model) {
          return sendJson(res, 400, { error: 'model name is required', code: 'MODEL_REQUIRED' });
        }
        store.state.aiModelRates[String(body.model)] = {
          provider: String(body.provider || 'Custom AI'),
          inputPer1MUsd: Number(body.inputPer1MUsd || 0),
          cachedInputPer1MUsd: Number(body.cachedInputPer1MUsd || 0),
          outputPer1MUsd: Number(body.outputPer1MUsd || 0),
          reasoningPer1MUsd: Number(body.reasoningPer1MUsd || 0),
          hourlyUsd: Number(body.hourlyUsd || 0)
        };
        store.appendAudit({
          action: 'ai.rate_card.updated',
          actor: auth.actorEmail,
          resourceType: 'ai_rate',
          resourceId: String(body.model),
          details: store.state.aiModelRates[String(body.model)]
        });
        store.save();
        return sendJson(res, 201, { model: body.model, rate: store.state.aiModelRates[String(body.model)] });
      }

      if (method === 'POST' && pathname === '/api/ai/estimate') {
        authenticate(req, urlObj);
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateAiUsageMicros(body, store.state.aiModelRates));
      }

      if (method === 'POST' && pathname === '/api/ai/meter') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'eng_owner']);
        const body = await readJsonBody(req);
        const resObj = ingestAiUsageEvent(store, body, auth.actorEmail);
        if (!resObj.duplicated) {
          await emitEvent('ai.usage.metered', {
            itemId: resObj.item.id,
            model: resObj.item.aiModel,
            tenantId: resObj.item.tenantId,
            costCenter: resObj.item.costCenter,
            totalMicros: resObj.item.effectiveCostMicros
          });
        }
        return sendJson(res, resObj.duplicated ? 200 : 201, resObj);
      }

      // Allocation, Tag Hygiene & Shared-Cost Reallocation
      if (method === 'GET' && pathname === '/api/allocation/report') {
        authenticate(req, urlObj);
        const startDate = urlObj.searchParams.get('startDate');
        const endDate = urlObj.searchParams.get('endDate');
        return sendJson(res, 200, computeAllocationReport(store.state, { startDate, endDate }));
      }

      if (method === 'GET' && pathname === '/api/allocation/rules') {
        authenticate(req, urlObj);
        return sendJson(res, 200, {
          rules: store.state.allocationRules,
          sharedCostPolicies: store.state.sharedCostPolicies
        });
      }

      if (method === 'POST' && pathname === '/api/allocation/rules') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead']);
        const body = await readJsonBody(req);
        const rule = upsertAllocationRule(store, body, auth.actorEmail);
        return sendJson(res, 201, rule);
      }

      if (method === 'POST' && pathname === '/api/allocation/shared-policy') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver']);
        const body = await readJsonBody(req);
        const policy = {
          id: body.id || randomId('scp'),
          name: String(body.name || 'Shared Cost Reallocation Policy'),
          sourceCostCenter: String(body.sourceCostCenter || store.state.workspace.sharedCostCenter || 'shared-platform'),
          strategy: ['proportional_direct_spend', 'fixed_weights', 'even_split'].includes(body.strategy)
            ? body.strategy
            : 'proportional_direct_spend',
          fixedWeights: body.fixedWeights || {},
          enabled: true,
          updatedBy: auth.actorEmail,
          updatedAt: new Date().toISOString()
        };
        store.state.sharedCostPolicies = [policy];
        store.appendAudit({
          action: 'allocation.shared_policy.updated',
          actor: auth.actorEmail,
          resourceType: 'shared_policy',
          resourceId: policy.id,
          details: { strategy: policy.strategy, sourceCostCenter: policy.sourceCostCenter }
        });
        store.save();
        return sendJson(res, 200, {
          policy,
          report: computeAllocationReport(store.state)
        });
      }

      // Per-Tenant Unit Economics & Gross Margin
      if (method === 'GET' && pathname === '/api/tenants/margins') {
        authenticate(req, urlObj);
        const startDate = urlObj.searchParams.get('startDate');
        const endDate = urlObj.searchParams.get('endDate');
        return sendJson(res, 200, computeTenantUnitEconomics(store.state, { startDate, endDate }));
      }

      if (method === 'POST' && pathname === '/api/tenants') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver']);
        const body = await readJsonBody(req);
        if (!body.id || !body.name) {
          return sendJson(res, 400, { error: 'Tenant requires id and name', code: 'TENANT_INVALID' });
        }
        const mrrMicros = body.mrrMicros !== undefined
          ? Math.trunc(Number(body.mrrMicros))
          : parseUsdToMicros(body.mrrUsd || 0);

        const existing = store.state.tenants.find((t) => t.id === body.id);
        const record = {
          id: String(body.id),
          name: String(body.name),
          planTier: String(body.planTier || 'Standard'),
          mrrMicros,
          activeUsers: Math.max(1, Math.trunc(Number(body.activeUsers) || 1)),
          apiCalls: Math.max(0, Math.trunc(Number(body.apiCalls) || 0)),
          aiRequests: Math.max(0, Math.trunc(Number(body.aiRequests) || 0))
        };
        if (existing) Object.assign(existing, record);
        else store.state.tenants.push(record);
        store.appendAudit({
          action: existing ? 'tenant.updated' : 'tenant.created',
          actor: auth.actorEmail,
          resourceType: 'tenant',
          resourceId: record.id,
          details: { name: record.name, mrrMicros: record.mrrMicros }
        });
        store.save();
        return sendJson(res, existing ? 200 : 201, record);
      }

      // Cost Anomalies
      if (method === 'GET' && pathname === '/api/anomalies') {
        authenticate(req, urlObj);
        const status = urlObj.searchParams.get('status');
        let list = [...store.state.anomalies];
        if (status) list = list.filter((a) => a.status === status);
        list.sort((a, b) => b.deltaMicros - a.deltaMicros);
        return sendJson(res, 200, { count: list.length, anomalies: list });
      }

      if (method === 'POST' && pathname === '/api/anomalies/scan') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'eng_owner']);
        const body = await readJsonBody(req);
        const scan = detectCostAnomalies(store, {
          zScoreThreshold: body.zScoreThreshold,
          minDeltaMicros: body.minDeltaMicros,
          minPctIncrease: body.minPctIncrease,
          actorEmail: auth.actorEmail
        });
        for (const a of scan.newlyDetected) {
          await emitEvent('anomaly.detected', a);
        }
        return sendJson(res, 200, scan);
      }

      const anomalyMatch = /^\/api\/anomalies\/([^/]+)$/.exec(pathname);
      if (method === 'PATCH' && anomalyMatch) {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'eng_owner']);
        const id = decodeURIComponent(anomalyMatch[1]);
        const anom = store.state.anomalies.find((a) => a.id === id);
        if (!anom) return sendJson(res, 404, { error: 'Anomaly not found', code: 'ANOMALY_NOT_FOUND' });
        const body = await readJsonBody(req);
        if (body.status && ['OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'FALSE_POSITIVE'].includes(body.status)) {
          anom.status = body.status;
          if (body.status === 'ACKNOWLEDGED') anom.acknowledgedBy = auth.actorEmail;
          if (body.status === 'RESOLVED' || body.status === 'FALSE_POSITIVE') anom.resolvedBy = auth.actorEmail;
        }
        if (body.rootCause !== undefined) anom.rootCause = String(body.rootCause);
        anom.updatedAt = new Date().toISOString();
        store.appendAudit({
          action: 'anomaly.triaged',
          actor: auth.actorEmail,
          resourceType: 'anomaly',
          resourceId: anom.id,
          details: { status: anom.status, rootCause: anom.rootCause }
        });
        store.save();
        return sendJson(res, 200, anom);
      }

      // Budgets, Kill-Switches, Dual-Control Override & CI/CD Budget Gate
      if (method === 'GET' && pathname === '/api/budgets') {
        authenticate(req, urlObj);
        return sendJson(res, 200, { budgets: evaluateAllBudgets(store.state) });
      }

      if (method === 'POST' && pathname === '/api/budgets') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver']);
        const body = await readJsonBody(req);
        const limitMicros = body.limitMicros !== undefined
          ? Math.trunc(Number(body.limitMicros))
          : parseUsdToMicros(body.limitUsd || 0);
        const created = createBudget(store, { ...body, limitMicros }, auth.actorEmail);
        const evaluated = evaluateBudget(store.state, created);
        if (evaluated.killSwitchState === 'TRIGGERED_HARD_STOP') {
          await emitEvent('budget.killswitch.triggered', evaluated);
        }
        return sendJson(res, 201, { budget: created, evaluation: evaluated });
      }

      const budgetOverrideMatch = /^\/api\/budgets\/([^/]+)\/override$/.exec(pathname);
      if (method === 'POST' && budgetOverrideMatch) {
        const auth = authenticate(req, urlObj, ['admin', 'cfo_approver']);
        const budgetId = decodeURIComponent(budgetOverrideMatch[1]);
        const body = await readJsonBody(req);
        const newLimitMicros = body.newLimitMicros !== undefined
          ? Math.trunc(Number(body.newLimitMicros))
          : (body.newLimitUsd !== undefined ? parseUsdToMicros(body.newLimitUsd) : null);
        const out = approveBudgetOverride(store, budgetId, {
          requesterEmail: body.requesterEmail,
          approverEmail: body.approverEmail || auth.actorEmail,
          newLimitMicros,
          reason: body.reason,
          ttlHours: body.ttlHours
        });
        await emitEvent('budget.override.approved', {
          budgetId: out.budget.id,
          certId: out.certificate.certId,
          approvedLimitMicros: out.budget.limitMicros
        });
        return sendJson(res, 200, {
          ...out,
          evaluation: evaluateBudget(store.state, out.budget)
        });
      }

      if (method === 'POST' && pathname === '/api/budgets/gate') {
        authenticate(req, urlObj);
        const body = await readJsonBody(req);
        const extraMicros = body.estimatedAdditionalMicros !== undefined
          ? Math.trunc(Number(body.estimatedAdditionalMicros))
          : parseUsdToMicros(body.estimatedAdditionalUsd || 0);
        const gate = evaluateBudgetGate(store.state, {
          scopeType: body.scopeType,
          scopeKey: body.scopeKey,
          costCenter: body.costCenter,
          tenantId: body.tenantId,
          aiModel: body.aiModel,
          estimatedAdditionalMicros: extraMicros,
          strictWarn: Boolean(body.strictWarn)
        });
        return sendJson(res, 200, gate);
      }

      // Rightsizing & Savings Lifecycle + Dual-Control FFSV1 Verification
      if (method === 'GET' && pathname === '/api/savings') {
        authenticate(req, urlObj);
        return sendJson(res, 200, { savings: store.state.savings });
      }

      if (method === 'POST' && pathname === '/api/savings') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'eng_owner']);
        const body = await readJsonBody(req);
        const estMicros = body.estimatedMonthlySavingsMicros !== undefined
          ? Math.trunc(Number(body.estimatedMonthlySavingsMicros))
          : parseUsdToMicros(body.estimatedMonthlySavingsUsd || 0);
        const rec = createSavingsRecommendation(store, { ...body, estimatedMonthlySavingsMicros: estMicros }, auth.actorEmail);
        return sendJson(res, 201, rec);
      }

      if (method === 'POST' && pathname === '/api/savings/discover') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead']);
        return sendJson(res, 200, discoverSavingsOpportunities(store, auth.actorEmail));
      }

      const savImplMatch = /^\/api\/savings\/([^/]+)\/implement$/.exec(pathname);
      if (method === 'POST' && savImplMatch) {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'eng_owner']);
        const id = decodeURIComponent(savImplMatch[1]);
        const body = await readJsonBody(req);
        const rec = markSavingsImplemented(store, id, {
          implementerEmail: body.implementerEmail || auth.actorEmail,
          notes: body.notes
        });
        return sendJson(res, 200, rec);
      }

      const savVerifyMatch = /^\/api\/savings\/([^/]+)\/verify$/.exec(pathname);
      if (method === 'POST' && savVerifyMatch) {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver']);
        const id = decodeURIComponent(savVerifyMatch[1]);
        const body = await readJsonBody(req);
        const realizedMicros = body.realizedMonthlySavingsMicros !== undefined
          ? Math.trunc(Number(body.realizedMonthlySavingsMicros))
          : (body.realizedMonthlySavingsUsd !== undefined ? parseUsdToMicros(body.realizedMonthlySavingsUsd) : null);
        const out = verifySavingsRealized(store, id, {
          verifierEmail: body.verifierEmail || auth.actorEmail,
          realizedMonthlySavingsMicros: realizedMicros,
          verificationNotes: body.verificationNotes
        });
        await emitEvent('savings.verified', {
          savingsId: out.savings.id,
          certId: out.certificate.certId,
          realizedAnnualSavingsMicros: out.savings.realizedAnnualSavingsMicros
        });
        return sendJson(res, 200, out);
      }

      // AES-256-GCM Encrypted Billing & EDP Contract Vault
      if (method === 'GET' && pathname === '/api/vault') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver', 'auditor']);
        const list = store.state.vaultDocuments.map((d) => ({
          id: d.id,
          title: d.title,
          docType: d.docType,
          provider: d.provider,
          commitmentAnnualMicros: d.commitmentAnnualMicros,
          expiresOn: d.expiresOn,
          keyId: d.keyId,
          plaintextSha256: d.plaintextSha256,
          byteLength: d.byteLength,
          uploadedBy: d.uploadedBy,
          createdAt: d.createdAt,
          rewrappedAt: d.rewrappedAt || null
        }));
        return sendJson(res, 200, { activeKeyId: store.state.vaultKeys.activeKeyId, documents: list });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver']);
        const body = await readJsonBody(req);
        const commitmentAnnualMicros = body.commitmentAnnualMicros !== undefined
          ? Math.trunc(Number(body.commitmentAnnualMicros))
          : parseUsdToMicros(body.commitmentAnnualUsd || 0);
        const doc = storeVaultDocument(store, { ...body, commitmentAnnualMicros }, auth.actorEmail);
        return sendJson(res, 201, doc);
      }

      const vaultRevealMatch = /^\/api\/vault\/([^/]+)\/reveal$/.exec(pathname);
      if (method === 'POST' && vaultRevealMatch) {
        const auth = authenticate(req, urlObj, ['admin', 'cfo_approver', 'finops_lead']);
        const id = decodeURIComponent(vaultRevealMatch[1]);
        return sendJson(res, 200, revealVaultDocument(store, id, auth.actorEmail));
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const auth = authenticate(req, urlObj, ['admin']);
        return sendJson(res, 200, rotateVaultKey(store, auth.actorEmail));
      }

      // Zero-Leakage Showback Portals & Certified FFSH1 Statements
      if (method === 'GET' && pathname === '/api/portals') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver', 'auditor']);
        const portals = store.state.portals.map((p) => ({
          id: p.id,
          label: p.label,
          scopeType: p.scopeType,
          scopeKey: p.scopeKey,
          jti: p.jti,
          pinRequired: p.pinRequired,
          expiresAt: p.expiresAt,
          revoked: p.revoked,
          createdBy: p.createdBy,
          createdAt: p.createdAt,
          portalUrl: `/portal?token=${encodeURIComponent(p.token)}`
        }));
        return sendJson(res, 200, { portals });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver']);
        const body = await readJsonBody(req);
        if (!body.scopeType || !body.scopeKey) {
          return sendJson(res, 400, { error: 'scopeType (tenant|cost_center) and scopeKey are required', code: 'PORTAL_SCOPE_REQUIRED' });
        }
        const portalId = randomId('shp');
        const ttlDays = Math.max(1, Math.min(365, Number(body.ttlDays || 30)));
        const label = String(body.label || `${body.scopeKey} Showback Portal`);
        const signed = signToken({
          portalId,
          scopeType: String(body.scopeType),
          scopeKey: String(body.scopeKey),
          label
        }, store.state.workspace.portalSigningSecret, ttlDays * 86400, 'FFSP1');

        const pin = body.pin ? String(body.pin).trim() : '';
        const portal = {
          id: portalId,
          label,
          scopeType: String(body.scopeType),
          scopeKey: String(body.scopeKey),
          jti: signed.payload.jti,
          token: signed.token,
          pinRequired: Boolean(pin),
          pinHash: pin ? hashPin(pin) : null,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          revoked: false,
          createdBy: auth.actorEmail,
          createdAt: new Date().toISOString()
        };
        store.state.portals.push(portal);
        store.appendAudit({
          action: 'portal.created',
          actor: auth.actorEmail,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { scopeType: portal.scopeType, scopeKey: portal.scopeKey, pinRequired: portal.pinRequired }
        });
        store.save();
        await emitEvent('portal.created', { portalId: portal.id, scopeType: portal.scopeType, scopeKey: portal.scopeKey });
        return sendJson(res, 201, {
          id: portal.id,
          label: portal.label,
          scopeType: portal.scopeType,
          scopeKey: portal.scopeKey,
          jti: portal.jti,
          pinRequired: portal.pinRequired,
          expiresAt: portal.expiresAt,
          token: portal.token,
          portalUrl: `/portal?token=${encodeURIComponent(portal.token)}`
        });
      }

      const portalRevokeMatch = /^\/api\/portals\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && portalRevokeMatch) {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver']);
        const id = decodeURIComponent(portalRevokeMatch[1]);
        const portal = store.state.portals.find((p) => p.id === id);
        if (!portal) return sendJson(res, 404, { error: 'Portal not found', code: 'PORTAL_NOT_FOUND' });
        portal.revoked = true;
        portal.revokedAt = new Date().toISOString();
        if (portal.jti && !store.state.revokedJtis.includes(portal.jti)) {
          store.state.revokedJtis.push(portal.jti);
        }
        store.appendAudit({
          action: 'portal.revoked',
          actor: auth.actorEmail,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { jti: portal.jti }
        });
        store.save();
        return sendJson(res, 200, { revoked: true, id: portal.id, jti: portal.jti });
      }

      if (method === 'POST' && pathname === '/api/showback/certify') {
        const auth = authenticate(req, urlObj, ['admin', 'cfo_approver', 'finops_lead']);
        const body = await readJsonBody(req);
        if (!body.scopeType || !body.scopeKey) {
          return sendJson(res, 400, { error: 'scopeType and scopeKey are required', code: 'SCOPE_REQUIRED' });
        }
        const syntheticPortal = {
          id: 'certify',
          label: `${body.scopeKey} Certified Statement`,
          scopeType: String(body.scopeType),
          scopeKey: String(body.scopeKey),
          expiresAt: null
        };
        const snapshot = buildScopedPortalPayload(store, syntheticPortal);
        const signingKey = store.getActiveSigningKey();
        const cert = signEd25519Certificate('FFSH1', {
          workspaceId: store.state.workspace.id,
          workspaceName: store.state.workspace.name,
          fiscalMonth: store.state.workspace.fiscalMonth,
          scopeType: snapshot.scopeType,
          scopeKey: snapshot.scopeKey,
          directMicros: snapshot.spend.directMicros,
          sharedAllocatedMicros: snapshot.spend.sharedAllocatedMicros,
          fullyLoadedMicros: snapshot.spend.fullyLoadedMicros,
          cloudMicros: snapshot.spend.cloudMicros,
          aiMicros: snapshot.spend.aiMicros,
          certifiedBy: auth.actorEmail
        }, signingKey);
        store.state.certificates.push(cert);
        store.appendAudit({
          action: 'showback.certified',
          actor: auth.actorEmail,
          resourceType: 'certificate',
          resourceId: cert.certId,
          details: { scopeType: snapshot.scopeType, scopeKey: snapshot.scopeKey, fullyLoadedMicros: snapshot.spend.fullyLoadedMicros }
        });
        store.save();
        return sendJson(res, 201, { certificate: cert, spend: snapshot.spend });
      }

      // Certificates & JWKS Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        authenticate(req, urlObj);
        return sendJson(res, 200, { certificates: store.state.certificates });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = buildJwks(store.state.signingKeys.keys);
        return sendJson(res, 200, verifyEd25519Certificate(body.token, jwks, body.expectedType || null));
      }

      if (method === 'POST' && pathname === '/api/jwks/rotate') {
        const auth = authenticate(req, urlObj, ['admin']);
        const nextKey = store.rotateSigningKey(auth.actorEmail);
        return sendJson(res, 200, {
          activeKid: nextKey.kid,
          jwks: buildJwks(store.state.signingKeys.keys)
        });
      }

      // Governance Sweep
      if (method === 'POST' && pathname === '/api/sweep') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead']);
        const body = await readJsonBody(req);
        const sweep = await runGovernanceSweep(store, {
          emitEvent,
          actorEmail: auth.actorEmail,
          force: Boolean(body.force)
        });
        return sendJson(res, 200, sweep);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'auditor']);
        const hooks = store.state.webhooks.map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          createdAt: w.createdAt,
          rotatedAt: w.rotatedAt || null
        }));
        return sendJson(res, 200, { webhooks: hooks, deliveries: store.state.webhookDeliveries.slice(-30) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead']);
        const body = await readJsonBody(req);
        const created = registerWebhook(store, body, { allowLocalTestWebhooks, actorEmail: auth.actorEmail });
        return sendJson(res, 201, created);
      }

      const whRotateMatch = /^\/api\/webhooks\/([^/]+)\/rotate-secret$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        const auth = authenticate(req, urlObj, ['admin', 'finops_lead']);
        const id = decodeURIComponent(whRotateMatch[1]);
        return sendJson(res, 200, rotateWebhookSecret(store, id, auth.actorEmail));
      }

      const whTestMatch = /^\/api\/webhooks\/([^/]+)\/test$/.exec(pathname);
      if (method === 'POST' && whTestMatch) {
        authenticate(req, urlObj, ['admin', 'finops_lead']);
        const id = decodeURIComponent(whTestMatch[1]);
        const deliveries = await dispatchWebhookEvent(
          store,
          'webhook.test',
          { message: 'FinOpsForge signed webhook test delivery' },
          { allowLocalTestWebhooks, targetWebhookId: id }
        );
        return sendJson(res, 200, { deliveries });
      }

      // API Keys
      if (method === 'GET' && pathname === '/api/keys') {
        authenticate(req, urlObj, ['admin']);
        const keys = store.state.apiKeys.map((k) => ({
          id: k.id,
          label: k.label,
          role: k.role,
          prefix: k.prefix,
          active: k.active,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { keys });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        const auth = authenticate(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const created = store.registerApiKey({
          label: body.label,
          role: body.role || 'finops_lead',
          createdBy: auth.actorEmail
        });
        store.appendAudit({
          action: 'api_key.created',
          actor: auth.actorEmail,
          resourceType: 'api_key',
          resourceId: created.record.id,
          details: { role: created.record.role, label: created.record.label }
        });
        store.save();
        return sendJson(res, 201, {
          id: created.record.id,
          label: created.record.label,
          role: created.record.role,
          prefix: created.record.prefix,
          rawKey: created.rawKey
        });
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver', 'auditor']);
        const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit') || 80)));
        return sendJson(res, 200, {
          verification: store.verifyAuditChain(),
          entries: store.state.auditLog.slice(-limit).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver', 'auditor']);
        return sendJson(res, 200, store.verifyAuditChain());
      }

      // BOM CSV & Executive A4 Board Pack Exports
      if (method === 'GET' && pathname === '/api/export/focus.csv') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver', 'auditor']);
        const csv = exportFocusCsv(store.state, {
          costCenter: urlObj.searchParams.get('costCenter'),
          tenantId: urlObj.searchParams.get('tenantId')
        });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="finopsforge-focus-1.0.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/export/margins.csv') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver', 'auditor']);
        const csv = exportMarginsCsv(store.state);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="finopsforge-unit-economics.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/export/savings.csv') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver', 'auditor']);
        const csv = exportSavingsCsv(store.state);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="finopsforge-verified-savings.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/export/board-pack.html') {
        authenticate(req, urlObj, ['admin', 'finops_lead', 'cfo_approver', 'auditor']);
        const html = exportBoardPackHtml(store);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'ROUTE_NOT_FOUND' });
    } catch (err) {
      return sendError(res, err);
    }
  });

  return {
    server,
    store,
    sseHub,
    seedInfo,
    close: () => new Promise((resolve) => {
      sseHub.closeAll();
      server.close(() => resolve());
    })
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4444);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.server.listen(port, host, () => {
    console.log(`FinOpsForge Studio listening on http://${host}:${port}`);
    if (app.seedInfo && app.seedInfo.keys) {
      console.log(`Demo Admin Key: ${app.seedInfo.keys.admin}`);
      console.log(`Demo CFO Key:   ${app.seedInfo.keys.cfo_approver}`);
      console.log(`Demo Portal:    http://${host}:${port}/portal?token=${encodeURIComponent(app.seedInfo.demoPortalToken)} (PIN: ${app.seedInfo.demoPortalPin})`);
    }
  });
}

module.exports = {
  STRICT_CSP,
  createApp,
  buildSummary,
  buildPublicPosture
};
