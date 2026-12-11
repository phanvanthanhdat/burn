'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicJsonStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  generateApiKey,
  generateEd25519Keypair,
  signToken,
  verifyToken,
  verifyCertificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  createRoleRate,
  createRetainer,
  getActivePeriod,
  updateRetainer,
  verifyRetainerPin,
  computePeriodBurn,
  closePeriodAndRollover
} = require('./retainer-engine');
const {
  logTimeEntry,
  approveTimeEntry,
  voidTimeEntry,
  startTimer,
  stopTimer
} = require('./ledger-engine');
const {
  createOverageRequest,
  decideOverageRequest,
  sweepExpiredOverages
} = require('./overage-engine');
const {
  computeBurnForecast,
  computePortfolioAnalytics,
  toClientSafeRetainer,
  toClientSafeOverage,
  toClientSafePeriodView,
  toObserverSafeRetainer,
  toObserverSafeEntry
} = require('./forecast-engine');
const {
  dispatchWebhooks,
  deliverSingleWebhook,
  rotateWebhookSecret
} = require('./webhook-engine');
const {
  exportTimeEntriesCsv,
  exportRetainersProfitabilityCsv,
  exportOveragesCsv,
  exportAuditCsv,
  renderClientStatementHtml,
  renderExecutiveReportHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const STARTED_AT_MS = Date.now();

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(text);
}

function sendBuffer(res, statusCode, buffer, contentType, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'Content-Length': buffer.length,
    ...extraHeaders
  });
  res.end(buffer);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request payload too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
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
        reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function serveStaticFile(res, filename, contentType) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) {
    return sendText(res, 404, 'Not found');
  }
  const content = fs.readFileSync(fullPath);
  sendBuffer(res, 200, content, contentType);
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  if (urlObj.searchParams.get('apiKey')) {
    return urlObj.searchParams.get('apiKey').trim();
  }
  return '';
}

function createApp(options = {}) {
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : (process.env.RETAINERFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'retainerforge.json'));

  const store = new AtomicJsonStore(dataFile, () =>
    createInitialState({
      adminApiKey: options.adminApiKey || process.env.RETAINERFORGE_ADMIN_KEY,
      tokenSecret: options.tokenSecret || process.env.RETAINERFORGE_TOKEN_SECRET,
      allowLoopbackWebhooks: options.allowLoopbackWebhooks ?? (process.env.RETAINERFORGE_ALLOW_LOOPBACK === '1'),
      exposeBootstrapKey: options.exposeBootstrapKey !== false
    })
  );
  const state = store.load();
  if (options.allowLoopbackWebhooks !== undefined) {
    state.workspace.allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  }
  const sseHub = new SseHub();

  function authenticate(req, urlObj) {
    const raw = extractApiKey(req, urlObj);
    if (!raw) {
      throw Object.assign(new Error('Missing API key'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    const hash = sha256Hex(raw);
    const keyRec = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
    if (!keyRec) {
      throw Object.assign(new Error('Invalid or revoked API key'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    return keyRec;
  }

  function requireRole(authKey, allowedRoles) {
    if (!allowedRoles.includes(authKey.role)) {
      throw Object.assign(
        new Error(`Role '${authKey.role}' is not permitted for this operation`),
        { statusCode: 403, code: 'FORBIDDEN' }
      );
    }
  }

  function assertRetainerScope(authKey, retainerId) {
    if (Array.isArray(authKey.scopedRetainerIds) && authKey.scopedRetainerIds.length > 0) {
      if (!authKey.scopedRetainerIds.includes(retainerId)) {
        throw Object.assign(
          new Error('API key is not scoped to access this retainer'),
          { statusCode: 403, code: 'RETAINER_SCOPE_FORBIDDEN' }
        );
      }
    }
  }

  function filterByRetainerScope(authKey, items, idField = 'id') {
    if (Array.isArray(authKey.scopedRetainerIds) && authKey.scopedRetainerIds.length > 0) {
      return items.filter((item) => authKey.scopedRetainerIds.includes(item[idField]));
    }
    return items;
  }

  function serializeRetainerForRole(retainer, role, nowMs = Date.now()) {
    const period = getActivePeriod(state, retainer.id);
    const burn = period ? computePeriodBurn(state, retainer, period) : null;
    const forecast = period && burn ? computeBurnForecast(retainer, period, burn, nowMs) : null;
    const baseRetainer = role === 'observer' || role === 'public_portal'
      ? toObserverSafeRetainer(retainer)
      : (() => {
          const { pinHash, ...clean } = retainer;
          return clean;
        })();

    let safeBurn = burn;
    if (burn && (role === 'observer' || role === 'public_portal')) {
      const {
        internalCostCents,
        billableInternalCostCents,
        grossProfitCents,
        grossMarginPct,
        effectiveHourlyRateCents,
        billableEffectiveHourlyRateCents,
        ...strippedBurn
      } = burn;
      safeBurn = {
        ...strippedBurn,
        byRole: (burn.byRole || []).map(({ internalCostCents: _ic, ...r }) => r),
        byMember: (burn.byMember || []).map(({ internalCostCents: _ic, ...m }) => m)
      };
    }

    return {
      ...baseRetainer,
      activePeriod: period
        ? {
            id: period.id,
            label: period.label,
            startDate: period.startDate,
            endDate: period.endDate,
            status: period.status,
            baseMinutes: period.baseMinutes,
            rolloverInMinutes: period.rolloverInMinutes,
            approvedOverageMinutes: period.approvedOverageMinutes,
            triggeredWatermarks: period.triggeredWatermarks || []
          }
        : null,
      burn: safeBurn,
      forecast
    };
  }

  async function emitDomainEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    await dispatchWebhooks(state, eventName, payload, {
      allowLoopback: state.workspace.allowLoopbackWebhooks
    });
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    // CORS headers for widget/portal embedding
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-Portal-Token');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // 1. Health & Discovery
    if (method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, {
        ok: true,
        product: 'RetainerForge',
        version: '1.0.0',
        workspace: { id: state.workspace.id, name: state.workspace.name, slug: state.workspace.slug },
        retainers: state.retainers.length,
        uptimeSec: Math.round((Date.now() - STARTED_AT_MS) / 1000)
      });
    }

    if (method === 'GET' && pathname === '/.well-known/retainerforge-keys.json') {
      return sendJson(res, 200, {
        issuer: state.workspace.slug,
        keys: (state.signingKeys || []).map((k) => ({
          ...k.publicJwk,
          status: k.status,
          fingerprint: k.fingerprint
        }))
      });
    }

    if (method === 'GET' && pathname === '/metrics') {
      return sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
    }

    if (method === 'GET' && pathname === '/api/bootstrap') {
      return sendJson(res, 200, {
        workspace: { id: state.workspace.id, name: state.workspace.name, slug: state.workspace.slug },
        adminApiKey: state.bootstrapAdminKey || null
      });
    }

    // 2. Static UI & Widget
    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
    }
    if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
      return serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/styles.css') {
      return serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/app.js') {
      return serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/portal.js') {
      return serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
    }

    const widgetMatch = pathname.match(/^\/widget\/([a-z0-9-]+)\.js$/i);
    if (method === 'GET' && widgetMatch) {
      const slug = widgetMatch[1];
      const widgetPath = path.join(PUBLIC_DIR, 'widget.js');
      const rawWidget = fs.readFileSync(widgetPath, 'utf8');
      const injected = `window.__RETAINERFORGE_WIDGET_SLUG__ = ${JSON.stringify(slug)};\n${rawWidget}`;
      return sendText(res, 200, injected, 'application/javascript; charset=utf-8');
    }

    // 3. Public Certificate Verification (RFOAC1 & RFMSC1)
    if (method === 'POST' && pathname === '/api/certificates/verify') {
      const body = await readJsonBody(req);
      const result = verifyCertificate(body.certificate, state.signingKeys || [], body.expectedType || null);
      return sendJson(res, result.valid ? 200 : 400, result);
    }

    // 4. Zero-Leakage Client Burn Portal & 1-Click Overage Approval
    const portalRetMatch = pathname.match(/^\/api\/portal\/retainer\/([a-z0-9-]+)$/i);
    if (method === 'GET' && portalRetMatch) {
      const slug = portalRetMatch[1];
      const retainer = state.retainers.find((r) => r.slug === slug && r.portalEnabled !== false);
      if (!retainer) {
        return sendJson(res, 404, { error: 'Client retainer portal not found', code: 'PORTAL_NOT_FOUND' });
      }
      const token = req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
      if (retainer.pinProtected) {
        if (!token) {
          return sendJson(res, 200, {
            pinRequired: true,
            workspaceName: state.workspace.name,
            retainer: {
              id: retainer.id,
              slug: retainer.slug,
              clientName: retainer.clientName,
              name: retainer.name,
              pinProtected: true
            }
          });
        }
        const check = verifyToken(token, state.workspace.tokenSecret, state.revokedJtis, 'RFCP1');
        if (!check.valid || check.payload.retainerId !== retainer.id) {
          return sendJson(res, 401, { error: check.error || 'Invalid portal token', code: check.code || 'TOKEN_INVALID' });
        }
      }
      const period = getActivePeriod(state, retainer.id);
      if (!period) {
        return sendJson(res, 404, { error: 'No active retainer period', code: 'PERIOD_NOT_FOUND' });
      }
      const view = toClientSafePeriodView(state, retainer, period);
      return sendJson(res, 200, { pinRequired: false, ...view });
    }

    const portalUnlockMatch = pathname.match(/^\/api\/portal\/retainer\/([a-z0-9-]+)\/unlock$/i);
    if (method === 'POST' && portalUnlockMatch) {
      const slug = portalUnlockMatch[1];
      const retainer = state.retainers.find((r) => r.slug === slug && r.portalEnabled !== false);
      if (!retainer) {
        return sendJson(res, 404, { error: 'Client retainer portal not found', code: 'PORTAL_NOT_FOUND' });
      }
      const body = await readJsonBody(req);
      if (!verifyRetainerPin(retainer, body.pin)) {
        return sendJson(res, 403, { error: 'Invalid portal access PIN', code: 'INVALID_PIN' });
      }
      const signed = signToken(
        { retainerId: retainer.id, slug: retainer.slug, scope: 'client_portal' },
        state.workspace.tokenSecret,
        86400 * 7,
        'RFCP1'
      );
      const period = getActivePeriod(state, retainer.id);
      const view = toClientSafePeriodView(state, retainer, period);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: `client:${retainer.slug}`,
        action: 'portal.pin_unlocked',
        resourceType: 'retainer',
        resourceId: retainer.id,
        details: { jti: signed.payload.jti }
      });
      store.save();
      return sendJson(res, 200, {
        token: signed.token,
        jti: signed.payload.jti,
        ...view
      });
    }

    if (method === 'GET' && pathname === '/api/portal/session') {
      const token = req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
      const check = verifyToken(token, state.workspace.tokenSecret, state.revokedJtis, 'RFCP1');
      if (!check.valid) {
        return sendJson(res, 401, { error: check.error, code: check.code });
      }
      const retainer = state.retainers.find((r) => r.id === check.payload.retainerId && r.portalEnabled !== false);
      if (!retainer) {
        return sendJson(res, 404, { error: 'Retainer not found', code: 'RETAINER_NOT_FOUND' });
      }
      const period = getActivePeriod(state, retainer.id);
      const view = toClientSafePeriodView(state, retainer, period);
      return sendJson(res, 200, { jti: check.payload.jti, ...view });
    }

    const portalStmtMatch = pathname.match(/^\/api\/portal\/statement\/([a-z0-9-]+)$/i);
    if (method === 'GET' && portalStmtMatch) {
      const slug = portalStmtMatch[1];
      const retainer = state.retainers.find((r) => r.slug === slug && r.portalEnabled !== false);
      if (!retainer) {
        return sendText(res, 404, 'Statement not found');
      }
      if (retainer.pinProtected) {
        const token = req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
        const check = verifyToken(token, state.workspace.tokenSecret, state.revokedJtis, 'RFCP1');
        if (!check.valid || check.payload.retainerId !== retainer.id) {
          return sendJson(res, 401, { error: 'Portal token required for PIN-protected statement', code: check.code || 'UNAUTHORIZED' });
        }
      }
      const periodId = urlObj.searchParams.get('periodId');
      const period = periodId
        ? state.periods.find((p) => p.id === periodId && p.retainerId === retainer.id)
        : getActivePeriod(state, retainer.id);
      if (!period) return sendText(res, 404, 'Period not found');
      return sendText(res, 200, renderClientStatementHtml(state, retainer, period), 'text/html; charset=utf-8');
    }

    const portalOvrGet = pathname.match(/^\/api\/portal\/overage\/([^/]+)$/);
    if (method === 'GET' && portalOvrGet) {
      const token = decodeURIComponent(portalOvrGet[1]);
      const check = verifyToken(token, state.workspace.tokenSecret, state.revokedJtis, 'RFOA1');
      if (!check.valid) {
        return sendJson(res, 401, { error: check.error, code: check.code });
      }
      const reqRec = state.overageRequests.find((o) => o.id === check.payload.overageId);
      if (!reqRec) {
        return sendJson(res, 404, { error: 'Overage request not found', code: 'OVERAGE_NOT_FOUND' });
      }
      const retainer = state.retainers.find((r) => r.id === reqRec.retainerId);
      const period = state.periods.find((p) => p.id === reqRec.periodId);
      const burn = retainer && period ? computePeriodBurn(state, retainer, period) : null;
      return sendJson(res, 200, {
        workspaceName: state.workspace.name,
        overage: toClientSafeOverage(reqRec),
        retainer: retainer ? toClientSafeRetainer(retainer) : null,
        periodSummary: burn
          ? {
              periodLabel: period.label,
              includedCapacityMinutes: burn.includedCapacityMinutes,
              billableMinutes: burn.billableMinutes,
              approvedOverageMinutes: burn.approvedOverageMinutes,
              remainingAuthorizedMinutes: burn.remainingAuthorizedMinutes,
              burnPctOfIncluded: burn.burnPctOfIncluded
            }
          : null
      });
    }

    const portalOvrDecide = pathname.match(/^\/api\/portal\/overage\/([^/]+)\/(approve|decline)$/);
    if (method === 'POST' && portalOvrDecide) {
      const token = decodeURIComponent(portalOvrDecide[1]);
      const decision = portalOvrDecide[2];
      const check = verifyToken(token, state.workspace.tokenSecret, state.revokedJtis, 'RFOA1');
      if (!check.valid) {
        return sendJson(res, 401, { error: check.error, code: check.code });
      }
      const body = await readJsonBody(req);
      const result = decideOverageRequest(state, check.payload.overageId, decision, body);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: `client:${body.signerEmail || body.signerName || 'portal'}`,
        action: `overage.${decision}d`,
        resourceType: 'overage_request',
        resourceId: result.request.id,
        details: {
          retainerId: result.retainer.id,
          requestedMinutes: result.request.requestedMinutes,
          estimatedTotalCents: result.request.estimatedTotalCents,
          certificateId: result.certificate?.claims?.certificateId || null
        }
      });
      store.save();
      await emitDomainEvent(`overage.${decision}d`, {
        overageId: result.request.id,
        retainerId: result.retainer.id,
        clientName: result.retainer.clientName,
        requestedMinutes: result.request.requestedMinutes,
        estimatedTotalCents: result.request.estimatedTotalCents,
        status: result.request.status,
        decidedByName: result.request.decidedByName,
        poNumber: result.request.poNumber,
        certificateId: result.certificate?.claims?.certificateId || null
      });
      return sendJson(res, 200, {
        overage: toClientSafeOverage(result.request),
        certificate: result.certificate,
        approvedOverageMinutes: result.period.approvedOverageMinutes
      });
    }

    // 5. Authenticated Agency APIs
    const authKey = authenticate(req, urlObj);

    // SSE Stream
    if (method === 'GET' && pathname === '/api/stream') {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member', 'observer']);
      sseHub.subscribe(res, { keyId: authKey.id, role: authKey.role });
      return;
    }

    // Workspace metadata
    if (method === 'GET' && pathname === '/api/workspace') {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member', 'observer']);
      const roles = authKey.role === 'observer'
        ? (state.roleRates || []).map(({ internalCostCentsPerHour, ...r }) => r)
        : (state.roleRates || []);
      return sendJson(res, 200, {
        workspace: {
          id: state.workspace.id,
          name: state.workspace.name,
          slug: state.workspace.slug,
          currency: state.workspace.currency
        },
        role: authKey.role,
        scopedRetainerIds: authKey.scopedRetainerIds || [],
        roleRates: roles,
        teamMembers: state.teamMembers || []
      });
    }

    if (method === 'POST' && pathname === '/api/roles') {
      requireRole(authKey, ['admin']);
      const body = await readJsonBody(req);
      const role = createRoleRate(state, body);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'role.created',
        resourceType: 'role_rate',
        resourceId: role.id,
        details: { name: role.name, billableRateCentsPerHour: role.billableRateCentsPerHour }
      });
      store.save();
      return sendJson(res, 201, { role });
    }

    if (method === 'POST' && pathname === '/api/members') {
      requireRole(authKey, ['admin']);
      const body = await readJsonBody(req);
      const name = String(body.name || '').trim();
      if (!name) return sendJson(res, 400, { error: 'Member name is required', code: 'VALIDATION_ERROR' });
      const member = {
        id: randomId('mem'),
        name,
        email: String(body.email || '').trim(),
        defaultRoleId: body.defaultRoleId || (state.roleRates[0]?.id || null),
        weeklyCapacityMinutes: Math.max(60, Math.round(Number(body.weeklyCapacityMinutes ?? 2400)))
      };
      state.teamMembers.push(member);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'member.created',
        resourceType: 'team_member',
        resourceId: member.id,
        details: { name: member.name }
      });
      store.save();
      return sendJson(res, 201, { member });
    }

    // Retainers CRUD
    if (method === 'GET' && pathname === '/api/retainers') {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member', 'observer']);
      const scoped = filterByRetainerScope(authKey, state.retainers, 'id');
      const items = scoped.map((r) => serializeRetainerForRole(r, authKey.role));
      return sendJson(res, 200, { retainers: items, total: items.length });
    }

    if (method === 'POST' && pathname === '/api/retainers') {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const body = await readJsonBody(req);
      const { retainer, period } = createRetainer(state, body);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'retainer.created',
        resourceType: 'retainer',
        resourceId: retainer.id,
        details: { clientName: retainer.clientName, monthlyMinutes: retainer.monthlyMinutes, monthlyFeeCents: retainer.monthlyFeeCents }
      });
      store.save();
      await emitDomainEvent('retainer.created', {
        retainerId: retainer.id,
        clientName: retainer.clientName,
        name: retainer.name,
        monthlyMinutes: retainer.monthlyMinutes,
        monthlyFeeCents: retainer.monthlyFeeCents
      });
      return sendJson(res, 201, { retainer: serializeRetainerForRole(retainer, authKey.role), period });
    }

    const retainerDetailMatch = pathname.match(/^\/api\/retainers\/([^/]+)$/);
    if (retainerDetailMatch) {
      const retainerId = retainerDetailMatch[1];
      assertRetainerScope(authKey, retainerId);
      const retainer = state.retainers.find((r) => r.id === retainerId);
      if (!retainer) return sendJson(res, 404, { error: 'Retainer not found', code: 'RETAINER_NOT_FOUND' });

      if (method === 'GET') {
        requireRole(authKey, ['admin', 'delivery_pm', 'team_member', 'observer']);
        const periods = state.periods.filter((p) => p.retainerId === retainer.id);
        return sendJson(res, 200, {
          retainer: serializeRetainerForRole(retainer, authKey.role),
          periods
        });
      }
      if (method === 'PATCH') {
        requireRole(authKey, ['admin', 'delivery_pm']);
        const body = await readJsonBody(req);
        const updated = updateRetainer(state, retainerId, body);
        appendAudit(state, {
          workspaceId: state.workspace.id,
          actor: authKey.name,
          action: 'retainer.updated',
          resourceType: 'retainer',
          resourceId: updated.id,
          details: { fields: Object.keys(body).filter((k) => k !== 'portalPin') }
        });
        store.save();
        return sendJson(res, 200, { retainer: serializeRetainerForRole(updated, authKey.role) });
      }
    }

    const closePeriodMatch = pathname.match(/^\/api\/retainers\/([^/]+)\/close-period$/);
    if (method === 'POST' && closePeriodMatch) {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const retainerId = closePeriodMatch[1];
      assertRetainerScope(authKey, retainerId);
      const body = await readJsonBody(req);
      const result = closePeriodAndRollover(state, retainerId, {
        periodId: body.periodId,
        openNextPeriod: body.openNextPeriod !== false,
        nextStartDate: body.nextStartDate,
        actor: authKey.name
      });
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'period.closed',
        resourceType: 'period',
        resourceId: result.closedPeriod.id,
        details: {
          retainerId,
          rolloverOutMinutes: result.closeSummary.rolloverOutMinutes,
          totalExpiredMinutes: result.closeSummary.totalExpiredMinutes,
          overageBilledCents: result.closeSummary.overageBilledCents,
          certificateId: result.statementCertificate?.claims?.certificateId || null
        }
      });
      store.save();
      await emitDomainEvent('period.closed', {
        retainerId,
        clientName: result.retainer.clientName,
        periodId: result.closedPeriod.id,
        periodLabel: result.closedPeriod.label,
        rolloverOutMinutes: result.closeSummary.rolloverOutMinutes,
        totalExpiredMinutes: result.closeSummary.totalExpiredMinutes,
        totalInvoiceCents: result.closeSummary.totalInvoiceCents
      });
      return sendJson(res, 200, {
        closedPeriod: result.closedPeriod,
        closeSummary: result.closeSummary,
        statementCertificate: result.statementCertificate,
        nextPeriod: result.nextPeriod
      });
    }

    const portalLinkMatch = pathname.match(/^\/api\/retainers\/([^/]+)\/portal-link$/);
    if (method === 'POST' && portalLinkMatch) {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const retainerId = portalLinkMatch[1];
      assertRetainerScope(authKey, retainerId);
      const retainer = state.retainers.find((r) => r.id === retainerId);
      if (!retainer) return sendJson(res, 404, { error: 'Retainer not found', code: 'RETAINER_NOT_FOUND' });
      const body = await readJsonBody(req);
      const ttlSeconds = Math.max(300, Math.min(86400 * 90, Number(body.ttlSeconds ?? 86400 * 30)));
      const signed = signToken(
        { retainerId: retainer.id, slug: retainer.slug, scope: 'client_portal' },
        state.workspace.tokenSecret,
        ttlSeconds,
        'RFCP1'
      );
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'portal.link_issued',
        resourceType: 'retainer',
        resourceId: retainer.id,
        details: { jti: signed.payload.jti, ttlSeconds }
      });
      store.save();
      return sendJson(res, 201, {
        token: signed.token,
        jti: signed.payload.jti,
        expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        portalPath: `/portal?token=${encodeURIComponent(signed.token)}`
      });
    }

    const stmtHtmlMatch = pathname.match(/^\/api\/retainers\/([^/]+)\/statement\.html$/);
    if (method === 'GET' && stmtHtmlMatch) {
      requireRole(authKey, ['admin', 'delivery_pm', 'observer']);
      const retainerId = stmtHtmlMatch[1];
      assertRetainerScope(authKey, retainerId);
      const retainer = state.retainers.find((r) => r.id === retainerId);
      if (!retainer) return sendText(res, 404, 'Retainer not found');
      const periodId = urlObj.searchParams.get('periodId');
      const period = periodId
        ? state.periods.find((p) => p.id === periodId && p.retainerId === retainer.id)
        : getActivePeriod(state, retainer.id);
      if (!period) return sendText(res, 404, 'Period not found');
      return sendText(res, 200, renderClientStatementHtml(state, retainer, period), 'text/html; charset=utf-8');
    }

    // Time Entries Ledger
    if (method === 'GET' && pathname === '/api/entries') {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member', 'observer']);
      const retainerId = urlObj.searchParams.get('retainerId');
      const periodId = urlObj.searchParams.get('periodId');
      const status = urlObj.searchParams.get('status');
      const billableParam = urlObj.searchParams.get('billable');

      let list = filterByRetainerScope(authKey, state.timeEntries || [], 'retainerId');
      if (retainerId) list = list.filter((e) => e.retainerId === retainerId);
      if (periodId) list = list.filter((e) => e.periodId === periodId);
      if (status) list = list.filter((e) => e.status === status);
      if (billableParam === 'true') list = list.filter((e) => e.billable);
      if (billableParam === 'false') list = list.filter((e) => !e.billable);

      const out = authKey.role === 'observer' ? list.map(toObserverSafeEntry) : list;
      return sendJson(res, 200, { entries: out, total: out.length });
    }

    if (method === 'POST' && pathname === '/api/entries') {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member']);
      const body = await readJsonBody(req);
      if (body.retainerId) assertRetainerScope(authKey, body.retainerId);
      const result = logTimeEntry(state, body, {
        actor: authKey.name,
        actorRole: authKey.role
      });
      if (!result.deduplicated) {
        appendAudit(state, {
          workspaceId: state.workspace.id,
          actor: authKey.name,
          action: 'time_entry.logged',
          resourceType: 'time_entry',
          resourceId: result.entry.id,
          details: {
            retainerId: result.entry.retainerId,
            durationMinutes: result.entry.durationMinutes,
            billable: result.entry.billable,
            adminOverride: result.entry.adminOverride
          }
        });
        store.save();
        await emitDomainEvent('time_entry.logged', {
          entryId: result.entry.id,
          retainerId: result.entry.retainerId,
          durationMinutes: result.entry.durationMinutes,
          billable: result.entry.billable,
          burnPctOfIncluded: result.burn.burnPctOfIncluded
        });
        for (const wm of result.newlyTriggeredWatermarks) {
          const ret = state.retainers.find((r) => r.id === result.entry.retainerId);
          appendAudit(state, {
            workspaceId: state.workspace.id,
            actor: 'system',
            action: 'burn.watermark_reached',
            resourceType: 'retainer',
            resourceId: result.entry.retainerId,
            details: { watermarkPct: wm, burnPctOfIncluded: result.burn.burnPctOfIncluded }
          });
          store.save();
          await emitDomainEvent('burn.watermark_reached', {
            retainerId: result.entry.retainerId,
            clientName: ret?.clientName || '',
            retainerName: ret?.name || '',
            watermarkPct: wm,
            burnPctOfIncluded: result.burn.burnPctOfIncluded,
            remainingIncludedMinutes: result.burn.remainingIncludedMinutes
          });
        }
      }
      return sendJson(res, result.deduplicated ? 200 : 201, result);
    }

    const entryActionMatch = pathname.match(/^\/api\/entries\/([^/]+)\/(approve|void)$/);
    if (method === 'POST' && entryActionMatch) {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const entryId = entryActionMatch[1];
      const action = entryActionMatch[2];
      const existing = state.timeEntries.find((e) => e.id === entryId);
      if (existing) assertRetainerScope(authKey, existing.retainerId);
      const body = await readJsonBody(req);
      const entry = action === 'approve'
        ? approveTimeEntry(state, entryId, authKey.name)
        : voidTimeEntry(state, entryId, body.reason, authKey.name);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: `time_entry.${action}d`,
        resourceType: 'time_entry',
        resourceId: entry.id,
        details: { retainerId: entry.retainerId, reason: body.reason || null }
      });
      store.save();
      return sendJson(res, 200, { entry });
    }

    // Live Timers
    if (method === 'GET' && pathname === '/api/timers') {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member', 'observer']);
      const timers = filterByRetainerScope(authKey, state.activeTimers || [], 'retainerId');
      return sendJson(res, 200, { timers });
    }

    if (method === 'POST' && pathname === '/api/timers/start') {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member']);
      const body = await readJsonBody(req);
      if (body.retainerId) assertRetainerScope(authKey, body.retainerId);
      const timer = startTimer(state, body, { actor: authKey.name });
      store.save();
      return sendJson(res, 201, { timer });
    }

    const stopTimerMatch = pathname.match(/^\/api\/timers\/([^/]+)\/stop$/);
    if (method === 'POST' && stopTimerMatch) {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member']);
      const timerId = stopTimerMatch[1];
      const existing = (state.activeTimers || []).find((t) => t.id === timerId);
      if (existing) assertRetainerScope(authKey, existing.retainerId);
      const body = await readJsonBody(req);
      const result = stopTimer(state, timerId, body, { actor: authKey.name, actorRole: authKey.role });
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'timer.stopped',
        resourceType: 'time_entry',
        resourceId: result.entry.id,
        details: {
          timerId,
          rawMinutes: result.timer.rawMinutes,
          roundedMinutes: result.timer.roundedMinutes
        }
      });
      store.save();
      for (const wm of result.newlyTriggeredWatermarks || []) {
        const ret = state.retainers.find((r) => r.id === result.entry.retainerId);
        await emitDomainEvent('burn.watermark_reached', {
          retainerId: result.entry.retainerId,
          clientName: ret?.clientName || '',
          watermarkPct: wm,
          burnPctOfIncluded: result.burn.burnPctOfIncluded
        });
      }
      return sendJson(res, 200, result);
    }

    // Overage Pre-Approval Requests
    if (method === 'GET' && pathname === '/api/overages') {
      requireRole(authKey, ['admin', 'delivery_pm', 'team_member', 'observer']);
      const retainerId = urlObj.searchParams.get('retainerId');
      const status = urlObj.searchParams.get('status');
      let list = filterByRetainerScope(authKey, state.overageRequests || [], 'retainerId');
      if (retainerId) list = list.filter((o) => o.retainerId === retainerId);
      if (status) list = list.filter((o) => o.status === status);
      const out = authKey.role === 'observer' ? list.map(toClientSafeOverage) : list;
      return sendJson(res, 200, { overages: out, total: out.length });
    }

    if (method === 'POST' && pathname === '/api/overages') {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const body = await readJsonBody(req);
      if (body.retainerId) assertRetainerScope(authKey, body.retainerId);
      const created = createOverageRequest(state, body, { actor: authKey.name });
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'overage.requested',
        resourceType: 'overage_request',
        resourceId: created.request.id,
        details: {
          retainerId: created.request.retainerId,
          requestedMinutes: created.request.requestedMinutes,
          estimatedTotalCents: created.request.estimatedTotalCents
        }
      });
      store.save();
      await emitDomainEvent('overage.requested', {
        overageId: created.request.id,
        retainerId: created.request.retainerId,
        requestedMinutes: created.request.requestedMinutes,
        estimatedTotalCents: created.request.estimatedTotalCents,
        portalPath: created.portalPath
      });
      return sendJson(res, 201, created);
    }

    if (method === 'POST' && pathname === '/api/overages/sweep') {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const body = await readJsonBody(req);
      const nowMs = body.asOf ? Date.parse(body.asOf) : Date.now();
      const expired = sweepExpiredOverages(state, Number.isFinite(nowMs) ? nowMs : Date.now());
      if (expired.length > 0) {
        appendAudit(state, {
          workspaceId: state.workspace.id,
          actor: authKey.name,
          action: 'overage.sweep_expired',
          resourceType: 'overage_request',
          resourceId: null,
          details: { expiredIds: expired.map((e) => e.id), count: expired.length }
        });
        store.save();
      }
      return sendJson(res, 200, { expiredCount: expired.length, expiredIds: expired.map((e) => e.id) });
    }

    const cancelOvrMatch = pathname.match(/^\/api\/overages\/([^/]+)\/cancel$/);
    if (method === 'POST' && cancelOvrMatch) {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const ovrId = cancelOvrMatch[1];
      const existing = state.overageRequests.find((o) => o.id === ovrId);
      if (existing) assertRetainerScope(authKey, existing.retainerId);
      const body = await readJsonBody(req);
      const resDec = decideOverageRequest(state, ovrId, 'cancel', body);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'overage.cancelled',
        resourceType: 'overage_request',
        resourceId: ovrId,
        details: { reason: body.reason || null }
      });
      store.save();
      return sendJson(res, 200, { overage: resDec.request });
    }

    // Analytics & Reports
    if (method === 'GET' && pathname === '/api/analytics') {
      requireRole(authKey, ['admin', 'delivery_pm', 'observer']);
      const asOfParam = urlObj.searchParams.get('asOf');
      const nowMs = asOfParam && Number.isFinite(Date.parse(asOfParam)) ? Date.parse(asOfParam) : Date.now();
      const full = computePortfolioAnalytics(state, nowMs);
      if (authKey.role === 'observer') {
        return sendJson(res, 200, {
          asOf: full.asOf,
          summary: {
            activeRetainerCount: full.summary.activeRetainerCount,
            totalBillableMinutes: full.summary.totalBillableMinutes,
            totalIncludedMinutes: full.summary.totalIncludedMinutes,
            portfolioUtilizationPct: full.summary.portfolioUtilizationPct,
            hotBurnCount: full.summary.hotBurnCount,
            exhaustedCount: full.summary.exhaustedCount,
            underUtilizedCount: full.summary.underUtilizedCount,
            teamFairnessIndex: full.summary.teamFairnessIndex
          },
          byClient: full.byClient.map(({ internalCostCents, grossProfitCents, grossMarginPct, effectiveHourlyRateCents, ...c }) => c)
        });
      }
      return sendJson(res, 200, full);
    }

    if (method === 'GET' && pathname === '/api/reports/executive.html') {
      requireRole(authKey, ['admin', 'delivery_pm']);
      return sendText(res, 200, renderExecutiveReportHtml(state), 'text/html; charset=utf-8');
    }

    // CSV & Forensic Exports
    if (method === 'GET' && pathname === '/api/exports/entries.csv') {
      requireRole(authKey, ['admin', 'delivery_pm', 'observer']);
      const includeInternal = authKey.role === 'admin' || authKey.role === 'delivery_pm';
      const buf = exportTimeEntriesCsv(state, {
        includeInternal,
        retainerId: urlObj.searchParams.get('retainerId'),
        periodId: urlObj.searchParams.get('periodId')
      });
      return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="retainerforge-entries.csv"'
      });
    }

    if (method === 'GET' && pathname === '/api/exports/profitability.csv') {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const buf = exportRetainersProfitabilityCsv(state);
      return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="retainerforge-profitability.csv"'
      });
    }

    if (method === 'GET' && pathname === '/api/exports/overages.csv') {
      requireRole(authKey, ['admin', 'delivery_pm', 'observer']);
      const includeInternal = authKey.role === 'admin' || authKey.role === 'delivery_pm';
      const buf = exportOveragesCsv(state, includeInternal);
      return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="retainerforge-overages.csv"'
      });
    }

    if (method === 'GET' && pathname === '/api/exports/audit.csv') {
      requireRole(authKey, ['admin', 'observer']);
      const buf = exportAuditCsv(state);
      return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="retainerforge-audit.csv"'
      });
    }

    if (method === 'GET' && pathname === '/api/forensic-bundle') {
      requireRole(authKey, ['admin']);
      return sendJson(res, 200, buildForensicBundle(state));
    }

    // Webhooks
    if (method === 'GET' && pathname === '/api/webhooks') {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const webhooks = (state.webhooks || []).map((w) => ({
        id: w.id,
        name: w.name,
        url: w.url,
        format: w.format,
        events: w.events,
        active: w.active,
        secretPrefix: w.secret ? `${w.secret.slice(0, 10)}...` : null,
        hasPreviousSecret: Boolean(w.previousSecret && w.previousSecretExpiresAt && Date.parse(w.previousSecretExpiresAt) > Date.now()),
        createdAt: w.createdAt,
        secretRotatedAt: w.secretRotatedAt || null
      }));
      return sendJson(res, 200, {
        webhooks,
        deliveries: (state.webhookDeliveries || []).slice(-50).reverse()
      });
    }

    if (method === 'POST' && pathname === '/api/webhooks') {
      requireRole(authKey, ['admin']);
      const body = await readJsonBody(req);
      const safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: state.workspace.allowLoopbackWebhooks });
      const webhook = {
        id: randomId('whk'),
        name: String(body.name || 'Agency Webhook').trim(),
        url: safeUrl,
        format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
        events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
        secret: body.secret ? String(body.secret) : `rfwh_${crypto.randomBytes(24).toString('hex')}`,
        previousSecret: null,
        previousSecretExpiresAt: null,
        active: body.active !== false,
        createdAt: new Date().toISOString()
      };
      state.webhooks.push(webhook);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'webhook.created',
        resourceType: 'webhook',
        resourceId: webhook.id,
        details: { url: webhook.url, format: webhook.format, events: webhook.events }
      });
      store.save();
      return sendJson(res, 201, { webhook });
    }

    const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
    if (method === 'POST' && whRotateMatch) {
      requireRole(authKey, ['admin']);
      const wh = state.webhooks.find((w) => w.id === whRotateMatch[1]);
      if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
      const body = await readJsonBody(req);
      rotateWebhookSecret(wh, body.graceHours ?? 24);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'webhook.secret_rotated',
        resourceType: 'webhook',
        resourceId: wh.id,
        details: { previousSecretExpiresAt: wh.previousSecretExpiresAt }
      });
      store.save();
      return sendJson(res, 200, {
        webhookId: wh.id,
        secret: wh.secret,
        previousSecretExpiresAt: wh.previousSecretExpiresAt
      });
    }

    const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
    if (method === 'POST' && whReplayMatch) {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const oldDel = state.webhookDeliveries.find((d) => d.id === whReplayMatch[1]);
      if (!oldDel) return sendJson(res, 404, { error: 'Delivery not found', code: 'DELIVERY_NOT_FOUND' });
      const wh = state.webhooks.find((w) => w.id === oldDel.webhookId);
      if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
      const replayed = await deliverSingleWebhook(state, wh, oldDel.event, oldDel.payload, {
        allowLoopback: state.workspace.allowLoopbackWebhooks
      });
      store.save();
      return sendJson(res, 200, { delivery: replayed });
    }

    const whDeleteMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
    if (method === 'DELETE' && whDeleteMatch) {
      requireRole(authKey, ['admin']);
      const idx = state.webhooks.findIndex((w) => w.id === whDeleteMatch[1]);
      if (idx === -1) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
      const [removed] = state.webhooks.splice(idx, 1);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'webhook.deleted',
        resourceType: 'webhook',
        resourceId: removed.id,
        details: { url: removed.url }
      });
      store.save();
      return sendJson(res, 200, { deleted: true, id: removed.id });
    }

    // API Keys & Token Revocation
    if (method === 'GET' && pathname === '/api/keys') {
      requireRole(authKey, ['admin']);
      const keys = (state.apiKeys || []).map(({ hash, ...safe }) => safe);
      return sendJson(res, 200, { keys });
    }

    if (method === 'POST' && pathname === '/api/keys') {
      requireRole(authKey, ['admin']);
      const body = await readJsonBody(req);
      const role = ['admin', 'delivery_pm', 'team_member', 'public_portal', 'observer'].includes(body.role)
        ? body.role
        : 'delivery_pm';
      const generated = generateApiKey(role);
      const keyRec = {
        id: randomId('key'),
        name: String(body.name || `${role} key`).trim(),
        role: generated.role,
        prefix: generated.prefix,
        hash: generated.hash,
        scopedRetainerIds: Array.isArray(body.scopedRetainerIds) ? body.scopedRetainerIds.map(String) : [],
        active: true,
        createdAt: new Date().toISOString()
      };
      state.apiKeys.push(keyRec);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'api_key.created',
        resourceType: 'api_key',
        resourceId: keyRec.id,
        details: { role: keyRec.role, scopedRetainerIds: keyRec.scopedRetainerIds }
      });
      store.save();
      const { hash, ...safeRec } = keyRec;
      return sendJson(res, 201, { key: safeRec, rawKey: generated.raw });
    }

    const revokeKeyMatch = pathname.match(/^\/api\/keys\/([^/]+)\/revoke$/);
    if (method === 'POST' && revokeKeyMatch) {
      requireRole(authKey, ['admin']);
      const keyRec = state.apiKeys.find((k) => k.id === revokeKeyMatch[1]);
      if (!keyRec) return sendJson(res, 404, { error: 'API key not found', code: 'KEY_NOT_FOUND' });
      keyRec.active = false;
      keyRec.revokedAt = new Date().toISOString();
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'api_key.revoked',
        resourceType: 'api_key',
        resourceId: keyRec.id,
        details: { prefix: keyRec.prefix }
      });
      store.save();
      return sendJson(res, 200, { revoked: true, id: keyRec.id });
    }

    if (method === 'POST' && pathname === '/api/portal/tokens/revoke') {
      requireRole(authKey, ['admin', 'delivery_pm']);
      const body = await readJsonBody(req);
      const jti = String(body.jti || '').trim();
      if (!jti) return sendJson(res, 400, { error: 'jti is required', code: 'VALIDATION_ERROR' });
      if (!state.revokedJtis.includes(jti)) {
        state.revokedJtis.push(jti);
      }
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'portal_token.revoked',
        resourceType: 'portal_token',
        resourceId: jti,
        details: { jti }
      });
      store.save();
      return sendJson(res, 200, { revoked: true, jti });
    }

    // Ed25519 Signing Keys Rotation
    if (method === 'GET' && pathname === '/api/signing-keys') {
      requireRole(authKey, ['admin', 'observer']);
      const keys = (state.signingKeys || []).map(({ privatePem, ...safe }) => safe);
      return sendJson(res, 200, { keys });
    }

    if (method === 'POST' && pathname === '/api/signing-keys/rotate') {
      requireRole(authKey, ['admin']);
      for (const k of state.signingKeys) {
        if (k.status === 'active') {
          k.status = 'verify_only';
          k.retiredAt = new Date().toISOString();
        }
      }
      const nextKey = generateEd25519Keypair(randomId('rfk'));
      state.signingKeys.push(nextKey);
      appendAudit(state, {
        workspaceId: state.workspace.id,
        actor: authKey.name,
        action: 'signing_key.rotated',
        resourceType: 'signing_key',
        resourceId: nextKey.kid,
        details: { fingerprint: nextKey.fingerprint, totalKeysInJwks: state.signingKeys.length }
      });
      store.save();
      const { privatePem, ...safeNew } = nextKey;
      return sendJson(res, 201, { activeKey: safeNew, totalKeys: state.signingKeys.length });
    }

    // Audit Log & Chain Verification
    if (method === 'GET' && pathname === '/api/audit') {
      requireRole(authKey, ['admin', 'observer']);
      const limit = Math.max(1, Math.min(200, Number(urlObj.searchParams.get('limit') || 100)));
      const verification = verifyAuditChain(state.auditLog);
      return sendJson(res, 200, {
        verification,
        entries: (state.auditLog || []).slice(-limit).reverse(),
        total: (state.auditLog || []).length
      });
    }

    if (method === 'GET' && pathname === '/api/audit/verify') {
      requireRole(authKey, ['admin', 'delivery_pm', 'observer']);
      return sendJson(res, 200, verifyAuditChain(state.auditLog));
    }

    return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
  }

  const server = http.createServer((req, res) => {
    Promise.resolve(handleRequest(req, res)).catch((err) => {
      const status = err.statusCode || 500;
      const payload = {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR'
      };
      if (err.details) payload.details = err.details;
      if (!res.headersSent) {
        sendJson(res, status, payload);
      } else {
        try { res.end(); } catch { /* ignore */ }
      }
    });
  });

  async function close() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    await new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, state, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || process.env.RETAINERFORGE_PORT || 3131);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.server.listen(port, host, () => {
    console.log(`RetainerForge listening on http://${host}:${port}`);
    if (app.state.bootstrapAdminKey) {
      console.log(`Admin API Key: ${app.state.bootstrapAdminKey}`);
    }
  });
}

module.exports = { createApp };
