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
  hashPin,
  verifyPin,
  generateApiKey,
  signToken,
  verifyToken,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const { createInitialState } = require('./seed');
const { evaluateTicketSla, initializeTicketSla } = require('./sla-engine');
const { validateTriageRule, evaluateTriageRules } = require('./triage-engine');
const { renderTemplate, buildMacroContext, searchKbArticles } = require('./macro-engine');
const {
  sanitizeTicketForCustomer,
  getActivePresence,
  recordPresenceHeartbeat,
  createOrThreadTicket,
  addTicketMessage,
  updateTicket,
  applyMacroToTicket,
  mergeTickets,
  submitCsat
} = require('./ticket-engine');
const { computeWorkspaceAnalytics } = require('./analytics-engine');
const { dispatchWebhooks, replayWebhookDelivery } = require('./webhook-engine');
const {
  exportTicketsCsvBuffer,
  exportAuditCsvBuffer,
  renderExecutiveSlaReportHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1MB

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function sendJson(res, statusCode, data) {
  setSecurityHeaders(res);
  const payload = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload)
  });
  res.end(payload);
}

function sendError(res, err) {
  const status = err.statusCode || 500;
  const body = {
    error: err.message || 'Internal Server Error',
    code: err.code || (status === 404 ? 'NOT_FOUND' : 'INTERNAL_ERROR')
  };
  if (err.details) body.details = err.details;
  sendJson(res, status, body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(Object.assign(new Error('Request payload too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function createApp(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.join(__dirname, '..', 'data', 'ticketforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicJsonStore(dataFile, () => createInitialState(options));
  const state = store.load();
  const sseHub = new SseHub();

  const save = () => store.save();

  function getWorkspace(workspaceId) {
    const ws = state.workspaces.find((w) => w.id === workspaceId || w.slug === workspaceId);
    if (!ws) {
      throw Object.assign(new Error('Workspace not found'), { statusCode: 404, code: 'WORKSPACE_NOT_FOUND' });
    }
    return ws;
  }

  function authenticateApiKey(req, urlObj, allowedRoles) {
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const rawKey = bearer || req.headers['x-api-key'] || urlObj.searchParams.get('apiKey') || '';
    if (!rawKey) {
      throw Object.assign(new Error('API key required'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    const hashed = sha256Hex(rawKey);
    const keyRecord = state.apiKeys.find((k) => k.hash === hashed && k.active !== false);
    if (!keyRecord) {
      throw Object.assign(new Error('Invalid or revoked API key'), { statusCode: 401, code: 'INVALID_API_KEY' });
    }
    if (Array.isArray(allowedRoles) && !allowedRoles.includes(keyRecord.role)) {
      throw Object.assign(
        new Error(`Insufficient permissions: role "${keyRecord.role}" cannot perform this action`),
        { statusCode: 403, code: 'FORBIDDEN' }
      );
    }
    keyRecord.lastUsedAt = new Date().toISOString();
    return {
      key: keyRecord,
      workspace: getWorkspace(keyRecord.workspaceId),
      role: keyRecord.role,
      actor: keyRecord.name || keyRecord.prefix
    };
  }

  function authenticatePortalToken(req, urlObj) {
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const token = bearer || req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
    const check = verifyToken(token, state.meta.portalSecret, state.revokedJtis || []);
    if (!check.valid) {
      throw Object.assign(new Error(check.error), { statusCode: 401, code: check.code });
    }
    const workspace = getWorkspace(check.payload.workspaceId);
    return { payload: check.payload, workspace, token };
  }

  function emitEvent(workspaceId, eventName, data, opts = {}) {
    sseHub.publish(eventName, data, { workspaceId, ticketId: opts.ticketId || null });
    return dispatchWebhooks(state, workspaceId, eventName, data, { allowLocalhostWebhooks }).then((deliveries) => {
      if (deliveries.length > 0) save();
      return deliveries;
    });
  }

  function serveStatic(res, relPath) {
    const safeRel = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
    const fullPath = path.join(PUBLIC_DIR, safeRel);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      return sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
    }
    const ext = path.extname(fullPath);
    const content = fs.readFileSync(fullPath);
    setSecurityHeaders(res);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Content-Length': content.length
    });
    res.end(content);
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname.replace(/\/+$/, '') || '/';
    const method = (req.method || 'GET').toUpperCase();

    // CORS for widget & portal embeds
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-Portal-Token, X-Portal-Pin');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // Health & Prometheus metrics
    if (method === 'GET' && pathname === '/api/health') {
      return sendJson(res, 200, {
        ok: true,
        service: 'TicketForge',
        version: state.meta.version,
        workspaces: state.workspaces.length,
        tickets: state.tickets.length,
        ts: new Date().toISOString()
      });
    }

    if (method === 'GET' && pathname === '/metrics') {
      const body = renderPrometheusMetrics(state);
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
        'Content-Length': Buffer.byteLength(body)
      });
      res.end(body);
      return;
    }

    // Bootstrap demo credentials for local Studio UI (only returns demo workspace keys)
    if (method === 'GET' && pathname === '/api/bootstrap') {
      const ws = state.workspaces[0];
      return sendJson(res, 200, {
        workspace: {
          id: ws.id,
          slug: ws.slug,
          name: ws.name,
          ticketPrefix: ws.ticketPrefix,
          publicKey: ws.publicKey,
          portalPinEnabled: Boolean(ws.portalPinEnabled)
        },
        demoCredentials: state.meta.demoCredentials
      });
    }

    // Static pages & assets
    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return serveStatic(res, 'index.html');
    }
    if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
      return serveStatic(res, 'portal.html');
    }
    if (method === 'GET' && (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/portal.js' || pathname === '/widget.js')) {
      return serveStatic(res, pathname.slice(1));
    }

    // 1-Line Embeddable Shadow-DOM Help & Deflection Widget: /widget/:workspaceKey.js
    const widgetMatch = pathname.match(/^\/widget\/([^/]+)\.js$/);
    if (method === 'GET' && widgetMatch) {
      const wsKey = decodeURIComponent(widgetMatch[1]);
      const ws = state.workspaces.find((w) => w.publicKey === wsKey || w.slug === wsKey);
      if (!ws) {
        res.writeHead(404, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end('console.warn("[TicketForge] Unknown workspace widget key");');
        return;
      }
      const widgetSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
      const origin = `${req.headers['x-forwarded-proto'] || 'http'}://${req.headers.host || 'localhost'}`;
      const bootstrap = `window.__TICKETFORGE_WIDGET_CONFIG__=${JSON.stringify({
        apiBase: origin,
        workspaceKey: ws.publicKey,
        workspaceName: ws.name,
        accentColor: ws.branding?.accentColor || '#6366f1',
        portalTitle: ws.branding?.portalTitle || ws.name
      })};\n`;
      const combined = bootstrap + widgetSrc;
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Cache-Control': 'public, max-age=60',
        'Content-Length': Buffer.byteLength(combined)
      });
      res.end(combined);
      return;
    }

    // Live SSE Stream
    if (method === 'GET' && pathname === '/api/stream') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      sseHub.subscribe(res, {
        workspaceId: auth.workspace.id,
        ticketId: urlObj.searchParams.get('ticketId') || null
      });
      return;
    }

    // =========================================================================
    // PUBLIC WIDGET & SELF-SERVICE KB DEFLECTION API (tf_pub_ OR workspaceKey)
    // =========================================================================
    if (method === 'GET' && pathname === '/api/public/kb/search') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'public', 'observer']);
      const q = urlObj.searchParams.get('q') || '';
      const limit = Number(urlObj.searchParams.get('limit')) || 5;
      const wsArticles = state.kbArticles.filter((a) => a.workspaceId === auth.workspace.id);
      const results = searchKbArticles(wsArticles, q, { publishedOnly: true, limit });
      return sendJson(res, 200, { query: q, results });
    }

    const kbDeflectMatch = pathname.match(/^\/api\/public\/kb\/([^/]+)\/deflect$/);
    if (method === 'POST' && kbDeflectMatch) {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'public']);
      const article = state.kbArticles.find((a) => a.id === kbDeflectMatch[1] && a.workspaceId === auth.workspace.id);
      if (!article) throw Object.assign(new Error('KB article not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const body = await readJsonBody(req);
      article.deflectedCount = (Number(article.deflectedCount) || 0) + 1;
      if (body.helpful !== false) article.helpfulCount = (Number(article.helpfulCount) || 0) + 1;
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: 'customer-self-service',
        action: 'kb.deflected',
        resourceType: 'kb_article',
        resourceId: article.id,
        details: { title: article.title }
      });
      save();
      return sendJson(res, 200, { ok: true, articleId: article.id, deflectedCount: article.deflectedCount, helpfulCount: article.helpfulCount });
    }

    if (method === 'POST' && pathname === '/api/public/tickets') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'public']);
      const body = await readJsonBody(req);
      const resObj = createOrThreadTicket(
        state,
        auth.workspace,
        { ...body, channel: body.channel || 'widget' },
        { actor: body.customerEmail || body.customer?.email || 'widget-customer' }
      );
      save();
      const magic = signToken(
        {
          type: 'ticket_magic',
          workspaceId: auth.workspace.id,
          ticketId: resObj.ticket.id,
          customerEmail: resObj.ticket.customer.email
        },
        state.meta.portalSecret,
        86400 * 14
      );
      await emitEvent(
        auth.workspace.id,
        resObj.threaded ? 'ticket.reply' : 'ticket.created',
        {
          id: resObj.ticket.id,
          number: resObj.ticket.number,
          subject: resObj.ticket.subject,
          priority: resObj.ticket.priority,
          status: resObj.ticket.status,
          queue: resObj.ticket.queue
        },
        { ticketId: resObj.ticket.id }
      );
      return sendJson(res, resObj.deduplicated ? 200 : 201, {
        ticket: sanitizeTicketForCustomer(resObj.ticket),
        deduplicated: resObj.deduplicated,
        threaded: resObj.threaded,
        portalToken: magic.token,
        portalUrl: `/portal?token=${encodeURIComponent(magic.token)}`
      });
    }

    // =========================================================================
    // ZERO-LEAKAGE CUSTOMER HELP PORTAL API (/api/portal/*)
    // =========================================================================
    if (method === 'GET' && pathname === '/api/portal/session') {
      const { payload, workspace } = authenticatePortalToken(req, urlObj);
      const pinRequired = Boolean(workspace.portalPinEnabled && workspace.portalPinHash && payload.pinGate !== false);
      if (pinRequired) {
        const providedPin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '';
        if (!providedPin) {
          return sendJson(res, 200, {
            pinRequired: true,
            unlocked: false,
            workspace: {
              name: workspace.name,
              portalTitle: workspace.branding?.portalTitle || workspace.name,
              accentColor: workspace.branding?.accentColor || '#6366f1'
            }
          });
        }
        if (!verifyPin(providedPin, workspace.portalPinHash)) {
          throw Object.assign(new Error('Invalid portal access PIN'), { statusCode: 403, code: 'INVALID_PIN' });
        }
      }

      let tickets = [];
      if (payload.type === 'ticket_magic' && payload.ticketId) {
        const t = state.tickets.find((x) => x.id === payload.ticketId && x.workspaceId === workspace.id);
        if (t) tickets = [sanitizeTicketForCustomer(t)];
      } else if (payload.customerEmail) {
        const em = String(payload.customerEmail).toLowerCase();
        tickets = state.tickets
          .filter((x) => x.workspaceId === workspace.id && x.customer?.email?.toLowerCase() === em)
          .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt))
          .map(sanitizeTicketForCustomer);
      }

      const kbArticles = state.kbArticles
        .filter((a) => a.workspaceId === workspace.id && a.published !== false)
        .map((a) => ({ id: a.id, slug: a.slug, title: a.title, category: a.category, body: a.body, tags: a.tags }));

      return sendJson(res, 200, {
        pinRequired,
        unlocked: true,
        tokenType: payload.type,
        customerEmail: payload.customerEmail,
        workspace: {
          name: workspace.name,
          portalTitle: workspace.branding?.portalTitle || workspace.name,
          accentColor: workspace.branding?.accentColor || '#6366f1'
        },
        tickets,
        kbArticles
      });
    }

    if (method === 'POST' && pathname === '/api/portal/tickets') {
      const { payload, workspace } = authenticatePortalToken(req, urlObj);
      if (workspace.portalPinEnabled && workspace.portalPinHash && payload.pinGate !== false) {
        const providedPin = req.headers['x-portal-pin'] || '';
        if (!verifyPin(providedPin, workspace.portalPinHash)) {
          throw Object.assign(new Error('Valid portal PIN required'), { statusCode: 403, code: 'INVALID_PIN' });
        }
      }
      const body = await readJsonBody(req);
      const resObj = createOrThreadTicket(
        state,
        workspace,
        {
          ...body,
          channel: 'portal',
          customerEmail: payload.customerEmail || body.customerEmail,
          customerName: payload.customerName || body.customerName || 'Customer'
        },
        { actor: payload.customerEmail || 'portal-customer' }
      );
      save();
      await emitEvent(workspace.id, 'ticket.created', {
        id: resObj.ticket.id,
        number: resObj.ticket.number,
        subject: resObj.ticket.subject,
        priority: resObj.ticket.priority,
        status: resObj.ticket.status
      }, { ticketId: resObj.ticket.id });
      return sendJson(res, 201, { ticket: sanitizeTicketForCustomer(resObj.ticket) });
    }

    const portalReplyMatch = pathname.match(/^\/api\/portal\/tickets\/([^/]+)\/reply$/);
    if (method === 'POST' && portalReplyMatch) {
      const { payload, workspace } = authenticatePortalToken(req, urlObj);
      const ticket = state.tickets.find((t) => t.id === portalReplyMatch[1] && t.workspaceId === workspace.id);
      if (!ticket) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      if (payload.type === 'ticket_magic' && payload.ticketId !== ticket.id) {
        throw Object.assign(new Error('Token not authorized for this ticket'), { statusCode: 403, code: 'FORBIDDEN' });
      }
      if (payload.customerEmail && ticket.customer?.email?.toLowerCase() !== String(payload.customerEmail).toLowerCase()) {
        throw Object.assign(new Error('Customer mismatch'), { statusCode: 403, code: 'FORBIDDEN' });
      }
      const body = await readJsonBody(req);
      const resObj = addTicketMessage(
        state,
        workspace,
        ticket,
        {
          body: body.body,
          authorType: 'customer',
          visibility: 'public',
          authorName: ticket.customer?.name || 'Customer',
          authorEmail: ticket.customer?.email || ''
        },
        { actor: ticket.customer?.email || 'portal-customer' }
      );
      save();
      await emitEvent(workspace.id, 'ticket.reply', {
        id: ticket.id,
        number: ticket.number,
        authorType: 'customer',
        status: ticket.status
      }, { ticketId: ticket.id });
      return sendJson(res, 201, { ticket: sanitizeTicketForCustomer(ticket), message: resObj.message });
    }

    const portalCsatMatch = pathname.match(/^\/api\/portal\/tickets\/([^/]+)\/csat$/);
    if (method === 'POST' && portalCsatMatch) {
      const { payload, workspace } = authenticatePortalToken(req, urlObj);
      const ticket = state.tickets.find((t) => t.id === portalCsatMatch[1] && t.workspaceId === workspace.id);
      if (!ticket) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      if (payload.type === 'ticket_magic' && payload.ticketId !== ticket.id) {
        throw Object.assign(new Error('Token not authorized for this ticket'), { statusCode: 403, code: 'FORBIDDEN' });
      }
      const body = await readJsonBody(req);
      const csat = submitCsat(state, workspace, ticket, body, { actor: payload.customerEmail || ticket.customer?.email });
      save();
      await emitEvent(workspace.id, 'csat.submitted', {
        id: ticket.id,
        number: ticket.number,
        rating: csat.rating,
        comment: csat.comment
      }, { ticketId: ticket.id });
      return sendJson(res, 200, { ok: true, csat, ticket: sanitizeTicketForCustomer(ticket) });
    }

    // =========================================================================
    // WORKSPACE & TEAM SETTINGS API
    // =========================================================================
    if (method === 'GET' && pathname === '/api/workspace') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      return sendJson(res, 200, {
        workspace: {
          id: auth.workspace.id,
          slug: auth.workspace.slug,
          name: auth.workspace.name,
          ticketPrefix: auth.workspace.ticketPrefix,
          publicKey: auth.workspace.publicKey,
          portalPinEnabled: Boolean(auth.workspace.portalPinEnabled),
          branding: auth.workspace.branding
        },
        agents: state.agents.filter((a) => a.workspaceId === auth.workspace.id),
        role: auth.role
      });
    }

    if (method === 'PATCH' && pathname === '/api/workspace/portal-pin') {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const body = await readJsonBody(req);
      if (body.enabled === false) {
        auth.workspace.portalPinEnabled = false;
        auth.workspace.portalPinHash = null;
      } else {
        const pin = String(body.pin || '').trim();
        if (pin.length < 4) {
          throw Object.assign(new Error('Portal PIN must be at least 4 characters'), { statusCode: 400, code: 'VALIDATION_ERROR' });
        }
        auth.workspace.portalPinEnabled = true;
        auth.workspace.portalPinHash = hashPin(pin);
      }
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'workspace.portal_pin_updated',
        resourceType: 'workspace',
        resourceId: auth.workspace.id,
        details: { enabled: auth.workspace.portalPinEnabled }
      });
      save();
      return sendJson(res, 200, { ok: true, portalPinEnabled: auth.workspace.portalPinEnabled });
    }

    if (method === 'POST' && pathname === '/api/portal-links') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const body = await readJsonBody(req);
      const type = body.ticketId ? 'ticket_magic' : 'customer_portal';
      let customerEmail = String(body.customerEmail || '').trim().toLowerCase();
      if (body.ticketId) {
        const t = state.tickets.find((x) => x.id === body.ticketId && x.workspaceId === auth.workspace.id);
        if (!t) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
        customerEmail = t.customer.email;
      }
      if (!customerEmail) {
        throw Object.assign(new Error('customerEmail or ticketId is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
      }
      const ttlSeconds = Number(body.ttlSeconds) || 86400 * 14;
      const signed = signToken(
        {
          type,
          workspaceId: auth.workspace.id,
          ticketId: body.ticketId || null,
          customerEmail,
          customerName: body.customerName || '',
          pinGate: body.pinGate !== false
        },
        state.meta.portalSecret,
        ttlSeconds
      );
      const sessionRec = {
        id: signed.payload.jti,
        workspaceId: auth.workspace.id,
        type,
        ticketId: body.ticketId || null,
        customerEmail,
        revoked: false,
        expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        createdAt: new Date().toISOString()
      };
      state.portalSessions.push(sessionRec);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'portal_link.issued',
        resourceType: 'portal_session',
        resourceId: sessionRec.id,
        details: { type, customerEmail, ticketId: body.ticketId || null }
      });
      save();
      return sendJson(res, 201, {
        session: sessionRec,
        token: signed.token,
        jti: signed.payload.jti,
        portalUrl: `/portal?token=${encodeURIComponent(signed.token)}`
      });
    }

    if (method === 'GET' && pathname === '/api/portal-links') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      const list = state.portalSessions
        .filter((s) => s.workspaceId === auth.workspace.id)
        .map((s) => ({ ...s, revoked: (state.revokedJtis || []).includes(s.id) }));
      return sendJson(res, 200, { portalLinks: list });
    }

    const revokePortalMatch = pathname.match(/^\/api\/portal-links\/([^/]+)\/revoke$/);
    if (method === 'POST' && revokePortalMatch) {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const jti = revokePortalMatch[1];
      if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
      const rec = state.portalSessions.find((s) => s.id === jti && s.workspaceId === auth.workspace.id);
      if (rec) rec.revoked = true;
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'portal_link.revoked',
        resourceType: 'portal_session',
        resourceId: jti
      });
      save();
      return sendJson(res, 200, { ok: true, jti, revoked: true });
    }

    // Agents CRUD
    if (method === 'GET' && pathname === '/api/agents') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      return sendJson(res, 200, { agents: state.agents.filter((a) => a.workspaceId === auth.workspace.id) });
    }

    if (method === 'POST' && pathname === '/api/agents') {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const body = await readJsonBody(req);
      if (!body.name || !body.email) {
        throw Object.assign(new Error('Agent name and email are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
      }
      const agent = {
        id: randomId('agt'),
        workspaceId: auth.workspace.id,
        name: String(body.name).trim(),
        email: String(body.email).trim().toLowerCase(),
        role: body.role || 'agent',
        queues: Array.isArray(body.queues) && body.queues.length ? body.queues.map(String) : ['general'],
        weight: Math.max(1, Number(body.weight) || 1),
        active: body.active !== false,
        createdAt: new Date().toISOString()
      };
      state.agents.push(agent);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'agent.created',
        resourceType: 'agent',
        resourceId: agent.id,
        details: { name: agent.name, email: agent.email }
      });
      save();
      return sendJson(res, 201, { agent });
    }

    // =========================================================================
    // TICKETS & SHARED INBOX API
    // =========================================================================
    if (method === 'GET' && pathname === '/api/tickets') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      const status = urlObj.searchParams.get('status');
      const priority = urlObj.searchParams.get('priority');
      const queue = urlObj.searchParams.get('queue');
      const assigneeId = urlObj.searchParams.get('assigneeId');
      const q = (urlObj.searchParams.get('q') || '').trim().toLowerCase();

      let list = state.tickets.filter((t) => t.workspaceId === auth.workspace.id);
      if (status && status !== 'all') list = list.filter((t) => t.status === status);
      if (priority && priority !== 'all') list = list.filter((t) => t.priority === priority);
      if (queue && queue !== 'all') list = list.filter((t) => t.queue === queue);
      if (assigneeId) list = list.filter((t) => (assigneeId === 'unassigned' ? !t.assigneeId : t.assigneeId === assigneeId));
      if (q) {
        list = list.filter(
          (t) =>
            t.number.toLowerCase().includes(q) ||
            t.subject.toLowerCase().includes(q) ||
            (t.customer?.email || '').toLowerCase().includes(q) ||
            (t.customer?.company || '').toLowerCase().includes(q) ||
            (t.tags || []).some((tag) => tag.toLowerCase().includes(q))
        );
      }

      const nowIso = new Date().toISOString();
      const enriched = list
        .slice()
        .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt))
        .map((t) => {
          evaluateTicketSla(state, t, nowIso);
          const viewers = getActivePresence(state, t.id);
          return {
            ...t,
            activeViewers: viewers,
            collisionWarning: viewers.length >= 2
          };
        });

      return sendJson(res, 200, { total: enriched.length, tickets: enriched });
    }

    if (method === 'POST' && pathname === '/api/tickets') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const body = await readJsonBody(req);
      const resObj = createOrThreadTicket(state, auth.workspace, body, { actor: auth.actor, nowIso: body.createdAt || undefined });
      save();
      await emitEvent(
        auth.workspace.id,
        resObj.threaded ? 'ticket.reply' : 'ticket.created',
        {
          id: resObj.ticket.id,
          number: resObj.ticket.number,
          subject: resObj.ticket.subject,
          priority: resObj.ticket.priority,
          status: resObj.ticket.status,
          queue: resObj.ticket.queue,
          assigneeId: resObj.ticket.assigneeId
        },
        { ticketId: resObj.ticket.id }
      );
      return sendJson(res, resObj.deduplicated ? 200 : 201, {
        ticket: resObj.ticket,
        deduplicated: resObj.deduplicated,
        threaded: resObj.threaded,
        triage: resObj.triage || null
      });
    }

    if (method === 'POST' && pathname === '/api/tickets/bulk') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const body = await readJsonBody(req);
      const ids = Array.isArray(body.ticketIds) ? body.ticketIds : [];
      if (ids.length === 0) {
        throw Object.assign(new Error('ticketIds array is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
      }
      const updated = [];
      for (const id of ids) {
        const ticket = state.tickets.find((t) => t.id === id && t.workspaceId === auth.workspace.id);
        if (!ticket) continue;
        if (body.macroId) {
          const macro = state.macros.find((m) => m.id === body.macroId && m.workspaceId === auth.workspace.id);
          if (macro) applyMacroToTicket(state, auth.workspace, ticket, macro, { actor: auth.actor });
        } else {
          updateTicket(state, auth.workspace, ticket, body.patch || {}, { actor: auth.actor });
        }
        updated.push(ticket.id);
      }
      save();
      return sendJson(res, 200, { ok: true, updatedCount: updated.length, updatedIds: updated });
    }

    const ticketSingleMatch = pathname.match(/^\/api\/tickets\/([^/]+)$/);
    if (ticketSingleMatch && method === 'GET') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      const ticket = state.tickets.find((t) => t.id === ticketSingleMatch[1] && t.workspaceId === auth.workspace.id);
      if (!ticket) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      evaluateTicketSla(state, ticket);
      const activeViewers = getActivePresence(state, ticket.id);
      return sendJson(res, 200, { ticket, activeViewers, collisionWarning: activeViewers.length >= 2 });
    }

    if (ticketSingleMatch && method === 'PATCH') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const ticket = state.tickets.find((t) => t.id === ticketSingleMatch[1] && t.workspaceId === auth.workspace.id);
      if (!ticket) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const body = await readJsonBody(req);
      updateTicket(state, auth.workspace, ticket, body, { actor: auth.actor, nowIso: body.at || undefined });
      save();
      await emitEvent(auth.workspace.id, 'ticket.updated', {
        id: ticket.id,
        number: ticket.number,
        status: ticket.status,
        priority: ticket.priority,
        assigneeId: ticket.assigneeId
      }, { ticketId: ticket.id });
      return sendJson(res, 200, { ticket });
    }

    const ticketReplyMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/messages$/);
    if (ticketReplyMatch && method === 'POST') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const ticket = state.tickets.find((t) => t.id === ticketReplyMatch[1] && t.workspaceId === auth.workspace.id);
      if (!ticket) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const body = await readJsonBody(req);
      const agent = body.authorId
        ? state.agents.find((a) => a.id === body.authorId && a.workspaceId === auth.workspace.id)
        : auth.key.agentId
          ? state.agents.find((a) => a.id === auth.key.agentId)
          : state.agents.find((a) => a.workspaceId === auth.workspace.id);

      const resObj = addTicketMessage(
        state,
        auth.workspace,
        ticket,
        {
          ...body,
          authorType: body.authorType || 'agent',
          authorId: body.authorId || agent?.id || null,
          authorName: body.authorName || agent?.name || auth.actor,
          authorEmail: body.authorEmail || agent?.email || ''
        },
        { actor: auth.actor, nowIso: body.at || undefined }
      );
      save();
      await emitEvent(
        auth.workspace.id,
        resObj.message.visibility === 'internal' ? 'ticket.internal_note' : 'ticket.reply',
        {
          id: ticket.id,
          number: ticket.number,
          messageId: resObj.message.id,
          visibility: resObj.message.visibility,
          status: ticket.status
        },
        { ticketId: ticket.id }
      );
      return sendJson(res, 201, { ticket, message: resObj.message });
    }

    const ticketPresenceMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/presence$/);
    if (ticketPresenceMatch && method === 'POST') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const ticket = state.tickets.find((t) => t.id === ticketPresenceMatch[1] && t.workspaceId === auth.workspace.id);
      if (!ticket) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const body = await readJsonBody(req);
      const agentId = body.agentId || auth.key.agentId || auth.key.id;
      const agent = state.agents.find((a) => a.id === agentId);
      const presence = recordPresenceHeartbeat(state, {
        ticketId: ticket.id,
        agentId,
        agentName: body.agentName || agent?.name || auth.actor,
        mode: body.mode || 'viewing',
        ttlMs: body.ttlMs
      });
      if (presence.collisionWarning) {
        sseHub.publish('ticket.collision', {
          ticketId: ticket.id,
          ticketNumber: ticket.number,
          agentId,
          activeViewers: presence.activeViewers,
          typingCollision: presence.typingCollision
        }, { workspaceId: auth.workspace.id, ticketId: ticket.id });
      }
      return sendJson(res, 200, presence);
    }

    const ticketMacroMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/apply-macro$/);
    if (ticketMacroMatch && method === 'POST') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const ticket = state.tickets.find((t) => t.id === ticketMacroMatch[1] && t.workspaceId === auth.workspace.id);
      if (!ticket) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const body = await readJsonBody(req);
      const macro = state.macros.find((m) => m.id === body.macroId && m.workspaceId === auth.workspace.id);
      if (!macro) throw Object.assign(new Error('Macro not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const agent = state.agents.find((a) => a.id === (body.agentId || auth.key.agentId || ticket.assigneeId)) || null;
      const resObj = applyMacroToTicket(state, auth.workspace, ticket, macro, { actor: auth.actor, agent });
      save();
      await emitEvent(auth.workspace.id, 'macro.applied', {
        id: ticket.id,
        number: ticket.number,
        macroId: macro.id,
        macroName: macro.name,
        status: ticket.status
      }, { ticketId: ticket.id });
      return sendJson(res, 200, { ticket: resObj.ticket, message: resObj.message, macroUsageCount: macro.usageCount });
    }

    const ticketMergeMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/merge$/);
    if (ticketMergeMatch && method === 'POST') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const primary = state.tickets.find((t) => t.id === ticketMergeMatch[1] && t.workspaceId === auth.workspace.id);
      if (!primary) throw Object.assign(new Error('Primary ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const body = await readJsonBody(req);
      const secondary = state.tickets.find((t) => t.id === body.secondaryTicketId && t.workspaceId === auth.workspace.id);
      if (!secondary) throw Object.assign(new Error('Secondary ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const resObj = mergeTickets(state, auth.workspace, primary, secondary, { actor: auth.actor });
      save();
      return sendJson(res, 200, { ok: true, primaryTicket: resObj.primaryTicket, secondaryTicket: resObj.secondaryTicket });
    }

    const ticketCsatMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/csat$/);
    if (ticketCsatMatch && method === 'POST') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const ticket = state.tickets.find((t) => t.id === ticketCsatMatch[1] && t.workspaceId === auth.workspace.id);
      if (!ticket) throw Object.assign(new Error('Ticket not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const body = await readJsonBody(req);
      const csat = submitCsat(state, auth.workspace, ticket, body, { actor: body.submittedBy || auth.actor });
      save();
      await emitEvent(auth.workspace.id, 'csat.submitted', { id: ticket.id, number: ticket.number, rating: csat.rating });
      return sendJson(res, 200, { ok: true, csat });
    }

    // =========================================================================
    // SLA POLICIES & TICK SWEEP API
    // =========================================================================
    if (method === 'GET' && pathname === '/api/sla-policies') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      return sendJson(res, 200, { slaPolicies: state.slaPolicies.filter((p) => p.workspaceId === auth.workspace.id) });
    }

    if (method === 'POST' && pathname === '/api/sla-policies') {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const body = await readJsonBody(req);
      if (!body.name) throw Object.assign(new Error('Policy name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
      const policy = {
        id: randomId('sla'),
        workspaceId: auth.workspace.id,
        name: String(body.name).trim(),
        tiers: Array.isArray(body.tiers) ? body.tiers.map(String) : ['standard'],
        isDefault: Boolean(body.isDefault),
        active: body.active !== false,
        warningPercent: Math.min(99, Math.max(10, Number(body.warningPercent) || 80)),
        businessHours: body.businessHours || { mode: '24x7', timeZone: 'UTC', holidays: [] },
        targets: body.targets || {
          urgent: { frtMinutes: 15, resolutionMinutes: 120 },
          high: { frtMinutes: 60, resolutionMinutes: 480 },
          normal: { frtMinutes: 240, resolutionMinutes: 1440 },
          low: { frtMinutes: 480, resolutionMinutes: 2880 }
        },
        createdAt: new Date().toISOString()
      };
      if (policy.isDefault) {
        for (const p of state.slaPolicies) {
          if (p.workspaceId === auth.workspace.id) p.isDefault = false;
        }
      }
      state.slaPolicies.push(policy);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'sla_policy.created',
        resourceType: 'sla_policy',
        resourceId: policy.id,
        details: { name: policy.name, mode: policy.businessHours.mode }
      });
      save();
      return sendJson(res, 201, { slaPolicy: policy });
    }

    if (method === 'POST' && pathname === '/api/sla/tick') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const body = await readJsonBody(req);
      const nowIso = body.nowIso || new Date().toISOString();
      const wsTickets = state.tickets.filter((t) => t.workspaceId === auth.workspace.id);
      const allEvents = [];
      let atRiskCount = 0;
      let breachedCount = 0;

      for (const ticket of wsTickets) {
        const resEval = evaluateTicketSla(state, ticket, nowIso);
        if (resEval.frtStatus === 'at_risk' || resEval.resolutionStatus === 'at_risk') atRiskCount += 1;
        if (resEval.frtStatus === 'breached' || resEval.resolutionStatus === 'breached') breachedCount += 1;
        for (const ev of resEval.events) {
          allEvents.push(ev);
          appendAudit(state, {
            workspaceId: auth.workspace.id,
            actor: 'sla-monitor',
            action: ev.type,
            resourceType: 'ticket',
            resourceId: ev.ticketId,
            details: ev
          });
          await emitEvent(auth.workspace.id, ev.type, ev, { ticketId: ev.ticketId });
        }
      }
      save();
      return sendJson(res, 200, {
        evaluatedTickets: wsTickets.length,
        atRiskCount,
        breachedCount,
        triggeredEvents: allEvents,
        evaluatedAt: nowIso
      });
    }

    // =========================================================================
    // TRIAGE RULES & DRY-RUN SIMULATOR API
    // =========================================================================
    if (method === 'GET' && pathname === '/api/triage-rules') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      const rules = state.triageRules
        .filter((r) => r.workspaceId === auth.workspace.id)
        .sort((a, b) => (a.order ?? 100) - (b.order ?? 100));
      return sendJson(res, 200, { triageRules: rules });
    }

    if (method === 'POST' && pathname === '/api/triage-rules') {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const body = await readJsonBody(req);
      validateTriageRule(body);
      const rule = {
        id: randomId('rule'),
        workspaceId: auth.workspace.id,
        name: String(body.name).trim(),
        order: Number(body.order) || 50,
        active: body.active !== false,
        matchMode: body.matchMode === 'any' ? 'any' : 'all',
        stopOnMatch: Boolean(body.stopOnMatch),
        conditions: Array.isArray(body.conditions) ? body.conditions : [],
        actions: body.actions || {},
        hitCount: 0,
        createdAt: new Date().toISOString()
      };
      state.triageRules.push(rule);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'triage_rule.created',
        resourceType: 'triage_rule',
        resourceId: rule.id,
        details: { name: rule.name }
      });
      save();
      return sendJson(res, 201, { triageRule: rule });
    }

    const triageDeleteMatch = pathname.match(/^\/api\/triage-rules\/([^/]+)$/);
    if (triageDeleteMatch && method === 'DELETE') {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const idx = state.triageRules.findIndex((r) => r.id === triageDeleteMatch[1] && r.workspaceId === auth.workspace.id);
      if (idx === -1) throw Object.assign(new Error('Triage rule not found'), { statusCode: 404, code: 'NOT_FOUND' });
      const [removed] = state.triageRules.splice(idx, 1);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'triage_rule.deleted',
        resourceType: 'triage_rule',
        resourceId: removed.id
      });
      save();
      return sendJson(res, 200, { ok: true, deletedId: removed.id });
    }

    if (method === 'POST' && pathname === '/api/triage-rules/simulate') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      const body = await readJsonBody(req);
      const sim = evaluateTriageRules(
        state,
        auth.workspace.id,
        {
          subject: body.subject || '',
          initialBody: body.body || '',
          channel: body.channel || 'email',
          priority: body.priority || 'normal',
          queue: body.queue || 'general',
          customerTier: body.customerTier || 'standard',
          customer: {
            email: body.customerEmail || body.customer?.email || '',
            name: body.customerName || body.customer?.name || '',
            company: body.customerCompany || body.customer?.company || ''
          },
          tags: Array.isArray(body.tags) ? body.tags : []
        },
        { dryRun: true }
      );
      return sendJson(res, 200, sim);
    }

    // =========================================================================
    // MACROS & KNOWLEDGE BASE STUDIO API
    // =========================================================================
    if (method === 'GET' && pathname === '/api/macros') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      return sendJson(res, 200, { macros: state.macros.filter((m) => m.workspaceId === auth.workspace.id) });
    }

    if (method === 'POST' && pathname === '/api/macros') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const body = await readJsonBody(req);
      if (!body.name) throw Object.assign(new Error('Macro name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
      const macro = {
        id: randomId('mac'),
        workspaceId: auth.workspace.id,
        name: String(body.name).trim(),
        shortcut: String(body.shortcut || '').trim(),
        category: String(body.category || 'General').trim(),
        actions: body.actions || {},
        usageCount: 0,
        createdAt: new Date().toISOString()
      };
      state.macros.push(macro);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'macro.created',
        resourceType: 'macro',
        resourceId: macro.id,
        details: { name: macro.name }
      });
      save();
      return sendJson(res, 201, { macro });
    }

    if (method === 'POST' && pathname === '/api/macros/preview') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      const body = await readJsonBody(req);
      const ticket = body.ticketId
        ? state.tickets.find((t) => t.id === body.ticketId && t.workspaceId === auth.workspace.id)
        : state.tickets.find((t) => t.workspaceId === auth.workspace.id);
      const agent = state.agents.find((a) => a.workspaceId === auth.workspace.id) || null;
      const ctx = buildMacroContext({ workspace: auth.workspace, ticket, agent });
      const rendered = renderTemplate(body.template || '', ctx);
      return sendJson(res, 200, { rendered });
    }

    if (method === 'GET' && pathname === '/api/kb') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      return sendJson(res, 200, { articles: state.kbArticles.filter((a) => a.workspaceId === auth.workspace.id) });
    }

    if (method === 'POST' && pathname === '/api/kb') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent']);
      const body = await readJsonBody(req);
      if (!body.title || !body.body) {
        throw Object.assign(new Error('Article title and body are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
      }
      const slug =
        String(body.slug || body.title)
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '') || randomId('kb');
      const article = {
        id: randomId('kb'),
        workspaceId: auth.workspace.id,
        slug,
        title: String(body.title).trim(),
        category: String(body.category || 'General').trim(),
        tags: Array.isArray(body.tags) ? body.tags.map(String) : [],
        body: String(body.body).trim(),
        published: body.published !== false,
        helpfulCount: 0,
        deflectedCount: 0,
        createdAt: new Date().toISOString()
      };
      state.kbArticles.push(article);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'kb.created',
        resourceType: 'kb_article',
        resourceId: article.id,
        details: { title: article.title }
      });
      save();
      return sendJson(res, 201, { article });
    }

    // =========================================================================
    // ANALYTICS & EXPORTS API
    // =========================================================================
    if (method === 'GET' && pathname === '/api/analytics') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      return sendJson(res, 200, computeWorkspaceAnalytics(state, auth.workspace.id));
    }

    if (method === 'GET' && pathname === '/api/exports/tickets.csv') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      const buf = exportTicketsCsvBuffer(state, auth.workspace.id);
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="ticketforge-${auth.workspace.slug}-tickets.csv"`,
        'Content-Length': buf.length
      });
      res.end(buf);
      return;
    }

    if (method === 'GET' && pathname === '/api/exports/audit.csv') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'observer']);
      const buf = exportAuditCsvBuffer(state, auth.workspace.id);
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="ticketforge-${auth.workspace.slug}-audit.csv"`,
        'Content-Length': buf.length
      });
      res.end(buf);
      return;
    }

    if (method === 'GET' && pathname === '/api/exports/sla-report.html') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'agent', 'observer']);
      const html = renderExecutiveSlaReportHtml(state, auth.workspace);
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': Buffer.byteLength(html)
      });
      res.end(html);
      return;
    }

    if (method === 'GET' && pathname === '/api/exports/forensic.json') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'observer']);
      const bundle = buildForensicBundle(state, auth.workspace);
      return sendJson(res, 200, bundle);
    }

    // =========================================================================
    // WEBHOOKS, API KEYS & CRYPTOGRAPHIC AUDIT CHAIN API
    // =========================================================================
    if (method === 'GET' && pathname === '/api/webhooks') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'observer']);
      const webhooks = (state.webhooks || [])
        .filter((w) => w.workspaceId === auth.workspace.id)
        .map((w) => ({
          id: w.id,
          url: w.url,
          format: w.format,
          events: w.events,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          secretPreview: `${w.secret.slice(0, 10)}...`,
          createdAt: w.createdAt
        }));
      const deliveries = (state.webhookDeliveries || [])
        .filter((d) => d.workspaceId === auth.workspace.id)
        .slice(-50)
        .reverse();
      return sendJson(res, 200, { webhooks, deliveries });
    }

    if (method === 'POST' && pathname === '/api/webhooks') {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const body = await readJsonBody(req);
      const safeUrl = assertSafeWebhookUrl(body.url, { allowLocalhostWebhooks });
      const secret = body.secret ? String(body.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;
      const webhook = {
        id: randomId('wh'),
        workspaceId: auth.workspace.id,
        url: safeUrl,
        format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
        events: Array.isArray(body.events) && body.events.length ? body.events.map(String) : ['*'],
        secret,
        previousSecret: null,
        active: body.active !== false,
        createdAt: new Date().toISOString()
      };
      state.webhooks.push(webhook);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'webhook.created',
        resourceType: 'webhook',
        resourceId: webhook.id,
        details: { url: webhook.url, format: webhook.format }
      });
      save();
      return sendJson(res, 201, { webhook });
    }

    const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
    if (method === 'POST' && whRotateMatch) {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const wh = state.webhooks.find((w) => w.id === whRotateMatch[1] && w.workspaceId === auth.workspace.id);
      if (!wh) throw Object.assign(new Error('Webhook not found'), { statusCode: 404, code: 'NOT_FOUND' });
      wh.previousSecret = wh.secret;
      wh.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
      wh.rotatedAt = new Date().toISOString();
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'webhook.secret_rotated',
        resourceType: 'webhook',
        resourceId: wh.id
      });
      save();
      return sendJson(res, 200, { ok: true, webhookId: wh.id, secret: wh.secret, hasPreviousSecret: true });
    }

    const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
    if (method === 'POST' && whReplayMatch) {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const delivery = await replayWebhookDelivery(state, whReplayMatch[1], { allowLocalhostWebhooks });
      save();
      return sendJson(res, 200, { ok: true, delivery });
    }

    // Scoped RBAC API Keys
    if (method === 'GET' && pathname === '/api/api-keys') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'observer']);
      const keys = state.apiKeys
        .filter((k) => k.workspaceId === auth.workspace.id)
        .map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          active: k.active,
          lastUsedAt: k.lastUsedAt || null,
          createdAt: k.createdAt
        }));
      return sendJson(res, 200, { apiKeys: keys });
    }

    if (method === 'POST' && pathname === '/api/api-keys') {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const body = await readJsonBody(req);
      const role = ['admin', 'agent', 'public', 'observer'].includes(body.role) ? body.role : 'agent';
      const generated = generateApiKey(role);
      const record = {
        id: randomId('key'),
        workspaceId: auth.workspace.id,
        name: String(body.name || `${role} key`).trim(),
        role: generated.role,
        agentId: body.agentId || null,
        prefix: generated.prefix,
        hash: generated.hash,
        active: true,
        createdAt: new Date().toISOString()
      };
      state.apiKeys.push(record);
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'api_key.created',
        resourceType: 'api_key',
        resourceId: record.id,
        details: { role: record.role, prefix: record.prefix }
      });
      save();
      return sendJson(res, 201, {
        apiKey: { id: record.id, name: record.name, role: record.role, prefix: record.prefix },
        rawKey: generated.raw
      });
    }

    const keyRevokeMatch = pathname.match(/^\/api\/api-keys\/([^/]+)\/revoke$/);
    if (method === 'POST' && keyRevokeMatch) {
      const auth = authenticateApiKey(req, urlObj, ['admin']);
      const rec = state.apiKeys.find((k) => k.id === keyRevokeMatch[1] && k.workspaceId === auth.workspace.id);
      if (!rec) throw Object.assign(new Error('API key not found'), { statusCode: 404, code: 'NOT_FOUND' });
      rec.active = false;
      appendAudit(state, {
        workspaceId: auth.workspace.id,
        actor: auth.actor,
        action: 'api_key.revoked',
        resourceType: 'api_key',
        resourceId: rec.id
      });
      save();
      return sendJson(res, 200, { ok: true, id: rec.id, active: false });
    }

    // Cryptographic Audit Log & Verification
    if (method === 'GET' && pathname === '/api/audit') {
      const auth = authenticateApiKey(req, urlObj, ['admin', 'observer']);
      const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit')) || 50));
      const entries = (state.auditLog || [])
        .filter((e) => !e.workspaceId || e.workspaceId === auth.workspace.id)
        .slice(-limit)
        .reverse();
      return sendJson(res, 200, { entries, total: (state.auditLog || []).length });
    }

    if (method === 'GET' && pathname === '/api/audit/verify') {
      authenticateApiKey(req, urlObj, ['admin', 'observer']);
      const verification = verifyAuditChain(state.auditLog || []);
      return sendJson(res, 200, verification);
    }

    return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
  }

  const server = http.createServer((req, res) => {
    Promise.resolve(handleRequest(req, res)).catch((err) => {
      if (!res.writableEnded) {
        sendError(res, err);
      }
    });
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => {
      server.close(() => resolve());
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
    });
  }

  return { server, state, store, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3025;
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp({
    dataFile: process.env.TICKETFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'ticketforge-state.json'),
    allowLocalhostWebhooks: process.env.TICKETFORGE_ALLOW_LOCALHOST_WEBHOOKS === '1'
  });
  app.server.listen(port, host, () => {
    console.log(`TicketForge Support Desk running at http://${host}:${port}`);
    console.log(`Demo Admin Key: ${app.state.meta.demoCredentials.adminKey}`);
  });
}

module.exports = { createApp };
