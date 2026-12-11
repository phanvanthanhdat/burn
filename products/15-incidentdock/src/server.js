import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { StateStore } from './store.js';
import { seedDemoState } from './seed.js';
import {
  generateId,
  generateApiToken,
  verifyApiToken,
  hasRole,
  canAccessService,
  assertSafeWebhookUrl,
  createSignedPortalToken,
  verifySignedPortalToken,
  appendAuditEvent,
  verifyAuditChain
} from './security.js';
import {
  resolveScheduleOnCall,
  generateScheduleTimeline,
  exportScheduleIcs,
  validateTimeZone
} from './schedule-engine.js';
import {
  ingestNormalizedEvent,
  normalizeAlertmanagerPayload,
  evaluateRoutingRules,
  normalizeSeverity
} from './dedup-router.js';
import {
  evaluateEscalationTick,
  manuallyEscalateIncident,
  computeSlaAndReliabilityMetrics
} from './escalation-engine.js';
import {
  generatePostmortemFromIncident,
  exportPostmortemMarkdown,
  exportPostmortemHtml
} from './postmortem-engine.js';
import { dispatchWebhooksForEvent } from './webhook-engine.js';
import { SseHub } from './sse-hub.js';
import {
  exportIncidentsCsvBuffer,
  exportSlaReportHtml,
  exportPrometheusMetrics,
  exportForensicBundle
} from './exporters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendError(res, statusCode, code, message, extra = {}) {
  return sendJson(res, statusCode, { error: { code, message, ...extra } });
}

async function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      const err = new Error('Payload too large');
      err.statusCode = 413;
      err.code = 'PAYLOAD_TOO_LARGE';
      throw err;
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    const err = new Error('Invalid JSON request body');
    err.statusCode = 400;
    err.code = 'INVALID_JSON';
    throw err;
  }
}

function extractRawToken(req, urlObj) {
  const authHeader = req.headers.authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  const qp = urlObj.searchParams.get('apiKey') || urlObj.searchParams.get('token');
  if (qp) return qp.trim();
  return null;
}

function sanitizeWebhook(wh) {
  const { secret, previousSecret, ...safe } = wh;
  return {
    ...safe,
    hasSecret: Boolean(secret),
    secretPreview: secret ? `${secret.slice(0, 8)}...` : null,
    hasPreviousSecret: Boolean(previousSecret)
  };
}

function sanitizeToken(tok) {
  const { hash, ...safe } = tok;
  return safe;
}

export function createIncidentDockServer(options = {}) {
  const adminKey = options.adminKey || process.env.INCIDENTDOCK_ADMIN_KEY || 'id_adm_demo_master_key_2026';
  const dataFile = options.dataFile !== undefined ? options.dataFile : (process.env.INCIDENTDOCK_DATA_FILE || null);
  const allowPrivateWebhooks = Boolean(options.allowPrivateWebhooks ?? (process.env.INCIDENTDOCK_ALLOW_PRIVATE_WEBHOOKS === 'true'));
  const seedIfEmpty = options.seedIfEmpty !== false;
  const tickIntervalMs = options.tickIntervalMs !== undefined ? options.tickIntervalMs : 15_000;

  const store = new StateStore(dataFile);
  if (seedIfEmpty && store.isEmpty()) {
    seedDemoState(store.state);
    store.save();
  }

  const sseHub = new SseHub();
  sseHub.startHeartbeat(25_000);

  const respondersMap = () => new Map((store.state.responders || []).map((r) => [r.id, r]));

  const dispatchHooks = () => ({
    emitEvent: (name, data) => sseHub.broadcast(name, data),
    dispatchNotifications: (eventType, incident, meta) => {
      dispatchWebhooksForEvent(store.state, eventType, incident, meta, { allowPrivateWebhooks })
        .then(() => store.save())
        .catch(() => {});
    }
  });

  // Background escalation & snooze evaluator
  let backgroundTimer = null;
  if (tickIntervalMs > 0) {
    backgroundTimer = setInterval(() => {
      const actions = evaluateEscalationTick(store.state, Date.now(), dispatchHooks());
      if (actions.length > 0) {
        store.save();
      }
    }, tickIntervalMs);
    backgroundTimer.unref?.();
  }

  function serveStatic(res, relPath) {
    const safeRel = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
    const fullPath = path.join(PUBLIC_DIR, safeRel);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      return sendError(res, 404, 'NOT_FOUND', 'Static asset not found');
    }
    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache'
    });
    fs.createReadStream(fullPath).pipe(res);
  }

  function authenticate(req, urlObj) {
    const raw = extractRawToken(req, urlObj);
    return verifyApiToken(raw, store.state.apiTokens, adminKey);
  }

  function buildPortalView(incident) {
    const svc = store.state.services.find((s) => s.id === incident.serviceId);
    const rMap = respondersMap();
    return {
      incident: {
        id: incident.id,
        incidentKey: incident.incidentKey,
        title: incident.title,
        description: incident.description,
        serviceId: incident.serviceId,
        serviceName: svc ? svc.name : incident.serviceId,
        runbookUrl: svc ? svc.runbookUrl : null,
        severity: incident.severity,
        status: incident.status,
        alertCount: incident.alertCount,
        triggeredAt: incident.triggeredAt,
        acknowledgedAt: incident.acknowledgedAt,
        resolvedAt: incident.resolvedAt,
        snoozeUntil: incident.snoozeUntil,
        ackSlaDueAt: incident.ackSlaDueAt,
        resolveSlaDueAt: incident.resolveSlaDueAt,
        mttaSeconds: incident.mttaSeconds,
        mttrSeconds: incident.mttrSeconds,
        assignedResponders: (incident.assignedResponderIds || []).map((id) => ({
          id,
          name: rMap.get(id)?.name || id
        })),
        notes: incident.notes || [],
        timeline: incident.timeline || []
      }
    };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Security headers
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
      res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

      // Public Health & Prometheus Metrics
      if (method === 'GET' && pathname === '/health') {
        const metrics = computeSlaAndReliabilityMetrics(store.state);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'IncidentDock',
          version: '1.0.0',
          uptimeSec: Math.round(process.uptime()),
          openIncidents: metrics.openCount,
          triggeredIncidents: metrics.triggeredCount
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const text = exportPrometheusMetrics(store.state);
        res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
        return res.end(text);
      }

      // Static UI & Zero-Leakage Responder Portal
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/styles.css'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      // Public Zero-Leakage Signed Portal API
      if (method === 'GET' && pathname === '/api/portal/view') {
        const ptok = urlObj.searchParams.get('token') || req.headers['x-portal-token'];
        const verified = verifySignedPortalToken(ptok, store.state.portalSigningSecret);
        if (!verified.valid) {
          return sendError(res, 401, verified.reason, 'Invalid or expired responder portal token');
        }
        const inc = store.state.incidents.find((i) => i.id === verified.payload.incidentId);
        if (!inc) {
          return sendError(res, 404, 'INCIDENT_NOT_FOUND', 'Scoped incident does not exist');
        }
        return sendJson(res, 200, {
          ...buildPortalView(inc),
          scope: {
            incidentId: verified.payload.incidentId,
            responderName: verified.payload.responderName || 'On-Call Responder',
            permissions: verified.payload.permissions || ['view', 'acknowledge', 'resolve', 'snooze', 'note'],
            expiresAt: new Date(verified.payload.exp * 1000).toISOString()
          }
        });
      }

      if (method === 'POST' && pathname === '/api/portal/action') {
        const body = await readJsonBody(req);
        const ptok = body.token || urlObj.searchParams.get('token') || req.headers['x-portal-token'];
        const verified = verifySignedPortalToken(ptok, store.state.portalSigningSecret);
        if (!verified.valid) {
          return sendError(res, 401, verified.reason, 'Invalid or expired responder portal token');
        }
        const inc = store.state.incidents.find((i) => i.id === verified.payload.incidentId);
        if (!inc) {
          return sendError(res, 404, 'INCIDENT_NOT_FOUND', 'Scoped incident not found');
        }
        const perms = verified.payload.permissions || ['view', 'acknowledge', 'resolve', 'snooze', 'note'];
        const act = String(body.action || '').toLowerCase();
        if (!perms.includes(act)) {
          return sendError(res, 403, 'PORTAL_PERMISSION_DENIED', `Portal token does not permit action "${act}"`);
        }
        const actorName = verified.payload.responderName || 'portal_responder';
        const nowMs = Date.now();
        const nowIso = new Date(nowMs).toISOString();

        if (act === 'acknowledge') {
          if (inc.status === 'resolved') return sendError(res, 409, 'ALREADY_RESOLVED', 'Incident is already resolved');
          inc.status = 'acknowledged';
          inc.acknowledgedAt = inc.acknowledgedAt || nowIso;
          inc.acknowledgedBy = actorName;
          inc.nextEscalationAt = null;
          inc.mttaSeconds = inc.mttaSeconds ?? Math.max(0, Math.round((nowMs - new Date(inc.triggeredAt).getTime()) / 1000));
          inc.timeline.push({ id: generateId('tl'), timestamp: nowIso, type: 'acknowledged', actor: actorName, message: `Acknowledged via Responder Portal by ${actorName}` });
          appendAuditEvent(store.state, { action: 'incident.portal_acknowledged', actor: actorName, resourceType: 'incident', resourceId: inc.id, details: { jti: verified.payload.jti }, timestamp: nowIso });
          sseHub.broadcast('incident.acknowledged', { incident: inc });
        } else if (act === 'resolve') {
          inc.status = 'resolved';
          inc.resolvedAt = nowIso;
          inc.resolvedBy = actorName;
          inc.nextEscalationAt = null;
          inc.snoozeUntil = null;
          inc.mttrSeconds = Math.max(0, Math.round((nowMs - new Date(inc.triggeredAt).getTime()) / 1000));
          inc.timeline.push({ id: generateId('tl'), timestamp: nowIso, type: 'resolved', actor: actorName, message: `Resolved via Responder Portal by ${actorName}${body.note ? `: ${body.note}` : ''}` });
          appendAuditEvent(store.state, { action: 'incident.portal_resolved', actor: actorName, resourceType: 'incident', resourceId: inc.id, details: { mttrSeconds: inc.mttrSeconds }, timestamp: nowIso });
          sseHub.broadcast('incident.resolved', { incident: inc });
        } else if (act === 'snooze') {
          if (inc.status === 'resolved') return sendError(res, 409, 'ALREADY_RESOLVED', 'Cannot snooze a resolved incident');
          const mins = Math.max(5, Math.min(1440, Number(body.minutes) || 60));
          inc.status = 'acknowledged';
          inc.acknowledgedAt = inc.acknowledgedAt || nowIso;
          inc.acknowledgedBy = inc.acknowledgedBy || actorName;
          inc.snoozeUntil = new Date(nowMs + mins * 60_000).toISOString();
          inc.nextEscalationAt = null;
          inc.timeline.push({ id: generateId('tl'), timestamp: nowIso, type: 'snoozed', actor: actorName, message: `Snoozed for ${mins}m via Responder Portal by ${actorName}` });
          appendAuditEvent(store.state, { action: 'incident.portal_snoozed', actor: actorName, resourceType: 'incident', resourceId: inc.id, details: { minutes: mins }, timestamp: nowIso });
        } else if (act === 'note') {
          const text = String(body.text || '').trim();
          if (!text) return sendError(res, 400, 'EMPTY_NOTE', 'Note text is required');
          const note = { id: generateId('note'), timestamp: nowIso, author: actorName, text };
          inc.notes.push(note);
          inc.timeline.push({ id: generateId('tl'), timestamp: nowIso, type: 'note', actor: actorName, message: `Note added: ${text}` });
        } else {
          return sendError(res, 400, 'UNSUPPORTED_ACTION', 'Supported actions: acknowledge, resolve, snooze, note');
        }
        store.save();
        return sendJson(res, 200, buildPortalView(inc));
      }

      // All /api/* routes below require API token authentication
      if (!pathname.startsWith('/api/')) {
        return sendError(res, 404, 'NOT_FOUND', `Route not found: ${method} ${pathname}`);
      }

      const auth = authenticate(req, urlObj);
      if (!auth) {
        return sendError(res, 401, 'UNAUTHORIZED', 'Missing or invalid IncidentDock API key');
      }

      const actorLabel = auth.name || auth.id;

      // SSE Real-Time Stream
      if (method === 'GET' && pathname === '/api/stream') {
        const serviceId = urlObj.searchParams.get('serviceId') || null;
        return sseHub.addClient(res, { serviceId });
      }

      // Bootstrap & Analytics
      if (method === 'GET' && pathname === '/api/bootstrap') {
        if (!hasRole(auth, ['admin', 'responder', 'readonly'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Ingest-only tokens cannot read studio bootstrap');
        }
        const nowMs = Date.now();
        const rMap = respondersMap();
        const onCallNow = store.state.schedules.map((sch) =>
          resolveScheduleOnCall(sch, store.state.overrides, nowMs, rMap)
        );
        const visibleIncidents = store.state.incidents.filter((i) => canAccessService(auth, i.serviceId));
        return sendJson(res, 200, {
          auth: { role: auth.role, name: auth.name },
          analytics: computeSlaAndReliabilityMetrics(store.state, nowMs),
          auditIntegrity: verifyAuditChain(store.state.auditLog),
          onCallNow,
          slaTargets: store.state.slaTargets,
          teams: store.state.teams,
          responders: store.state.responders,
          services: store.state.services.filter((s) => canAccessService(auth, s.id)),
          schedules: store.state.schedules,
          overrides: store.state.overrides.filter((o) => !o.cancelled),
          escalationPolicies: store.state.escalationPolicies,
          routingRules: store.state.routingRules,
          maintenanceWindows: store.state.maintenanceWindows.filter((m) => !m.cancelled),
          incidents: visibleIncidents.slice().reverse(),
          postmortems: store.state.postmortems.slice().reverse(),
          webhooks: auth.role === 'admin' ? store.state.webhooks.map(sanitizeWebhook) : [],
          webhookDeliveries: auth.role === 'admin' ? store.state.webhookDeliveries.slice(-50).reverse() : [],
          apiTokens: auth.role === 'admin' ? store.state.apiTokens.map(sanitizeToken) : []
        });
      }

      if (method === 'GET' && pathname === '/api/analytics') {
        if (!hasRole(auth, ['admin', 'responder', 'readonly'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        }
        return sendJson(res, 200, computeSlaAndReliabilityMetrics(store.state));
      }

      // Alert Ingest Endpoints
      if (method === 'POST' && pathname === '/api/ingest/events') {
        if (!hasRole(auth, ['admin', 'ingest', 'responder'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Role not permitted to ingest alerts');
        }
        const body = await readJsonBody(req);
        if (body.serviceId && !canAccessService(auth, body.serviceId)) {
          return sendError(res, 403, 'SERVICE_SCOPE_DENIED', `Token cannot ingest for service "${body.serviceId}"`);
        }
        const nowMs = Number.isFinite(body.nowMs) && auth.role === 'admin' ? body.nowMs : Date.now();
        const result = ingestNormalizedEvent(store.state, body, {
          nowMs,
          actor: actorLabel,
          ...dispatchHooks()
        });
        store.save();
        return sendJson(res, result.outcome === 'created' ? 201 : 200, result);
      }

      if (method === 'POST' && pathname === '/api/ingest/alertmanager') {
        if (!hasRole(auth, ['admin', 'ingest', 'responder'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Role not permitted to ingest Alertmanager webhooks');
        }
        const body = await readJsonBody(req);
        const fallbackService = urlObj.searchParams.get('serviceId') || null;
        const events = normalizeAlertmanagerPayload(body, fallbackService);
        if (!events.length) {
          return sendError(res, 400, 'NO_ALERTS', 'Alertmanager payload contained no alerts');
        }
        const nowMs = Number.isFinite(body.nowMs) && auth.role === 'admin' ? body.nowMs : Date.now();
        const results = [];
        for (const ev of events) {
          if (ev.serviceId && !canAccessService(auth, ev.serviceId)) {
            return sendError(res, 403, 'SERVICE_SCOPE_DENIED', `Token cannot ingest for service "${ev.serviceId}"`);
          }
          results.push(ingestNormalizedEvent(store.state, ev, {
            nowMs,
            actor: 'alertmanager',
            ...dispatchHooks()
          }));
        }
        store.save();
        return sendJson(res, 200, {
          processed: results.length,
          created: results.filter((r) => r.outcome === 'created').length,
          deduplicated: results.filter((r) => r.outcome === 'deduplicated').length,
          resolved: results.filter((r) => r.outcome === 'resolved').length,
          suppressed: results.filter((r) => r.outcome.startsWith('suppressed')).length,
          results
        });
      }

      // Deterministic Escalation & Snooze Tick Endpoint
      if (method === 'POST' && pathname === '/api/engine/tick') {
        if (!hasRole(auth, ['admin', 'responder'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        }
        const body = await readJsonBody(req);
        const nowMs = Number.isFinite(body.nowMs) ? body.nowMs : Date.now();
        const actions = evaluateEscalationTick(store.state, nowMs, dispatchHooks());
        store.save();
        return sendJson(res, 200, { evaluatedAt: new Date(nowMs).toISOString(), actions });
      }

      // Incidents CRUD & Lifecycle
      if (method === 'GET' && pathname === '/api/incidents') {
        if (!hasRole(auth, ['admin', 'responder', 'readonly'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        }
        const status = urlObj.searchParams.get('status');
        const severity = urlObj.searchParams.get('severity');
        const serviceId = urlObj.searchParams.get('serviceId');
        const q = (urlObj.searchParams.get('q') || '').trim().toLowerCase();

        let list = store.state.incidents.filter((i) => canAccessService(auth, i.serviceId));
        if (status && status !== 'all') list = list.filter((i) => i.status === status);
        if (severity && severity !== 'all') list = list.filter((i) => i.severity === severity.toUpperCase());
        if (serviceId && serviceId !== 'all') list = list.filter((i) => i.serviceId === serviceId);
        if (q) {
          list = list.filter(
            (i) =>
              i.title.toLowerCase().includes(q) ||
              i.incidentKey.toLowerCase().includes(q) ||
              i.dedupKey.toLowerCase().includes(q)
          );
        }
        return sendJson(res, 200, { incidents: list.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        if (!hasRole(auth, ['admin', 'ingest', 'responder'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        }
        const body = await readJsonBody(req);
        if (!body.title) return sendError(res, 400, 'MISSING_TITLE', 'Incident title is required');
        if (body.serviceId && !canAccessService(auth, body.serviceId)) {
          return sendError(res, 403, 'SERVICE_SCOPE_DENIED', 'Token cannot trigger for this service');
        }
        const result = ingestNormalizedEvent(store.state, { ...body, action: 'trigger', source: body.source || 'manual' }, {
          nowMs: Number.isFinite(body.nowMs) && auth.role === 'admin' ? body.nowMs : Date.now(),
          actor: actorLabel,
          ...dispatchHooks()
        });
        store.save();
        return sendJson(res, result.outcome === 'created' ? 201 : 200, result);
      }

      const incMatch = pathname.match(/^\/api\/incidents\/([^/]+)(?:\/([^/]+))?$/);
      if (incMatch) {
        const incId = decodeURIComponent(incMatch[1]);
        const subAction = incMatch[2] || null;
        const inc = store.state.incidents.find((i) => i.id === incId || i.incidentKey === incId);
        if (!inc) return sendError(res, 404, 'INCIDENT_NOT_FOUND', `Incident "${incId}" not found`);
        if (!canAccessService(auth, inc.serviceId)) {
          return sendError(res, 403, 'SERVICE_SCOPE_DENIED', 'Token cannot access this service incident');
        }

        if (method === 'GET' && !subAction) {
          if (!hasRole(auth, ['admin', 'responder', 'readonly'])) {
            return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
          }
          return sendJson(res, 200, { incident: inc });
        }

        if (!hasRole(auth, ['admin', 'responder'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Responder or Admin role required for incident actions');
        }

        const body = await readJsonBody(req);
        const nowMs = Number.isFinite(body.nowMs) && auth.role === 'admin' ? body.nowMs : Date.now();
        const nowIso = new Date(nowMs).toISOString();
        const actActor = body.actor || actorLabel;

        if (method === 'POST' && subAction === 'acknowledge') {
          if (inc.status === 'resolved') return sendError(res, 409, 'ALREADY_RESOLVED', 'Cannot acknowledge resolved incident');
          inc.status = 'acknowledged';
          inc.acknowledgedAt = inc.acknowledgedAt || nowIso;
          inc.acknowledgedBy = actActor;
          inc.nextEscalationAt = null;
          inc.snoozeUntil = null;
          inc.mttaSeconds = inc.mttaSeconds ?? Math.max(0, Math.round((nowMs - new Date(inc.triggeredAt).getTime()) / 1000));
          inc.timeline.push({ id: generateId('tl'), timestamp: nowIso, type: 'acknowledged', actor: actActor, message: `Acknowledged by ${actActor} (MTTA ${inc.mttaSeconds}s)` });
          appendAuditEvent(store.state, { action: 'incident.acknowledged', actor: actActor, resourceType: 'incident', resourceId: inc.id, details: { mttaSeconds: inc.mttaSeconds }, timestamp: nowIso });
          sseHub.broadcast('incident.acknowledged', { incident: inc });
          dispatchWebhooksForEvent(store.state, 'incident.acknowledged', inc, { actor: actActor }, { allowPrivateWebhooks }).catch(() => {});
          store.save();
          return sendJson(res, 200, { incident: inc });
        }

        if (method === 'POST' && subAction === 'resolve') {
          inc.status = 'resolved';
          inc.resolvedAt = nowIso;
          inc.resolvedBy = actActor;
          inc.nextEscalationAt = null;
          inc.snoozeUntil = null;
          inc.resolutionNote = body.note || '';
          inc.mttrSeconds = Math.max(0, Math.round((nowMs - new Date(inc.triggeredAt).getTime()) / 1000));
          inc.timeline.push({ id: generateId('tl'), timestamp: nowIso, type: 'resolved', actor: actActor, message: `Resolved by ${actActor} (MTTR ${inc.mttrSeconds}s)${body.note ? ` — ${body.note}` : ''}` });
          appendAuditEvent(store.state, { action: 'incident.resolved', actor: actActor, resourceType: 'incident', resourceId: inc.id, details: { mttrSeconds: inc.mttrSeconds }, timestamp: nowIso });
          sseHub.broadcast('incident.resolved', { incident: inc });
          dispatchWebhooksForEvent(store.state, 'incident.resolved', inc, { actor: actActor }, { allowPrivateWebhooks }).catch(() => {});
          store.save();
          return sendJson(res, 200, { incident: inc });
        }

        if (method === 'POST' && subAction === 'escalate') {
          const outcome = manuallyEscalateIncident(store.state, inc, actActor, nowMs, dispatchHooks());
          if (!outcome.escalated) {
            return sendError(res, 400, outcome.reason, 'Unable to escalate incident');
          }
          store.save();
          return sendJson(res, 200, { incident: inc, escalation: outcome });
        }

        if (method === 'POST' && subAction === 'snooze') {
          if (inc.status === 'resolved') return sendError(res, 409, 'ALREADY_RESOLVED', 'Cannot snooze resolved incident');
          const minutes = Math.max(1, Math.min(1440, Number(body.minutes) || 60));
          inc.status = 'acknowledged';
          inc.acknowledgedAt = inc.acknowledgedAt || nowIso;
          inc.acknowledgedBy = inc.acknowledgedBy || actActor;
          inc.mttaSeconds = inc.mttaSeconds ?? Math.max(0, Math.round((nowMs - new Date(inc.triggeredAt).getTime()) / 1000));
          inc.snoozeUntil = new Date(nowMs + minutes * 60_000).toISOString();
          inc.nextEscalationAt = null;
          inc.timeline.push({ id: generateId('tl'), timestamp: nowIso, type: 'snoozed', actor: actActor, message: `Snoozed for ${minutes} minutes until ${inc.snoozeUntil}` });
          appendAuditEvent(store.state, { action: 'incident.snoozed', actor: actActor, resourceType: 'incident', resourceId: inc.id, details: { minutes, snoozeUntil: inc.snoozeUntil }, timestamp: nowIso });
          store.save();
          return sendJson(res, 200, { incident: inc });
        }

        if (method === 'POST' && subAction === 'notes') {
          const text = String(body.text || '').trim();
          if (!text) return sendError(res, 400, 'EMPTY_NOTE', 'Note text is required');
          const note = { id: generateId('note'), timestamp: nowIso, author: actActor, text };
          inc.notes.push(note);
          inc.timeline.push({ id: generateId('tl'), timestamp: nowIso, type: 'note', actor: actActor, message: `Note: ${text}` });
          store.save();
          return sendJson(res, 201, { note, incident: inc });
        }

        if (method === 'POST' && subAction === 'portal-link') {
          const ttlSeconds = Math.max(300, Math.min(7 * 86400, Number(body.ttlSeconds) || 86400));
          const responderName = body.responderName || actActor;
          const permissions = Array.isArray(body.permissions)
            ? body.permissions
            : ['view', 'acknowledge', 'resolve', 'snooze', 'note'];
          const token = createSignedPortalToken(
            { incidentId: inc.id, responderName, permissions },
            store.state.portalSigningSecret,
            ttlSeconds
          );
          appendAuditEvent(store.state, { action: 'portal.link_created', actor: actActor, resourceType: 'incident', resourceId: inc.id, details: { responderName, permissions, ttlSeconds }, timestamp: nowIso });
          store.save();
          return sendJson(res, 201, {
            token,
            portalPath: `/portal?token=${encodeURIComponent(token)}`,
            expiresAt: new Date(nowMs + ttlSeconds * 1000).toISOString()
          });
        }

        if (method === 'POST' && subAction === 'postmortem') {
          const pm = generatePostmortemFromIncident(store.state, inc, actActor, body);
          store.save();
          sseHub.broadcast('postmortem.updated', { postmortem: pm });
          return sendJson(res, 201, { postmortem: pm });
        }
      }

      // Teams, Responders & Services
      if (method === 'GET' && pathname === '/api/teams') {
        return sendJson(res, 200, { teams: store.state.teams });
      }
      if (method === 'POST' && pathname === '/api/teams') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const body = await readJsonBody(req);
        if (!body.name) return sendError(res, 400, 'MISSING_NAME', 'Team name is required');
        const team = {
          id: body.id || generateId('team'),
          name: String(body.name).trim(),
          slug: body.slug || String(body.name).toLowerCase().replace(/[^a-z0-9]+/g, '-'),
          description: body.description || ''
        };
        store.state.teams.push(team);
        appendAuditEvent(store.state, { action: 'team.created', actor: actorLabel, resourceType: 'team', resourceId: team.id, details: { name: team.name } });
        store.save();
        return sendJson(res, 201, { team });
      }

      if (method === 'GET' && pathname === '/api/responders') {
        return sendJson(res, 200, { responders: store.state.responders });
      }
      if (method === 'POST' && pathname === '/api/responders') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const body = await readJsonBody(req);
        if (!body.name || !body.email) return sendError(res, 400, 'MISSING_FIELDS', 'name and email are required');
        const responder = {
          id: body.id || generateId('rsp'),
          name: String(body.name).trim(),
          email: String(body.email).trim(),
          role: body.role || 'Engineer',
          teamId: body.teamId || store.state.teams[0]?.id || null,
          timeZone: validateTimeZone(body.timeZone || 'UTC'),
          channels: Array.isArray(body.channels) && body.channels.length ? body.channels : ['slack', 'email']
        };
        store.state.responders.push(responder);
        appendAuditEvent(store.state, { action: 'responder.created', actor: actorLabel, resourceType: 'responder', resourceId: responder.id, details: { name: responder.name } });
        store.save();
        return sendJson(res, 201, { responder });
      }

      if (method === 'GET' && pathname === '/api/services') {
        return sendJson(res, 200, { services: store.state.services.filter((s) => canAccessService(auth, s.id)) });
      }
      if (method === 'POST' && pathname === '/api/services') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const body = await readJsonBody(req);
        if (!body.name) return sendError(res, 400, 'MISSING_NAME', 'Service name is required');
        const service = {
          id: body.id || generateId('svc'),
          name: String(body.name).trim(),
          slug: body.slug || String(body.name).toLowerCase().replace(/[^a-z0-9]+/g, '-'),
          teamId: body.teamId || store.state.teams[0]?.id || null,
          escalationPolicyId: body.escalationPolicyId || store.state.escalationPolicies[0]?.id || null,
          tier: body.tier || 'standard',
          runbookUrl: body.runbookUrl || ''
        };
        store.state.services.push(service);
        appendAuditEvent(store.state, { action: 'service.created', actor: actorLabel, resourceType: 'service', resourceId: service.id, details: { name: service.name } });
        store.save();
        return sendJson(res, 201, { service });
      }

      // Schedules, On-Call Resolution, Timeline & ICS Export
      if (method === 'GET' && pathname === '/api/oncall/now') {
        const atParam = urlObj.searchParams.get('at');
        const atMs = atParam ? new Date(atParam).getTime() : Date.now();
        const rMap = respondersMap();
        const entries = store.state.schedules.map((sch) =>
          resolveScheduleOnCall(sch, store.state.overrides, Number.isFinite(atMs) ? atMs : Date.now(), rMap)
        );
        return sendJson(res, 200, { at: new Date(Number.isFinite(atMs) ? atMs : Date.now()).toISOString(), onCall: entries });
      }

      if (method === 'GET' && pathname === '/api/schedules') {
        return sendJson(res, 200, { schedules: store.state.schedules });
      }

      if (method === 'POST' && pathname === '/api/schedules') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const body = await readJsonBody(req);
        if (!body.name) return sendError(res, 400, 'MISSING_NAME', 'Schedule name is required');
        const layers = Array.isArray(body.layers) && body.layers.length > 0
          ? body.layers.map((l, idx) => ({
              id: l.id || generateId('lyr'),
              name: l.name || `Layer ${idx + 1}`,
              rotationType: ['daily', 'weekly', 'custom_hours'].includes(l.rotationType) ? l.rotationType : 'weekly',
              rotationHours: l.rotationHours ? Number(l.rotationHours) : undefined,
              startTime: l.startTime || new Date().toISOString(),
              endTime: l.endTime || null,
              responderIds: Array.isArray(l.responderIds) ? l.responderIds : [],
              restrictions: Array.isArray(l.restrictions) ? l.restrictions : []
            }))
          : [
              {
                id: generateId('lyr'),
                name: 'Primary Rotation',
                rotationType: body.rotationType || 'weekly',
                rotationHours: body.rotationHours ? Number(body.rotationHours) : undefined,
                startTime: body.startTime || new Date().toISOString(),
                responderIds: Array.isArray(body.responderIds) ? body.responderIds : [],
                restrictions: []
              }
            ];
        const schedule = {
          id: body.id || generateId('sch'),
          name: String(body.name).trim(),
          teamId: body.teamId || store.state.teams[0]?.id || null,
          timeZone: validateTimeZone(body.timeZone || 'UTC'),
          description: body.description || '',
          layers
        };
        store.state.schedules.push(schedule);
        appendAuditEvent(store.state, { action: 'schedule.created', actor: actorLabel, resourceType: 'schedule', resourceId: schedule.id, details: { name: schedule.name, timeZone: schedule.timeZone } });
        sseHub.broadcast('schedule.updated', { schedule });
        store.save();
        return sendJson(res, 201, { schedule });
      }

      const schMatch = pathname.match(/^\/api\/schedules\/([^/]+)\/(oncall|timeline|calendar\.ics)$/);
      if (method === 'GET' && schMatch) {
        const schId = decodeURIComponent(schMatch[1]);
        const op = schMatch[2];
        const sch = store.state.schedules.find((s) => s.id === schId);
        if (!sch) return sendError(res, 404, 'SCHEDULE_NOT_FOUND', `Schedule "${schId}" not found`);
        const rMap = respondersMap();

        if (op === 'oncall') {
          const atParam = urlObj.searchParams.get('at');
          const atMs = atParam ? new Date(atParam).getTime() : Date.now();
          const current = resolveScheduleOnCall(sch, store.state.overrides, Number.isFinite(atMs) ? atMs : Date.now(), rMap);
          return sendJson(res, 200, { onCall: current });
        }
        if (op === 'timeline') {
          const fromParam = urlObj.searchParams.get('from');
          const days = Math.max(1, Math.min(31, Number(urlObj.searchParams.get('days')) || 7));
          const fromMs = fromParam && Number.isFinite(new Date(fromParam).getTime()) ? new Date(fromParam).getTime() : Date.now();
          const toParam = urlObj.searchParams.get('to');
          const toMs = toParam && Number.isFinite(new Date(toParam).getTime()) ? new Date(toParam).getTime() : fromMs + days * 86400_000;
          const segments = generateScheduleTimeline(sch, store.state.overrides, fromMs, toMs, rMap, 60);
          return sendJson(res, 200, { scheduleId: sch.id, from: new Date(fromMs).toISOString(), to: new Date(toMs).toISOString(), segments });
        }
        if (op === 'calendar.ics') {
          const days = Number(urlObj.searchParams.get('days')) || 14;
          const ics = exportScheduleIcs(sch, store.state.overrides, rMap, Date.now(), days);
          res.writeHead(200, {
            'Content-Type': 'text/calendar; charset=utf-8',
            'Content-Disposition': `attachment; filename="${sch.id}-oncall.ics"`
          });
          return res.end(ics);
        }
      }

      // Overrides
      if (method === 'GET' && pathname === '/api/overrides') {
        return sendJson(res, 200, { overrides: store.state.overrides.filter((o) => !o.cancelled) });
      }
      if (method === 'POST' && pathname === '/api/overrides') {
        if (!hasRole(auth, ['admin', 'responder'])) return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        const body = await readJsonBody(req);
        if (!body.scheduleId || !body.responderId || !body.startAt || !body.endAt) {
          return sendError(res, 400, 'MISSING_FIELDS', 'scheduleId, responderId, startAt, and endAt are required');
        }
        const sMs = new Date(body.startAt).getTime();
        const eMs = new Date(body.endAt).getTime();
        if (!Number.isFinite(sMs) || !Number.isFinite(eMs) || eMs <= sMs) {
          return sendError(res, 400, 'INVALID_WINDOW', 'endAt must be after startAt');
        }
        const override = {
          id: generateId('ovr'),
          scheduleId: body.scheduleId,
          responderId: body.responderId,
          startAt: new Date(sMs).toISOString(),
          endAt: new Date(eMs).toISOString(),
          reason: body.reason || 'Manual shift override',
          createdBy: actorLabel,
          createdAt: new Date().toISOString(),
          cancelled: false
        };
        store.state.overrides.push(override);
        appendAuditEvent(store.state, { action: 'override.created', actor: actorLabel, resourceType: 'override', resourceId: override.id, details: { scheduleId: override.scheduleId, responderId: override.responderId } });
        sseHub.broadcast('schedule.updated', { scheduleId: override.scheduleId, override });
        store.save();
        return sendJson(res, 201, { override });
      }
      const ovDel = pathname.match(/^\/api\/overrides\/([^/]+)$/);
      if (method === 'DELETE' && ovDel) {
        if (!hasRole(auth, ['admin', 'responder'])) return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        const ov = store.state.overrides.find((o) => o.id === decodeURIComponent(ovDel[1]));
        if (!ov) return sendError(res, 404, 'NOT_FOUND', 'Override not found');
        ov.cancelled = true;
        appendAuditEvent(store.state, { action: 'override.cancelled', actor: actorLabel, resourceType: 'override', resourceId: ov.id, details: {} });
        store.save();
        return sendJson(res, 200, { cancelled: true, id: ov.id });
      }

      // Escalation Policies
      if (method === 'GET' && pathname === '/api/escalation-policies') {
        return sendJson(res, 200, { escalationPolicies: store.state.escalationPolicies });
      }
      if (method === 'POST' && pathname === '/api/escalation-policies') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const body = await readJsonBody(req);
        if (!body.name || !Array.isArray(body.steps) || body.steps.length === 0) {
          return sendError(res, 400, 'INVALID_POLICY', 'name and at least one escalation step are required');
        }
        const policy = {
          id: body.id || generateId('pol'),
          name: String(body.name).trim(),
          teamId: body.teamId || store.state.teams[0]?.id || null,
          repeatCount: Math.max(0, Math.min(10, Number(body.repeatCount) || 0)),
          steps: body.steps.map((st) => ({
            delayMinutes: Math.max(1, Number(st.delayMinutes) || 10),
            targets: Array.isArray(st.targets) ? st.targets : []
          }))
        };
        store.state.escalationPolicies.push(policy);
        appendAuditEvent(store.state, { action: 'policy.created', actor: actorLabel, resourceType: 'escalation_policy', resourceId: policy.id, details: { name: policy.name, steps: policy.steps.length } });
        store.save();
        return sendJson(res, 201, { escalationPolicy: policy });
      }

      // Routing Rules
      if (method === 'GET' && pathname === '/api/routing-rules') {
        return sendJson(res, 200, { routingRules: store.state.routingRules });
      }
      if (method === 'POST' && pathname === '/api/routing-rules') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const body = await readJsonBody(req);
        if (!body.name) return sendError(res, 400, 'MISSING_NAME', 'Rule name is required');
        const rule = {
          id: body.id || generateId('rul'),
          name: String(body.name).trim(),
          priority: Number(body.priority) || 50,
          enabled: body.enabled !== false,
          matchMode: body.matchMode === 'any' ? 'any' : 'all',
          stopOnMatch: body.stopOnMatch !== false,
          conditions: Array.isArray(body.conditions) ? body.conditions : [],
          actions: body.actions && typeof body.actions === 'object' ? body.actions : {}
        };
        store.state.routingRules.push(rule);
        appendAuditEvent(store.state, { action: 'routing_rule.created', actor: actorLabel, resourceType: 'routing_rule', resourceId: rule.id, details: { name: rule.name } });
        store.save();
        return sendJson(res, 201, { routingRule: rule });
      }
      if (method === 'POST' && pathname === '/api/routing-rules/test') {
        const body = await readJsonBody(req);
        const simEvent = {
          serviceId: body.serviceId || store.state.services[0]?.id || 'svc_default',
          severity: normalizeSeverity(body.severity || 'P2'),
          source: body.source || 'api',
          title: body.title || 'Test Alert',
          labels: body.labels || {},
          tags: body.tags || []
        };
        const evaluation = evaluateRoutingRules(store.state, simEvent);
        return sendJson(res, 200, { input: simEvent, evaluation });
      }
      const ruleDel = pathname.match(/^\/api\/routing-rules\/([^/]+)$/);
      if (method === 'DELETE' && ruleDel) {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const idx = store.state.routingRules.findIndex((r) => r.id === decodeURIComponent(ruleDel[1]));
        if (idx === -1) return sendError(res, 404, 'NOT_FOUND', 'Routing rule not found');
        const [removed] = store.state.routingRules.splice(idx, 1);
        appendAuditEvent(store.state, { action: 'routing_rule.deleted', actor: actorLabel, resourceType: 'routing_rule', resourceId: removed.id, details: { name: removed.name } });
        store.save();
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      // Maintenance Windows
      if (method === 'GET' && pathname === '/api/maintenance-windows') {
        return sendJson(res, 200, { maintenanceWindows: store.state.maintenanceWindows.filter((m) => !m.cancelled) });
      }
      if (method === 'POST' && pathname === '/api/maintenance-windows') {
        if (!hasRole(auth, ['admin', 'responder'])) return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        const body = await readJsonBody(req);
        if (!body.title || !body.startAt || !body.endAt) {
          return sendError(res, 400, 'MISSING_FIELDS', 'title, startAt, and endAt are required');
        }
        const sMs = new Date(body.startAt).getTime();
        const eMs = new Date(body.endAt).getTime();
        if (!Number.isFinite(sMs) || !Number.isFinite(eMs) || eMs <= sMs) {
          return sendError(res, 400, 'INVALID_WINDOW', 'endAt must be after startAt');
        }
        const mw = {
          id: generateId('mw'),
          title: String(body.title).trim(),
          serviceIds: Array.isArray(body.serviceIds) && body.serviceIds.length ? body.serviceIds : ['*'],
          startAt: new Date(sMs).toISOString(),
          endAt: new Date(eMs).toISOString(),
          createdBy: actorLabel,
          cancelled: false
        };
        store.state.maintenanceWindows.push(mw);
        appendAuditEvent(store.state, { action: 'maintenance.created', actor: actorLabel, resourceType: 'maintenance_window', resourceId: mw.id, details: { title: mw.title, serviceIds: mw.serviceIds } });
        store.save();
        return sendJson(res, 201, { maintenanceWindow: mw });
      }
      const mwDel = pathname.match(/^\/api\/maintenance-windows\/([^/]+)$/);
      if (method === 'DELETE' && mwDel) {
        if (!hasRole(auth, ['admin', 'responder'])) return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        const mw = store.state.maintenanceWindows.find((m) => m.id === decodeURIComponent(mwDel[1]));
        if (!mw) return sendError(res, 404, 'NOT_FOUND', 'Maintenance window not found');
        mw.cancelled = true;
        store.save();
        return sendJson(res, 200, { cancelled: true, id: mw.id });
      }

      // Postmortems
      if (method === 'GET' && pathname === '/api/postmortems') {
        return sendJson(res, 200, { postmortems: store.state.postmortems.slice().reverse() });
      }
      const pmMatch = pathname.match(/^\/api\/postmortems\/([^/]+)(?:\/([^/]+)(?:\/([^/]+))?)?$/);
      if (pmMatch) {
        const pmId = decodeURIComponent(pmMatch[1]);
        const sub = pmMatch[2] || null;
        const itemId = pmMatch[3] ? decodeURIComponent(pmMatch[3]) : null;
        const pm = store.state.postmortems.find((p) => p.id === pmId);
        if (!pm) return sendError(res, 404, 'POSTMORTEM_NOT_FOUND', `Postmortem "${pmId}" not found`);

        if (method === 'GET' && !sub) {
          return sendJson(res, 200, { postmortem: pm });
        }
        if (method === 'GET' && sub === 'export.md') {
          const md = exportPostmortemMarkdown(pm, respondersMap());
          res.writeHead(200, {
            'Content-Type': 'text/markdown; charset=utf-8',
            'Content-Disposition': `attachment; filename="${pm.incidentKey}-postmortem.md"`
          });
          return res.end(md);
        }
        if (method === 'GET' && sub === 'export.html') {
          const html = exportPostmortemHtml(pm, respondersMap());
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          return res.end(html);
        }
        if (!hasRole(auth, ['admin', 'responder'])) {
          return sendError(res, 403, 'FORBIDDEN', 'Responder or Admin role required');
        }
        const body = await readJsonBody(req);
        if (method === 'PATCH' && !sub) {
          for (const field of ['title', 'summary', 'impact', 'rootCause', 'contributingFactors', 'whatWentWell', 'whatWentWrong', 'lessonsLearned']) {
            if (body[field] !== undefined) pm[field] = body[field];
          }
          pm.updatedAt = new Date().toISOString();
          appendAuditEvent(store.state, { action: 'postmortem.updated', actor: actorLabel, resourceType: 'postmortem', resourceId: pm.id, details: {} });
          store.save();
          return sendJson(res, 200, { postmortem: pm });
        }
        if (method === 'POST' && sub === 'publish') {
          pm.status = 'published';
          pm.publishedAt = new Date().toISOString();
          pm.updatedAt = pm.publishedAt;
          appendAuditEvent(store.state, { action: 'postmortem.published', actor: actorLabel, resourceType: 'postmortem', resourceId: pm.id, details: { incidentKey: pm.incidentKey } });
          sseHub.broadcast('postmortem.updated', { postmortem: pm });
          store.save();
          return sendJson(res, 200, { postmortem: pm });
        }
        if (method === 'POST' && sub === 'action-items' && !itemId) {
          if (!body.title) return sendError(res, 400, 'MISSING_TITLE', 'Action item title is required');
          const item = {
            id: generateId('act'),
            title: String(body.title).trim(),
            ownerId: body.ownerId || null,
            priority: body.priority || 'P2',
            dueDate: body.dueDate || new Date(Date.now() + 7 * 86400_000).toISOString().slice(0, 10),
            status: 'open'
          };
          pm.actionItems.push(item);
          pm.updatedAt = new Date().toISOString();
          store.save();
          return sendJson(res, 201, { actionItem: item, postmortem: pm });
        }
        if (method === 'PATCH' && sub === 'action-items' && itemId) {
          const item = (pm.actionItems || []).find((a) => a.id === itemId);
          if (!item) return sendError(res, 404, 'ACTION_ITEM_NOT_FOUND', 'Action item not found');
          if (body.status && ['open', 'in_progress', 'done'].includes(body.status)) item.status = body.status;
          if (body.title) item.title = String(body.title).trim();
          if (body.ownerId !== undefined) item.ownerId = body.ownerId;
          if (body.priority) item.priority = body.priority;
          if (body.dueDate) item.dueDate = body.dueDate;
          pm.updatedAt = new Date().toISOString();
          store.save();
          return sendJson(res, 200, { actionItem: item, postmortem: pm });
        }
      }

      // Outbound Webhooks & Dual-Secret Rotation
      if (method === 'GET' && pathname === '/api/webhooks') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        return sendJson(res, 200, { webhooks: store.state.webhooks.map(sanitizeWebhook) });
      }
      if (method === 'GET' && pathname === '/api/webhook-deliveries') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        return sendJson(res, 200, { deliveries: store.state.webhookDeliveries.slice().reverse() });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const body = await readJsonBody(req);
        if (!body.name || !body.url) return sendError(res, 400, 'MISSING_FIELDS', 'name and url are required');
        const safeUrl = assertSafeWebhookUrl(body.url, { allowPrivate: allowPrivateWebhooks });
        const secret = body.secret || `whsec_${crypto.randomBytes(24).toString('hex')}`;
        const wh = {
          id: generateId('wh'),
          name: String(body.name).trim(),
          url: safeUrl,
          format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
          events: Array.isArray(body.events) && body.events.length ? body.events : ['*'],
          serviceIds: Array.isArray(body.serviceIds) && body.serviceIds.length ? body.serviceIds : ['*'],
          enabled: body.enabled !== false,
          secret,
          previousSecret: null,
          createdAt: new Date().toISOString()
        };
        store.state.webhooks.push(wh);
        appendAuditEvent(store.state, { action: 'webhook.created', actor: actorLabel, resourceType: 'webhook', resourceId: wh.id, details: { name: wh.name, format: wh.format } });
        store.save();
        return sendJson(res, 201, { webhook: sanitizeWebhook(wh), signingSecret: secret });
      }

      const whMatch = pathname.match(/^\/api\/webhooks\/([^/]+)(?:\/(rotate-secret|test))?$/);
      if (whMatch) {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const whId = decodeURIComponent(whMatch[1]);
        const op = whMatch[2] || null;
        const idx = store.state.webhooks.findIndex((w) => w.id === whId);
        if (idx === -1) return sendError(res, 404, 'WEBHOOK_NOT_FOUND', 'Webhook not found');
        const wh = store.state.webhooks[idx];

        if (method === 'DELETE' && !op) {
          store.state.webhooks.splice(idx, 1);
          appendAuditEvent(store.state, { action: 'webhook.deleted', actor: actorLabel, resourceType: 'webhook', resourceId: whId, details: {} });
          store.save();
          return sendJson(res, 200, { deleted: true, id: whId });
        }
        if (method === 'POST' && op === 'rotate-secret') {
          wh.previousSecret = wh.secret;
          wh.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
          wh.rotatedAt = new Date().toISOString();
          appendAuditEvent(store.state, { action: 'webhook.secret_rotated', actor: actorLabel, resourceType: 'webhook', resourceId: wh.id, details: {} });
          store.save();
          return sendJson(res, 200, { webhook: sanitizeWebhook(wh), signingSecret: wh.secret });
        }
        if (method === 'POST' && op === 'test') {
          const sampleIncident = store.state.incidents[store.state.incidents.length - 1] || {
            id: 'inc_test',
            incidentKey: 'INC-TEST',
            title: 'IncidentDock Webhook Connectivity Verification',
            serviceId: store.state.services[0]?.id || 'svc_test',
            severity: 'P3',
            status: 'triggered',
            alertCount: 1,
            dedupKey: 'test_ping',
            triggeredAt: new Date().toISOString(),
            assignedResponderIds: []
          };
          const tempState = { ...store.state, webhooks: [wh], webhookDeliveries: store.state.webhookDeliveries };
          const deliveries = await dispatchWebhooksForEvent(tempState, 'webhook.test', sampleIncident, { test: true }, { allowPrivateWebhooks });
          store.save();
          return sendJson(res, 200, { delivery: deliveries[0] || null });
        }
      }

      // Scoped RBAC API Tokens
      if (method === 'GET' && pathname === '/api/tokens') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        return sendJson(res, 200, { tokens: store.state.apiTokens.map(sanitizeToken) });
      }
      if (method === 'POST' && pathname === '/api/tokens') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const body = await readJsonBody(req);
        const role = ['admin', 'ingest', 'responder', 'readonly'].includes(body.role) ? body.role : 'ingest';
        const gen = generateApiToken(role);
        const rec = {
          id: generateId('tok'),
          name: String(body.name || `${role} token`).trim(),
          role,
          prefix: gen.prefix,
          hash: gen.hash,
          serviceIds: Array.isArray(body.serviceIds) && body.serviceIds.length ? body.serviceIds : ['*'],
          createdAt: new Date().toISOString(),
          expiresAt: body.expiresAt || null,
          revoked: false
        };
        store.state.apiTokens.push(rec);
        appendAuditEvent(store.state, { action: 'token.created', actor: actorLabel, resourceType: 'api_token', resourceId: rec.id, details: { role, serviceIds: rec.serviceIds } });
        store.save();
        return sendJson(res, 201, { token: sanitizeToken(rec), plaintextToken: gen.token });
      }
      const tokRevoke = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
      if (method === 'POST' && tokRevoke) {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const tok = store.state.apiTokens.find((t) => t.id === decodeURIComponent(tokRevoke[1]));
        if (!tok) return sendError(res, 404, 'TOKEN_NOT_FOUND', 'Token not found');
        tok.revoked = true;
        tok.revokedAt = new Date().toISOString();
        appendAuditEvent(store.state, { action: 'token.revoked', actor: actorLabel, resourceType: 'api_token', resourceId: tok.id, details: {} });
        store.save();
        return sendJson(res, 200, { token: sanitizeToken(tok) });
      }

      // Audit Trail & Exports
      if (method === 'GET' && pathname === '/api/audit') {
        if (!hasRole(auth, ['admin', 'readonly'])) return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        return sendJson(res, 200, {
          verification: verifyAuditChain(store.state.auditLog),
          entries: store.state.auditLog.slice(-150).reverse()
        });
      }
      if (method === 'GET' && pathname === '/api/audit/verify') {
        if (!hasRole(auth, ['admin', 'readonly'])) return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        return sendJson(res, 200, verifyAuditChain(store.state.auditLog));
      }
      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        if (!hasRole(auth, ['admin', 'readonly', 'responder'])) return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        const buf = exportIncidentsCsvBuffer(store.state);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="incidentdock-incidents.csv"'
        });
        return res.end(buf);
      }
      if (method === 'GET' && pathname === '/api/exports/sla-report.html') {
        if (!hasRole(auth, ['admin', 'readonly', 'responder'])) return sendError(res, 403, 'FORBIDDEN', 'Insufficient role');
        const html = exportSlaReportHtml(store.state);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(html);
      }
      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        if (!hasRole(auth, ['admin'])) return sendError(res, 403, 'FORBIDDEN', 'Admin role required');
        const bundle = exportForensicBundle(store.state);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': 'attachment; filename="incidentdock-forensic-bundle.json"'
        });
        return res.end(JSON.stringify(bundle, null, 2));
      }

      return sendError(res, 404, 'NOT_FOUND', `Unknown API endpoint: ${method} ${pathname}`);
    } catch (err) {
      const code = err?.code || 'INTERNAL_ERROR';
      const status = err?.statusCode || 500;
      return sendError(res, status, code, err?.message || 'Unexpected server error');
    }
  });

  async function close() {
    if (backgroundTimer) {
      clearInterval(backgroundTimer);
      backgroundTimer = null;
    }
    sseHub.closeAll();
    store.save();
    await new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    });
  }

  return { server, store, sseHub, adminKey, close };
}

// Standalone CLI / direct execution
const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
  const port = Number(process.env.PORT || process.env.INCIDENTDOCK_PORT || 4015);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.INCIDENTDOCK_DATA_FILE || path.resolve(__dirname, '../data/incidentdock-state.json');
  const instance = createIncidentDockServer({ dataFile });
  instance.server.listen(port, host, () => {
    console.log(`[IncidentDock] Operations Studio listening on http://${host}:${port}`);
    console.log(`[IncidentDock] Demo Admin API Key: ${instance.adminKey}`);
  });
}
