import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { loadState, saveStateAtomic } from './store.js';
import { createInitialState } from './seed.js';
import { SseHub } from './sse-hub.js';
import {
  appendAuditEntry,
  assertSafeWebhookUrl,
  generateId,
  hashSecret,
  isValidEmail,
  isValidHexColor,
  sanitizePlainObject,
  sha256Hex,
  signToken,
  slugify,
  validateIanaTimeZone,
  verifyAuditChain,
  verifySecret,
  verifyToken
} from './security.js';
import {
  computeAvailableSlots,
  parseIcsBusyEvents,
  validateScheduleInput
} from './availability-engine.js';
import {
  evaluateRoutingForm,
  validateRoutingFormInput
} from './routing-engine.js';
import {
  cancelBooking,
  createBooking,
  createSlotHold,
  generateBookingIcs,
  generateHostCalendarFeedIcs,
  rescheduleBooking,
  sanitizeBookingForClientPortal,
  sanitizeBookingForPublic
} from './booking-engine.js';
import {
  computeWorkspaceAnalytics,
  findDueReminders
} from './analytics-engine.js';
import {
  dispatchWebhooks,
  dispatchWebhookToEndpoint,
  WEBHOOK_EVENTS
} from './webhook-engine.js';
import {
  buildForensicBundle,
  exportBookingsCsvBuffer,
  exportUtilizationCsvBuffer,
  renderExecutiveReportHtml,
  renderPrometheusMetrics
} from './exporters.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Payload too large'), { status: 413, code: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(sanitizePlainObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    ...extraHeaders
  });
  res.end(body);
}

function sendBuffer(res, status, buf, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(buf);
}

function sendStaticFile(res, fileName, extraHeaders = {}) {
  const safePath = path.join(PUBLIC_DIR, fileName);
  if (!safePath.startsWith(PUBLIC_DIR) || !fs.existsSync(safePath)) {
    sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(safePath);
  const content = fs.readFileSync(safePath);
  sendBuffer(res, 200, content, MIME_TYPES[ext] || 'application/octet-stream', extraHeaders);
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  const qKey = urlObj.searchParams.get('apiKey');
  if (qKey) return qKey.trim();
  return null;
}

export function createCalForgeApp(options = {}) {
  const dataFile = options.dataFile || null;
  const allowLoopbackWebhooks = options.allowLoopbackWebhooks ?? (process.env.CALFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1');
  const getNowMs = typeof options.nowFn === 'function' ? options.nowFn : () => Date.now();

  let state = loadState(dataFile);
  if (!state) {
    state = createInitialState({
      adminApiKey: options.adminApiKey || process.env.CALFORGE_ADMIN_KEY || 'cf_adm_demo_master_key_calforge_2026',
      signingSecret: options.signingSecret || process.env.CALFORGE_SIGNING_SECRET,
      allowLoopbackWebhooks,
      nowMs: getNowMs()
    });
    saveStateAtomic(dataFile, state);
  } else {
    state.config.allowLoopbackWebhooks = Boolean(allowLoopbackWebhooks || state.config.allowLoopbackWebhooks);
  }

  const sseHub = new SseHub();

  function persist() {
    saveStateAtomic(dataFile, state);
  }

  function audit(workspaceId, actor, action, entityType, entityId, details = {}) {
    appendAuditEntry(state.auditLog, {
      timestamp: new Date(getNowMs()).toISOString(),
      workspaceId,
      actor,
      action,
      entityType,
      entityId,
      details
    });
  }

  function authenticate(req, urlObj) {
    const rawKey = extractApiKey(req, urlObj);
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const keyObj = state.apiKeys.find((k) => !k.revoked && k.keyHash === hash);
    if (!keyObj) return null;
    return {
      id: keyObj.id,
      name: keyObj.name,
      role: keyObj.role,
      workspaceId: keyObj.workspaceId || null,
      hostId: keyObj.hostId || null
    };
  }

  function requireAuth(req, res, urlObj, allowedRoles = ['admin']) {
    const principal = authenticate(req, urlObj);
    if (!principal) {
      sendJson(res, 401, { error: 'Valid API key required', code: 'UNAUTHORIZED' });
      return null;
    }
    if (!allowedRoles.includes(principal.role)) {
      sendJson(res, 403, { error: `Role "${principal.role}" is not permitted for this action`, code: 'FORBIDDEN' });
      return null;
    }
    return principal;
  }

  function enforceWorkspaceScope(principal, targetWorkspaceId, res) {
    if (principal.workspaceId && targetWorkspaceId && principal.workspaceId !== targetWorkspaceId) {
      sendJson(res, 403, { error: 'API key is pinned to a different workspace', code: 'WORKSPACE_SCOPE_FORBIDDEN' });
      return false;
    }
    return true;
  }

  function resolveWorkspace(idOrSlug) {
    if (!idOrSlug) return state.workspaces[0] || null;
    return state.workspaces.find((w) => w.id === idOrSlug || w.slug === idOrSlug) || null;
  }

  function resolveEventType(workspace, idOrSlug) {
    if (!idOrSlug) return null;
    return state.eventTypes.find(
      (et) =>
        (et.id === idOrSlug || et.slug === idOrSlug) &&
        (!workspace || et.workspaceId === workspace.id)
    ) || null;
  }

  function emitRealtimeAndWebhooks(eventType, payload, workspaceId) {
    sseHub.publish(eventType, payload, workspaceId);
    return dispatchWebhooks(state, eventType, payload, {
      workspaceId,
      allowLoopback: Boolean(allowLoopbackWebhooks || state.config.allowLoopbackWebhooks)
    }).then(() => persist()).catch(() => {});
  }

  function sanitizeHostForPublic(host) {
    return {
      id: host.id,
      slug: host.slug,
      name: host.name,
      title: host.title || '',
      timeZone: host.timeZone
    };
  }

  function sanitizeEventTypeForPublic(et) {
    return {
      id: et.id,
      slug: et.slug,
      title: et.title,
      description: et.description || '',
      durationMinutes: et.durationMinutes,
      assignmentMode: et.assignmentMode,
      requiresConfirmation: Boolean(et.requiresConfirmation),
      locationType: et.locationType || 'video',
      priceCents: et.priceCents || 0,
      currency: et.currency || 'USD',
      customQuestions: et.customQuestions || [],
      hosts: (et.hostIds || [])
        .map((id) => state.hosts.find((h) => h.id === id && h.active !== false))
        .filter(Boolean)
        .map(sanitizeHostForPublic)
    };
  }

  function sanitizeBookingForObserver(booking) {
    const { internalHostNotes, manageTokenJti, ...safe } = booking;
    return { ...safe, internalHostNotes: internalHostNotes ? '[REDACTED_OBSERVER]' : '' };
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS preflight for public widget & booking endpoints
    const isPublicCorsPath =
      pathname.startsWith('/api/public/') ||
      pathname.startsWith('/widget/') ||
      pathname.startsWith('/api/portal/');
    if (isPublicCorsPath && method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, PATCH, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, Idempotency-Key, X-Portal-Pin'
      });
      res.end();
      return;
    }

    const corsHeaders = isPublicCorsPath ? { 'Access-Control-Allow-Origin': '*' } : {};

    try {
      // --- Static UI & Widget ---
      if (method === 'GET' && pathname === '/') {
        sendStaticFile(res, 'index.html');
        return;
      }
      if (method === 'GET' && (pathname === '/portal' || /^\/book\/[^/]+\/[^/]+$/.test(pathname))) {
        sendStaticFile(res, 'portal.html');
        return;
      }
      if (method === 'GET' && (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/portal.js')) {
        sendStaticFile(res, pathname.slice(1));
        return;
      }
      const widgetMatch = pathname.match(/^\/widget\/([^/]+)\.js$/);
      if (method === 'GET' && widgetMatch) {
        const key = decodeURIComponent(widgetMatch[1]);
        const ws = state.workspaces.find((w) => w.widgetKey === key || w.slug === key || w.id === key);
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace widget not found', code: 'NOT_FOUND' }, corsHeaders);
          return;
        }
        const widgetSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const proto = req.headers['x-forwarded-proto'] || 'http';
        const origin = `${proto}://${req.headers.host || 'localhost'}`;
        const publicEts = state.eventTypes
          .filter((et) => et.workspaceId === ws.id && et.active !== false)
          .map((et) => ({ slug: et.slug, title: et.title, durationMinutes: et.durationMinutes }));
        const boot = `window.__CALFORGE_WIDGET_BOOT__=${JSON.stringify({
          origin,
          workspaceSlug: ws.slug,
          workspaceName: ws.name,
          brandColor: ws.brandColor || '#4f46e5',
          defaultEventSlug: publicEts[0]?.slug || null,
          eventTypes: publicEts
        })};\n`;
        sendBuffer(
          res,
          200,
          Buffer.from(boot + widgetSrc, 'utf8'),
          'application/javascript; charset=utf-8',
          { 'Access-Control-Allow-Origin': '*' }
        );
        return;
      }

      // --- Health & Metrics ---
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          status: 'ok',
          product: 'CalForge',
          version: '1.0.0',
          workspaces: state.workspaces.length,
          hosts: state.hosts.length,
          eventTypes: state.eventTypes.length,
          bookings: state.bookings.length,
          auditEntries: state.auditLog.length
        });
        return;
      }

      if (method === 'GET' && pathname === '/metrics') {
        const metrics = renderPrometheusMetrics(state);
        sendBuffer(res, 200, Buffer.from(metrics, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
        return;
      }

      // --- Live Host RFC 5545 Calendar Feed ---
      const feedMatch = pathname.match(/^\/feeds\/([^/]+)\/([^/]+)\.ics$/);
      if (method === 'GET' && feedMatch) {
        const ws = resolveWorkspace(decodeURIComponent(feedMatch[1]));
        const hostSlug = decodeURIComponent(feedMatch[2]);
        const host = ws && state.hosts.find((h) => h.workspaceId === ws.id && (h.slug === hostSlug || h.id === hostSlug));
        if (!ws || !host) {
          sendJson(res, 404, { error: 'Calendar feed not found', code: 'NOT_FOUND' });
          return;
        }
        const ics = generateHostCalendarFeedIcs(state, ws, host);
        sendBuffer(res, 200, Buffer.from(ics, 'utf8'), 'text/calendar; charset=utf-8', {
          'Content-Disposition': `inline; filename="${host.slug}.ics"`
        });
        return;
      }

      // --- Public Zero-Leakage Booking & Routing API ---
      const pubWsMatch = pathname.match(/^\/api\/public\/workspaces\/([^/]+)$/);
      if (method === 'GET' && pubWsMatch) {
        const ws = resolveWorkspace(decodeURIComponent(pubWsMatch[1]));
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace not found', code: 'NOT_FOUND' }, corsHeaders);
          return;
        }
        const eventTypes = state.eventTypes
          .filter((et) => et.workspaceId === ws.id && et.active !== false)
          .map(sanitizeEventTypeForPublic);
        const routingForms = state.routingForms
          .filter((rf) => rf.workspaceId === ws.id && rf.active !== false)
          .map((rf) => ({
            id: rf.id,
            slug: rf.slug,
            name: rf.name,
            description: rf.description || '',
            fields: rf.fields || []
          }));
        sendJson(
          res,
          200,
          {
            workspace: {
              id: ws.id,
              slug: ws.slug,
              name: ws.name,
              brandColor: ws.brandColor || '#4f46e5',
              defaultTimeZone: ws.defaultTimeZone || 'UTC'
            },
            eventTypes,
            routingForms
          },
          corsHeaders
        );
        return;
      }

      if (method === 'GET' && pathname === '/api/public/slots') {
        const wsParam = urlObj.searchParams.get('workspaceSlug') || urlObj.searchParams.get('workspaceId');
        const etParam = urlObj.searchParams.get('eventTypeId') || urlObj.searchParams.get('eventSlug');
        const ws = wsParam ? resolveWorkspace(wsParam) : null;
        const et = resolveEventType(ws, etParam);
        if (!et || et.active === false) {
          sendJson(res, 404, { error: 'Event type not found', code: 'NOT_FOUND' }, corsHeaders);
          return;
        }
        const startDate = urlObj.searchParams.get('startDate');
        const endDate = urlObj.searchParams.get('endDate') || startDate;
        const timeZone = urlObj.searchParams.get('timeZone') || 'UTC';
        const preferredHostId = urlObj.searchParams.get('preferredHostId') || null;
        const restrictParam = urlObj.searchParams.get('restrictHostIds');
        const restrictHostIds = restrictParam ? restrictParam.split(',').map((s) => s.trim()).filter(Boolean) : null;

        const result = computeAvailableSlots(state, et, {
          startDate,
          endDate,
          inviteeTimeZone: timeZone,
          preferredHostId,
          restrictHostIds,
          nowMs: getNowMs()
        });
        if (result.error) {
          sendJson(res, 400, { error: result.error, code: 'VALIDATION_ERROR' }, corsHeaders);
          return;
        }
        // Strip internal host IDs or keep opaque safe IDs only
        sendJson(res, 200, {
          eventType: sanitizeEventTypeForPublic(et),
          ...result
        }, corsHeaders);
        return;
      }

      if (method === 'POST' && pathname === '/api/public/holds') {
        const body = await readJsonBody(req);
        const ws = body.workspaceSlug || body.workspaceId ? resolveWorkspace(body.workspaceSlug || body.workspaceId) : null;
        const et = resolveEventType(ws, body.eventTypeId || body.eventSlug);
        if (!et || et.active === false) {
          sendJson(res, 404, { error: 'Event type not found', code: 'NOT_FOUND' }, corsHeaders);
          return;
        }
        const created = createSlotHold(state, et, body, getNowMs());
        if (!created.ok) {
          sendJson(res, created.status, { error: created.error, code: created.code }, corsHeaders);
          return;
        }
        audit(et.workspaceId, 'public', 'hold.created', 'slot_hold', created.hold.id, {
          eventTypeId: et.id,
          startAt: created.hold.startAt
        });
        persist();
        await emitRealtimeAndWebhooks(
          'hold.created',
          { holdId: created.hold.id, eventTypeId: et.id, startAt: created.hold.startAt, expiresAt: created.hold.expiresAt },
          et.workspaceId
        );
        sendJson(res, 201, {
          hold: {
            id: created.hold.id,
            token: created.hold.token,
            startAt: created.hold.startAt,
            endAt: created.hold.endAt,
            expiresAt: created.hold.expiresAt
          }
        }, corsHeaders);
        return;
      }

      if (method === 'POST' && pathname === '/api/public/bookings') {
        const body = await readJsonBody(req);
        const ws = body.workspaceSlug || body.workspaceId ? resolveWorkspace(body.workspaceSlug || body.workspaceId) : null;
        const et = resolveEventType(ws, body.eventTypeId || body.eventSlug);
        if (!et || et.active === false) {
          sendJson(res, 404, { error: 'Event type not found', code: 'NOT_FOUND' }, corsHeaders);
          return;
        }
        const idemKey = req.headers['idempotency-key'] ? String(req.headers['idempotency-key']).trim() : body.idempotencyKey;
        const created = createBooking(state, et, { ...body, internalHostNotes: '' }, {
          nowMs: getNowMs(),
          idempotencyKey: idemKey
        });
        if (!created.ok) {
          sendJson(res, created.status, { error: created.error, code: created.code }, corsHeaders);
          return;
        }
        const pubBooking = sanitizeBookingForPublic(state, created.booking);
        if (!created.idempotentReplay) {
          audit(et.workspaceId, `invitee:${created.booking.inviteeEmail}`, 'booking.created', 'booking', created.booking.id, {
            eventTypeId: et.id,
            hostIds: created.booking.hostIds,
            startAt: created.booking.startAt,
            status: created.booking.status
          });
          persist();
          await emitRealtimeAndWebhooks('booking.created', pubBooking, et.workspaceId);
        }
        sendJson(res, created.idempotentReplay ? 200 : 201, {
          idempotentReplay: created.idempotentReplay,
          booking: pubBooking,
          manageToken: created.manageToken || null,
          manageUrl: created.manageToken ? `/portal?manageToken=${encodeURIComponent(created.manageToken)}` : null,
          icsUrl: created.manageToken ? `/api/public/manage/${encodeURIComponent(created.manageToken)}/ics` : null
        }, corsHeaders);
        return;
      }

      const pubRouteMatch = pathname.match(/^\/api\/public\/routing-forms\/([^/]+)\/submit$/);
      if (method === 'POST' && pubRouteMatch) {
        const idOrSlug = decodeURIComponent(pubRouteMatch[1]);
        const form = state.routingForms.find((rf) => (rf.id === idOrSlug || rf.slug === idOrSlug) && rf.active !== false);
        if (!form) {
          sendJson(res, 404, { error: 'Routing form not found', code: 'NOT_FOUND' }, corsHeaders);
          return;
        }
        const body = await readJsonBody(req);
        const evalRes = evaluateRoutingForm(state, form, body.answers || body);
        if (!evalRes.ok) {
          sendJson(res, 400, { error: evalRes.errors.join('; '), errors: evalRes.errors, code: 'VALIDATION_ERROR' }, corsHeaders);
          return;
        }
        const subId = generateId('rsub', 8);
        const ws = state.workspaces.find((w) => w.id === form.workspaceId);
        const record = {
          id: subId,
          workspaceId: form.workspaceId,
          routingFormId: form.id,
          formName: form.name,
          answers: evalRes.answers,
          outcome: evalRes.outcome,
          createdAt: new Date(getNowMs()).toISOString()
        };
        state.routingSubmissions.push(record);
        audit(form.workspaceId, 'public', 'routing.submitted', 'routing_submission', subId, {
          routingFormId: form.id,
          matchedRule: evalRes.outcome.matchedRuleName,
          actionType: evalRes.outcome.actionType,
          qualified: evalRes.outcome.qualified
        });
        persist();
        await emitRealtimeAndWebhooks('routing.submitted', record, form.workspaceId);
        sendJson(res, 201, {
          submissionId: subId,
          workspaceSlug: ws?.slug || null,
          outcome: evalRes.outcome
        }, corsHeaders);
        return;
      }

      // --- Invitee Self-Service Manage Magic Link Endpoints ---
      const manageMatch = pathname.match(/^\/api\/public\/manage\/([^/]+)(?:\/(ics|reschedule|cancel))?$/);
      if (manageMatch) {
        const rawTok = decodeURIComponent(manageMatch[1]);
        const subAction = manageMatch[2] || null;
        const verified = verifyToken(rawTok, state.config.signingSecret, {
          expectedPrefix: 'cf_mng',
          revokedJtis: state.revokedJtis,
          nowMs: getNowMs()
        });
        if (!verified.valid) {
          sendJson(res, 401, { error: verified.error, code: verified.code }, corsHeaders);
          return;
        }
        const booking = state.bookings.find((b) => b.id === verified.claims.bookingId);
        if (!booking) {
          sendJson(res, 404, { error: 'Booking not found', code: 'NOT_FOUND' }, corsHeaders);
          return;
        }

        if (method === 'GET' && !subAction) {
          const ws = state.workspaces.find((w) => w.id === booking.workspaceId);
          sendJson(res, 200, {
            workspace: ws ? { slug: ws.slug, name: ws.name, brandColor: ws.brandColor } : null,
            booking: sanitizeBookingForPublic(state, booking)
          }, corsHeaders);
          return;
        }

        if (method === 'GET' && subAction === 'ics') {
          const ics = generateBookingIcs(state, booking);
          sendBuffer(res, 200, Buffer.from(ics, 'utf8'), 'text/calendar; charset=utf-8', {
            ...corsHeaders,
            'Content-Disposition': `attachment; filename="${booking.id}.ics"`
          });
          return;
        }

        if (method === 'POST' && subAction === 'reschedule') {
          const body = await readJsonBody(req);
          const r = rescheduleBooking(state, booking, body, { nowMs: getNowMs(), actor: 'invitee' });
          if (!r.ok) {
            sendJson(res, r.status, { error: r.error, code: r.code }, corsHeaders);
            return;
          }
          audit(booking.workspaceId, `invitee:${booking.inviteeEmail}`, 'booking.rescheduled', 'booking', booking.id, {
            from: r.previous.startAt,
            to: booking.startAt,
            sequence: booking.sequence
          });
          persist();
          const pubBooking = sanitizeBookingForPublic(state, booking);
          await emitRealtimeAndWebhooks('booking.rescheduled', pubBooking, booking.workspaceId);
          sendJson(res, 200, { booking: pubBooking }, corsHeaders);
          return;
        }

        if (method === 'POST' && subAction === 'cancel') {
          const body = await readJsonBody(req);
          const c = cancelBooking(state, booking, body.reason || 'Cancelled by invitee', {
            nowMs: getNowMs(),
            actor: 'invitee'
          });
          if (!c.alreadyCancelled) {
            audit(booking.workspaceId, `invitee:${booking.inviteeEmail}`, 'booking.cancelled', 'booking', booking.id, {
              reason: booking.cancelReason,
              sequence: booking.sequence
            });
            persist();
            const pubBooking = sanitizeBookingForPublic(state, booking);
            await emitRealtimeAndWebhooks('booking.cancelled', pubBooking, booking.workspaceId);
          }
          sendJson(res, 200, { booking: sanitizeBookingForPublic(state, booking) }, corsHeaders);
          return;
        }
      }

      // --- Zero-Leakage Client Schedule Portal Session (PIN-Gated) ---
      if (method === 'POST' && pathname === '/api/portal/session') {
        const body = await readJsonBody(req);
        const token = body.token || urlObj.searchParams.get('token');
        const verified = verifyToken(token, state.config.signingSecret, {
          expectedPrefix: 'cf_prt',
          revokedJtis: state.revokedJtis,
          nowMs: getNowMs()
        });
        if (!verified.valid) {
          sendJson(res, 401, { error: verified.error, code: verified.code }, corsHeaders);
          return;
        }
        const ws = state.workspaces.find((w) => w.id === verified.claims.workspaceId);
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace not found', code: 'NOT_FOUND' }, corsHeaders);
          return;
        }
        const pin = req.headers['x-portal-pin'] ? String(req.headers['x-portal-pin']) : body.pin;
        if (ws.portalPinHash) {
          if (!pin || !verifySecret(String(pin), ws.portalPinHash)) {
            sendJson(res, 403, { error: 'Valid workspace PIN is required', code: 'PIN_REQUIRED' }, corsHeaders);
            return;
          }
        }
        const wsBookings = state.bookings
          .filter((b) => b.workspaceId === ws.id)
          .map((b) => sanitizeBookingForClientPortal(state, b));
        const analytics = computeWorkspaceAnalytics(state, ws.id);
        sendJson(res, 200, {
          workspace: {
            id: ws.id,
            slug: ws.slug,
            name: ws.name,
            brandColor: ws.brandColor,
            defaultTimeZone: ws.defaultTimeZone
          },
          summary: {
            activeBookings: analytics.summary.activeBookings,
            completed: analytics.summary.completed,
            noShowRatePct: analytics.summary.noShowRatePct,
            roundRobinFairnessIndex: analytics.summary.roundRobinFairnessIndex
          },
          bookings: wsBookings
        }, corsHeaders);
        return;
      }

      // --- Live SSE Stream ---
      if (method === 'GET' && pathname === '/api/stream') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        sseHub.subscribe(req, res, { workspaceId: wsId });
        return;
      }

      // --- Workspaces ---
      if (method === 'GET' && pathname === '/api/workspaces') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer', 'public']);
        if (!principal) return;
        const list = (principal.workspaceId
          ? state.workspaces.filter((w) => w.id === principal.workspaceId)
          : state.workspaces
        ).map(({ portalPinHash, ...rest }) => ({ ...rest, hasPortalPin: Boolean(portalPinHash) }));
        sendJson(res, 200, { workspaces: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/workspaces') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        if (principal.workspaceId) {
          sendJson(res, 403, { error: 'Workspace-pinned keys cannot create new workspaces', code: 'FORBIDDEN' });
          return;
        }
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) {
          sendJson(res, 400, { error: 'Workspace name is required', code: 'VALIDATION_ERROR' });
          return;
        }
        const tzCheck = validateIanaTimeZone(body.defaultTimeZone || 'UTC');
        if (!tzCheck.valid) {
          sendJson(res, 400, { error: tzCheck.error, code: 'VALIDATION_ERROR' });
          return;
        }
        const slug = slugify(body.slug || name);
        if (state.workspaces.some((w) => w.slug === slug)) {
          sendJson(res, 409, { error: `Workspace slug "${slug}" already exists`, code: 'DUPLICATE_SLUG' });
          return;
        }
        const ws = {
          id: generateId('ws', 6),
          slug,
          name,
          brandColor: isValidHexColor(body.brandColor) ? body.brandColor : '#4f46e5',
          defaultTimeZone: tzCheck.timeZone,
          widgetKey: generateId('wgt', 8),
          portalPinHash: body.portalPin ? hashSecret(String(body.portalPin)) : null,
          createdAt: new Date(getNowMs()).toISOString()
        };
        state.workspaces.push(ws);
        audit(ws.id, principal.name, 'workspace.created', 'workspace', ws.id, { slug: ws.slug, name: ws.name });
        persist();
        const { portalPinHash, ...safeWs } = ws;
        sendJson(res, 201, { workspace: { ...safeWs, hasPortalPin: Boolean(portalPinHash) } });
        return;
      }

      const wsPatchMatch = pathname.match(/^\/api\/workspaces\/([^/]+)$/);
      if (method === 'PATCH' && wsPatchMatch) {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const ws = resolveWorkspace(decodeURIComponent(wsPatchMatch[1]));
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, ws.id, res)) return;
        const body = await readJsonBody(req);
        if (body.name) ws.name = String(body.name).trim();
        if (body.brandColor && isValidHexColor(body.brandColor)) ws.brandColor = body.brandColor;
        if (body.defaultTimeZone) {
          const tzCheck = validateIanaTimeZone(body.defaultTimeZone);
          if (!tzCheck.valid) {
            sendJson(res, 400, { error: tzCheck.error, code: 'VALIDATION_ERROR' });
            return;
          }
          ws.defaultTimeZone = tzCheck.timeZone;
        }
        if (Object.prototype.hasOwnProperty.call(body, 'portalPin')) {
          ws.portalPinHash = body.portalPin ? hashSecret(String(body.portalPin)) : null;
        }
        audit(ws.id, principal.name, 'workspace.updated', 'workspace', ws.id, { hasPortalPin: Boolean(ws.portalPinHash) });
        persist();
        const { portalPinHash, ...safeWs } = ws;
        sendJson(res, 200, { workspace: { ...safeWs, hasPortalPin: Boolean(portalPinHash) } });
        return;
      }

      // --- Schedules ---
      if (method === 'GET' && pathname === '/api/schedules') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const schedules = wsId ? state.schedules.filter((s) => s.workspaceId === wsId) : state.schedules;
        sendJson(res, 200, { schedules });
        return;
      }

      if (method === 'POST' && pathname === '/api/schedules') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(principal.workspaceId || body.workspaceId);
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, ws.id, res)) return;
        const check = validateScheduleInput(body);
        if (!check.valid) {
          sendJson(res, 400, { error: check.error, code: 'VALIDATION_ERROR' });
          return;
        }
        const sched = {
          id: generateId('sch', 6),
          workspaceId: ws.id,
          name: String(body.name || 'Custom Schedule').trim(),
          timeZone: check.timeZone,
          isDefault: Boolean(body.isDefault),
          weekly: check.weekly,
          dateOverrides: check.dateOverrides,
          createdAt: new Date(getNowMs()).toISOString()
        };
        if (sched.isDefault) {
          for (const s of state.schedules) {
            if (s.workspaceId === ws.id) s.isDefault = false;
          }
        }
        state.schedules.push(sched);
        audit(ws.id, principal.name, 'schedule.created', 'schedule', sched.id, { name: sched.name, timeZone: sched.timeZone });
        persist();
        sendJson(res, 201, { schedule: sched });
        return;
      }

      const schedIdMatch = pathname.match(/^\/api\/schedules\/([^/]+)$/);
      if (schedIdMatch && (method === 'PATCH' || method === 'DELETE')) {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host']);
        if (!principal) return;
        const sched = state.schedules.find((s) => s.id === decodeURIComponent(schedIdMatch[1]));
        if (!sched) {
          sendJson(res, 404, { error: 'Schedule not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, sched.workspaceId, res)) return;

        if (method === 'DELETE') {
          state.schedules = state.schedules.filter((s) => s.id !== sched.id);
          audit(sched.workspaceId, principal.name, 'schedule.deleted', 'schedule', sched.id, {});
          persist();
          sendJson(res, 200, { deleted: true, id: sched.id });
          return;
        }

        const body = await readJsonBody(req);
        const merged = {
          timeZone: body.timeZone ?? sched.timeZone,
          weekly: body.weekly ?? sched.weekly,
          dateOverrides: body.dateOverrides ?? sched.dateOverrides
        };
        const check = validateScheduleInput(merged);
        if (!check.valid) {
          sendJson(res, 400, { error: check.error, code: 'VALIDATION_ERROR' });
          return;
        }
        if (body.name) sched.name = String(body.name).trim();
        sched.timeZone = check.timeZone;
        sched.weekly = check.weekly;
        sched.dateOverrides = check.dateOverrides;
        audit(sched.workspaceId, principal.name, 'schedule.updated', 'schedule', sched.id, { timeZone: sched.timeZone });
        persist();
        sendJson(res, 200, { schedule: sched });
        return;
      }

      // --- Hosts ---
      if (method === 'GET' && pathname === '/api/hosts') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const hosts = wsId ? state.hosts.filter((h) => h.workspaceId === wsId) : state.hosts;
        sendJson(res, 200, { hosts });
        return;
      }

      if (method === 'POST' && pathname === '/api/hosts') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(principal.workspaceId || body.workspaceId);
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, ws.id, res)) return;
        const name = String(body.name || '').trim();
        const email = String(body.email || '').trim().toLowerCase();
        if (!name || !isValidEmail(email)) {
          sendJson(res, 400, { error: 'Host name and valid email are required', code: 'VALIDATION_ERROR' });
          return;
        }
        const tzCheck = validateIanaTimeZone(body.timeZone || ws.defaultTimeZone || 'UTC');
        if (!tzCheck.valid) {
          sendJson(res, 400, { error: tzCheck.error, code: 'VALIDATION_ERROR' });
          return;
        }
        const defaultSched = state.schedules.find((s) => s.workspaceId === ws.id && s.isDefault)
          || state.schedules.find((s) => s.workspaceId === ws.id);
        const host = {
          id: generateId('hst', 6),
          workspaceId: ws.id,
          slug: slugify(body.slug || name),
          name,
          email,
          title: String(body.title || '').trim(),
          timeZone: tzCheck.timeZone,
          scheduleId: body.scheduleId || defaultSched?.id || null,
          weight: Math.max(0.1, Number(body.weight ?? 1)),
          priority: Number.isFinite(Number(body.priority)) ? Number(body.priority) : 10,
          active: body.active !== false,
          createdAt: new Date(getNowMs()).toISOString()
        };
        state.hosts.push(host);
        audit(ws.id, principal.name, 'host.created', 'host', host.id, { name: host.name, weight: host.weight });
        persist();
        sendJson(res, 201, { host });
        return;
      }

      const hostIcsMatch = pathname.match(/^\/api\/hosts\/([^/]+)\/import-ics$/);
      if (method === 'POST' && hostIcsMatch) {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host']);
        if (!principal) return;
        const host = state.hosts.find((h) => h.id === decodeURIComponent(hostIcsMatch[1]));
        if (!host) {
          sendJson(res, 404, { error: 'Host not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, host.workspaceId, res)) return;
        const body = await readJsonBody(req);
        const parsed = parseIcsBusyEvents(body.ics || '');
        const created = [];
        for (const ev of parsed) {
          const block = {
            id: generateId('bsy', 6),
            workspaceId: host.workspaceId,
            hostId: host.id,
            source: 'ics_import',
            summary: ev.summary,
            startAt: ev.startAt,
            endAt: ev.endAt,
            createdAt: new Date(getNowMs()).toISOString()
          };
          state.busyBlocks.push(block);
          created.push(block);
        }
        audit(host.workspaceId, principal.name, 'host.ics_imported', 'host', host.id, { importedCount: created.length });
        persist();
        sendJson(res, 201, { imported: created.length, busyBlocks: created });
        return;
      }

      const hostIdMatch = pathname.match(/^\/api\/hosts\/([^/]+)$/);
      if (hostIdMatch && (method === 'PATCH' || method === 'DELETE')) {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const host = state.hosts.find((h) => h.id === decodeURIComponent(hostIdMatch[1]));
        if (!host) {
          sendJson(res, 404, { error: 'Host not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, host.workspaceId, res)) return;
        if (method === 'DELETE') {
          state.hosts = state.hosts.filter((h) => h.id !== host.id);
          audit(host.workspaceId, principal.name, 'host.deleted', 'host', host.id, {});
          persist();
          sendJson(res, 200, { deleted: true, id: host.id });
          return;
        }
        const body = await readJsonBody(req);
        if (body.name) host.name = String(body.name).trim();
        if (body.title !== undefined) host.title = String(body.title).trim();
        if (body.timeZone) {
          const tzCheck = validateIanaTimeZone(body.timeZone);
          if (!tzCheck.valid) {
            sendJson(res, 400, { error: tzCheck.error, code: 'VALIDATION_ERROR' });
            return;
          }
          host.timeZone = tzCheck.timeZone;
        }
        if (body.scheduleId !== undefined) host.scheduleId = body.scheduleId;
        if (body.weight !== undefined) host.weight = Math.max(0.1, Number(body.weight));
        if (body.priority !== undefined) host.priority = Number(body.priority);
        if (body.active !== undefined) host.active = Boolean(body.active);
        audit(host.workspaceId, principal.name, 'host.updated', 'host', host.id, { weight: host.weight, active: host.active });
        persist();
        sendJson(res, 200, { host });
        return;
      }

      // --- Busy Blocks ---
      if (method === 'GET' && pathname === '/api/busy-blocks') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const hostId = urlObj.searchParams.get('hostId') || null;
        const blocks = (state.busyBlocks || []).filter(
          (b) => (!wsId || b.workspaceId === wsId) && (!hostId || b.hostId === hostId)
        );
        sendJson(res, 200, { busyBlocks: blocks });
        return;
      }

      if (method === 'POST' && pathname === '/api/busy-blocks') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const host = state.hosts.find((h) => h.id === body.hostId);
        if (!host) {
          sendJson(res, 404, { error: 'Host not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, host.workspaceId, res)) return;
        const sMs = Date.parse(body.startAt);
        const eMs = Date.parse(body.endAt);
        if (!Number.isFinite(sMs) || !Number.isFinite(eMs) || eMs <= sMs) {
          sendJson(res, 400, { error: 'Valid startAt and endAt (endAt > startAt) are required', code: 'VALIDATION_ERROR' });
          return;
        }
        const block = {
          id: generateId('bsy', 6),
          workspaceId: host.workspaceId,
          hostId: host.id,
          source: String(body.source || 'manual'),
          summary: String(body.summary || 'Busy Block').slice(0, 200),
          startAt: new Date(sMs).toISOString(),
          endAt: new Date(eMs).toISOString(),
          createdAt: new Date(getNowMs()).toISOString()
        };
        state.busyBlocks.push(block);
        audit(host.workspaceId, principal.name, 'busy_block.created', 'busy_block', block.id, { hostId: host.id });
        persist();
        sendJson(res, 201, { busyBlock: block });
        return;
      }

      const busyIdMatch = pathname.match(/^\/api\/busy-blocks\/([^/]+)$/);
      if (method === 'DELETE' && busyIdMatch) {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host']);
        if (!principal) return;
        const block = state.busyBlocks.find((b) => b.id === decodeURIComponent(busyIdMatch[1]));
        if (!block) {
          sendJson(res, 404, { error: 'Busy block not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, block.workspaceId, res)) return;
        state.busyBlocks = state.busyBlocks.filter((b) => b.id !== block.id);
        audit(block.workspaceId, principal.name, 'busy_block.deleted', 'busy_block', block.id, {});
        persist();
        sendJson(res, 200, { deleted: true, id: block.id });
        return;
      }

      // --- Event Types ---
      if (method === 'GET' && pathname === '/api/event-types') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer', 'public']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const list = wsId ? state.eventTypes.filter((e) => e.workspaceId === wsId) : state.eventTypes;
        sendJson(res, 200, {
          eventTypes: principal.role === 'public' ? list.map(sanitizeEventTypeForPublic) : list
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/event-types') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(principal.workspaceId || body.workspaceId);
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, ws.id, res)) return;
        const title = String(body.title || '').trim();
        if (!title) {
          sendJson(res, 400, { error: 'Event type title is required', code: 'VALIDATION_ERROR' });
          return;
        }
        const assignmentMode = ['solo', 'round_robin', 'collective'].includes(body.assignmentMode)
          ? body.assignmentMode
          : 'solo';
        const roundRobinStrategy = ['weighted_fair', 'priority_order', 'strict_rotation'].includes(body.roundRobinStrategy)
          ? body.roundRobinStrategy
          : 'weighted_fair';
        const hostIds = Array.isArray(body.hostIds) && body.hostIds.length > 0
          ? body.hostIds.filter((id) => state.hosts.some((h) => h.id === id && h.workspaceId === ws.id))
          : state.hosts.filter((h) => h.workspaceId === ws.id).slice(0, 1).map((h) => h.id);
        if (hostIds.length === 0) {
          sendJson(res, 400, { error: 'At least one valid workspace hostId is required', code: 'VALIDATION_ERROR' });
          return;
        }
        const slug = slugify(body.slug || title);
        if (state.eventTypes.some((e) => e.workspaceId === ws.id && e.slug === slug)) {
          sendJson(res, 409, { error: `Event type slug "${slug}" already exists in workspace`, code: 'DUPLICATE_SLUG' });
          return;
        }
        const et = {
          id: generateId('et', 6),
          workspaceId: ws.id,
          slug,
          title,
          description: String(body.description || '').trim(),
          durationMinutes: Math.min(480, Math.max(5, Number(body.durationMinutes || 30))),
          slotIntervalMinutes: Math.min(120, Math.max(5, Number(body.slotIntervalMinutes || 15))),
          bufferBeforeMinutes: Math.min(120, Math.max(0, Number(body.bufferBeforeMinutes || 0))),
          bufferAfterMinutes: Math.min(120, Math.max(0, Number(body.bufferAfterMinutes || 0))),
          minNoticeMinutes: Math.max(0, Number(body.minNoticeMinutes ?? 60)),
          maxFutureDays: Math.min(365, Math.max(0, Number(body.maxFutureDays ?? 60))),
          maxBookingsPerDay: Math.max(0, Number(body.maxBookingsPerDay ?? 0)),
          maxBookingsPerWeek: Math.max(0, Number(body.maxBookingsPerWeek ?? 0)),
          assignmentMode,
          roundRobinStrategy,
          hostIds,
          lastAssignedHostId: null,
          requiresConfirmation: Boolean(body.requiresConfirmation),
          locationType: String(body.locationType || 'video'),
          locationValue: String(body.locationValue || `https://meet.calforge.local/${slug}`),
          priceCents: Number.isInteger(body.priceCents) && body.priceCents >= 0 ? body.priceCents : 0,
          currency: String(body.currency || 'USD').toUpperCase().slice(0, 3),
          reminderMinutesBefore: Array.isArray(body.reminderMinutesBefore) ? body.reminderMinutesBefore : [1440, 60],
          customQuestions: Array.isArray(body.customQuestions) ? body.customQuestions : [],
          active: body.active !== false,
          createdAt: new Date(getNowMs()).toISOString()
        };
        state.eventTypes.push(et);
        audit(ws.id, principal.name, 'event_type.created', 'event_type', et.id, { slug: et.slug, mode: et.assignmentMode });
        persist();
        sendJson(res, 201, { eventType: et });
        return;
      }

      const etIdMatch = pathname.match(/^\/api\/event-types\/([^/]+)$/);
      if (etIdMatch && (method === 'PATCH' || method === 'DELETE')) {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const et = state.eventTypes.find((e) => e.id === decodeURIComponent(etIdMatch[1]));
        if (!et) {
          sendJson(res, 404, { error: 'Event type not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, et.workspaceId, res)) return;
        if (method === 'DELETE') {
          state.eventTypes = state.eventTypes.filter((e) => e.id !== et.id);
          audit(et.workspaceId, principal.name, 'event_type.deleted', 'event_type', et.id, {});
          persist();
          sendJson(res, 200, { deleted: true, id: et.id });
          return;
        }
        const body = await readJsonBody(req);
        const fields = [
          'title', 'description', 'durationMinutes', 'slotIntervalMinutes',
          'bufferBeforeMinutes', 'bufferAfterMinutes', 'minNoticeMinutes',
          'maxFutureDays', 'maxBookingsPerDay', 'maxBookingsPerWeek',
          'assignmentMode', 'roundRobinStrategy', 'hostIds', 'requiresConfirmation',
          'locationType', 'locationValue', 'priceCents', 'currency',
          'reminderMinutesBefore', 'customQuestions', 'active'
        ];
        for (const f of fields) {
          if (Object.prototype.hasOwnProperty.call(body, f)) et[f] = body[f];
        }
        audit(et.workspaceId, principal.name, 'event_type.updated', 'event_type', et.id, { mode: et.assignmentMode });
        persist();
        sendJson(res, 200, { eventType: et });
        return;
      }

      // --- Lead Routing Forms & Simulator ---
      if (method === 'GET' && pathname === '/api/routing-forms') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const list = wsId ? state.routingForms.filter((r) => r.workspaceId === wsId) : state.routingForms;
        sendJson(res, 200, { routingForms: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/routing-forms') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(principal.workspaceId || body.workspaceId);
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, ws.id, res)) return;
        const check = validateRoutingFormInput(body);
        if (!check.valid) {
          sendJson(res, 400, { error: check.error, code: 'VALIDATION_ERROR' });
          return;
        }
        const slug = slugify(body.slug || check.name);
        const form = {
          id: generateId('rf', 6),
          workspaceId: ws.id,
          slug,
          name: check.name,
          description: check.description,
          fields: check.fields,
          rules: check.rules,
          fallbackAction: check.fallbackAction,
          active: body.active !== false,
          createdAt: new Date(getNowMs()).toISOString()
        };
        state.routingForms.push(form);
        audit(ws.id, principal.name, 'routing_form.created', 'routing_form', form.id, { slug: form.slug });
        persist();
        sendJson(res, 201, { routingForm: form });
        return;
      }

      const rfSimMatch = pathname.match(/^\/api\/routing-forms\/([^/]+)\/simulate$/);
      if (method === 'POST' && rfSimMatch) {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const form = state.routingForms.find(
          (rf) => rf.id === decodeURIComponent(rfSimMatch[1]) || rf.slug === decodeURIComponent(rfSimMatch[1])
        );
        if (!form) {
          sendJson(res, 404, { error: 'Routing form not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, form.workspaceId, res)) return;
        const body = await readJsonBody(req);
        const evalRes = evaluateRoutingForm(state, form, body.answers || body);
        if (!evalRes.ok) {
          sendJson(res, 400, { error: evalRes.errors.join('; '), errors: evalRes.errors, code: 'VALIDATION_ERROR' });
          return;
        }
        sendJson(res, 200, { dryRun: true, outcome: evalRes.outcome, trace: evalRes.trace });
        return;
      }

      const rfIdMatch = pathname.match(/^\/api\/routing-forms\/([^/]+)$/);
      if (rfIdMatch && (method === 'PATCH' || method === 'DELETE')) {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const form = state.routingForms.find((rf) => rf.id === decodeURIComponent(rfIdMatch[1]));
        if (!form) {
          sendJson(res, 404, { error: 'Routing form not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, form.workspaceId, res)) return;
        if (method === 'DELETE') {
          state.routingForms = state.routingForms.filter((rf) => rf.id !== form.id);
          audit(form.workspaceId, principal.name, 'routing_form.deleted', 'routing_form', form.id, {});
          persist();
          sendJson(res, 200, { deleted: true, id: form.id });
          return;
        }
        const body = await readJsonBody(req);
        const check = validateRoutingFormInput({
          name: body.name ?? form.name,
          description: body.description ?? form.description,
          fields: body.fields ?? form.fields,
          rules: body.rules ?? form.rules,
          fallbackAction: body.fallbackAction ?? form.fallbackAction
        });
        if (!check.valid) {
          sendJson(res, 400, { error: check.error, code: 'VALIDATION_ERROR' });
          return;
        }
        form.name = check.name;
        form.description = check.description;
        form.fields = check.fields;
        form.rules = check.rules;
        form.fallbackAction = check.fallbackAction;
        if (body.active !== undefined) form.active = Boolean(body.active);
        audit(form.workspaceId, principal.name, 'routing_form.updated', 'routing_form', form.id, {});
        persist();
        sendJson(res, 200, { routingForm: form });
        return;
      }

      if (method === 'GET' && pathname === '/api/routing-submissions') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const list = wsId
          ? state.routingSubmissions.filter((s) => s.workspaceId === wsId)
          : state.routingSubmissions;
        sendJson(res, 200, { submissions: [...list].reverse() });
        return;
      }

      // --- Bookings Management ---
      if (method === 'GET' && pathname === '/api/bookings') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const statusFilter = urlObj.searchParams.get('status') || null;
        const hostFilter = urlObj.searchParams.get('hostId') || null;
        let list = state.bookings.filter((b) => {
          if (wsId && b.workspaceId !== wsId) return false;
          if (statusFilter && b.status !== statusFilter) return false;
          if (hostFilter && !(b.hostIds || [b.hostId]).includes(hostFilter)) return false;
          return true;
        });
        if (principal.role === 'observer') {
          list = list.map(sanitizeBookingForObserver);
        }
        sendJson(res, 200, { bookings: [...list].reverse() });
        return;
      }

      if (method === 'POST' && pathname === '/api/bookings') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'public']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const ws = body.workspaceSlug || body.workspaceId
          ? resolveWorkspace(body.workspaceSlug || body.workspaceId)
          : principal.workspaceId
            ? resolveWorkspace(principal.workspaceId)
            : null;
        const et = resolveEventType(ws, body.eventTypeId || body.eventSlug);
        if (!et) {
          sendJson(res, 404, { error: 'Event type not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, et.workspaceId, res)) return;
        const idemKey = req.headers['idempotency-key'] ? String(req.headers['idempotency-key']).trim() : body.idempotencyKey;
        const created = createBooking(state, et, body, { nowMs: getNowMs(), idempotencyKey: idemKey });
        if (!created.ok) {
          sendJson(res, created.status, { error: created.error, code: created.code });
          return;
        }
        if (!created.idempotentReplay) {
          audit(et.workspaceId, principal.name, 'booking.created', 'booking', created.booking.id, {
            eventTypeId: et.id,
            hostIds: created.booking.hostIds,
            startAt: created.booking.startAt
          });
          persist();
          await emitRealtimeAndWebhooks('booking.created', sanitizeBookingForPublic(state, created.booking), et.workspaceId);
        }
        sendJson(res, created.idempotentReplay ? 200 : 201, {
          idempotentReplay: created.idempotentReplay,
          booking: principal.role === 'public' ? sanitizeBookingForPublic(state, created.booking) : created.booking,
          manageToken: created.manageToken || null
        });
        return;
      }

      const bkgActionMatch = pathname.match(/^\/api\/bookings\/([^/]+)(?:\/(confirm|decline|reschedule|cancel|attendance|ics|revoke-link))?$/);
      if (bkgActionMatch) {
        const bkgId = decodeURIComponent(bkgActionMatch[1]);
        const action = bkgActionMatch[2] || null;
        const booking = state.bookings.find((b) => b.id === bkgId);

        if (method === 'GET' && !action) {
          const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
          if (!principal) return;
          if (!booking) {
            sendJson(res, 404, { error: 'Booking not found', code: 'NOT_FOUND' });
            return;
          }
          if (!enforceWorkspaceScope(principal, booking.workspaceId, res)) return;
          sendJson(res, 200, {
            booking: principal.role === 'observer' ? sanitizeBookingForObserver(booking) : booking
          });
          return;
        }

        if (method === 'GET' && action === 'ics') {
          const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
          if (!principal) return;
          if (!booking) {
            sendJson(res, 404, { error: 'Booking not found', code: 'NOT_FOUND' });
            return;
          }
          if (!enforceWorkspaceScope(principal, booking.workspaceId, res)) return;
          const ics = generateBookingIcs(state, booking);
          sendBuffer(res, 200, Buffer.from(ics, 'utf8'), 'text/calendar; charset=utf-8', {
            'Content-Disposition': `attachment; filename="${booking.id}.ics"`
          });
          return;
        }

        const principal = requireAuth(req, res, urlObj, ['admin', 'host']);
        if (!principal) return;
        if (!booking) {
          sendJson(res, 404, { error: 'Booking not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, booking.workspaceId, res)) return;

        if (method === 'POST' && action === 'confirm') {
          if (booking.status !== 'pending' && booking.status !== 'confirmed') {
            sendJson(res, 409, { error: `Cannot confirm booking in status "${booking.status}"`, code: 'INVALID_STATE' });
            return;
          }
          booking.status = 'confirmed';
          booking.updatedAt = new Date(getNowMs()).toISOString();
          audit(booking.workspaceId, principal.name, 'booking.confirmed', 'booking', booking.id, {});
          persist();
          await emitRealtimeAndWebhooks('booking.confirmed', sanitizeBookingForPublic(state, booking), booking.workspaceId);
          sendJson(res, 200, { booking });
          return;
        }

        if (method === 'POST' && action === 'decline') {
          const body = await readJsonBody(req);
          booking.status = 'declined';
          booking.cancelReason = String(body.reason || 'Declined by host').slice(0, 500);
          booking.sequence = Number(booking.sequence || 0) + 1;
          booking.updatedAt = new Date(getNowMs()).toISOString();
          audit(booking.workspaceId, principal.name, 'booking.declined', 'booking', booking.id, { reason: booking.cancelReason });
          persist();
          await emitRealtimeAndWebhooks('booking.declined', sanitizeBookingForPublic(state, booking), booking.workspaceId);
          sendJson(res, 200, { booking });
          return;
        }

        if (method === 'POST' && action === 'reschedule') {
          const body = await readJsonBody(req);
          const r = rescheduleBooking(state, booking, body, { nowMs: getNowMs(), actor: principal.name });
          if (!r.ok) {
            sendJson(res, r.status, { error: r.error, code: r.code });
            return;
          }
          audit(booking.workspaceId, principal.name, 'booking.rescheduled', 'booking', booking.id, {
            from: r.previous.startAt,
            to: booking.startAt
          });
          persist();
          await emitRealtimeAndWebhooks('booking.rescheduled', sanitizeBookingForPublic(state, booking), booking.workspaceId);
          sendJson(res, 200, { booking });
          return;
        }

        if (method === 'POST' && action === 'cancel') {
          const body = await readJsonBody(req);
          cancelBooking(state, booking, body.reason || 'Cancelled by host', { nowMs: getNowMs(), actor: principal.name });
          audit(booking.workspaceId, principal.name, 'booking.cancelled', 'booking', booking.id, { reason: booking.cancelReason });
          persist();
          await emitRealtimeAndWebhooks('booking.cancelled', sanitizeBookingForPublic(state, booking), booking.workspaceId);
          sendJson(res, 200, { booking });
          return;
        }

        if (method === 'PATCH' && action === 'attendance') {
          const body = await readJsonBody(req);
          if (body.attendanceStatus) {
            if (!['scheduled', 'completed', 'no_show'].includes(body.attendanceStatus)) {
              sendJson(res, 400, { error: 'attendanceStatus must be scheduled, completed, or no_show', code: 'VALIDATION_ERROR' });
              return;
            }
            booking.attendanceStatus = body.attendanceStatus;
          }
          if (body.internalHostNotes !== undefined) {
            booking.internalHostNotes = String(body.internalHostNotes).slice(0, 2000);
          }
          if (body.paymentStatus && ['free', 'unpaid', 'paid', 'refunded'].includes(body.paymentStatus)) {
            booking.paymentStatus = body.paymentStatus;
          }
          booking.updatedAt = new Date(getNowMs()).toISOString();
          audit(booking.workspaceId, principal.name, 'booking.attendance_updated', 'booking', booking.id, {
            attendanceStatus: booking.attendanceStatus,
            paymentStatus: booking.paymentStatus
          });
          persist();
          await emitRealtimeAndWebhooks(
            'booking.attendance_updated',
            sanitizeBookingForPublic(state, booking),
            booking.workspaceId
          );
          sendJson(res, 200, { booking });
          return;
        }

        if (method === 'POST' && action === 'revoke-link') {
          if (booking.manageTokenJti && !state.revokedJtis.includes(booking.manageTokenJti)) {
            state.revokedJtis.push(booking.manageTokenJti);
          }
          audit(booking.workspaceId, principal.name, 'booking.manage_link_revoked', 'booking', booking.id, {
            jti: booking.manageTokenJti
          });
          persist();
          sendJson(res, 200, { revoked: true, jti: booking.manageTokenJti });
          return;
        }
      }

      // --- Analytics & System Tick ---
      if (method === 'GET' && pathname === '/api/analytics') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        sendJson(res, 200, { analytics: computeWorkspaceAnalytics(state, wsId) });
        return;
      }

      if (method === 'POST' && pathname === '/api/system/tick') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const simNowMs = body.nowAt ? Date.parse(body.nowAt) : getNowMs();
        const effectiveNow = Number.isFinite(simNowMs) ? simNowMs : getNowMs();

        const beforeHolds = state.slotHolds.length;
        state.slotHolds = state.slotHolds.filter((h) => Date.parse(h.expiresAt) > effectiveNow);
        const expiredHolds = beforeHolds - state.slotHolds.length;

        const due = findDueReminders(state, effectiveNow);
        const dispatchedReminders = [];
        for (const item of due) {
          item.booking.remindersSent = item.booking.remindersSent || [];
          item.booking.remindersSent.push(item.reminderKey);
          const payload = {
            ...sanitizeBookingForPublic(state, item.booking),
            reminderOffsetMinutes: item.offsetMinutes
          };
          await emitRealtimeAndWebhooks('booking.reminder_due', payload, item.booking.workspaceId);
          dispatchedReminders.push({ bookingId: item.booking.id, reminderKey: item.reminderKey });
        }

        audit(principal.workspaceId, principal.name, 'system.tick', 'system', null, {
          expiredHolds,
          remindersDispatched: dispatchedReminders.length
        });
        persist();
        sendJson(res, 200, {
          tickAt: new Date(effectiveNow).toISOString(),
          expiredHolds,
          remindersDispatched: dispatchedReminders.length,
          reminders: dispatchedReminders
        });
        return;
      }

      // --- Client Schedule Portal Tokens & JTI Revocation ---
      if (method === 'POST' && pathname === '/api/portal-tokens') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(principal.workspaceId || body.workspaceId);
        if (!ws) {
          sendJson(res, 404, { error: 'Workspace not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, ws.id, res)) return;
        const ttlSeconds = Math.min(86400 * 365, Math.max(300, Number(body.ttlSeconds || 86400 * 30)));
        const signed = signToken(
          { typ: 'client_portal', workspaceId: ws.id, label: String(body.label || 'Client Schedule Portal').slice(0, 80) },
          state.config.signingSecret,
          { prefix: 'cf_prt', ttlSeconds, nowMs: getNowMs() }
        );
        audit(ws.id, principal.name, 'portal_token.issued', 'portal_token', signed.jti, { ttlSeconds });
        persist();
        sendJson(res, 201, {
          token: signed.token,
          jti: signed.jti,
          expiresAt: new Date(signed.exp * 1000).toISOString(),
          portalUrl: `/portal?portalToken=${encodeURIComponent(signed.token)}`
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal-tokens/revoke') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) {
          sendJson(res, 400, { error: 'jti is required', code: 'VALIDATION_ERROR' });
          return;
        }
        if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
        audit(principal.workspaceId, principal.name, 'portal_token.revoked', 'portal_token', jti, {});
        persist();
        sendJson(res, 200, { revoked: true, jti });
        return;
      }

      // --- Scoped RBAC API Keys ---
      if (method === 'GET' && pathname === '/api/api-keys') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const keys = (principal.workspaceId
          ? state.apiKeys.filter((k) => k.workspaceId === principal.workspaceId)
          : state.apiKeys
        ).map(({ keyHash, ...rest }) => rest);
        sendJson(res, 200, { apiKeys: keys });
        return;
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const role = ['admin', 'host', 'public', 'observer'].includes(body.role) ? body.role : 'observer';
        const targetWsId = principal.workspaceId || body.workspaceId || null;
        const prefixMap = { admin: 'cf_adm', host: 'cf_hst', public: 'cf_pub', observer: 'cf_obs' };
        const plainKey = `${prefixMap[role]}_${crypto.randomBytes(18).toString('hex')}`;
        const keyRecord = {
          id: generateId('key', 6),
          name: String(body.name || `${role} key`).trim(),
          role,
          prefix: plainKey.slice(0, 14),
          keyHash: sha256Hex(plainKey),
          workspaceId: targetWsId,
          hostId: body.hostId || null,
          revoked: false,
          createdAt: new Date(getNowMs()).toISOString()
        };
        state.apiKeys.push(keyRecord);
        audit(targetWsId, principal.name, 'api_key.created', 'api_key', keyRecord.id, { role, workspaceId: targetWsId });
        persist();
        const { keyHash, ...safeMeta } = keyRecord;
        sendJson(res, 201, { apiKey: safeMeta, secretKey: plainKey });
        return;
      }

      const keyRevokeMatch = pathname.match(/^\/api\/api-keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && keyRevokeMatch) {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const keyObj = state.apiKeys.find((k) => k.id === decodeURIComponent(keyRevokeMatch[1]));
        if (!keyObj) {
          sendJson(res, 404, { error: 'API key not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, keyObj.workspaceId, res)) return;
        keyObj.revoked = true;
        audit(keyObj.workspaceId, principal.name, 'api_key.revoked', 'api_key', keyObj.id, {});
        persist();
        sendJson(res, 200, { revoked: true, id: keyObj.id });
        return;
      }

      // --- Webhooks & Delivery Replay ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const list = (wsId ? state.webhooks.filter((w) => !w.workspaceId || w.workspaceId === wsId) : state.webhooks)
          .map(({ secret, previousSecret, ...rest }) => ({
            ...rest,
            secretPreview: `${String(secret).slice(0, 10)}...`,
            hasPreviousSecret: Boolean(previousSecret)
          }));
        sendJson(res, 200, { webhooks: list, supportedEvents: WEBHOOK_EVENTS });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const allowLoop = Boolean(allowLoopbackWebhooks || state.config.allowLoopbackWebhooks);
        const ssrf = assertSafeWebhookUrl(body.url, { allowLoopback: allowLoop });
        if (!ssrf.safe) {
          sendJson(res, 400, { error: ssrf.error, code: 'SSRF_BLOCKED' });
          return;
        }
        const secret = body.secret ? String(body.secret) : `whsec_${crypto.randomBytes(20).toString('hex')}`;
        const wh = {
          id: generateId('wh', 6),
          workspaceId: principal.workspaceId || body.workspaceId || null,
          name: String(body.name || 'Webhook Endpoint').trim(),
          url: ssrf.url,
          format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ['*'],
          secret,
          previousSecret: null,
          enabled: body.enabled !== false,
          createdAt: new Date(getNowMs()).toISOString()
        };
        state.webhooks.push(wh);
        audit(wh.workspaceId, principal.name, 'webhook.created', 'webhook', wh.id, { url: wh.url, format: wh.format });
        persist();
        sendJson(res, 201, { webhook: wh });
        return;
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const wh = state.webhooks.find((w) => w.id === decodeURIComponent(whRotateMatch[1]));
        if (!wh) {
          sendJson(res, 404, { error: 'Webhook not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, wh.workspaceId, res)) return;
        wh.previousSecret = wh.secret;
        wh.secret = `whsec_${crypto.randomBytes(20).toString('hex')}`;
        audit(wh.workspaceId, principal.name, 'webhook.secret_rotated', 'webhook', wh.id, {});
        persist();
        sendJson(res, 200, { id: wh.id, secret: wh.secret, hasPreviousSecret: true });
        return;
      }

      const whIdMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whIdMatch) {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const wh = state.webhooks.find((w) => w.id === decodeURIComponent(whIdMatch[1]));
        if (!wh) {
          sendJson(res, 404, { error: 'Webhook not found', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, wh.workspaceId, res)) return;
        state.webhooks = state.webhooks.filter((w) => w.id !== wh.id);
        audit(wh.workspaceId, principal.name, 'webhook.deleted', 'webhook', wh.id, {});
        persist();
        sendJson(res, 200, { deleted: true, id: wh.id });
        return;
      }

      if (method === 'GET' && pathname === '/api/webhook-deliveries') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const list = wsId
          ? state.webhookDeliveries.filter((d) => !d.workspaceId || d.workspaceId === wsId)
          : state.webhookDeliveries;
        sendJson(res, 200, { deliveries: [...list].reverse().slice(0, 100) });
        return;
      }

      const whReplayMatch = pathname.match(/^\/api\/webhook-deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const orig = state.webhookDeliveries.find((d) => d.id === decodeURIComponent(whReplayMatch[1]));
        if (!orig) {
          sendJson(res, 404, { error: 'Delivery record not found', code: 'NOT_FOUND' });
          return;
        }
        const ep = state.webhooks.find((w) => w.id === orig.webhookId);
        if (!ep) {
          sendJson(res, 404, { error: 'Original webhook endpoint no longer exists', code: 'NOT_FOUND' });
          return;
        }
        if (!enforceWorkspaceScope(principal, ep.workspaceId, res)) return;
        const replayed = await dispatchWebhookToEndpoint(state, ep, orig.event, orig.payload, {
          allowLoopback: Boolean(allowLoopbackWebhooks || state.config.allowLoopbackWebhooks),
          workspaceId: orig.workspaceId,
          replayOf: orig.id
        });
        audit(orig.workspaceId, principal.name, 'webhook.replayed', 'webhook_delivery', replayed.id, { replayOf: orig.id });
        persist();
        sendJson(res, 200, { delivery: replayed });
        return;
      }

      // --- Audit Chain ---
      if (method === 'GET' && pathname === '/api/audit') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const entries = wsId
          ? state.auditLog.filter((a) => !a.workspaceId || a.workspaceId === wsId)
          : state.auditLog;
        sendJson(res, 200, { entries: [...entries].reverse().slice(0, 150), total: entries.length });
        return;
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'observer']);
        if (!principal) return;
        sendJson(res, 200, { verification: verifyAuditChain(state.auditLog) });
        return;
      }

      // --- Exports (CSV, HTML A4, Forensic JSON) ---
      if (method === 'GET' && pathname === '/api/exports/bookings.csv') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const buf = exportBookingsCsvBuffer(state, wsId);
        sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="calforge-bookings.csv"'
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/utilization.csv') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const buf = exportUtilizationCsvBuffer(state, wsId);
        sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="calforge-utilization.csv"'
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/report.html') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'host', 'observer']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        const html = renderExecutiveReportHtml(state, wsId);
        sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8', {
          'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'"
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const wsId = principal.workspaceId || urlObj.searchParams.get('workspaceId') || null;
        sendJson(res, 200, buildForensicBundle(state, wsId));
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' }, corsHeaders);
    } catch (err) {
      const status = err.status || 500;
      sendJson(res, status, { error: err.message || 'Internal server error', code: err.code || 'INTERNAL_ERROR' }, corsHeaders);
    }
  }

  const server = http.createServer(handleRequest);

  return {
    server,
    state,
    sseHub,
    persist,
    start(port = 0, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.removeListener('error', reject);
          const addr = server.address();
          resolve({
            host,
            port: addr.port,
            baseUrl: `http://${host}:${addr.port}`
          });
        });
      });
    },
    stop() {
      sseHub.closeAll();
      server.closeAllConnections?.();
      return new Promise((resolve) => server.close(() => resolve()));
    }
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const port = Number(process.env.PORT || 3024);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.CALFORGE_DATA_FILE || path.resolve(__dirname, '..', 'data', 'calforge-state.json');
  const app = createCalForgeApp({ dataFile });
  app.start(port, host).then(({ baseUrl }) => {
    console.log(`[CalForge] Scheduling Studio running at ${baseUrl}`);
    console.log(`[CalForge] Client Booking Portal: ${baseUrl}/portal`);
  });
}
