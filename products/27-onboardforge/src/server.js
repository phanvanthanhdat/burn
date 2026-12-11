'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicJsonStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createSeedState } = require('./seed');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  hashPin,
  verifyPin,
  generateApiKey,
  signToken,
  verifyToken,
  generateEd25519Keypair,
  verifyMilestoneCertificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  validateTaskDag,
  computeCriticalPath,
  cascadeDueDates,
  addBusinessDays
} = require('./schedule-engine');
const {
  normalizePlaybookInput,
  clonePlaybook,
  instantiatePlanFromPlaybook
} = require('./playbook-engine');
const {
  updateTaskStatus,
  submitTaskIntake,
  addTaskComment,
  signOffMilestone,
  transitionPlanStatus,
  reorderPlanTasks,
  serializePlanForClientPortal
} = require('./plan-engine');
const { evaluatePlanHealth, runOverdueNudgeTick } = require('./health-engine');
const { computePortfolioAnalytics } = require('./analytics-engine');
const {
  dispatchWebhookEvent,
  replayWebhookDelivery,
  rotateWebhookSecret
} = require('./webhook-engine');
const {
  exportPlansCsv,
  exportTasksCsv,
  exportSignOffsCsv,
  renderPlanPackHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(body);
}

function sendBuffer(res, statusCode, buffer, contentType, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(buffer);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        const parsed = JSON.parse(raw);
        resolve(sanitizeObject(parsed));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function createApp(options = {}) {
  const dataFile = options.dataFile === undefined ? path.join(__dirname, '..', 'data', 'onboardforge.json') : options.dataFile;
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicJsonStore(dataFile, createSeedState);
  const state = store.load();
  const sseHub = new SseHub();

  function save() {
    store.save();
  }

  function extractApiKeyRaw(req, urlObj) {
    const headerKey = req.headers['x-api-key'];
    if (headerKey) return String(headerKey).trim();
    const auth = req.headers.authorization;
    if (auth && String(auth).startsWith('Bearer ')) {
      return String(auth).slice(7).trim();
    }
    if (urlObj.searchParams.get('apiKey')) {
      return String(urlObj.searchParams.get('apiKey')).trim();
    }
    return '';
  }

  function authenticateApiKey(req, urlObj, allowedRoles = ['admin', 'csm', 'observer']) {
    const raw = extractApiKeyRaw(req, urlObj);
    if (!raw) {
      throw Object.assign(new Error('Missing API key'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    const hash = sha256Hex(raw);
    const keyRec = (state.apiKeys || []).find((k) => k.hash === hash && !k.revoked);
    if (!keyRec) {
      throw Object.assign(new Error('Invalid or revoked API key'), { statusCode: 401, code: 'INVALID_API_KEY' });
    }
    if (!allowedRoles.includes(keyRec.role)) {
      throw Object.assign(new Error(`Role '${keyRec.role}' is not permitted for this operation`), {
        statusCode: 403,
        code: 'FORBIDDEN_ROLE'
      });
    }
    return keyRec;
  }

  function assertWorkspaceAccess(keyRec, workspaceId) {
    if (keyRec.workspaceId && workspaceId && keyRec.workspaceId !== workspaceId) {
      throw Object.assign(new Error('API key is not authorized for this workspace'), {
        statusCode: 403,
        code: 'WORKSPACE_SCOPE_FORBIDDEN'
      });
    }
  }

  function resolveWorkspaceFilter(keyRec, requestedWsId) {
    if (keyRec.workspaceId) {
      if (requestedWsId && requestedWsId !== keyRec.workspaceId) {
        throw Object.assign(new Error('Cross-workspace query forbidden for scoped API key'), {
          statusCode: 403,
          code: 'WORKSPACE_SCOPE_FORBIDDEN'
        });
      }
      return keyRec.workspaceId;
    }
    return requestedWsId || null;
  }

  function extractPortalToken(req, urlObj) {
    const hdr = req.headers['x-portal-token'];
    if (hdr) return String(hdr).trim();
    const auth = req.headers.authorization;
    if (auth && String(auth).startsWith('Bearer ')) return String(auth).slice(7).trim();
    const q = urlObj.searchParams.get('token');
    return q ? String(q).trim() : '';
  }

  function authenticatePortalToken(req, urlObj, requireUnlocked = true) {
    const rawToken = extractPortalToken(req, urlObj);
    const check = verifyToken(rawToken, state.meta.portalSecret, state.revokedPortalJtis || []);
    if (!check.valid) {
      throw Object.assign(new Error(check.error || 'Invalid portal token'), {
        statusCode: 401,
        code: check.code || 'TOKEN_INVALID'
      });
    }
    if (check.payload.scope !== 'client_portal') {
      throw Object.assign(new Error('Invalid token scope'), { statusCode: 403, code: 'INVALID_SCOPE' });
    }
    const plan = (state.plans || []).find((p) => p.id === check.payload.planId);
    if (!plan) {
      throw Object.assign(new Error('Onboarding plan not found'), { statusCode: 404, code: 'PLAN_NOT_FOUND' });
    }
    const workspace = (state.workspaces || []).find((w) => w.id === plan.workspaceId) || {};
    if (requireUnlocked && plan.portalPinEnabled && !check.payload.pinVerified) {
      throw Object.assign(new Error('Portal PIN verification required'), {
        statusCode: 403,
        code: 'PIN_REQUIRED',
        pinRequired: true
      });
    }
    return { tokenPayload: check.payload, plan, workspace };
  }

  function enrichPlan(plan) {
    const ws = (state.workspaces || []).find((w) => w.id === plan.workspaceId) || {};
    const health = evaluatePlanHealth(plan, ws);
    const cpm = computeCriticalPath(plan, ws);
    const signOffs = (state.signOffs || []).filter((s) => s.planId === plan.id);
    return {
      ...plan,
      portalPinHash: undefined,
      health,
      cpm,
      signOffs
    };
  }

  async function emitEvent(eventName, payload, workspaceId) {
    sseHub.broadcast(eventName, payload, workspaceId);
    await dispatchWebhookEvent(state, eventName, payload, {
      workspaceId,
      allowLocalhostWebhooks
    });
  }

  function serveStatic(res, relPath) {
    const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
    const fullPath = path.join(PUBLIC_DIR, safePath);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    const content = fs.readFileSync(fullPath);
    sendBuffer(res, 200, content, MIME_TYPES[ext] || 'application/octet-stream');
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-Portal-Token');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // Static UI routes
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && (pathname === '/app.js' || pathname === '/portal.js' || pathname === '/styles.css')) {
        return serveStatic(res, pathname.slice(1));
      }

      // Public Health & JWKS
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'OnboardForge',
          version: state.meta.version,
          plans: (state.plans || []).length,
          playbooks: (state.playbooks || []).length,
          ts: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/onboardforge-keys.json') {
        return sendJson(res, 200, {
          keys: (state.signingKeys || []).map((k) => ({
            ...k.publicJwk,
            status: k.status,
            fingerprint: k.fingerprint,
            createdAt: k.createdAt
          }))
        });
      }

      // 1-Line Shadow-DOM Embeddable Widget JS
      const widgetMatch = pathname.match(/^\/widget\/([a-zA-Z0-9_-]+)\.js$/);
      if (method === 'GET' && widgetMatch) {
        const wsKey = widgetMatch[1];
        const ws = (state.workspaces || []).find((w) => w.key === wsKey || w.id === wsKey);
        if (!ws) {
          return sendJson(res, 404, { error: 'Workspace widget not found', code: 'WORKSPACE_NOT_FOUND' });
        }
        const widgetSrcPath = path.join(PUBLIC_DIR, 'widget.js');
        const template = fs.readFileSync(widgetSrcPath, 'utf8');
        const origin = `http://${req.headers.host || 'localhost'}`;
        const hydrated = template
          .replace(/__ONBOARDFORGE_BASE_URL__/g, JSON.stringify(origin))
          .replace(/__ONBOARDFORGE_WORKSPACE_KEY__/g, JSON.stringify(ws.key))
          .replace(/__ONBOARDFORGE_WORKSPACE_NAME__/g, JSON.stringify(ws.name))
          .replace(/__ONBOARDFORGE_BRAND_COLOR__/g, JSON.stringify(ws.brandColor || '#4f46e5'));
        return sendBuffer(res, 200, Buffer.from(hydrated, 'utf8'), 'application/javascript; charset=utf-8', {
          'Cache-Control': 'public, max-age=60'
        });
      }

      // Public Zero-Leakage Widget Preview Endpoint
      const widgetPreviewMatch = pathname.match(/^\/api\/widget\/([a-zA-Z0-9_-]+)\/preview$/);
      if (method === 'GET' && widgetPreviewMatch) {
        const wsKey = widgetPreviewMatch[1];
        const ws = (state.workspaces || []).find((w) => w.key === wsKey || w.id === wsKey);
        if (!ws) {
          return sendJson(res, 404, { error: 'Workspace not found', code: 'WORKSPACE_NOT_FOUND' });
        }
        const rawPortalToken = extractPortalToken(req, urlObj);
        if (rawPortalToken) {
          const check = verifyToken(rawPortalToken, state.meta.portalSecret, state.revokedPortalJtis || []);
          if (!check.valid || check.payload.scope !== 'client_portal') {
            return sendJson(res, 401, { error: 'Invalid portal token', code: check.code || 'TOKEN_INVALID' });
          }
          const plan = (state.plans || []).find((p) => p.id === check.payload.planId && p.workspaceId === ws.id);
          if (!plan) return sendJson(res, 404, { error: 'Plan not found', code: 'PLAN_NOT_FOUND' });
          if (plan.portalPinEnabled && !check.payload.pinVerified) {
            return sendJson(res, 200, {
              workspace: { key: ws.key, name: ws.name, brandColor: ws.brandColor },
              pinRequired: true,
              planTitle: plan.title,
              clientName: plan.clientName
            });
          }
          return sendJson(res, 200, {
            workspace: { key: ws.key, name: ws.name, brandColor: ws.brandColor },
            pinRequired: false,
            plan: serializePlanForClientPortal(state, plan, ws)
          });
        }
        const activeCount = (state.plans || []).filter((p) => p.workspaceId === ws.id && p.status !== 'archived').length;
        return sendJson(res, 200, {
          workspace: { key: ws.key, name: ws.name, brandColor: ws.brandColor, supportEmail: ws.supportEmail },
          activeOnboardingCount: activeCount,
          pinRequired: false,
          plan: null
        });
      }

      // Prometheus Metrics
      if (method === 'GET' && pathname === '/metrics') {
        authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const text = renderPrometheusMetrics(state);
        return sendBuffer(res, 200, Buffer.from(text, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsId = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const planId = urlObj.searchParams.get('planId') || null;
        sseHub.addClient(res, { workspaceId: wsId, planId });
        return;
      }

      // Demo Bootstrap Info (convenience for local Studio UI)
      if (method === 'GET' && pathname === '/api/bootstrap') {
        const adminKey = (state.apiKeys || []).find((k) => k.id === 'key_demo_admin' && !k.revoked);
        return sendJson(res, 200, {
          product: 'OnboardForge',
          version: state.meta.version,
          demoAdminKey: adminKey ? adminKey.demoRaw : null,
          workspaces: (state.workspaces || []).map((w) => ({ id: w.id, key: w.key, name: w.name, brandColor: w.brandColor }))
        });
      }

      // ============================================================
      // ZERO-LEAKAGE CLIENT IMPLEMENTATION HUB PORTAL ROUTES
      // ============================================================
      if (method === 'GET' && pathname === '/api/portal/plan') {
        const { tokenPayload, plan, workspace } = authenticatePortalToken(req, urlObj, false);
        if (plan.portalPinEnabled && !tokenPayload.pinVerified) {
          return sendJson(res, 200, {
            pinRequired: true,
            planId: plan.id,
            title: plan.title,
            clientName: plan.clientName,
            workspace: { name: workspace.name, brandColor: workspace.brandColor }
          });
        }
        return sendJson(res, 200, {
          pinRequired: false,
          plan: serializePlanForClientPortal(state, plan, workspace)
        });
      }

      if (method === 'POST' && pathname === '/api/portal/unlock') {
        const { tokenPayload, plan, workspace } = authenticatePortalToken(req, urlObj, false);
        const body = await readJsonBody(req);
        if (!plan.portalPinEnabled || !plan.portalPinHash) {
          return sendJson(res, 200, { unlocked: true, plan: serializePlanForClientPortal(state, plan, workspace) });
        }
        if (!verifyPin(body.pin, plan.portalPinHash)) {
          return sendJson(res, 403, { error: 'Invalid access PIN', code: 'INVALID_PIN' });
        }
        const ttl = Math.max(300, (tokenPayload.exp || 0) - Math.floor(Date.now() / 1000));
        const unlocked = signToken(
          {
            scope: 'client_portal',
            planId: plan.id,
            workspaceId: plan.workspaceId,
            clientName: plan.clientName,
            clientEmail: tokenPayload.clientEmail || plan.clientContactEmail,
            pinVerified: true,
            jti: tokenPayload.jti
          },
          state.meta.portalSecret,
          ttl
        );
        plan.lastClientActivityAt = new Date().toISOString();
        appendAudit(state, {
          workspaceId: plan.workspaceId,
          actor: `client:${plan.clientContactEmail || plan.clientName}`,
          action: 'portal.pin_unlocked',
          resourceType: 'plan',
          resourceId: plan.id
        });
        save();
        return sendJson(res, 200, {
          unlocked: true,
          token: unlocked.token,
          plan: serializePlanForClientPortal(state, plan, workspace)
        });
      }

      const portalTaskMatch = pathname.match(/^\/api\/portal\/tasks\/([^/]+)$/);
      if (method === 'PATCH' && portalTaskMatch) {
        const { plan, workspace } = authenticatePortalToken(req, urlObj, true);
        const taskId = decodeURIComponent(portalTaskMatch[1]);
        const target = (plan.tasks || []).find((t) => t.id === taskId && t.isClientVisible !== false);
        if (!target) {
          return sendJson(res, 404, { error: 'Task not found', code: 'TASK_NOT_FOUND' });
        }
        const body = await readJsonBody(req);
        const result = updateTaskStatus(plan, taskId, body, {
          actor: `client:${plan.clientContactEmail || plan.clientName}`,
          isClientActor: true,
          allowOverride: false,
          workspace
        });
        appendAudit(state, {
          workspaceId: plan.workspaceId,
          actor: `client:${plan.clientContactEmail || plan.clientName}`,
          action: 'portal.task_updated',
          resourceType: 'task',
          resourceId: taskId,
          details: { planId: plan.id, status: result.task.status }
        });
        save();
        await emitEvent('task.updated', { planId: plan.id, taskId, status: result.task.status, actor: 'client' }, plan.workspaceId);
        return sendJson(res, 200, { plan: serializePlanForClientPortal(state, plan, workspace) });
      }

      const portalIntakeMatch = pathname.match(/^\/api\/portal\/tasks\/([^/]+)\/intake$/);
      if (method === 'POST' && portalIntakeMatch) {
        const { plan, workspace } = authenticatePortalToken(req, urlObj, true);
        const taskId = decodeURIComponent(portalIntakeMatch[1]);
        const target = (plan.tasks || []).find((t) => t.id === taskId && t.isClientVisible !== false);
        if (!target) {
          return sendJson(res, 404, { error: 'Task not found', code: 'TASK_NOT_FOUND' });
        }
        const body = await readJsonBody(req);
        submitTaskIntake(plan, taskId, body.values || body, {
          actor: `client:${plan.clientContactEmail || plan.clientName}`,
          isClientActor: true,
          autoComplete: body.autoComplete !== false
        });
        appendAudit(state, {
          workspaceId: plan.workspaceId,
          actor: `client:${plan.clientContactEmail || plan.clientName}`,
          action: 'portal.intake_submitted',
          resourceType: 'task',
          resourceId: taskId,
          details: { planId: plan.id }
        });
        save();
        await emitEvent('task.intake_submitted', { planId: plan.id, taskId, clientName: plan.clientName }, plan.workspaceId);
        return sendJson(res, 200, { plan: serializePlanForClientPortal(state, plan, workspace) });
      }

      const portalCommentMatch = pathname.match(/^\/api\/portal\/tasks\/([^/]+)\/comments$/);
      if (method === 'POST' && portalCommentMatch) {
        const { plan, workspace } = authenticatePortalToken(req, urlObj, true);
        const taskId = decodeURIComponent(portalCommentMatch[1]);
        const target = (plan.tasks || []).find((t) => t.id === taskId && t.isClientVisible !== false);
        if (!target) {
          return sendJson(res, 404, { error: 'Task not found', code: 'TASK_NOT_FOUND' });
        }
        const body = await readJsonBody(req);
        const comment = addTaskComment(plan, taskId, body, {
          actor: body.authorName || plan.clientContactName || 'Client',
          isClientActor: true
        });
        appendAudit(state, {
          workspaceId: plan.workspaceId,
          actor: `client:${plan.clientContactEmail || plan.clientName}`,
          action: 'portal.comment_added',
          resourceType: 'task',
          resourceId: taskId,
          details: { planId: plan.id, commentId: comment.id }
        });
        save();
        await emitEvent('task.comment_added', { planId: plan.id, taskId, commentId: comment.id, visibility: 'public' }, plan.workspaceId);
        return sendJson(res, 201, { comment, plan: serializePlanForClientPortal(state, plan, workspace) });
      }

      const portalSignOffMatch = pathname.match(/^\/api\/portal\/milestones\/([^/]+)\/signoff$/);
      if (method === 'POST' && portalSignOffMatch) {
        const { plan, workspace } = authenticatePortalToken(req, urlObj, true);
        const milestoneId = decodeURIComponent(portalSignOffMatch[1]);
        const body = await readJsonBody(req);
        const record = signOffMilestone(state, plan, milestoneId, body, {
          ipAddress: req.socket.remoteAddress || '127.0.0.1',
          userAgent: req.headers['user-agent'] || ''
        });
        appendAudit(state, {
          workspaceId: plan.workspaceId,
          actor: `client:${record.signerEmail}`,
          action: 'milestone.signed_off',
          resourceType: 'milestone',
          resourceId: milestoneId,
          details: { planId: plan.id, signOffId: record.id, kid: record.kid }
        });
        save();
        await emitEvent(
          'milestone.signed_off',
          { planId: plan.id, clientName: plan.clientName, milestoneId, milestoneTitle: record.milestoneTitle, signOffId: record.id, signerName: record.signerName },
          plan.workspaceId
        );
        return sendJson(res, 201, { signOff: record, plan: serializePlanForClientPortal(state, plan, workspace) });
      }

      if (method === 'GET' && pathname === '/api/portal/pack.html') {
        const { plan, workspace } = authenticatePortalToken(req, urlObj, true);
        const html = renderPlanPackHtml(state, plan, workspace, { clientSafe: true });
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      // ============================================================
      // AUTHENTICATED MANAGEMENT & OPERATIONS STUDIO API ROUTES
      // ============================================================

      // Workspaces
      if (method === 'GET' && pathname === '/api/workspaces') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer', 'public']);
        const list = (state.workspaces || []).filter((w) => !keyRec.workspaceId || w.id === keyRec.workspaceId);
        return sendJson(res, 200, { workspaces: list });
      }

      if (method === 'POST' && pathname === '/api/workspaces') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin']);
        if (keyRec.workspaceId) {
          throw Object.assign(new Error('Workspace-scoped key cannot create new workspaces'), { statusCode: 403, code: 'FORBIDDEN_ROLE' });
        }
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) throw Object.assign(new Error('Workspace name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
        const keySlug = String(body.key || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''));
        const ws = {
          id: randomId('ws'),
          key: keySlug,
          name,
          brandColor: String(body.brandColor || '#4f46e5'),
          supportEmail: String(body.supportEmail || 'onboarding@onboardforge.io'),
          businessDays: Array.isArray(body.businessDays) ? body.businessDays.map(Number) : [1, 2, 3, 4, 5],
          holidays: Array.isArray(body.holidays) ? body.holidays.map(String) : [],
          stalledDaysThreshold: Math.max(1, Number(body.stalledDaysThreshold || 5)),
          createdAt: new Date().toISOString()
        };
        state.workspaces.push(ws);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: `key:${keyRec.id}`,
          action: 'workspace.created',
          resourceType: 'workspace',
          resourceId: ws.id,
          details: { name: ws.name, key: ws.key }
        });
        save();
        return sendJson(res, 201, { workspace: ws });
      }

      // Playbooks
      if (method === 'GET' && pathname === '/api/playbooks') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const list = (state.playbooks || []).filter((pb) => !wsFilter || pb.workspaceId === wsFilter);
        return sendJson(res, 200, { playbooks: list });
      }

      if (method === 'POST' && pathname === '/api/playbooks') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const body = await readJsonBody(req);
        const wsId = body.workspaceId || keyRec.workspaceId || state.workspaces[0]?.id;
        assertWorkspaceAccess(keyRec, wsId);
        const pb = normalizePlaybookInput(body, wsId, null);
        state.playbooks.push(pb);
        appendAudit(state, {
          workspaceId: wsId,
          actor: `key:${keyRec.id}`,
          action: 'playbook.created',
          resourceType: 'playbook',
          resourceId: pb.id,
          details: { name: pb.name, version: pb.version, taskCount: pb.tasks.length }
        });
        save();
        return sendJson(res, 201, { playbook: pb });
      }

      const pbCloneMatch = pathname.match(/^\/api\/playbooks\/([^/]+)\/clone$/);
      if (method === 'POST' && pbCloneMatch) {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const pbId = decodeURIComponent(pbCloneMatch[1]);
        const existing = (state.playbooks || []).find((p) => p.id === pbId);
        if (!existing) return sendJson(res, 404, { error: 'Playbook not found', code: 'PLAYBOOK_NOT_FOUND' });
        assertWorkspaceAccess(keyRec, existing.workspaceId);
        const body = await readJsonBody(req);
        const cloned = clonePlaybook(existing, body.name);
        state.playbooks.push(cloned);
        appendAudit(state, {
          workspaceId: cloned.workspaceId,
          actor: `key:${keyRec.id}`,
          action: 'playbook.cloned',
          resourceType: 'playbook',
          resourceId: cloned.id,
          details: { sourceId: existing.id, name: cloned.name }
        });
        save();
        return sendJson(res, 201, { playbook: cloned });
      }

      const pbMatch = pathname.match(/^\/api\/playbooks\/([^/]+)$/);
      if (pbMatch) {
        const pbId = decodeURIComponent(pbMatch[1]);
        const idx = (state.playbooks || []).findIndex((p) => p.id === pbId);
        if (idx === -1) return sendJson(res, 404, { error: 'Playbook not found', code: 'PLAYBOOK_NOT_FOUND' });
        const existing = state.playbooks[idx];

        if (method === 'PUT') {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, existing.workspaceId);
          const body = await readJsonBody(req);
          const updated = normalizePlaybookInput(body, existing.workspaceId, existing);
          state.playbooks[idx] = updated;
          appendAudit(state, {
            workspaceId: updated.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'playbook.updated',
            resourceType: 'playbook',
            resourceId: updated.id,
            details: { version: updated.version, name: updated.name }
          });
          save();
          return sendJson(res, 200, { playbook: updated });
        }

        if (method === 'DELETE') {
          const keyRec = authenticateApiKey(req, urlObj, ['admin']);
          assertWorkspaceAccess(keyRec, existing.workspaceId);
          state.playbooks.splice(idx, 1);
          appendAudit(state, {
            workspaceId: existing.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'playbook.deleted',
            resourceType: 'playbook',
            resourceId: existing.id
          });
          save();
          return sendJson(res, 200, { deleted: true, id: existing.id });
        }
      }

      // Plans Collection
      if (method === 'GET' && pathname === '/api/plans') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const statusFilter = urlObj.searchParams.get('status') || null;
        const list = (state.plans || [])
          .filter((p) => (!wsFilter || p.workspaceId === wsFilter) && (!statusFilter || p.status === statusFilter))
          .map(enrichPlan);
        return sendJson(res, 200, { plans: list });
      }

      if (method === 'POST' && pathname === '/api/plans') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const body = await readJsonBody(req);
        const pb = (state.playbooks || []).find((p) => p.id === body.playbookId);
        if (!pb) {
          return sendJson(res, 404, { error: 'Playbook not found', code: 'PLAYBOOK_NOT_FOUND' });
        }
        assertWorkspaceAccess(keyRec, pb.workspaceId);
        const ws = (state.workspaces || []).find((w) => w.id === pb.workspaceId);
        const plan = instantiatePlanFromPlaybook(pb, body, ws);
        if (body.portalPin) {
          plan.portalPinEnabled = true;
          plan.portalPinHash = hashPin(String(body.portalPin));
        }
        state.plans.unshift(plan);
        appendAudit(state, {
          workspaceId: plan.workspaceId,
          actor: `key:${keyRec.id}`,
          action: 'plan.created',
          resourceType: 'plan',
          resourceId: plan.id,
          details: { clientName: plan.clientName, playbookId: pb.id, arrCents: plan.arrCents }
        });
        save();
        await emitEvent('plan.created', { planId: plan.id, clientName: plan.clientName, title: plan.title }, plan.workspaceId);
        return sendJson(res, 201, { plan: enrichPlan(plan) });
      }

      // Portal Token Revocation (admin/csm)
      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const body = await readJsonBody(req);
        let jti = body.jti;
        let workspaceId = keyRec.workspaceId || null;
        if (!jti && body.token) {
          const verified = verifyToken(body.token, state.meta.portalSecret, []);
          if (!verified.valid) return sendJson(res, 400, { error: 'Invalid token to revoke', code: verified.code });
          jti = verified.payload.jti;
          workspaceId = verified.payload.workspaceId;
        }
        if (!jti) return sendJson(res, 400, { error: 'jti or token is required', code: 'VALIDATION_ERROR' });
        assertWorkspaceAccess(keyRec, workspaceId);
        if (!Array.isArray(state.revokedPortalJtis)) state.revokedPortalJtis = [];
        if (!state.revokedPortalJtis.includes(jti)) state.revokedPortalJtis.push(jti);
        appendAudit(state, {
          workspaceId,
          actor: `key:${keyRec.id}`,
          action: 'portal.token_revoked',
          resourceType: 'portal_token',
          resourceId: jti
        });
        save();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Single Plan & Sub-Resources
      const planSubMatch = pathname.match(/^\/api\/plans\/([^/]+)(?:\/(.*))?$/);
      if (planSubMatch) {
        const planId = decodeURIComponent(planSubMatch[1]);
        const subPath = planSubMatch[2] || '';
        const plan = (state.plans || []).find((p) => p.id === planId);
        if (!plan) return sendJson(res, 404, { error: 'Plan not found', code: 'PLAN_NOT_FOUND' });
        const ws = (state.workspaces || []).find((w) => w.id === plan.workspaceId) || {};

        if (method === 'GET' && subPath === '') {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          return sendJson(res, 200, { plan: enrichPlan(plan) });
        }

        if (method === 'PATCH' && subPath === '') {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const body = await readJsonBody(req);
          if (body.status) transitionPlanStatus(plan, body.status);
          if (typeof body.title === 'string') plan.title = body.title.trim() || plan.title;
          if (typeof body.csmName === 'string') plan.csmName = body.csmName.trim();
          if (typeof body.csmEmail === 'string') plan.csmEmail = body.csmEmail.trim().toLowerCase();
          if (typeof body.targetGoLiveDate === 'string') plan.targetGoLiveDate = body.targetGoLiveDate.slice(0, 10);
          if (typeof body.internalNotes === 'string') plan.internalNotes = body.internalNotes;
          if (body.arrCents !== undefined) plan.arrCents = Math.max(0, Math.trunc(Number(body.arrCents)));
          if (body.portalPin === null) {
            plan.portalPinEnabled = false;
            plan.portalPinHash = null;
          } else if (typeof body.portalPin === 'string' && body.portalPin.length >= 4) {
            plan.portalPinEnabled = true;
            plan.portalPinHash = hashPin(body.portalPin);
          }
          plan.updatedAt = new Date().toISOString();
          appendAudit(state, {
            workspaceId: plan.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'plan.updated',
            resourceType: 'plan',
            resourceId: plan.id,
            details: { status: plan.status, targetGoLiveDate: plan.targetGoLiveDate }
          });
          save();
          await emitEvent('plan.updated', { planId: plan.id, status: plan.status, clientName: plan.clientName }, plan.workspaceId);
          return sendJson(res, 200, { plan: enrichPlan(plan) });
        }

        if (method === 'GET' && subPath === 'pack.html') {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const clientSafe = urlObj.searchParams.get('mode') === 'client';
          const html = renderPlanPackHtml(state, plan, ws, { clientSafe });
          return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
        }

        if (method === 'POST' && subPath === 'portal-link') {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const body = await readJsonBody(req);
          if (typeof body.pin === 'string' && body.pin.length >= 4) {
            plan.portalPinEnabled = true;
            plan.portalPinHash = hashPin(body.pin);
          } else if (body.pin === null) {
            plan.portalPinEnabled = false;
            plan.portalPinHash = null;
          }
          const ttlSeconds = Math.max(300, Number(body.ttlSeconds || 86400 * 30));
          const signed = signToken(
            {
              scope: 'client_portal',
              planId: plan.id,
              workspaceId: plan.workspaceId,
              clientName: plan.clientName,
              clientEmail: plan.clientContactEmail,
              pinVerified: !plan.portalPinEnabled
            },
            state.meta.portalSecret,
            ttlSeconds
          );
          appendAudit(state, {
            workspaceId: plan.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'portal.link_issued',
            resourceType: 'plan',
            resourceId: plan.id,
            details: { jti: signed.payload.jti, pinEnabled: plan.portalPinEnabled }
          });
          save();
          return sendJson(res, 201, {
            token: signed.token,
            jti: signed.payload.jti,
            expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
            pinEnabled: plan.portalPinEnabled,
            portalPath: `/portal?token=${encodeURIComponent(signed.token)}`
          });
        }

        if (method === 'POST' && subPath === 'tasks') {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const body = await readJsonBody(req);
          const title = String(body.title || '').trim();
          if (!title) throw Object.assign(new Error('Task title is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
          const dueDate = body.dueDate
            ? String(body.dueDate).slice(0, 10)
            : addBusinessDays(plan.kickoffDate, Number(body.offsetBusinessDays || 5), ws.businessDays, ws.holidays);
          const newTask = {
            id: randomId('tsk'),
            templateKey: null,
            milestoneId: body.milestoneId || plan.milestones[0]?.id || null,
            order: (plan.tasks || []).length + 1,
            title,
            description: String(body.description || ''),
            ownerRole: ['vendor', 'client', 'shared'].includes(body.ownerRole) ? body.ownerRole : 'vendor',
            assigneeName: String(body.assigneeName || (body.ownerRole === 'client' ? plan.clientContactName : plan.csmName)),
            assigneeEmail: String(body.assigneeEmail || ''),
            status: 'not_started',
            priority: ['low', 'medium', 'high', 'critical'].includes(body.priority) ? body.priority : 'medium',
            durationBusinessDays: Math.max(1, Math.trunc(Number(body.durationBusinessDays || 2))),
            offsetBusinessDays: Math.max(0, Math.trunc(Number(body.offsetBusinessDays || 2))),
            lagBusinessDays: Math.max(0, Math.trunc(Number(body.lagBusinessDays || 0))),
            dueDate,
            originalDueDate: dueDate,
            dependsOn: Array.isArray(body.dependsOn) ? [...new Set(body.dependsOn.map(String))] : [],
            isClientVisible: body.isClientVisible !== false,
            resourceUrl: String(body.resourceUrl || ''),
            intakeSchema: Array.isArray(body.intakeSchema) ? body.intakeSchema : [],
            intakeSubmission: null,
            blocker: null,
            comments: [],
            completedAt: null,
            completedBy: null,
            updatedAt: new Date().toISOString()
          };
          validateTaskDag([...(plan.tasks || []), newTask], 'id');
          plan.tasks.push(newTask);
          const cpm = computeCriticalPath(plan, ws);
          plan.projectedGoLiveDate = cpm.projectedGoLiveDate;
          plan.slipDays = cpm.slipDays;
          appendAudit(state, {
            workspaceId: plan.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'task.created',
            resourceType: 'task',
            resourceId: newTask.id,
            details: { planId: plan.id, title: newTask.title }
          });
          save();
          return sendJson(res, 201, { task: newTask, plan: enrichPlan(plan) });
        }

        if (method === 'POST' && subPath === 'tasks/reorder') {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const body = await readJsonBody(req);
          reorderPlanTasks(plan, Array.isArray(body.orderedTaskIds) ? body.orderedTaskIds : []);
          save();
          return sendJson(res, 200, { plan: enrichPlan(plan) });
        }

        const taskCascadeMatch = subPath.match(/^tasks\/([^/]+)\/cascade$/);
        if (method === 'POST' && taskCascadeMatch) {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const taskId = decodeURIComponent(taskCascadeMatch[1]);
          const body = await readJsonBody(req);
          if (!body.newDueDate) {
            throw Object.assign(new Error('newDueDate (YYYY-MM-DD) is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
          }
          const cascade = cascadeDueDates(plan, taskId, body.newDueDate, {
            workspace: ws,
            cascadeMode: body.cascadeMode || 'push_only'
          });
          appendAudit(state, {
            workspaceId: plan.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'plan.schedule_cascaded',
            resourceType: 'plan',
            resourceId: plan.id,
            details: { anchorTaskId: taskId, changedCount: cascade.changedCount, slipDays: cascade.slipDays }
          });
          save();
          await emitEvent('plan.schedule_cascaded', { planId: plan.id, clientName: plan.clientName, ...cascade }, plan.workspaceId);
          return sendJson(res, 200, { cascade, plan: enrichPlan(plan) });
        }

        const taskIntakeMatch = subPath.match(/^tasks\/([^/]+)\/intake$/);
        if (method === 'POST' && taskIntakeMatch) {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const taskId = decodeURIComponent(taskIntakeMatch[1]);
          const body = await readJsonBody(req);
          const task = submitTaskIntake(plan, taskId, body.values || body, {
            actor: `key:${keyRec.id}`,
            isClientActor: false,
            autoComplete: body.autoComplete !== false
          });
          appendAudit(state, {
            workspaceId: plan.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'task.intake_submitted',
            resourceType: 'task',
            resourceId: taskId,
            details: { planId: plan.id }
          });
          save();
          return sendJson(res, 200, { task, plan: enrichPlan(plan) });
        }

        const taskCommentMatch = subPath.match(/^tasks\/([^/]+)\/comments$/);
        if (method === 'POST' && taskCommentMatch) {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const taskId = decodeURIComponent(taskCommentMatch[1]);
          const body = await readJsonBody(req);
          const comment = addTaskComment(plan, taskId, body, {
            actor: body.authorName || plan.csmName,
            isClientActor: false
          });
          appendAudit(state, {
            workspaceId: plan.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'task.comment_added',
            resourceType: 'task',
            resourceId: taskId,
            details: { planId: plan.id, visibility: comment.visibility }
          });
          save();
          return sendJson(res, 201, { comment, plan: enrichPlan(plan) });
        }

        const taskSingleMatch = subPath.match(/^tasks\/([^/]+)$/);
        if (method === 'PATCH' && taskSingleMatch) {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const taskId = decodeURIComponent(taskSingleMatch[1]);
          const body = await readJsonBody(req);
          const result = updateTaskStatus(plan, taskId, body, {
            actor: `key:${keyRec.id}`,
            isClientActor: false,
            allowOverride: true,
            workspace: ws
          });
          appendAudit(state, {
            workspaceId: plan.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'task.updated',
            resourceType: 'task',
            resourceId: taskId,
            details: {
              planId: plan.id,
              previousStatus: result.previousStatus,
              status: result.task.status,
              overriddenDependencies: result.overriddenDependencies
            }
          });
          save();
          await emitEvent('task.updated', { planId: plan.id, taskId, status: result.task.status }, plan.workspaceId);
          return sendJson(res, 200, { task: result.task, overriddenDependencies: result.overriddenDependencies, plan: enrichPlan(plan) });
        }

        const msSignOffMatch = subPath.match(/^milestones\/([^/]+)\/signoff$/);
        if (method === 'POST' && msSignOffMatch) {
          const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
          assertWorkspaceAccess(keyRec, plan.workspaceId);
          const milestoneId = decodeURIComponent(msSignOffMatch[1]);
          const body = await readJsonBody(req);
          const record = signOffMilestone(state, plan, milestoneId, body, {
            ipAddress: req.socket.remoteAddress || '127.0.0.1',
            userAgent: req.headers['user-agent'] || ''
          });
          appendAudit(state, {
            workspaceId: plan.workspaceId,
            actor: `key:${keyRec.id}`,
            action: 'milestone.signed_off',
            resourceType: 'milestone',
            resourceId: milestoneId,
            details: { planId: plan.id, signOffId: record.id, kid: record.kid }
          });
          save();
          await emitEvent(
            'milestone.signed_off',
            { planId: plan.id, clientName: plan.clientName, milestoneId, milestoneTitle: record.milestoneTitle, signOffId: record.id, signerName: record.signerName },
            plan.workspaceId
          );
          return sendJson(res, 201, { signOff: record, plan: enrichPlan(plan) });
        }
      }

      // Sign-Offs & Ed25519 Key Rotation
      if (method === 'GET' && pathname === '/api/signoffs') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const list = (state.signOffs || []).filter((s) => !wsFilter || s.workspaceId === wsFilter);
        return sendJson(res, 200, {
          signOffs: list,
          signingKeys: (state.signingKeys || []).map((k) => ({
            kid: k.kid,
            status: k.status,
            fingerprint: k.fingerprint,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/signoffs/verify') {
        authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer', 'public']);
        const body = await readJsonBody(req);
        const result = verifyMilestoneCertificate(body.certificate, state.signingKeys || []);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/keys/signing/rotate') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin']);
        for (const k of state.signingKeys || []) {
          if (k.status === 'active') k.status = 'retired';
        }
        const nextKey = generateEd25519Keypair(`obk_${Date.now().toString(36)}`);
        state.signingKeys.unshift(nextKey);
        appendAudit(state, {
          workspaceId: keyRec.workspaceId || null,
          actor: `key:${keyRec.id}`,
          action: 'signing_key.rotated',
          resourceType: 'signing_key',
          resourceId: nextKey.kid,
          details: { fingerprint: nextKey.fingerprint, totalKeys: state.signingKeys.length }
        });
        save();
        return sendJson(res, 201, {
          activeKey: { kid: nextKey.kid, fingerprint: nextKey.fingerprint, status: nextKey.status, createdAt: nextKey.createdAt },
          totalKeys: state.signingKeys.length
        });
      }

      // Analytics & Nudges
      if (method === 'GET' && pathname === '/api/analytics') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const nowDate = urlObj.searchParams.get('nowDate') || undefined;
        const analytics = computePortfolioAnalytics(state, wsFilter, { nowDate });
        return sendJson(res, 200, { analytics });
      }

      if (method === 'GET' && pathname === '/api/nudges') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const nudges = (state.nudges || []).filter((n) => !wsFilter || n.workspaceId === wsFilter);
        return sendJson(res, 200, { nudges });
      }

      if (method === 'POST' && pathname === '/api/nudges/tick') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const body = await readJsonBody(req);
        const wsFilter = resolveWorkspaceFilter(keyRec, body.workspaceId);
        const result = runOverdueNudgeTick(state, {
          workspaceId: wsFilter,
          nowDate: body.nowDate,
          nowMs: body.nowMs,
          cooldownHours: body.cooldownHours,
          dueSoonDays: body.dueSoonDays
        });
        appendAudit(state, {
          workspaceId: wsFilter,
          actor: `key:${keyRec.id}`,
          action: 'nudges.tick_executed',
          resourceType: 'nudge',
          resourceId: null,
          details: { createdCount: result.createdCount, skippedDedupCount: result.skippedDedupCount }
        });
        save();
        for (const n of result.nudges) {
          await emitEvent('nudge.queued', n, n.workspaceId);
        }
        return sendJson(res, 200, result);
      }

      // RBAC API Keys
      if (method === 'GET' && pathname === '/api/api-keys') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const keys = (state.apiKeys || [])
          .filter((k) => !wsFilter || k.workspaceId === wsFilter)
          .map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            workspaceId: k.workspaceId,
            prefix: k.prefix,
            revoked: k.revoked,
            createdAt: k.createdAt
          }));
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'csm', 'public', 'observer'].includes(body.role) ? body.role : 'csm';
        const wsId = body.workspaceId ?? keyRec.workspaceId ?? null;
        assertWorkspaceAccess(keyRec, wsId);
        const gen = generateApiKey(role);
        const rec = {
          id: randomId('key'),
          name: String(body.name || `${role.toUpperCase()} Key`).trim(),
          role: gen.role,
          workspaceId: wsId,
          prefix: gen.prefix,
          hash: gen.hash,
          revoked: false,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(rec);
        appendAudit(state, {
          workspaceId: wsId,
          actor: `key:${keyRec.id}`,
          action: 'api_key.created',
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { role: rec.role, workspaceId: wsId }
        });
        save();
        return sendJson(res, 201, {
          apiKey: { id: rec.id, name: rec.name, role: rec.role, workspaceId: rec.workspaceId, prefix: rec.prefix, raw: gen.raw }
        });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/api-keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && keyRevokeMatch) {
        const keyRec = authenticateApiKey(req, urlObj, ['admin']);
        const targetId = decodeURIComponent(keyRevokeMatch[1]);
        const target = (state.apiKeys || []).find((k) => k.id === targetId);
        if (!target) return sendJson(res, 404, { error: 'API key not found', code: 'NOT_FOUND' });
        assertWorkspaceAccess(keyRec, target.workspaceId);
        target.revoked = true;
        appendAudit(state, {
          workspaceId: target.workspaceId,
          actor: `key:${keyRec.id}`,
          action: 'api_key.revoked',
          resourceType: 'api_key',
          resourceId: target.id
        });
        save();
        return sendJson(res, 200, { revoked: true, id: target.id });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const webhooks = (state.webhooks || [])
          .filter((w) => !wsFilter || w.workspaceId === wsFilter)
          .map((w) => ({
            ...w,
            secret: `${w.secret.slice(0, 12)}...`,
            previousSecret: w.previousSecret ? '[GRACE_ACTIVE]' : null
          }));
        const deliveries = (state.webhookDeliveries || []).filter((d) => !wsFilter || d.workspaceId === wsFilter);
        return sendJson(res, 200, { webhooks, deliveries });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const body = await readJsonBody(req);
        const wsId = body.workspaceId || keyRec.workspaceId || state.workspaces[0]?.id;
        assertWorkspaceAccess(keyRec, wsId);
        const safeUrl = assertSafeWebhookUrl(body.url, { allowLocalhostWebhooks });
        const wh = {
          id: randomId('whk'),
          workspaceId: wsId,
          name: String(body.name || 'Webhook Endpoint').trim(),
          url: safeUrl,
          format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret: `whsec_${crypto.randomBytes(24).toString('hex')}`,
          previousSecret: null,
          previousSecretExpiresAt: null,
          enabled: body.enabled !== false,
          lastStatus: null,
          lastDeliveryAt: null,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(wh);
        appendAudit(state, {
          workspaceId: wsId,
          actor: `key:${keyRec.id}`,
          action: 'webhook.created',
          resourceType: 'webhook',
          resourceId: wh.id,
          details: { url: wh.url, format: wh.format, events: wh.events }
        });
        save();
        return sendJson(res, 201, { webhook: wh });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const whId = decodeURIComponent(whRotateMatch[1]);
        const wh = (state.webhooks || []).find((w) => w.id === whId);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        assertWorkspaceAccess(keyRec, wh.workspaceId);
        const body = await readJsonBody(req);
        rotateWebhookSecret(wh, body.graceHours || 24);
        appendAudit(state, {
          workspaceId: wh.workspaceId,
          actor: `key:${keyRec.id}`,
          action: 'webhook.secret_rotated',
          resourceType: 'webhook',
          resourceId: wh.id
        });
        save();
        return sendJson(res, 200, { webhook: wh });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const deliveryId = decodeURIComponent(whReplayMatch[1]);
        const orig = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
        if (!orig) return sendJson(res, 404, { error: 'Delivery not found', code: 'DELIVERY_NOT_FOUND' });
        assertWorkspaceAccess(keyRec, orig.workspaceId);
        const replayed = await replayWebhookDelivery(state, deliveryId, { allowLocalhostWebhooks });
        appendAudit(state, {
          workspaceId: orig.workspaceId,
          actor: `key:${keyRec.id}`,
          action: 'webhook.delivery_replayed',
          resourceType: 'webhook_delivery',
          resourceId: replayed.id,
          details: { originalDeliveryId: deliveryId, ok: replayed.ok }
        });
        save();
        return sendJson(res, 200, { delivery: replayed });
      }

      const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDelMatch) {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm']);
        const whId = decodeURIComponent(whDelMatch[1]);
        const idx = (state.webhooks || []).findIndex((w) => w.id === whId);
        if (idx === -1) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        assertWorkspaceAccess(keyRec, state.webhooks[idx].workspaceId);
        state.webhooks.splice(idx, 1);
        save();
        return sendJson(res, 200, { deleted: true, id: whId });
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const entries = (state.auditLog || []).filter((e) => !wsFilter || e.workspaceId === wsFilter || e.workspaceId === null);
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog || []),
          entries: entries.slice(-150).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        return sendJson(res, 200, verifyAuditChain(state.auditLog || []));
      }

      // Exports (BOM CSV + Forensic Bundle)
      if (method === 'GET' && pathname === '/api/exports/plans.csv') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const buf = exportPlansCsv(state, wsFilter);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="onboardforge-plans.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/tasks.csv') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const planId = urlObj.searchParams.get('planId') || null;
        const buf = exportTasksCsv(state, wsFilter, planId);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="onboardforge-tasks.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/signoffs.csv') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const buf = exportSignOffsCsv(state, wsFilter);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="onboardforge-signoffs.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        const keyRec = authenticateApiKey(req, urlObj, ['admin', 'csm', 'observer']);
        const wsFilter = resolveWorkspaceFilter(keyRec, urlObj.searchParams.get('workspaceId'));
        const bundle = buildForensicBundle(state, wsFilter);
        return sendJson(res, 200, bundle, {
          'Content-Disposition': 'attachment; filename="onboardforge-forensic-bundle.json"'
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      const body = {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR'
      };
      if (err.blockingTasks) body.blockingTasks = err.blockingTasks;
      if (err.cycleNodes) body.cycleNodes = err.cycleNodes;
      if (err.errors) body.errors = err.errors;
      if (err.pinRequired) body.pinRequired = true;
      if (err.incompleteTaskIds) body.incompleteTaskIds = err.incompleteTaskIds;
      return sendJson(res, status, body);
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: err.message || 'Fatal error', code: 'FATAL_ERROR' });
      }
    });
  });

  function close() {
    return new Promise((resolve) => {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      server.close(() => resolve());
    });
  }

  return { server, state, store, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3027);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp({
    dataFile: process.env.DATA_FILE,
    allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === 'true'
  });
  app.server.listen(port, host, () => {
    console.log(`OnboardForge server listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
