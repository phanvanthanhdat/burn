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
  verifyToken,
  verifyNdaReceipt,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  createFramework,
  updateFramework,
  createControl,
  updateControl,
  enrichControl,
  toPublicFramework,
  toPublicControl,
  computeCompliancePosture,
  runFreshnessSweep
} = require('./compliance-engine');
const {
  createVaultDocument,
  updateVaultDocument,
  rotateVaultEncryptionKey,
  toAdminDocument,
  toPublicDocument,
  submitBuyerAccessRequest,
  approveAccessRequest,
  denyAccessRequest,
  revokeAccessRequest,
  downloadVaultDocument,
  toAdminAccessRequest,
  toBuyerAccessSummary,
  verifyRequestPin
} = require('./vault-engine');
const {
  createSubprocessor,
  updateSubprocessor,
  toPublicSubprocessor,
  subscribeTrustUpdates,
  unsubscribeByToken,
  publishSubprocessorNotice
} = require('./subprocessor-engine');
const {
  createAnswerBankEntry,
  updateAnswerBankEntry,
  searchAnswerBank,
  createQuestionnaireProject,
  runQuestionnaireAutoFill,
  updateQuestionnaireItem,
  approveAllMatchedItems,
  toBuyerSafeQuestionnaire
} = require('./questionnaire-engine');
const { computeTrustAnalytics } = require('./analytics-engine');
const {
  dispatchWebhooks,
  deliverSingleWebhook,
  rotateWebhookSecret
} = require('./webhook-engine');
const {
  exportControlsCsv,
  exportAccessRequestsCsv,
  exportSubprocessorsCsv,
  exportQuestionnaireCsv,
  exportAuditCsv,
  renderSecurityPackHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');
const { createInitialState, DEFAULT_NDA_TEXT } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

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
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, fileName, contentType) {
  const filePath = path.join(PUBLIC_DIR, fileName);
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Static asset not found' });
    return;
  }
  const content = fs.readFileSync(filePath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Cache-Control': 'no-cache'
  });
  res.end(content);
}

function extractBearerOrKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  const qKey = urlObj.searchParams.get('apiKey') || urlObj.searchParams.get('token');
  if (qKey) return qKey.trim();
  return '';
}

function createTrustForgeServer(options = {}) {
  const dataPath = options.dataPath || path.join(__dirname, '..', 'data', 'trustforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicJsonStore(dataPath, () => createInitialState(options));
  const state = store.load();
  const sseHub = new SseHub();

  const webhookOpts = {
    allowLocalhostWebhooks,
    webhookTimeoutMs: options.webhookTimeoutMs || 4000
  };

  function persist() {
    store.save();
  }

  function authenticateApiKey(req, urlObj) {
    const rawKey = extractBearerOrKey(req, urlObj);
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const keyRec = (state.apiKeys || []).find((k) => k.hash === hash && k.status === 'active');
    if (!keyRec) return null;
    return {
      keyId: keyRec.id,
      name: keyRec.name,
      role: keyRec.role,
      workspaceId: keyRec.workspaceId || null
    };
  }

  function requireAuth(req, urlObj, allowedRoles = ['admin', 'security_officer', 'observer']) {
    const auth = authenticateApiKey(req, urlObj);
    if (!auth) {
      throw Object.assign(new Error('Valid API key required'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    if (!allowedRoles.includes(auth.role)) {
      throw Object.assign(new Error(`Role "${auth.role}" is not permitted for this action`), {
        statusCode: 403,
        code: 'FORBIDDEN'
      });
    }
    return auth;
  }

  function resolveWorkspace(urlObj, auth = null, body = null) {
    const requested =
      (body && body.workspaceId) ||
      urlObj.searchParams.get('workspaceId') ||
      urlObj.searchParams.get('slug') ||
      (auth && auth.workspaceId) ||
      (state.workspaces[0] && state.workspaces[0].id);

    const ws = (state.workspaces || []).find((w) => w.id === requested || w.slug === requested);
    if (!ws) {
      throw Object.assign(new Error('Workspace not found'), { statusCode: 404, code: 'WORKSPACE_NOT_FOUND' });
    }
    if (auth && auth.workspaceId && auth.workspaceId !== ws.id) {
      throw Object.assign(new Error('API key is pinned to a different workspace'), {
        statusCode: 403,
        code: 'WORKSPACE_SCOPE_VIOLATION'
      });
    }
    return ws;
  }

  function authenticateBuyerToken(req, urlObj) {
    const rawToken = extractBearerOrKey(req, urlObj);
    const verified = verifyToken(rawToken, state.jwtSecret, state.revokedJtis, 'TFB1');
    if (!verified.valid) {
      throw Object.assign(new Error(verified.error || 'Invalid buyer token'), {
        statusCode: 401,
        code: verified.code || 'TOKEN_INVALID'
      });
    }
    const { workspaceId, accessRequestId } = verified.payload;
    const accessReq = (state.accessRequests || []).find(
      (r) => r.id === accessRequestId && r.workspaceId === workspaceId
    );
    if (!accessReq) {
      throw Object.assign(new Error('Buyer access grant not found'), { statusCode: 404, code: 'ACCESS_GRANT_NOT_FOUND' });
    }
    if (accessReq.status !== 'approved') {
      throw Object.assign(new Error(`Buyer access grant is ${accessReq.status}`), {
        statusCode: 401,
        code: accessReq.status === 'revoked' ? 'TOKEN_REVOKED' : 'ACCESS_NOT_APPROVED'
      });
    }
    if (accessReq.expiresAt && Date.now() > Date.parse(accessReq.expiresAt)) {
      throw Object.assign(new Error('Buyer access grant expired'), { statusCode: 401, code: 'ACCESS_EXPIRED' });
    }
    return { tokenPayload: verified.payload, accessReq };
  }

  async function emitEvent(workspaceId, eventType, data) {
    sseHub.broadcast(eventType, { workspaceId, event: eventType, data, ts: new Date().toISOString() }, workspaceId);
    await dispatchWebhooks(state, workspaceId, eventType, data, webhookOpts);
    persist();
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    // CORS headers for public portal & embeddable Trust Badge widget
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-Portal-Pin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // Static UI & Widget Routes
      if (method === 'GET' && pathname === '/') {
        serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/portal') {
        serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/styles.css') {
        serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/app.js') {
        serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/portal.js') {
        serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
        return;
      }
      const widgetMatch = pathname.match(/^\/widget\/([^/]+)\.js$/);
      if (method === 'GET' && widgetMatch) {
        const wsSlug = decodeURIComponent(widgetMatch[1]);
        const ws = (state.workspaces || []).find((w) => w.slug === wsSlug || w.id === wsSlug);
        if (!ws) {
          sendText(res, 404, '// TrustForge workspace not found\n', 'application/javascript; charset=utf-8');
          return;
        }
        const widgetTemplate = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const configured = widgetTemplate
          .replace(/__WORKSPACE_SLUG__/g, ws.slug)
          .replace(/__WORKSPACE_NAME__/g, ws.name.replace(/\\/g, '\\\\').replace(/"/g, '\\"'))
          .replace(/__BRAND_COLOR__/g, ws.brandColor || '#0ea5e9');
        sendText(res, 200, configured, 'application/javascript; charset=utf-8');
        return;
      }

      // Public Discovery, Health, JWKS & Metrics
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, {
          status: 'ok',
          service: 'trustforge',
          version: '1.0.0',
          workspaces: state.workspaces.length,
          controls: state.controls.length,
          documents: state.documents.length,
          timestamp: new Date().toISOString()
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/trustforge-keys.json') {
        sendJson(res, 200, {
          keys: (state.signingKeys || []).map((k) => ({
            ...k.publicJwk,
            status: k.status,
            fingerprint: k.fingerprint
          }))
        });
        return;
      }

      if (method === 'GET' && pathname === '/metrics') {
        sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
        return;
      }

      // =========================================================================
      // ZERO-LEAKAGE PUBLIC & BUYER PORTAL API (/api/portal/*)
      // =========================================================================
      if (method === 'GET' && pathname === '/api/portal/trust') {
        const ws = resolveWorkspace(urlObj);
        const nowIso = new Date().toISOString();
        const posture = computeCompliancePosture(state, ws.id, nowIso);
        const frameworks = (state.frameworks || [])
          .filter((f) => f.workspaceId === ws.id && f.publicVisible)
          .map((f) => toPublicFramework(f, nowIso));
        const controls = (state.controls || [])
          .filter((c) => c.workspaceId === ws.id && c.publicVisible)
          .map((c) => toPublicControl(c, nowIso));
        const documents = (state.documents || [])
          .filter((d) => d.workspaceId === ws.id && d.status === 'active')
          .map((d) => toPublicDocument(d));
        const subprocessors = (state.subprocessors || [])
          .filter((s) => s.workspaceId === ws.id && s.status !== 'removed')
          .map((s) => toPublicSubprocessor(s));
        const notices = (state.subprocessorNotices || [])
          .filter((n) => n.workspaceId === ws.id)
          .slice(0, 10)
          .map((n) => ({
            id: n.id,
            title: n.title,
            summary: n.summary,
            changeType: n.changeType,
            effectiveDate: n.effectiveDate,
            publishedAt: n.publishedAt
          }));

        sendJson(res, 200, {
          workspace: {
            id: ws.id,
            slug: ws.slug,
            name: ws.name,
            tagline: ws.tagline,
            brandColor: ws.brandColor,
            securityEmail: ws.securityEmail,
            websiteUrl: ws.websiteUrl,
            dataResidency: ws.dataResidency || []
          },
          postureSummary: {
            postureScore: posture.postureScore,
            grade: posture.grade,
            certifiedFrameworks: posture.certifiedFrameworks,
            totalFrameworks: frameworks.length,
            totalControls: controls.length,
            passingCount: controls.filter((c) => c.status === 'passing').length,
            passRatePct: posture.passRatePct
          },
          nda: {
            version: ws.nda?.version || '1.0',
            title: ws.nda?.title || 'Mutual NDA',
            text: ws.nda?.text || DEFAULT_NDA_TEXT,
            contentHash: sha256Hex(ws.nda?.text || DEFAULT_NDA_TEXT)
          },
          frameworks,
          controls,
          documents,
          subprocessors,
          notices
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/badge') {
        const ws = resolveWorkspace(urlObj);
        const nowIso = new Date().toISOString();
        const posture = computeCompliancePosture(state, ws.id, nowIso);
        const certs = (state.frameworks || [])
          .filter((f) => f.workspaceId === ws.id && f.publicVisible && (f.status === 'certified' || f.status === 'audited'))
          .map((f) => f.code);
        sendJson(res, 200, {
          workspace: { slug: ws.slug, name: ws.name, brandColor: ws.brandColor },
          postureScore: posture.postureScore,
          grade: posture.grade,
          passRatePct: posture.passRatePct,
          certifications: certs,
          portalUrl: `/portal?slug=${encodeURIComponent(ws.slug)}`
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/access-requests') {
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, null, body);
        // Strip any client-injected internal CRM fields from public buyer requests
        const safeBuyerInput = {
          buyerName: body.buyerName,
          buyerEmail: body.buyerEmail,
          buyerCompany: body.buyerCompany,
          buyerTitle: body.buyerTitle,
          reason: body.reason,
          documentIds: body.documentIds,
          ndaAccepted: body.ndaAccepted,
          pin: body.pin
        };
        const result = submitBuyerAccessRequest(state, ws, safeBuyerInput, {
          ip: req.socket?.remoteAddress || 'unknown',
          userAgent: req.headers['user-agent'] || 'unknown'
        });
        appendAudit(state, {
          workspaceId: ws.id,
          actor: `buyer:${result.request.buyerEmail}`,
          action: 'access_request.submitted',
          resourceType: 'access_request',
          resourceId: result.request.id,
          details: {
            company: result.request.buyerCompany,
            status: result.request.status,
            policyDecision: result.request.policyDecision,
            ndaVersion: result.request.ndaVersion,
            ndaKid: result.request.ndaReceipt?.kid
          }
        });
        await emitEvent(ws.id, 'access_request.submitted', {
          requestId: result.request.id,
          buyerCompany: result.request.buyerCompany,
          buyerEmail: result.request.buyerEmail,
          status: result.request.status,
          policyDecision: result.request.policyDecision
        });
        sendJson(res, 201, {
          request: toBuyerAccessSummary(result.request),
          portalToken: result.portalToken,
          autoApproved: result.request.status === 'approved',
          message:
            result.request.status === 'approved'
              ? 'NDA executed and access automatically approved.'
              : result.request.status === 'denied'
                ? 'Access request could not be approved under workspace security policy.'
                : 'NDA executed. Request submitted for Security Officer approval.'
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/unlock') {
        const body = await readJsonBody(req);
        const { accessReq } = authenticateBuyerToken(req, urlObj);
        const valid = verifyRequestPin(accessReq, body.pin);
        if (!valid) {
          sendJson(res, 401, { error: 'Invalid access PIN', code: 'INVALID_PIN' });
          return;
        }
        sendJson(res, 200, { unlocked: true, accessRequestId: accessReq.id });
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/room') {
        const { accessReq } = authenticateBuyerToken(req, urlObj);
        const pinHeader = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '';
        if (accessReq.hasPin && !verifyRequestPin(accessReq, pinHeader)) {
          sendJson(res, 403, {
            error: 'PIN verification required to unlock buyer room',
            code: 'PIN_REQUIRED',
            pinRequired: true
          });
          return;
        }
        const ws = state.workspaces.find((w) => w.id === accessReq.workspaceId);
        const approvedDocs = (state.documents || [])
          .filter(
            (d) =>
              d.workspaceId === accessReq.workspaceId &&
              d.status === 'active' &&
              (d.accessLevel === 'public' || (accessReq.approvedDocumentIds || []).includes(d.id))
          )
          .map((d) => toPublicDocument(d));

        sendJson(res, 200, {
          workspace: {
            id: ws.id,
            slug: ws.slug,
            name: ws.name,
            securityEmail: ws.securityEmail
          },
          grant: toBuyerAccessSummary(accessReq),
          documents: approvedDocs
        });
        return;
      }

      const portalDocDlMatch = pathname.match(/^\/api\/portal\/documents\/([^/]+)\/download$/);
      if (method === 'GET' && portalDocDlMatch) {
        const docId = decodeURIComponent(portalDocDlMatch[1]);
        const doc = (state.documents || []).find((d) => d.id === docId && d.status === 'active');
        if (!doc) {
          sendJson(res, 404, { error: 'Document not found', code: 'DOCUMENT_NOT_FOUND' });
          return;
        }
        let context = { buyerName: 'Public Visitor', buyerEmail: null, buyerCompany: 'Public', accessRequestId: null };
        if (doc.accessLevel !== 'public') {
          const { accessReq } = authenticateBuyerToken(req, urlObj);
          if (accessReq.workspaceId !== doc.workspaceId) {
            sendJson(res, 403, { error: 'Cross-workspace document access denied', code: 'FORBIDDEN' });
            return;
          }
          if (!(accessReq.approvedDocumentIds || []).includes(doc.id)) {
            sendJson(res, 403, { error: 'Document is not included in your approved access grant', code: 'DOCUMENT_NOT_GRANTED' });
            return;
          }
          const pinHeader = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '';
          if (accessReq.hasPin && !verifyRequestPin(accessReq, pinHeader)) {
            sendJson(res, 403, { error: 'PIN required to download confidential document', code: 'PIN_REQUIRED' });
            return;
          }
          context = {
            buyerName: accessReq.buyerName,
            buyerEmail: accessReq.buyerEmail,
            buyerCompany: accessReq.buyerCompany,
            accessRequestId: accessReq.id
          };
        }

        const result = downloadVaultDocument(state, doc.workspaceId, doc.id, context);
        appendAudit(state, {
          workspaceId: doc.workspaceId,
          actor: context.buyerEmail ? `buyer:${context.buyerEmail}` : 'public_visitor',
          action: 'document.downloaded',
          resourceType: 'document',
          resourceId: doc.id,
          details: {
            title: doc.title,
            version: doc.version,
            accessLevel: doc.accessLevel,
            watermarkId: result.watermarkId,
            accessRequestId: context.accessRequestId
          }
        });
        await emitEvent(doc.workspaceId, 'document.downloaded', {
          documentId: doc.id,
          title: doc.title,
          buyerCompany: context.buyerCompany,
          watermarkId: result.watermarkId
        });

        const headers = {
          'Content-Disposition': `attachment; filename="${doc.fileName.replace(/"/g, '')}"`,
          'X-TrustForge-Content-Hash': doc.contentHash
        };
        if (result.watermarkId) {
          headers['X-TrustForge-Watermark'] = result.watermarkId;
        }
        sendText(res, 200, result.content, doc.mimeType || 'text/plain; charset=utf-8', headers);
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/subscribe') {
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, null, body);
        const { subscriber, unsubscribeToken, reactivated } = subscribeTrustUpdates(state, ws.id, body);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: `subscriber:${subscriber.email}`,
          action: 'trust_updates.subscribed',
          resourceType: 'subscriber',
          resourceId: subscriber.id,
          details: { company: subscriber.company, reactivated }
        });
        persist();
        sendJson(res, 201, {
          subscribed: true,
          subscriberId: subscriber.id,
          status: subscriber.status,
          unsubscribeToken,
          unsubscribeUrl: `/api/portal/unsubscribe?token=${encodeURIComponent(unsubscribeToken)}`
        });
        return;
      }

      if ((method === 'POST' || method === 'GET') && pathname === '/api/portal/unsubscribe') {
        const body = method === 'POST' ? await readJsonBody(req) : {};
        const token = body.token || urlObj.searchParams.get('token') || '';
        const sub = unsubscribeByToken(state, token);
        appendAudit(state, {
          workspaceId: sub.workspaceId,
          actor: `subscriber:${sub.email}`,
          action: 'trust_updates.unsubscribed',
          resourceType: 'subscriber',
          resourceId: sub.id,
          details: { status: sub.status }
        });
        persist();
        sendJson(res, 200, { unsubscribed: true, subscriberId: sub.id, status: sub.status });
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/security-pack') {
        const ws = resolveWorkspace(urlObj);
        const html = renderSecurityPackHtml(state, ws, 'buyer');
        sendText(res, 200, html, 'text/html; charset=utf-8');
        return;
      }

      // =========================================================================
      // MANAGEMENT API (/api/*) — SCOPED RBAC AUTHENTICATED
      // =========================================================================
      if (method === 'GET' && pathname === '/api/stream') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const wsId = urlObj.searchParams.get('workspaceId') || auth.workspaceId || null;
        sseHub.addClient(res, wsId);
        return;
      }

      if (method === 'GET' && pathname === '/api/workspaces') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const list = (state.workspaces || []).filter((w) => !auth.workspaceId || w.id === auth.workspaceId);
        sendJson(res, 200, { workspaces: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/workspaces') {
        const auth = requireAuth(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        const slug = String(body.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')).trim();
        if (!name || !slug) {
          throw Object.assign(new Error('Workspace name and slug are required'), { statusCode: 400, code: 'INVALID_WORKSPACE' });
        }
        if (state.workspaces.some((w) => w.slug === slug)) {
          throw Object.assign(new Error(`Workspace slug "${slug}" already exists`), { statusCode: 409, code: 'WORKSPACE_EXISTS' });
        }
        const now = new Date().toISOString();
        const ws = {
          id: randomId('ws'),
          slug,
          name,
          tagline: String(body.tagline || 'Enterprise Security Trust Center').trim(),
          brandColor: String(body.brandColor || '#0ea5e9').trim(),
          securityEmail: String(body.securityEmail || `security@${slug}.io`).trim(),
          websiteUrl: String(body.websiteUrl || '').trim(),
          dataResidency: Array.isArray(body.dataResidency) ? body.dataResidency : ['US-East'],
          nda: {
            version: '1.0',
            title: `${name} Mutual NDA`,
            text: String(body.ndaText || DEFAULT_NDA_TEXT),
            updatedAt: now
          },
          accessPolicy: {
            defaultGrantDays: Number(body.defaultGrantDays) || 14,
            autoApproveDomains: Array.isArray(body.autoApproveDomains) ? body.autoApproveDomains : [],
            blockedDomains: Array.isArray(body.blockedDomains) ? body.blockedDomains : [],
            blockFreeEmailAutoApprove: true,
            autoApproveAllCorporate: false
          },
          createdAt: now,
          updatedAt: now
        };
        state.workspaces.push(ws);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'workspace.created',
          resourceType: 'workspace',
          resourceId: ws.id,
          details: { slug: ws.slug, name: ws.name }
        });
        persist();
        sendJson(res, 201, { workspace: ws });
        return;
      }

      const wsPatchMatch = pathname.match(/^\/api\/workspaces\/([^/]+)$/);
      if (method === 'PATCH' && wsPatchMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const wsId = decodeURIComponent(wsPatchMatch[1]);
        const ws = state.workspaces.find((w) => w.id === wsId || w.slug === wsId);
        if (!ws) throw Object.assign(new Error('Workspace not found'), { statusCode: 404, code: 'WORKSPACE_NOT_FOUND' });
        if (auth.workspaceId && auth.workspaceId !== ws.id) {
          throw Object.assign(new Error('Forbidden workspace'), { statusCode: 403, code: 'WORKSPACE_SCOPE_VIOLATION' });
        }
        if (body.name !== undefined) ws.name = String(body.name).trim() || ws.name;
        if (body.tagline !== undefined) ws.tagline = String(body.tagline).trim();
        if (body.brandColor !== undefined) ws.brandColor = String(body.brandColor).trim();
        if (body.securityEmail !== undefined) ws.securityEmail = String(body.securityEmail).trim();
        if (Array.isArray(body.dataResidency)) ws.dataResidency = body.dataResidency;
        if (body.nda && typeof body.nda === 'object') {
          ws.nda = {
            version: String(body.nda.version || ws.nda?.version || '1.0').trim(),
            title: String(body.nda.title || ws.nda?.title || 'Mutual NDA').trim(),
            text: String(body.nda.text || ws.nda?.text || DEFAULT_NDA_TEXT),
            updatedAt: new Date().toISOString()
          };
        }
        if (body.accessPolicy && typeof body.accessPolicy === 'object') {
          ws.accessPolicy = {
            ...(ws.accessPolicy || {}),
            ...body.accessPolicy
          };
        }
        ws.updatedAt = new Date().toISOString();
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'workspace.updated',
          resourceType: 'workspace',
          resourceId: ws.id,
          details: { ndaVersion: ws.nda?.version }
        });
        persist();
        sendJson(res, 200, { workspace: ws });
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const analytics = computeTrustAnalytics(state, ws.id);
        const auditCheck = verifyAuditChain(state.auditLog || []);
        sendJson(res, 200, {
          workspace: ws,
          analytics,
          auditIntegrity: auditCheck,
          activeSigningKid: (state.signingKeys.find((k) => k.status === 'active') || {}).kid || null,
          activeVaultKid: (state.vaultKeys.find((k) => k.status === 'active') || {}).kid || null
        });
        return;
      }

      // Frameworks & Controls
      if (method === 'GET' && pathname === '/api/frameworks') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const frameworks = (state.frameworks || []).filter((f) => f.workspaceId === ws.id);
        sendJson(res, 200, { frameworks });
        return;
      }

      if (method === 'POST' && pathname === '/api/frameworks') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const fw = createFramework(state, ws.id, body);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'framework.created',
          resourceType: 'framework',
          resourceId: fw.id,
          details: { code: fw.code, status: fw.status }
        });
        await emitEvent(ws.id, 'framework.created', { id: fw.id, code: fw.code, status: fw.status });
        sendJson(res, 201, { framework: fw });
        return;
      }

      const fwMatch = pathname.match(/^\/api\/frameworks\/([^/]+)$/);
      if (method === 'PATCH' && fwMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const fw = updateFramework(state, ws.id, decodeURIComponent(fwMatch[1]), body);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'framework.updated',
          resourceType: 'framework',
          resourceId: fw.id,
          details: { code: fw.code, status: fw.status }
        });
        await emitEvent(ws.id, 'framework.updated', { id: fw.id, code: fw.code, status: fw.status });
        sendJson(res, 200, { framework: fw });
        return;
      }

      if (method === 'GET' && pathname === '/api/controls') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const controls = (state.controls || [])
          .filter((c) => c.workspaceId === ws.id)
          .map((c) => enrichControl(c));
        sendJson(res, 200, { controls });
        return;
      }

      if (method === 'POST' && pathname === '/api/controls') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const ctl = createControl(state, ws.id, body);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'control.created',
          resourceType: 'control',
          resourceId: ctl.id,
          details: { code: ctl.code, status: ctl.status }
        });
        await emitEvent(ws.id, 'control.created', { id: ctl.id, code: ctl.code, status: ctl.status });
        sendJson(res, 201, { control: ctl });
        return;
      }

      const ctlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctlMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const ctl = updateControl(state, ws.id, decodeURIComponent(ctlMatch[1]), body);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'control.updated',
          resourceType: 'control',
          resourceId: ctl.id,
          details: { code: ctl.code, status: ctl.status, freshness: ctl.freshness }
        });
        await emitEvent(ws.id, 'control.updated', { id: ctl.id, code: ctl.code, status: ctl.status });
        sendJson(res, 200, { control: ctl });
        return;
      }

      if (method === 'POST' && pathname === '/api/compliance/sweep') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const sweep = runFreshnessSweep(state, ws.id, body.nowIso || new Date().toISOString(), body.cooldownHours || 24);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'compliance.freshness_sweep',
          resourceType: 'compliance',
          resourceId: ws.id,
          details: {
            alertsCount: sweep.alertsTriggered.length,
            staleControlsCount: sweep.staleControlsCount
          }
        });
        for (const alert of sweep.alertsTriggered) {
          await emitEvent(ws.id, alert.type, alert);
        }
        persist();
        sendJson(res, 200, { sweep });
        return;
      }

      // Evidence Vault Documents & Encryption Key Rotation
      if (method === 'GET' && pathname === '/api/documents') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const docs = (state.documents || [])
          .filter((d) => d.workspaceId === ws.id)
          .map((d) => toAdminDocument(d));
        sendJson(res, 200, { documents: docs });
        return;
      }

      if (method === 'POST' && pathname === '/api/documents') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const doc = createVaultDocument(state, ws.id, body, auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'document.uploaded',
          resourceType: 'document',
          resourceId: doc.id,
          details: { title: doc.title, accessLevel: doc.accessLevel, kid: doc.encryption.kid }
        });
        await emitEvent(ws.id, 'document.uploaded', { id: doc.id, title: doc.title, accessLevel: doc.accessLevel });
        sendJson(res, 201, { document: doc });
        return;
      }

      const docPatchMatch = pathname.match(/^\/api\/documents\/([^/]+)$/);
      if (method === 'PATCH' && docPatchMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const doc = updateVaultDocument(state, ws.id, decodeURIComponent(docPatchMatch[1]), body, auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'document.updated',
          resourceType: 'document',
          resourceId: doc.id,
          details: { title: doc.title, version: doc.version, accessLevel: doc.accessLevel }
        });
        persist();
        sendJson(res, 200, { document: doc });
        return;
      }

      const docAdminDlMatch = pathname.match(/^\/api\/documents\/([^/]+)\/download$/);
      if (method === 'GET' && docAdminDlMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const docId = decodeURIComponent(docAdminDlMatch[1]);
        const skipWatermark = urlObj.searchParams.get('watermark') === 'false';
        const result = downloadVaultDocument(state, ws.id, docId, {
          buyerName: auth.name,
          buyerEmail: `${auth.role}@internal`,
          buyerCompany: ws.name,
          accessRequestId: `internal_${auth.keyId}`,
          skipWatermark
        });
        persist();
        const headers = {
          'Content-Disposition': `attachment; filename="${result.document.fileName.replace(/"/g, '')}"`,
          'X-TrustForge-Content-Hash': result.document.contentHash
        };
        if (result.watermarkId) headers['X-TrustForge-Watermark'] = result.watermarkId;
        sendText(res, 200, result.content, result.document.mimeType || 'text/plain; charset=utf-8', headers);
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        const auth = requireAuth(req, urlObj, ['admin']);
        const ws = resolveWorkspace(urlObj, auth);
        const rotation = rotateVaultEncryptionKey(state, ws.id);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'vault.key_rotated',
          resourceType: 'vault_key',
          resourceId: rotation.newKid,
          details: rotation
        });
        await emitEvent(ws.id, 'vault.key_rotated', rotation);
        sendJson(res, 200, { rotation });
        return;
      }

      // Buyer Access Requests & Ed25519 NDA Receipts
      if (method === 'GET' && pathname === '/api/access-requests') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const requests = (state.accessRequests || [])
          .filter((r) => r.workspaceId === ws.id)
          .map((r) => toAdminAccessRequest(r));
        sendJson(res, 200, { accessRequests: requests });
        return;
      }

      const approveMatch = pathname.match(/^\/api\/access-requests\/([^/]+)\/approve$/);
      if (method === 'POST' && approveMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const result = approveAccessRequest(state, ws.id, decodeURIComponent(approveMatch[1]), body, auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'access_request.approved',
          resourceType: 'access_request',
          resourceId: result.request.id,
          details: {
            buyerCompany: result.request.buyerCompany,
            approvedDocs: result.request.approvedDocumentIds.length,
            expiresAt: result.request.expiresAt
          }
        });
        await emitEvent(ws.id, 'access_request.approved', {
          requestId: result.request.id,
          buyerCompany: result.request.buyerCompany,
          buyerEmail: result.request.buyerEmail
        });
        sendJson(res, 200, result);
        return;
      }

      const denyMatch = pathname.match(/^\/api\/access-requests\/([^/]+)\/deny$/);
      if (method === 'POST' && denyMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const request = denyAccessRequest(state, ws.id, decodeURIComponent(denyMatch[1]), body.reason, auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'access_request.denied',
          resourceType: 'access_request',
          resourceId: request.id,
          details: { buyerCompany: request.buyerCompany, reason: request.deniedReason }
        });
        await emitEvent(ws.id, 'access_request.denied', { requestId: request.id, buyerCompany: request.buyerCompany });
        sendJson(res, 200, { request });
        return;
      }

      const revokeMatch = pathname.match(/^\/api\/access-requests\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const request = revokeAccessRequest(state, ws.id, decodeURIComponent(revokeMatch[1]), body.reason, auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'access_request.revoked',
          resourceType: 'access_request',
          resourceId: request.id,
          details: { buyerCompany: request.buyerCompany, jtiRevoked: request.tokenJti }
        });
        await emitEvent(ws.id, 'access_request.revoked', { requestId: request.id, buyerCompany: request.buyerCompany });
        sendJson(res, 200, { request });
        return;
      }

      if (method === 'GET' && pathname === '/api/downloads') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const downloads = (state.downloadLogs || []).filter((d) => d.workspaceId === ws.id);
        sendJson(res, 200, { downloads });
        return;
      }

      if (method === 'POST' && pathname === '/api/nda/verify') {
        const body = await readJsonBody(req);
        const result = verifyNdaReceipt(body.receipt, state.signingKeys);
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/keys/signing/rotate') {
        const auth = requireAuth(req, urlObj, ['admin']);
        const ws = resolveWorkspace(urlObj, auth);
        const prev = state.signingKeys.find((k) => k.status === 'active');
        if (prev) {
          prev.status = 'retired';
          prev.retiredAt = new Date().toISOString();
        }
        const nextKey = generateEd25519Keypair();
        state.signingKeys.push(nextKey);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'signing_key.rotated',
          resourceType: 'signing_key',
          resourceId: nextKey.kid,
          details: { previousKid: prev ? prev.kid : null, newKid: nextKey.kid, fingerprint: nextKey.fingerprint }
        });
        persist();
        sendJson(res, 200, {
          newKey: { kid: nextKey.kid, fingerprint: nextKey.fingerprint, publicJwk: nextKey.publicJwk },
          previousKid: prev ? prev.kid : null,
          totalActiveOrRetiredKeys: state.signingKeys.length
        });
        return;
      }

      // Subprocessors & Change Notices
      if (method === 'GET' && pathname === '/api/subprocessors') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const subprocessors = (state.subprocessors || []).filter((s) => s.workspaceId === ws.id);
        sendJson(res, 200, { subprocessors });
        return;
      }

      if (method === 'POST' && pathname === '/api/subprocessors') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const sub = createSubprocessor(state, ws.id, body);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'subprocessor.created',
          resourceType: 'subprocessor',
          resourceId: sub.id,
          details: { name: sub.name, status: sub.status }
        });
        await emitEvent(ws.id, 'subprocessor.created', { id: sub.id, name: sub.name, status: sub.status });
        sendJson(res, 201, { subprocessor: sub });
        return;
      }

      const subMatch = pathname.match(/^\/api\/subprocessors\/([^/]+)$/);
      if (method === 'PATCH' && subMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const sub = updateSubprocessor(state, ws.id, decodeURIComponent(subMatch[1]), body);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'subprocessor.updated',
          resourceType: 'subprocessor',
          resourceId: sub.id,
          details: { name: sub.name, status: sub.status }
        });
        persist();
        sendJson(res, 200, { subprocessor: sub });
        return;
      }

      if (method === 'GET' && pathname === '/api/subprocessor-notices') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const notices = (state.subprocessorNotices || []).filter((n) => n.workspaceId === ws.id);
        sendJson(res, 200, { notices });
        return;
      }

      if (method === 'POST' && pathname === '/api/subprocessor-notices') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const result = publishSubprocessorNotice(state, ws.id, body, auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'subprocessor_notice.published',
          resourceType: 'subprocessor_notice',
          resourceId: result.notice.id,
          details: {
            title: result.notice.title,
            effectiveDate: result.notice.effectiveDate,
            notifiedSubscribers: result.notifiedSubscribers
          }
        });
        await emitEvent(ws.id, 'subprocessor_notice.published', result.notice);
        sendJson(res, 201, result);
        return;
      }

      if (method === 'GET' && pathname === '/api/subscribers') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const subscribers = (state.subscribers || []).filter((s) => s.workspaceId === ws.id);
        sendJson(res, 200, { subscribers });
        return;
      }

      // Security Questionnaire Answer Bank & BM25 Auto-Filler
      if (method === 'GET' && pathname === '/api/answer-bank') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const entries = (state.answerBank || []).filter((e) => e.workspaceId === ws.id);
        sendJson(res, 200, { entries });
        return;
      }

      if (method === 'POST' && pathname === '/api/answer-bank') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const entry = createAnswerBankEntry(state, ws.id, body, auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'answer_bank.created',
          resourceType: 'answer_bank',
          resourceId: entry.id,
          details: { category: entry.category }
        });
        persist();
        sendJson(res, 201, { entry });
        return;
      }

      const bankPatchMatch = pathname.match(/^\/api\/answer-bank\/([^/]+)$/);
      if (method === 'PATCH' && bankPatchMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const entry = updateAnswerBankEntry(state, ws.id, decodeURIComponent(bankPatchMatch[1]), body);
        persist();
        sendJson(res, 200, { entry });
        return;
      }

      if (method === 'POST' && pathname === '/api/answer-bank/search') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const entries = (state.answerBank || []).filter((e) => e.workspaceId === ws.id);
        const matches = searchAnswerBank(entries, body.query || '', body.limit || 5);
        sendJson(res, 200, { query: body.query || '', matches });
        return;
      }

      if (method === 'GET' && pathname === '/api/questionnaires') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const questionnaires = (state.questionnaires || []).filter((q) => q.workspaceId === ws.id);
        sendJson(res, 200, { questionnaires });
        return;
      }

      if (method === 'POST' && pathname === '/api/questionnaires') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const project = createQuestionnaireProject(state, ws.id, body, auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'questionnaire.created',
          resourceType: 'questionnaire',
          resourceId: project.id,
          details: {
            buyerCompany: project.buyerCompany,
            totalItems: project.stats.total,
            coveragePct: project.stats.coveragePct
          }
        });
        await emitEvent(ws.id, 'questionnaire.created', {
          id: project.id,
          title: project.title,
          buyerCompany: project.buyerCompany,
          coveragePct: project.stats.coveragePct
        });
        sendJson(res, 201, { questionnaire: project });
        return;
      }

      const qGetMatch = pathname.match(/^\/api\/questionnaires\/([^/]+)$/);
      if (method === 'GET' && qGetMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const project = (state.questionnaires || []).find(
          (q) => q.id === decodeURIComponent(qGetMatch[1]) && q.workspaceId === ws.id
        );
        if (!project) throw Object.assign(new Error('Questionnaire not found'), { statusCode: 404, code: 'QUESTIONNAIRE_NOT_FOUND' });
        sendJson(res, 200, { questionnaire: project });
        return;
      }

      const qAutoFillMatch = pathname.match(/^\/api\/questionnaires\/([^/]+)\/autofill$/);
      if (method === 'POST' && qAutoFillMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const project = runQuestionnaireAutoFill(state, ws.id, decodeURIComponent(qAutoFillMatch[1]), body);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'questionnaire.autofilled',
          resourceType: 'questionnaire',
          resourceId: project.id,
          details: project.stats
        });
        persist();
        sendJson(res, 200, { questionnaire: project });
        return;
      }

      const qItemMatch = pathname.match(/^\/api\/questionnaires\/([^/]+)\/items\/([^/]+)$/);
      if (method === 'PATCH' && qItemMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const result = updateQuestionnaireItem(
          state,
          ws.id,
          decodeURIComponent(qItemMatch[1]),
          decodeURIComponent(qItemMatch[2]),
          body,
          auth.name
        );
        persist();
        sendJson(res, 200, result);
        return;
      }

      const qApproveAllMatch = pathname.match(/^\/api\/questionnaires\/([^/]+)\/approve-all$/);
      if (method === 'POST' && qApproveAllMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const ws = resolveWorkspace(urlObj, auth);
        const result = approveAllMatchedItems(state, ws.id, decodeURIComponent(qApproveAllMatch[1]), auth.name);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'questionnaire.approved_all',
          resourceType: 'questionnaire',
          resourceId: result.project.id,
          details: { approvedCount: result.approvedCount, status: result.project.status }
        });
        await emitEvent(ws.id, 'questionnaire.completed', {
          id: result.project.id,
          buyerCompany: result.project.buyerCompany,
          status: result.project.status
        });
        sendJson(res, 200, result);
        return;
      }

      const qExportMatch = pathname.match(/^\/api\/questionnaires\/([^/]+)\/export$/);
      if (method === 'GET' && qExportMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const project = (state.questionnaires || []).find(
          (q) => q.id === decodeURIComponent(qExportMatch[1]) && q.workspaceId === ws.id
        );
        if (!project) throw Object.assign(new Error('Questionnaire not found'), { statusCode: 404, code: 'QUESTIONNAIRE_NOT_FOUND' });
        const fmt = (urlObj.searchParams.get('format') || 'csv').toLowerCase();
        if (fmt === 'json') {
          sendJson(res, 200, { questionnaire: toBuyerSafeQuestionnaire(project) });
          return;
        }
        const buf = exportQuestionnaireCsv(project);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="trustforge-questionnaire-${project.id}.csv"`,
          'Cache-Control': 'no-store'
        });
        res.end(buf);
        return;
      }

      // Scoped RBAC API Keys
      if (method === 'GET' && pathname === '/api/api-keys') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const keys = (state.apiKeys || [])
          .filter((k) => !auth.workspaceId || !k.workspaceId || k.workspaceId === auth.workspaceId)
          .map((k) => ({
            id: k.id,
            workspaceId: k.workspaceId,
            name: k.name,
            role: k.role,
            prefix: k.prefix,
            status: k.status,
            createdAt: k.createdAt,
            revokedAt: k.revokedAt || null
          }));
        sendJson(res, 200, { apiKeys: keys });
        return;
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        const auth = requireAuth(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'security_officer', 'public_portal', 'observer'].includes(body.role)
          ? body.role
          : 'security_officer';
        const wsId = role === 'admin' && body.global ? null : resolveWorkspace(urlObj, auth, body).id;
        const generated = generateApiKey(role);
        const keyRecord = {
          id: randomId('key'),
          workspaceId: wsId,
          name: String(body.name || `${role} key`).trim(),
          role: generated.role,
          prefix: generated.prefix,
          hash: generated.hash,
          status: 'active',
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(keyRecord);
        appendAudit(state, {
          workspaceId: wsId,
          actor: auth.name,
          action: 'api_key.created',
          resourceType: 'api_key',
          resourceId: keyRecord.id,
          details: { role: keyRecord.role, prefix: keyRecord.prefix }
        });
        persist();
        sendJson(res, 201, {
          apiKey: {
            id: keyRecord.id,
            workspaceId: keyRecord.workspaceId,
            name: keyRecord.name,
            role: keyRecord.role,
            prefix: keyRecord.prefix,
            rawKey: generated.raw,
            status: keyRecord.status
          }
        });
        return;
      }

      const keyRevokeMatch = pathname.match(/^\/api\/api-keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && keyRevokeMatch) {
        const auth = requireAuth(req, urlObj, ['admin']);
        const keyRec = (state.apiKeys || []).find((k) => k.id === decodeURIComponent(keyRevokeMatch[1]));
        if (!keyRec) throw Object.assign(new Error('API key not found'), { statusCode: 404, code: 'KEY_NOT_FOUND' });
        keyRec.status = 'revoked';
        keyRec.revokedAt = new Date().toISOString();
        appendAudit(state, {
          workspaceId: keyRec.workspaceId,
          actor: auth.name,
          action: 'api_key.revoked',
          resourceType: 'api_key',
          resourceId: keyRec.id,
          details: { prefix: keyRec.prefix }
        });
        persist();
        sendJson(res, 200, { revoked: true, id: keyRec.id });
        return;
      }

      // SSRF-Guarded Webhooks + Rotation + Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const webhooks = (state.webhooks || [])
          .filter((w) => w.workspaceId === ws.id)
          .map((w) => ({
            id: w.id,
            workspaceId: w.workspaceId,
            url: w.url,
            format: w.format,
            events: w.events,
            status: w.status,
            secretPreview: `${w.secret.slice(0, 12)}...`,
            hasPreviousSecret: Boolean(w.previousSecret && w.previousSecretExpiresAt && Date.now() < Date.parse(w.previousSecretExpiresAt)),
            createdAt: w.createdAt,
            rotatedAt: w.rotatedAt || null
          }));
        sendJson(res, 200, { webhooks });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const body = await readJsonBody(req);
        const ws = resolveWorkspace(urlObj, auth, body);
        const safeUrl = assertSafeWebhookUrl(body.url, webhookOpts);
        const webhook = {
          id: randomId('wh'),
          workspaceId: ws.id,
          url: safeUrl,
          format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ['*'],
          secret: `whsec_${crypto.randomBytes(24).toString('hex')}`,
          previousSecret: null,
          previousSecretExpiresAt: null,
          status: 'active',
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(webhook);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'webhook.created',
          resourceType: 'webhook',
          resourceId: webhook.id,
          details: { url: webhook.url, format: webhook.format }
        });
        persist();
        sendJson(res, 201, { webhook });
        return;
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const ws = resolveWorkspace(urlObj, auth);
        const wh = (state.webhooks || []).find((w) => w.id === decodeURIComponent(whRotateMatch[1]) && w.workspaceId === ws.id);
        if (!wh) throw Object.assign(new Error('Webhook not found'), { statusCode: 404, code: 'WEBHOOK_NOT_FOUND' });
        rotateWebhookSecret(wh, 24);
        appendAudit(state, {
          workspaceId: ws.id,
          actor: auth.name,
          action: 'webhook.secret_rotated',
          resourceType: 'webhook',
          resourceId: wh.id,
          details: { previousSecretExpiresAt: wh.previousSecretExpiresAt }
        });
        persist();
        sendJson(res, 200, {
          id: wh.id,
          secret: wh.secret,
          previousSecretExpiresAt: wh.previousSecretExpiresAt
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/webhook-deliveries') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const deliveries = (state.webhookDeliveries || []).filter((d) => d.workspaceId === ws.id).slice(0, 100);
        sendJson(res, 200, { deliveries });
        return;
      }

      const whReplayMatch = pathname.match(/^\/api\/webhook-deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const ws = resolveWorkspace(urlObj, auth);
        const orig = (state.webhookDeliveries || []).find(
          (d) => d.id === decodeURIComponent(whReplayMatch[1]) && d.workspaceId === ws.id
        );
        if (!orig) throw Object.assign(new Error('Delivery not found'), { statusCode: 404, code: 'DELIVERY_NOT_FOUND' });
        const wh = (state.webhooks || []).find((w) => w.id === orig.webhookId && w.workspaceId === ws.id);
        if (!wh) throw Object.assign(new Error('Webhook endpoint no longer exists'), { statusCode: 404, code: 'WEBHOOK_NOT_FOUND' });
        const replayData = orig.payload?.data || orig.payload?.trustforge?.data || orig.payload || {};
        const replayed = await deliverSingleWebhook(wh, orig.eventType, replayData, webhookOpts);
        replayed.replayedFrom = orig.id;
        state.webhookDeliveries.unshift(replayed);
        persist();
        sendJson(res, 200, { delivery: replayed });
        return;
      }

      // Audit Chain & Compliance Exports
      if (method === 'GET' && pathname === '/api/audit') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const entries = (state.auditLog || []).filter((e) => !e.workspaceId || e.workspaceId === ws.id).slice(-200).reverse();
        sendJson(res, 200, { entries, verification: verifyAuditChain(state.auditLog || []) });
        return;
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        sendJson(res, 200, verifyAuditChain(state.auditLog || []));
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/csv') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const type = (urlObj.searchParams.get('type') || 'controls').toLowerCase();
        let buf;
        if (type === 'access_requests') buf = exportAccessRequestsCsv(state, ws.id);
        else if (type === 'subprocessors') buf = exportSubprocessorsCsv(state, ws.id);
        else if (type === 'audit') buf = exportAuditCsv(state, ws.id);
        else buf = exportControlsCsv(state, ws.id);

        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="trustforge-${type}.csv"`,
          'Cache-Control': 'no-store'
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/security-pack') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer', 'observer']);
        const ws = resolveWorkspace(urlObj, auth);
        const mode = urlObj.searchParams.get('mode') === 'buyer' ? 'buyer' : 'executive';
        const html = renderSecurityPackHtml(state, ws, mode);
        sendText(res, 200, html, 'text/html; charset=utf-8');
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/forensic') {
        const auth = requireAuth(req, urlObj, ['admin', 'security_officer']);
        const ws = resolveWorkspace(urlObj, auth);
        sendJson(res, 200, buildForensicBundle(state, ws));
        return;
      }

      sendJson(res, 404, { error: 'Route not found', path: pathname });
    } catch (err) {
      const code = err.statusCode || 500;
      sendJson(res, code, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR'
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  function closeServer() {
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
    state,
    store,
    sseHub,
    close: closeServer
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3028;
  const host = process.env.HOST || '127.0.0.1';
  const app = createTrustForgeServer({
    dataPath: process.env.TRUSTFORGE_DATA_PATH || path.join(__dirname, '..', 'data', 'trustforge-state.json'),
    allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === 'true'
  });
  app.server.listen(port, host, () => {
    console.log(`[TrustForge] Security Trust Center running at http://${host}:${port}`);
    console.log(`[TrustForge] Studio UI: http://${host}:${port}/ | Buyer Trust Portal: http://${host}:${port}/portal`);
  });
}

module.exports = { createTrustForgeServer };
