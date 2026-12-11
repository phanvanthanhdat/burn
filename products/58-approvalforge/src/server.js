'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const {
  randomId,
  sanitizeObject,
  normalizeSlug,
  exportPublicJwks,
  verifyEd25519Certificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  generateApiKey,
  authenticateApiKey,
  checkRole,
  checkKeyScope,
  actorLabel,
} = require('./security');
const { ApprovalForgeStore } = require('./store');
const {
  lintDoaPolicy,
  createDoaPolicy,
  updateDoaPolicy,
  createDelegation,
} = require('./policy-engine');
const {
  createBudget,
  freezeBudget,
  computeBudgetSummary,
} = require('./budget-engine');
const {
  createRequisition,
  decideApprovalStep,
  voidPurchaseOrder,
} = require('./workflow-engine');
const {
  recordGoodsReceipt,
  submitVendorInvoice,
  runThreeWayMatch,
  resolveVarianceHold,
  evaluatePaymentGate,
} = require('./matching-engine');
const { requestWaiver, decideWaiver } = require('./waiver-engine');
const {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  shredVaultArtifact,
  summarizeArtifact,
} = require('./vault-engine');
const {
  computeWorkspacePosture,
  issuePostureCertificate,
  runRadarSweep,
} = require('./radar-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent,
  replayDelivery,
  summarizeWebhook,
} = require('./webhook-engine');
const {
  exportPurchaseOrdersCsv,
  exportMatchesCsv,
  exportBudgetsCsv,
  renderAuditPackHtml,
  renderPrometheusMetrics,
} = require('./exporters');
const { SseHub } = require('./sse-hub');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 4 * 1024 * 1024;

const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join('; ');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function applySecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, status, data) {
  applySecurityHeaders(res, false);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  applySecurityHeaders(res, contentType.startsWith('text/html'));
  const buf = Buffer.isBuffer(text) ? text : Buffer.from(String(text), 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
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
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filePath) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const content = fs.readFileSync(filePath);
  sendText(res, 200, contentType, content);
}

function createApp({
  dataFile = null,
  seed = true,
  allowLocalhostWebhooks = false,
} = {}) {
  const store = new ApprovalForgeStore({ filePath: dataFile });
  const sseHub = new SseHub();
  const seedResult = seed ? seedDemoWorkspace(store) : { seeded: false, keys: null };

  function emitEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    dispatchWebhookEvent(store, eventName, payload, { allowLocalhost: allowLocalhostWebhooks }).catch(() => {});
  }

  function extractApiKey(req, urlObj) {
    return (
      req.headers['x-api-key'] ||
      req.headers.authorization ||
      urlObj.searchParams.get('apiKey') ||
      ''
    );
  }

  function requireAuth(req, res, urlObj, allowedRoles = null) {
    const rawKey = extractApiKey(req, urlObj);
    const actor = authenticateApiKey(rawKey, store.state.apiKeys);
    if (!actor) {
      sendJson(res, 401, { code: 'INVALID_API_KEY', error: 'Missing, invalid, or revoked API key' });
      return null;
    }
    if (allowedRoles && !checkRole(actor, allowedRoles)) {
      sendJson(res, 403, { code: 'INSUFFICIENT_ROLE', error: `Role "${actor.role}" is not authorized for this action` });
      return null;
    }
    return actor;
  }

  function enforceScope(res, actor, scope) {
    const check = checkKeyScope(actor, scope);
    if (!check.ok) {
      sendJson(res, 403, { code: 'KEY_SCOPE_FORBIDDEN', error: check.reason });
      return false;
    }
    return true;
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // --- Public & Unauthenticated Endpoints ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'ApprovalForge',
          version: '1.0.0',
          workspaceFrozen: Boolean(store.state.workspaceFreeze?.frozen),
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, exportPublicJwks(store.state.signingKeys));
      }

      if (method === 'GET' && pathname === '/api/public/summary') {
        const posture = computeWorkspacePosture(store);
        return sendJson(res, 200, {
          product: 'ApprovalForge',
          workspaceName: store.state.workspaceName,
          postureScore: posture.postureScore,
          grade: posture.grade,
          cleanMatchRatePct: posture.cleanMatchRatePct,
          issuedPos: posture.issuedPos,
          workspaceFrozen: posture.workspaceFrozen,
          latestPostureCertificate: store.state.postureCerts[store.state.postureCerts.length - 1] || null,
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', renderPrometheusMetrics(store));
      }

      // Static UI & Widget
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'styles.css'));
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'app.js'));
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.js'));
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'widget.js'));
      }
      if (method === 'GET' && (pathname === '/portal' || /^\/portal\/[a-z0-9-_]+$/i.test(pathname))) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
      }

      // --- Zero-Leakage Vendor Portal Endpoints ---
      const portalAuthMatch = pathname.match(/^\/api\/portal\/([a-z0-9-_]+)\/auth$/i);
      if (method === 'POST' && portalAuthMatch) {
        const slug = normalizeSlug(portalAuthMatch[1]);
        const portal = store.state.portals.find((p) => p.slug === slug && p.active);
        if (!portal) {
          return sendJson(res, 404, { code: 'PORTAL_NOT_FOUND', error: 'Vendor portal not found' });
        }
        const body = await readJsonBody(req);
        if (!verifyPin(body.pin, portal.pinHash)) {
          return sendJson(res, 401, { code: 'INVALID_PORTAL_PIN', error: 'Invalid vendor portal PIN' });
        }
        const { token, claims } = issuePortalToken(
          { portalId: portal.id, slug: portal.slug, vendorId: portal.vendorId, ttlSec: 3600 },
          store.state.portalSecret,
        );
        store.appendAudit({
          action: 'portal.authenticated',
          actor: `vendor:${portal.vendorId}`,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { slug: portal.slug, jti: claims.jti },
        });
        store.save();
        return sendJson(res, 200, {
          ok: true,
          token,
          jti: claims.jti,
          expiresAt: new Date(claims.exp * 1000).toISOString(),
          vendorName: portal.vendorName,
          vendorId: portal.vendorId,
        });
      }

      const portalSubMatch = pathname.match(/^\/api\/portal\/([a-z0-9-_]+)\/(overview|invoices)$/i);
      if (portalSubMatch) {
        const slug = normalizeSlug(portalSubMatch[1]);
        const action = portalSubMatch[2].toLowerCase();
        const rawTok = String(req.headers['x-portal-token'] || req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
        const verified = verifyPortalToken(rawTok, store.state.portalSecret, store.state.revokedJtis);
        if (!verified.valid) {
          return sendJson(res, 401, { code: verified.code, error: 'Unauthorized vendor portal token' });
        }
        if (verified.claims.slug !== slug) {
          return sendJson(res, 403, { code: 'PORTAL_SCOPE_MISMATCH', error: 'Token does not match this vendor portal' });
        }
        const portal = store.state.portals.find((p) => p.id === verified.claims.portalId && p.active);
        if (!portal) {
          return sendJson(res, 404, { code: 'PORTAL_NOT_FOUND', error: 'Vendor portal inactive' });
        }

        if (method === 'GET' && action === 'overview') {
          // Strict Zero-Leakage: ONLY this vendor's POs & Invoices; NEVER internalNotes, budgets, costCenter, webhooks, or other vendors
          const summarizeCertReceipt = (cert) => (cert
            ? {
                certType: cert.certType,
                kid: cert.kid,
                alg: cert.alg,
                issuedAt: cert.issuedAt,
                payloadSha256: cert.payloadSha256,
                signature: cert.signature,
              }
            : null);

          const vendorPos = store.state.purchaseOrders
            .filter((p) => p.vendorId === portal.vendorId)
            .map((p) => ({
              poNumber: p.poNumber,
              vendorName: p.vendorName,
              currency: p.currency,
              lineItems: p.lineItems,
              totalCents: p.totalCents,
              status: p.status,
              notes: p.notes,
              issuedAt: p.issuedAt,
              certificateReceipt: summarizeCertReceipt(p.certificate),
            }));

          const vendorInvoices = store.state.invoices
            .filter((i) => i.vendorId === portal.vendorId)
            .map((i) => {
              const match = store.state.matches.find((m) => m.invoiceId === i.id);
              return {
                id: i.id,
                poNumber: i.poNumber,
                invoiceNumber: i.invoiceNumber,
                totalCents: i.totalCents,
                status: i.status,
                submittedAt: i.submittedAt,
                matchStatus: match ? match.status : null,
                matchCertificateReceipt: summarizeCertReceipt(match?.certificate),
              };
            });

          return sendJson(res, 200, {
            portal: { slug: portal.slug, vendorId: portal.vendorId, vendorName: portal.vendorName },
            purchaseOrders: vendorPos,
            invoices: vendorInvoices,
          });
        }

        if (method === 'POST' && action === 'invoices') {
          const body = await readJsonBody(req);
          const result = submitVendorInvoice(store, {
            ...body,
            vendorId: portal.vendorId,
            submittedVia: `portal:${portal.slug}`,
          }, `vendor:${portal.vendorId}`);
          if (!result.ok) {
            return sendJson(res, result.status || 400, { code: result.code, error: result.error });
          }
          store.save();
          emitEvent('invoice.submitted', {
            invoiceId: result.invoice.id,
            poNumber: result.invoice.poNumber,
            vendorId: portal.vendorId,
            matchStatus: result.match?.status || null,
          });
          return sendJson(res, 201, {
            ok: true,
            invoice: {
              id: result.invoice.id,
              poNumber: result.invoice.poNumber,
              invoiceNumber: result.invoice.invoiceNumber,
              totalCents: result.invoice.totalCents,
              status: result.invoice.status,
            },
            match: result.match
              ? {
                  id: result.match.id,
                  status: result.match.status,
                  totalVarianceCents: result.match.totalVarianceCents,
                  variances: result.match.variances,
                  certificate: result.match.certificate,
                }
              : null,
          });
        }
      }

      // --- Authenticated API Endpoints ---
      if (method === 'GET' && pathname === '/api/stream') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        sseHub.addClient(res);
        return undefined;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const posture = computeWorkspacePosture(store);
        return sendJson(res, 200, {
          workspaceName: store.state.workspaceName,
          workspaceFreeze: store.state.workspaceFreeze,
          posture,
          latestPostureCertificate: store.state.postureCerts[store.state.postureCerts.length - 1] || null,
          recentAlerts: store.state.alerts.slice(-10).reverse(),
          auditChain: store.verifyAuditChain(),
          activeSigningKid: store.state.signingKeys.active.kid,
          activeVaultKek: store.state.vaultKeys.activeVersion,
        });
      }

      // --- DoA Policies & OOO Delegations ---
      if (method === 'POST' && pathname === '/api/policies/lint') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'approver', 'observer']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const lint = lintDoaPolicy(body);
        return sendJson(res, lint.ok ? 200 : 409, lint);
      }

      if (method === 'GET' && pathname === '/api/policies') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        return sendJson(res, 200, { policies: store.state.doaPolicies, delegations: store.state.delegations });
      }

      if (method === 'POST' && pathname === '/api/policies') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const resPol = createDoaPolicy(store, body, actor);
        if (!resPol.ok) return sendJson(res, resPol.status, resPol);
        store.save();
        return sendJson(res, 201, resPol);
      }

      const polPatchMatch = pathname.match(/^\/api\/policies\/([a-z0-9-_]+)$/i);
      if (method === 'PATCH' && polPatchMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const resPol = updateDoaPolicy(store, polPatchMatch[1], body, actor);
        if (!resPol.ok) return sendJson(res, resPol.status, resPol);
        store.save();
        return sendJson(res, 200, resPol);
      }

      if (method === 'POST' && pathname === '/api/delegations') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'approver']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const resDel = createDelegation(store, body, actor);
        if (!resDel.ok) return sendJson(res, resDel.status, resDel);
        store.save();
        return sendJson(res, 201, resDel);
      }

      // --- Budgets & Freeze Controls ---
      if (method === 'GET' && pathname === '/api/budgets') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const budgets = store.state.budgets
          .filter((b) => checkKeyScope(actor, { department: b.department, costCenter: b.costCenter }).ok)
          .map((b) => computeBudgetSummary(store, b));
        return sendJson(res, 200, { budgets });
      }

      if (method === 'POST' && pathname === '/api/budgets') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        if (!enforceScope(res, actor, { department: body.department, costCenter: body.costCenter })) return undefined;
        const result = createBudget(store, body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        return sendJson(res, 201, { ok: true, budget: computeBudgetSummary(store, result.budget) });
      }

      const bdgFreezeMatch = pathname.match(/^\/api\/budgets\/([^/]+)\/freeze$/i);
      if (method === 'POST' && bdgFreezeMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = freezeBudget(store, decodeURIComponent(bdgFreezeMatch[1]), body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        emitEvent('budget.freeze_changed', { budgetId: result.budget.id, costCenter: result.budget.costCenter, frozen: result.budget.frozen });
        return sendJson(res, 200, { ok: true, budget: computeBudgetSummary(store, result.budget) });
      }

      if (method === 'POST' && pathname === '/api/workspace/freeze') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        store.state.workspaceFreeze = {
          frozen: Boolean(body.frozen),
          reason: body.frozen ? String(body.reason || 'CFO global spend freeze').trim() : '',
          updatedAt: new Date().toISOString(),
          updatedBy: actorLabel(actor),
        };
        store.appendAudit({
          action: store.state.workspaceFreeze.frozen ? 'workspace.frozen' : 'workspace.unfrozen',
          actor,
          resourceType: 'workspace',
          resourceId: 'global',
          details: { reason: store.state.workspaceFreeze.reason },
        });
        store.save();
        emitEvent('workspace.freeze_changed', store.state.workspaceFreeze);
        return sendJson(res, 200, { ok: true, workspaceFreeze: store.state.workspaceFreeze });
      }

      // --- Requisitions & Multi-Tier Approvals ---
      if (method === 'GET' && pathname === '/api/requisitions') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const list = store.state.requisitions.filter((r) => checkKeyScope(actor, { department: r.department, costCenter: r.costCenter }).ok);
        return sendJson(res, 200, { requisitions: list });
      }

      if (method === 'POST' && pathname === '/api/requisitions') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'approver']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        if (!enforceScope(res, actor, { department: body.department, costCenter: body.costCenter })) return undefined;
        const result = createRequisition(store, body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        if (!result.idempotentReplay) {
          emitEvent('requisition.created', {
            requisitionId: result.requisition.id,
            department: result.requisition.department,
            costCenter: result.requisition.costCenter,
            totalCents: result.requisition.totalCents,
            status: result.requisition.status,
          });
        }
        return sendJson(res, result.idempotentReplay ? 200 : 201, result);
      }

      const reqDecideMatch = pathname.match(/^\/api\/requisitions\/([^/]+)\/decide$/i);
      if (method === 'POST' && reqDecideMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'approver']);
        if (!actor) return undefined;
        const reqObj = store.state.requisitions.find((r) => r.id === reqDecideMatch[1]);
        if (reqObj && !enforceScope(res, actor, { department: reqObj.department, costCenter: reqObj.costCenter })) return undefined;
        const body = await readJsonBody(req);
        const result = decideApprovalStep(store, reqDecideMatch[1], body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        if (result.purchaseOrder) {
          emitEvent('po.issued', {
            poNumber: result.purchaseOrder.poNumber,
            requisitionId: result.requisition.id,
            vendorId: result.purchaseOrder.vendorId,
            totalCents: result.purchaseOrder.totalCents,
          });
        }
        return sendJson(res, 200, result);
      }

      // --- Purchase Orders, Goods Receipts, Invoices & 3-Way Matching ---
      if (method === 'GET' && pathname === '/api/purchase-orders') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const list = store.state.purchaseOrders.filter((p) => checkKeyScope(actor, { department: p.department, costCenter: p.costCenter }).ok);
        return sendJson(res, 200, { purchaseOrders: list });
      }

      const poVoidMatch = pathname.match(/^\/api\/purchase-orders\/([^/]+)\/void$/i);
      if (method === 'POST' && poVoidMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = voidPurchaseOrder(store, decodeURIComponent(poVoidMatch[1]), body.reason, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/receipts') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'approver']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = recordGoodsReceipt(store, body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        return sendJson(res, 201, result);
      }

      if (method === 'GET' && pathname === '/api/invoices') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        return sendJson(res, 200, { invoices: store.state.invoices, receipts: store.state.goodsReceipts });
      }

      if (method === 'POST' && pathname === '/api/invoices') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = submitVendorInvoice(store, body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        emitEvent('invoice.submitted', {
          invoiceId: result.invoice.id,
          poNumber: result.invoice.poNumber,
          matchStatus: result.match?.status || null,
        });
        if (result.match) {
          emitEvent(result.match.status === 'matched_cleared' ? 'match.cleared' : 'match.variance_hold', {
            matchId: result.match.id,
            poNumber: result.match.poNumber,
            totalVarianceCents: result.match.totalVarianceCents,
          });
        }
        return sendJson(res, 201, result);
      }

      if (method === 'GET' && pathname === '/api/matches') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const list = store.state.matches.filter((m) => checkKeyScope(actor, { department: m.department, costCenter: m.costCenter }).ok);
        return sendJson(res, 200, { matches: list });
      }

      const invMatchPath = pathname.match(/^\/api\/invoices\/([^/]+)\/match$/i);
      if (method === 'POST' && invMatchPath) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = runThreeWayMatch(store, invMatchPath[1], body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        return sendJson(res, 200, result);
      }

      const resolveMatchPath = pathname.match(/^\/api\/matches\/([^/]+)\/resolve$/i);
      if (method === 'POST' && resolveMatchPath) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = resolveVarianceHold(store, resolveMatchPath[1], body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        emitEvent('match.resolved', { matchId: result.match.id, status: result.match.status });
        return sendJson(res, 200, result);
      }

      // --- ERP Payment Release Gate ---
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'erp_runtime', 'observer']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const gate = evaluatePaymentGate(store, body);
        return sendJson(res, gate.httpStatus || 200, gate);
      }

      // --- CFO Budget Override Waivers ---
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        return sendJson(res, 200, { waivers: store.state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'approver']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = requestWaiver(store, body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        return sendJson(res, 201, result);
      }

      const wavDecideMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/decide$/i);
      if (method === 'POST' && wavDecideMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = decideWaiver(store, wavDecideMatch[1], body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        emitEvent('waiver.decided', { waiverId: result.waiver.id, status: result.waiver.status });
        return sendJson(res, 200, result);
      }

      // --- AES-256-GCM Vendor Compliance & Quote Vault ---
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'observer']);
        if (!actor) return undefined;
        return sendJson(res, 200, {
          activeKekVersion: store.state.vaultKeys.activeVersion,
          artifacts: store.state.vaultArtifacts.map(summarizeArtifact),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = storeVaultArtifact(store, body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        return sendJson(res, 201, result);
      }

      const vltDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/i);
      if (method === 'POST' && vltDecryptMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = decryptVaultArtifact(store, vltDecryptMatch[1], body, actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        return sendJson(res, 200, result);
      }

      const vltShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/i);
      if (method === 'POST' && vltShredMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo']);
        if (!actor) return undefined;
        const result = shredVaultArtifact(store, vltShredMatch[1], actor);
        if (!result.ok) return sendJson(res, result.status, result);
        store.save();
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo']);
        if (!actor) return undefined;
        const result = rotateVaultKek(store, actor);
        store.save();
        return sendJson(res, 200, result);
      }

      // --- Vendor Portal Management & JTI Revocation ---
      if (method === 'GET' && pathname === '/api/portals') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'observer']);
        if (!actor) return undefined;
        const portals = store.state.portals.map((p) => ({
          id: p.id,
          slug: p.slug,
          vendorId: p.vendorId,
          vendorName: p.vendorName,
          active: p.active,
          createdAt: p.createdAt,
        }));
        return sendJson(res, 200, { portals, revokedJtiCount: store.state.revokedJtis.length });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const slug = normalizeSlug(body.slug || body.vendorName || '');
        const vendorId = String(body.vendorId || '').trim();
        const pin = String(body.pin || '').trim();
        if (!slug || !vendorId || pin.length < 4) {
          return sendJson(res, 400, { code: 'INVALID_PORTAL_INPUT', error: 'slug, vendorId, and pin (>= 4 chars) are required' });
        }
        if (store.state.portals.some((p) => p.slug === slug)) {
          return sendJson(res, 409, { code: 'PORTAL_SLUG_EXISTS', error: `Portal slug "${slug}" already exists` });
        }
        const portal = {
          id: randomId('prt', 6),
          slug,
          vendorId,
          vendorName: String(body.vendorName || vendorId).trim(),
          pinHash: hashPin(pin),
          active: true,
          createdAt: new Date().toISOString(),
          createdBy: actorLabel(actor),
        };
        store.state.portals.push(portal);
        store.appendAudit({
          action: 'portal.created',
          actor,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { slug, vendorId },
        });
        store.save();
        return sendJson(res, 201, {
          ok: true,
          portal: { id: portal.id, slug: portal.slug, vendorId: portal.vendorId, vendorName: portal.vendorName, active: portal.active },
        });
      }

      if (method === 'POST' && pathname === '/api/portals/revoke-jti') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) {
          return sendJson(res, 400, { code: 'MISSING_JTI', error: 'jti is required' });
        }
        if (!store.state.revokedJtis.includes(jti)) {
          store.state.revokedJtis.push(jti);
        }
        store.appendAudit({
          action: 'portal.jti_revoked',
          actor,
          resourceType: 'portal_token',
          resourceId: jti,
        });
        store.save();
        return sendJson(res, 200, { ok: true, revokedJti: jti });
      }

      // --- Radar & Certificate Verification ---
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const result = runRadarSweep(store, actor);
        store.save();
        emitEvent('radar.swept', { postureScore: result.posture.postureScore, emittedAlerts: result.emittedAlerts.length });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.certificate || body, store.state.signingKeys);
        return sendJson(res, result.valid ? 200 : 422, result);
      }

      // --- Keys & Signing Key Rotation ---
      if (method === 'GET' && pathname === '/api/keys') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo']);
        if (!actor) return undefined;
        const keys = store.state.apiKeys.map((k) => ({
          id: k.id,
          role: k.role,
          label: k.label,
          prefix: k.prefix,
          allowedDepartments: k.allowedDepartments,
          allowedCostCenters: k.allowedCostCenters,
          revoked: k.revoked,
          createdAt: k.createdAt,
        }));
        return sendJson(res, 200, { keys, signingKeys: exportPublicJwks(store.state.signingKeys) });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const { rawKey, keyRecord } = generateApiKey({
          role: body.role || 'observer',
          label: body.label || 'API Key',
          allowedDepartments: body.allowedDepartments || null,
          allowedCostCenters: body.allowedCostCenters || null,
          createdBy: actor,
        });
        store.state.apiKeys.push(keyRecord);
        store.appendAudit({
          action: 'api_key.created',
          actor,
          resourceType: 'api_key',
          resourceId: keyRecord.id,
          details: { role: keyRecord.role, allowedDepartments: keyRecord.allowedDepartments },
        });
        store.save();
        return sendJson(res, 201, { ok: true, rawKey, key: { id: keyRecord.id, role: keyRecord.role, label: keyRecord.label, prefix: keyRecord.prefix } });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/keys\/([^/]+)\/revoke$/i);
      if (method === 'POST' && keyRevokeMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return undefined;
        const keyRec = store.state.apiKeys.find((k) => k.id === keyRevokeMatch[1]);
        if (!keyRec) {
          return sendJson(res, 404, { code: 'KEY_NOT_FOUND', error: 'API key not found' });
        }
        keyRec.revoked = true;
        keyRec.revokedAt = new Date().toISOString();
        store.appendAudit({
          action: 'api_key.revoked',
          actor,
          resourceType: 'api_key',
          resourceId: keyRec.id,
        });
        store.save();
        return sendJson(res, 200, { ok: true, id: keyRec.id, revoked: true });
      }

      if (method === 'POST' && pathname === '/api/keys/signing/rotate') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo']);
        if (!actor) return undefined;
        const rotated = store.rotateSigningKey(actor);
        return sendJson(res, 200, { ok: true, ...rotated, jwks: exportPublicJwks(store.state.signingKeys) });
      }

      // --- Webhooks ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement', 'observer']);
        if (!actor) return undefined;
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map(summarizeWebhook),
          deliveries: store.state.webhookDeliveries.slice(-30).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const body = await readJsonBody(req);
        const resWh = registerWebhook(store, body, actor, { allowLocalhost: allowLocalhostWebhooks });
        if (!resWh.ok) return sendJson(res, resWh.status, resWh);
        store.save();
        return sendJson(res, 201, { ok: true, webhook: summarizeWebhook(resWh.webhook), secret: resWh.secret });
      }

      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/i);
      if (method === 'POST' && whRotMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const resWh = rotateWebhookSecret(store, whRotMatch[1], actor);
        if (!resWh.ok) return sendJson(res, resWh.status, resWh);
        store.save();
        return sendJson(res, 200, resWh);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/i);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'cfo', 'procurement']);
        if (!actor) return undefined;
        const resRep = await replayDelivery(store, whReplayMatch[1], actor, { allowLocalhost: allowLocalhostWebhooks });
        if (!resRep.ok) return sendJson(res, resRep.status, resRep);
        store.save();
        return sendJson(res, 200, resRep);
      }

      // --- Audit & Exports ---
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        return sendJson(res, 200, {
          verification: store.verifyAuditChain(),
          entries: store.state.auditLog.slice(-100).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/exports/purchase-orders.csv') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const buf = exportPurchaseOrdersCsv(store);
        return sendText(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="approvalforge-purchase-orders.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/matches.csv') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const buf = exportMatchesCsv(store);
        return sendText(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="approvalforge-matches.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/budgets.csv') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const buf = exportBudgetsCsv(store);
        return sendText(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="approvalforge-budgets.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return undefined;
        const html = renderAuditPackHtml(store);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      return sendJson(res, 404, { code: 'ROUTE_NOT_FOUND', error: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        code: err.code || 'INTERNAL_ERROR',
        error: err.message || 'Internal server error',
      });
    }
  });

  return {
    server,
    store,
    sseHub,
    seedResult,
    STRICT_CSP,
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 4058;
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.APPROVALFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'approvalforge-state.json');
  const { server, seedResult } = createApp({ dataFile, seed: true });
  server.listen(port, host, () => {
    // eslint-disable-next-line no-console
    console.log(`[ApprovalForge] Listening on http://${host}:${port}`);
    if (seedResult.seeded && seedResult.keys) {
      // eslint-disable-next-line no-console
      console.log(`[ApprovalForge] Seeded demo admin key prefix: ${seedResult.keys.admin.slice(0, 14)}... (Demo Portal: /portal/acme-cloud-vendor, PIN: 5824)`);
    }
  });
}

module.exports = {
  createApp,
  STRICT_CSP,
};
