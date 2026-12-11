import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AtomicJsonStore } from './store.js';
import { SseHub } from './sse-hub.js';
import {
  TOKEN_ROLES,
  authenticateApiToken,
  hasRole,
  createApiToken,
  sanitizeTokenRecord,
  rotateSigningKey,
  sanitizeKeyRecord,
  buildJwks,
  verifySignerPortalToken,
  revokePortalJti,
  appendAuditEntry,
  verifyAuditChain
} from './security.js';
import {
  createTemplate,
  updateTemplate,
  renderContractText,
  renderContractSafeHtml
} from './template-engine.js';
import {
  createEnvelope,
  sendEnvelope,
  issueSignerPortalLink,
  recordSignerView,
  verifySignerPin,
  submitSignerSignature,
  declineEnvelope,
  voidEnvelope,
  reassignSigner,
  sendEnvelopeReminder,
  processExpirationsAndReminders,
  bulkCreateFromTemplate,
  verifyCompletionCertificate,
  computeAnalytics,
  sanitizeEnvelopeForAdmin,
  buildSignerPortalView
} from './envelope-engine.js';
import {
  createWebhookEndpoint,
  rotateWebhookSecret,
  deleteWebhookEndpoint,
  sanitizeWebhook,
  dispatchWebhookEvent
} from './webhook-engine.js';
import {
  exportEnvelopesCsv,
  exportAuditCsv,
  renderExecutedContractHtml,
  renderComplianceReportHtml,
  buildPrometheusMetrics,
  buildForensicBundle
} from './exporters.js';
import { createInitialState } from './seed.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'no-referrer'
  });
  res.end(body);
}

function sendHtml(res, statusCode, html) {
  res.writeHead(statusCode, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  });
  res.end(html);
}

function sendText(res, statusCode, contentType, content, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(content);
}

async function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('Request body exceeds limit'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' });
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw Object.assign(new Error('Invalid JSON payload'), { statusCode: 400, code: 'INVALID_JSON' });
  }
}

function extractBearerToken(req, urlObj) {
  const authHeader = req.headers.authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  if (urlObj.searchParams.get('apiKey')) {
    return urlObj.searchParams.get('apiKey').trim();
  }
  return null;
}

function extractPortalToken(req, urlObj) {
  const h = req.headers['x-portal-token'] || '';
  if (h) return String(h).trim();
  const authHeader = req.headers.authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  return (urlObj.searchParams.get('token') || '').trim();
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return req.socket?.remoteAddress || '127.0.0.1';
}

function enforceTemplatePinning(auth, templateId) {
  if (!auth || auth.isMaster || auth.role === TOKEN_ROLES.ADMIN) return;
  if (Array.isArray(auth.allowedTemplateIds) && auth.allowedTemplateIds.length > 0) {
    if (!templateId || !auth.allowedTemplateIds.includes(templateId)) {
      throw Object.assign(
        new Error('API token is restricted to specific template IDs'),
        { statusCode: 403, code: 'TEMPLATE_SCOPE_FORBIDDEN' }
      );
    }
  }
}

function enforceEnvelopeAccess(auth, envelope) {
  if (!auth || auth.isMaster || auth.role === TOKEN_ROLES.ADMIN) return;
  if (Array.isArray(auth.allowedTemplateIds) && auth.allowedTemplateIds.length > 0) {
    if (!envelope.templateId || !auth.allowedTemplateIds.includes(envelope.templateId)) {
      throw Object.assign(
        new Error('API token does not have access to this envelope template scope'),
        { statusCode: 403, code: 'ENVELOPE_SCOPE_FORBIDDEN' }
      );
    }
  }
}

export function createSignVaultServer(options = {}) {
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.PORT || 3020);
  const host = options.host || process.env.HOST || '127.0.0.1';
  const adminKey = options.adminKey || process.env.SIGNVAULT_ADMIN_KEY || 'sv_admin_demo_key_2026';
  const masterSecret = options.masterSecret || process.env.SIGNVAULT_MASTER_SECRET || 'sv_master_secret_demo_key_change_in_prod';
  const allowPrivateWebhooks =
    options.allowPrivateWebhooks !== undefined
      ? Boolean(options.allowPrivateWebhooks)
      : process.env.SIGNVAULT_ALLOW_PRIVATE_WEBHOOKS === 'true';
  const dataFile = options.dataFile !== undefined ? options.dataFile : process.env.SIGNVAULT_DATA_FILE || null;
  const seedDemo = options.seedDemo !== undefined ? Boolean(options.seedDemo) : true;

  const store = new AtomicJsonStore(dataFile, () => createInitialState(masterSecret, { seedDemo }));
  const state = store.load();
  const sseHub = new SseHub();

  const persist = () => store.save();

  const emitEvent = async (eventType, data) => {
    sseHub.broadcast(eventType, data);
    await dispatchWebhookEvent(state, eventType, data, {
      masterSecret,
      allowPrivate: allowPrivateWebhooks
    });
    persist();
  };

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const ip = getClientIp(req);
    const userAgent = req.headers['user-agent'] || '';

    try {
      // ===================================================================
      // Public Endpoints (Health, JWKS, Offline/Online Cert Verify, Static)
      // ===================================================================
      if (method === 'GET' && pathname === '/health') {
        const analytics = computeAnalytics(state);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'SignVault',
          version: '1.0.0',
          envelopes: analytics.counts.total,
          completed: analytics.counts.completed,
          activeSigningKeys: analytics.activeSigningKeys,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/signvault-keys.json') {
        return sendJson(res, 200, buildJwks(state));
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const cert = body.certificate || body;
        const result = verifyCompletionCertificate(cert, state.signingKeys);
        return sendJson(res, 200, result);
      }

      // ===================================================================
      // Zero-Leakage Signer Portal API (/api/portal/*)
      // ===================================================================
      if (pathname.startsWith('/api/portal/') && pathname !== '/api/portal/revoke') {
        const portalToken = extractPortalToken(req, urlObj);
        const verification = verifySignerPortalToken(portalToken, masterSecret, state);
        if (!verification.valid) {
          return sendJson(res, verification.status || 401, {
            error: verification.message,
            code: verification.code
          });
        }
        const { envelopeId, signerId } = verification.payload;
        const env = (state.envelopes || []).find((e) => e.id === envelopeId);
        if (!env) {
          return sendJson(res, 404, { error: 'Envelope not found', code: 'ENVELOPE_NOT_FOUND' });
        }
        const signer = env.signers.find((s) => s.id === signerId);
        if (!signer) {
          return sendJson(res, 404, { error: 'Signer not found', code: 'SIGNER_NOT_FOUND' });
        }

        if (method === 'GET' && pathname === '/api/portal/envelope') {
          const accessCode = req.headers['x-access-code'] || urlObj.searchParams.get('accessCode') || '';
          let unlocked = !signer.accessCodeRequired;
          if (signer.accessCodeRequired && accessCode) {
            try {
              verifySignerPin(signer, accessCode);
              unlocked = true;
            } catch (err) {
              return sendJson(res, err.statusCode || 403, { error: err.message, code: err.code });
            }
          }
          if (unlocked && !signer.viewedAt) {
            recordSignerView(state, env, signer, { ip, userAgent });
            persist();
            sseHub.broadcast('signer.viewed', { envelopeId: env.id, signerId: signer.id, email: signer.email });
          }
          return sendJson(res, 200, buildSignerPortalView(env, signer, { unlocked }));
        }

        if (method === 'POST' && pathname === '/api/portal/unlock') {
          const body = await readJsonBody(req);
          verifySignerPin(signer, body.accessCode);
          if (!signer.viewedAt) {
            recordSignerView(state, env, signer, { ip, userAgent });
            persist();
          }
          return sendJson(res, 200, buildSignerPortalView(env, signer, { unlocked: true }));
        }

        if (method === 'POST' && pathname === '/api/portal/sign') {
          const body = await readJsonBody(req);
          const result = submitSignerSignature(state, env.id, signer.id, body, {
            masterSecret,
            ip,
            userAgent
          });
          persist();

          await emitEvent('signer.signed', {
            envelopeId: env.id,
            title: env.title,
            signerId: signer.id,
            signerEmail: signer.email,
            role: signer.role,
            completed: result.completed
          });

          if (result.completed) {
            await emitEvent('envelope.completed', {
              envelopeId: env.id,
              title: env.title,
              completedAt: env.completedAt,
              documentSha256: env.documentSha256,
              executedContentSha256: env.executedContentSha256,
              certificateId: env.certificate.payload.certificateId
            });
          }

          return sendJson(res, 200, {
            signed: true,
            completed: result.completed,
            portal: buildSignerPortalView(env, signer, { unlocked: true }),
            certificate: result.completed ? env.certificate : null
          });
        }

        if (method === 'POST' && pathname === '/api/portal/decline') {
          const body = await readJsonBody(req);
          declineEnvelope(state, env.id, signer.id, {
            reason: body.reason,
            ip,
            userAgent
          });
          persist();
          await emitEvent('envelope.declined', {
            envelopeId: env.id,
            title: env.title,
            signerId: signer.id,
            signerEmail: signer.email,
            reason: env.declineReason
          });
          return sendJson(res, 200, {
            declined: true,
            status: env.status,
            declineReason: env.declineReason
          });
        }

        if (method === 'GET' && pathname === '/api/portal/certificate') {
          if (env.status !== 'completed' || !env.certificate) {
            return sendJson(res, 409, { error: 'Certificate is only available once envelope is completed', code: 'NOT_COMPLETED' });
          }
          return sendJson(res, 200, env.certificate);
        }

        if (method === 'GET' && pathname === '/api/portal/executed.html') {
          if (env.status !== 'completed') {
            return sendJson(res, 409, { error: 'Executed contract is only available once envelope is completed', code: 'NOT_COMPLETED' });
          }
          return sendHtml(res, 200, renderExecutedContractHtml(env));
        }

        return sendJson(res, 404, { error: 'Portal endpoint not found', code: 'NOT_FOUND' });
      }

      // ===================================================================
      // Static Frontend Assets (Operations Studio & Signer Portal UI)
      // ===================================================================
      if (method === 'GET' && !pathname.startsWith('/api/') && pathname !== '/metrics') {
        const cleanRel = pathname === '/' ? '/index.html' : (pathname === '/portal' ? '/portal.html' : pathname);
        const safePath = path.resolve(PUBLIC_DIR, `.${cleanRel}`);
        if (safePath.startsWith(PUBLIC_DIR) && fs.existsSync(safePath) && fs.statSync(safePath).isFile()) {
          const ext = path.extname(safePath).toLowerCase();
          const mime = MIME_TYPES[ext] || 'application/octet-stream';
          const data = fs.readFileSync(safePath);
          res.writeHead(200, {
            'Content-Type': mime,
            'Cache-Control': 'no-cache',
            'X-Content-Type-Options': 'nosniff'
          });
          return res.end(data);
        }
        return sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
      }

      // ===================================================================
      // Authenticated Admin / Sender / Legal / Observer API
      // ===================================================================
      const rawApiToken = extractBearerToken(req, urlObj);
      const auth = authenticateApiToken(rawApiToken, state, adminKey);
      if (!auth) {
        return sendJson(res, 401, { error: 'Unauthorized: valid SignVault API key required', code: 'UNAUTHORIZED' });
      }
      const actor = `${auth.role}:${auth.name}`;

      // Prometheus metrics
      if (method === 'GET' && pathname === '/metrics') {
        const analytics = computeAnalytics(state);
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', buildPrometheusMetrics(state, analytics));
      }

      // Live SSE stream
      if (method === 'GET' && pathname === '/api/stream') {
        return sseHub.subscribe(req, res);
      }

      // Overview & Analytics
      if (method === 'GET' && pathname === '/api/overview') {
        const analytics = computeAnalytics(state);
        const auditStatus = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          analytics,
          auditStatus,
          auth: { id: auth.id, name: auth.name, role: auth.role, allowedTemplateIds: auth.allowedTemplateIds },
          recentEnvelopes: (state.envelopes || []).slice(0, 8).map(sanitizeEnvelopeForAdmin)
        });
      }

      // -------------------------------------------------------------------
      // Templates CRUD & Preview
      // -------------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/templates') {
        let list = state.templates || [];
        if (auth.allowedTemplateIds && auth.allowedTemplateIds.length > 0 && !auth.isMaster) {
          list = list.filter((t) => auth.allowedTemplateIds.includes(t.id));
        }
        return sendJson(res, 200, { templates: list });
      }

      if (method === 'POST' && pathname === '/api/templates') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.LEGAL])) {
          return sendJson(res, 403, { error: 'Only admin or legal role can create templates', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const tpl = createTemplate(state, body, actor);
        appendAuditEntry(state, {
          action: 'template.created',
          actor,
          targetId: tpl.id,
          ip,
          userAgent,
          details: { name: tpl.name, version: tpl.version, routingMode: tpl.routingMode }
        });
        persist();
        return sendJson(res, 201, { template: tpl });
      }

      const tplMatch = pathname.match(/^\/api\/templates\/([^/]+)$/);
      if (tplMatch) {
        const tplId = decodeURIComponent(tplMatch[1]);
        enforceTemplatePinning(auth, tplId);
        const tpl = (state.templates || []).find((t) => t.id === tplId);
        if (!tpl) return sendJson(res, 404, { error: 'Template not found', code: 'TEMPLATE_NOT_FOUND' });

        if (method === 'GET') {
          return sendJson(res, 200, { template: tpl });
        }
        if (method === 'PUT') {
          if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.LEGAL])) {
            return sendJson(res, 403, { error: 'Only admin or legal role can update templates', code: 'FORBIDDEN' });
          }
          const body = await readJsonBody(req);
          const updated = updateTemplate(state, tplId, body, actor);
          appendAuditEntry(state, {
            action: 'template.updated',
            actor,
            targetId: tplId,
            ip,
            userAgent,
            details: { version: updated.template.version, bumped: updated.bumped }
          });
          persist();
          return sendJson(res, 200, updated);
        }
      }

      const tplPreviewMatch = pathname.match(/^\/api\/templates\/([^/]+)\/preview$/);
      if (method === 'POST' && tplPreviewMatch) {
        const tplId = decodeURIComponent(tplPreviewMatch[1]);
        enforceTemplatePinning(auth, tplId);
        const tpl = (state.templates || []).find((t) => t.id === tplId);
        if (!tpl) return sendJson(res, 404, { error: 'Template not found', code: 'TEMPLATE_NOT_FOUND' });
        const body = await readJsonBody(req);
        const rendered = renderContractText(tpl.body, body.variables || {});
        return sendJson(res, 200, {
          templateId: tpl.id,
          version: tpl.version,
          renderedText: rendered.renderedText,
          renderedHtml: renderContractSafeHtml(rendered.renderedText),
          usedVariables: rendered.usedVariables,
          missingVariables: rendered.missingVariables
        });
      }

      // -------------------------------------------------------------------
      // Envelopes Lifecycle, Bulk Send, Routing, Reassign, Certs & Executed HTML
      // -------------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/envelopes') {
        const statusFilter = urlObj.searchParams.get('status');
        const q = (urlObj.searchParams.get('q') || '').trim().toLowerCase();
        let list = state.envelopes || [];
        if (auth.allowedTemplateIds && auth.allowedTemplateIds.length > 0 && !auth.isMaster) {
          list = list.filter((e) => e.templateId && auth.allowedTemplateIds.includes(e.templateId));
        }
        if (statusFilter) list = list.filter((e) => e.status === statusFilter);
        if (q) {
          list = list.filter(
            (e) =>
              e.title.toLowerCase().includes(q) ||
              e.id.toLowerCase().includes(q) ||
              (e.signers || []).some((s) => s.email.toLowerCase().includes(q) || s.name.toLowerCase().includes(q))
          );
        }
        return sendJson(res, 200, { envelopes: list.map(sanitizeEnvelopeForAdmin) });
      }

      if (method === 'POST' && pathname === '/api/envelopes') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SENDER, TOKEN_ROLES.LEGAL])) {
          return sendJson(res, 403, { error: 'Observer role cannot create envelopes', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        enforceTemplatePinning(auth, body.templateId);
        const created = createEnvelope(state, body, {
          actor,
          masterSecret,
          autoSend: Boolean(body.autoSend),
          ip,
          userAgent
        });
        persist();
        await emitEvent('envelope.created', {
          envelopeId: created.envelope.id,
          title: created.envelope.title,
          status: created.envelope.status
        });
        if (body.autoSend) {
          await emitEvent('envelope.sent', {
            envelopeId: created.envelope.id,
            title: created.envelope.title,
            signerCount: created.envelope.signers.length
          });
        }
        return sendJson(res, 201, {
          envelope: sanitizeEnvelopeForAdmin(created.envelope),
          portalLinks: created.portalLinks
        });
      }

      if (method === 'POST' && pathname === '/api/envelopes/bulk') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SENDER])) {
          return sendJson(res, 403, { error: 'Only admin or sender role can run bulk sends', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        enforceTemplatePinning(auth, body.templateId);
        const batch = bulkCreateFromTemplate(state, body, { masterSecret, actor, ip, userAgent });
        persist();
        await emitEvent('envelope.bulk_created', {
          bulkBatchId: batch.bulkBatchId,
          templateId: body.templateId,
          count: batch.count
        });
        return sendJson(res, 201, batch);
      }

      const envMatch = pathname.match(/^\/api\/envelopes\/([^/]+)$/);
      if (method === 'GET' && envMatch) {
        const envId = decodeURIComponent(envMatch[1]);
        const env = (state.envelopes || []).find((e) => e.id === envId);
        if (!env) return sendJson(res, 404, { error: 'Envelope not found', code: 'ENVELOPE_NOT_FOUND' });
        enforceEnvelopeAccess(auth, env);
        return sendJson(res, 200, { envelope: sanitizeEnvelopeForAdmin(env) });
      }

      const envActionMatch = pathname.match(/^\/api\/envelopes\/([^/]+)\/(send|void|remind|certificate|verify|executed\.html)$/);
      if (envActionMatch) {
        const envId = decodeURIComponent(envActionMatch[1]);
        const action = envActionMatch[2];
        const env = (state.envelopes || []).find((e) => e.id === envId);
        if (!env) return sendJson(res, 404, { error: 'Envelope not found', code: 'ENVELOPE_NOT_FOUND' });
        enforceEnvelopeAccess(auth, env);

        if (action === 'send' && method === 'POST') {
          if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SENDER, TOKEN_ROLES.LEGAL])) {
            return sendJson(res, 403, { error: 'Insufficient role to send envelope', code: 'FORBIDDEN' });
          }
          const sent = sendEnvelope(state, envId, { masterSecret, actor, ip, userAgent });
          persist();
          await emitEvent('envelope.sent', {
            envelopeId: env.id,
            title: env.title,
            notifiedCount: sent.portalLinks.length
          });
          return sendJson(res, 200, {
            envelope: sanitizeEnvelopeForAdmin(sent.envelope),
            portalLinks: sent.portalLinks
          });
        }

        if (action === 'void' && method === 'POST') {
          if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SENDER, TOKEN_ROLES.LEGAL])) {
            return sendJson(res, 403, { error: 'Insufficient role to void envelope', code: 'FORBIDDEN' });
          }
          const body = await readJsonBody(req);
          const voided = voidEnvelope(state, envId, { reason: body.reason, actor, ip, userAgent });
          persist();
          await emitEvent('envelope.voided', {
            envelopeId: env.id,
            title: env.title,
            reason: voided.voidReason
          });
          return sendJson(res, 200, { envelope: sanitizeEnvelopeForAdmin(voided) });
        }

        if (action === 'remind' && method === 'POST') {
          if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SENDER])) {
            return sendJson(res, 403, { error: 'Insufficient role to remind signers', code: 'FORBIDDEN' });
          }
          const reminded = sendEnvelopeReminder(state, envId, { actor, ip, userAgent });
          persist();
          await emitEvent('envelope.reminded', {
            envelopeId: env.id,
            remindedCount: reminded.reminded.length
          });
          return sendJson(res, 200, {
            envelope: sanitizeEnvelopeForAdmin(reminded.envelope),
            reminded: reminded.reminded
          });
        }

        if (action === 'certificate' && method === 'GET') {
          if (!env.certificate) {
            return sendJson(res, 409, { error: 'Envelope has not been completed and sealed yet', code: 'NOT_COMPLETED' });
          }
          return sendJson(res, 200, {
            certificate: env.certificate,
            verification: verifyCompletionCertificate(env.certificate, state.signingKeys)
          });
        }

        if (action === 'verify' && method === 'POST') {
          if (!env.certificate) {
            return sendJson(res, 409, { error: 'Envelope has no certificate yet', code: 'NOT_COMPLETED' });
          }
          return sendJson(res, 200, verifyCompletionCertificate(env.certificate, state.signingKeys));
        }

        if (action === 'executed.html' && method === 'GET') {
          return sendHtml(res, 200, renderExecutedContractHtml(env));
        }
      }

      const signerLinkMatch = pathname.match(/^\/api\/envelopes\/([^/]+)\/signers\/([^/]+)\/(portal-link|reassign)$/);
      if (method === 'POST' && signerLinkMatch) {
        const envId = decodeURIComponent(signerLinkMatch[1]);
        const signerId = decodeURIComponent(signerLinkMatch[2]);
        const subAction = signerLinkMatch[3];
        const env = (state.envelopes || []).find((e) => e.id === envId);
        if (!env) return sendJson(res, 404, { error: 'Envelope not found', code: 'ENVELOPE_NOT_FOUND' });
        enforceEnvelopeAccess(auth, env);

        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SENDER, TOKEN_ROLES.LEGAL])) {
          return sendJson(res, 403, { error: 'Insufficient role', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);

        if (subAction === 'portal-link') {
          const issued = issueSignerPortalLink(state, envId, signerId, {
            masterSecret,
            ttlSeconds: body.ttlSeconds,
            actor,
            ip,
            userAgent
          });
          persist();
          return sendJson(res, 200, issued);
        }

        if (subAction === 'reassign') {
          const reassigned = reassignSigner(state, envId, signerId, {
            name: body.name,
            email: body.email,
            masterSecret,
            actor,
            ip,
            userAgent
          });
          persist();
          await emitEvent('signer.reassigned', {
            envelopeId: env.id,
            signerId,
            newEmail: reassigned.signer.email
          });
          return sendJson(res, 200, {
            envelope: sanitizeEnvelopeForAdmin(reassigned.envelope),
            portalLink: reassigned.portalLink
          });
        }
      }

      // Portal JTI Revocation
      if (method === 'POST' && pathname === '/api/portal/revoke') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SENDER, TOKEN_ROLES.LEGAL])) {
          return sendJson(res, 403, { error: 'Insufficient role to revoke portal tokens', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'jti is required', code: 'JTI_REQUIRED' });
        revokePortalJti(state, body.jti, body.reason || 'manual_revoke');
        appendAuditEntry(state, {
          action: 'portal.token_revoked',
          actor,
          targetId: body.jti,
          ip,
          userAgent,
          details: { reason: body.reason || 'manual_revoke' }
        });
        persist();
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // Maintenance Sweep (Expiry + Scheduled Reminders)
      if (method === 'POST' && pathname === '/api/maintenance/sweep') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SENDER])) {
          return sendJson(res, 403, { error: 'Insufficient role to trigger maintenance sweep', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const nowMs = body.simulatedNow ? Date.parse(body.simulatedNow) : Date.now();
        const result = processExpirationsAndReminders(state, Number.isFinite(nowMs) ? nowMs : Date.now(), { actor });
        persist();
        for (const expId of result.expiredIds) {
          await emitEvent('envelope.expired', { envelopeId: expId });
        }
        return sendJson(res, 200, result);
      }

      // -------------------------------------------------------------------
      // Ed25519 Signing Keys Management
      // -------------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/keys') {
        return sendJson(res, 200, { keys: (state.signingKeys || []).map(sanitizeKeyRecord) });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can rotate Ed25519 signing keys', code: 'FORBIDDEN' });
        }
        const rotated = rotateSigningKey(state, masterSecret);
        appendAuditEntry(state, {
          action: 'signing_key.rotated',
          actor,
          targetId: rotated.keyId,
          ip,
          userAgent,
          details: { fingerprint: rotated.fingerprint, totalKeys: state.signingKeys.length }
        });
        persist();
        await emitEvent('signing_key.rotated', { keyId: rotated.keyId, fingerprint: rotated.fingerprint });
        return sendJson(res, 201, { activeKey: rotated, keys: state.signingKeys.map(sanitizeKeyRecord) });
      }

      // -------------------------------------------------------------------
      // Scoped RBAC API Tokens
      // -------------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/tokens') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can manage API tokens', code: 'FORBIDDEN' });
        }
        return sendJson(res, 200, { tokens: (state.apiTokens || []).map(sanitizeTokenRecord) });
      }

      if (method === 'POST' && pathname === '/api/tokens') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can issue API tokens', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const { rawToken, record } = createApiToken(body);
        if (!Array.isArray(state.apiTokens)) state.apiTokens = [];
        state.apiTokens.unshift(record);
        appendAuditEntry(state, {
          action: 'token.created',
          actor,
          targetId: record.id,
          ip,
          userAgent,
          details: { name: record.name, role: record.role, allowedTemplateIds: record.allowedTemplateIds }
        });
        persist();
        return sendJson(res, 201, { token: rawToken, record: sanitizeTokenRecord(record) });
      }

      const tokRevokeMatch = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
      if (method === 'POST' && tokRevokeMatch) {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can revoke API tokens', code: 'FORBIDDEN' });
        }
        const tokId = decodeURIComponent(tokRevokeMatch[1]);
        const tok = (state.apiTokens || []).find((t) => t.id === tokId);
        if (!tok) return sendJson(res, 404, { error: 'Token not found', code: 'NOT_FOUND' });
        tok.status = 'revoked';
        tok.revokedAt = new Date().toISOString();
        appendAuditEntry(state, {
          action: 'token.revoked',
          actor,
          targetId: tok.id,
          ip,
          userAgent,
          details: { name: tok.name, role: tok.role }
        });
        persist();
        return sendJson(res, 200, { record: sanitizeTokenRecord(tok) });
      }

      // -------------------------------------------------------------------
      // Webhooks Management & Deliveries
      // -------------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/webhooks') {
        return sendJson(res, 200, { webhooks: (state.webhooks || []).map(sanitizeWebhook) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can configure webhooks', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const created = createWebhookEndpoint(state, body, {
          masterSecret,
          allowPrivate: allowPrivateWebhooks,
          actor
        });
        persist();
        return sendJson(res, 201, created);
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        return sendJson(res, 200, { deliveries: (state.webhookDeliveries || []).slice(0, 100) });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can rotate webhook secrets', code: 'FORBIDDEN' });
        }
        const rotated = rotateWebhookSecret(state, decodeURIComponent(whRotateMatch[1]), { masterSecret, actor });
        persist();
        return sendJson(res, 200, rotated);
      }

      const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDelMatch) {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can delete webhooks', code: 'FORBIDDEN' });
        }
        const removed = deleteWebhookEndpoint(state, decodeURIComponent(whDelMatch[1]), { actor });
        persist();
        return sendJson(res, 200, { deleted: removed });
      }

      // -------------------------------------------------------------------
      // Legal Audit Trail & Compliance Exports
      // -------------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/audit') {
        const envelopeId = urlObj.searchParams.get('envelopeId');
        const limit = Math.max(1, Math.min(Number(urlObj.searchParams.get('limit')) || 100, 500));
        let entries = state.auditLog || [];
        if (envelopeId) entries = entries.filter((e) => e.envelopeId === envelopeId);
        return sendJson(res, 200, {
          entries: entries.slice(-limit).reverse(),
          verification: verifyAuditChain(state.auditLog || [])
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(state.auditLog || []));
      }

      if (method === 'GET' && pathname === '/api/exports/envelopes.csv') {
        const csvBuf = exportEnvelopesCsv(state.envelopes || []);
        return sendText(res, 200, 'text/csv; charset=utf-8', csvBuf, {
          'Content-Disposition': 'attachment; filename="signvault-envelopes.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const csvBuf = exportAuditCsv(state.auditLog || []);
        return sendText(res, 200, 'text/csv; charset=utf-8', csvBuf, {
          'Content-Disposition': 'attachment; filename="signvault-audit-log.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/compliance.html') {
        const analytics = computeAnalytics(state);
        return sendHtml(res, 200, renderComplianceReportHtml(state, analytics));
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.LEGAL])) {
          return sendJson(res, 403, { error: 'Only admin or legal role can export forensic bundle', code: 'FORBIDDEN' });
        }
        return sendJson(res, 200, buildForensicBundle(state));
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.missingVariables ? { missingVariables: err.missingVariables } : {}),
        ...(err.missingFields ? { missingFields: err.missingFields } : {}),
        ...(err.currentOrder !== undefined ? { currentOrder: err.currentOrder, signerOrder: err.signerOrder } : {})
      });
    }
  });

  return {
    server,
    state,
    store,
    sseHub,
    async start() {
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => resolve());
      });
      const addr = server.address();
      return {
        port: addr.port,
        host: addr.address,
        baseUrl: `http://${addr.address === '::' ? '127.0.0.1' : addr.address}:${addr.port}`
      };
    },
    async close() {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      await new Promise((resolve) => server.close(() => resolve()));
    }
  };
}

// Run standalone when invoked directly
const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const instance = createSignVaultServer();
  instance.start().then(({ baseUrl }) => {
    console.log(`[SignVault] E-Signature & Legal Audit Studio listening at ${baseUrl}`);
  });
}
