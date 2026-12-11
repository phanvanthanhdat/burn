import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadState, saveStateAtomic } from './store.js';
import { SseHub } from './sse-hub.js';
import { createInitialState } from './seed.js';
import {
  TOKEN_ROLES,
  ensureVaultKeyRing,
  rotateVaultKey,
  sanitizeVaultKeyRecord,
  createApiToken,
  sanitizeTokenRecord,
  authenticateApiRequest,
  hasRole,
  enforceFormPinning,
  signPortalToken,
  verifyPortalToken,
  revokePortalJti,
  hashAccessCode,
  verifyAccessCode,
  signRenderToken,
  appendAuditEntry,
  verifyAuditChain,
  isOriginAllowed
} from './security.js';
import {
  createForm,
  updateForm,
  ingestSubmission,
  hydrateSubmission,
  updateSubmissionCrm,
  reclassifySpamVerdict,
  shredSubmissionPii,
  runRetentionSweep,
  createWorkflowRule,
  deleteWorkflowRule,
  computeAnalyticsOverview
} from './form-engine.js';
import { runWorkflowEvaluation } from './workflow-engine.js';
import {
  sanitizeWebhook,
  createWebhookEndpoint,
  rotateWebhookSecret,
  deleteWebhookEndpoint,
  dispatchWebhooks,
  replayWebhookDelivery
} from './webhook-engine.js';
import {
  exportSubmissionsCsvBuffer,
  exportAuditCsvBuffer,
  renderExecutiveReportHtml,
  buildForensicBundle,
  renderPrometheusMetrics
} from './exporters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
});

function readRawBody(req, maxBytes = 1024 * 1024) {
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
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  const buf = await readRawBody(req);
  const text = buf.toString('utf8').trim();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    const err = new Error('Invalid JSON request body');
    err.statusCode = 400;
    err.code = 'INVALID_JSON';
    throw err;
  }
}

function parseMultipartFormData(rawBuf, contentType) {
  const match = String(contentType || '').match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
  if (!match) {
    const err = new Error('Missing multipart boundary');
    err.statusCode = 400;
    err.code = 'INVALID_MULTIPART';
    throw err;
  }
  const boundary = match[1] || match[2];
  const rawStr = rawBuf.toString('utf8');
  const parts = rawStr.split(`--${boundary}`);
  const result = {};
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed || trimmed === '--') continue;
    const sepIdx = part.indexOf('\r\n\r\n');
    const altIdx = sepIdx === -1 ? part.indexOf('\n\n') : sepIdx;
    if (altIdx === -1) continue;
    const headerPart = part.slice(0, altIdx);
    const bodyPart = part.slice(altIdx + (sepIdx !== -1 ? 4 : 2)).replace(/\r?\n$/, '');
    const nameMatch = headerPart.match(/name="([^"]+)"/i);
    if (!nameMatch) continue;
    const fieldName = nameMatch[1];
    if (Object.prototype.hasOwnProperty.call(result, fieldName)) {
      if (Array.isArray(result[fieldName])) result[fieldName].push(bodyPart);
      else result[fieldName] = [result[fieldName], bodyPart];
    } else {
      result[fieldName] = bodyPart;
    }
  }
  return result;
}

async function readFlexibleSubmissionBody(req) {
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  const buf = await readRawBody(req);
  if (ct.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(buf.toString('utf8'));
    const out = {};
    for (const [k, v] of params.entries()) {
      if (Object.prototype.hasOwnProperty.call(out, k)) {
        if (Array.isArray(out[k])) out[k].push(v);
        else out[k] = [out[k], v];
      } else {
        out[k] = v;
      }
    }
    return out;
  }
  if (ct.includes('multipart/form-data')) {
    return parseMultipartFormData(buf, req.headers['content-type']);
  }
  const text = buf.toString('utf8').trim();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    const err = new Error('Unsupported or malformed submission payload');
    err.statusCode = 400;
    err.code = 'INVALID_PAYLOAD';
    throw err;
  }
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendHtml(res, statusCode, html, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(html);
}

function sendCsv(res, filename, buffer) {
  res.writeHead(200, {
    'Content-Type': 'text/csv; charset=utf-8',
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(buffer);
}

function extractClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return req.socket?.remoteAddress || '127.0.0.1';
}

function extractApiKey(req, urlObj) {
  const authHeader = String(req.headers.authorization || '');
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
  if (urlObj.searchParams.get('apiKey')) return urlObj.searchParams.get('apiKey').trim();
  return '';
}

function buildPublicCorsHeaders(origin, form) {
  const allowOrigin = origin && isOriginAllowed(origin, form?.allowedOrigins || []) ? origin : '*';
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept, X-Requested-With',
    Vary: 'Origin'
  };
}

export function createFormVaultServer(options = {}) {
  const apiKey = options.apiKey || process.env.FORMVAULT_API_KEY || 'fv_dev_master_key_2026';
  const masterSecret = options.masterSecret || process.env.FORMVAULT_MASTER_SECRET || 'fv_master_secret_change_in_prod_2026';
  const dataFile = options.dataFile !== undefined ? options.dataFile : process.env.FORMVAULT_DATA_FILE || null;
  const allowPrivateWebhooks = Boolean(options.allowPrivateWebhooks || process.env.FORMVAULT_ALLOW_PRIVATE_WEBHOOKS === 'true');
  const seedDemo = options.seedDemo !== undefined ? Boolean(options.seedDemo) : true;

  let state = loadState(dataFile);
  if (!state) {
    state = seedDemo
      ? createInitialState(masterSecret)
      : {
          version: 1,
          createdAt: new Date().toISOString(),
          vaultKeys: [],
          forms: [],
          submissions: [],
          workflowRules: [],
          webhooks: [],
          webhookDeliveries: [],
          apiTokens: [],
          revokedPortalJtis: [],
          auditLog: []
        };
    ensureVaultKeyRing(state, masterSecret);
    if (dataFile) saveStateAtomic(dataFile, state);
  } else {
    ensureVaultKeyRing(state, masterSecret);
  }

  const sseHub = new SseHub();
  const rateTracker = new Map();
  const recentHashes = new Map();

  function persist() {
    if (dataFile) saveStateAtomic(dataFile, state);
  }

  async function emitEvent(eventName, payload, { targetWebhookIds = null } = {}) {
    sseHub.broadcast(eventName, payload);
    const deliveries = await dispatchWebhooks(state, eventName, payload, {
      masterSecret,
      allowPrivate: allowPrivateWebhooks,
      targetWebhookIds
    });
    if (deliveries.length > 0) persist();
    return deliveries;
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const ip = extractClientIp(req);
    const userAgent = String(req.headers['user-agent'] || '');

    try {
      // -----------------------------------------------------------------
      // 1. Public Health Endpoint
      // -----------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'FormVault',
          version: '1.0.0',
          forms: (state.forms || []).length,
          submissions: (state.submissions || []).length,
          activeVaultKeyVersion: (state.vaultKeys || []).find((k) => k.status === 'active')?.version || 1,
          uptimeSec: Math.round(process.uptime())
        });
      }

      // -----------------------------------------------------------------
      // 2. Public Headless Form Ingest (/f/:formKey & /f/:formKey/token)
      // -----------------------------------------------------------------
      const publicTokenMatch = pathname.match(/^\/f\/([^/]+)\/token$/);
      if (publicTokenMatch) {
        const formKey = decodeURIComponent(publicTokenMatch[1]);
        const form = (state.forms || []).find((f) => f.formKey === formKey);
        const corsHeaders = buildPublicCorsHeaders(req.headers.origin, form);
        if (method === 'OPTIONS') {
          res.writeHead(204, corsHeaders);
          return res.end();
        }
        if (method === 'GET') {
          if (!form) return sendJson(res, 404, { error: 'Form not found', code: 'FORM_NOT_FOUND' }, corsHeaders);
          const token = signRenderToken(form.formKey, masterSecret, Date.now());
          return sendJson(
            res,
            200,
            {
              formKey: form.formKey,
              name: form.name,
              honeypotField: form.spamConfig?.honeypotField || '_gotcha',
              renderToken: token,
              fields: form.fields.map((f) => ({
                name: f.name,
                label: f.label,
                type: f.type,
                required: f.required,
                placeholder: f.placeholder,
                options: f.options
              }))
            },
            corsHeaders
          );
        }
      }

      const publicFormMatch = pathname.match(/^\/f\/([^/]+)$/);
      if (publicFormMatch) {
        const formKey = decodeURIComponent(publicFormMatch[1]);
        const form = (state.forms || []).find((f) => f.formKey === formKey);
        const corsHeaders = buildPublicCorsHeaders(req.headers.origin, form);
        if (method === 'OPTIONS') {
          res.writeHead(204, corsHeaders);
          return res.end();
        }
        if (method === 'POST') {
          if (!form) return sendJson(res, 404, { error: 'Form not found', code: 'FORM_NOT_FOUND' }, corsHeaders);
          const rawPayload = await readFlexibleSubmissionBody(req);
          const result = ingestSubmission(state, form, rawPayload, {
            masterSecret,
            ip,
            origin: req.headers.origin || null,
            referrer: req.headers.referer || null,
            pageUrl: rawPayload._pageUrl || null,
            userAgent,
            rateTracker,
            recentHashes
          });
          persist();

          const eventName =
            result.submission.spamVerdict === 'quarantined' ? 'submission.spam_quarantined' : 'submission.created';
          const webhookPayload = {
            submissionId: result.submission.id,
            formId: form.id,
            formName: form.name,
            verdict: result.submission.spamVerdict,
            spamScore: result.submission.spamScore,
            status: result.submission.status,
            tags: result.submission.tags,
            assignee: result.submission.assignee,
            utm: result.submission.utm,
            data: result.decryptedData,
            createdAt: result.submission.createdAt
          };
          await emitEvent(eventName, webhookPayload);
          if (result.workflowResult.webhookIds.length > 0) {
            await emitEvent('workflow.routed', webhookPayload, { targetWebhookIds: result.workflowResult.webhookIds });
          }

          // HTML form redirect if browser Accept prefers HTML and form has redirectUrl
          const accept = String(req.headers.accept || '');
          const wantsHtmlRedirect = !accept.includes('application/json') && form.redirectUrl;
          if (wantsHtmlRedirect) {
            res.writeHead(303, { ...corsHeaders, Location: form.redirectUrl });
            return res.end();
          }

          // Silent honeypot fake-200 so bots cannot probe anti-spam threshold
          if (result.silentFakeSuccess) {
            return sendJson(
              res,
              200,
              {
                ok: true,
                submissionId: result.submission.id,
                message: form.thankYouMessage
              },
              corsHeaders
            );
          }

          return sendJson(
            res,
            201,
            {
              ok: true,
              submissionId: result.submission.id,
              status: result.submission.status,
              verdict: result.submission.spamVerdict,
              message: form.thankYouMessage
            },
            corsHeaders
          );
        }
      }

      // -----------------------------------------------------------------
      // 3. 1-Line Embeddable Form Widget (/widget/:formKey.js)
      // -----------------------------------------------------------------
      const widgetMatch = pathname.match(/^\/widget\/([^/]+)\.js$/);
      if (method === 'GET' && widgetMatch) {
        const formKey = decodeURIComponent(widgetMatch[1]);
        const form = (state.forms || []).find((f) => f.formKey === formKey);
        if (!form) {
          res.writeHead(404, { 'Content-Type': 'application/javascript; charset=utf-8' });
          return res.end('/* FormVault: form not found */');
        }
        const widgetSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const bootstrap = {
          formKey: form.formKey,
          name: form.name,
          thankYouMessage: form.thankYouMessage,
          honeypotField: form.spamConfig?.honeypotField || '_gotcha',
          renderToken: signRenderToken(form.formKey, masterSecret, Date.now()),
          fields: form.fields.map((f) => ({
            name: f.name,
            label: f.label,
            type: f.type,
            required: f.required,
            placeholder: f.placeholder,
            options: f.options
          }))
        };
        const injected = `window.__FORMVAULT_BOOTSTRAP__=${JSON.stringify(bootstrap)};\n${widgetSrc}`;
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
          'Access-Control-Allow-Origin': '*'
        });
        return res.end(injected);
      }

      // -----------------------------------------------------------------
      // 4. Zero-Leakage Client Lead Portal API (/api/portal/*)
      // -----------------------------------------------------------------
      if (pathname.startsWith('/api/portal/') && pathname !== '/api/portal/revoke' && pathname !== '/api/portal/link') {
        const portalToken =
          String(req.headers['x-portal-token'] || '').trim() ||
          String(urlObj.searchParams.get('token') || '').trim();
        const claims = verifyPortalToken(state, portalToken, masterSecret);
        const form = (state.forms || []).find((f) => f.id === claims.formId);
        if (!form) return sendJson(res, 404, { error: 'Form not found', code: 'FORM_NOT_FOUND' });

        // PIN gate check
        const suppliedPin = String(req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '').trim();
        if (method === 'POST' && pathname === '/api/portal/unlock') {
          const body = await readJsonBody(req);
          if (claims.pinHash && !verifyAccessCode(body.pin, claims.pinHash)) {
            return sendJson(res, 403, { error: 'Invalid portal access PIN', code: 'INVALID_PORTAL_PIN' });
          }
          return sendJson(res, 200, { unlocked: true, formName: form.name, clientLabel: claims.clientLabel });
        }

        if (claims.pinHash) {
          if (!suppliedPin) {
            return sendJson(res, 401, {
              error: 'Portal access PIN required',
              code: 'PORTAL_PIN_REQUIRED',
              requiresPin: true,
              formName: form.name,
              clientLabel: claims.clientLabel
            });
          }
          if (!verifyAccessCode(suppliedPin, claims.pinHash)) {
            return sendJson(res, 403, { error: 'Invalid portal access PIN', code: 'INVALID_PORTAL_PIN' });
          }
        }

        // Only clean leads for the pinned form are exposed (zero leakage of other forms/spam/internalNotes/keys)
        const cleanFormSubs = (state.submissions || []).filter(
          (s) => s.formId === form.id && s.spamVerdict === 'clean'
        );

        if (method === 'GET' && pathname === '/api/portal/leads') {
          const statusFilter = urlObj.searchParams.get('status');
          const list = statusFilter ? cleanFormSubs.filter((s) => s.status === statusFilter) : cleanFormSubs;
          return sendJson(res, 200, {
            portal: {
              formId: form.id,
              formName: form.name,
              clientName: form.clientName,
              clientLabel: claims.clientLabel,
              canUpdateStatus: claims.canUpdateStatus,
              canExportCsv: claims.canExportCsv,
              expiresAt: new Date(claims.exp * 1000).toISOString()
            },
            leads: list.map((s) => hydrateSubmission(state, s, { masterSecret, decryptPii: true, forClientPortal: true }))
          });
        }

        const portalStatusMatch = pathname.match(/^\/api\/portal\/leads\/([^/]+)\/status$/);
        if (method === 'POST' && portalStatusMatch) {
          if (!claims.canUpdateStatus) {
            return sendJson(res, 403, { error: 'Portal link is read-only', code: 'PORTAL_READ_ONLY' });
          }
          const subId = decodeURIComponent(portalStatusMatch[1]);
          const target = cleanFormSubs.find((s) => s.id === subId);
          if (!target) return sendJson(res, 404, { error: 'Lead not found in this form', code: 'SUBMISSION_NOT_FOUND' });
          const body = await readJsonBody(req);
          const updated = updateSubmissionCrm(
            state,
            target.id,
            { status: body.status },
            { actor: `portal:${claims.clientLabel}`, ip, allowInternalNotes: false }
          );
          persist();
          return sendJson(res, 200, {
            lead: hydrateSubmission(state, updated, { masterSecret, decryptPii: true, forClientPortal: true })
          });
        }

        if (method === 'GET' && pathname === '/api/portal/export.csv') {
          if (!claims.canExportCsv) {
            return sendJson(res, 403, { error: 'CSV export disabled for this portal link', code: 'PORTAL_EXPORT_FORBIDDEN' });
          }
          const buf = exportSubmissionsCsvBuffer(state, cleanFormSubs, {
            masterSecret,
            decryptPii: true,
            forClientPortal: true
          });
          return sendCsv(res, `formvault-leads-${form.id}.csv`, buf);
        }

        return sendJson(res, 404, { error: 'Portal endpoint not found', code: 'NOT_FOUND' });
      }

      // -----------------------------------------------------------------
      // 5. Static Studio & Client Portal Assets
      // -----------------------------------------------------------------
      if (method === 'GET' && !pathname.startsWith('/api/') && pathname !== '/metrics') {
        const cleanRel = pathname === '/' ? '/index.html' : pathname === '/portal' ? '/portal.html' : pathname;
        const safeRel = path.normalize(cleanRel).replace(/^(\.\.(\/|\\|$))+/, '');
        const fullPath = path.join(PUBLIC_DIR, safeRel);
        if (fullPath.startsWith(PUBLIC_DIR) && fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
          const ext = path.extname(fullPath).toLowerCase();
          res.writeHead(200, {
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
            'Cache-Control': 'no-cache'
          });
          return res.end(fs.readFileSync(fullPath));
        }
        return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
      }

      // -----------------------------------------------------------------
      // 6. Authenticated Admin / Scoped RBAC API
      // -----------------------------------------------------------------
      const suppliedKey = extractApiKey(req, urlObj);
      const auth = authenticateApiRequest(state, apiKey, suppliedKey);
      if (!auth) {
        return sendJson(res, 401, { error: 'Missing or invalid API key', code: 'UNAUTHORIZED' });
      }
      const actor = `${auth.role}:${auth.name}`;

      if (method === 'GET' && pathname === '/metrics') {
        res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
        return res.end(renderPrometheusMetrics(state));
      }

      if (method === 'GET' && pathname === '/api/stream') {
        sseHub.subscribe(res, { allowedFormIds: auth.allowedFormIds });
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const overview = computeAnalyticsOverview(state, auth.allowedFormIds);
        const auditVerify = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          ...overview,
          auditIntegrity: auditVerify,
          auth: { role: auth.role, name: auth.name, isMaster: auth.isMaster, allowedFormIds: auth.allowedFormIds }
        });
      }

      // -----------------------------------------------------------------
      // Forms CRUD
      // -----------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/forms') {
        let forms = state.forms || [];
        if (auth.allowedFormIds && !auth.isMaster) {
          forms = forms.filter((f) => auth.allowedFormIds.includes(f.id));
        }
        return sendJson(res, 200, { forms });
      }

      if (method === 'POST' && pathname === '/api/forms') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can create forms', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const form = createForm(state, body, { actor, ip });
        persist();
        return sendJson(res, 201, { form });
      }

      const formMatch = pathname.match(/^\/api\/forms\/([^/]+)$/);
      if (formMatch) {
        const formId = decodeURIComponent(formMatch[1]);
        enforceFormPinning(auth, formId);
        const form = (state.forms || []).find((f) => f.id === formId);
        if (!form) return sendJson(res, 404, { error: 'Form not found', code: 'FORM_NOT_FOUND' });
        if (method === 'GET') {
          return sendJson(res, 200, { form });
        }
        if (method === 'PUT') {
          if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
            return sendJson(res, 403, { error: 'Only admin role can update forms', code: 'FORBIDDEN' });
          }
          const body = await readJsonBody(req);
          const updated = updateForm(state, formId, body, { actor, ip });
          persist();
          return sendJson(res, 200, { form: updated });
        }
      }

      // -----------------------------------------------------------------
      // Submissions & Encrypted Lead Vault
      // -----------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/submissions') {
        const formIdFilter = urlObj.searchParams.get('formId');
        const statusFilter = urlObj.searchParams.get('status');
        const verdictFilter = urlObj.searchParams.get('verdict');
        const q = (urlObj.searchParams.get('q') || '').trim().toLowerCase();
        const wantDecrypt = urlObj.searchParams.get('decrypt') === 'true';
        const canDecrypt = wantDecrypt && hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.AGENT]);

        let list = state.submissions || [];
        if (auth.allowedFormIds && !auth.isMaster) {
          list = list.filter((s) => auth.allowedFormIds.includes(s.formId));
        }
        if (formIdFilter) {
          enforceFormPinning(auth, formIdFilter);
          list = list.filter((s) => s.formId === formIdFilter);
        }
        if (statusFilter) list = list.filter((s) => s.status === statusFilter);
        if (verdictFilter) list = list.filter((s) => s.spamVerdict === verdictFilter);

        let hydrated = list.map((s) => hydrateSubmission(state, s, { masterSecret, decryptPii: canDecrypt }));
        if (q) {
          hydrated = hydrated.filter((h) => {
            const hay = `${h.id} ${h.formName} ${h.status} ${(h.tags || []).join(' ')} ${JSON.stringify(h.data)}`.toLowerCase();
            return hay.includes(q);
          });
        }
        return sendJson(res, 200, { submissions: hydrated, decrypted: canDecrypt });
      }

      const subMatch = pathname.match(/^\/api\/submissions\/([^/]+)$/);
      if (subMatch) {
        const subId = decodeURIComponent(subMatch[1]);
        const sub = (state.submissions || []).find((s) => s.id === subId);
        if (!sub) return sendJson(res, 404, { error: 'Submission not found', code: 'SUBMISSION_NOT_FOUND' });
        enforceFormPinning(auth, sub.formId);

        if (method === 'GET') {
          const canDecrypt = hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.AGENT]);
          return sendJson(res, 200, {
            submission: hydrateSubmission(state, sub, { masterSecret, decryptPii: canDecrypt })
          });
        }
        if (method === 'PATCH') {
          if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.AGENT])) {
            return sendJson(res, 403, { error: 'Insufficient role to update lead CRM fields', code: 'FORBIDDEN' });
          }
          const body = await readJsonBody(req);
          const updated = updateSubmissionCrm(state, subId, body, { actor, ip });
          persist();
          await emitEvent('submission.status_changed', {
            submissionId: updated.id,
            formId: updated.formId,
            formName: updated.formName,
            status: updated.status,
            assignee: updated.assignee,
            tags: updated.tags
          });
          return sendJson(res, 200, {
            submission: hydrateSubmission(state, updated, { masterSecret, decryptPii: true })
          });
        }
      }

      const subActionMatch = pathname.match(/^\/api\/submissions\/([^/]+)\/(reclassify|shred-pii)$/);
      if (method === 'POST' && subActionMatch) {
        const subId = decodeURIComponent(subActionMatch[1]);
        const action = subActionMatch[2];
        const sub = (state.submissions || []).find((s) => s.id === subId);
        if (!sub) return sendJson(res, 404, { error: 'Submission not found', code: 'SUBMISSION_NOT_FOUND' });
        enforceFormPinning(auth, sub.formId);

        if (action === 'reclassify') {
          if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.AGENT])) {
            return sendJson(res, 403, { error: 'Insufficient role to reclassify spam', code: 'FORBIDDEN' });
          }
          const body = await readJsonBody(req);
          const resObj = reclassifySpamVerdict(state, subId, body.verdict, { masterSecret, actor, ip });
          persist();
          return sendJson(res, 200, {
            submission: hydrateSubmission(state, resObj.submission, { masterSecret, decryptPii: true }),
            workflowResult: resObj.workflowResult
          });
        }

        if (action === 'shred-pii') {
          if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
            return sendJson(res, 403, { error: 'Only admin role can shred encrypted PII', code: 'FORBIDDEN' });
          }
          const body = await readJsonBody(req);
          const erased = shredSubmissionPii(state, subId, { reason: body.reason || 'gdpr_erasure', actor, ip });
          persist();
          return sendJson(res, 200, erased);
        }
      }

      // -----------------------------------------------------------------
      // Conditional Workflow Router & Dry-Run Simulator
      // -----------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/workflows') {
        let rules = state.workflowRules || [];
        if (auth.allowedFormIds && !auth.isMaster) {
          rules = rules.filter((r) => !r.formId || auth.allowedFormIds.includes(r.formId));
        }
        return sendJson(res, 200, { rules });
      }

      if (method === 'POST' && pathname === '/api/workflows') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can create workflow rules', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        if (body.formId) enforceFormPinning(auth, body.formId);
        const rule = createWorkflowRule(state, body, { actor, ip });
        persist();
        return sendJson(res, 201, { rule });
      }

      if (method === 'POST' && pathname === '/api/workflows/simulate') {
        const body = await readJsonBody(req);
        if (body.formId) enforceFormPinning(auth, body.formId);
        const result = runWorkflowEvaluation(
          state.workflowRules || [],
          body.formId || null,
          body.payload || {},
          body.utm || {}
        );
        return sendJson(res, 200, result);
      }

      const wfDelMatch = pathname.match(/^\/api\/workflows\/([^/]+)$/);
      if (method === 'DELETE' && wfDelMatch) {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can delete workflow rules', code: 'FORBIDDEN' });
        }
        const removed = deleteWorkflowRule(state, decodeURIComponent(wfDelMatch[1]), { actor, ip });
        persist();
        return sendJson(res, 200, { deleted: removed });
      }

      // -----------------------------------------------------------------
      // Client Lead Portal Links & JTI Revocation
      // -----------------------------------------------------------------
      if (method === 'POST' && pathname === '/api/portal/link') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.AGENT])) {
          return sendJson(res, 403, { error: 'Insufficient role to issue client portal links', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        if (!body.formId) return sendJson(res, 400, { error: 'formId is required', code: 'FORM_ID_REQUIRED' });
        enforceFormPinning(auth, body.formId);
        const form = (state.forms || []).find((f) => f.id === body.formId);
        if (!form) return sendJson(res, 404, { error: 'Form not found', code: 'FORM_NOT_FOUND' });
        const pinHash = body.pin ? hashAccessCode(body.pin) : null;
        const issued = signPortalToken(
          {
            formId: form.id,
            clientLabel: body.clientLabel || form.clientName || 'Client',
            canUpdateStatus: body.canUpdateStatus !== false,
            canExportCsv: body.canExportCsv !== false,
            pinHash
          },
          masterSecret,
          body.ttlSeconds
        );
        appendAuditEntry(state, {
          action: 'portal.link_issued',
          actor,
          formId: form.id,
          targetId: issued.jti,
          ip,
          details: { clientLabel: body.clientLabel || form.clientName, requiresPin: issued.requiresPin }
        });
        persist();
        return sendJson(res, 201, {
          ...issued,
          formId: form.id,
          portalPath: `/portal?token=${encodeURIComponent(issued.token)}`
        });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.AGENT])) {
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
          details: { reason: body.reason || 'manual_revoke' }
        });
        persist();
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // -----------------------------------------------------------------
      // Vault Encryption Key Ring & Zero-Downtime Rotation
      // -----------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/keys') {
        return sendJson(res, 200, { keys: (state.vaultKeys || []).map(sanitizeVaultKeyRecord) });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can rotate AES-256-GCM vault keys', code: 'FORBIDDEN' });
        }
        const activeKey = rotateVaultKey(state, masterSecret);
        appendAuditEntry(state, {
          action: 'vault_key.rotated',
          actor,
          targetId: activeKey.keyId,
          ip,
          details: { version: activeKey.version, fingerprint: activeKey.fingerprint }
        });
        persist();
        await emitEvent('key.rotated', { keyId: activeKey.keyId, version: activeKey.version });
        return sendJson(res, 201, {
          activeKey,
          keys: (state.vaultKeys || []).map(sanitizeVaultKeyRecord)
        });
      }

      // -----------------------------------------------------------------
      // Scoped RBAC API Tokens
      // -----------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/tokens') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can view API tokens', code: 'FORBIDDEN' });
        }
        return sendJson(res, 200, { tokens: (state.apiTokens || []).map(sanitizeTokenRecord) });
      }

      if (method === 'POST' && pathname === '/api/tokens') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can create API tokens', code: 'FORBIDDEN' });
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
          details: { name: record.name, role: record.role, allowedFormIds: record.allowedFormIds }
        });
        persist();
        return sendJson(res, 201, { token: rawToken, record: sanitizeTokenRecord(record) });
      }

      const tokRevokeMatch = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
      if (method === 'POST' && tokRevokeMatch) {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can revoke API tokens', code: 'FORBIDDEN' });
        }
        const tok = (state.apiTokens || []).find((t) => t.id === decodeURIComponent(tokRevokeMatch[1]));
        if (!tok) return sendJson(res, 404, { error: 'Token not found', code: 'NOT_FOUND' });
        tok.status = 'revoked';
        tok.revokedAt = new Date().toISOString();
        appendAuditEntry(state, {
          action: 'token.revoked',
          actor,
          targetId: tok.id,
          ip,
          details: { name: tok.name, role: tok.role }
        });
        persist();
        return sendJson(res, 200, { record: sanitizeTokenRecord(tok) });
      }

      // -----------------------------------------------------------------
      // Webhooks, Rotation & Delivery Replay
      // -----------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/webhooks') {
        return sendJson(res, 200, { webhooks: (state.webhooks || []).map(sanitizeWebhook) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can create webhooks', code: 'FORBIDDEN' });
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

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can replay webhook deliveries', code: 'FORBIDDEN' });
        }
        const replayed = await replayWebhookDelivery(state, decodeURIComponent(whReplayMatch[1]), {
          masterSecret,
          allowPrivate: allowPrivateWebhooks,
          actor
        });
        persist();
        return sendJson(res, 200, { delivery: replayed });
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

      // -----------------------------------------------------------------
      // Maintenance Sweep (GDPR Retention Auto-Shredding)
      // -----------------------------------------------------------------
      if (method === 'POST' && pathname === '/api/maintenance/sweep') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN])) {
          return sendJson(res, 403, { error: 'Only admin role can trigger retention sweeps', code: 'FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const nowMs = body.simulatedNow ? Date.parse(body.simulatedNow) : Date.now();
        const result = runRetentionSweep(state, Number.isFinite(nowMs) ? nowMs : Date.now(), { actor });
        persist();
        return sendJson(res, 200, result);
      }

      // -----------------------------------------------------------------
      // Audit Log & Compliance Exports
      // -----------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/audit') {
        const limit = Math.max(1, Math.min(Number(urlObj.searchParams.get('limit')) || 100, 500));
        const formIdFilter = urlObj.searchParams.get('formId');
        let entries = state.auditLog || [];
        if (auth.allowedFormIds && !auth.isMaster) {
          entries = entries.filter((e) => !e.formId || auth.allowedFormIds.includes(e.formId));
        }
        if (formIdFilter) entries = entries.filter((e) => e.formId === formIdFilter);
        return sendJson(res, 200, { entries: entries.slice(-limit).reverse(), total: entries.length });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(state.auditLog || []));
      }

      if (method === 'GET' && pathname === '/api/exports/submissions.csv') {
        const formIdFilter = urlObj.searchParams.get('formId');
        let subs = state.submissions || [];
        if (auth.allowedFormIds && !auth.isMaster) {
          subs = subs.filter((s) => auth.allowedFormIds.includes(s.formId));
        }
        if (formIdFilter) {
          enforceFormPinning(auth, formIdFilter);
          subs = subs.filter((s) => s.formId === formIdFilter);
        }
        const canDecrypt = hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.AGENT]);
        const buf = exportSubmissionsCsvBuffer(state, subs, { masterSecret, decryptPii: canDecrypt });
        return sendCsv(res, 'formvault-submissions.csv', buf);
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const buf = exportAuditCsvBuffer(state.auditLog || []);
        return sendCsv(res, 'formvault-audit-log.csv', buf);
      }

      if (method === 'GET' && pathname === '/api/exports/report.html') {
        return sendHtml(res, 200, renderExecutiveReportHtml(state));
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        if (!hasRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER])) {
          return sendJson(res, 403, { error: 'Insufficient role for forensic bundle', code: 'FORBIDDEN' });
        }
        return sendJson(res, 200, buildForensicBundle(state));
      }

      return sendJson(res, 404, { error: 'Endpoint not found', code: 'NOT_FOUND' });
    } catch (err) {
      const code = err.statusCode || 500;
      const body = {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR'
      };
      if (err.details) body.details = err.details;
      if (err.spam) body.spam = err.spam;
      return sendJson(res, code, body);
    }
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => {
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      server.close(() => resolve());
    });
  }

  return {
    server,
    state,
    apiKey,
    masterSecret,
    persist,
    close
  };
}

// Start server when executed directly
const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
  const port = Number(process.env.PORT || 3210);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createFormVaultServer({
    dataFile: process.env.FORMVAULT_DATA_FILE || path.resolve(__dirname, '..', 'data', 'formvault-state.json')
  });
  instance.server.listen(port, host, () => {
    console.log(`[FormVault] Running at http://${host}:${port} (API Key: ${instance.apiKey})`);
  });
}
