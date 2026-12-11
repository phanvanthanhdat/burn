import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { AtomicJsonStore } from './store.js';
import { SseHub } from './sse-hub.js';
import { createInitialState } from './seed.js';
import {
  appendAudit,
  decryptSecret,
  encryptSecret,
  generateApiToken,
  generateId,
  sha256Hex,
  signSubjectPortalToken,
  timingSafeEqualStr,
  TOKEN_ROLES,
  validateOutboundUrl,
  verifyAuditChain,
  verifySubjectPortalToken
} from './security.js';
import {
  DEFAULT_CATEGORIES,
  evaluateBannerDecision,
  getActivePolicy,
  JURISDICTIONS,
  publishNewPolicyVersion
} from './policy-engine.js';
import {
  computeConsentAnalytics,
  getLatestSubjectReceipt,
  recordConsentReceipt,
  rotateSigningKey,
  verifyConsentReceipt,
  verifyReceiptChain
} from './consent-engine.js';
import {
  createDsarRequest,
  evaluateDsarSlaStatus,
  sanitizeDsarForPortal,
  updateDsarWorkflow,
  verifyDsarIdentity
} from './dsar-engine.js';
import { dispatchComplianceWebhooks } from './webhook-engine.js';
import {
  exportComplianceReportHtml,
  exportForensicBundle,
  exportPrometheusMetrics,
  exportReceiptsCsvBuffer
} from './exporters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendHtml(res, statusCode, html) {
  res.writeHead(statusCode, {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(html);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(statusCode, { 'Content-Type': contentType, ...extraHeaders });
  res.end(text);
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload too large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error('Invalid JSON request body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sanitizeTokenForApi(t) {
  return {
    id: t.id,
    name: t.name,
    role: t.role,
    tokenPrefix: t.tokenPrefix,
    siteAllowlist: t.siteAllowlist || [],
    createdAt: t.createdAt,
    revokedAt: t.revokedAt || null
  };
}

function sanitizeWebhookForApi(w) {
  return {
    id: w.id,
    name: w.name,
    siteId: w.siteId || null,
    url: w.url,
    events: w.events || [],
    enabled: Boolean(w.enabled),
    hasSecondarySecret: Boolean(w.secretSecondaryEnc),
    createdAt: w.createdAt,
    lastStatus: w.lastStatus || 'idle',
    lastDeliveredAt: w.lastDeliveredAt || null
  };
}

function sanitizeKeyForPublic(k) {
  return {
    keyId: k.keyId,
    alg: k.alg,
    fingerprint: k.fingerprint,
    status: k.status,
    createdAt: k.createdAt,
    retiredAt: k.retiredAt || null,
    publicKeyPem: k.publicKeyPem,
    publicJwk: k.publicJwk
  };
}

function detectGpcHeader(req) {
  const val = String(req.headers['sec-gpc'] || '').trim();
  return val === '1' || val.toLowerCase() === 'true';
}

function extractClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return req.socket?.remoteAddress || '127.0.0.1';
}

export function createConsentVaultServer(options = {}) {
  const port = Number(options.port ?? process.env.PORT ?? process.env.CONSENTVAULT_PORT ?? 4017);
  const host = options.host || process.env.HOST || '127.0.0.1';
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : path.resolve(__dirname, '..', 'data', 'consentvault-state.json');
  const masterSecret = options.masterSecret || process.env.CONSENTVAULT_MASTER_SECRET || 'consentvault-master-secret-v1';
  const signingSecret = options.signingSecret || process.env.CONSENTVAULT_SIGNING_SECRET || 'consentvault-portal-signing-v1';
  const allowPrivateUrls = Boolean(options.allowPrivateUrls ?? (process.env.CONSENTVAULT_ALLOW_PRIVATE_URLS === 'true'));

  const store = new AtomicJsonStore(dataFile, () => createInitialState(masterSecret));
  const state = store.load();
  const sseHub = new SseHub();

  const runtimeOptions = {
    masterSecret,
    signingSecret,
    allowPrivateUrls,
    baseUrl: options.baseUrl || `http://${host}:${port}`
  };

  function authenticate(req, urlObj) {
    let rawToken = '';
    const authHeader = req.headers.authorization || '';
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      rawToken = authHeader.slice(7).trim();
    } else if (req.headers['x-api-key']) {
      rawToken = String(req.headers['x-api-key']).trim();
    } else if (urlObj.searchParams.get('apiKey')) {
      rawToken = String(urlObj.searchParams.get('apiKey')).trim();
    }
    if (!rawToken) return null;
    const hash = sha256Hex(rawToken);
    const matched = (state.tokens || []).find((t) => !t.revokedAt && timingSafeEqualStr(t.tokenHash, hash));
    return matched || null;
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) {
      const err = new Error('Unauthorized: missing or invalid API token');
      err.statusCode = 401;
      throw err;
    }
    if (!allowedRoles.includes(auth.role)) {
      const err = new Error(`Forbidden: role '${auth.role}' lacks permission for this action`);
      err.statusCode = 403;
      throw err;
    }
  }

  function assertSiteAccess(auth, siteId) {
    if (auth.role === TOKEN_ROLES.ADMIN) return;
    if (Array.isArray(auth.siteAllowlist) && auth.siteAllowlist.length > 0 && !auth.siteAllowlist.includes(siteId)) {
      const err = new Error(`Forbidden: token is not permitted to access site '${siteId}'`);
      err.statusCode = 403;
      throw err;
    }
  }

  function resolvePortalSession(req, urlObj) {
    const token =
      urlObj.searchParams.get('token') ||
      (req.headers['x-portal-token'] ? String(req.headers['x-portal-token']) : '') ||
      ((req.headers.authorization || '').toLowerCase().startsWith('portal ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    const verified = verifySubjectPortalToken(token, signingSecret);
    if (!verified.valid) {
      const err = new Error(`Unauthorized portal session: ${verified.reason}`);
      err.statusCode = 401;
      throw err;
    }
    if ((state.revokedPortalJtis || []).includes(verified.claims.jti)) {
      const err = new Error('Portal link has been revoked');
      err.statusCode = 401;
      throw err;
    }
    const site = (state.sites || []).find((s) => s.id === verified.claims.siteId);
    if (!site) {
      const err = new Error('Portal site no longer exists');
      err.statusCode = 404;
      throw err;
    }
    return { claims: verified.claims, site };
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || `${host}:${port}`}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS preflight for embeddable widget endpoints
    if (method === 'OPTIONS' && (pathname.startsWith('/api/widget/') || pathname.startsWith('/widget/'))) {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, Sec-GPC'
      });
      res.end();
      return;
    }

    try {
      // =====================================================================
      // 1. Health, Well-Known Public Keys & Prometheus Metrics
      // =====================================================================
      if (method === 'GET' && pathname === '/health') {
        const activeKey = (state.signingKeys || []).find((k) => k.status === 'active');
        return sendJson(res, 200, {
          status: 'ok',
          product: 'ConsentVault',
          version: '1.0.0',
          sites: (state.sites || []).length,
          receipts: (state.receipts || []).length,
          dsars: (state.dsars || []).length,
          activeSigningKeyId: activeKey?.keyId || null,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/consentvault-keys.json') {
        return sendJson(res, 200, {
          issuer: runtimeOptions.baseUrl,
          keys: (state.signingKeys || []).map(sanitizeKeyForPublic)
        }, { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // =====================================================================
      // 2. Embeddable Zero-Dependency Script-Blocking Banner Widget
      // =====================================================================
      const widgetScriptMatch = pathname.match(/^\/widget\/([^/]+)\.js$/);
      if (method === 'GET' && widgetScriptMatch) {
        const siteKey = decodeURIComponent(widgetScriptMatch[1]);
        const site = (state.sites || []).find((s) => s.siteKey === siteKey || s.id === siteKey);
        if (!site) {
          return sendText(res, 404, `/* ConsentVault site not found: ${siteKey} */`, 'application/javascript; charset=utf-8');
        }
        const bannerSource = fs.readFileSync(path.join(PUBLIC_DIR, 'banner.js'), 'utf8');
        const bootstrap = `window.__CONSENTVAULT_BOOT__=${JSON.stringify({
          baseUrl: runtimeOptions.baseUrl,
          siteKey: site.siteKey,
          siteId: site.id
        })};\n`;
        return sendText(res, 200, `${bootstrap}${bannerSource}`, 'application/javascript; charset=utf-8', {
          'Access-Control-Allow-Origin': '*',
          'Cache-Control': 'public, max-age=60'
        });
      }

      // Public Widget Config & Banner Evaluation
      const widgetConfigMatch = pathname.match(/^\/api\/widget\/([^/]+)\/config$/);
      if (method === 'GET' && widgetConfigMatch) {
        const siteKey = decodeURIComponent(widgetConfigMatch[1]);
        const site = (state.sites || []).find((s) => s.siteKey === siteKey || s.id === siteKey);
        if (!site) return sendJson(res, 404, { error: 'Site not found' }, { 'Access-Control-Allow-Origin': '*' });
        const subjectId = urlObj.searchParams.get('subjectId') || '';
        const country = urlObj.searchParams.get('country') || '';
        const region = urlObj.searchParams.get('region') || '';
        const gpcHeader = detectGpcHeader(req) || urlObj.searchParams.get('gpc') === '1';
        const latest = subjectId ? getLatestSubjectReceipt(state, site.id, subjectId) : null;
        const policy = getActivePolicy(site);
        const evaluation = evaluateBannerDecision(site, latest, { country, region, gpcHeader });
        return sendJson(res, 200, {
          site: {
            id: site.id,
            siteKey: site.siteKey,
            name: site.name,
            domain: site.domain,
            bannerTheme: site.bannerTheme
          },
          policy: policy ? {
            version: policy.version,
            title: policy.title,
            summary: policy.summary,
            privacyPolicyUrl: policy.privacyPolicyUrl,
            policyTextHash: policy.policyTextHash,
            categories: policy.categories,
            vendors: policy.vendors
          } : null,
          evaluation,
          latestReceiptId: latest?.receiptId || null
        }, { 'Access-Control-Allow-Origin': '*' });
      }

      // Public Widget Consent Recording (Supports optional cv_pub_ token or public siteKey)
      const widgetConsentMatch = pathname.match(/^\/api\/widget\/([^/]+)\/consent$/);
      if (method === 'POST' && widgetConsentMatch) {
        const siteKey = decodeURIComponent(widgetConsentMatch[1]);
        const site = (state.sites || []).find((s) => s.siteKey === siteKey || s.id === siteKey);
        if (!site) return sendJson(res, 404, { error: 'Site not found' }, { 'Access-Control-Allow-Origin': '*' });
        const auth = authenticate(req, urlObj);
        if (auth) {
          assertSiteAccess(auth, site.id);
        }
        const body = await readJsonBody(req);
        const gpcActive = Boolean(body.gpcActive || detectGpcHeader(req));
        const receipt = recordConsentReceipt(
          state,
          {
            siteId: site.id,
            subjectId: body.subjectId || generateId('anon'),
            country: body.country || '',
            region: body.region || '',
            jurisdiction: body.jurisdiction || undefined,
            action: body.action || 'custom',
            categories: body.categories || {},
            gpcActive,
            source: body.source || (gpcActive ? 'gpc_signal' : 'banner'),
            clientIp: extractClientIp(req),
            userAgent: req.headers['user-agent'] || ''
          },
          { masterSecret, actor: auth ? auth.name : 'widget' }
        );
        store.save();
        const eventName = receipt.action === 'withdraw_all' ? 'consent.withdrawn' : 'consent.recorded';
        sseHub.broadcast(eventName, {
          receiptId: receipt.receiptId,
          siteId: receipt.siteId,
          jurisdiction: receipt.jurisdiction,
          action: receipt.action,
          gpcActive: receipt.gpcActive,
          recordedAt: receipt.recordedAt
        }, { siteId: receipt.siteId, subjectId: receipt.subjectId });
        dispatchComplianceWebhooks(state, eventName, { receipt }, { masterSecret, allowPrivateUrls })
          .then(() => store.save())
          .catch(() => {});
        return sendJson(res, 201, { receipt }, { 'Access-Control-Allow-Origin': '*' });
      }

      // =====================================================================
      // 3. Zero-Leakage Signed Data Subject Privacy Portal (/portal & /api/portal/*)
      // =====================================================================
      if (method === 'GET' && pathname === '/api/portal/session') {
        const { claims, site } = resolvePortalSession(req, urlObj);
        const policy = getActivePolicy(site);
        const receipts = (state.receipts || [])
          .filter((r) => r.siteId === site.id && r.subjectId === claims.subjectId)
          .slice(-30)
          .reverse();
        const latest = receipts[0] || null;
        const dsars = (state.dsars || [])
          .filter((d) => d.siteId === site.id && d.subjectId === claims.subjectId)
          .map(sanitizeDsarForPortal)
          .reverse();
        return sendJson(res, 200, {
          subjectId: claims.subjectId,
          site: {
            id: site.id,
            name: site.name,
            domain: site.domain,
            defaultJurisdiction: site.defaultJurisdiction,
            bannerTheme: site.bannerTheme
          },
          policy: policy ? {
            version: policy.version,
            title: policy.title,
            summary: policy.summary,
            privacyPolicyUrl: policy.privacyPolicyUrl,
            categories: policy.categories
          } : null,
          latestReceipt: latest,
          receipts,
          dsars,
          publicKeys: (state.signingKeys || []).map(sanitizeKeyForPublic)
        });
      }

      if (method === 'POST' && pathname === '/api/portal/consent') {
        const { claims, site } = resolvePortalSession(req, urlObj);
        const body = await readJsonBody(req);
        const receipt = recordConsentReceipt(
          state,
          {
            siteId: site.id,
            subjectId: claims.subjectId,
            action: body.action || 'custom',
            categories: body.categories || {},
            gpcActive: Boolean(body.gpcActive || detectGpcHeader(req)),
            source: 'portal',
            clientIp: extractClientIp(req),
            userAgent: req.headers['user-agent'] || ''
          },
          { masterSecret, actor: `portal:${claims.subjectId}` }
        );
        store.save();
        const eventName = receipt.action === 'withdraw_all' ? 'consent.withdrawn' : 'consent.recorded';
        sseHub.broadcast(eventName, {
          receiptId: receipt.receiptId,
          siteId: receipt.siteId,
          action: receipt.action,
          recordedAt: receipt.recordedAt
        }, { siteId: receipt.siteId, subjectId: claims.subjectId });
        dispatchComplianceWebhooks(state, eventName, { receipt }, { masterSecret, allowPrivateUrls })
          .then(() => store.save())
          .catch(() => {});
        return sendJson(res, 201, { receipt });
      }

      if (method === 'POST' && pathname === '/api/portal/dsar') {
        const { claims, site } = resolvePortalSession(req, urlObj);
        const body = await readJsonBody(req);
        const dsar = createDsarRequest(
          state,
          {
            siteId: site.id,
            subjectId: claims.subjectId,
            subjectEmail: body.subjectEmail || claims.subjectEmail || null,
            type: body.type || 'access',
            country: body.country || '',
            jurisdiction: body.jurisdiction || site.defaultJurisdiction,
            reason: body.reason || 'Submitted via verified Data Subject Privacy Portal',
            preVerified: true // Authenticated by signed portal token
          },
          { actor: `portal:${claims.subjectId}` }
        );
        store.save();
        sseHub.broadcast('dsar.submitted', {
          id: dsar.id,
          siteId: dsar.siteId,
          type: dsar.type,
          jurisdiction: dsar.jurisdiction,
          dueAt: dsar.dueAt
        }, { siteId: dsar.siteId });
        dispatchComplianceWebhooks(state, 'dsar.submitted', { dsar: sanitizeDsarForPortal(dsar) }, { masterSecret, allowPrivateUrls })
          .then(() => store.save())
          .catch(() => {});
        return sendJson(res, 201, { dsar: sanitizeDsarForPortal(dsar) });
      }

      if (method === 'GET' && pathname === '/api/portal/export') {
        const { claims, site } = resolvePortalSession(req, urlObj);
        const receipts = (state.receipts || []).filter((r) => r.siteId === site.id && r.subjectId === claims.subjectId);
        const dsars = (state.dsars || [])
          .filter((d) => d.siteId === site.id && d.subjectId === claims.subjectId)
          .map(sanitizeDsarForPortal);
        return sendJson(res, 200, {
          exportedAt: new Date().toISOString(),
          subjectId: claims.subjectId,
          site: { id: site.id, name: site.name, domain: site.domain },
          receipts,
          dsars,
          publicKeys: (state.signingKeys || []).map(sanitizeKeyForPublic)
        });
      }

      // =====================================================================
      // 4. Static Studio & Portal UI Assets
      // =====================================================================
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        let rel = pathname === '/' ? '/index.html' : (pathname === '/portal' ? '/portal.html' : pathname);
        const safePath = path.normalize(rel).replace(/^(\.\.(\/|\\|$))+/, '');
        const fullPath = path.join(PUBLIC_DIR, safePath);
        if (fullPath.startsWith(PUBLIC_DIR) && fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
          const ext = path.extname(fullPath);
          const content = fs.readFileSync(fullPath);
          res.writeHead(200, {
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
            'X-Content-Type-Options': 'nosniff'
          });
          res.end(content);
          return;
        }
        return sendJson(res, 404, { error: 'Static asset not found' });
      }

      // =====================================================================
      // 5. Authenticated Control Plane APIs (/api/*)
      // =====================================================================
      if (pathname.startsWith('/api/')) {
        const auth = authenticate(req, urlObj);

        // SSE Live Stream
        if (method === 'GET' && pathname === '/api/stream') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          const siteId = urlObj.searchParams.get('siteId') || null;
          sseHub.addClient(res, { siteId });
          return;
        }

        // Jurisdictions catalog
        if (method === 'GET' && pathname === '/api/jurisdictions') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER, TOKEN_ROLES.PUBLIC_SITE]);
          return sendJson(res, 200, { jurisdictions: Object.values(JURISDICTIONS) });
        }

        // Analytics overview
        if (method === 'GET' && pathname === '/api/analytics') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          const siteId = urlObj.searchParams.get('siteId') || null;
          const analytics = computeConsentAnalytics(state, { siteId });
          const receiptChain = verifyReceiptChain(state.receipts || [], state.signingKeys || []);
          const auditChain = verifyAuditChain(state.auditLog || []);
          return sendJson(res, 200, { analytics, integrity: { receiptChain, auditChain } });
        }

        // ----- Sites & Policy Studio -----
        if (method === 'GET' && pathname === '/api/sites') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, { sites: state.sites || [] });
        }

        if (method === 'POST' && pathname === '/api/sites') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readJsonBody(req);
          if (!body.name || !body.domain) {
            return sendJson(res, 400, { error: 'name and domain are required' });
          }
          const siteKey = String(body.siteKey || `site_${body.domain.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`).slice(0, 48);
          if ((state.sites || []).some((s) => s.siteKey === siteKey || s.id === siteKey)) {
            return sendJson(res, 409, { error: `Site key already exists: ${siteKey}` });
          }
          const nowIso = new Date().toISOString();
          const site = {
            id: siteKey,
            siteKey,
            name: String(body.name).trim(),
            domain: String(body.domain).trim(),
            defaultJurisdiction: String(body.defaultJurisdiction || 'GDPR'),
            consentTtlDays: Number(body.consentTtlDays || 365),
            bannerTheme: {
              layout: body.bannerTheme?.layout || 'bottom-bar',
              primaryColor: body.bannerTheme?.primaryColor || '#2563eb',
              backgroundColor: body.bannerTheme?.backgroundColor || '#0f172a',
              textColor: body.bannerTheme?.textColor || '#f8fafc',
              locale: body.bannerTheme?.locale || 'en',
              showPoweredBy: Boolean(body.bannerTheme?.showPoweredBy)
            },
            policies: [],
            createdAt: nowIso,
            updatedAt: nowIso
          };
          publishNewPolicyVersion(site, {
            title: body.policyTitle || `${site.name} Privacy & Cookie Notice`,
            summary: body.policySummary || 'Manage your cookie and data privacy preferences.',
            privacyPolicyUrl: body.privacyPolicyUrl || `https://${site.domain}/privacy`,
            categories: Array.isArray(body.categories) ? body.categories : DEFAULT_CATEGORIES,
            vendors: Array.isArray(body.vendors) ? body.vendors : [],
            requireReconsent: false,
            changeNotes: 'Initial policy published'
          });
          state.sites.push(site);
          appendAudit(state, {
            actor: auth.name,
            action: 'site.created',
            resourceType: 'site',
            resourceId: site.id,
            details: { domain: site.domain, defaultJurisdiction: site.defaultJurisdiction }
          });
          store.save();
          return sendJson(res, 201, { site });
        }

        const sitePolicyMatch = pathname.match(/^\/api\/sites\/([^/]+)\/policies$/);
        if (method === 'POST' && sitePolicyMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO]);
          const siteId = decodeURIComponent(sitePolicyMatch[1]);
          const site = (state.sites || []).find((s) => s.id === siteId || s.siteKey === siteId);
          if (!site) return sendJson(res, 404, { error: `Site not found: ${siteId}` });
          const body = await readJsonBody(req);
          const policy = publishNewPolicyVersion(site, body);
          appendAudit(state, {
            actor: auth.name,
            action: 'policy.published',
            resourceType: 'policy',
            resourceId: `${site.id}:v${policy.version}`,
            details: { version: policy.version, requireReconsent: policy.requireReconsent, policyTextHash: policy.policyTextHash }
          });
          store.save();
          sseHub.broadcast('policy.published', { siteId: site.id, version: policy.version, requireReconsent: policy.requireReconsent }, { siteId: site.id });
          dispatchComplianceWebhooks(state, 'policy.published', { siteId: site.id, policy }, { masterSecret, allowPrivateUrls })
            .then(() => store.save())
            .catch(() => {});
          return sendJson(res, 201, { site, policy });
        }

        const siteThemeMatch = pathname.match(/^\/api\/sites\/([^/]+)\/theme$/);
        if (method === 'PATCH' && siteThemeMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const siteId = decodeURIComponent(siteThemeMatch[1]);
          const site = (state.sites || []).find((s) => s.id === siteId || s.siteKey === siteId);
          if (!site) return sendJson(res, 404, { error: `Site not found: ${siteId}` });
          const body = await readJsonBody(req);
          site.bannerTheme = { ...(site.bannerTheme || {}), ...body };
          site.updatedAt = new Date().toISOString();
          appendAudit(state, {
            actor: auth.name,
            action: 'site.theme_updated',
            resourceType: 'site',
            resourceId: site.id,
            details: { layout: site.bannerTheme.layout, locale: site.bannerTheme.locale }
          });
          store.save();
          return sendJson(res, 200, { site });
        }

        // ----- Consent Recording, Evaluation & Receipt Ledger -----
        if (method === 'GET' && pathname === '/api/receipts') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          const siteId = urlObj.searchParams.get('siteId') || null;
          const subjectId = urlObj.searchParams.get('subjectId') || null;
          const jurisdiction = urlObj.searchParams.get('jurisdiction') || null;
          let list = (state.receipts || []).slice();
          if (siteId) list = list.filter((r) => r.siteId === siteId);
          if (subjectId) list = list.filter((r) => r.subjectId === subjectId);
          if (jurisdiction) list = list.filter((r) => r.jurisdiction === jurisdiction);
          return sendJson(res, 200, { receipts: list.reverse() });
        }

        if (method === 'POST' && pathname === '/api/consents') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.PUBLIC_SITE]);
          const body = await readJsonBody(req);
          if (!body.siteId) return sendJson(res, 400, { error: 'siteId is required' });
          assertSiteAccess(auth, body.siteId);
          const gpcActive = Boolean(body.gpcActive || detectGpcHeader(req));
          const receipt = recordConsentReceipt(
            state,
            {
              ...body,
              gpcActive,
              source: body.source || (gpcActive ? 'gpc_signal' : 'api'),
              clientIp: body.clientIp || extractClientIp(req),
              userAgent: body.userAgent || req.headers['user-agent'] || ''
            },
            { masterSecret, actor: auth.name }
          );
          store.save();
          const eventName = receipt.action === 'withdraw_all' ? 'consent.withdrawn' : 'consent.recorded';
          sseHub.broadcast(eventName, {
            receiptId: receipt.receiptId,
            siteId: receipt.siteId,
            jurisdiction: receipt.jurisdiction,
            action: receipt.action,
            gpcActive: receipt.gpcActive,
            recordedAt: receipt.recordedAt
          }, { siteId: receipt.siteId, subjectId: receipt.subjectId });
          await dispatchComplianceWebhooks(state, eventName, { receipt }, { masterSecret, allowPrivateUrls });
          store.save();
          return sendJson(res, 201, { receipt });
        }

        if (method === 'POST' && pathname === '/api/consents/evaluate') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER, TOKEN_ROLES.PUBLIC_SITE]);
          const body = await readJsonBody(req);
          const site = (state.sites || []).find((s) => s.id === body.siteId || s.siteKey === body.siteId);
          if (!site) return sendJson(res, 404, { error: `Site not found: ${body.siteId}` });
          assertSiteAccess(auth, site.id);
          const latest = body.subjectId ? getLatestSubjectReceipt(state, site.id, body.subjectId) : null;
          const gpcHeader = Boolean(body.gpcActive || detectGpcHeader(req));
          const evaluation = evaluateBannerDecision(site, latest, {
            country: body.country || '',
            region: body.region || '',
            gpcHeader
          });
          return sendJson(res, 200, { evaluation, latestReceipt: latest });
        }

        if (method === 'POST' && pathname === '/api/receipts/verify') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          const body = await readJsonBody(req);
          let receipt = body.receipt || null;
          if (!receipt && body.receiptId) {
            receipt = (state.receipts || []).find((r) => r.receiptId === body.receiptId);
            if (!receipt) return sendJson(res, 404, { error: `Receipt not found: ${body.receiptId}` });
          }
          const verification = verifyConsentReceipt(receipt, state.signingKeys || []);
          return sendJson(res, 200, { verification, receiptId: receipt?.receiptId || null });
        }

        if (method === 'GET' && pathname === '/api/receipts/verify-chain') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, verifyReceiptChain(state.receipts || [], state.signingKeys || []));
        }

        // ----- Ed25519 Signing Key Management & Zero-Downtime Rotation -----
        if (method === 'GET' && pathname === '/api/keys') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, { keys: (state.signingKeys || []).map(sanitizeKeyForPublic) });
        }

        if (method === 'POST' && pathname === '/api/keys/rotate') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const rotated = rotateSigningKey(state, masterSecret, auth.name);
          store.save();
          return sendJson(res, 201, { key: rotated, totalKeys: state.signingKeys.length });
        }

        // ----- DSAR & VN PDPD 72h Workflow -----
        if (method === 'GET' && pathname === '/api/dsars') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          const siteId = urlObj.searchParams.get('siteId') || null;
          const status = urlObj.searchParams.get('status') || null;
          let list = (state.dsars || []).slice();
          if (siteId) list = list.filter((d) => d.siteId === siteId);
          if (status) list = list.filter((d) => d.status === status);
          const enriched = list.map((d) => ({ ...d, sla: evaluateDsarSlaStatus(d) })).reverse();
          return sendJson(res, 200, { dsars: enriched });
        }

        if (method === 'POST' && pathname === '/api/dsars') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO]);
          const body = await readJsonBody(req);
          const dsar = createDsarRequest(state, body, { actor: auth.name });
          store.save();
          sseHub.broadcast('dsar.submitted', { id: dsar.id, siteId: dsar.siteId, type: dsar.type, dueAt: dsar.dueAt }, { siteId: dsar.siteId });
          await dispatchComplianceWebhooks(state, 'dsar.submitted', { dsar: sanitizeDsarForPortal(dsar) }, { masterSecret, allowPrivateUrls });
          store.save();
          return sendJson(res, 201, { dsar: { ...dsar, sla: evaluateDsarSlaStatus(dsar) } });
        }

        const dsarVerifyMatch = pathname.match(/^\/api\/dsars\/([^/]+)\/verify$/);
        if (method === 'POST' && dsarVerifyMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO]);
          const dsarId = decodeURIComponent(dsarVerifyMatch[1]);
          const body = await readJsonBody(req);
          const dsar = verifyDsarIdentity(state, dsarId, body.code, { actor: auth.name });
          store.save();
          await dispatchComplianceWebhooks(state, 'dsar.verified', { dsar: sanitizeDsarForPortal(dsar) }, { masterSecret, allowPrivateUrls });
          store.save();
          return sendJson(res, 200, { dsar: { ...dsar, sla: evaluateDsarSlaStatus(dsar) } });
        }

        const dsarUpdateMatch = pathname.match(/^\/api\/dsars\/([^/]+)$/);
        if (method === 'PATCH' && dsarUpdateMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO]);
          const dsarId = decodeURIComponent(dsarUpdateMatch[1]);
          const body = await readJsonBody(req);
          const { dsar, autoWithdrawalReceipt } = updateDsarWorkflow(state, dsarId, body, {
            masterSecret,
            actor: auth.name
          });
          store.save();
          if (dsar.status === 'fulfilled') {
            sseHub.broadcast('dsar.fulfilled', {
              id: dsar.id,
              siteId: dsar.siteId,
              type: dsar.type,
              autoWithdrawalReceiptId: dsar.autoWithdrawalReceiptId
            }, { siteId: dsar.siteId });
            await dispatchComplianceWebhooks(state, 'dsar.fulfilled', {
              dsar: sanitizeDsarForPortal(dsar),
              autoWithdrawalReceipt
            }, { masterSecret, allowPrivateUrls });
            store.save();
          }
          return sendJson(res, 200, { dsar: { ...dsar, sla: evaluateDsarSlaStatus(dsar) }, autoWithdrawalReceipt });
        }

        // ----- Data Subject Portal Link Issuance & Revocation -----
        if (method === 'POST' && pathname === '/api/portal-links') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO]);
          const body = await readJsonBody(req);
          const site = (state.sites || []).find((s) => s.id === body.siteId || s.siteKey === body.siteId);
          if (!site) return sendJson(res, 404, { error: `Site not found: ${body.siteId}` });
          const subjectId = String(body.subjectId || '').trim();
          if (!subjectId) return sendJson(res, 400, { error: 'subjectId is required' });
          const ttlSec = Math.max(60, Math.min(86400 * 30, Number(body.ttlSec || 86400 * 7)));
          const jti = generateId('pjti');
          const exp = Date.now() + ttlSec * 1000;
          const token = signSubjectPortalToken({
            jti,
            siteId: site.id,
            subjectId,
            subjectEmail: body.subjectEmail || null,
            exp
          }, signingSecret);
          const portalUrl = `${runtimeOptions.baseUrl}/portal?token=${encodeURIComponent(token)}`;
          appendAudit(state, {
            actor: auth.name,
            action: 'portal_link.issued',
            resourceType: 'portal_link',
            resourceId: jti,
            details: { siteId: site.id, subjectId, exp: new Date(exp).toISOString() }
          });
          store.save();
          return sendJson(res, 201, { jti, token, portalUrl, expiresAt: new Date(exp).toISOString() });
        }

        if (method === 'POST' && pathname === '/api/portal-links/revoke') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO]);
          const body = await readJsonBody(req);
          const jti = String(body.jti || '').trim();
          if (!jti) return sendJson(res, 400, { error: 'jti is required' });
          if (!Array.isArray(state.revokedPortalJtis)) state.revokedPortalJtis = [];
          if (!state.revokedPortalJtis.includes(jti)) {
            state.revokedPortalJtis.push(jti);
          }
          appendAudit(state, {
            actor: auth.name,
            action: 'portal_link.revoked',
            resourceType: 'portal_link',
            resourceId: jti,
            details: {}
          });
          store.save();
          return sendJson(res, 200, { revoked: true, jti });
        }

        // ----- Outbound Webhooks (SSRF Guard + Dual-Secret HMAC Rotation) -----
        if (method === 'GET' && pathname === '/api/webhooks') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, {
            webhooks: (state.webhooks || []).map(sanitizeWebhookForApi),
            deliveries: (state.webhookDeliveries || []).slice(-50).reverse()
          });
        }

        if (method === 'POST' && pathname === '/api/webhooks') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readJsonBody(req);
          const urlCheck = validateOutboundUrl(body.url, { allowPrivate: allowPrivateUrls });
          if (!urlCheck.ok) {
            return sendJson(res, 400, { error: `Blocked webhook URL: ${urlCheck.reason}`, code: 'SSRF_BLOCKED' });
          }
          const id = generateId('wh');
          const primarySecret = String(body.secret || `whsec_${generateId('cv')}`);
          const webhook = {
            id,
            name: String(body.name || 'Compliance Webhook').trim(),
            siteId: body.siteId || null,
            url: urlCheck.url,
            events: Array.isArray(body.events) && body.events.length ? body.events : ['*'],
            enabled: body.enabled !== false,
            secretPrimaryEnc: encryptSecret(primarySecret, masterSecret, `webhook:${id}:primary`),
            secretSecondaryEnc: body.secondarySecret
              ? encryptSecret(String(body.secondarySecret), masterSecret, `webhook:${id}:secondary`)
              : null,
            createdAt: new Date().toISOString(),
            lastStatus: 'idle',
            lastDeliveredAt: null
          };
          state.webhooks.push(webhook);
          appendAudit(state, {
            actor: auth.name,
            action: 'webhook.created',
            resourceType: 'webhook',
            resourceId: webhook.id,
            details: { url: webhook.url, events: webhook.events }
          });
          store.save();
          return sendJson(res, 201, {
            webhook: sanitizeWebhookForApi(webhook),
            signingSecret: primarySecret
          });
        }

        const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
        if (method === 'POST' && whRotateMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const whId = decodeURIComponent(whRotateMatch[1]);
          const wh = (state.webhooks || []).find((w) => w.id === whId);
          if (!wh) return sendJson(res, 404, { error: `Webhook not found: ${whId}` });
          const body = await readJsonBody(req);
          const newPrimary = String(body.newSecret || `whsec_${generateId('rot')}`);
          // Demote current primary to secondary for zero-downtime dual-secret overlap
          if (wh.secretPrimaryEnc) {
            const oldPlain = decryptSecret(wh.secretPrimaryEnc, masterSecret, `webhook:${wh.id}:primary`);
            wh.secretSecondaryEnc = encryptSecret(oldPlain, masterSecret, `webhook:${wh.id}:secondary`);
          }
          wh.secretPrimaryEnc = encryptSecret(newPrimary, masterSecret, `webhook:${wh.id}:primary`);
          appendAudit(state, {
            actor: auth.name,
            action: 'webhook.secret_rotated',
            resourceType: 'webhook',
            resourceId: wh.id,
            details: { dualSecretOverlap: Boolean(wh.secretSecondaryEnc) }
          });
          store.save();
          return sendJson(res, 200, { webhook: sanitizeWebhookForApi(wh), newSigningSecret: newPrimary });
        }

        const whDeleteMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
        if (method === 'DELETE' && whDeleteMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const whId = decodeURIComponent(whDeleteMatch[1]);
          const idx = (state.webhooks || []).findIndex((w) => w.id === whId);
          if (idx === -1) return sendJson(res, 404, { error: `Webhook not found: ${whId}` });
          state.webhooks.splice(idx, 1);
          appendAudit(state, {
            actor: auth.name,
            action: 'webhook.deleted',
            resourceType: 'webhook',
            resourceId: whId,
            details: {}
          });
          store.save();
          return sendJson(res, 200, { deleted: true, id: whId });
        }

        // ----- Scoped RBAC API Tokens -----
        if (method === 'GET' && pathname === '/api/tokens') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          return sendJson(res, 200, { tokens: (state.tokens || []).map(sanitizeTokenForApi) });
        }

        if (method === 'POST' && pathname === '/api/tokens') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readJsonBody(req);
          const role = String(body.role || TOKEN_ROLES.OBSERVER);
          if (!Object.values(TOKEN_ROLES).includes(role)) {
            return sendJson(res, 400, { error: `Invalid role: ${role}` });
          }
          const created = generateApiToken(role, body.name || role, {
            siteAllowlist: Array.isArray(body.siteAllowlist) ? body.siteAllowlist : []
          });
          state.tokens.push(created.record);
          appendAudit(state, {
            actor: auth.name,
            action: 'token.created',
            resourceType: 'token',
            resourceId: created.record.id,
            details: { role, siteAllowlist: created.record.siteAllowlist }
          });
          store.save();
          return sendJson(res, 201, { token: sanitizeTokenForApi(created.record), rawToken: created.rawToken });
        }

        const tokRevokeMatch = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
        if (method === 'POST' && tokRevokeMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const tokId = decodeURIComponent(tokRevokeMatch[1]);
          const tok = (state.tokens || []).find((t) => t.id === tokId);
          if (!tok) return sendJson(res, 404, { error: `Token not found: ${tokId}` });
          tok.revokedAt = new Date().toISOString();
          appendAudit(state, {
            actor: auth.name,
            action: 'token.revoked',
            resourceType: 'token',
            resourceId: tok.id,
            details: { role: tok.role }
          });
          store.save();
          return sendJson(res, 200, { token: sanitizeTokenForApi(tok) });
        }

        // ----- Audit Ledger & Regulatory Exports -----
        if (method === 'GET' && pathname === '/api/audit') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, {
            auditLog: (state.auditLog || []).slice(-100).reverse(),
            verification: verifyAuditChain(state.auditLog || [])
          });
        }

        if (method === 'GET' && pathname === '/api/audit/verify') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, {
            auditChain: verifyAuditChain(state.auditLog || []),
            receiptChain: verifyReceiptChain(state.receipts || [], state.signingKeys || [])
          });
        }

        if (method === 'GET' && pathname === '/api/export/receipts.csv') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          const siteId = urlObj.searchParams.get('siteId') || null;
          const buf = exportReceiptsCsvBuffer(state, { siteId });
          res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': 'attachment; filename="consentvault-receipts.csv"',
            'Cache-Control': 'no-store'
          });
          res.end(buf);
          return;
        }

        if (method === 'GET' && pathname === '/api/export/compliance.html') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          return sendHtml(res, 200, exportComplianceReportHtml(state));
        }

        if (method === 'GET' && pathname === '/api/export/forensic.json') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.DPO, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, exportForensicBundle(state));
        }

        return sendJson(res, 404, { error: `API route not found: ${method} ${pathname}` });
      }

      return sendJson(res, 404, { error: 'Not Found' });
    } catch (err) {
      const code = err.statusCode || 500;
      return sendJson(res, code, { error: err.message || 'Internal Server Error', code: err.code || undefined });
    }
  });

  function start() {
    return new Promise((resolve) => {
      server.listen(port, host, () => {
        const addr = server.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : port;
        if (!options.baseUrl) {
          runtimeOptions.baseUrl = `http://${host}:${actualPort}`;
        }
        resolve({ port: actualPort, host, baseUrl: runtimeOptions.baseUrl });
      });
    });
  }

  function stop() {
    return new Promise((resolve) => {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      server.close(() => resolve());
    });
  }

  return { server, state, store, sseHub, runtimeOptions, start, stop };
}

// Run standalone if invoked directly
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const instance = createConsentVaultServer();
  instance.start().then(({ baseUrl }) => {
    console.log(`[ConsentVault] Running on ${baseUrl}`);
    console.log(`[ConsentVault] Privacy Operations Studio: ${baseUrl}/`);
    console.log(`[ConsentVault] Default Admin Key: ${process.env.CONSENTVAULT_ADMIN_KEY || 'cv_adm_demo_master_key_2026'}`);
  });
}
