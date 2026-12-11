import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { loadState, saveStateAtomic } from './store.js';
import { SseHub } from './sse-hub.js';
import {
  appendAudit,
  createApiTokenRecord,
  escapeHtml,
  generateId,
  hashSecret,
  sanitizePlainObject,
  sanitizeTokenRecord,
  sha256Hex,
  signCompactToken,
  timingSafeEqualStr,
  verifyAuditChain,
  verifyCompactToken,
  verifySecret
} from './security.js';
import { renderBrandedQrSvg } from './qr-engine.js';
import { evaluateRoute, parseRequestContext } from './routing-engine.js';
import {
  computeAnalytics,
  createLink,
  createUtmTemplate,
  createWorkspace,
  findLinkByHostAndSlug,
  processLinkHit,
  recordConversion,
  registerDomain,
  runRetentionSweep,
  sanitizeLinkForAdmin,
  sanitizeLinkForPortal,
  sanitizeWorkspaceForPortal,
  updateLink,
  verifyDomain
} from './link-engine.js';
import {
  createWebhookEndpoint,
  deliverSingleWebhook,
  dispatchWebhookEvent,
  rotateWebhookSecret,
  sanitizeWebhook
} from './webhook-engine.js';
import {
  buildForensicBundle,
  exportClicksCsv,
  exportConversionsCsv,
  exportLinksCsv,
  renderAttributionReportHtml,
  renderPrometheusMetrics
} from './exporters.js';
import { createInitialState } from './seed.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

// 1x1 transparent GIF for zero-friction conversion pixel tracking
const PIXEL_GIF_BUF = Buffer.from(
  'R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7',
  'base64'
);

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body exceeds 1MB limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  const raw = await readBody(req);
  if (!raw.trim()) return {};
  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (contentType.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(raw);
    const out = {};
    for (const [k, v] of params.entries()) out[k] = v;
    return sanitizePlainObject(out);
  }
  try {
    return sanitizePlainObject(JSON.parse(raw));
  } catch {
    throw Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 });
  }
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendHtml(res, status, html, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    ...extraHeaders
  });
  res.end(html);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(text);
}

function serveStaticFile(res, filename, contentType, extraHeaders = {}) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) {
    sendText(res, 404, 'Not Found');
    return;
  }
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-cache',
    ...extraHeaders
  });
  res.end(content);
}

function renderSocialPreviewHtml(link, destinationUrl) {
  const title = escapeHtml(link.socialPreview?.title || link.title || link.slug);
  const desc = escapeHtml(link.socialPreview?.description || '');
  const image = link.socialPreview?.image ? `<meta property="og:image" content="${escapeHtml(link.socialPreview.image)}"/>` : '';
  const safeDest = escapeHtml(destinationUrl);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>${title}</title>
  <meta property="og:type" content="website"/>
  <meta property="og:title" content="${title}"/>
  <meta property="og:description" content="${desc}"/>
  ${image}
  <meta property="og:url" content="${safeDest}"/>
  <meta name="twitter:card" content="summary_large_image"/>
  <meta name="twitter:title" content="${title}"/>
  <meta name="twitter:description" content="${desc}"/>
  <meta http-equiv="refresh" content="0;url=${safeDest}"/>
</head>
<body>
  <p>Redirecting to <a href="${safeDest}">${title}</a>...</p>
</body>
</html>`;
}

function renderPasswordGateHtml(link, slug, errorMsg = '') {
  const safeTitle = escapeHtml(link.title || slug);
  const safeErr = errorMsg ? `<p class="err">${escapeHtml(errorMsg)}</p>` : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Protected Link — ${safeTitle}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 28px; width: 100%; max-width: 380px; box-shadow: 0 20px 50px rgba(0,0,0,.45); }
  h1 { font-size: 18px; margin: 0 0 8px; }
  p { font-size: 13px; color: #94a3b8; margin: 0 0 18px; }
  .err { color: #f87171; background: rgba(248,113,113,.12); padding: 8px 10px; border-radius: 8px; }
  input { width: 100%; box-sizing: border-box; padding: 11px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #fff; font-size: 14px; margin-bottom: 12px; }
  button { width: 100%; padding: 11px; border: 0; border-radius: 8px; background: #4f46e5; color: #fff; font-weight: 600; font-size: 14px; cursor: pointer; }
</style>
</head>
<body>
  <div class="card">
    <h1>Password-Protected Link</h1>
    <p>Enter the access password to continue to <strong>${safeTitle}</strong>.</p>
    ${safeErr}
    <form method="POST" action="/r/${encodeURIComponent(slug)}/unlock">
      <input type="password" name="password" placeholder="Access password" required autofocus/>
      <button type="submit">Unlock Destination</button>
    </form>
  </div>
</body>
</html>`;
}

export function createLinkForgeServer(options = {}) {
  const adminKey = options.adminKey || process.env.LINKFORGE_ADMIN_KEY || 'lf_admin_demo_key_2026';
  const signingSecret = options.signingSecret || process.env.LINKFORGE_SIGNING_SECRET || 'lf_signing_secret_2026';
  const dataFile = options.dataFile ?? process.env.LINKFORGE_DATA_FILE ?? null;
  const allowPrivateWebhooks = Boolean(options.allowPrivateWebhooks ?? process.env.LINKFORGE_ALLOW_PRIVATE_WEBHOOKS === 'true');
  const getNowMs = typeof options.nowFn === 'function' ? options.nowFn : () => Date.now();

  let state = loadState(dataFile);
  if (!state) {
    state = createInitialState({ signingSecret, visitorSalt: options.visitorSalt });
    saveStateAtomic(dataFile, state);
  }
  const secrets = {
    signingSecret,
    visitorSalt: state.meta?.visitorSalt || 'linkforge-visitor-salt'
  };

  const sseHub = new SseHub();

  function persist() {
    saveStateAtomic(dataFile, state);
  }

  function getClientIp(req) {
    const xff = req.headers['x-forwarded-for'];
    if (xff) return String(xff).split(',')[0].trim();
    return req.socket?.remoteAddress || '127.0.0.1';
  }

  function authenticate(req, urlObj) {
    const authHeader = String(req.headers.authorization || '');
    let token = '';
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      token = authHeader.slice(7).trim();
    } else if (req.headers['x-api-key']) {
      token = String(req.headers['x-api-key']).trim();
    } else if (urlObj.searchParams.get('apiKey')) {
      token = urlObj.searchParams.get('apiKey').trim();
    }
    if (!token) return null;

    if (timingSafeEqualStr(token, adminKey)) {
      return { role: 'admin', actor: 'master-admin', workspaceIds: [] };
    }

    const hash = sha256Hex(token);
    const rec = state.apiTokens.find((t) => !t.revoked && timingSafeEqualStr(t.tokenHash, hash));
    if (!rec) return null;
    rec.lastUsedAt = new Date(getNowMs()).toISOString();
    return {
      role: rec.role,
      actor: `token:${rec.prefix}`,
      tokenId: rec.id,
      workspaceIds: Array.isArray(rec.workspaceIds) ? rec.workspaceIds : []
    };
  }

  function canAccessWorkspace(auth, workspaceId) {
    if (!auth) return false;
    if (auth.role === 'admin' && (!auth.workspaceIds || auth.workspaceIds.length === 0)) return true;
    if (!auth.workspaceIds || auth.workspaceIds.length === 0) return true;
    return auth.workspaceIds.includes(workspaceId);
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) return { ok: false, status: 401, error: 'Authentication required' };
    if (!allowedRoles.includes(auth.role)) {
      return { ok: false, status: 403, error: `Role "${auth.role}" lacks permission for this action` };
    }
    return { ok: true };
  }

  function authenticatePortal(req, urlObj, { allowLocked = false } = {}) {
    const rawToken = String(req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '').trim();
    if (!rawToken) return { ok: false, status: 401, error: 'Portal token required' };

    const verified = verifyCompactToken(rawToken, secrets.signingSecret, getNowMs());
    if (!verified.valid) return { ok: false, status: 401, error: verified.error };

    const payload = verified.payload;
    if (payload.type !== 'portal') return { ok: false, status: 401, error: 'Invalid portal token type' };
    if (state.revokedPortalJtis.includes(payload.jti)) {
      return { ok: false, status: 401, error: 'Portal token has been revoked', code: 'PORTAL_TOKEN_REVOKED' };
    }
    const workspace = state.workspaces.find((w) => w.id === payload.workspaceId);
    if (!workspace) return { ok: false, status: 404, error: 'Portal workspace not found' };

    if (!allowLocked && payload.pinRequired) {
      const unlockHeader = String(req.headers['x-portal-unlock'] || urlObj.searchParams.get('unlock') || '').trim();
      if (!unlockHeader) {
        return { ok: false, status: 403, error: 'PIN verification required', code: 'PIN_REQUIRED', workspace };
      }
      const unlocked = verifyCompactToken(unlockHeader, secrets.signingSecret, getNowMs());
      if (!unlocked.valid || unlocked.payload.type !== 'portal_unlock' || unlocked.payload.jti !== payload.jti) {
        return { ok: false, status: 403, error: 'Invalid or expired PIN unlock session', code: 'PIN_REQUIRED', workspace };
      }
    }

    return { ok: true, payload, workspace };
  }

  function getBaseUrl(req) {
    const host = req.headers.host || 'localhost:3022';
    const proto = req.headers['x-forwarded-proto'] || 'http';
    return `${proto}://${host}`;
  }

  async function fireWebhooksAndSse(events) {
    for (const ev of events) {
      sseHub.broadcast(ev.event, ev.payload);
      await dispatchWebhookEvent(state, ev.event, ev.payload, { allowPrivateWebhooks });
    }
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS preflight for conversion pixel / widget / API
    if (method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, X-Portal-Token, X-Portal-Unlock, X-LinkForge-Country'
      });
      res.end();
      return;
    }

    try {
      // ---------- STATIC STUDIO & PORTAL UI ----------
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
      }

      // ---------- 1-LINE EMBEDDABLE ATTRIBUTION & QR WIDGET ----------
      const widgetMatch = pathname.match(/^\/widget\/([a-zA-Z0-9_-]+)\.js$/);
      if (method === 'GET' && widgetMatch) {
        const wsKey = widgetMatch[1];
        const ws = state.workspaces.find((w) => w.widgetKey === wsKey || w.slug === wsKey);
        if (!ws) return sendText(res, 404, '// LinkForge workspace not found', 'application/javascript; charset=utf-8');
        const template = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const baseUrl = getBaseUrl(req);
        const hydrated = template
          .replace(/__LINKFORGE_BASE_URL__/g, JSON.stringify(baseUrl))
          .replace(/__LINKFORGE_WORKSPACE_ID__/g, JSON.stringify(ws.id))
          .replace(/__LINKFORGE_WORKSPACE_NAME__/g, JSON.stringify(ws.name))
          .replace(/__LINKFORGE_BRAND_COLOR__/g, JSON.stringify(ws.brandColor));
        return sendText(res, 200, hydrated, 'application/javascript; charset=utf-8', {
          'Access-Control-Allow-Origin': '*',
          'Cache-Control': 'public, max-age=60'
        });
      }

      // ---------- PUBLIC PURE-JS BRANDED SVG QR CODE ----------
      const qrSvgMatch = pathname.match(/^\/qr\/([a-zA-Z0-9_-]+)\.svg$/);
      if (method === 'GET' && qrSvgMatch) {
        const slug = qrSvgMatch[1];
        const link = findLinkByHostAndSlug(state, req.headers.host, slug);
        if (!link) return sendJson(res, 404, { error: 'Short link not found' });

        const baseUrl = getBaseUrl(req);
        const qrTarget = `${baseUrl}/q/${link.slug}`;
        const qrOpts = {
          ...link.qrConfig,
          ecLevel: urlObj.searchParams.get('ec') || link.qrConfig.ecLevel,
          darkColor: urlObj.searchParams.get('dark') ? `#${urlObj.searchParams.get('dark').replace(/^#/, '')}` : link.qrConfig.darkColor,
          lightColor: urlObj.searchParams.get('light') ? `#${urlObj.searchParams.get('light').replace(/^#/, '')}` : link.qrConfig.lightColor,
          accentColor: urlObj.searchParams.get('accent') ? `#${urlObj.searchParams.get('accent').replace(/^#/, '')}` : link.qrConfig.accentColor,
          moduleStyle: urlObj.searchParams.get('style') || link.qrConfig.moduleStyle,
          badgeText: urlObj.searchParams.has('badge') ? urlObj.searchParams.get('badge') : link.qrConfig.badgeText,
          frameLabel: urlObj.searchParams.has('label') ? urlObj.searchParams.get('label') : link.qrConfig.frameLabel,
          sizePx: urlObj.searchParams.get('size') ? Number(urlObj.searchParams.get('size')) : 280,
          margin: urlObj.searchParams.get('margin') ? Number(urlObj.searchParams.get('margin')) : link.qrConfig.margin,
          title: `QR Code for ${link.title || link.slug}`
        };
        const rendered = renderBrandedQrSvg(qrTarget, qrOpts);
        if (req.headers['if-none-match'] === rendered.etag) {
          res.writeHead(304, { ETag: rendered.etag, 'Cache-Control': 'public, max-age=300' });
          res.end();
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml; charset=utf-8',
          ETag: rendered.etag,
          'X-LinkForge-QR-Version': String(rendered.version),
          'X-LinkForge-QR-EC': rendered.ecLevel,
          'Cache-Control': 'public, max-age=300',
          'Access-Control-Allow-Origin': '*'
        });
        res.end(rendered.svg);
        return;
      }

      // ---------- PUBLIC 1x1 CONVERSION ATTRIBUTION PIXEL ----------
      if (method === 'GET' && pathname === '/px/conv.gif') {
        const cookies = parseCookies(req.headers.cookie);
        const clickToken = urlObj.searchParams.get('clickToken') || cookies.lf_clk || null;
        const clickId = urlObj.searchParams.get('clickId') || null;
        const linkId = urlObj.searchParams.get('linkId') || null;
        if (clickToken || clickId || linkId) {
          try {
            const { conversion, deduplicated } = recordConversion(
              state,
              {
                clickToken,
                clickId,
                linkId,
                eventName: urlObj.searchParams.get('event') || 'conversion',
                valueCents: Number(urlObj.searchParams.get('value') || 0),
                currency: urlObj.searchParams.get('currency') || 'USD',
                orderId: urlObj.searchParams.get('orderId') || null
              },
              secrets,
              'pixel',
              new Date(getNowMs()).toISOString()
            );
            persist();
            if (!deduplicated) {
              await fireWebhooksAndSse([{ event: 'link.conversion', payload: conversion }]);
            }
          } catch {
            // Pixel must always stay silent & fast for browser tags
          }
        }
        res.writeHead(200, {
          'Content-Type': 'image/gif',
          'Content-Length': String(PIXEL_GIF_BUF.length),
          'Cache-Control': 'no-store, no-cache, must-revalidate',
          'Access-Control-Allow-Origin': '*'
        });
        res.end(PIXEL_GIF_BUF);
        return;
      }

      // ---------- PUBLIC PASSWORD-GATE UNLOCK ----------
      const unlockMatch = pathname.match(/^\/r\/([a-zA-Z0-9_-]+)\/unlock$/);
      if (method === 'POST' && unlockMatch) {
        const slug = unlockMatch[1];
        const link = findLinkByHostAndSlug(state, req.headers.host, slug);
        if (!link) return sendJson(res, 404, { error: 'Short link not found' });
        const body = await readJsonBody(req);
        const suppliedPassword = String(body.password || '');
        const acceptsJson = String(req.headers.accept || '').includes('application/json') || String(req.headers['content-type'] || '').includes('application/json');

        if (!link.passwordHash || !verifySecret(suppliedPassword, link.passwordHash)) {
          if (acceptsJson) return sendJson(res, 401, { error: 'Invalid link password', code: 'INVALID_PASSWORD' });
          return sendHtml(res, 401, renderPasswordGateHtml(link, slug, 'Incorrect password. Please try again.'));
        }

        const result = processLinkHit(
          state,
          link,
          { ip: getClientIp(req), headers: req.headers, query: urlObj.searchParams, isQrScan: false },
          secrets,
          { nowMs: getNowMs(), passwordUnlocked: true }
        );
        persist();
        if (result.clickRecord) sseHub.broadcast('click.recorded', result.clickRecord);
        await fireWebhooksAndSse(result.triggeredEvents);

        const cookieHeader = result.signedClickToken
          ? `lf_clk=${encodeURIComponent(result.signedClickToken)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`
          : null;
        if (acceptsJson) {
          return sendJson(
            res,
            200,
            {
              unlocked: true,
              destinationUrl: result.route.destinationUrl,
              clickId: result.clickRecord?.id || null,
              clickToken: result.signedClickToken
            },
            cookieHeader ? { 'Set-Cookie': cookieHeader } : {}
          );
        }
        const headers = { Location: result.route.destinationUrl, 'Cache-Control': 'no-store' };
        if (cookieHeader) headers['Set-Cookie'] = cookieHeader;
        res.writeHead(302, headers);
        res.end();
        return;
      }

      // ---------- PUBLIC SUB-MS SMART REDIRECT & QR SCAN ROUTES ----------
      const redirectMatch = pathname.match(/^\/(r|q)\/([a-zA-Z0-9_-]+)$/);
      if (method === 'GET' && redirectMatch) {
        const mode = redirectMatch[1];
        const slug = redirectMatch[2];
        const link = findLinkByHostAndSlug(state, req.headers.host, slug);
        if (!link) return sendJson(res, 404, { error: 'Short link not found', code: 'LINK_NOT_FOUND' });

        const isQrScan = mode === 'q' || urlObj.searchParams.get('qr') === '1';
        const result = processLinkHit(
          state,
          link,
          {
            ip: getClientIp(req),
            headers: req.headers,
            query: urlObj.searchParams,
            isQrScan,
            suppliedPassword: req.headers['x-link-password'] || null
          },
          secrets,
          { nowMs: getNowMs() }
        );
        persist();
        if (result.clickRecord) sseHub.broadcast('click.recorded', result.clickRecord);
        await fireWebhooksAndSse(result.triggeredEvents);

        if (result.route.action === 'password_gate') {
          return sendHtml(res, 401, renderPasswordGateHtml(link, slug));
        }
        if (result.route.action === 'social_preview') {
          return sendHtml(res, 200, renderSocialPreviewHtml(link, result.route.destinationUrl), {
            'X-LinkForge-Route-Reason': result.route.reason
          });
        }
        if (result.route.action !== 'redirect') {
          return sendJson(res, result.route.statusCode || 410, {
            error: result.route.reason,
            code: result.route.reason
          });
        }

        const headers = {
          Location: result.route.destinationUrl,
          'Cache-Control': result.route.statusCode === 301 || result.route.statusCode === 308 ? 'private, max-age=60' : 'no-store',
          'X-LinkForge-Route-Reason': result.route.reason,
          'X-LinkForge-Click-Id': result.clickRecord?.id || ''
        };
        if (result.route.variantId) headers['X-LinkForge-Variant'] = result.route.variantId;
        if (result.signedClickToken) {
          headers['Set-Cookie'] = `lf_clk=${encodeURIComponent(result.signedClickToken)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`;
        }
        res.writeHead(result.route.statusCode || 302, headers);
        res.end();
        return;
      }

      // ---------- PUBLIC HEALTH & PROMETHEUS METRICS ----------
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'LinkForge',
          version: '1.0.0',
          workspaces: state.workspaces.length,
          links: state.links.length,
          clicks: state.clicks.length,
          conversions: state.conversions.length,
          timestamp: new Date(getNowMs()).toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // ---------- ZERO-LEAKAGE CLIENT ATTRIBUTION PORTAL ENDPOINTS ----------
      if (method === 'POST' && pathname === '/api/portal/unlock') {
        const portal = authenticatePortal(req, urlObj, { allowLocked: true });
        if (!portal.ok) return sendJson(res, portal.status, { error: portal.error, code: portal.code });
        const body = await readJsonBody(req);
        const ws = portal.workspace;
        if (portal.payload.pinRequired) {
          if (!ws.portalPinHash || !verifySecret(String(body.pin || ''), ws.portalPinHash)) {
            return sendJson(res, 403, { error: 'Invalid client portal PIN', code: 'INVALID_PIN' });
          }
        }
        const unlockToken = signCompactToken(
          {
            type: 'portal_unlock',
            jti: portal.payload.jti,
            workspaceId: ws.id,
            exp: Math.min(portal.payload.exp || getNowMs() + 3600000, getNowMs() + 4 * 3600000)
          },
          secrets.signingSecret
        );
        return sendJson(res, 200, { unlocked: true, unlockToken, workspace: sanitizeWorkspaceForPortal(ws) });
      }

      if (method === 'GET' && pathname === '/api/portal/summary') {
        const portal = authenticatePortal(req, urlObj);
        if (!portal.ok) {
          return sendJson(res, portal.status, {
            error: portal.error,
            code: portal.code,
            workspace: portal.workspace ? sanitizeWorkspaceForPortal(portal.workspace) : undefined
          });
        }
        const analytics = computeAnalytics(state, { workspaceId: portal.workspace.id });
        return sendJson(res, 200, {
          workspace: sanitizeWorkspaceForPortal(portal.workspace),
          analytics
        });
      }

      if (method === 'GET' && pathname === '/api/portal/links') {
        const portal = authenticatePortal(req, urlObj);
        if (!portal.ok) return sendJson(res, portal.status, { error: portal.error, code: portal.code });
        const links = state.links
          .filter((l) => l.workspaceId === portal.workspace.id)
          .map(sanitizeLinkForPortal);
        return sendJson(res, 200, { workspace: sanitizeWorkspaceForPortal(portal.workspace), links });
      }

      if (method === 'GET' && pathname === '/api/portal/export.csv') {
        const portal = authenticatePortal(req, urlObj);
        if (!portal.ok) return sendJson(res, portal.status, { error: portal.error, code: portal.code });
        const links = state.links.filter((l) => l.workspaceId === portal.workspace.id).map(sanitizeLinkForPortal);
        const buf = exportLinksCsv(links, { forPortal: true });
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="${portal.workspace.slug}-links.csv"`
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/report.html') {
        const portal = authenticatePortal(req, urlObj);
        if (!portal.ok) return sendJson(res, portal.status, { error: portal.error, code: portal.code });
        const links = state.links.filter((l) => l.workspaceId === portal.workspace.id).map(sanitizeLinkForPortal);
        const analytics = computeAnalytics(state, { workspaceId: portal.workspace.id });
        const html = renderAttributionReportHtml({
          workspace: sanitizeWorkspaceForPortal(portal.workspace),
          analytics,
          links,
          baseUrl: getBaseUrl(req),
          generatedAt: new Date(getNowMs()).toISOString()
        });
        return sendHtml(res, 200, html);
      }

      // ---------- PUBLIC SERVER-SIDE / WIDGET CONVERSION POSTBACK (IF SIGNED CLICK TOKEN) ----------
      if (method === 'POST' && pathname === '/api/conversions') {
        const body = await readJsonBody(req);
        const auth = authenticate(req, urlObj);
        // Allow either authenticated API caller (admin/marketer/publisher) OR valid signed clickToken from browser widget
        if (!auth && !body.clickToken) {
          return sendJson(res, 401, { error: 'Authentication or signed clickToken required' });
        }
        if (auth) {
          const roleCheck = requireRole(auth, ['admin', 'marketer', 'publisher']);
          if (!roleCheck.ok) return sendJson(res, roleCheck.status, { error: roleCheck.error });
        }
        const { conversion, deduplicated } = recordConversion(
          state,
          body,
          secrets,
          auth ? auth.actor : 'widget',
          new Date(getNowMs()).toISOString()
        );
        if (auth && !canAccessWorkspace(auth, conversion.workspaceId)) {
          return sendJson(res, 403, { error: 'Token is not scoped to this workspace' });
        }
        persist();
        if (!deduplicated) {
          await fireWebhooksAndSse([{ event: 'link.conversion', payload: conversion }]);
        }
        return sendJson(res, deduplicated ? 200 : 201, { conversion, deduplicated }, { 'Access-Control-Allow-Origin': '*' });
      }

      // ---------- AUTHENTICATED API ROUTES ----------
      const auth = authenticate(req, urlObj);
      if (!auth) return sendJson(res, 401, { error: 'Invalid or missing API key' });

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        sseHub.subscribe(res, { allowedWorkspaceIds: auth.workspaceIds, actor: auth.actor });
        return;
      }

      // Workspaces
      if (method === 'GET' && pathname === '/api/workspaces') {
        const list = state.workspaces
          .filter((w) => canAccessWorkspace(auth, w.id))
          .map((w) => ({
            ...w,
            portalPinHash: undefined,
            hasPortalPin: Boolean(w.portalPinHash),
            linkCount: state.links.filter((l) => l.workspaceId === w.id).length
          }));
        return sendJson(res, 200, { workspaces: list });
      }

      if (method === 'POST' && pathname === '/api/workspaces') {
        const rc = requireRole(auth, ['admin']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        const ws = createWorkspace(state, body, auth.actor, new Date(getNowMs()).toISOString());
        persist();
        return sendJson(res, 201, { workspace: { ...ws, portalPinHash: undefined, hasPortalPin: Boolean(ws.portalPinHash) } });
      }

      const wsPatchMatch = pathname.match(/^\/api\/workspaces\/([^/]+)$/);
      if (method === 'PATCH' && wsPatchMatch) {
        const rc = requireRole(auth, ['admin']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const ws = state.workspaces.find((w) => w.id === wsPatchMatch[1]);
        if (!ws) return sendJson(res, 404, { error: 'Workspace not found' });
        const body = await readJsonBody(req);
        if (body.name) ws.name = String(body.name).slice(0, 100);
        if (body.clientName) ws.clientName = String(body.clientName).slice(0, 100);
        if (body.defaultDomain) ws.defaultDomain = String(body.defaultDomain).toLowerCase().trim();
        if (body.brandColor && /^#[0-9a-fA-F]{6}$/.test(body.brandColor)) ws.brandColor = body.brandColor;
        if (body.portalPin !== undefined) ws.portalPinHash = body.portalPin ? hashSecret(String(body.portalPin)) : null;
        if (body.retentionDays !== undefined) ws.retentionDays = Math.max(7, Math.min(3650, Number(body.retentionDays) || 90));
        ws.updatedAt = new Date(getNowMs()).toISOString();
        appendAudit(state.auditLog, { actor: auth.actor, action: 'workspace.updated', workspaceId: ws.id, targetId: ws.id, ts: ws.updatedAt });
        persist();
        return sendJson(res, 200, { workspace: { ...ws, portalPinHash: undefined, hasPortalPin: Boolean(ws.portalPinHash) } });
      }

      // Custom Domains
      if (method === 'GET' && pathname === '/api/domains') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const domains = state.domains.filter((d) => canAccessWorkspace(auth, d.workspaceId) && (!wsId || d.workspaceId === wsId));
        return sendJson(res, 200, { domains });
      }

      if (method === 'POST' && pathname === '/api/domains') {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        if (!canAccessWorkspace(auth, body.workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const domain = registerDomain(state, body, auth.actor, new Date(getNowMs()).toISOString());
        persist();
        return sendJson(res, 201, { domain });
      }

      const domVerifyMatch = pathname.match(/^\/api\/domains\/([^/]+)\/verify$/);
      if (method === 'POST' && domVerifyMatch) {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const existing = state.domains.find((d) => d.id === domVerifyMatch[1]);
        if (!existing) return sendJson(res, 404, { error: 'Domain not found' });
        if (!canAccessWorkspace(auth, existing.workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const body = await readJsonBody(req);
        const domain = verifyDomain(state, existing.id, body.txtValue ?? existing.txtValue, auth.actor, new Date(getNowMs()).toISOString());
        persist();
        await fireWebhooksAndSse([{ event: 'domain.verified', payload: domain }]);
        return sendJson(res, 200, { domain });
      }

      const domDelMatch = pathname.match(/^\/api\/domains\/([^/]+)$/);
      if (method === 'DELETE' && domDelMatch) {
        const rc = requireRole(auth, ['admin']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const idx = state.domains.findIndex((d) => d.id === domDelMatch[1]);
        if (idx < 0) return sendJson(res, 404, { error: 'Domain not found' });
        const [removed] = state.domains.splice(idx, 1);
        appendAudit(state.auditLog, { actor: auth.actor, action: 'domain.deleted', workspaceId: removed.workspaceId, targetId: removed.id, details: { domain: removed.domain } });
        persist();
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      // UTM Templates
      if (method === 'GET' && pathname === '/api/utm-templates') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const templates = state.utmTemplates.filter((t) => canAccessWorkspace(auth, t.workspaceId) && (!wsId || t.workspaceId === wsId));
        return sendJson(res, 200, { templates });
      }

      if (method === 'POST' && pathname === '/api/utm-templates') {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        if (!canAccessWorkspace(auth, body.workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const template = createUtmTemplate(state, body, auth.actor, new Date(getNowMs()).toISOString());
        persist();
        return sendJson(res, 201, { template });
      }

      const utmDelMatch = pathname.match(/^\/api\/utm-templates\/([^/]+)$/);
      if (method === 'DELETE' && utmDelMatch) {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const idx = state.utmTemplates.findIndex((t) => t.id === utmDelMatch[1]);
        if (idx < 0) return sendJson(res, 404, { error: 'Template not found' });
        if (!canAccessWorkspace(auth, state.utmTemplates[idx].workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const [removed] = state.utmTemplates.splice(idx, 1);
        persist();
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      // Links CRUD + Bulk + Simulate + QR + Resolve + Password
      if (method === 'GET' && pathname === '/api/links') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const search = (urlObj.searchParams.get('search') || '').trim().toLowerCase();
        const status = urlObj.searchParams.get('status');
        const links = state.links
          .filter((l) => canAccessWorkspace(auth, l.workspaceId))
          .filter((l) => (!wsId || l.workspaceId === wsId))
          .filter((l) => (!status || l.status === status))
          .filter((l) => !search || l.slug.toLowerCase().includes(search) || l.title.toLowerCase().includes(search) || l.destinationUrl.toLowerCase().includes(search) || l.campaign.toLowerCase().includes(search))
          .map(sanitizeLinkForAdmin);
        return sendJson(res, 200, { links, total: links.length });
      }

      if (method === 'POST' && pathname === '/api/links') {
        const rc = requireRole(auth, ['admin', 'marketer', 'publisher']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        const targetWsId = body.workspaceId || auth.workspaceIds[0] || state.workspaces[0]?.id;
        if (!canAccessWorkspace(auth, targetWsId)) return sendJson(res, 403, { error: 'Token is not scoped to this workspace' });
        const link = createLink(state, { ...body, workspaceId: targetWsId }, auth.actor, new Date(getNowMs()).toISOString());
        persist();
        await fireWebhooksAndSse([{ event: 'link.created', payload: sanitizeLinkForAdmin(link) }]);
        return sendJson(res, 201, { link: sanitizeLinkForAdmin(link) });
      }

      if (method === 'POST' && pathname === '/api/links/bulk') {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        const items = Array.isArray(body.links) ? body.links : [];
        if (items.length === 0 || items.length > 200) {
          return sendJson(res, 400, { error: 'Provide between 1 and 200 links in "links" array' });
        }
        const created = [];
        const errors = [];
        for (let i = 0; i < items.length; i++) {
          const item = items[i];
          const wsId = item.workspaceId || body.workspaceId || auth.workspaceIds[0] || state.workspaces[0]?.id;
          if (!canAccessWorkspace(auth, wsId)) {
            errors.push({ index: i, error: 'Workspace access denied' });
            continue;
          }
          try {
            const link = createLink(state, { ...item, workspaceId: wsId }, auth.actor, new Date(getNowMs()).toISOString());
            created.push(sanitizeLinkForAdmin(link));
          } catch (err) {
            errors.push({ index: i, slug: item.slug || null, error: err.message });
          }
        }
        persist();
        return sendJson(res, 201, { createdCount: created.length, errorCount: errors.length, created, errors });
      }

      const linkActionMatch = pathname.match(/^\/api\/links\/([^/]+)\/(simulate|qr|password|resolve|analytics)$/);
      if (linkActionMatch) {
        const [, linkId, action] = linkActionMatch;
        const link = state.links.find((l) => l.id === linkId);
        if (!link) return sendJson(res, 404, { error: 'Link not found' });
        if (!canAccessWorkspace(auth, link.workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });

        if (method === 'POST' && action === 'simulate') {
          const body = await readJsonBody(req);
          const ctx = parseRequestContext(body.headers || {}, body);
          const route = evaluateRoute(link, ctx, {
            nowMs: body.nowMs || getNowMs(),
            visitorKey: body.visitorKey || 'sim-visitor-1',
            incomingQuery: body.query || null,
            passwordUnlocked: Boolean(body.password && link.passwordHash && verifySecret(String(body.password), link.passwordHash))
          });
          return sendJson(res, 200, { simulation: true, context: ctx, decision: route });
        }

        if (method === 'GET' && action === 'qr') {
          const baseUrl = getBaseUrl(req);
          const qrOpts = {
            ...link.qrConfig,
            ecLevel: urlObj.searchParams.get('ec') || link.qrConfig.ecLevel,
            moduleStyle: urlObj.searchParams.get('style') || link.qrConfig.moduleStyle,
            darkColor: urlObj.searchParams.get('dark') || link.qrConfig.darkColor,
            lightColor: urlObj.searchParams.get('light') || link.qrConfig.lightColor,
            accentColor: urlObj.searchParams.get('accent') || link.qrConfig.accentColor,
            badgeText: urlObj.searchParams.has('badge') ? urlObj.searchParams.get('badge') : link.qrConfig.badgeText,
            frameLabel: urlObj.searchParams.has('label') ? urlObj.searchParams.get('label') : link.qrConfig.frameLabel,
            sizePx: Number(urlObj.searchParams.get('size') || 280)
          };
          const rendered = renderBrandedQrSvg(`${baseUrl}/q/${link.slug}`, qrOpts);
          return sendJson(res, 200, { linkId: link.id, slug: link.slug, ...rendered });
        }

        if (method === 'POST' && action === 'password') {
          const rc = requireRole(auth, ['admin', 'marketer']);
          if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
          const body = await readJsonBody(req);
          updateLink(state, link.id, { password: body.password || null }, auth.actor, new Date(getNowMs()).toISOString());
          persist();
          return sendJson(res, 200, { linkId: link.id, passwordProtected: Boolean(link.passwordHash) });
        }

        if (method === 'POST' && action === 'resolve') {
          const body = await readJsonBody(req);
          const result = processLinkHit(
            state,
            link,
            {
              ip: body.ip || getClientIp(req),
              headers: body.headers || req.headers,
              overrides: body,
              isQrScan: Boolean(body.isQrScan),
              suppliedPassword: body.password || null
            },
            secrets,
            { nowMs: getNowMs() }
          );
          persist();
          if (result.clickRecord) sseHub.broadcast('click.recorded', result.clickRecord);
          await fireWebhooksAndSse(result.triggeredEvents);
          return sendJson(res, 200, {
            decision: result.route,
            click: result.clickRecord,
            clickToken: result.signedClickToken
          });
        }

        if (method === 'GET' && action === 'analytics') {
          const analytics = computeAnalytics(state, { linkId: link.id, allowedWorkspaceIds: auth.workspaceIds });
          return sendJson(res, 200, { link: sanitizeLinkForAdmin(link), analytics });
        }
      }

      const linkItemMatch = pathname.match(/^\/api\/links\/([^/]+)$/);
      if (linkItemMatch) {
        const link = state.links.find((l) => l.id === linkItemMatch[1]);
        if (!link) return sendJson(res, 404, { error: 'Link not found' });
        if (!canAccessWorkspace(auth, link.workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });

        if (method === 'GET') {
          return sendJson(res, 200, { link: sanitizeLinkForAdmin(link) });
        }
        if (method === 'PATCH') {
          const rc = requireRole(auth, ['admin', 'marketer']);
          if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
          const body = await readJsonBody(req);
          const updated = updateLink(state, link.id, body, auth.actor, new Date(getNowMs()).toISOString());
          persist();
          return sendJson(res, 200, { link: sanitizeLinkForAdmin(updated) });
        }
        if (method === 'DELETE') {
          const rc = requireRole(auth, ['admin', 'marketer']);
          if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
          const idx = state.links.findIndex((l) => l.id === link.id);
          state.links.splice(idx, 1);
          appendAudit(state.auditLog, { actor: auth.actor, action: 'link.deleted', workspaceId: link.workspaceId, targetId: link.id, details: { slug: link.slug } });
          persist();
          return sendJson(res, 200, { deleted: true, id: link.id });
        }
      }

      // Analytics, Clicks & Conversions
      if (method === 'GET' && pathname === '/api/analytics/overview') {
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !canAccessWorkspace(auth, wsId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const analytics = computeAnalytics(state, { workspaceId: wsId, allowedWorkspaceIds: auth.workspaceIds });
        return sendJson(res, 200, { analytics });
      }

      if (method === 'GET' && pathname === '/api/clicks') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const linkId = urlObj.searchParams.get('linkId');
        const includeBots = urlObj.searchParams.get('includeBots') === 'true';
        const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit') || 50)));
        const clicks = state.clicks
          .filter((c) => canAccessWorkspace(auth, c.workspaceId))
          .filter((c) => (!wsId || c.workspaceId === wsId))
          .filter((c) => (!linkId || c.linkId === linkId))
          .filter((c) => includeBots || !c.isBot)
          .slice(-limit)
          .reverse();
        return sendJson(res, 200, { clicks, total: clicks.length });
      }

      if (method === 'GET' && pathname === '/api/conversions') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const linkId = urlObj.searchParams.get('linkId');
        const conversions = state.conversions
          .filter((c) => canAccessWorkspace(auth, c.workspaceId))
          .filter((c) => (!wsId || c.workspaceId === wsId))
          .filter((c) => (!linkId || c.linkId === linkId))
          .slice()
          .reverse();
        return sendJson(res, 200, { conversions, total: conversions.length });
      }

      if (method === 'POST' && pathname === '/api/maintenance/retention-sweep') {
        const rc = requireRole(auth, ['admin']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        const result = runRetentionSweep(state, {
          workspaceId: body.workspaceId || null,
          maxAgeDays: body.maxAgeDays !== undefined ? Number(body.maxAgeDays) : null,
          nowMs: body.nowMs || getNowMs(),
          actor: auth.actor
        });
        persist();
        return sendJson(res, 200, result);
      }

      // Client Attribution Portal Token Management (Admin)
      if (method === 'GET' && pathname === '/api/portal/tokens') {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const list = state.portalTokens
          .filter((pt) => canAccessWorkspace(auth, pt.workspaceId))
          .map((pt) => ({ ...pt, revoked: state.revokedPortalJtis.includes(pt.jti) }));
        return sendJson(res, 200, { portalTokens: list });
      }

      if (method === 'POST' && pathname === '/api/portal/tokens') {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        const ws = state.workspaces.find((w) => w.id === body.workspaceId);
        if (!ws) return sendJson(res, 404, { error: 'Workspace not found' });
        if (!canAccessWorkspace(auth, ws.id)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const ttlHours = Math.max(1, Math.min(24 * 90, Number(body.ttlHours ?? 168) || 168));
        const jti = generateId('pjti', 6);
        const nowMs = getNowMs();
        const exp = nowMs + ttlHours * 3600 * 1000;
        const pinRequired = body.pinRequired !== undefined ? Boolean(body.pinRequired) : Boolean(ws.portalPinHash);
        const token = signCompactToken(
          { type: 'portal', jti, workspaceId: ws.id, pinRequired, iat: nowMs, exp },
          secrets.signingSecret
        );
        const record = {
          jti,
          workspaceId: ws.id,
          label: String(body.label || `${ws.clientName} Client Report`).slice(0, 100),
          pinRequired,
          createdBy: auth.actor,
          createdAt: new Date(nowMs).toISOString(),
          expiresAt: new Date(exp).toISOString()
        };
        state.portalTokens.push(record);
        appendAudit(state.auditLog, { actor: auth.actor, action: 'portal.token_issued', workspaceId: ws.id, targetId: jti, details: { pinRequired, ttlHours } });
        persist();
        const portalUrl = `${getBaseUrl(req)}/portal?token=${encodeURIComponent(token)}`;
        return sendJson(res, 201, { token, portalUrl, record });
      }

      const portalRevokeMatch = pathname.match(/^\/api\/portal\/tokens\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const jti = portalRevokeMatch[1];
        const rec = state.portalTokens.find((p) => p.jti === jti);
        if (rec && !canAccessWorkspace(auth, rec.workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        if (!state.revokedPortalJtis.includes(jti)) state.revokedPortalJtis.push(jti);
        appendAudit(state.auditLog, { actor: auth.actor, action: 'portal.token_revoked', workspaceId: rec?.workspaceId || null, targetId: jti });
        persist();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Scoped RBAC API Tokens
      if (method === 'GET' && pathname === '/api/tokens') {
        const rc = requireRole(auth, ['admin']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        return sendJson(res, 200, { tokens: state.apiTokens.map(sanitizeTokenRecord) });
      }

      if (method === 'POST' && pathname === '/api/tokens') {
        const rc = requireRole(auth, ['admin']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        const { rawToken, record } = createApiTokenRecord({
          name: body.name,
          role: body.role || 'marketer',
          workspaceIds: body.workspaceIds || [],
          createdBy: auth.actor,
          nowIso: new Date(getNowMs()).toISOString()
        });
        state.apiTokens.push(record);
        appendAudit(state.auditLog, { actor: auth.actor, action: 'token.created', targetId: record.id, details: { role: record.role, workspaceIds: record.workspaceIds } });
        persist();
        return sendJson(res, 201, { token: rawToken, record: sanitizeTokenRecord(record) });
      }

      const tokRevokeMatch = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
      if (method === 'POST' && tokRevokeMatch) {
        const rc = requireRole(auth, ['admin']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const rec = state.apiTokens.find((t) => t.id === tokRevokeMatch[1]);
        if (!rec) return sendJson(res, 404, { error: 'Token not found' });
        rec.revoked = true;
        appendAudit(state.auditLog, { actor: auth.actor, action: 'token.revoked', targetId: rec.id });
        persist();
        return sendJson(res, 200, { revoked: true, id: rec.id });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const list = state.webhooks
          .filter((w) => !w.workspaceId || canAccessWorkspace(auth, w.workspaceId))
          .map(sanitizeWebhook);
        return sendJson(res, 200, { webhooks: list });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const body = await readJsonBody(req);
        if (body.workspaceId && !canAccessWorkspace(auth, body.workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const wh = createWebhookEndpoint(state, body, { allowPrivateWebhooks }, auth.actor, new Date(getNowMs()).toISOString());
        persist();
        return sendJson(res, 201, { webhook: sanitizeWebhook(wh), secret: wh.secret });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const existing = state.webhooks.find((w) => w.id === whRotateMatch[1]);
        if (!existing) return sendJson(res, 404, { error: 'Webhook not found' });
        if (existing.workspaceId && !canAccessWorkspace(auth, existing.workspaceId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const wh = rotateWebhookSecret(state, existing.id, auth.actor, new Date(getNowMs()).toISOString());
        persist();
        return sendJson(res, 200, { webhook: sanitizeWebhook(wh), secret: wh.secret });
      }

      const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDelMatch) {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const idx = state.webhooks.findIndex((w) => w.id === whDelMatch[1]);
        if (idx < 0) return sendJson(res, 404, { error: 'Webhook not found' });
        if (state.webhooks[idx].workspaceId && !canAccessWorkspace(auth, state.webhooks[idx].workspaceId)) {
          return sendJson(res, 403, { error: 'Workspace access denied' });
        }
        const [removed] = state.webhooks.splice(idx, 1);
        persist();
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        const deliveries = state.webhookDeliveries.filter((d) => !d.workspaceId || canAccessWorkspace(auth, d.workspaceId)).slice(0, 100);
        return sendJson(res, 200, { deliveries });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const rc = requireRole(auth, ['admin', 'marketer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const orig = state.webhookDeliveries.find((d) => d.id === whReplayMatch[1]);
        if (!orig) return sendJson(res, 404, { error: 'Delivery not found' });
        const wh = state.webhooks.find((w) => w.id === orig.webhookId);
        if (!wh) return sendJson(res, 404, { error: 'Parent webhook endpoint not found' });
        const replayed = await deliverSingleWebhook(state, wh, orig.event, orig.payload, { allowPrivateWebhooks });
        replayed.replayedFrom = orig.id;
        persist();
        return sendJson(res, 200, { delivery: replayed });
      }

      // Exports, Printable A4 Report, Forensic Bundle & Audit Chain
      if (method === 'GET' && pathname === '/api/export/links.csv') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const links = state.links.filter((l) => canAccessWorkspace(auth, l.workspaceId) && (!wsId || l.workspaceId === wsId));
        const buf = exportLinksCsv(links, { forPortal: false });
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="linkforge-links.csv"'
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/export/clicks.csv') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const clicks = state.clicks.filter((c) => canAccessWorkspace(auth, c.workspaceId) && (!wsId || c.workspaceId === wsId));
        const buf = exportClicksCsv(clicks);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="linkforge-clicks.csv"'
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/export/conversions.csv') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const convs = state.conversions.filter((c) => canAccessWorkspace(auth, c.workspaceId) && (!wsId || c.workspaceId === wsId));
        const buf = exportConversionsCsv(convs);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="linkforge-conversions.csv"'
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/reports/attribution.html') {
        const wsId = urlObj.searchParams.get('workspaceId') || state.workspaces[0]?.id || null;
        if (wsId && !canAccessWorkspace(auth, wsId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        const ws = state.workspaces.find((w) => w.id === wsId) || null;
        const links = state.links.filter((l) => (!wsId || l.workspaceId === wsId) && canAccessWorkspace(auth, l.workspaceId));
        const analytics = computeAnalytics(state, { workspaceId: wsId, allowedWorkspaceIds: auth.workspaceIds });
        const html = renderAttributionReportHtml({
          workspace: ws,
          analytics,
          links,
          baseUrl: getBaseUrl(req),
          generatedAt: new Date(getNowMs()).toISOString()
        });
        return sendHtml(res, 200, html);
      }

      if (method === 'GET' && pathname === '/api/forensic/bundle') {
        const rc = requireRole(auth, ['admin', 'observer']);
        if (!rc.ok) return sendJson(res, rc.status, { error: rc.error });
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !canAccessWorkspace(auth, wsId)) return sendJson(res, 403, { error: 'Workspace access denied' });
        return sendJson(res, 200, buildForensicBundle(state, { workspaceId: wsId }));
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const wsId = urlObj.searchParams.get('workspaceId');
        const entries = state.auditLog
          .filter((e) => !e.workspaceId || canAccessWorkspace(auth, e.workspaceId))
          .filter((e) => !wsId || e.workspaceId === wsId)
          .slice(-200)
          .reverse();
        return sendJson(res, 200, { entries, total: state.auditLog.length });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(state.auditLog));
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.statusCode || 400;
      return sendJson(res, status, { error: err.message || 'Internal Server Error' });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  function close() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, state, secrets, close, persist };
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
  const port = Number(process.env.PORT || 3022);
  const host = process.env.HOST || '127.0.0.1';
  const app = createLinkForgeServer();
  app.server.listen(port, host, () => {
    console.log(`[LinkForge] Attribution & QR Studio running at http://${host}:${port}`);
  });
}
