import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  timingSafeEqualStr,
  sha256Hex,
  generateId,
  verifySecret,
  signCompactToken,
  verifyCompactToken,
  verifyCustomerSsoToken,
  createApiTokenRecord,
  sanitizeTokenRecord,
  sanitizePlainObject,
  appendAudit,
  verifyAuditChain
} from './security.js';
import { loadState, saveStateAtomic } from './store.js';
import { SseHub } from './sse-hub.js';
import {
  buildWorkspaceAnalytics,
  rankPosts
} from './prioritization-engine.js';
import {
  createWorkspace,
  updateWorkspace,
  sanitizeWorkspaceAdmin,
  sanitizeWorkspacePublic,
  createBoard,
  upsertCustomer,
  buildCustomerMap,
  createPost,
  updatePost,
  addVote,
  removeVote,
  mergePost,
  addComment,
  enrichPostAdmin,
  sanitizePostPublic,
  listPostsAdmin,
  suggestDuplicates
} from './board-engine.js';
import {
  createChangelog,
  publishChangelog,
  runScheduledChangelogTick,
  toggleChangelogReaction,
  addChangelogFeedback,
  sanitizeChangelogPublic,
  countUnreadChangelogs,
  buildChangelogRssXml
} from './changelog-engine.js';
import {
  createWebhook,
  rotateWebhookSecret,
  sanitizeWebhook,
  dispatchWebhookEvent,
  replayWebhookDelivery
} from './webhook-engine.js';
import {
  exportPostsCsvBuffer,
  exportCustomersCsvBuffer,
  exportChangelogCsvBuffer,
  buildExecutiveRoadmapHtml,
  buildPrometheusMetrics,
  buildForensicBundle
} from './exporters.js';
import { createEmptyState, createSeedState } from './seed.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  setSecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    ...extraHeaders
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(sanitizePlainObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function extractAuthToken(req, urlObj) {
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  const apiKey = req.headers['x-api-key'];
  if (typeof apiKey === 'string' && apiKey.trim()) return apiKey.trim();
  const qToken = urlObj.searchParams.get('apiKey') || urlObj.searchParams.get('token');
  if (qToken) return qToken.trim();
  return null;
}

function getBaseUrl(req) {
  const proto = req.headers['x-forwarded-proto'] || 'http';
  const host = req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3023';
  return `${proto}://${host}`;
}

export function createPulseBoardServer(options = {}) {
  const adminKey = options.adminKey || process.env.PULSEBOARD_ADMIN_KEY || 'pb-admin-dev-key';
  const portalSigningSecret =
    options.portalSigningSecret ||
    process.env.PULSEBOARD_PORTAL_SECRET ||
    sha256Hex(`pulseboard-portal:${adminKey}`);
  const dataFile = options.dataFile !== undefined ? options.dataFile : process.env.PULSEBOARD_DATA_FILE || null;
  const allowPrivateWebhooks =
    options.allowPrivateWebhooks !== undefined
      ? Boolean(options.allowPrivateWebhooks)
      : process.env.PULSEBOARD_ALLOW_PRIVATE_WEBHOOKS === 'true';

  let state = loadState(dataFile);
  if (!state) {
    state = options.seed === false ? createEmptyState() : createSeedState();
    if (dataFile) saveStateAtomic(dataFile, state);
  }

  const sseHub = new SseHub();
  const persist = () => {
    if (dataFile) saveStateAtomic(dataFile, state);
  };

  function authenticate(req, urlObj) {
    const raw = extractAuthToken(req, urlObj);
    if (!raw) return null;
    if (timingSafeEqualStr(raw, adminKey)) {
      return { role: 'admin', actor: 'master-admin', workspaceIds: [], tokenId: 'master' };
    }
    const hashed = sha256Hex(raw);
    const rec = state.apiTokens.find((t) => !t.revoked && timingSafeEqualStr(t.tokenHash, hashed));
    if (!rec) return null;
    rec.lastUsedAt = new Date().toISOString();
    return {
      role: rec.role,
      actor: `${rec.role}:${rec.name}`,
      workspaceIds: rec.workspaceIds || [],
      tokenId: rec.id
    };
  }

  function requireAuth(req, res, urlObj, allowedRoles = ['admin', 'pm', 'cs', 'observer']) {
    const principal = authenticate(req, urlObj);
    if (!principal) {
      sendJson(res, 401, { error: 'Unauthorized: valid Bearer token or X-API-Key required' });
      return null;
    }
    if (!allowedRoles.includes(principal.role)) {
      sendJson(res, 403, { error: `Forbidden: role "${principal.role}" lacks permission for this action` });
      return null;
    }
    return principal;
  }

  function checkWorkspaceAccess(principal, workspaceId) {
    if (!workspaceId) return true;
    if (!principal.workspaceIds || principal.workspaceIds.length === 0) return true;
    return principal.workspaceIds.includes(workspaceId);
  }

  function resolvePortalContext(req, urlObj, body = {}) {
    const portalToken =
      req.headers['x-portal-token'] ||
      urlObj.searchParams.get('token') ||
      body.portalToken ||
      null;
    const wsLookup =
      urlObj.searchParams.get('workspace') ||
      body.workspace ||
      req.headers['x-workspace-key'] ||
      null;

    let ws = null;
    let sessionPayload = null;
    let pinVerifiedViaToken = false;

    if (portalToken) {
      const verified = verifyCompactToken(String(portalToken), portalSigningSecret);
      if (!verified.valid) {
        return { error: verified.error || 'Invalid portal token', statusCode: 401, code: verified.code };
      }
      if (verified.payload.typ !== 'pb_portal') {
        return { error: 'Invalid portal token type', statusCode: 401 };
      }
      if (verified.payload.jti && state.revokedPortalJtis.includes(verified.payload.jti)) {
        return { error: 'Portal session has been revoked', statusCode: 401, code: 'TOKEN_REVOKED' };
      }
      ws = state.workspaces.find((w) => w.id === verified.payload.workspaceId);
      sessionPayload = verified.payload;
      pinVerifiedViaToken = true;
    } else if (wsLookup) {
      const key = String(wsLookup).trim();
      ws = state.workspaces.find((w) => w.slug === key || w.workspaceKey === key || w.id === key);
    } else if (state.workspaces.length > 0) {
      ws = state.workspaces[0];
    }

    if (!ws) return { error: 'Workspace not found', statusCode: 404 };

    // Private workspace requires a signed portal token
    if (!ws.publicAccess && !sessionPayload) {
      return { error: 'This portal is private; a signed portal link is required', statusCode: 403, code: 'PORTAL_PRIVATE' };
    }

    // PIN protection check
    if (ws.portalPinHash && !pinVerifiedViaToken) {
      const providedPin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || body.pin || '';
      if (!providedPin || !verifySecret(String(providedPin), ws.portalPinHash)) {
        return {
          error: 'Workspace PIN required',
          statusCode: 403,
          code: 'PIN_REQUIRED',
          workspace: sanitizeWorkspacePublic(ws)
        };
      }
    }

    // Optional Customer SSO verification
    const ssoToken =
      req.headers['x-customer-sso'] ||
      urlObj.searchParams.get('sso') ||
      body.ssoToken ||
      null;
    let ssoCustomer = null;
    if (ssoToken) {
      const ssoCheck = verifyCustomerSsoToken(String(ssoToken), ws.ssoSecret);
      if (!ssoCheck.valid) {
        return { error: `Invalid customer SSO token: ${ssoCheck.error}`, statusCode: 401, code: 'INVALID_SSO' };
      }
      const claims = ssoCheck.payload;
      ssoCustomer = upsertCustomer(
        state,
        {
          workspaceId: ws.id,
          externalId: claims.externalId,
          email: claims.email,
          name: claims.name || claims.email,
          company: claims.accountName || undefined,
          accountId: claims.accountId || undefined,
          plan: claims.plan || undefined,
          mrrCents: claims.mrrCents !== null ? claims.mrrCents : undefined
        },
        'sso-auto'
      );
      persist();
    }

    return { workspace: ws, sessionPayload, ssoCustomer };
  }

  function fireWebhookAsync(workspaceId, eventName, data) {
    return dispatchWebhookEvent(state, workspaceId, eventName, data, { allowPrivateWebhooks }).then((deliveries) => {
      if (deliveries.length > 0) persist();
      return deliveries;
    });
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', getBaseUrl(req));
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS support for embeddable widget & portal API calls
    if (pathname.startsWith('/api/portal') || pathname.startsWith('/widget/') || pathname.startsWith('/feeds/')) {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Portal-Token, X-Portal-Pin, X-Customer-SSO, X-Workspace-Key');
      if (method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
    }

    try {
      // 1. Health & Metrics
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'PulseBoard',
          version: '1.0.0',
          workspaces: state.workspaces.length,
          posts: state.posts.length,
          votes: state.votes.length,
          changelogs: state.changelogs.length,
          ts: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'observer']);
        if (!principal) return;
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', buildPrometheusMetrics(state));
      }

      // 2. Public RSS 2.0 Changelog Feed
      const rssMatch = pathname.match(/^\/feeds\/([^/]+)\/changelog\.xml$/);
      if (method === 'GET' && rssMatch) {
        const slug = decodeURIComponent(rssMatch[1]);
        const ws = state.workspaces.find((w) => w.slug === slug || w.workspaceKey === slug);
        if (!ws || !ws.publicAccess) {
          return sendJson(res, 404, { error: 'Public changelog feed not found' });
        }
        const xml = buildChangelogRssXml(ws, state.changelogs, getBaseUrl(req));
        return sendText(res, 200, 'application/rss+xml; charset=utf-8', xml);
      }

      // 3. Embeddable 1-Line Widget Script (/widget/:workspaceKey.js)
      const widgetMatch = pathname.match(/^\/widget\/([^/]+)\.js$/);
      if (method === 'GET' && widgetMatch) {
        const wsKey = decodeURIComponent(widgetMatch[1]);
        const ws = state.workspaces.find((w) => w.workspaceKey === wsKey || w.slug === wsKey);
        if (!ws) {
          return sendText(res, 404, 'application/javascript; charset=utf-8', '/* PulseBoard workspace not found */');
        }
        const widgetSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const bootstrap = `window.__PULSEBOARD_WIDGET_DEFAULTS__ = ${JSON.stringify({
          baseUrl: getBaseUrl(req),
          workspaceKey: ws.workspaceKey,
          brandName: ws.brandName,
          primaryColor: ws.primaryColor
        })};\n`;
        return sendText(res, 200, 'application/javascript; charset=utf-8', bootstrap + widgetSrc, {
          'Cache-Control': 'public, max-age=60'
        });
      }

      // 4. Live SSE Telemetry Stream
      if (method === 'GET' && pathname === '/api/stream') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        sseHub.subscribe(res, {
          actor: principal.actor,
          allowedWorkspaceIds: principal.workspaceIds
        });
        return;
      }

      // 5. Public Zero-Leakage Customer Portal & Widget APIs (/api/portal/*)
      if (pathname === '/api/portal/unlock' && method === 'POST') {
        const body = await readJsonBody(req);
        const wsKey = String(body.workspace || '').trim();
        const ws = state.workspaces.find((w) => w.slug === wsKey || w.workspaceKey === wsKey || w.id === wsKey);
        if (!ws) return sendJson(res, 404, { error: 'Workspace not found' });
        if (!ws.portalPinHash) {
          return sendJson(res, 400, { error: 'Workspace is not PIN-protected' });
        }
        if (!verifySecret(String(body.pin || ''), ws.portalPinHash)) {
          return sendJson(res, 403, { error: 'Invalid workspace PIN' });
        }
        const jti = generateId('jti', 8);
        const exp = Date.now() + 12 * 3600 * 1000;
        const token = signCompactToken({ typ: 'pb_portal', jti, workspaceId: ws.id, iat: Date.now(), exp }, portalSigningSecret);
        appendAudit(state.auditLog, {
          actor: 'portal-pin',
          action: 'portal.unlocked',
          workspaceId: ws.id,
          targetId: jti,
          details: { exp }
        });
        persist();
        return sendJson(res, 200, { token, expiresAt: new Date(exp).toISOString(), workspace: sanitizeWorkspacePublic(ws) });
      }

      if (pathname === '/api/portal/bootstrap' && method === 'GET') {
        const ctx = resolvePortalContext(req, urlObj);
        if (ctx.error) {
          return sendJson(res, ctx.statusCode, { error: ctx.error, code: ctx.code, workspace: ctx.workspace });
        }
        const ws = ctx.workspace;
        const viewerKey = ctx.ssoCustomer
          ? `cus:${ctx.ssoCustomer.id}`
          : urlObj.searchParams.get('voterKey')
            ? `key:${urlObj.searchParams.get('voterKey')}`
            : urlObj.searchParams.get('email')
              ? `email:${urlObj.searchParams.get('email').toLowerCase()}`
              : null;

        const boards = state.boards.filter((b) => b.workspaceId === ws.id && b.visibility === 'public');
        const publicBoardIds = new Set(boards.map((b) => b.id));
        const visiblePosts = state.posts
          .filter(
            (p) =>
              p.workspaceId === ws.id &&
              publicBoardIds.has(p.boardId) &&
              p.status !== 'pending_moderation' &&
              p.status !== 'merged'
          )
          .map((p) => sanitizePostPublic(state, p, { viewerKey, includeComments: true }))
          .sort((a, b) => (b.voteCount ?? 0) - (a.voteCount ?? 0));

        const roadmap = {
          planned: visiblePosts.filter((p) => p.status === 'planned'),
          in_progress: visiblePosts.filter((p) => p.status === 'in_progress'),
          shipped: visiblePosts.filter((p) => p.status === 'shipped')
        };

        const changelogs = state.changelogs
          .filter((c) => c.workspaceId === ws.id && c.status === 'published')
          .sort((a, b) => String(b.publishedAt || '').localeCompare(String(a.publishedAt || '')))
          .map((c) => sanitizeChangelogPublic(c, state));

        const sinceIso = urlObj.searchParams.get('since') || null;
        const unreadChangelogs = countUnreadChangelogs(state, ws.id, sinceIso);

        return sendJson(res, 200, {
          workspace: sanitizeWorkspacePublic(ws),
          authenticatedCustomer: ctx.ssoCustomer
            ? { id: ctx.ssoCustomer.id, name: ctx.ssoCustomer.name, company: ctx.ssoCustomer.company }
            : null,
          boards,
          posts: visiblePosts,
          roadmap,
          changelogs,
          unreadChangelogs
        });
      }

      if (pathname === '/api/portal/posts/suggest-duplicates' && method === 'POST') {
        const body = await readJsonBody(req);
        const ctx = resolvePortalContext(req, urlObj, body);
        if (ctx.error) return sendJson(res, ctx.statusCode, { error: ctx.error, code: ctx.code });
        const suggestions = suggestDuplicates(state, ctx.workspace.id, body.title, body.description);
        return sendJson(res, 200, { suggestions });
      }

      if (pathname === '/api/portal/posts' && method === 'POST') {
        const body = await readJsonBody(req);
        const ctx = resolvePortalContext(req, urlObj, body);
        if (ctx.error) return sendJson(res, ctx.statusCode, { error: ctx.error, code: ctx.code });

        const board =
          state.boards.find((b) => b.id === body.boardId && b.workspaceId === ctx.workspace.id) ||
          state.boards.find((b) => b.workspaceId === ctx.workspace.id && b.visibility === 'public');
        if (!board) return sendJson(res, 404, { error: 'No public board available for submissions' });

        const post = createPost(
          state,
          {
            boardId: board.id,
            title: body.title,
            description: body.description,
            category: body.category,
            tags: body.tags,
            customerId: ctx.ssoCustomer?.id || null,
            authorName: ctx.ssoCustomer?.name || body.authorName || 'Customer',
            voterEmail: ctx.ssoCustomer?.email || body.voterEmail || null,
            voterKey: body.voterKey || null,
            urgency: body.urgency || 'important'
          },
          { actor: ctx.ssoCustomer?.name || 'portal-user', isPublicSubmission: true }
        );
        persist();
        sseHub.broadcast('post.created', { workspaceId: ctx.workspace.id, postId: post.id, title: post.title, status: post.status });
        await fireWebhookAsync(ctx.workspace.id, 'post.created', {
          postId: post.id,
          title: post.title,
          status: post.status,
          boardId: board.id
        });
        return sendJson(res, 201, {
          post: sanitizePostPublic(state, post, { includeComments: false }),
          pendingModeration: post.status === 'pending_moderation'
        });
      }

      const portalVoteMatch = pathname.match(/^\/api\/portal\/posts\/([^/]+)\/vote$/);
      if (portalVoteMatch && method === 'POST') {
        const body = await readJsonBody(req);
        const ctx = resolvePortalContext(req, urlObj, body);
        if (ctx.error) return sendJson(res, ctx.statusCode, { error: ctx.error, code: ctx.code });

        const post = state.posts.find((p) => p.id === portalVoteMatch[1] && p.workspaceId === ctx.workspace.id);
        if (!post || post.status === 'pending_moderation') {
          return sendJson(res, 404, { error: 'Post not found' });
        }

        const voterLookup = {
          customerId: ctx.ssoCustomer?.id || null,
          voterEmail: ctx.ssoCustomer?.email || body.voterEmail || null,
          voterKey: body.voterKey || null,
          voterName: ctx.ssoCustomer?.name || body.voterName || 'Customer',
          urgency: body.urgency || 'important'
        };

        let voted;
        if (body.action === 'remove') {
          removeVote(state, post.id, voterLookup, voterLookup.voterName);
          voted = false;
        } else {
          const resVote = addVote(state, post.id, voterLookup, { actor: voterLookup.voterName });
          if (!resVote.created && body.toggle !== false) {
            removeVote(state, post.id, voterLookup, voterLookup.voterName);
            voted = false;
          } else {
            voted = true;
          }
        }
        persist();
        const sanitized = sanitizePostPublic(state, post, {
          viewerKey: ctx.ssoCustomer ? `cus:${ctx.ssoCustomer.id}` : body.voterEmail ? `email:${body.voterEmail.toLowerCase()}` : body.voterKey ? `key:${body.voterKey}` : null
        });
        sseHub.broadcast('post.voted', { workspaceId: ctx.workspace.id, postId: post.id, voteCount: sanitized.voteCount });
        if (voted) {
          await fireWebhookAsync(ctx.workspace.id, 'post.voted', {
            postId: post.id,
            title: post.title,
            voteCount: sanitized.voteCount
          });
        }
        return sendJson(res, 200, { voted, post: sanitized });
      }

      const portalCommentMatch = pathname.match(/^\/api\/portal\/posts\/([^/]+)\/comments$/);
      if (portalCommentMatch && method === 'POST') {
        const body = await readJsonBody(req);
        const ctx = resolvePortalContext(req, urlObj, body);
        if (ctx.error) return sendJson(res, ctx.statusCode, { error: ctx.error, code: ctx.code });

        const post = state.posts.find((p) => p.id === portalCommentMatch[1] && p.workspaceId === ctx.workspace.id);
        if (!post || post.status === 'pending_moderation') {
          return sendJson(res, 404, { error: 'Post not found' });
        }
        const comment = addComment(
          state,
          post.id,
          {
            authorName: ctx.ssoCustomer?.name || body.authorName || 'Customer',
            customerId: ctx.ssoCustomer?.id || null,
            body: body.body
          },
          { actor: ctx.ssoCustomer?.name || 'portal-user', isPublicSubmission: true }
        );
        persist();
        sseHub.broadcast('post.comment_added', { workspaceId: ctx.workspace.id, postId: post.id, commentId: comment.id });
        return sendJson(res, 201, {
          comment: {
            id: comment.id,
            authorName: comment.authorName,
            authorRole: comment.authorRole,
            body: comment.body,
            isOfficial: false,
            createdAt: comment.createdAt
          }
        });
      }

      const portalReactMatch = pathname.match(/^\/api\/portal\/changelogs\/([^/]+)\/react$/);
      if (portalReactMatch && method === 'POST') {
        const body = await readJsonBody(req);
        const ctx = resolvePortalContext(req, urlObj, body);
        if (ctx.error) return sendJson(res, ctx.statusCode, { error: ctx.error, code: ctx.code });

        const entry = state.changelogs.find((c) => c.id === portalReactMatch[1] && c.workspaceId === ctx.workspace.id);
        if (!entry) return sendJson(res, 404, { error: 'Changelog entry not found' });

        const actorKey = ctx.ssoCustomer?.id || body.voterKey || body.voterEmail || req.socket.remoteAddress || 'anon';
        const result = toggleChangelogReaction(state, entry.id, body.emoji, actorKey);
        persist();
        sseHub.broadcast('changelog.reacted', { workspaceId: ctx.workspace.id, changelogId: entry.id, reactions: entry.reactions });
        return sendJson(res, 200, {
          changelogId: entry.id,
          emoji: result.emoji,
          active: result.active,
          reactions: entry.reactions
        });
      }

      const portalFeedbackMatch = pathname.match(/^\/api\/portal\/changelogs\/([^/]+)\/feedback$/);
      if (portalFeedbackMatch && method === 'POST') {
        const body = await readJsonBody(req);
        const ctx = resolvePortalContext(req, urlObj, body);
        if (ctx.error) return sendJson(res, ctx.statusCode, { error: ctx.error, code: ctx.code });

        const entry = state.changelogs.find((c) => c.id === portalFeedbackMatch[1] && c.workspaceId === ctx.workspace.id);
        if (!entry) return sendJson(res, 404, { error: 'Changelog entry not found' });

        const result = addChangelogFeedback(state, entry.id, {
          sentiment: body.sentiment,
          message: body.message,
          authorName: ctx.ssoCustomer?.name || body.authorName || 'Customer',
          customerId: ctx.ssoCustomer?.id || null
        });
        persist();
        sseHub.broadcast('changelog.feedback', { workspaceId: ctx.workspace.id, changelogId: entry.id });
        await fireWebhookAsync(ctx.workspace.id, 'changelog.feedback', {
          changelogId: entry.id,
          version: entry.version,
          title: entry.title,
          sentiment: result.feedback.sentiment,
          message: result.feedback.message
        });
        return sendJson(res, 201, { feedback: result.feedback });
      }

      // 6. Authenticated Studio / Admin APIs (/api/*)
      if (pathname === '/api/overview' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) {
          return sendJson(res, 403, { error: 'Token does not have access to this workspace' });
        }
        const allowedWs = state.workspaces.filter(
          (w) => (!wsId || w.id === wsId) && checkWorkspaceAccess(principal, w.id)
        );
        const allowedIds = new Set(allowedWs.map((w) => w.id));
        const customersById = buildCustomerMap(state, wsId);
        const posts = state.posts
          .filter((p) => allowedIds.has(p.workspaceId))
          .map((p) => enrichPostAdmin(state, p, customersById));
        const changelogs = state.changelogs.filter((c) => allowedIds.has(c.workspaceId));
        const analytics = buildWorkspaceAnalytics(posts, state.votes, customersById, changelogs);
        const topByArr = rankPosts(
          posts.filter((p) => p.status !== 'merged' && p.status !== 'shipped' && p.status !== 'declined'),
          'arr'
        ).slice(0, 5);
        const recentTransitions = state.statusNotifications
          .filter((n) => allowedIds.has(n.workspaceId))
          .slice(-10)
          .reverse();

        return sendJson(res, 200, {
          role: principal.role,
          analytics,
          topByArr,
          recentTransitions,
          auditCheck: verifyAuditChain(state.auditLog)
        });
      }

      // Workspaces
      if (pathname === '/api/workspaces' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const list = state.workspaces
          .filter((w) => checkWorkspaceAccess(principal, w.id))
          .map(sanitizeWorkspaceAdmin);
        return sendJson(res, 200, { workspaces: list });
      }

      if (pathname === '/api/workspaces' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const ws = createWorkspace(state, body, principal.actor);
        persist();
        return sendJson(res, 201, { workspace: sanitizeWorkspaceAdmin(ws), ssoSecret: ws.ssoSecret });
      }

      const wsMatch = pathname.match(/^\/api\/workspaces\/([^/]+)$/);
      if (wsMatch && method === 'PATCH') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        if (!checkWorkspaceAccess(principal, wsMatch[1])) {
          return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        }
        const body = await readJsonBody(req);
        const ws = updateWorkspace(state, wsMatch[1], body, principal.actor);
        persist();
        return sendJson(res, 200, {
          workspace: sanitizeWorkspaceAdmin(ws),
          ssoSecret: body.rotateSsoSecret ? ws.ssoSecret : undefined
        });
      }

      const wsSsoMatch = pathname.match(/^\/api\/workspaces\/([^/]+)\/sso-secret$/);
      if (wsSsoMatch && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const ws = state.workspaces.find((w) => w.id === wsSsoMatch[1]);
        if (!ws) return sendJson(res, 404, { error: 'Workspace not found' });
        appendAudit(state.auditLog, {
          actor: principal.actor,
          action: 'workspace.sso_secret_viewed',
          workspaceId: ws.id,
          targetId: ws.id
        });
        persist();
        return sendJson(res, 200, { workspaceId: ws.id, ssoSecret: ws.ssoSecret });
      }

      const wsPortalLinkMatch = pathname.match(/^\/api\/workspaces\/([^/]+)\/portal-link$/);
      if (wsPortalLinkMatch && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs']);
        if (!principal) return;
        const ws = state.workspaces.find((w) => w.id === wsPortalLinkMatch[1]);
        if (!ws) return sendJson(res, 404, { error: 'Workspace not found' });
        if (!checkWorkspaceAccess(principal, ws.id)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });

        const body = await readJsonBody(req);
        const ttlHours = Math.min(720, Math.max(1, Number(body.ttlHours) || 168));
        const jti = generateId('jti', 8);
        const exp = Date.now() + ttlHours * 3600 * 1000;
        const token = signCompactToken({ typ: 'pb_portal', jti, workspaceId: ws.id, iat: Date.now(), exp }, portalSigningSecret);
        appendAudit(state.auditLog, {
          actor: principal.actor,
          action: 'portal.link_minted',
          workspaceId: ws.id,
          targetId: jti,
          details: { ttlHours }
        });
        persist();
        return sendJson(res, 201, {
          jti,
          token,
          expiresAt: new Date(exp).toISOString(),
          portalUrl: `${getBaseUrl(req)}/portal?token=${encodeURIComponent(token)}`
        });
      }

      if (pathname === '/api/portal-sessions/revoke' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti is required' });
        if (!state.revokedPortalJtis.includes(jti)) {
          state.revokedPortalJtis.push(jti);
        }
        appendAudit(state.auditLog, {
          actor: principal.actor,
          action: 'portal.session_revoked',
          targetId: jti
        });
        persist();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Boards
      if (pathname === '/api/boards' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const boards = state.boards.filter(
          (b) => (!wsId || b.workspaceId === wsId) && checkWorkspaceAccess(principal, b.workspaceId)
        );
        return sendJson(res, 200, { boards });
      }

      if (pathname === '/api/boards' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const body = await readJsonBody(req);
        if (!checkWorkspaceAccess(principal, body.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const board = createBoard(state, body, principal.actor);
        persist();
        return sendJson(res, 201, { board });
      }

      // Customers / Accounts
      if (pathname === '/api/customers' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        const plan = urlObj.searchParams.get('plan') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const customers = state.customers
          .filter(
            (c) =>
              (!wsId || c.workspaceId === wsId) &&
              checkWorkspaceAccess(principal, c.workspaceId) &&
              (!plan || c.plan === plan)
          )
          .map((c) => ({
            ...c,
            votesCast: state.votes.filter((v) => v.customerId === c.id).length
          }))
          .sort((a, b) => (b.arrCents || 0) - (a.arrCents || 0));
        return sendJson(res, 200, { customers });
      }

      if (pathname === '/api/customers' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs']);
        if (!principal) return;
        const body = await readJsonBody(req);
        if (!checkWorkspaceAccess(principal, body.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const customer = upsertCustomer(state, body, principal.actor);
        persist();
        return sendJson(res, 201, { customer });
      }

      // Feature Posts
      if (pathname === '/api/posts/suggest-duplicates' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'public', 'observer']);
        if (!principal) return;
        const body = await readJsonBody(req);
        if (!checkWorkspaceAccess(principal, body.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const suggestions = suggestDuplicates(state, body.workspaceId, body.title, body.description, body.excludePostId);
        return sendJson(res, 200, { suggestions });
      }

      if (pathname === '/api/posts' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const posts = listPostsAdmin(state, {
          workspaceId: wsId,
          allowedWorkspaceIds: principal.workspaceIds,
          boardId: urlObj.searchParams.get('boardId') || null,
          status: urlObj.searchParams.get('status') || null,
          category: urlObj.searchParams.get('category') || null,
          plan: urlObj.searchParams.get('plan') || null,
          q: urlObj.searchParams.get('q') || null,
          sortBy: urlObj.searchParams.get('sortBy') || 'arr',
          includeMerged: urlObj.searchParams.get('includeMerged') === '1'
        });
        return sendJson(res, 200, { posts });
      }

      if (pathname === '/api/posts' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const board = state.boards.find((b) => b.id === body.boardId);
        if (board && !checkWorkspaceAccess(principal, board.workspaceId)) {
          return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        }
        const post = createPost(state, body, { actor: principal.actor, isPublicSubmission: false });
        persist();
        const enriched = enrichPostAdmin(state, post);
        sseHub.broadcast('post.created', { workspaceId: post.workspaceId, postId: post.id, title: post.title });
        await fireWebhookAsync(post.workspaceId, 'post.created', {
          postId: post.id,
          title: post.title,
          status: post.status,
          arrCents: enriched.metrics.combinedRevenueArrCents
        });
        return sendJson(res, 201, { post: enriched });
      }

      const postDetailMatch = pathname.match(/^\/api\/posts\/([^/]+)$/);
      if (postDetailMatch && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const post = state.posts.find((p) => p.id === postDetailMatch[1]);
        if (!post) return sendJson(res, 404, { error: 'Post not found' });
        if (!checkWorkspaceAccess(principal, post.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });

        const enriched = enrichPostAdmin(state, post);
        const votes = state.votes.filter((v) => v.postId === post.id);
        const comments = state.comments.filter((c) => c.postId === post.id);
        const duplicates = suggestDuplicates(state, post.workspaceId, post.title, post.description, post.id);
        return sendJson(res, 200, { post: enriched, votes, comments, duplicates });
      }

      if (postDetailMatch && method === 'PATCH') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const existing = state.posts.find((p) => p.id === postDetailMatch[1]);
        if (!existing) return sendJson(res, 404, { error: 'Post not found' });
        if (!checkWorkspaceAccess(principal, existing.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });

        const body = await readJsonBody(req);
        const { post, statusTransition } = updatePost(state, existing.id, body, principal.actor);
        persist();
        const enriched = enrichPostAdmin(state, post);
        sseHub.broadcast('post.updated', { workspaceId: post.workspaceId, postId: post.id, status: post.status });
        if (statusTransition) {
          await fireWebhookAsync(post.workspaceId, 'post.status_changed', statusTransition);
        }
        return sendJson(res, 200, { post: enriched, statusTransition });
      }

      const postVoteMatch = pathname.match(/^\/api\/posts\/([^/]+)\/vote$/);
      if (postVoteMatch && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs']);
        if (!principal) return;
        const target = state.posts.find((p) => p.id === postVoteMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'Post not found' });
        if (!checkWorkspaceAccess(principal, target.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });

        const body = await readJsonBody(req);
        const result = addVote(state, target.id, body, { actor: principal.actor });
        persist();
        const enriched = enrichPostAdmin(state, result.post);
        sseHub.broadcast('post.voted', {
          workspaceId: result.post.workspaceId,
          postId: result.post.id,
          voteCount: enriched.metrics.voteCount,
          combinedRevenueArrCents: enriched.metrics.combinedRevenueArrCents
        });
        if (result.created) {
          await fireWebhookAsync(result.post.workspaceId, 'post.voted', {
            postId: result.post.id,
            title: result.post.title,
            voteCount: enriched.metrics.voteCount,
            combinedRevenueArrCents: enriched.metrics.combinedRevenueArrCents
          });
        }
        return sendJson(res, result.created ? 201 : 200, { vote: result.vote, created: result.created, post: enriched });
      }

      if (postVoteMatch && method === 'DELETE') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs']);
        if (!principal) return;
        const target = state.posts.find((p) => p.id === postVoteMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'Post not found' });
        if (!checkWorkspaceAccess(principal, target.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });

        const body = await readJsonBody(req);
        const result = removeVote(state, target.id, {
          customerId: body.customerId || urlObj.searchParams.get('customerId'),
          voterEmail: body.voterEmail || urlObj.searchParams.get('voterEmail'),
          voterKey: body.voterKey || urlObj.searchParams.get('voterKey')
        }, principal.actor);
        persist();
        return sendJson(res, 200, { ...result, post: enrichPostAdmin(state, target) });
      }

      const postCommentMatch = pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
      if (postCommentMatch && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs']);
        if (!principal) return;
        const target = state.posts.find((p) => p.id === postCommentMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'Post not found' });
        if (!checkWorkspaceAccess(principal, target.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });

        const body = await readJsonBody(req);
        const comment = addComment(state, target.id, body, { actor: principal.actor, isPublicSubmission: false });
        persist();
        sseHub.broadcast('post.comment_added', { workspaceId: target.workspaceId, postId: target.id, commentId: comment.id });
        return sendJson(res, 201, { comment });
      }

      const postMergeMatch = pathname.match(/^\/api\/posts\/([^/]+)\/merge$/);
      if (postMergeMatch && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const source = state.posts.find((p) => p.id === postMergeMatch[1]);
        if (!source) return sendJson(res, 404, { error: 'Source post not found' });
        if (!checkWorkspaceAccess(principal, source.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });

        const body = await readJsonBody(req);
        const resMerge = mergePost(state, source.id, body.targetPostId, principal.actor);
        persist();
        const enrichedTarget = enrichPostAdmin(state, resMerge.target);
        sseHub.broadcast('post.merged', {
          workspaceId: source.workspaceId,
          sourcePostId: source.id,
          targetPostId: resMerge.target.id
        });
        await fireWebhookAsync(source.workspaceId, 'post.merged', {
          sourcePostId: source.id,
          targetPostId: resMerge.target.id,
          transferredVotes: resMerge.transferredVotes,
          deduplicatedVotes: resMerge.deduplicatedVotes
        });
        return sendJson(res, 200, {
          ...resMerge,
          target: enrichedTarget
        });
      }

      // Roadmap Kanban
      if (pathname === '/api/roadmap' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const all = listPostsAdmin(state, { workspaceId: wsId, allowedWorkspaceIds: principal.workspaceIds, sortBy: 'arr' });
        const lanes = {
          under_review: all.filter((p) => p.status === 'under_review'),
          planned: all.filter((p) => p.status === 'planned'),
          in_progress: all.filter((p) => p.status === 'in_progress'),
          shipped: all.filter((p) => p.status === 'shipped')
        };
        const laneArrCents = Object.fromEntries(
          Object.entries(lanes).map(([k, list]) => [
            k,
            list.reduce((sum, p) => sum + (p.metrics?.combinedRevenueArrCents || 0), 0)
          ])
        );
        return sendJson(res, 200, { lanes, laneArrCents });
      }

      // Changelog Studio
      if (pathname === '/api/changelogs' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        const status = urlObj.searchParams.get('status') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const changelogs = state.changelogs
          .filter(
            (c) =>
              (!wsId || c.workspaceId === wsId) &&
              checkWorkspaceAccess(principal, c.workspaceId) &&
              (!status || c.status === status)
          )
          .sort((a, b) => String(b.publishedAt || b.createdAt).localeCompare(String(a.publishedAt || a.createdAt)));
        return sendJson(res, 200, { changelogs });
      }

      if (pathname === '/api/changelogs' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const body = await readJsonBody(req);
        if (!checkWorkspaceAccess(principal, body.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const { entry, shippedTransitions } = createChangelog(state, body, principal.actor);
        persist();
        if (entry.status === 'published') {
          sseHub.broadcast('changelog.published', { workspaceId: entry.workspaceId, changelogId: entry.id, title: entry.title });
          await fireWebhookAsync(entry.workspaceId, 'changelog.published', {
            changelogId: entry.id,
            version: entry.version,
            title: entry.title,
            summary: entry.summary,
            linkedPosts: entry.linkedPostIds.length
          });
          for (const tr of shippedTransitions) {
            await fireWebhookAsync(entry.workspaceId, 'post.status_changed', tr);
          }
        }
        return sendJson(res, 201, { changelog: entry, shippedTransitions });
      }

      if (pathname === '/api/changelogs/tick' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const nowMs = body.nowMs ? Number(body.nowMs) : Date.now();
        const published = runScheduledChangelogTick(state, nowMs);
        if (published.length > 0) persist();
        for (const item of published) {
          sseHub.broadcast('changelog.published', {
            workspaceId: item.entry.workspaceId,
            changelogId: item.entry.id,
            title: item.entry.title
          });
          await fireWebhookAsync(item.entry.workspaceId, 'changelog.published', {
            changelogId: item.entry.id,
            version: item.entry.version,
            title: item.entry.title,
            summary: item.entry.summary
          });
        }
        return sendJson(res, 200, { publishedCount: published.length, published: published.map((p) => p.entry) });
      }

      const publishChgMatch = pathname.match(/^\/api\/changelogs\/([^/]+)\/publish$/);
      if (publishChgMatch && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const existing = state.changelogs.find((c) => c.id === publishChgMatch[1]);
        if (!existing) return sendJson(res, 404, { error: 'Changelog entry not found' });
        if (!checkWorkspaceAccess(principal, existing.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });

        const { entry, shippedTransitions } = publishChangelog(state, existing.id, principal.actor);
        persist();
        sseHub.broadcast('changelog.published', { workspaceId: entry.workspaceId, changelogId: entry.id, title: entry.title });
        await fireWebhookAsync(entry.workspaceId, 'changelog.published', {
          changelogId: entry.id,
          version: entry.version,
          title: entry.title,
          summary: entry.summary,
          linkedPosts: entry.linkedPostIds.length
        });
        for (const tr of shippedTransitions) {
          await fireWebhookAsync(entry.workspaceId, 'post.status_changed', tr);
        }
        return sendJson(res, 200, { changelog: entry, shippedTransitions });
      }

      // Webhooks
      if (pathname === '/api/webhooks' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const hooks = state.webhooks
          .filter((h) => (!wsId || h.workspaceId === wsId) && checkWorkspaceAccess(principal, h.workspaceId))
          .map(sanitizeWebhook);
        return sendJson(res, 200, { webhooks: hooks });
      }

      if (pathname === '/api/webhooks' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const body = await readJsonBody(req);
        if (!checkWorkspaceAccess(principal, body.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const hook = createWebhook(state, body, { actor: principal.actor, allowPrivateWebhooks });
        persist();
        return sendJson(res, 201, { webhook: sanitizeWebhook(hook), secret: hook.secret });
      }

      const rotateHookMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (rotateHookMatch && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const hook = state.webhooks.find((h) => h.id === rotateHookMatch[1]);
        if (!hook) return sendJson(res, 404, { error: 'Webhook not found' });
        if (!checkWorkspaceAccess(principal, hook.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        rotateWebhookSecret(state, hook.id, principal.actor);
        persist();
        return sendJson(res, 200, { webhook: sanitizeWebhook(hook), secret: hook.secret });
      }

      if (pathname === '/api/webhooks/deliveries' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const deliveries = state.webhookDeliveries
          .filter((d) => (!wsId || d.workspaceId === wsId) && checkWorkspaceAccess(principal, d.workspaceId))
          .slice(-100)
          .reverse();
        return sendJson(res, 200, { deliveries });
      }

      const replayDeliveryMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (replayDeliveryMatch && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm']);
        if (!principal) return;
        const orig = state.webhookDeliveries.find((d) => d.id === replayDeliveryMatch[1]);
        if (!orig) return sendJson(res, 404, { error: 'Delivery not found' });
        if (!checkWorkspaceAccess(principal, orig.workspaceId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const replayed = await replayWebhookDelivery(state, orig.id, { allowPrivateWebhooks });
        persist();
        return sendJson(res, 200, { delivery: replayed });
      }

      // Scoped RBAC API Tokens
      if (pathname === '/api/tokens' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        return sendJson(res, 200, { tokens: state.apiTokens.map(sanitizeTokenRecord) });
      }

      if (pathname === '/api/tokens' && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const body = await readJsonBody(req);
        const { rawToken, record } = createApiTokenRecord({
          name: body.name,
          role: body.role,
          workspaceIds: body.workspaceIds,
          createdBy: principal.actor
        });
        state.apiTokens.push(record);
        appendAudit(state.auditLog, {
          actor: principal.actor,
          action: 'token.created',
          targetId: record.id,
          details: { role: record.role, workspaceIds: record.workspaceIds }
        });
        persist();
        return sendJson(res, 201, { token: rawToken, record: sanitizeTokenRecord(record) });
      }

      const revokeTokMatch = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
      if (revokeTokMatch && method === 'POST') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        const rec = state.apiTokens.find((t) => t.id === revokeTokMatch[1]);
        if (!rec) return sendJson(res, 404, { error: 'API token not found' });
        rec.revoked = true;
        appendAudit(state.auditLog, { actor: principal.actor, action: 'token.revoked', targetId: rec.id });
        persist();
        return sendJson(res, 200, { revoked: true, record: sanitizeTokenRecord(rec) });
      }

      // Audit Chain
      if (pathname === '/api/audit' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const entries = state.auditLog
          .filter((a) => (!wsId || a.workspaceId === wsId) && (!a.workspaceId || checkWorkspaceAccess(principal, a.workspaceId)))
          .slice(-200)
          .reverse();
        return sendJson(res, 200, { auditLog: entries, verification: verifyAuditChain(state.auditLog) });
      }

      if (pathname === '/api/audit/verify' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'observer']);
        if (!principal) return;
        return sendJson(res, 200, verifyAuditChain(state.auditLog));
      }

      // Exports & Reports
      if (pathname === '/api/exports/posts.csv' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const buf = exportPostsCsvBuffer(state, wsId, principal.workspaceIds);
        return sendText(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="pulseboard-posts.csv"'
        });
      }

      if (pathname === '/api/exports/customers.csv' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'cs', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const buf = exportCustomersCsvBuffer(state, wsId, principal.workspaceIds);
        return sendText(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="pulseboard-customers.csv"'
        });
      }

      if (pathname === '/api/exports/changelog.csv' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const buf = exportChangelogCsvBuffer(state, wsId, principal.workspaceIds);
        return sendText(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="pulseboard-changelog.csv"'
        });
      }

      if (pathname === '/api/reports/roadmap.html' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin', 'pm', 'observer']);
        if (!principal) return;
        const wsId = urlObj.searchParams.get('workspaceId') || null;
        if (wsId && !checkWorkspaceAccess(principal, wsId)) return sendJson(res, 403, { error: 'Forbidden workspace scope' });
        const html = buildExecutiveRoadmapHtml(state, wsId);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      if (pathname === '/api/forensics/export' && method === 'GET') {
        const principal = requireAuth(req, res, urlObj, ['admin']);
        if (!principal) return;
        return sendJson(res, 200, buildForensicBundle(state));
      }

      // 7. Static Frontend Assets (Operations Studio & Customer Portal)
      if (method === 'GET') {
        let relPath = pathname === '/' ? '/index.html' : pathname === '/portal' ? '/portal.html' : pathname;
        const resolved = path.resolve(PUBLIC_DIR, `.${relPath}`);
        if (resolved.startsWith(PUBLIC_DIR) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
          const ext = path.extname(resolved).toLowerCase();
          const content = fs.readFileSync(resolved);
          return sendText(res, 200, MIME_TYPES[ext] || 'application/octet-stream', content);
        }
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const code = Number.isInteger(err.statusCode) ? err.statusCode : 500;
      return sendJson(res, code, { error: err.message || 'Internal Server Error' });
    }
  });

  // Periodic scheduled changelog auto-publisher
  let tickTimer = null;
  if (options.enableScheduler !== false) {
    tickTimer = setInterval(() => {
      try {
        const published = runScheduledChangelogTick(state, Date.now());
        if (published.length > 0) persist();
      } catch {
        // ignore background tick error
      }
    }, options.schedulerIntervalMs || 60000);
    if (typeof tickTimer.unref === 'function') tickTimer.unref();
  }

  return {
    server,
    state,
    sseHub,
    persist,
    async start(port = Number(process.env.PORT) || 3023, host = '127.0.0.1') {
      await new Promise((resolve) => server.listen(port, host, resolve));
      const addr = server.address();
      return { port: addr.port, host: addr.address, baseUrl: `http://${addr.address}:${addr.port}` };
    },
    async close() {
      if (tickTimer) clearInterval(tickTimer);
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  };
}

// Run standalone when invoked directly
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = Number(process.env.PORT) || 3023;
  const host = process.env.HOST || '127.0.0.1';
  const app = createPulseBoardServer({
    dataFile: process.env.PULSEBOARD_DATA_FILE || path.resolve(__dirname, '../data/pulseboard-state.json')
  });
  app.start(port, host).then(({ baseUrl }) => {
    console.log(`PulseBoard Studio running at ${baseUrl}`);
    console.log(`Customer Portal available at ${baseUrl}/portal`);
  });
}
