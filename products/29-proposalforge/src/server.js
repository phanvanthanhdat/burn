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
  signToken,
  verifyToken,
  verifyAcceptanceCertificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  createCatalogItem,
  updateCatalogItem,
  toPublicCatalogItem,
  createContentBlock,
  createProposalTemplate
} = require('./catalog-engine');
const {
  normalizePricingOptions,
  evaluateProposalPricing,
  toBuyerSafePricing
} = require('./cpq-engine');
const {
  createProposal,
  updateProposal,
  requestDealDeskApproval,
  decideDealDeskApproval,
  sendProposal,
  revokeProposal,
  updateBuyerSelection,
  addProposalComment,
  acceptProposal,
  declineProposal,
  runExpirySweep,
  verifyProposalPin,
  toAdminProposal,
  toBuyerSafeProposal
} = require('./proposal-engine');
const { recordTelemetryEvent, summarizeProposalTelemetry } = require('./telemetry-engine');
const { computeSalesAnalytics } = require('./analytics-engine');
const { dispatchWebhooks, deliverSingleWebhook, rotateWebhookSecret } = require('./webhook-engine');
const {
  exportProposalsCsv,
  exportCatalogCsv,
  exportTelemetryCsv,
  exportAuditCsv,
  renderProposalHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');
const { createInitialState } = require('./seed');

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

function sendBuffer(res, statusCode, buffer, contentType, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'Content-Length': buffer.length,
    ...extraHeaders
  });
  res.end(buffer);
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
      if (!raw) return resolve({});
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filename, contentType) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) {
    return sendText(res, 404, 'Not found');
  }
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Cache-Control': 'no-cache'
  });
  res.end(content);
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '127.0.0.1';
}

function createProposalForgeServer(options = {}) {
  const dataPath = options.dataPath !== undefined ? options.dataPath : path.join(__dirname, '..', 'data', 'proposalforge.json');
  const webhookOpts = {
    allowLocalhostWebhooks: Boolean(options.allowLocalhostWebhooks || process.env.ALLOW_LOCALHOST_WEBHOOKS === '1'),
    webhookTimeoutMs: options.webhookTimeoutMs || 4000
  };

  const store = new AtomicJsonStore(dataPath, createInitialState);
  store.load();
  const sse = new SseHub();

  function saveState() {
    store.save();
  }

  function authenticateApiKey(req, urlObj) {
    const authHeader = String(req.headers.authorization || '');
    let rawKey = '';
    if (authHeader.startsWith('Bearer ')) {
      rawKey = authHeader.slice(7).trim();
    } else if (req.headers['x-api-key']) {
      rawKey = String(req.headers['x-api-key']).trim();
    } else if (urlObj.searchParams.get('apiKey')) {
      rawKey = String(urlObj.searchParams.get('apiKey')).trim();
    }
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const keyRecord = (store.state.apiKeys || []).find((k) => k.active !== false && k.hash === hash);
    return keyRecord || null;
  }

  function requireRole(req, res, urlObj, allowedRoles) {
    const keyRecord = authenticateApiKey(req, urlObj);
    if (!keyRecord) {
      sendJson(res, 401, { error: 'Unauthorized: missing or invalid API key', code: 'UNAUTHORIZED' });
      return null;
    }
    if (!allowedRoles.includes(keyRecord.role)) {
      sendJson(res, 403, {
        error: `Forbidden: role '${keyRecord.role}' cannot perform this action`,
        code: 'FORBIDDEN'
      });
      return null;
    }
    return keyRecord;
  }

  function resolveDealRoomAccess(req, urlObj, body = {}) {
    const token =
      String(
        body.token ||
        urlObj.searchParams.get('token') ||
        req.headers['x-deal-token'] ||
        ''
      ).trim();

    const verified = verifyToken(token, store.state.signingSecret, store.state.revokedJtis, 'PFDR1');
    if (!verified.valid) {
      return { ok: false, statusCode: verified.code === 'TOKEN_REVOKED' ? 410 : 401, code: verified.code, error: verified.error };
    }
    const proposal = store.state.proposals.find((p) => p.id === verified.payload.proposalId);
    if (!proposal) {
      return { ok: false, statusCode: 404, code: 'NOT_FOUND', error: 'Proposal not found' };
    }
    if (proposal.status === 'revoked') {
      return { ok: false, statusCode: 410, code: 'PROPOSAL_REVOKED', error: 'This proposal link has been revoked' };
    }

    // Check PIN gate if enabled
    let pinUnlocked = !proposal.pinProtected;
    if (proposal.pinProtected) {
      const unlockToken = String(
        body.unlockToken ||
        urlObj.searchParams.get('unlockToken') ||
        req.headers['x-deal-unlock'] ||
        ''
      ).trim();
      if (unlockToken) {
        const uRes = verifyToken(unlockToken, store.state.signingSecret, store.state.revokedJtis, 'PFDU1');
        if (uRes.valid && uRes.payload.proposalId === proposal.id) {
          pinUnlocked = true;
        }
      }
      if (!pinUnlocked) {
        const inlinePin = String(body.pin || req.headers['x-deal-pin'] || urlObj.searchParams.get('pin') || '').trim();
        if (inlinePin && verifyProposalPin(proposal, inlinePin)) {
          pinUnlocked = true;
        }
      }
    }

    return { ok: true, proposal, tokenPayload: verified.payload, pinUnlocked };
  }

  async function emitEvent(eventType, payload) {
    sse.broadcast(eventType, payload);
    try {
      await dispatchWebhooks(store.state, eventType, payload, webhookOpts);
      saveState();
    } catch {
      // webhook errors are recorded in deliveries
    }
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, 'http://localhost');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    // CORS headers for public embed widget & API
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-Deal-Token, X-Deal-Pin, X-Deal-Unlock');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      return res.end();
    }

    try {
      // Static UI & Widget Routes
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
      if (method === 'GET' && pathname === '/styles.css') return serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
      if (method === 'GET' && pathname === '/app.js') return serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
      if (method === 'GET' && pathname === '/portal.js') return serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
      if (method === 'GET' && pathname === '/widget.js') return serveStaticFile(res, 'widget.js', 'application/javascript; charset=utf-8');

      const widgetSlugMatch = pathname.match(/^\/widget\/([a-zA-Z0-9_-]+)\.js$/);
      if (method === 'GET' && widgetSlugMatch) {
        const slug = widgetSlugMatch[1];
        const baseJs = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const wrapped = `window.__PROPOSALFORGE_DEFAULT_SLUG__ = ${JSON.stringify(slug)};\n${baseJs}`;
        return sendText(res, 200, wrapped, 'application/javascript; charset=utf-8');
      }

      // Health, JWKS, Metrics
      if (method === 'GET' && pathname === '/health') {
        const analytics = computeSalesAnalytics(store.state);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'proposalforge',
          version: '1.0.0',
          workspace: store.state.workspace.name,
          proposals: store.state.proposals.length,
          catalogItems: store.state.catalog.length,
          templates: store.state.templates.length,
          openPipelineTcvCents: analytics.openPipelineTcvCents,
          wonTcvCents: analytics.wonTcvCents,
          auditEntries: store.state.auditLog.length,
          uptimeSec: Math.round(process.uptime())
        });
      }

      if (method === 'GET' && pathname === '/.well-known/proposalforge-keys.json') {
        return sendJson(res, 200, {
          keys: (store.state.signingKeys || []).map((k) => ({
            ...k.publicJwk,
            status: k.status,
            fingerprint: k.fingerprint,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(store.state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Public Zero-Leakage Widget Summary
      const pubWidgetMatch = pathname.match(/^\/api\/public\/widget\/([a-zA-Z0-9_-]+)$/);
      if (method === 'GET' && pubWidgetMatch) {
        const slug = pubWidgetMatch[1];
        const proposal = store.state.proposals.find((p) => p.slug === slug || p.number.toLowerCase() === slug.toLowerCase());
        if (!proposal || proposal.status === 'draft' || proposal.status === 'revoked') {
          return sendJson(res, 404, { error: 'Public proposal card not available', code: 'NOT_FOUND' });
        }
        const evaluated = evaluateProposalPricing(proposal, store.state.workspace);
        const safe = toBuyerSafePricing(evaluated);
        return sendJson(res, 200, {
          workspaceName: store.state.workspace.name,
          brandColor: store.state.workspace.brandColor,
          number: proposal.number,
          slug: proposal.slug,
          title: proposal.title,
          clientCompany: proposal.clientCompany,
          status: proposal.status,
          currency: proposal.currency,
          validUntil: proposal.validUntil,
          pinProtected: proposal.pinProtected,
          selectedOptionName: safe.active ? safe.active.name : '',
          grandTotalTcvCents: safe.active ? safe.active.grandTotalTcvCents : 0,
          mrrCents: safe.active ? safe.active.mrrCents : 0
        });
      }

      // =========================================================================
      // ZERO-LEAKAGE BUYER DEAL ROOM API (/api/portal/*)
      // =========================================================================
      if (method === 'GET' && pathname === '/api/portal/proposal') {
        const access = resolveDealRoomAccess(req, urlObj);
        if (!access.ok) return sendJson(res, access.statusCode, { error: access.error, code: access.code });
        const { proposal, pinUnlocked } = access;

        if (!pinUnlocked) {
          return sendJson(res, 200, {
            pinRequired: true,
            summary: {
              number: proposal.number,
              title: proposal.title,
              clientCompany: proposal.clientCompany,
              workspaceName: store.state.workspace.name,
              brandColor: store.state.workspace.brandColor,
              validUntil: proposal.validUntil,
              status: proposal.status
            }
          });
        }

        // Mark viewed & record open telemetry
        const wasSent = proposal.status === 'sent';
        if (wasSent) {
          proposal.status = 'viewed';
          proposal.viewedAt = new Date().toISOString();
        }
        recordTelemetryEvent(store.state, proposal, {
          eventType: 'open',
          sectionId: 'deal_room',
          sectionTitle: 'Deal Room Opened',
          durationMs: 0,
          viewerEmail: urlObj.searchParams.get('viewerEmail') || proposal.clientEmail,
          ip: getClientIp(req),
          userAgent: String(req.headers['user-agent'] || '')
        });
        saveState();
        if (wasSent) {
          await emitEvent('proposal.viewed', {
            proposalId: proposal.id,
            number: proposal.number,
            clientCompany: proposal.clientCompany
          });
        }
        return sendJson(res, 200, {
          pinRequired: false,
          proposal: toBuyerSafeProposal(store.state, proposal)
        });
      }

      if (method === 'POST' && pathname === '/api/portal/unlock') {
        const body = await readJsonBody(req);
        const access = resolveDealRoomAccess(req, urlObj, body);
        if (!access.ok) return sendJson(res, access.statusCode, { error: access.error, code: access.code });
        const { proposal } = access;
        if (proposal.pinProtected && !verifyProposalPin(proposal, body.pin)) {
          return sendJson(res, 403, { error: 'Invalid Deal Room PIN', code: 'INVALID_PIN' });
        }
        const unlocked = signToken(
          { proposalId: proposal.id, scope: 'deal_room_unlocked' },
          store.state.signingSecret,
          3600 * 6,
          'PFDU1'
        );
        return sendJson(res, 200, {
          unlocked: true,
          unlockToken: unlocked.token,
          proposal: toBuyerSafeProposal(store.state, proposal)
        });
      }

      if (method === 'POST' && pathname === '/api/portal/selection') {
        const body = await readJsonBody(req);
        const access = resolveDealRoomAccess(req, urlObj, body);
        if (!access.ok) return sendJson(res, access.statusCode, { error: access.error, code: access.code });
        if (!access.pinUnlocked) return sendJson(res, 403, { error: 'PIN unlock required', code: 'PIN_REQUIRED' });

        const { proposal } = access;
        const prevOpt = proposal.selectedOptionId;
        updateBuyerSelection(store.state, proposal, body);

        const telType = body.selectedOptionId && body.selectedOptionId !== prevOpt ? 'option_switch' : 'addon_toggle';
        recordTelemetryEvent(store.state, proposal, {
          eventType: telType,
          sectionId: 'pricing_table',
          sectionTitle: 'Commercial Pricing',
          durationMs: 4000,
          viewerEmail: body.viewerEmail || proposal.clientEmail,
          ip: getClientIp(req),
          userAgent: String(req.headers['user-agent'] || ''),
          meta: { selectedOptionId: proposal.selectedOptionId }
        });
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: body.viewerEmail || proposal.clientEmail || 'buyer',
          action: 'proposal.buyer_selection_updated',
          resourceType: 'proposal',
          resourceId: proposal.id,
          details: { selectedOptionId: proposal.selectedOptionId }
        });
        saveState();

        const safeProp = toBuyerSafeProposal(store.state, proposal);
        await emitEvent('proposal.selection_changed', {
          proposalId: proposal.id,
          number: proposal.number,
          selectedOptionId: proposal.selectedOptionId,
          grandTotalTcvCents: safeProp.pricing.active ? safeProp.pricing.active.grandTotalTcvCents : 0
        });
        return sendJson(res, 200, { proposal: safeProp });
      }

      if (method === 'POST' && pathname === '/api/portal/telemetry') {
        const body = await readJsonBody(req);
        const access = resolveDealRoomAccess(req, urlObj, body);
        if (!access.ok) return sendJson(res, access.statusCode, { error: access.error, code: access.code });
        if (!access.pinUnlocked) return sendJson(res, 403, { error: 'PIN unlock required', code: 'PIN_REQUIRED' });

        const { proposal } = access;
        const before = summarizeProposalTelemetry(store.state, proposal.id);
        const ev = recordTelemetryEvent(store.state, proposal, {
          eventType: body.eventType || 'section_dwell',
          sectionId: body.sectionId,
          sectionTitle: body.sectionTitle,
          durationMs: body.durationMs,
          viewerEmail: body.viewerEmail || proposal.clientEmail,
          ip: getClientIp(req),
          userAgent: String(req.headers['user-agent'] || ''),
          meta: body.meta
        });
        const after = summarizeProposalTelemetry(store.state, proposal.id);
        saveState();

        sse.broadcast('proposal.telemetry', {
          proposalId: proposal.id,
          number: proposal.number,
          eventType: ev.eventType,
          sectionId: ev.sectionId,
          intentScore: after.intentScore,
          temperature: after.temperature
        });

        if (before.intentScore < 50 && after.intentScore >= 50) {
          await emitEvent('proposal.hot_intent', {
            proposalId: proposal.id,
            number: proposal.number,
            clientCompany: proposal.clientCompany,
            intentScore: after.intentScore,
            temperature: after.temperature,
            signals: after.signals
          });
        }
        return sendJson(res, 201, { recorded: true, eventId: ev.id });
      }

      if (method === 'POST' && pathname === '/api/portal/comments') {
        const body = await readJsonBody(req);
        const access = resolveDealRoomAccess(req, urlObj, body);
        if (!access.ok) return sendJson(res, access.statusCode, { error: access.error, code: access.code });
        if (!access.pinUnlocked) return sendJson(res, 403, { error: 'PIN unlock required', code: 'PIN_REQUIRED' });

        const { proposal } = access;
        const comment = addProposalComment(proposal, {
          authorName: body.authorName || proposal.clientName,
          authorEmail: body.authorEmail || proposal.clientEmail,
          body: body.body,
          visibility: 'external',
          sectionId: body.sectionId
        });
        recordTelemetryEvent(store.state, proposal, {
          eventType: 'comment',
          sectionId: body.sectionId || 'comments',
          sectionTitle: 'Buyer Q&A',
          durationMs: 5000,
          viewerEmail: comment.authorEmail,
          ip: getClientIp(req),
          userAgent: String(req.headers['user-agent'] || '')
        });
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: comment.authorEmail || comment.authorName,
          action: 'proposal.buyer_comment',
          resourceType: 'proposal',
          resourceId: proposal.id,
          details: { commentId: comment.id }
        });
        saveState();
        await emitEvent('proposal.comment_added', {
          proposalId: proposal.id,
          number: proposal.number,
          commentId: comment.id,
          authorName: comment.authorName
        });
        return sendJson(res, 201, { comment });
      }

      if (method === 'POST' && pathname === '/api/portal/accept') {
        const body = await readJsonBody(req);
        const access = resolveDealRoomAccess(req, urlObj, body);
        if (!access.ok) return sendJson(res, access.statusCode, { error: access.error, code: access.code });
        if (!access.pinUnlocked) return sendJson(res, 403, { error: 'PIN unlock required', code: 'PIN_REQUIRED' });

        const { proposal } = access;
        const result = acceptProposal(store.state, proposal, body, {
          ip: getClientIp(req),
          userAgent: String(req.headers['user-agent'] || '')
        });
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: result.proposal.acceptance.signerEmail,
          action: 'proposal.accepted',
          resourceType: 'proposal',
          resourceId: proposal.id,
          details: {
            number: proposal.number,
            certId: result.certificate.claims.certId,
            grandTotalTcvCents: result.certificate.claims.grandTotalTcvCents
          }
        });
        saveState();
        await emitEvent('proposal.accepted', {
          proposalId: proposal.id,
          number: proposal.number,
          clientCompany: proposal.clientCompany,
          signerName: result.proposal.acceptance.signerName,
          signerEmail: result.proposal.acceptance.signerEmail,
          grandTotalTcvCents: result.certificate.claims.grandTotalTcvCents,
          certId: result.certificate.claims.certId
        });
        return sendJson(res, 200, {
          accepted: true,
          certificate: result.certificate,
          proposal: toBuyerSafeProposal(store.state, proposal)
        });
      }

      if (method === 'POST' && pathname === '/api/portal/decline') {
        const body = await readJsonBody(req);
        const access = resolveDealRoomAccess(req, urlObj, body);
        if (!access.ok) return sendJson(res, access.statusCode, { error: access.error, code: access.code });
        if (!access.pinUnlocked) return sendJson(res, 403, { error: 'PIN unlock required', code: 'PIN_REQUIRED' });

        const { proposal } = access;
        declineProposal(proposal, body);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: proposal.decline.declinedBy,
          action: 'proposal.declined',
          resourceType: 'proposal',
          resourceId: proposal.id,
          details: { reason: proposal.decline.reason }
        });
        saveState();
        await emitEvent('proposal.declined', {
          proposalId: proposal.id,
          number: proposal.number,
          clientCompany: proposal.clientCompany,
          reason: proposal.decline.reason
        });
        return sendJson(res, 200, { declined: true, proposal: toBuyerSafeProposal(store.state, proposal) });
      }

      if (method === 'GET' && pathname === '/api/portal/print') {
        const access = resolveDealRoomAccess(req, urlObj);
        if (!access.ok) return sendJson(res, access.statusCode, { error: access.error, code: access.code });
        if (!access.pinUnlocked) return sendJson(res, 403, { error: 'PIN unlock required', code: 'PIN_REQUIRED' });
        const html = renderProposalHtml(store.state, access.proposal);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      // =========================================================================
      // PUBLIC CERTIFICATE VERIFICATION ENDPOINT
      // =========================================================================
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyAcceptanceCertificate(body.certificate, store.state.signingKeys);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // =========================================================================
      // AUTHENTICATED STUDIO / ADMIN / SALES REP / OBSERVER API
      // =========================================================================
      if (method === 'GET' && pathname === '/api/stream') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        sse.subscribe(res, { role: keyRec.role, keyId: keyRec.id });
        return;
      }

      // Workspace Settings
      if (method === 'GET' && pathname === '/api/workspace') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        return sendJson(res, 200, { workspace: store.state.workspace, role: keyRec.role });
      }

      if (method === 'PATCH' && pathname === '/api/workspace') {
        const keyRec = requireRole(req, res, urlObj, ['admin']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const ws = store.state.workspace;
        if (body.name !== undefined) ws.name = String(body.name).trim() || ws.name;
        if (body.tagline !== undefined) ws.tagline = String(body.tagline).trim();
        if (body.senderName !== undefined) ws.senderName = String(body.senderName).trim();
        if (body.senderEmail !== undefined) ws.senderEmail = String(body.senderEmail).trim().toLowerCase();
        if (body.brandColor !== undefined) ws.brandColor = String(body.brandColor).trim();
        if (body.marginFloorBps !== undefined) {
          ws.marginFloorBps = Math.max(0, Math.min(9500, Math.round(Number(body.marginFloorBps))));
        }
        if (body.maxRepDiscountBps !== undefined) {
          ws.maxRepDiscountBps = Math.max(0, Math.min(9000, Math.round(Number(body.maxRepDiscountBps))));
        }
        ws.updatedAt = new Date().toISOString();
        appendAudit(store.state, {
          workspaceId: ws.id,
          actor: keyRec.name,
          action: 'workspace.updated',
          resourceType: 'workspace',
          resourceId: ws.id,
          details: { marginFloorBps: ws.marginFloorBps, maxRepDiscountBps: ws.maxRepDiscountBps }
        });
        saveState();
        return sendJson(res, 200, { workspace: ws });
      }

      // API Keys & Ed25519 Signing Key Rotation
      if (method === 'GET' && pathname === '/api/keys') {
        const keyRec = requireRole(req, res, urlObj, ['admin']);
        if (!keyRec) return;
        return sendJson(res, 200, {
          apiKeys: store.state.apiKeys.map(({ hash, ...safe }) => safe),
          signingKeys: store.state.signingKeys.map((k) => ({
            kid: k.kid,
            alg: k.alg,
            status: k.status,
            fingerprint: k.fingerprint,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        const keyRec = requireRole(req, res, urlObj, ['admin']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const role = ['admin', 'sales_rep', 'public_portal', 'observer'].includes(body.role) ? body.role : 'sales_rep';
        const gen = generateApiKey(role);
        const rec = {
          id: randomId('key'),
          name: String(body.name || `${role} key`).trim(),
          role: gen.role,
          prefix: gen.prefix,
          hash: gen.hash,
          active: true,
          createdAt: new Date().toISOString()
        };
        store.state.apiKeys.push(rec);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'api_key.created',
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { role: rec.role, name: rec.name }
        });
        saveState();
        return sendJson(res, 201, {
          apiKey: { id: rec.id, name: rec.name, role: rec.role, prefix: rec.prefix, active: true, createdAt: rec.createdAt },
          secretKey: gen.raw
        });
      }

      const deleteKeyMatch = pathname.match(/^\/api\/keys\/([a-zA-Z0-9_-]+)$/);
      if (method === 'DELETE' && deleteKeyMatch) {
        const keyRec = requireRole(req, res, urlObj, ['admin']);
        if (!keyRec) return;
        const target = store.state.apiKeys.find((k) => k.id === deleteKeyMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'API key not found', code: 'NOT_FOUND' });
        if (target.id === keyRec.id) {
          return sendJson(res, 400, { error: 'Cannot revoke your own active API key', code: 'CANNOT_SELF_REVOKE' });
        }
        target.active = false;
        target.revokedAt = new Date().toISOString();
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'api_key.revoked',
          resourceType: 'api_key',
          resourceId: target.id
        });
        saveState();
        return sendJson(res, 200, { revoked: true, id: target.id });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate-signing') {
        const keyRec = requireRole(req, res, urlObj, ['admin']);
        if (!keyRec) return;
        for (const k of store.state.signingKeys) {
          if (k.status === 'active') k.status = 'previous';
        }
        const next = generateEd25519Keypair();
        store.state.signingKeys.unshift(next);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'signing_key.rotated',
          resourceType: 'signing_key',
          resourceId: next.kid,
          details: { fingerprint: next.fingerprint }
        });
        saveState();
        return sendJson(res, 201, {
          kid: next.kid,
          fingerprint: next.fingerprint,
          status: next.status,
          totalKeys: store.state.signingKeys.length
        });
      }

      // Catalog CRUD
      if (method === 'GET' && pathname === '/api/catalog') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer', 'public_portal']);
        if (!keyRec) return;
        const items = keyRec.role === 'public_portal'
          ? store.state.catalog.map(toPublicCatalogItem)
          : store.state.catalog;
        return sendJson(res, 200, { items });
      }

      if (method === 'POST' && pathname === '/api/catalog') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const item = createCatalogItem(store.state, body);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'catalog.created',
          resourceType: 'catalog_item',
          resourceId: item.id,
          details: { sku: item.sku, unitPriceCents: item.unitPriceCents }
        });
        saveState();
        return sendJson(res, 201, { item });
      }

      const catMatch = pathname.match(/^\/api\/catalog\/([a-zA-Z0-9_-]+)$/);
      if (catMatch && method === 'PATCH') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const item = updateCatalogItem(store.state, catMatch[1], body);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'catalog.updated',
          resourceType: 'catalog_item',
          resourceId: item.id,
          details: { sku: item.sku }
        });
        saveState();
        return sendJson(res, 200, { item });
      }

      if (catMatch && method === 'DELETE') {
        const keyRec = requireRole(req, res, urlObj, ['admin']);
        if (!keyRec) return;
        const idx = store.state.catalog.findIndex((c) => c.id === catMatch[1]);
        if (idx === -1) return sendJson(res, 404, { error: 'Catalog item not found', code: 'NOT_FOUND' });
        const [removed] = store.state.catalog.splice(idx, 1);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'catalog.deleted',
          resourceType: 'catalog_item',
          resourceId: removed.id
        });
        saveState();
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      // Content Blocks & Templates
      if (method === 'GET' && pathname === '/api/blocks') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        return sendJson(res, 200, { blocks: store.state.contentBlocks });
      }

      if (method === 'POST' && pathname === '/api/blocks') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const block = createContentBlock(store.state, body);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'content_block.created',
          resourceType: 'content_block',
          resourceId: block.id
        });
        saveState();
        return sendJson(res, 201, { block });
      }

      const blockMatch = pathname.match(/^\/api\/blocks\/([a-zA-Z0-9_-]+)$/);
      if (blockMatch && method === 'DELETE') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
        if (!keyRec) return;
        const idx = store.state.contentBlocks.findIndex((b) => b.id === blockMatch[1]);
        if (idx === -1) return sendJson(res, 404, { error: 'Content block not found', code: 'NOT_FOUND' });
        const [removed] = store.state.contentBlocks.splice(idx, 1);
        saveState();
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      if (method === 'GET' && pathname === '/api/templates') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        return sendJson(res, 200, { templates: store.state.templates });
      }

      if (method === 'POST' && pathname === '/api/templates') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const template = createProposalTemplate(store.state, body);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'template.created',
          resourceType: 'template',
          resourceId: template.id
        });
        saveState();
        return sendJson(res, 201, { template });
      }

      const tplMatch = pathname.match(/^\/api\/templates\/([a-zA-Z0-9_-]+)$/);
      if (tplMatch && method === 'DELETE') {
        const keyRec = requireRole(req, res, urlObj, ['admin']);
        if (!keyRec) return;
        const idx = store.state.templates.findIndex((t) => t.id === tplMatch[1]);
        if (idx === -1) return sendJson(res, 404, { error: 'Template not found', code: 'NOT_FOUND' });
        const [removed] = store.state.templates.splice(idx, 1);
        saveState();
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      // Live CPQ Pricing Preview
      if (method === 'POST' && pathname === '/api/proposals/preview-pricing') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const normalized = normalizePricingOptions(body.pricingOptions || [], store.state.catalog);
        const fakeProposal = {
          currency: String(body.currency || 'USD').toUpperCase(),
          contractTermMonths: Math.max(1, Math.min(60, Math.floor(Number(body.contractTermMonths || 12)))),
          taxBps: Math.max(0, Math.min(5000, Math.round(Number(body.taxBps || 0)))),
          pricingOptions: normalized,
          selectedOptionId: body.selectedOptionId || normalized[0].id
        };
        const pricing = evaluateProposalPricing(fakeProposal, store.state.workspace);
        return sendJson(res, 200, { pricing });
      }

      // Expiry Sweep
      if (method === 'POST' && pathname === '/api/proposals/sweep-expiry') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
        if (!keyRec) return;
        const result = runExpirySweep(store.state);
        if (result.expiredCount > 0) {
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposals.expiry_sweep',
            resourceType: 'proposal',
            details: result
          });
          saveState();
          for (const pid of result.expiredIds) {
            await emitEvent('proposal.expired', { proposalId: pid });
          }
        }
        return sendJson(res, 200, result);
      }

      // Proposals CRUD & Lifecycle
      if (method === 'GET' && pathname === '/api/proposals') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        const statusFilter = urlObj.searchParams.get('status');
        const q = String(urlObj.searchParams.get('q') || '').trim().toLowerCase();
        let list = store.state.proposals.map((p) => toAdminProposal(store.state, p));
        if (statusFilter) list = list.filter((p) => p.status === statusFilter);
        if (q) {
          list = list.filter(
            (p) =>
              p.title.toLowerCase().includes(q) ||
              p.clientCompany.toLowerCase().includes(q) ||
              p.number.toLowerCase().includes(q)
          );
        }
        return sendJson(res, 200, { proposals: list });
      }

      if (method === 'POST' && pathname === '/api/proposals') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const proposal = createProposal(store.state, body, keyRec.name);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'proposal.created',
          resourceType: 'proposal',
          resourceId: proposal.id,
          details: { number: proposal.number, clientCompany: proposal.clientCompany }
        });
        saveState();
        return sendJson(res, 201, { proposal: toAdminProposal(store.state, proposal) });
      }

      const propActionMatch = pathname.match(/^\/api\/proposals\/([a-zA-Z0-9_-]+)(?:\/([a-zA-Z0-9_-]+))?$/);
      if (propActionMatch) {
        const propId = propActionMatch[1];
        const sub = propActionMatch[2] || null;

        if (!sub && method === 'GET') {
          const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
          if (!keyRec) return;
          const proposal = store.state.proposals.find((p) => p.id === propId);
          if (!proposal) return sendJson(res, 404, { error: 'Proposal not found', code: 'NOT_FOUND' });
          return sendJson(res, 200, { proposal: toAdminProposal(store.state, proposal) });
        }

        if (!sub && method === 'PATCH') {
          const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
          if (!keyRec) return;
          const body = await readJsonBody(req);
          const proposal = updateProposal(store.state, propId, body, keyRec.name);
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposal.updated',
            resourceType: 'proposal',
            resourceId: proposal.id,
            details: { version: proposal.version }
          });
          saveState();
          return sendJson(res, 200, { proposal: toAdminProposal(store.state, proposal) });
        }

        if (!sub && method === 'DELETE') {
          const keyRec = requireRole(req, res, urlObj, ['admin']);
          if (!keyRec) return;
          const idx = store.state.proposals.findIndex((p) => p.id === propId);
          if (idx === -1) return sendJson(res, 404, { error: 'Proposal not found', code: 'NOT_FOUND' });
          const [removed] = store.state.proposals.splice(idx, 1);
          if (removed.activeTokenJti && !store.state.revokedJtis.includes(removed.activeTokenJti)) {
            store.state.revokedJtis.push(removed.activeTokenJti);
          }
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposal.deleted',
            resourceType: 'proposal',
            resourceId: removed.id
          });
          saveState();
          return sendJson(res, 200, { deleted: true, id: removed.id });
        }

        if (sub === 'request-approval' && method === 'POST') {
          const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
          if (!keyRec) return;
          const body = await readJsonBody(req);
          const proposal = requestDealDeskApproval(store.state, propId, body.notes, keyRec.name);
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposal.approval_requested',
            resourceType: 'proposal',
            resourceId: proposal.id,
            details: { notes: body.notes || '' }
          });
          saveState();
          await emitEvent('proposal.approval_requested', {
            proposalId: proposal.id,
            number: proposal.number,
            clientCompany: proposal.clientCompany
          });
          return sendJson(res, 200, { proposal: toAdminProposal(store.state, proposal) });
        }

        if (sub === 'approve' && method === 'POST') {
          const keyRec = requireRole(req, res, urlObj, ['admin']);
          if (!keyRec) return;
          const body = await readJsonBody(req);
          const proposal = decideDealDeskApproval(store.state, propId, { approved: true, notes: body.notes }, keyRec.name);
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposal.approved',
            resourceType: 'proposal',
            resourceId: proposal.id,
            details: { notes: body.notes || '' }
          });
          saveState();
          await emitEvent('proposal.approved', { proposalId: proposal.id, number: proposal.number });
          return sendJson(res, 200, { proposal: toAdminProposal(store.state, proposal) });
        }

        if (sub === 'reject-approval' && method === 'POST') {
          const keyRec = requireRole(req, res, urlObj, ['admin']);
          if (!keyRec) return;
          const body = await readJsonBody(req);
          const proposal = decideDealDeskApproval(store.state, propId, { approved: false, notes: body.notes }, keyRec.name);
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposal.approval_rejected',
            resourceType: 'proposal',
            resourceId: proposal.id,
            details: { notes: body.notes || '' }
          });
          saveState();
          return sendJson(res, 200, { proposal: toAdminProposal(store.state, proposal) });
        }

        if (sub === 'send' && method === 'POST') {
          const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
          if (!keyRec) return;
          const body = await readJsonBody(req);
          const result = sendProposal(store.state, propId, body, keyRec.name);
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposal.sent',
            resourceType: 'proposal',
            resourceId: result.proposal.id,
            details: { number: result.proposal.number, jti: result.jti, pinProtected: result.proposal.pinProtected }
          });
          saveState();
          await emitEvent('proposal.sent', {
            proposalId: result.proposal.id,
            number: result.proposal.number,
            clientCompany: result.proposal.clientCompany
          });
          return sendJson(res, 200, {
            proposal: toAdminProposal(store.state, result.proposal),
            dealRoomToken: result.dealRoomToken,
            portalPath: result.portalPath
          });
        }

        if (sub === 'revoke' && method === 'POST') {
          const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
          if (!keyRec) return;
          const body = await readJsonBody(req);
          const proposal = revokeProposal(store.state, propId, body.reason, keyRec.name);
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposal.revoked',
            resourceType: 'proposal',
            resourceId: proposal.id,
            details: { reason: proposal.revokedReason }
          });
          saveState();
          return sendJson(res, 200, { proposal: toAdminProposal(store.state, proposal) });
        }

        if (sub === 'comments' && method === 'POST') {
          const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep']);
          if (!keyRec) return;
          const proposal = store.state.proposals.find((p) => p.id === propId);
          if (!proposal) return sendJson(res, 404, { error: 'Proposal not found', code: 'NOT_FOUND' });
          const body = await readJsonBody(req);
          const comment = addProposalComment(proposal, {
            authorName: body.authorName || keyRec.name,
            authorEmail: body.authorEmail || store.state.workspace.senderEmail,
            body: body.body,
            visibility: body.visibility === 'internal' ? 'internal' : 'external',
            sectionId: body.sectionId
          });
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'proposal.comment_added',
            resourceType: 'proposal',
            resourceId: proposal.id,
            details: { visibility: comment.visibility, commentId: comment.id }
          });
          saveState();
          return sendJson(res, 201, { comment });
        }

        if (sub === 'telemetry' && method === 'GET') {
          const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
          if (!keyRec) return;
          const proposal = store.state.proposals.find((p) => p.id === propId);
          if (!proposal) return sendJson(res, 404, { error: 'Proposal not found', code: 'NOT_FOUND' });
          return sendJson(res, 200, {
            summary: summarizeProposalTelemetry(store.state, propId),
            events: store.state.telemetry.filter((e) => e.proposalId === propId)
          });
        }

        if (sub === 'print' && method === 'GET') {
          const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
          if (!keyRec) return;
          const proposal = store.state.proposals.find((p) => p.id === propId);
          if (!proposal) return sendJson(res, 404, { error: 'Proposal not found', code: 'NOT_FOUND' });
          return sendText(res, 200, renderProposalHtml(store.state, proposal), 'text/html; charset=utf-8');
        }
      }

      // Analytics
      if (method === 'GET' && pathname === '/api/analytics') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        return sendJson(res, 200, { analytics: computeSalesAnalytics(store.state) });
      }

      // Audit
      if (method === 'GET' && pathname === '/api/audit') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'observer']);
        if (!keyRec) return;
        const limit = Math.max(1, Math.min(500, Number(urlObj.searchParams.get('limit') || 100)));
        const entries = store.state.auditLog.slice(-limit).reverse();
        return sendJson(res, 200, { total: store.state.auditLog.length, entries });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'observer']);
        if (!keyRec) return;
        return sendJson(res, 200, verifyAuditChain(store.state.auditLog));
      }

      // Exports
      if (method === 'GET' && pathname === '/api/exports/proposals.csv') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        const buf = exportProposalsCsv(store.state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="proposalforge-proposals.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/catalog.csv') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        const buf = exportCatalogCsv(store.state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="proposalforge-catalog.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/telemetry.csv') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'sales_rep', 'observer']);
        if (!keyRec) return;
        const buf = exportTelemetryCsv(store.state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="proposalforge-telemetry.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'observer']);
        if (!keyRec) return;
        const buf = exportAuditCsv(store.state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="proposalforge-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'observer']);
        if (!keyRec) return;
        return sendJson(res, 200, buildForensicBundle(store.state));
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'observer']);
        if (!keyRec) return;
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map((w) => ({
            id: w.id,
            url: w.url,
            events: w.events,
            active: w.active,
            secretPrefix: w.secret.slice(0, 12),
            previousSecretExpiresAt: w.previousSecretExpiresAt || null,
            createdAt: w.createdAt
          })),
          deliveries: store.state.webhookDeliveries.slice(0, 50)
        });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        const keyRec = requireRole(req, res, urlObj, ['admin', 'observer']);
        if (!keyRec) return;
        return sendJson(res, 200, { deliveries: store.state.webhookDeliveries });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const keyRec = requireRole(req, res, urlObj, ['admin']);
        if (!keyRec) return;
        const body = await readJsonBody(req);
        const safeUrl = assertSafeWebhookUrl(body.url, webhookOpts);
        const hook = {
          id: randomId('whk'),
          url: safeUrl,
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret: `whsec_${crypto.randomBytes(24).toString('hex')}`,
          previousSecret: null,
          previousSecretExpiresAt: null,
          active: body.active !== false,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        store.state.webhooks.push(hook);
        appendAudit(store.state, {
          workspaceId: store.state.workspace.id,
          actor: keyRec.name,
          action: 'webhook.created',
          resourceType: 'webhook',
          resourceId: hook.id,
          details: { url: hook.url, events: hook.events }
        });
        saveState();
        return sendJson(res, 201, { webhook: hook });
      }

      const whMatch = pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)(?:\/([a-zA-Z0-9_-]+))?$/);
      if (whMatch) {
        const whId = whMatch[1];
        const sub = whMatch[2] || null;
        const hook = store.state.webhooks.find((w) => w.id === whId);

        if (sub === 'rotate' && method === 'POST') {
          const keyRec = requireRole(req, res, urlObj, ['admin']);
          if (!keyRec) return;
          if (!hook) return sendJson(res, 404, { error: 'Webhook not found', code: 'NOT_FOUND' });
          const body = await readJsonBody(req);
          const rotated = rotateWebhookSecret(hook, body.graceHours || 24);
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'webhook.secret_rotated',
            resourceType: 'webhook',
            resourceId: hook.id
          });
          saveState();
          return sendJson(res, 200, rotated);
        }

        if (sub === 'test' && method === 'POST') {
          const keyRec = requireRole(req, res, urlObj, ['admin']);
          if (!keyRec) return;
          if (!hook) return sendJson(res, 404, { error: 'Webhook not found', code: 'NOT_FOUND' });
          const delivery = await deliverSingleWebhook(
            store.state,
            hook,
            'webhook.test',
            { message: 'ProposalForge webhook verification ping' },
            webhookOpts
          );
          saveState();
          return sendJson(res, 200, { delivery });
        }

        if (!sub && method === 'DELETE') {
          const keyRec = requireRole(req, res, urlObj, ['admin']);
          if (!keyRec) return;
          const idx = store.state.webhooks.findIndex((w) => w.id === whId);
          if (idx === -1) return sendJson(res, 404, { error: 'Webhook not found', code: 'NOT_FOUND' });
          const [removed] = store.state.webhooks.splice(idx, 1);
          appendAudit(store.state, {
            workspaceId: store.state.workspace.id,
            actor: keyRec.name,
            action: 'webhook.deleted',
            resourceType: 'webhook',
            resourceId: removed.id
          });
          saveState();
          return sendJson(res, 200, { deleted: true, id: removed.id });
        }
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.details ? { details: err.details } : {})
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  function close() {
    sse.closeAll();
    return new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return {
    server,
    store,
    sse,
    close
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3029);
  const host = process.env.HOST || '127.0.0.1';
  const app = createProposalForgeServer();
  app.server.listen(port, host, () => {
    console.log(`[ProposalForge] Listening on http://${host}:${port}`);
    console.log(`[ProposalForge] Revenue Studio: http://${host}:${port}/`);
    console.log(`[ProposalForge] Buyer Deal Room: http://${host}:${port}/portal`);
  });
}

module.exports = { createProposalForgeServer };
