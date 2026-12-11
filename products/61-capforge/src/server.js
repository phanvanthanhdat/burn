'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const { CapForgeStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  ROLES,
  randomId,
  sha256Hex,
  sanitizeObject,
  normalizeSlug,
  generateApiKey,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  verifyCertificateWithJwks,
  scanSecretsInText,
  actorLabel,
} = require('./security');
const {
  createShareClass,
  configureOptionPool,
  getOptionPoolSummary,
  createStakeholder,
  setStakeholderLegalHold,
  record409aValuation,
  getActive409a,
  invalidate409a,
  issueStock,
  calculateVestingStatus,
  buildVestingSchedule,
  grantOptions,
  exerciseOptions,
  terminateOptionGrant,
  buildCapTableSummary,
} = require('./equity-engine');
const {
  lintFinancingRound,
  registerConvertible,
  computeAccruedAmountCents,
  modelPricedRound,
  modelWaterfall,
} = require('./modeling-engine');
const {
  proposeBoardConsent,
  voteBoardConsent,
  requestWaiver,
  decideWaiver,
  setWorkspaceFreeze,
  setClassFreeze,
  evaluateClosingGate,
} = require('./governance-engine');
const {
  storeVaultArtifact,
  summarizeArtifact,
  decryptVaultArtifact,
  rotateVaultKey,
  shredVaultArtifact,
} = require('./vault-engine');
const { runRadarSweep } = require('./radar-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportCapTableCsv,
  exportVestingLedgerCsv,
  exportConvertiblesCsv,
  exportAuditCsv,
  renderDueDiligencePackHtml,
} = require('./exporters');
const { seedCapForgeDemo } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1MB

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join('; ');

function setSecurityHeaders(res, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (!isWidget) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', CSP_HEADER);
  }
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendBuffer(res, statusCode, contentType, buf, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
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
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch (_) {
        const err = new Error('Invalid JSON body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function authenticateApiKey(store, req) {
  const authHeader = String(req.headers.authorization || '');
  let rawKey = '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    rawKey = authHeader.slice(7).trim();
  } else if (req.headers['x-api-key']) {
    rawKey = String(req.headers['x-api-key']).trim();
  } else {
    const u = new URL(req.url, 'http://localhost');
    if (u.searchParams.get('apiKey')) {
      rawKey = u.searchParams.get('apiKey').trim();
    }
  }
  if (!rawKey) return null;
  const keyHash = sha256Hex(rawKey);
  const rec = store.state.apiKeys.find((k) => k.active && k.keyHash === keyHash);
  if (!rec) return null;
  const actorOverride = req.headers['x-actor-id'] ? String(req.headers['x-actor-id']).trim() : null;
  return {
    keyId: rec.id,
    role: rec.role,
    name: rec.name,
    actorId: actorOverride || `${rec.role}:${rec.id}`,
  };
}

function requireAuth(store, req, res, allowedRoles = ROLES) {
  const actor = authenticateApiKey(store, req);
  if (!actor) {
    sendJson(res, 401, { error: 'Authentication required', code: 'UNAUTHORIZED' });
    return null;
  }
  if (!allowedRoles.includes(actor.role)) {
    sendJson(res, 403, { error: `Role '${actor.role}' is not permitted for this action`, code: 'FORBIDDEN' });
    return null;
  }
  return actor;
}

function serveStatic(res, relFile, isWidget = false) {
  const safePath = path.normalize(path.join(PUBLIC_DIR, relFile));
  if (!safePath.startsWith(PUBLIC_DIR) || !fs.existsSync(safePath)) {
    sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(safePath);
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(safePath);
  setSecurityHeaders(res, isWidget);
  if (isWidget) {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': 'no-cache',
  });
  res.end(buf);
}

// --- Zero-Leakage Stakeholder Portal Bundle Builder ---
function buildStakeholderPortalBundle(store, portal, asOfIso = null) {
  const stakeholder = store.state.stakeholders.find((s) => s.id === portal.stakeholderId);
  if (!stakeholder) {
    const err = new Error('Stakeholder not found');
    err.statusCode = 404;
    err.code = 'STAKEHOLDER_NOT_FOUND';
    throw err;
  }
  const classMap = new Map(store.state.shareClasses.map((c) => [c.id, c]));
  const v409 = getActive409a(store, asOfIso);
  const fmvCents = v409.valuation ? v409.valuation.fmvPerShareCents : 0;

  // ONLY this stakeholder's holdings
  const myHoldings = store.state.holdings
    .filter((h) => h.stakeholderId === stakeholder.id && h.status === 'active')
    .map((h) => {
      const cls = classMap.get(h.shareClassId);
      const priceForEst = cls && cls.type === 'preferred' ? cls.originalIssuePriceCents : fmvCents;
      return {
        id: h.id,
        certificateNumber: h.certificateNumber,
        shareClassName: cls ? cls.name : h.shareClassId,
        shareClassType: cls ? cls.type : 'common',
        shares: h.shares,
        pricePerShareCents: h.pricePerShareCents,
        costBasisCents: h.costBasisCents,
        estimatedValueCents: h.shares * priceForEst,
        issueDate: h.issueDate,
        section83bRequired: h.section83bRequired,
        section83bFiled: h.section83bFiled,
        section83bDeadline: h.section83bDeadline,
        certificate: h.certificate,
      };
    });

  // ONLY this stakeholder's option grants
  const myOptions = store.state.optionGrants
    .filter((g) => g.stakeholderId === stakeholder.id)
    .map((g) => {
      const vStatus = calculateVestingStatus(g, asOfIso);
      const spreadPerShareCents = Math.max(0, fmvCents - g.strikePriceCents);
      return {
        id: g.id,
        grantNumber: g.grantNumber,
        grantType: g.grantType,
        totalShares: g.totalShares,
        strikePriceCents: g.strikePriceCents,
        vestingStartDate: g.vestingStartDate,
        cliffMonths: g.cliffMonths,
        totalMonths: g.totalMonths,
        vestingFrequency: g.vestingFrequency,
        acceleration: g.acceleration,
        status: g.status,
        vestingStatus: vStatus,
        exerciseCostVestedCents: vStatus.exercisableShares * g.strikePriceCents,
        estimatedPaperGainCents: vStatus.vestedShares * spreadPerShareCents,
        schedule: buildVestingSchedule(g),
        certificate: g.certificate,
      };
    });

  // ONLY this stakeholder's convertibles
  const myConvertibles = store.state.convertibles
    .filter((c) => c.stakeholderId === stakeholder.id)
    .map((c) => {
      const bal = computeAccruedAmountCents(c, asOfIso);
      return {
        id: c.id,
        name: c.name,
        instrumentType: c.instrumentType,
        principalCents: bal.principalCents,
        accruedInterestCents: bal.accruedInterestCents,
        totalBalanceCents: bal.totalBalanceCents,
        valuationCapCents: c.valuationCapCents,
        discountBps: c.discountBps,
        issueDate: c.issueDate,
        maturityDate: c.maturityDate,
        status: c.status,
        certificate: c.certificate,
      };
    });

  // ONLY this stakeholder's own vault documents (metadata only)
  const myDocuments = store.state.vaultArtifacts
    .filter((a) => a.stakeholderId === stakeholder.id && !a.shredded)
    .map(summarizeArtifact);

  return {
    portal: {
      id: portal.id,
      slug: portal.slug,
      title: portal.title,
    },
    company: {
      name: store.state.companyName,
      jurisdiction: store.state.jurisdiction,
      active409aFmvCents: fmvCents,
      active409aExpiresAt: v409.valuation ? v409.valuation.expiresAt : null,
    },
    stakeholder: {
      id: stakeholder.id,
      name: stakeholder.name,
      email: stakeholder.email,
      stakeholderType: stakeholder.stakeholderType,
      title: stakeholder.title,
    },
    holdings: myHoldings,
    optionGrants: myOptions,
    convertibles: myConvertibles,
    documents: myDocuments,
    jwksUrl: '/.well-known/jwks.json',
  };
}

function createCapForgeServer({ storePath = null, allowLocalhostWebhooks = false, seed = true } = {}) {
  const store = new CapForgeStore({ filePath: storePath });
  const sse = new SseHub();
  let demoInfo = null;
  if (seed) {
    demoInfo = seedCapForgeDemo(store);
  }

  async function notify(event, data) {
    sse.broadcast(event, data);
    await emitWebhookEvent(store, event, data);
  }

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url, 'http://localhost');
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static assets & UI
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStatic(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStatic(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStatic(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStatic(res, 'widget.js', true);
      if (method === 'GET' && (pathname === '/portal' || pathname.startsWith('/portal/'))) {
        return serveStatic(res, 'portal.html');
      }

      setSecurityHeaders(res, pathname === '/api/public/summary');

      // Public endpoints
      if (method === 'GET' && pathname === '/health') {
        const chain = store.verifyAuditChain();
        return sendJson(res, 200, {
          status: 'ok',
          service: 'capforge',
          version: '1.0.0',
          auditChainValid: chain.valid,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/api/public/summary') {
        res.setHeader('Access-Control-Allow-Origin', '*');
        const latestPosture = store.state.postureCerts[store.state.postureCerts.length - 1] || null;
        const v409 = getActive409a(store);
        const chain = store.verifyAuditChain();
        return sendJson(res, 200, {
          companyName: store.state.companyName,
          jurisdiction: store.state.jurisdiction,
          active409aSafeHarbor: v409.valid,
          auditChainVerified: chain.valid,
          healthScore: latestPosture ? latestPosture.payload.healthScore : 100,
          postureCertId: latestPosture ? latestPosture.certId : null,
          shareClassesCount: store.state.shareClasses.length,
          adoptedBoardConsents: store.state.boardConsents.filter((c) => c.status === 'adopted').length,
        });
      }

      // Public Certificate Verification
      if (method === 'POST' && pathname === '/api/certs/verify') {
        const body = await readJsonBody(req);
        const cert = body.certificate || body;
        const result = verifyCertificateWithJwks(cert, store.getJwks());
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Public PIN-Gated Stakeholder Equity Portal Unlock & Bundle
      const portalUnlockMatch = pathname.match(/^\/api\/portals\/([^/]+)\/unlock$/);
      if (method === 'POST' && portalUnlockMatch) {
        const slug = normalizeSlug(decodeURIComponent(portalUnlockMatch[1]));
        const portal = store.state.portals.find((p) => p.slug === slug && p.active);
        if (!portal) {
          return sendJson(res, 404, { error: 'Stakeholder portal not found', code: 'PORTAL_NOT_FOUND' });
        }
        const body = await readJsonBody(req);
        if (!verifyPin(body.pin, portal.pinHash)) {
          store.appendAudit({
            action: 'portal.unlock_failed',
            actor: `portal:${slug}`,
            resourceType: 'portal',
            resourceId: portal.id,
            details: { slug },
          });
          store.save();
          return sendJson(res, 401, { error: 'Invalid stakeholder PIN', code: 'INVALID_PORTAL_PIN' });
        }
        const issued = signPortalToken(
          { portalId: portal.id, slug: portal.slug, stakeholderId: portal.stakeholderId },
          store.state.portalSecret
        );
        store.appendAudit({
          action: 'portal.unlocked',
          actor: `stakeholder:${portal.stakeholderId}`,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { slug, jti: issued.jti },
        });
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          exp: issued.exp,
          slug: portal.slug,
        });
      }

      const portalBundleMatch = pathname.match(/^\/api\/portals\/([^/]+)\/bundle$/);
      if (method === 'GET' && portalBundleMatch) {
        const slug = normalizeSlug(decodeURIComponent(portalBundleMatch[1]));
        const auth = String(req.headers.authorization || '');
        const token = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '';
        const revokedSet = new Set(store.state.revokedJtis || []);
        const check = verifyPortalToken(token, store.state.portalSecret, revokedSet);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Invalid or revoked portal token', code: check.code });
        }
        if (check.claims.slug !== slug) {
          return sendJson(res, 403, { error: 'Portal token scope mismatch', code: 'PORTAL_SCOPE_MISMATCH' });
        }
        const portal = store.state.portals.find((p) => p.id === check.claims.portalId && p.active);
        if (!portal) {
          return sendJson(res, 404, { error: 'Portal no longer active', code: 'PORTAL_INACTIVE' });
        }
        const asOf = parsedUrl.searchParams.get('asOf') || null;
        return sendJson(res, 200, buildStakeholderPortalBundle(store, portal, asOf));
      }

      // Live SSE Events Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(store, req, res, ROLES);
        if (!actor) return;
        return sse.subscribe(req, res, { role: actor.role });
      }

      // Authenticated Summary & Cap Table
      if (method === 'GET' && pathname === '/api/summary') {
        const actor = requireAuth(store, req, res, ROLES);
        if (!actor) return;
        const asOf = parsedUrl.searchParams.get('asOf') || null;
        const capTable = buildCapTableSummary(store, asOf);
        const gate = evaluateClosingGate(store, { nowIso: asOf });
        const latestPosture = store.state.postureCerts[store.state.postureCerts.length - 1] || null;
        return sendJson(res, 200, {
          capTable,
          gate,
          healthScore: latestPosture ? latestPosture.payload.healthScore : 100,
          postureCertificate: latestPosture,
          workspaceFreeze: store.state.workspaceFreeze,
          counts: {
            shareClasses: store.state.shareClasses.length,
            stakeholders: store.state.stakeholders.length,
            holdings: store.state.holdings.length,
            optionGrants: store.state.optionGrants.length,
            convertibles: store.state.convertibles.length,
            boardConsents: store.state.boardConsents.length,
            waivers: store.state.waivers.length,
            vaultArtifacts: store.state.vaultArtifacts.length,
            portals: store.state.portals.length,
            alerts: store.state.alerts.length,
          },
          actor: { role: actor.role, actorId: actor.actorId },
        });
      }

      // Share Classes & Option Pool
      if (method === 'GET' && pathname === '/api/share-classes') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, {
          shareClasses: buildCapTableSummary(store).shareClasses,
          optionPool: getOptionPoolSummary(store),
          classFreezes: store.state.classFreezes,
        });
      }

      if (method === 'POST' && pathname === '/api/share-classes') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = createShareClass(store, body, actor);
        await notify('share_class.created', { id: created.id, name: created.name });
        return sendJson(res, 201, { shareClass: created });
      }

      if (method === 'POST' && pathname === '/api/option-pool') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const pool = configureOptionPool(store, body, actor);
        await notify('option_pool.configured', pool);
        return sendJson(res, 200, { optionPool: pool });
      }

      // Stakeholders
      if (method === 'GET' && pathname === '/api/stakeholders') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, { stakeholders: store.state.stakeholders });
      }

      if (method === 'POST' && pathname === '/api/stakeholders') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const sh = createStakeholder(store, body, actor);
        await notify('stakeholder.created', { id: sh.id, name: sh.name });
        return sendJson(res, 201, { stakeholder: sh });
      }

      const shHoldMatch = pathname.match(/^\/api\/stakeholders\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && shHoldMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const sh = setStakeholderLegalHold(store, decodeURIComponent(shHoldMatch[1]), body.legalHold, body.reason, actor);
        await notify('stakeholder.legal_hold_updated', { stakeholderId: sh.id, legalHold: sh.legalHold });
        return sendJson(res, 200, { stakeholder: sh });
      }

      // 409A Valuations
      if (method === 'GET' && pathname === '/api/valuations-409a') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, {
          active: getActive409a(store),
          valuations: store.state.valuations409a,
        });
      }

      if (method === 'POST' && pathname === '/api/valuations-409a') {
        const actor = requireAuth(store, req, res, ['admin', 'cfo', 'legal', 'board_member']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const val = record409aValuation(store, body, actor);
        await notify('valuation_409a.recorded', { id: val.id, fmvPerShareCents: val.fmvPerShareCents });
        return sendJson(res, 201, { valuation: val });
      }

      const inv409aMatch = pathname.match(/^\/api\/valuations-409a\/([^/]+)\/invalidate$/);
      if (method === 'POST' && inv409aMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const val = invalidate409a(store, decodeURIComponent(inv409aMatch[1]), body.reason, actor);
        await notify('valuation_409a.invalidated', { id: val.id, reason: val.invalidationReason });
        return sendJson(res, 200, { valuation: val });
      }

      // Stock Holdings
      if (method === 'GET' && pathname === '/api/holdings') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, { holdings: store.state.holdings });
      }

      if (method === 'POST' && pathname === '/api/holdings') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const holding = issueStock(store, body, actor);
        await notify('stock.issued', {
          holdingId: holding.id,
          certificateNumber: holding.certificateNumber,
          stakeholderId: holding.stakeholderId,
          shares: holding.shares,
        });
        return sendJson(res, 201, { holding });
      }

      // Option Grants & Vesting
      if (method === 'GET' && pathname === '/api/options') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const asOf = parsedUrl.searchParams.get('asOf') || null;
        const grants = store.state.optionGrants.map((g) => ({
          ...g,
          vestingStatus: calculateVestingStatus(g, asOf),
        }));
        return sendJson(res, 200, { optionPool: getOptionPoolSummary(store), grants });
      }

      if (method === 'POST' && pathname === '/api/options') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const grant = grantOptions(store, body, actor);
        await notify('option.granted', {
          grantId: grant.id,
          grantNumber: grant.grantNumber,
          stakeholderId: grant.stakeholderId,
          totalShares: grant.totalShares,
        });
        return sendJson(res, 201, { grant, vestingStatus: calculateVestingStatus(grant) });
      }

      const optSchedMatch = pathname.match(/^\/api\/options\/([^/]+)\/schedule$/);
      if (method === 'GET' && optSchedMatch) {
        if (!requireAuth(store, req, res, ROLES)) return;
        const grant = store.state.optionGrants.find((g) => g.id === decodeURIComponent(optSchedMatch[1]));
        if (!grant) return sendJson(res, 404, { error: 'Option grant not found', code: 'OPTION_GRANT_NOT_FOUND' });
        const asOf = parsedUrl.searchParams.get('asOf') || null;
        return sendJson(res, 200, {
          grant,
          vestingStatus: calculateVestingStatus(grant, asOf),
          schedule: buildVestingSchedule(grant),
        });
      }

      const optExMatch = pathname.match(/^\/api\/options\/([^/]+)\/exercise$/);
      if (method === 'POST' && optExMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const resEx = exerciseOptions(store, decodeURIComponent(optExMatch[1]), body, actor);
        await notify('option.exercised', {
          grantId: resEx.grant.id,
          holdingId: resEx.holding.id,
          exerciseCostCents: resEx.exerciseCostCents,
        });
        return sendJson(res, 200, resEx);
      }

      const optTermMatch = pathname.match(/^\/api\/options\/([^/]+)\/terminate$/);
      if (method === 'POST' && optTermMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const resTerm = terminateOptionGrant(store, decodeURIComponent(optTermMatch[1]), body, actor);
        await notify('option.terminated', {
          grantId: resTerm.grant.id,
          cancelledReturnedToPool: resTerm.cancelledReturnedToPool,
        });
        return sendJson(res, 200, resTerm);
      }

      // SAFEs, Convertible Notes & Financial Modeling
      if (method === 'GET' && pathname === '/api/convertibles') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const asOf = parsedUrl.searchParams.get('asOf') || null;
        const convertibles = store.state.convertibles.map((c) => ({
          ...c,
          accrued: computeAccruedAmountCents(c, asOf),
        }));
        return sendJson(res, 200, { convertibles });
      }

      if (method === 'POST' && pathname === '/api/convertibles') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const instrument = registerConvertible(store, body, actor);
        await notify('convertible.registered', { id: instrument.id, instrumentType: instrument.instrumentType, principalCents: instrument.principalCents });
        return sendJson(res, 201, { convertible: instrument });
      }

      if (method === 'POST' && pathname === '/api/modeling/lint-round') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintFinancingRound(body));
      }

      if (method === 'POST' && pathname === '/api/modeling/dilution') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal', 'board_member']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const model = modelPricedRound(store, body, actor);
        await notify('model.dilution_completed', { modelId: model.id, roundName: model.roundName, postMoneyTotalShares: model.postMoneyTotalShares });
        return sendJson(res, 200, { model });
      }

      if (method === 'POST' && pathname === '/api/modeling/waterfall') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal', 'board_member']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const waterfall = modelWaterfall(store, body, actor);
        await notify('model.waterfall_completed', { modelId: waterfall.id, exitProceedsCents: waterfall.exitProceedsCents });
        return sendJson(res, 200, { waterfall });
      }

      if (method === 'GET' && pathname === '/api/modeling/snapshots') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, { snapshots: store.state.waterfallSnapshots });
      }

      // Board Consents
      if (method === 'GET' && pathname === '/api/board-consents') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, { boardConsents: store.state.boardConsents });
      }

      if (method === 'POST' && pathname === '/api/board-consents') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal', 'board_member']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const consent = proposeBoardConsent(store, body, actor);
        await notify('board_consent.proposed', { id: consent.id, consentNumber: consent.consentNumber });
        return sendJson(res, 201, { boardConsent: consent });
      }

      const bcVoteMatch = pathname.match(/^\/api\/board-consents\/([^/]+)\/vote$/);
      if (method === 'POST' && bcVoteMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'legal', 'board_member']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const consent = voteBoardConsent(store, decodeURIComponent(bcVoteMatch[1]), body, actor);
        await notify(consent.status === 'adopted' ? 'board_consent.adopted' : 'board_consent.voted', {
          id: consent.id,
          status: consent.status,
        });
        return sendJson(res, 200, { boardConsent: consent });
      }

      // Governance Waivers (Strict SoD)
      if (method === 'GET' && pathname === '/api/waivers') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, { waivers: store.state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const waiver = requestWaiver(store, body, actor);
        await notify('waiver.requested', { id: waiver.id, waiverType: waiver.waiverType });
        return sendJson(res, 201, { waiver });
      }

      const wvrDecideMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/decide$/);
      if (method === 'POST' && wvrDecideMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'legal', 'board_member', 'cfo']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const waiver = decideWaiver(store, decodeURIComponent(wvrDecideMatch[1]), body, actor);
        await notify(`waiver.${waiver.status}`, { id: waiver.id, status: waiver.status });
        return sendJson(res, 200, { waiver });
      }

      // Closing Readiness Gate & Freezes
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const body = await readJsonBody(req);
        const strictFlag = parsedUrl.searchParams.get('strict') === '1' || Boolean(body.strictWarn);
        const result = evaluateClosingGate(store, {
          shareClassId: body.shareClassId || null,
          strictWarn: strictFlag,
          nowIso: body.nowIso || null,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/freeze/workspace') {
        const actor = requireAuth(store, req, res, ['admin', 'legal', 'cfo']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const freeze = setWorkspaceFreeze(store, body.frozen, body.reason, actor);
        await notify('freeze.workspace_updated', freeze);
        return sendJson(res, 200, { workspaceFreeze: freeze });
      }

      const clsFreezeMatch = pathname.match(/^\/api\/freeze\/share-classes\/([^/]+)$/);
      if (method === 'POST' && clsFreezeMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'legal', 'cfo']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const freeze = setClassFreeze(store, decodeURIComponent(clsFreezeMatch[1]), body.frozen, body.reason, actor);
        await notify('freeze.share_class_updated', { shareClassId: decodeURIComponent(clsFreezeMatch[1]), ...freeze });
        return sendJson(res, 200, { classFreeze: freeze });
      }

      // Encrypted Legal Document Vault (AES-256-GCM AAD)
      if (method === 'GET' && pathname === '/api/vault') {
        if (!requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal', 'board_member'])) return;
        return sendJson(res, 200, {
          activeKekVersion: store.state.vaultKeys.activeVersion,
          artifacts: store.state.vaultArtifacts.map(summarizeArtifact),
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const artifact = storeVaultArtifact(store, { ...body, actor });
        await notify('vault.artifact_stored', { id: artifact.id, docType: artifact.docType });
        return sendJson(res, 201, { artifact });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        const actor = requireAuth(store, req, res, ['admin', 'legal']);
        if (!actor) return;
        const result = rotateVaultKey(store, actor);
        await notify('vault.kek_rotated', result);
        return sendJson(res, 200, result);
      }

      const vltDecMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vltDecMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const out = decryptVaultArtifact(store, decodeURIComponent(vltDecMatch[1]), { reason: body.reason, actor });
        return sendJson(res, 200, out);
      }

      const vltShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vltShredMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const out = shredVaultArtifact(store, decodeURIComponent(vltShredMatch[1]), { reason: body.reason, actor });
        await notify('vault.artifact_shredded', { id: out.id });
        return sendJson(res, 200, { artifact: out });
      }

      // Stakeholder Equity Portals Admin
      if (method === 'GET' && pathname === '/api/portals') {
        if (!requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal'])) return;
        const safePortals = store.state.portals.map((p) => ({
          id: p.id,
          slug: p.slug,
          stakeholderId: p.stakeholderId,
          title: p.title,
          active: p.active,
          createdAt: p.createdAt,
        }));
        return sendJson(res, 200, { portals: safePortals, revokedTokenCount: store.state.revokedJtis.length });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const sh = store.state.stakeholders.find((s) => s.id === body.stakeholderId);
        if (!sh) return sendJson(res, 404, { error: 'Stakeholder not found', code: 'STAKEHOLDER_NOT_FOUND' });
        const slug = normalizeSlug(body.slug || `${sh.name}-equity`);
        if (!slug || store.state.portals.some((p) => p.slug === slug)) {
          return sendJson(res, 409, { error: 'Portal slug missing or already exists', code: 'PORTAL_SLUG_CONFLICT' });
        }
        const pin = String(body.pin || '');
        if (pin.length < 4) {
          return sendJson(res, 400, { error: 'Portal PIN (>= 4 characters) is required', code: 'INVALID_PIN' });
        }
        const portal = {
          id: randomId('prt', 5),
          slug,
          stakeholderId: sh.id,
          title: String(body.title || `${sh.name} — Equity Portal`).trim(),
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
          details: { slug, stakeholderId: sh.id },
        });
        store.save();
        return sendJson(res, 201, {
          portal: { id: portal.id, slug: portal.slug, stakeholderId: portal.stakeholderId, title: portal.title, active: portal.active },
          portalUrl: `/portal/${portal.slug}`,
        });
      }

      if (method === 'POST' && pathname === '/api/portals/tokens/revoke') {
        const actor = requireAuth(store, req, res, ['admin', 'legal', 'cfo']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti is required', code: 'JTI_REQUIRED' });
        if (!store.state.revokedJtis.includes(jti)) {
          store.state.revokedJtis.push(jti);
        }
        store.appendAudit({
          action: 'portal.token_revoked',
          actor,
          resourceType: 'portal_token',
          resourceId: jti,
          details: { jti },
        });
        store.save();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Radar, Signing Keys, API Keys & Audit
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(store, req, res, ['admin', 'founder', 'cfo', 'legal', 'board_member']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = runRadarSweep(store, { nowIso: body.nowIso || null, actor });
        await notify('radar.sweep_completed', { healthScore: result.healthScore, alertCount: result.alerts.length });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/radar/alerts') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, {
          alerts: store.state.alerts,
          postureCerts: store.state.postureCerts.slice(-10),
        });
      }

      if (method === 'POST' && pathname === '/api/signing-keys/rotate') {
        const actor = requireAuth(store, req, res, ['admin']);
        if (!actor) return;
        const rotated = store.rotateSigningKey(actor);
        await notify('signing_key.rotated', rotated);
        return sendJson(res, 200, rotated);
      }

      if (method === 'GET' && pathname === '/api/api-keys') {
        if (!requireAuth(store, req, res, ['admin'])) return;
        return sendJson(res, 200, {
          apiKeys: store.state.apiKeys.map((k) => ({
            id: k.id,
            role: k.role,
            name: k.name,
            keyPrefix: k.keyPrefix,
            active: k.active,
            createdAt: k.createdAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        const actor = requireAuth(store, req, res, ['admin']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const role = String(body.role || 'observer');
        if (!ROLES.includes(role)) {
          return sendJson(res, 400, { error: `Invalid role: ${role}`, code: 'INVALID_ROLE' });
        }
        const minted = generateApiKey(role);
        const rec = {
          id: randomId('key', 5),
          role,
          name: String(body.name || `${role} key`).trim(),
          keyPrefix: minted.keyPrefix,
          keyHash: minted.keyHash,
          active: true,
          createdAt: new Date().toISOString(),
        };
        store.state.apiKeys.push(rec);
        store.appendAudit({
          action: 'api_key.created',
          actor,
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { role, keyPrefix: rec.keyPrefix },
        });
        store.save();
        return sendJson(res, 201, { id: rec.id, role, name: rec.name, apiKey: minted.rawKey, keyPrefix: rec.keyPrefix });
      }

      if (method === 'POST' && pathname === '/api/security/scan-secrets') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const body = await readJsonBody(req);
        const findings = scanSecretsInText(body.text || '');
        return sendJson(res, 200, { clean: findings.length === 0, findingsCount: findings.length, findings });
      }

      if (method === 'GET' && pathname === '/api/audit') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const limit = Math.min(200, Math.max(1, Number(parsedUrl.searchParams.get('limit') || 50)));
        const chain = store.verifyAuditChain();
        return sendJson(res, 200, {
          verification: chain,
          entries: store.state.auditLog.slice(-limit).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        if (!requireAuth(store, req, res, ROLES)) return;
        return sendJson(res, 200, store.verifyAuditChain());
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        if (!requireAuth(store, req, res, ['admin', 'cfo', 'legal'])) return;
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            format: w.format,
            active: w.active,
            rotatedAt: w.rotatedAt,
            createdAt: w.createdAt,
          })),
          deliveries: store.state.webhookDeliveries.slice(-50).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(store, req, res, ['admin', 'cfo', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const hook = registerWebhook(store, {
          ...body,
          allowLocalhost: allowLocalhostWebhooks && Boolean(body.allowLocalhost),
          actor,
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'cfo', 'legal']);
        if (!actor) return;
        const out = rotateWebhookSecret(store, decodeURIComponent(whRotMatch[1]), actor);
        return sendJson(res, 200, out);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(store, req, res, ['admin', 'cfo', 'legal']);
        if (!actor) return;
        const replayed = await replayDelivery(store, decodeURIComponent(whReplayMatch[1]), actor);
        return sendJson(res, 200, { delivery: replayed });
      }

      // Exports (Raw UTF-8 BOM CSV & A4 Due Diligence Pack HTML)
      if (method === 'GET' && pathname === '/api/exports/cap-table.csv') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const buf = exportCapTableCsv(store, parsedUrl.searchParams.get('asOf') || null);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="capforge-cap-table.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/vesting-ledger.csv') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const buf = exportVestingLedgerCsv(store, parsedUrl.searchParams.get('asOf') || null);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="capforge-vesting-ledger.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/convertibles.csv') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const buf = exportConvertiblesCsv(store, parsedUrl.searchParams.get('asOf') || null);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="capforge-convertibles.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-log.csv') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const buf = exportAuditCsv(store);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="capforge-audit-log.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/due-diligence-pack.html') {
        if (!requireAuth(store, req, res, ROLES)) return;
        const html = renderDueDiligencePackHtml(store, parsedUrl.searchParams.get('asOf') || null);
        return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
      }

      return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND', path: pathname });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  });

  server.on('close', () => sse.closeAll());

  return { server, store, sse, demoInfo };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4061);
  const storePath = process.env.CAPFORGE_STORE || path.join(__dirname, '..', 'data', 'capforge-state.json');
  const allowLocalhostWebhooks = process.env.CAPFORGE_ALLOW_LOCALHOST_WEBHOOKS === '1';
  const { server, demoInfo } = createCapForgeServer({ storePath, allowLocalhostWebhooks, seed: true });
  server.listen(port, '127.0.0.1', () => {
    console.log(`[CapForge] Listening on http://127.0.0.1:${port}`);
    if (demoInfo && demoInfo.seeded) {
      console.log(`[CapForge] Demo Admin Key: ${demoInfo.credentials.admin}`);
      console.log(`[CapForge] Demo Stakeholder Portal: http://127.0.0.1:${port}/portal/${demoInfo.demoPortal.slug} (PIN: ${demoInfo.demoPortal.pin})`);
    }
  });
}

module.exports = { createCapForgeServer };
