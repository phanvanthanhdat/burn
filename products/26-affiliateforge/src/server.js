'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicJsonStore } = require('./store');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  hashPin,
  verifyPin,
  generateApiKey,
  signToken,
  verifyToken,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const { SseHub } = require('./sse-hub');
const { recordClick, attributeLead } = require('./attribution-engine');
const { resolvePartnerTier, recordConversion, matureCommissions, recordRefund, resolveFraudAlert } = require('./commission-engine');
const {
  verifyLedgerChain,
  getPartnerBalance,
  previewPayoutBatch,
  createPayoutBatch,
  settlePayoutBatch,
  voidPayoutBatch,
  postManualAdjustment
} = require('./ledger-engine');
const { dispatchWebhookEvent, rotateWebhookSecret } = require('./webhook-engine');
const { computeAnalytics } = require('./analytics-engine');
const {
  exportCommissionsCsv,
  exportPayoutBatchCsv,
  exportAuditCsv,
  renderExecutiveReportHtml,
  renderPartnerStatementHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8');
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', (err) => reject(err));
  });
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

function sendText(res, statusCode, contentType, body, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    ...extraHeaders
  });
  res.end(body);
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (fwd) return String(fwd).split(',')[0].trim();
  return req.socket && req.socket.remoteAddress ? String(req.socket.remoteAddress) : '127.0.0.1';
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
  const qKey = urlObj.searchParams.get('apiKey');
  if (qKey) return qKey.trim();
  return null;
}

function createAffiliateForgeServer(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.join(__dirname, '..', 'data', 'affiliateforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicJsonStore(dataFile, () =>
    createInitialState({
      adminApiKey: options.adminApiKey,
      signingSecret: options.signingSecret,
      skipDemoActivity: Boolean(options.skipDemoActivity)
    })
  );
  const state = store.load();
  const sseHub = new SseHub();

  function saveState() {
    store.save();
  }

  function authenticate(req, urlObj, allowedRoles = ['admin', 'manager', 'tracker', 'observer']) {
    const rawKey = extractApiKey(req, urlObj);
    if (!rawKey) {
      throw Object.assign(new Error('Missing API key'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    const hash = sha256Hex(rawKey);
    const keyRec = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
    if (!keyRec) {
      throw Object.assign(new Error('Invalid or revoked API key'), { statusCode: 401, code: 'INVALID_API_KEY' });
    }
    if (!allowedRoles.includes(keyRec.role)) {
      throw Object.assign(new Error(`Role '${keyRec.role}' is not permitted for this endpoint`), {
        statusCode: 403,
        code: 'FORBIDDEN_ROLE'
      });
    }
    return keyRec;
  }

  function assertProgramScope(authKey, programId) {
    if (!authKey || !Array.isArray(authKey.allowedProgramIds) || authKey.allowedProgramIds.length === 0) return;
    if (programId && !authKey.allowedProgramIds.includes(programId)) {
      throw Object.assign(new Error('API key is not scoped to access this program'), {
        statusCode: 403,
        code: 'PROGRAM_SCOPE_FORBIDDEN'
      });
    }
  }

  function filterByProgramScope(authKey, items, field = 'programId') {
    if (!authKey || !Array.isArray(authKey.allowedProgramIds) || authKey.allowedProgramIds.length === 0) {
      return items;
    }
    const allow = new Set(authKey.allowedProgramIds);
    return items.filter((it) => allow.has(it[field]));
  }

  function authenticatePortal(req, urlObj) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : urlObj.searchParams.get('token');
    const verified = verifyToken(token, state.meta.signingSecret, state.revokedJtis);
    if (!verified.valid) {
      throw Object.assign(new Error(verified.error || 'Invalid partner portal token'), {
        statusCode: 401,
        code: verified.code || 'PORTAL_TOKEN_INVALID'
      });
    }
    if (verified.payload.scope !== 'partner_portal' || !verified.payload.partnerId) {
      throw Object.assign(new Error('Token scope does not grant Partner Portal access'), {
        statusCode: 403,
        code: 'INVALID_PORTAL_SCOPE'
      });
    }
    const partner = state.partners.find((p) => p.id === verified.payload.partnerId);
    if (!partner) {
      throw Object.assign(new Error('Partner account not found'), { statusCode: 404, code: 'PARTNER_NOT_FOUND' });
    }
    return { partner, tokenPayload: verified.payload };
  }

  function enforcePortalPin(req, urlObj, partner) {
    if (!partner.portalPinHash) return;
    const pin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '';
    if (!verifyPin(pin, partner.portalPinHash)) {
      throw Object.assign(new Error('Partner Portal PIN required or invalid'), {
        statusCode: 403,
        code: 'PORTAL_PIN_REQUIRED',
        pinRequired: true
      });
    }
  }

  function sanitizePartnerForAdmin(partner) {
    const program = state.programs.find((p) => p.id === partner.programId);
    const currency = (program && program.currency) || 'USD';
    const balance = getPartnerBalance(state, partner.id, currency);
    const tier = program ? resolvePartnerTier(program, partner, state) : { tierName: partner.tierName || 'Standard' };
    const { portalPinHash, ...rest } = partner;
    return {
      ...rest,
      hasPortalPin: Boolean(portalPinHash),
      tier,
      balance
    };
  }

  function sanitizeWebhook(wh) {
    return {
      id: wh.id,
      programId: wh.programId,
      name: wh.name,
      url: wh.url,
      events: wh.events,
      enabled: wh.enabled,
      secretPrefix: wh.secret ? `${wh.secret.slice(0, 12)}...` : null,
      hasPreviousSecret: Boolean(wh.previousSecret && wh.previousSecretExpiresAt && new Date(wh.previousSecretExpiresAt).getTime() > Date.now()),
      previousSecretExpiresAt: wh.previousSecretExpiresAt || null,
      lastStatus: wh.lastStatus,
      lastDeliveryAt: wh.lastDeliveryAt,
      createdAt: wh.createdAt
    };
  }

  function emitEvent(eventName, payload, programId = null) {
    sseHub.broadcast(eventName, payload, programId);
    // Fire outbound webhooks asynchronously (non-blocking)
    dispatchWebhookEvent(state, eventName, payload, {
      programId,
      allowLocalhostWebhooks
    })
      .then(() => saveState())
      .catch(() => {});
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    // CORS headers for public tracker/widget endpoints
    if (pathname.startsWith('/api/track/') || pathname.startsWith('/widget/') || pathname.startsWith('/api/public/')) {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key');
      if (method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
    }

    try {
      // --- STATIC UI & WIDGET ---
      if (method === 'GET' && pathname === '/') {
        const html = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'));
        return sendText(res, 200, MIME_TYPES['.html'], html);
      }
      if (method === 'GET' && pathname === '/portal') {
        const html = fs.readFileSync(path.join(PUBLIC_DIR, 'portal.html'));
        return sendText(res, 200, MIME_TYPES['.html'], html);
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        const fp = path.join(PUBLIC_DIR, pathname.slice(1));
        const ext = path.extname(fp);
        return sendText(res, 200, MIME_TYPES[ext] || 'application/octet-stream', fs.readFileSync(fp));
      }

      // Dynamic 1-Line Embeddable Attribution Tracker Widget: /widget/:programKey.js
      const widgetMatch = method === 'GET' && pathname.match(/^\/widget\/([a-zA-Z0-9_-]+)\.js$/);
      if (widgetMatch) {
        const programKey = widgetMatch[1];
        const prog = state.programs.find((p) => p.key === programKey || p.id === programKey);
        if (!prog) {
          return sendText(res, 404, 'application/javascript; charset=utf-8', '/* AffiliateForge: program not found */');
        }
        const rawScript = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const configBanner = `window.__AFFILIATEFORGE_CONFIG__ = ${JSON.stringify({
          programId: prog.id,
          programKey: prog.key,
          cookieWindowDays: prog.cookieWindowDays || 60
        })};\n`;
        return sendText(res, 200, 'application/javascript; charset=utf-8', configBanner + rawScript, {
          'Cache-Control': 'public, max-age=60'
        });
      }

      // Public Referral Redirect: GET /r/:code
      const redirMatch = method === 'GET' && pathname.match(/^\/r\/([a-zA-Z0-9_-]+)$/);
      if (redirMatch) {
        const code = redirMatch[1];
        const result = recordClick(
          state,
          {
            code,
            subId: urlObj.searchParams.get('subid') || urlObj.searchParams.get('subId') || null,
            utmSource: urlObj.searchParams.get('utm_source') || null,
            utmMedium: urlObj.searchParams.get('utm_medium') || null,
            utmCampaign: urlObj.searchParams.get('utm_campaign') || null,
            referrerUrl: req.headers.referer || null,
            userAgent: req.headers['user-agent'] || '',
            ip: getClientIp(req)
          },
          state.meta.signingSecret
        );
        saveState();
        sseHub.broadcast('click.recorded', { clickId: result.click.id, partnerId: result.partner.id, isBot: result.click.isBot }, result.program.id);

        const targetUrl = new URL(result.redirectUrl);
        targetUrl.searchParams.set('via', result.partner.code);
        if (result.click.subId) targetUrl.searchParams.set('subid', result.click.subId);

        res.writeHead(302, {
          Location: targetUrl.toString(),
          'Set-Cookie': `af_ref=${result.referralToken}; Path=/; Max-Age=${result.cookieMaxAgeSec}; SameSite=Lax; HttpOnly`,
          'Cache-Control': 'no-store'
        });
        res.end();
        return;
      }

      // Health & Prometheus Metrics
      if (method === 'GET' && pathname === '/api/health') {
        const ledgerCheck = verifyLedgerChain(state.ledgerEntries || []);
        const auditCheck = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          ok: true,
          product: 'AffiliateForge',
          version: state.meta.version,
          programs: state.programs.length,
          partners: state.partners.length,
          ledgerValid: ledgerCheck.valid,
          trialBalanceDriftCents: ledgerCheck.valid ? ledgerCheck.trialBalance.driftCents : null,
          auditValid: auditCheck.valid,
          ts: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', renderPrometheusMetrics(state));
      }

      // --- PUBLIC TRACKING & PARTNER APPLICATION ---
      if (method === 'POST' && pathname === '/api/track/click') {
        const body = await readJsonBody(req);
        const result = recordClick(
          state,
          {
            ...body,
            userAgent: body.userAgent || req.headers['user-agent'] || '',
            ip: body.ip || getClientIp(req)
          },
          state.meta.signingSecret
        );
        saveState();
        sseHub.broadcast('click.recorded', { clickId: result.click.id, partnerId: result.partner.id, isBot: result.click.isBot }, result.program.id);
        return sendJson(res, 201, {
          ok: true,
          click: result.click,
          referralToken: result.referralToken,
          cookieMaxAgeSec: result.cookieMaxAgeSec,
          redirectUrl: result.redirectUrl
        });
      }

      if (method === 'POST' && pathname === '/api/track/lead') {
        const body = await readJsonBody(req);
        const result = attributeLead(
          state,
          {
            ...body,
            ip: body.ip || getClientIp(req)
          },
          state.meta.signingSecret
        );
        saveState();
        sseHub.broadcast('referral.attributed', { referralId: result.referral.id, partnerId: result.partner.id, source: result.referral.attributionSource }, result.program.id);
        return sendJson(res, 201, {
          ok: true,
          referral: result.referral,
          attributionLocked: result.locked,
          reattributed: result.reattributed,
          fraud: result.fraud
        });
      }

      if (method === 'POST' && pathname === '/api/public/partners/apply') {
        const body = await readJsonBody(req);
        const program = state.programs.find((p) => p.id === body.programId || p.key === body.programKey);
        if (!program || program.status !== 'active') {
          throw Object.assign(new Error('Active affiliate program not found'), { statusCode: 404, code: 'PROGRAM_NOT_FOUND' });
        }
        if (!body.name || !body.email) {
          throw Object.assign(new Error('name and email are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
        }
        const desiredCode = String(body.code || body.name.replace(/[^a-zA-Z0-9]/g, '').slice(0, 10) + crypto.randomBytes(2).toString('hex')).toUpperCase();
        if (state.partners.some((p) => p.programId === program.id && p.code.toUpperCase() === desiredCode)) {
          throw Object.assign(new Error('Partner referral code already taken'), { statusCode: 409, code: 'CODE_TAKEN' });
        }
        const signupIpHash = sha256Hex(String(body.ip || getClientIp(req)).trim());
        const partner = {
          id: randomId('prt'),
          programId: program.id,
          name: String(body.name).trim(),
          email: String(body.email).trim().toLowerCase(),
          company: String(body.company || '').trim(),
          code: desiredCode,
          customSlugs: [],
          promoCodes: [],
          status: 'pending',
          tierName: (program.tiers && program.tiers[0] && program.tiers[0].name) || 'Standard',
          pinnedTierName: null,
          parentPartnerId: body.parentPartnerId || null,
          payoutMethod: body.payoutMethod || 'wise',
          payoutDestination: body.payoutDestination || String(body.email).trim().toLowerCase(),
          taxId: body.taxId || null,
          portalPinHash: null,
          signupIpHash,
          knownIpHashes: [signupIpHash],
          knownFingerprints: body.fingerprint ? [String(body.fingerprint)] : [],
          createdAt: new Date().toISOString()
        };
        state.partners.push(partner);
        appendAudit(state, {
          programId: program.id,
          actor: `applicant:${partner.email}`,
          action: 'partner.applied',
          resourceType: 'partner',
          resourceId: partner.id,
          details: { code: partner.code }
        });
        saveState();
        return sendJson(res, 201, {
          ok: true,
          partner: { id: partner.id, name: partner.name, code: partner.code, status: partner.status, programId: partner.programId }
        });
      }

      // --- ZERO-LEAKAGE PARTNER PORTAL (/api/portal/*) ---
      if (method === 'POST' && pathname === '/api/portal/verify-pin') {
        const { partner } = authenticatePortal(req, urlObj);
        const body = await readJsonBody(req);
        if (!partner.portalPinHash) {
          return sendJson(res, 200, { ok: true, pinRequired: false });
        }
        const ok = verifyPin(body.pin, partner.portalPinHash);
        if (!ok) {
          return sendJson(res, 403, { ok: false, code: 'INVALID_PIN', error: 'Incorrect Partner Portal PIN' });
        }
        return sendJson(res, 200, { ok: true, verified: true });
      }

      if (method === 'GET' && pathname === '/api/portal/me') {
        const { partner } = authenticatePortal(req, urlObj);
        enforcePortalPin(req, urlObj, partner);
        const program = state.programs.find((p) => p.id === partner.programId);
        const currency = (program && program.currency) || 'USD';
        const balance = getPartnerBalance(state, partner.id, currency);
        const tier = program ? resolvePartnerTier(program, partner, state) : { tierName: partner.tierName };

        const myClicks = state.clicks.filter((c) => c.partnerId === partner.id && !c.isBot);
        const myReferrals = state.referrals
          .filter((r) => r.partnerId === partner.id)
          .map((r) => ({
            id: r.id,
            status: r.status,
            attributionSource: r.attributionSource,
            subId: r.subId,
            couponCode: r.couponCode,
            conversionCount: r.conversionCount,
            // Mask customer email for privacy in partner portal
            customerLabel: r.customerName || (r.customerEmail ? r.customerEmail.replace(/(^.).*(@.*$)/, '$1***$2') : 'Referred Customer'),
            createdAt: r.createdAt
          }));

        const myCommissions = state.commissions
          .filter((c) => c.partnerId === partner.id && c.status !== 'quarantined')
          .map((c) => ({
            id: c.id,
            kind: c.kind,
            tierName: c.tierName,
            externalOrderId: c.externalOrderId,
            grossRevenueCents: c.grossRevenueCents,
            amountCents: c.amountCents,
            clawedBackCents: c.clawedBackCents,
            currency: c.currency,
            status: c.status,
            availableAt: c.availableAt,
            paidAt: c.paidAt,
            createdAt: c.createdAt
          }));

        const myPayouts = [];
        for (const b of state.payoutBatches || []) {
          const item = (b.items || []).find((it) => it.partnerId === partner.id);
          if (item) {
            myPayouts.push({
              batchId: b.id,
              status: b.status,
              amountCents: item.amountCents,
              currency: item.currency,
              payoutMethod: item.payoutMethod,
              externalTransferId: item.externalTransferId,
              createdAt: b.createdAt,
              paidAt: b.paidAt
            });
          }
        }

        const totalEarned = Math.max(0, balance.pendingCents + balance.accruedCents - balance.clawedBackCents);
        return sendJson(res, 200, {
          ok: true,
          partner: {
            id: partner.id,
            name: partner.name,
            email: partner.email,
            company: partner.company,
            code: partner.code,
            promoCodes: partner.promoCodes || [],
            status: partner.status,
            payoutMethod: partner.payoutMethod,
            payoutDestination: partner.payoutDestination,
            taxId: partner.taxId
          },
          program: program
            ? {
                id: program.id,
                name: program.name,
                currency: program.currency,
                cookieWindowDays: program.cookieWindowDays,
                holdbackDays: program.holdbackDays,
                minPayoutCents: program.minPayoutCents,
                recurringMonths: program.recurringMonths,
                landingUrl: program.landingUrl
              }
            : null,
          tier,
          balance,
          stats: {
            humanClicks: myClicks.length,
            referralsCount: myReferrals.length,
            convertedCustomers: myReferrals.filter((r) => r.status === 'converted').length,
            epcCents: myClicks.length > 0 ? Math.round(totalEarned / myClicks.length) : 0
          },
          referrals: myReferrals,
          commissions: myCommissions,
          payouts: myPayouts
        });
      }

      if (method === 'PATCH' && pathname === '/api/portal/payout-settings') {
        const { partner } = authenticatePortal(req, urlObj);
        enforcePortalPin(req, urlObj, partner);
        const body = await readJsonBody(req);
        if (body.payoutMethod) partner.payoutMethod = String(body.payoutMethod).slice(0, 40);
        if (body.payoutDestination) partner.payoutDestination = String(body.payoutDestination).slice(0, 160);
        if (body.taxId !== undefined) partner.taxId = body.taxId ? String(body.taxId).slice(0, 64) : null;
        appendAudit(state, {
          programId: partner.programId,
          actor: `partner:${partner.id}`,
          action: 'partner.payout_settings_updated',
          resourceType: 'partner',
          resourceId: partner.id,
          details: { payoutMethod: partner.payoutMethod }
        });
        saveState();
        return sendJson(res, 200, {
          ok: true,
          payoutMethod: partner.payoutMethod,
          payoutDestination: partner.payoutDestination,
          taxId: partner.taxId
        });
      }

      if (method === 'GET' && pathname === '/api/portal/statement.html') {
        const { partner } = authenticatePortal(req, urlObj);
        enforcePortalPin(req, urlObj, partner);
        return sendText(res, 200, MIME_TYPES['.html'], renderPartnerStatementHtml(state, partner.id));
      }

      // --- SSE STREAM ---
      if (method === 'GET' && pathname === '/api/stream') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        if (programId) assertProgramScope(authKey, programId);
        sseHub.addClient(res, { programId });
        return;
      }

      // --- ANALYTICS ---
      if (method === 'GET' && pathname === '/api/analytics') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        if (programId) assertProgramScope(authKey, programId);
        const effectiveProgramId =
          programId || (Array.isArray(authKey.allowedProgramIds) && authKey.allowedProgramIds.length === 1 ? authKey.allowedProgramIds[0] : null);
        return sendJson(res, 200, { ok: true, analytics: computeAnalytics(state, { programId: effectiveProgramId }) });
      }

      // --- PROGRAMS ---
      if (method === 'GET' && pathname === '/api/programs') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'tracker', 'observer']);
        const items = filterByProgramScope(authKey, state.programs, 'id');
        return sendJson(res, 200, { ok: true, programs: items });
      }

      if (method === 'POST' && pathname === '/api/programs') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager']);
        const body = await readJsonBody(req);
        if (!body.name || !body.landingUrl) {
          throw Object.assign(new Error('name and landingUrl are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
        }
        const key = String(body.key || body.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')).slice(0, 48);
        if (state.programs.some((p) => p.key === key)) {
          throw Object.assign(new Error('Program key already exists'), { statusCode: 409, code: 'PROGRAM_KEY_EXISTS' });
        }
        const prog = {
          id: randomId('prog'),
          key,
          name: String(body.name).trim(),
          landingUrl: String(body.landingUrl).trim(),
          currency: String(body.currency || 'USD').toUpperCase(),
          status: body.status === 'paused' ? 'paused' : 'active',
          commissionType: body.commissionType === 'flat' ? 'flat' : 'percentage',
          defaultCommissionBps: Number(body.defaultCommissionBps ?? 2500),
          defaultFlatCents: Number(body.defaultFlatCents ?? 0),
          recurringMonths: Number(body.recurringMonths ?? 12),
          cookieWindowDays: Math.max(1, Number(body.cookieWindowDays ?? 60)),
          holdbackDays: Math.max(0, Number(body.holdbackDays ?? 30)),
          minPayoutCents: Math.max(100, Number(body.minPayoutCents ?? 5000)),
          attributionModel: body.attributionModel === 'last_touch' ? 'last_touch' : 'first_touch',
          tier2OverrideBps: Math.max(0, Number(body.tier2OverrideBps ?? 0)),
          tiers: Array.isArray(body.tiers) && body.tiers.length > 0 ? body.tiers : [],
          fraudSettings: {
            blockSelfReferral: true,
            blockSameCorporateDomain: true,
            blockSameIp: true,
            blockDisposableEmail: true,
            minClickToConvertSec: 2,
            maxIpVelocityPerHour: 15,
            quarantineThreshold: 60,
            reviewThreshold: 30,
            ...(body.fraudSettings || {})
          },
          createdAt: new Date().toISOString()
        };
        state.programs.push(prog);
        appendAudit(state, {
          programId: prog.id,
          actor: authKey.name,
          action: 'program.created',
          resourceType: 'program',
          resourceId: prog.id,
          details: { key: prog.key, commissionType: prog.commissionType }
        });
        saveState();
        return sendJson(res, 201, { ok: true, program: prog });
      }

      const progIdMatch = pathname.match(/^\/api\/programs\/([a-zA-Z0-9_-]+)$/);
      if (progIdMatch) {
        const progId = progIdMatch[1];
        const prog = state.programs.find((p) => p.id === progId);
        if (!prog) throw Object.assign(new Error('Program not found'), { statusCode: 404, code: 'PROGRAM_NOT_FOUND' });

        if (method === 'GET') {
          const authKey = authenticate(req, urlObj, ['admin', 'manager', 'tracker', 'observer']);
          assertProgramScope(authKey, prog.id);
          return sendJson(res, 200, { ok: true, program: prog });
        }
        if (method === 'PATCH') {
          const authKey = authenticate(req, urlObj, ['admin', 'manager']);
          assertProgramScope(authKey, prog.id);
          const body = await readJsonBody(req);
          const updatable = [
            'name',
            'landingUrl',
            'status',
            'commissionType',
            'defaultCommissionBps',
            'defaultFlatCents',
            'recurringMonths',
            'cookieWindowDays',
            'holdbackDays',
            'minPayoutCents',
            'attributionModel',
            'tier2OverrideBps',
            'tiers'
          ];
          for (const field of updatable) {
            if (body[field] !== undefined) prog[field] = body[field];
          }
          if (body.fraudSettings && typeof body.fraudSettings === 'object') {
            prog.fraudSettings = { ...(prog.fraudSettings || {}), ...body.fraudSettings };
          }
          appendAudit(state, {
            programId: prog.id,
            actor: authKey.name,
            action: 'program.updated',
            resourceType: 'program',
            resourceId: prog.id,
            details: Object.keys(body)
          });
          saveState();
          return sendJson(res, 200, { ok: true, program: prog });
        }
      }

      // --- PARTNERS ---
      if (method === 'GET' && pathname === '/api/partners') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        const status = urlObj.searchParams.get('status') || null;
        if (programId) assertProgramScope(authKey, programId);
        let list = filterByProgramScope(authKey, state.partners);
        if (programId) list = list.filter((p) => p.programId === programId);
        if (status) list = list.filter((p) => p.status === status);
        return sendJson(res, 200, { ok: true, partners: list.map(sanitizePartnerForAdmin) });
      }

      if (method === 'POST' && pathname === '/api/partners') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager']);
        const body = await readJsonBody(req);
        const program = state.programs.find((p) => p.id === body.programId);
        if (!program) throw Object.assign(new Error('Program not found'), { statusCode: 404, code: 'PROGRAM_NOT_FOUND' });
        assertProgramScope(authKey, program.id);
        if (!body.name || !body.email) {
          throw Object.assign(new Error('name and email are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
        }
        const code = String(body.code || body.name.replace(/[^a-zA-Z0-9]/g, '').slice(0, 10) + crypto.randomBytes(2).toString('hex')).toUpperCase();
        if (state.partners.some((p) => p.programId === program.id && p.code.toUpperCase() === code)) {
          throw Object.assign(new Error('Partner code already exists in program'), { statusCode: 409, code: 'CODE_TAKEN' });
        }
        const signupIpHash = body.signupIp ? sha256Hex(String(body.signupIp).trim()) : null;
        const partner = {
          id: randomId('prt'),
          programId: program.id,
          name: String(body.name).trim(),
          email: String(body.email).trim().toLowerCase(),
          company: String(body.company || '').trim(),
          code,
          customSlugs: Array.isArray(body.customSlugs) ? body.customSlugs.map(String) : [],
          promoCodes: Array.isArray(body.promoCodes) ? body.promoCodes.map((c) => String(c).toUpperCase()) : [],
          status: body.status || 'active',
          tierName: (program.tiers && program.tiers[0] && program.tiers[0].name) || 'Standard',
          pinnedTierName: body.pinnedTierName || null,
          parentPartnerId: body.parentPartnerId || null,
          payoutMethod: body.payoutMethod || 'wise',
          payoutDestination: body.payoutDestination || String(body.email).trim().toLowerCase(),
          taxId: body.taxId || null,
          portalPinHash: body.portalPin ? hashPin(body.portalPin) : null,
          signupIpHash,
          knownIpHashes: signupIpHash ? [signupIpHash] : [],
          knownFingerprints: Array.isArray(body.knownFingerprints) ? body.knownFingerprints : [],
          createdAt: new Date().toISOString()
        };
        state.partners.push(partner);
        appendAudit(state, {
          programId: program.id,
          actor: authKey.name,
          action: 'partner.created',
          resourceType: 'partner',
          resourceId: partner.id,
          details: { code: partner.code, status: partner.status }
        });
        saveState();
        emitEvent('partner.created', { partnerId: partner.id, code: partner.code, status: partner.status }, program.id);
        return sendJson(res, 201, { ok: true, partner: sanitizePartnerForAdmin(partner) });
      }

      const partnerPortalLinkMatch = method === 'POST' && pathname.match(/^\/api\/partners\/([a-zA-Z0-9_-]+)\/portal-link$/);
      if (partnerPortalLinkMatch) {
        const authKey = authenticate(req, urlObj, ['admin', 'manager']);
        const partner = state.partners.find((p) => p.id === partnerPortalLinkMatch[1]);
        if (!partner) throw Object.assign(new Error('Partner not found'), { statusCode: 404, code: 'PARTNER_NOT_FOUND' });
        assertProgramScope(authKey, partner.programId);
        const body = await readJsonBody(req);
        const ttlDays = Math.max(1, Math.min(365, Number(body.ttlDays || 30)));
        const signed = signToken(
          {
            scope: 'partner_portal',
            partnerId: partner.id,
            programId: partner.programId
          },
          state.meta.signingSecret,
          ttlDays * 86400
        );
        appendAudit(state, {
          programId: partner.programId,
          actor: authKey.name,
          action: 'partner.portal_link_issued',
          resourceType: 'partner',
          resourceId: partner.id,
          details: { jti: signed.payload.jti, ttlDays }
        });
        saveState();
        return sendJson(res, 201, {
          ok: true,
          token: signed.token,
          jti: signed.payload.jti,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          portalPath: `/portal?token=${encodeURIComponent(signed.token)}`,
          pinRequired: Boolean(partner.portalPinHash)
        });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager']);
        const body = await readJsonBody(req);
        if (!body.jti) throw Object.assign(new Error('jti is required'), { statusCode: 400, code: 'JTI_REQUIRED' });
        if (!state.revokedJtis.includes(body.jti)) {
          state.revokedJtis.push(String(body.jti));
        }
        appendAudit(state, {
          actor: authKey.name,
          action: 'portal.token_revoked',
          resourceType: 'portal_token',
          resourceId: String(body.jti),
          details: {}
        });
        saveState();
        return sendJson(res, 200, { ok: true, revokedJti: String(body.jti) });
      }

      const partnerStmtMatch = method === 'GET' && pathname.match(/^\/api\/partners\/([a-zA-Z0-9_-]+)\/statement\.html$/);
      if (partnerStmtMatch) {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const partner = state.partners.find((p) => p.id === partnerStmtMatch[1]);
        if (!partner) throw Object.assign(new Error('Partner not found'), { statusCode: 404, code: 'PARTNER_NOT_FOUND' });
        assertProgramScope(authKey, partner.programId);
        return sendText(res, 200, MIME_TYPES['.html'], renderPartnerStatementHtml(state, partner.id));
      }

      const partnerIdMatch = pathname.match(/^\/api\/partners\/([a-zA-Z0-9_-]+)$/);
      if (partnerIdMatch) {
        const partner = state.partners.find((p) => p.id === partnerIdMatch[1]);
        if (!partner) throw Object.assign(new Error('Partner not found'), { statusCode: 404, code: 'PARTNER_NOT_FOUND' });

        if (method === 'GET') {
          const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
          assertProgramScope(authKey, partner.programId);
          return sendJson(res, 200, { ok: true, partner: sanitizePartnerForAdmin(partner) });
        }
        if (method === 'PATCH') {
          const authKey = authenticate(req, urlObj, ['admin', 'manager']);
          assertProgramScope(authKey, partner.programId);
          const body = await readJsonBody(req);
          const prevStatus = partner.status;
          if (body.name !== undefined) partner.name = String(body.name).trim();
          if (body.company !== undefined) partner.company = String(body.company).trim();
          if (body.status !== undefined && ['pending', 'active', 'suspended', 'rejected'].includes(body.status)) {
            partner.status = body.status;
          }
          if (Array.isArray(body.promoCodes)) {
            partner.promoCodes = body.promoCodes.map((c) => String(c).trim().toUpperCase()).filter(Boolean);
          }
          if (Array.isArray(body.customSlugs)) {
            partner.customSlugs = body.customSlugs.map((s) => String(s).trim().toLowerCase()).filter(Boolean);
          }
          if (body.pinnedTierName !== undefined) partner.pinnedTierName = body.pinnedTierName || null;
          if (body.payoutMethod !== undefined) partner.payoutMethod = String(body.payoutMethod);
          if (body.payoutDestination !== undefined) partner.payoutDestination = String(body.payoutDestination);
          if (body.taxId !== undefined) partner.taxId = body.taxId || null;
          if (body.portalPin !== undefined) {
            partner.portalPinHash = body.portalPin ? hashPin(body.portalPin) : null;
          }
          appendAudit(state, {
            programId: partner.programId,
            actor: authKey.name,
            action: 'partner.updated',
            resourceType: 'partner',
            resourceId: partner.id,
            details: { prevStatus, newStatus: partner.status }
          });
          saveState();
          if (prevStatus !== 'active' && partner.status === 'active') {
            emitEvent('partner.approved', { partnerId: partner.id, code: partner.code }, partner.programId);
          }
          return sendJson(res, 200, { ok: true, partner: sanitizePartnerForAdmin(partner) });
        }
      }

      // --- CLICKS, REFERRALS, CONVERSIONS & REFUNDS ---
      if (method === 'GET' && pathname === '/api/clicks') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        if (programId) assertProgramScope(authKey, programId);
        let list = filterByProgramScope(authKey, state.clicks);
        if (programId) list = list.filter((c) => c.programId === programId);
        return sendJson(res, 200, { ok: true, clicks: list.slice(-200).reverse() });
      }

      if (method === 'GET' && pathname === '/api/referrals') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        if (programId) assertProgramScope(authKey, programId);
        let list = filterByProgramScope(authKey, state.referrals);
        if (programId) list = list.filter((r) => r.programId === programId);
        return sendJson(res, 200, { ok: true, referrals: list.slice().reverse() });
      }

      if (method === 'GET' && pathname === '/api/conversions') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        if (programId) assertProgramScope(authKey, programId);
        let list = filterByProgramScope(authKey, state.conversions);
        if (programId) list = list.filter((c) => c.programId === programId);
        return sendJson(res, 200, { ok: true, conversions: list.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/conversions') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'tracker']);
        const body = await readJsonBody(req);
        if (body.programId) assertProgramScope(authKey, body.programId);
        const result = recordConversion(state, body, state.meta.signingSecret);
        assertProgramScope(authKey, result.conversion.programId);
        if (!result.idempotentReplay) {
          appendAudit(state, {
            programId: result.conversion.programId,
            actor: authKey.name,
            action: 'conversion.recorded',
            resourceType: 'conversion',
            resourceId: result.conversion.id,
            details: {
              externalOrderId: result.conversion.externalOrderId,
              amountCents: result.conversion.amountCents,
              commissionsCreated: result.commissions.length,
              fraudDecision: result.conversion.fraudDecision
            }
          });
          saveState();
          emitEvent('conversion.created', {
            conversionId: result.conversion.id,
            partnerId: result.conversion.partnerId,
            amountCents: result.conversion.amountCents,
            commissions: result.commissions.map((c) => ({ id: c.id, amountCents: c.amountCents, status: c.status, kind: c.kind }))
          }, result.conversion.programId);
          for (const alert of result.fraudAlerts) {
            emitEvent('fraud.flagged', {
              alertId: alert.id,
              partnerId: alert.partnerId,
              riskScore: alert.riskScore,
              decision: alert.decision
            }, alert.programId);
          }
        }
        return sendJson(res, result.idempotentReplay ? 200 : 201, { ok: true, ...result });
      }

      if (method === 'POST' && pathname === '/api/refunds') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'tracker']);
        const body = await readJsonBody(req);
        if (body.programId) assertProgramScope(authKey, body.programId);
        const result = recordRefund(state, body);
        assertProgramScope(authKey, result.conversion.programId);
        appendAudit(state, {
          programId: result.conversion.programId,
          actor: authKey.name,
          action: 'conversion.refunded',
          resourceType: 'conversion',
          resourceId: result.conversion.id,
          details: {
            refundAmountCents: result.refundAmountCents,
            clawbacks: result.clawbacks
          }
        });
        saveState();
        emitEvent('commission.clawed_back', {
          conversionId: result.conversion.id,
          refundAmountCents: result.refundAmountCents,
          clawbacks: result.clawbacks
        }, result.conversion.programId);
        return sendJson(res, 200, { ok: true, ...result });
      }

      // Stripe / Paddle / Billing Webhook Normalizer
      if (method === 'POST' && pathname === '/api/webhooks/billing') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'tracker']);
        const body = await readJsonBody(req);
        const eventType = String(body.type || '');
        const obj = (body.data && body.data.object) || body.data || {};
        if (eventType === 'invoice.paid' || eventType === 'checkout.session.completed' || eventType === 'transaction.completed') {
          const result = recordConversion(
            state,
            {
              programId: body.programId || (obj.metadata && obj.metadata.programId) || null,
              externalOrderId: String(obj.id || body.id || randomId('ord')),
              customerExternalId: obj.customer || obj.customer_id || null,
              customerEmail: obj.customer_email || (obj.customer_details && obj.customer_details.email) || null,
              amountCents: Number(obj.amount_paid || obj.amount_total || obj.amountCents || 0),
              currency: String(obj.currency || 'USD').toUpperCase(),
              referralToken: (obj.metadata && (obj.metadata.af_ref || obj.metadata.referralToken)) || null,
              partnerCode: (obj.metadata && obj.metadata.partnerCode) || null,
              couponCode: (obj.metadata && obj.metadata.couponCode) || obj.coupon || null,
              source: `billing_webhook:${eventType}`
            },
            state.meta.signingSecret
          );
          saveState();
          return sendJson(res, result.idempotentReplay ? 200 : 201, { ok: true, handled: eventType, ...result });
        }
        if (eventType === 'charge.refunded' || eventType === 'invoice.refunded') {
          const result = recordRefund(state, {
            programId: body.programId || (obj.metadata && obj.metadata.programId) || null,
            externalOrderId: String(obj.invoice || obj.orderId || obj.id),
            refundAmountCents: obj.amount_refunded !== undefined ? Number(obj.amount_refunded) : null,
            reason: obj.reason || eventType
          });
          saveState();
          return sendJson(res, 200, { ok: true, handled: eventType, ...result });
        }
        return sendJson(res, 200, { ok: true, ignored: true, eventType });
      }

      // --- COMMISSIONS & MATURITY ---
      if (method === 'GET' && pathname === '/api/commissions') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        const partnerId = urlObj.searchParams.get('partnerId') || null;
        const status = urlObj.searchParams.get('status') || null;
        if (programId) assertProgramScope(authKey, programId);
        let list = filterByProgramScope(authKey, state.commissions);
        if (programId) list = list.filter((c) => c.programId === programId);
        if (partnerId) list = list.filter((c) => c.partnerId === partnerId);
        if (status) list = list.filter((c) => c.status === status);
        return sendJson(res, 200, { ok: true, commissions: list.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/commissions/mature') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager']);
        const body = await readJsonBody(req);
        if (body.programId) assertProgramScope(authKey, body.programId);
        const result = matureCommissions(state, {
          nowIso: body.nowIso || new Date().toISOString(),
          programId: body.programId || null
        });
        if (result.maturedCount > 0) {
          appendAudit(state, {
            programId: body.programId || null,
            actor: authKey.name,
            action: 'commissions.matured',
            resourceType: 'commission',
            details: { maturedCount: result.maturedCount, totalMaturedCents: result.totalMaturedCents }
          });
          saveState();
          emitEvent('commission.matured', {
            maturedCount: result.maturedCount,
            totalMaturedCents: result.totalMaturedCents
          }, body.programId || null);
        }
        return sendJson(res, 200, { ok: true, ...result });
      }

      // --- FRAUD GUARD ---
      if (method === 'GET' && pathname === '/api/fraud-alerts') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const status = urlObj.searchParams.get('status') || null;
        let list = filterByProgramScope(authKey, state.fraudAlerts);
        if (status) list = list.filter((a) => a.status === status);
        return sendJson(res, 200, { ok: true, fraudAlerts: list.slice().reverse() });
      }

      const fraudResolveMatch = method === 'POST' && pathname.match(/^\/api\/fraud-alerts\/([a-zA-Z0-9_-]+)\/resolve$/);
      if (fraudResolveMatch) {
        const authKey = authenticate(req, urlObj, ['admin', 'manager']);
        const alert = state.fraudAlerts.find((a) => a.id === fraudResolveMatch[1]);
        if (!alert) throw Object.assign(new Error('Fraud alert not found'), { statusCode: 404, code: 'FRAUD_ALERT_NOT_FOUND' });
        assertProgramScope(authKey, alert.programId);
        const body = await readJsonBody(req);
        const result = resolveFraudAlert(state, alert.id, {
          action: body.action,
          note: body.note || '',
          actor: authKey.name,
          nowIso: body.nowIso || null
        });
        appendAudit(state, {
          programId: alert.programId,
          actor: authKey.name,
          action: `fraud.${body.action}`,
          resourceType: 'fraud_alert',
          resourceId: alert.id,
          details: { commissionId: alert.commissionId, note: body.note || '' }
        });
        saveState();
        return sendJson(res, 200, { ok: true, ...result });
      }

      // --- DOUBLE-ENTRY LEDGER & PAYOUTS ---
      if (method === 'GET' && pathname === '/api/ledger') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        const partnerId = urlObj.searchParams.get('partnerId') || null;
        if (programId) assertProgramScope(authKey, programId);
        let list = filterByProgramScope(authKey, state.ledgerEntries);
        if (programId) list = list.filter((e) => e.programId === programId);
        if (partnerId) list = list.filter((e) => e.partnerId === partnerId);
        return sendJson(res, 200, { ok: true, entries: list.slice().reverse() });
      }

      if (method === 'GET' && pathname === '/api/ledger/verify') {
        authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        return sendJson(res, 200, { ok: true, verification: verifyLedgerChain(state.ledgerEntries || []) });
      }

      if (method === 'POST' && pathname === '/api/ledger/adjustments') {
        const authKey = authenticate(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const partner = state.partners.find((p) => p.id === body.partnerId);
        if (!partner) throw Object.assign(new Error('Partner not found'), { statusCode: 404, code: 'PARTNER_NOT_FOUND' });
        const entry = postManualAdjustment(state, {
          programId: partner.programId,
          partnerId: partner.id,
          currency: body.currency || 'USD',
          amountCents: body.amountCents,
          memo: body.memo || 'Manual partner bonus/adjustment'
        });
        appendAudit(state, {
          programId: partner.programId,
          actor: authKey.name,
          action: 'ledger.manual_adjustment',
          resourceType: 'ledger_entry',
          resourceId: entry.id,
          details: { partnerId: partner.id, amountCents: body.amountCents, memo: body.memo }
        });
        saveState();
        return sendJson(res, 201, { ok: true, entry });
      }

      if (method === 'GET' && pathname === '/api/payouts/preview') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || (state.programs[0] && state.programs[0].id);
        assertProgramScope(authKey, programId);
        const preview = previewPayoutBatch(state, {
          programId,
          currency: urlObj.searchParams.get('currency') || undefined
        });
        return sendJson(res, 200, { ok: true, preview });
      }

      if (method === 'GET' && pathname === '/api/payouts') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const list = filterByProgramScope(authKey, state.payoutBatches);
        return sendJson(res, 200, { ok: true, payouts: list.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/payouts') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager']);
        const body = await readJsonBody(req);
        const programId = body.programId || (state.programs[0] && state.programs[0].id);
        assertProgramScope(authKey, programId);
        const batch = createPayoutBatch(state, {
          programId,
          currency: body.currency,
          partnerIds: body.partnerIds || null,
          note: body.note || '',
          actor: authKey.name
        });
        appendAudit(state, {
          programId: batch.programId,
          actor: authKey.name,
          action: 'payout.batch_created',
          resourceType: 'payout_batch',
          resourceId: batch.id,
          details: { totalAmountCents: batch.totalAmountCents, partnerCount: batch.partnerCount }
        });
        saveState();
        emitEvent('payout.created', { batchId: batch.id, totalAmountCents: batch.totalAmountCents, partnerCount: batch.partnerCount }, batch.programId);
        return sendJson(res, 201, { ok: true, batch });
      }

      const payoutSettleMatch = method === 'POST' && pathname.match(/^\/api\/payouts\/([a-zA-Z0-9_-]+)\/settle$/);
      if (payoutSettleMatch) {
        const authKey = authenticate(req, urlObj, ['admin']);
        const existing = state.payoutBatches.find((b) => b.id === payoutSettleMatch[1]);
        if (!existing) throw Object.assign(new Error('Payout batch not found'), { statusCode: 404, code: 'PAYOUT_BATCH_NOT_FOUND' });
        assertProgramScope(authKey, existing.programId);
        const body = await readJsonBody(req);
        const result = settlePayoutBatch(state, existing.id, {
          externalReference: body.externalReference || null,
          actor: authKey.name
        });
        appendAudit(state, {
          programId: existing.programId,
          actor: authKey.name,
          action: 'payout.batch_settled',
          resourceType: 'payout_batch',
          resourceId: existing.id,
          details: { externalReference: result.batch.externalReference, totalAmountCents: result.batch.totalAmountCents }
        });
        saveState();
        emitEvent('payout.paid', { batchId: result.batch.id, totalAmountCents: result.batch.totalAmountCents, externalReference: result.batch.externalReference }, existing.programId);
        return sendJson(res, 200, { ok: true, ...result });
      }

      const payoutVoidMatch = method === 'POST' && pathname.match(/^\/api\/payouts\/([a-zA-Z0-9_-]+)\/void$/);
      if (payoutVoidMatch) {
        const authKey = authenticate(req, urlObj, ['admin']);
        const existing = state.payoutBatches.find((b) => b.id === payoutVoidMatch[1]);
        if (!existing) throw Object.assign(new Error('Payout batch not found'), { statusCode: 404, code: 'PAYOUT_BATCH_NOT_FOUND' });
        assertProgramScope(authKey, existing.programId);
        const body = await readJsonBody(req);
        const batch = voidPayoutBatch(state, existing.id, { reason: body.reason || '', actor: authKey.name });
        appendAudit(state, {
          programId: existing.programId,
          actor: authKey.name,
          action: 'payout.batch_voided',
          resourceType: 'payout_batch',
          resourceId: batch.id,
          details: { reason: batch.voidReason }
        });
        saveState();
        return sendJson(res, 200, { ok: true, batch });
      }

      const payoutCsvMatch = method === 'GET' && pathname.match(/^\/api\/payouts\/([a-zA-Z0-9_-]+)\/export\.csv$/);
      if (payoutCsvMatch) {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const batch = state.payoutBatches.find((b) => b.id === payoutCsvMatch[1]);
        if (!batch) throw Object.assign(new Error('Payout batch not found'), { statusCode: 404, code: 'PAYOUT_BATCH_NOT_FOUND' });
        assertProgramScope(authKey, batch.programId);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportPayoutBatchCsv(batch), {
          'Content-Disposition': `attachment; filename="affiliateforge-payout-${batch.id}.csv"`
        });
      }

      // --- WEBHOOKS ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        return sendJson(res, 200, { ok: true, webhooks: (state.webhooks || []).map(sanitizeWebhook) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const authKey = authenticate(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const safeUrl = assertSafeWebhookUrl(body.url, { allowLocalhostWebhooks });
        const secret = body.secret ? String(body.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;
        const wh = {
          id: randomId('wh'),
          programId: body.programId || null,
          name: String(body.name || 'Outbound Webhook').trim(),
          url: safeUrl,
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret,
          previousSecret: null,
          previousSecretExpiresAt: null,
          enabled: body.enabled !== false,
          lastStatus: 'idle',
          lastDeliveryAt: null,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(wh);
        appendAudit(state, {
          programId: wh.programId,
          actor: authKey.name,
          action: 'webhook.created',
          resourceType: 'webhook',
          resourceId: wh.id,
          details: { url: wh.url, events: wh.events }
        });
        saveState();
        return sendJson(res, 201, { ok: true, webhook: sanitizeWebhook(wh), signingSecret: secret });
      }

      const whRotateMatch = method === 'POST' && pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)\/rotate-secret$/);
      if (whRotateMatch) {
        const authKey = authenticate(req, urlObj, ['admin']);
        const wh = state.webhooks.find((w) => w.id === whRotateMatch[1]);
        if (!wh) throw Object.assign(new Error('Webhook not found'), { statusCode: 404, code: 'WEBHOOK_NOT_FOUND' });
        const body = await readJsonBody(req);
        rotateWebhookSecret(wh, body.graceHours || 24);
        appendAudit(state, {
          programId: wh.programId,
          actor: authKey.name,
          action: 'webhook.secret_rotated',
          resourceType: 'webhook',
          resourceId: wh.id,
          details: { graceHours: body.graceHours || 24 }
        });
        saveState();
        return sendJson(res, 200, {
          ok: true,
          webhook: sanitizeWebhook(wh),
          signingSecret: wh.secret,
          previousSecretExpiresAt: wh.previousSecretExpiresAt
        });
      }

      const whTestMatch = method === 'POST' && pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)\/test$/);
      if (whTestMatch) {
        authenticate(req, urlObj, ['admin']);
        const wh = state.webhooks.find((w) => w.id === whTestMatch[1]);
        if (!wh) throw Object.assign(new Error('Webhook not found'), { statusCode: 404, code: 'WEBHOOK_NOT_FOUND' });
        const tempState = { webhooks: [{ ...wh, enabled: true, events: ['*'] }], webhookDeliveries: state.webhookDeliveries };
        const deliveries = await dispatchWebhookEvent(
          tempState,
          'webhook.ping',
          { webhookId: wh.id, message: 'AffiliateForge signed test ping' },
          { allowLocalhostWebhooks }
        );
        wh.lastStatus = deliveries[0] && deliveries[0].ok ? 'delivered' : 'failed';
        wh.lastDeliveryAt = deliveries[0] && deliveries[0].createdAt;
        saveState();
        return sendJson(res, 200, { ok: true, delivery: deliveries[0] || null });
      }

      const whIdMatch = pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)$/);
      if (whIdMatch) {
        const authKey = authenticate(req, urlObj, ['admin']);
        const idx = state.webhooks.findIndex((w) => w.id === whIdMatch[1]);
        if (idx === -1) throw Object.assign(new Error('Webhook not found'), { statusCode: 404, code: 'WEBHOOK_NOT_FOUND' });
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const wh = state.webhooks[idx];
          if (body.url !== undefined) wh.url = assertSafeWebhookUrl(body.url, { allowLocalhostWebhooks });
          if (body.name !== undefined) wh.name = String(body.name);
          if (body.enabled !== undefined) wh.enabled = Boolean(body.enabled);
          if (Array.isArray(body.events)) wh.events = body.events.map(String);
          saveState();
          return sendJson(res, 200, { ok: true, webhook: sanitizeWebhook(wh) });
        }
        if (method === 'DELETE') {
          const [removed] = state.webhooks.splice(idx, 1);
          appendAudit(state, {
            actor: authKey.name,
            action: 'webhook.deleted',
            resourceType: 'webhook',
            resourceId: removed.id
          });
          saveState();
          return sendJson(res, 200, { ok: true, deleted: removed.id });
        }
      }

      if (method === 'GET' && pathname === '/api/webhook-deliveries') {
        authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        return sendJson(res, 200, { ok: true, deliveries: (state.webhookDeliveries || []).slice(0, 100) });
      }

      // --- API KEYS ---
      if (method === 'GET' && pathname === '/api/api-keys') {
        authenticate(req, urlObj, ['admin']);
        return sendJson(res, 200, {
          ok: true,
          apiKeys: (state.apiKeys || []).map(({ hash, ...rest }) => rest)
        });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        const authKey = authenticate(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'manager', 'tracker', 'observer'].includes(body.role) ? body.role : 'manager';
        const gen = generateApiKey(role);
        const rec = {
          id: randomId('key'),
          name: String(body.name || `${role} key`).trim(),
          role: gen.role,
          prefix: gen.prefix,
          hash: gen.hash,
          allowedProgramIds: Array.isArray(body.allowedProgramIds) && body.allowedProgramIds.length > 0 ? body.allowedProgramIds.map(String) : null,
          active: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(rec);
        appendAudit(state, {
          actor: authKey.name,
          action: 'apikey.created',
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { role: rec.role, allowedProgramIds: rec.allowedProgramIds }
        });
        saveState();
        const { hash, ...safeRec } = rec;
        return sendJson(res, 201, { ok: true, apiKey: safeRec, rawKey: gen.raw });
      }

      const keyDelMatch = method === 'DELETE' && pathname.match(/^\/api\/api-keys\/([a-zA-Z0-9_-]+)$/);
      if (keyDelMatch) {
        const authKey = authenticate(req, urlObj, ['admin']);
        const keyRec = state.apiKeys.find((k) => k.id === keyDelMatch[1]);
        if (!keyRec) throw Object.assign(new Error('API key not found'), { statusCode: 404, code: 'KEY_NOT_FOUND' });
        keyRec.active = false;
        keyRec.revokedAt = new Date().toISOString();
        appendAudit(state, {
          actor: authKey.name,
          action: 'apikey.revoked',
          resourceType: 'api_key',
          resourceId: keyRec.id
        });
        saveState();
        return sendJson(res, 200, { ok: true, revoked: keyRec.id });
      }

      // --- AUDIT LOG ---
      if (method === 'GET' && pathname === '/api/audit') {
        authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        return sendJson(res, 200, { ok: true, auditLog: (state.auditLog || []).slice(-200).reverse() });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        return sendJson(res, 200, { ok: true, verification: verifyAuditChain(state.auditLog || []) });
      }

      // --- EXPORTS ---
      if (method === 'GET' && pathname === '/api/exports/commissions.csv') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        if (programId) assertProgramScope(authKey, programId);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportCommissionsCsv(state, { programId }), {
          'Content-Disposition': 'attachment; filename="affiliateforge-commissions.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        authenticate(req, urlObj, ['admin', 'observer']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportAuditCsv(state), {
          'Content-Disposition': 'attachment; filename="affiliateforge-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/executive-report.html') {
        const authKey = authenticate(req, urlObj, ['admin', 'manager', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        if (programId) assertProgramScope(authKey, programId);
        return sendText(res, 200, MIME_TYPES['.html'], renderExecutiveReportHtml(state, { programId }));
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        authenticate(req, urlObj, ['admin', 'observer']);
        return sendJson(res, 200, buildForensicBundle(state), {
          'Content-Disposition': 'attachment; filename="affiliateforge-forensic-bundle.json"'
        });
      }

      return sendJson(res, 404, { ok: false, code: 'NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        ok: false,
        code: err.code || 'INTERNAL_ERROR',
        error: err.message || 'Internal server error',
        ...(err.pinRequired ? { pinRequired: true } : {}),
        ...(err.details ? { details: err.details } : {})
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return {
    server,
    state,
    store,
    sseHub,
    close
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4026);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createAffiliateForgeServer({
    dataFile: process.env.AFFILIATEFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'affiliateforge-state.json'),
    allowLocalhostWebhooks: process.env.AFFILIATEFORGE_ALLOW_LOCALHOST_WEBHOOKS === '1'
  });
  instance.server.listen(port, host, () => {
    console.log(`AffiliateForge running at http://${host}:${port}`);
    console.log(`Operations Studio: http://${host}:${port}/`);
    console.log(`Demo Admin Key:    af_adm_demo_affiliateforge_admin_key_2026`);
  });
}

module.exports = { createAffiliateForgeServer };
