'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createSeedState } = require('./seed');
const {
  assertNoPrototypePollution,
  hashApiKey,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  appendAudit,
  verifyAuditChain,
  actorLabel,
} = require('./security');
const {
  registerPartner,
  lintAgreement,
  createAgreement,
  signAgreement,
  calculateAgreementRebate,
  simulateTierScenario,
} = require('./agreement-engine');
const {
  ingestTransaction,
  computePartnerPeriodAccrual,
  postAccrualJournal,
  lockPeriodAccrual,
} = require('./accrual-engine');
const {
  allocateMdfBudget,
  getMdfBudgetUtilization,
  submitMdfClaim,
  reviewMdfClaim,
  submitSpaBillbackClaim,
} = require('./mdf-billback-engine');
const {
  generateSettlement,
  fileDispute,
  resolveDispute,
  evaluatePayoutGate,
  certifySettlement,
  createWaiver,
  approveWaiver,
  revokeWaiver,
  setAuditFreeze,
  computePortfolioSummary,
  runRadarSweep,
} = require('./settlement-engine');
const {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  setArtifactLegalHold,
  shredVaultArtifact,
  listVaultArtifacts,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportAgreementsCsv,
  exportAccrualsCsv,
  exportSettlementsCsv,
  exportDossierHtml,
  renderPrometheusMetrics,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  CONTROLLER: new Set([
    'read',
    'agreement:sign',
    'accrual:post',
    'accrual:lock',
    'mdf:review',
    'settlement:generate',
    'settlement:certify',
    'dispute:resolve',
    'waiver:request',
    'waiver:approve',
    'waiver:revoke',
    'freeze:manage',
    'radar:sweep',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'portal:invite',
  ]),
  CHANNEL_OPS: new Set([
    'read',
    'partner:write',
    'agreement:create',
    'mdf:allocate',
    'mdf:submit',
    'spa:submit',
    'dispute:file',
    'dispute:resolve',
    'vault:read',
    'vault:write',
    'portal:invite',
  ]),
  FINANCE_ANALYST: new Set([
    'read',
    'transaction:ingest',
    'accrual:post',
    'settlement:generate',
    'dispute:file',
    'waiver:request',
    'vault:read',
    'vault:write',
  ]),
  PARTNER_MANAGER: new Set(['read', 'mdf:submit', 'dispute:file', 'vault:read']),
  AUDITOR: new Set(['read', 'vault:read']),
};

function hasPermission(actor, perm) {
  if (!actor || !actor.role) return false;
  const set = ROLE_PERMISSIONS[actor.role];
  if (!set) return false;
  return set.has('*') || set.has(perm);
}

function assertPermission(actor, perm) {
  if (!hasPermission(actor, perm)) {
    const err = new Error(`Role ${actor ? actor.role : 'NONE'} lacks required permission: ${perm}`);
    err.status = 403;
    err.code = 'RBAC_FORBIDDEN';
    throw err;
  }
}

function assertPartnerScope(actor, partnerId) {
  if (!actor) return;
  if (Array.isArray(actor.partnerIds) && actor.partnerIds.length > 0) {
    if (!partnerId || !actor.partnerIds.includes(partnerId)) {
      const err = new Error(`Actor ${actor.name} is not authorized to access partner ${partnerId || 'all'}`);
      err.status = 403;
      err.code = 'PARTNER_SCOPE_FORBIDDEN';
      throw err;
    }
  }
}

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
  );
}

function sendJson(res, status, payload) {
  setSecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  setSecurityHeaders(res);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload exceeds maximum allowed size');
        err.status = 413;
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
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function authenticateApiKey(req, state, urlObj) {
  const headerKey = req.headers['x-api-key'];
  const authHeader = req.headers.authorization || '';
  const bearerKey = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  const queryKey = urlObj.searchParams.get('apiKey');
  const raw = headerKey || bearerKey || queryKey;
  if (!raw) return null;
  const hashed = hashApiKey(raw);
  const record = (state.apiKeys || []).find((k) => k.active && k.keyHash === hashed);
  if (!record) return null;
  return {
    id: record.id,
    name: record.name,
    email: record.email,
    role: record.role,
    partnerIds: record.partnerIds || null,
  };
}

function createApp(options = {}) {
  const storePath = options.dataFile || null;
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(storePath, createSeedState);
  const sseHub = new SseHub();

  async function emitEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    const deliveries = await dispatchEvent(store.getState(), eventType, payload, {
      allowLocalhost: allowLocalhostWebhooks,
    });
    if (deliveries.length > 0) store.persist();
    return deliveries;
  }

  function serveStatic(res, relPath) {
    const clean = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
    const fullPath = path.join(PUBLIC_DIR, clean);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
      return;
    }
    const ext = path.extname(fullPath);
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(fullPath);
    setSecurityHeaders(res);
    res.writeHead(200, {
      'Content-Type': mime,
      'Content-Length': content.length,
    });
    res.end(content);
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, 'http://localhost');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Public static routes
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && pathname === '/app.js') return serveStatic(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStatic(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStatic(res, 'widget.js');
      if (method === 'GET' && pathname === '/styles.css') return serveStatic(res, 'styles.css');

      // Public health, JWKS, metrics, widget status
      if (method === 'GET' && pathname === '/api/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'RebateForge',
          version: st.meta.version,
          partners: (st.partners || []).length,
          agreements: (st.agreements || []).length,
          auditFreeze: Boolean(st.governance && st.governance.auditFreeze && st.governance.auditFreeze.active),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(store.getState()), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const period = urlObj.searchParams.get('period') || '2026-Q4';
        const st = store.getState();
        const summary = computePortfolioSummary(st, period);
        return sendJson(res, 200, {
          product: 'RebateForge',
          period,
          partnerCount: summary.partnerCount,
          clearedPartners: summary.clearedPartners,
          blockedPartners: summary.blockedPartners,
          auditFreezeActive: summary.auditFreezeActive,
          jwksActiveKeys: getJwks(st).keys.length,
        });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(store.getState()), body.expectedPrefix || null);
        return sendJson(res, result.valid ? 200 : 422, result);
      }

      // Partner Portal Auth (PIN login)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const code = String(body.inviteCode || '').trim().toUpperCase();
        const pin = String(body.pin || '').trim();
        const st = store.getState();
        const invite = (st.portalInvites || []).find((i) => i.active && i.inviteCode.toUpperCase() === code);
        if (!invite || !verifyPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'PORTAL_AUTH_FAILED', message: 'Invalid invite code or PIN' });
        }
        const issued = issuePortalToken(
          st,
          {
            inviteId: invite.id,
            partnerId: invite.partnerId,
            partnerName: invite.partnerName,
            contactEmail: invite.contactEmail,
          },
          3600
        );
        store.mutate((s) => {
          appendAudit(s, {
            action: 'portal.session_issued',
            actor: invite.contactEmail,
            partnerId: invite.partnerId,
            targetId: invite.id,
            details: { jti: issued.jti },
          });
        });
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          partnerId: invite.partnerId,
          partnerName: invite.partnerName,
        });
      }

      // External Partner Portal Scoped Routes (Zero-Leakage)
      if (
        pathname === '/api/portal/summary' ||
        pathname === '/api/portal/mdf-claims' ||
        pathname === '/api/portal/disputes'
      ) {
        const authHeader = req.headers.authorization || '';
        const token =
          req.headers['x-portal-token'] ||
          (authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null);
        const check = verifyPortalToken(store.getState(), token);
        if (!check.valid) {
          return sendJson(res, 401, { error: check.code, message: 'Invalid, expired, or revoked portal session' });
        }
        const claims = check.payload;
        const requestedPartner = urlObj.searchParams.get('partnerId');
        if (requestedPartner && requestedPartner !== claims.partnerId) {
          return sendJson(res, 403, {
            error: 'PORTAL_CROSS_PARTNER_FORBIDDEN',
            message: 'Zero-leakage guard: cannot inspect another partner account',
          });
        }

        const st = store.getState();
        if (method === 'GET' && pathname === '/api/portal/summary') {
          const period = urlObj.searchParams.get('period') || '2026-Q4';
          const partner = (st.partners || []).find((p) => p.id === claims.partnerId);
          const accrual = computePartnerPeriodAccrual(st, claims.partnerId, period);
          const mdfBudgets = (st.mdfBudgets || [])
            .filter((b) => b.partnerId === claims.partnerId && b.period === period)
            .map((b) => getMdfBudgetUtilization(st, b.id));
          const mdfClaims = (st.mdfClaims || []).filter((c) => c.partnerId === claims.partnerId && c.period === period);
          const spaClaims = (st.spaClaims || []).filter((c) => c.partnerId === claims.partnerId && c.period === period);
          const settlements = (st.settlements || []).filter((s) => s.partnerId === claims.partnerId);
          const disputes = (st.disputes || []).filter((d) => d.partnerId === claims.partnerId);
          return sendJson(res, 200, {
            partner: partner
              ? { id: partner.id, code: partner.code, name: partner.name, region: partner.region, tier: partner.tier, currency: partner.currency }
              : null,
            period,
            accrual,
            mdfBudgets,
            mdfClaims,
            spaClaims,
            settlements,
            disputes,
          });
        }

        if (method === 'POST' && pathname === '/api/portal/mdf-claims') {
          const body = await readJsonBody(req);
          if (body.partnerId && body.partnerId !== claims.partnerId) {
            return sendJson(res, 403, {
              error: 'PORTAL_CROSS_PARTNER_FORBIDDEN',
              message: 'Cannot submit MDF claim for another partner',
            });
          }
          const claim = store.mutate((s) =>
            submitMdfClaim(s, { ...body, partnerId: claims.partnerId }, { id: `portal:${claims.inviteId}`, name: claims.contactEmail })
          );
          await emitEvent('mdf.claim_submitted', { partnerId: claims.partnerId, claimId: claim.id, reimbursableCents: claim.reimbursableCents });
          return sendJson(res, 201, { claim });
        }

        if (method === 'POST' && pathname === '/api/portal/disputes') {
          const body = await readJsonBody(req);
          if (body.partnerId && body.partnerId !== claims.partnerId) {
            return sendJson(res, 403, {
              error: 'PORTAL_CROSS_PARTNER_FORBIDDEN',
              message: 'Cannot file dispute for another partner',
            });
          }
          const dispute = store.mutate((s) =>
            fileDispute(s, { ...body, partnerId: claims.partnerId }, { id: `portal:${claims.inviteId}`, name: claims.contactEmail })
          );
          await emitEvent('dispute.filed', { partnerId: claims.partnerId, disputeId: dispute.id });
          return sendJson(res, 201, { dispute });
        }
      }

      // All remaining /api/* routes require valid API Key authentication
      if (!pathname.startsWith('/api/')) {
        return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route not found: ${pathname}` });
      }

      const actor = authenticateApiKey(req, store.getState(), urlObj);
      if (!actor) {
        return sendJson(res, 401, { error: 'UNAUTHORIZED', message: 'Valid X-API-Key or Bearer token required' });
      }

      // SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        assertPermission(actor, 'read');
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, { partnerIds: actor.partnerIds });
        return;
      }

      // Identity / Session info
      if (method === 'GET' && pathname === '/api/me') {
        return sendJson(res, 200, { actor });
      }

      // Portfolio overview
      if (method === 'GET' && pathname === '/api/overview') {
        assertPermission(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q4';
        const st = store.getState();
        const summary = computePortfolioSummary(st, period, actor.partnerIds);
        const chain = verifyAuditChain(st.auditLog);
        return sendJson(res, 200, {
          summary,
          auditChain: chain,
          auditFreeze: st.governance.auditFreeze,
          latestRadar: st.governance.radarSweeps.length > 0 ? st.governance.radarSweeps[st.governance.radarSweeps.length - 1] : null,
        });
      }

      // Partners
      if (method === 'GET' && pathname === '/api/partners') {
        assertPermission(actor, 'read');
        const partners = (store.getState().partners || []).filter(
          (p) => !Array.isArray(actor.partnerIds) || actor.partnerIds.includes(p.id)
        );
        return sendJson(res, 200, { partners });
      }

      if (method === 'POST' && pathname === '/api/partners') {
        assertPermission(actor, 'partner:write');
        const body = await readJsonBody(req);
        const partner = store.mutate((s) => registerPartner(s, body, actor));
        await emitEvent('partner.registered', { partnerId: partner.id, name: partner.name });
        return sendJson(res, 201, { partner });
      }

      // Agreements + Linter + Simulator + Signing
      if (method === 'POST' && pathname === '/api/agreements/lint') {
        assertPermission(actor, 'read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintAgreement(body));
      }

      if (method === 'POST' && pathname === '/api/agreements/simulate') {
        assertPermission(actor, 'read');
        const body = await readJsonBody(req);
        const simulation = simulateTierScenario(body);
        return sendJson(res, 200, { simulation });
      }

      if (method === 'GET' && pathname === '/api/agreements') {
        assertPermission(actor, 'read');
        const partnerId = urlObj.searchParams.get('partnerId');
        if (partnerId) assertPartnerScope(actor, partnerId);
        const agreements = (store.getState().agreements || []).filter((a) => {
          if (partnerId && a.partnerId !== partnerId) return false;
          if (Array.isArray(actor.partnerIds) && !actor.partnerIds.includes(a.partnerId)) return false;
          return true;
        });
        return sendJson(res, 200, { agreements });
      }

      if (method === 'POST' && pathname === '/api/agreements') {
        assertPermission(actor, 'agreement:create');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const agreement = store.mutate((s) => createAgreement(s, body, actor));
        await emitEvent('agreement.created', { partnerId: agreement.partnerId, agreementId: agreement.id });
        return sendJson(res, 201, { agreement });
      }

      const signAgrMatch = pathname.match(/^\/api\/agreements\/([^/]+)\/sign$/);
      if (method === 'POST' && signAgrMatch) {
        assertPermission(actor, 'agreement:sign');
        const agreementId = decodeURIComponent(signAgrMatch[1]);
        const agr = (store.getState().agreements || []).find((a) => a.id === agreementId);
        if (agr) assertPartnerScope(actor, agr.partnerId);
        const body = await readJsonBody(req);
        const result = store.mutate((s) => signAgreement(s, agreementId, actor, body.notes));
        await emitEvent('agreement.signed', { partnerId: result.agreement.partnerId, agreementId: result.agreement.id });
        return sendJson(res, 200, result);
      }

      const calcAgrMatch = pathname.match(/^\/api\/agreements\/([^/]+)\/calculate$/);
      if (method === 'GET' && calcAgrMatch) {
        assertPermission(actor, 'read');
        const agreementId = decodeURIComponent(calcAgrMatch[1]);
        const st = store.getState();
        const agr = (st.agreements || []).find((a) => a.id === agreementId);
        if (!agr) return sendJson(res, 404, { error: 'AGREEMENT_NOT_FOUND', message: 'Agreement not found' });
        assertPartnerScope(actor, agr.partnerId);
        const txns = (st.transactions || []).filter((t) => t.partnerId === agr.partnerId && t.period === agr.period);
        return sendJson(res, 200, { calculation: calculateAgreementRebate(agr, txns) });
      }

      // Transactions
      if (method === 'GET' && pathname === '/api/transactions') {
        assertPermission(actor, 'read');
        const partnerId = urlObj.searchParams.get('partnerId');
        const period = urlObj.searchParams.get('period');
        if (partnerId) assertPartnerScope(actor, partnerId);
        const transactions = (store.getState().transactions || []).filter((t) => {
          if (partnerId && t.partnerId !== partnerId) return false;
          if (period && t.period !== period) return false;
          if (Array.isArray(actor.partnerIds) && !actor.partnerIds.includes(t.partnerId)) return false;
          return true;
        });
        return sendJson(res, 200, { transactions });
      }

      if (method === 'POST' && pathname === '/api/transactions') {
        assertPermission(actor, 'transaction:ingest');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const result = store.mutate((s) => ingestTransaction(s, body, actor));
        if (!result.duplicate) {
          await emitEvent('transaction.ingested', {
            partnerId: result.transaction.partnerId,
            transactionId: result.transaction.id,
            amountCents: result.transaction.amountCents,
          });
        }
        return sendJson(res, result.duplicate ? 200 : 201, result);
      }

      // ASC 606 Accruals & Period Locks
      if (method === 'GET' && pathname === '/api/accruals') {
        assertPermission(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q4';
        const partnerId = urlObj.searchParams.get('partnerId');
        const st = store.getState();
        if (partnerId) {
          assertPartnerScope(actor, partnerId);
          return sendJson(res, 200, {
            accrual: computePartnerPeriodAccrual(st, partnerId, period),
            journals: (st.journalEntries || []).filter((j) => j.partnerId === partnerId && j.period === period),
            locks: (st.accrualLocks || []).filter((l) => l.partnerId === partnerId && l.period === period),
          });
        }
        const partners = (st.partners || []).filter(
          (p) => !Array.isArray(actor.partnerIds) || actor.partnerIds.includes(p.id)
        );
        const accruals = partners.map((p) => computePartnerPeriodAccrual(st, p.id, period));
        const journals = (st.journalEntries || []).filter(
          (j) => j.period === period && (!Array.isArray(actor.partnerIds) || actor.partnerIds.includes(j.partnerId))
        );
        const locks = (st.accrualLocks || []).filter(
          (l) => l.period === period && (!Array.isArray(actor.partnerIds) || actor.partnerIds.includes(l.partnerId))
        );
        return sendJson(res, 200, { period, accruals, journals, locks });
      }

      if (method === 'POST' && pathname === '/api/accruals/post-je') {
        assertPermission(actor, 'accrual:post');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const result = store.mutate((s) => postAccrualJournal(s, body, actor));
        if (result.journalEntry) {
          await emitEvent('accrual.journal_posted', {
            partnerId: body.partnerId,
            period: body.period || '2026-Q4',
            journalId: result.journalEntry.id,
          });
        }
        return sendJson(res, result.noOp ? 200 : 201, result);
      }

      if (method === 'POST' && pathname === '/api/accruals/lock') {
        assertPermission(actor, 'accrual:lock');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const result = store.mutate((s) => lockPeriodAccrual(s, body, actor));
        await emitEvent('accrual.period_locked', {
          partnerId: result.lock.partnerId,
          period: result.lock.period,
          lockId: result.lock.id,
        });
        return sendJson(res, 200, result);
      }

      // MDF Budgets & Claims
      if (method === 'GET' && pathname === '/api/mdf/budgets') {
        assertPermission(actor, 'read');
        const st = store.getState();
        const budgets = (st.mdfBudgets || [])
          .filter((b) => !Array.isArray(actor.partnerIds) || actor.partnerIds.includes(b.partnerId))
          .map((b) => getMdfBudgetUtilization(st, b.id));
        return sendJson(res, 200, { budgets });
      }

      if (method === 'POST' && pathname === '/api/mdf/budgets') {
        assertPermission(actor, 'mdf:allocate');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const budget = store.mutate((s) => allocateMdfBudget(s, body, actor));
        return sendJson(res, 201, { budget });
      }

      if (method === 'GET' && pathname === '/api/mdf/claims') {
        assertPermission(actor, 'read');
        const claims = (store.getState().mdfClaims || []).filter(
          (c) => !Array.isArray(actor.partnerIds) || actor.partnerIds.includes(c.partnerId)
        );
        return sendJson(res, 200, { claims });
      }

      if (method === 'POST' && pathname === '/api/mdf/claims') {
        assertPermission(actor, 'mdf:submit');
        const body = await readJsonBody(req);
        if (body.partnerId) assertPartnerScope(actor, body.partnerId);
        const claim = store.mutate((s) => submitMdfClaim(s, body, actor));
        await emitEvent('mdf.claim_submitted', { partnerId: claim.partnerId, claimId: claim.id });
        return sendJson(res, 201, { claim });
      }

      const reviewMdfMatch = pathname.match(/^\/api\/mdf\/claims\/([^/]+)\/review$/);
      if (method === 'POST' && reviewMdfMatch) {
        assertPermission(actor, 'mdf:review');
        const claimId = decodeURIComponent(reviewMdfMatch[1]);
        const existing = (store.getState().mdfClaims || []).find((c) => c.id === claimId);
        if (existing) assertPartnerScope(actor, existing.partnerId);
        const body = await readJsonBody(req);
        const claim = store.mutate((s) => reviewMdfClaim(s, claimId, body.decision, actor, body.notes));
        await emitEvent('mdf.claim_reviewed', { partnerId: claim.partnerId, claimId: claim.id, status: claim.status });
        return sendJson(res, 200, { claim });
      }

      // SPA Ship-and-Debit Billbacks
      if (method === 'GET' && pathname === '/api/spa/claims') {
        assertPermission(actor, 'read');
        const claims = (store.getState().spaClaims || []).filter(
          (c) => !Array.isArray(actor.partnerIds) || actor.partnerIds.includes(c.partnerId)
        );
        return sendJson(res, 200, { claims });
      }

      if (method === 'POST' && pathname === '/api/spa/claims') {
        assertPermission(actor, 'spa:submit');
        const body = await readJsonBody(req);
        const agr = (store.getState().agreements || []).find((a) => a.id === body.agreementId);
        if (agr) assertPartnerScope(actor, agr.partnerId);
        const claim = store.mutate((s) => submitSpaBillbackClaim(s, body, actor));
        await emitEvent('spa.billback_recorded', { partnerId: claim.partnerId, claimId: claim.id, billbackCents: claim.billbackCents });
        return sendJson(res, 201, { claim });
      }

      // Settlements, Disputes & Payout Release Gate
      if (method === 'GET' && pathname === '/api/settlements') {
        assertPermission(actor, 'read');
        const settlements = (store.getState().settlements || []).filter(
          (s) => !Array.isArray(actor.partnerIds) || actor.partnerIds.includes(s.partnerId)
        );
        return sendJson(res, 200, { settlements });
      }

      if (method === 'POST' && pathname === '/api/settlements') {
        assertPermission(actor, 'settlement:generate');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const settlement = store.mutate((s) => generateSettlement(s, body, actor));
        await emitEvent('settlement.generated', { partnerId: settlement.partnerId, settlementId: settlement.id });
        return sendJson(res, 201, { settlement });
      }

      const certStlMatch = pathname.match(/^\/api\/settlements\/([^/]+)\/certify$/);
      if (method === 'POST' && certStlMatch) {
        assertPermission(actor, 'settlement:certify');
        const settlementId = decodeURIComponent(certStlMatch[1]);
        const existing = (store.getState().settlements || []).find((s) => s.id === settlementId);
        if (existing) assertPartnerScope(actor, existing.partnerId);
        const body = await readJsonBody(req);
        const result = store.mutate((s) => certifySettlement(s, settlementId, actor, body.notes));
        await emitEvent('settlement.certified', {
          partnerId: result.settlement.partnerId,
          settlementId: result.settlement.id,
          netPayableCents: result.settlement.netPayableCents,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/disputes') {
        assertPermission(actor, 'read');
        const disputes = (store.getState().disputes || []).filter(
          (d) => !Array.isArray(actor.partnerIds) || actor.partnerIds.includes(d.partnerId)
        );
        return sendJson(res, 200, { disputes });
      }

      if (method === 'POST' && pathname === '/api/disputes') {
        assertPermission(actor, 'dispute:file');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const dispute = store.mutate((s) => fileDispute(s, body, actor));
        await emitEvent('dispute.filed', { partnerId: dispute.partnerId, disputeId: dispute.id });
        return sendJson(res, 201, { dispute });
      }

      const resDisputeMatch = pathname.match(/^\/api\/disputes\/([^/]+)\/resolve$/);
      if (method === 'POST' && resDisputeMatch) {
        assertPermission(actor, 'dispute:resolve');
        const disputeId = decodeURIComponent(resDisputeMatch[1]);
        const existing = (store.getState().disputes || []).find((d) => d.id === disputeId);
        if (existing) assertPartnerScope(actor, existing.partnerId);
        const body = await readJsonBody(req);
        const dispute = store.mutate((s) => resolveDispute(s, disputeId, body, actor));
        await emitEvent('dispute.resolved', { partnerId: dispute.partnerId, disputeId: dispute.id });
        return sendJson(res, 200, { dispute });
      }

      if (method === 'GET' && pathname === '/api/gate/payout') {
        assertPermission(actor, 'read');
        const partnerId = urlObj.searchParams.get('partnerId');
        const period = urlObj.searchParams.get('period') || '2026-Q4';
        if (!partnerId) {
          return sendJson(res, 400, { error: 'MISSING_PARTNER_ID', message: 'partnerId query parameter is required' });
        }
        assertPartnerScope(actor, partnerId);
        const gate = evaluatePayoutGate(store.getState(), partnerId, period);
        return sendJson(res, gate.httpStatus, gate);
      }

      // Governance: Waivers, Audit Freeze, Radar Sweep, Key Rotation, API Keys
      if (method === 'GET' && pathname === '/api/governance/waivers') {
        assertPermission(actor, 'read');
        const waivers = (store.getState().governance.waivers || []).filter(
          (w) => !Array.isArray(actor.partnerIds) || w.partnerId === '*' || actor.partnerIds.includes(w.partnerId)
        );
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/governance/waivers') {
        assertPermission(actor, 'waiver:request');
        const body = await readJsonBody(req);
        if (body.partnerId && body.partnerId !== '*') assertPartnerScope(actor, body.partnerId);
        const waiver = store.mutate((s) => createWaiver(s, body, actor));
        return sendJson(res, 201, { waiver });
      }

      const appWaiverMatch = pathname.match(/^\/api\/governance\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && appWaiverMatch) {
        assertPermission(actor, 'waiver:approve');
        const waiverId = decodeURIComponent(appWaiverMatch[1]);
        const result = store.mutate((s) => approveWaiver(s, waiverId, actor));
        return sendJson(res, 200, result);
      }

      const revWaiverMatch = pathname.match(/^\/api\/governance\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && revWaiverMatch) {
        assertPermission(actor, 'waiver:revoke');
        const waiverId = decodeURIComponent(revWaiverMatch[1]);
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => revokeWaiver(s, waiverId, actor, body.reason));
        return sendJson(res, 200, { waiver });
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        assertPermission(actor, 'freeze:manage');
        const body = await readJsonBody(req);
        const freeze = store.mutate((s) => setAuditFreeze(s, Boolean(body.active), body.reason, actor));
        await emitEvent('governance.audit_freeze_changed', { active: freeze.active, reason: freeze.reason });
        return sendJson(res, 200, { auditFreeze: freeze });
      }

      if (method === 'POST' && pathname === '/api/governance/radar-sweep') {
        assertPermission(actor, 'radar:sweep');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => runRadarSweep(s, body.period || '2026-Q4', actor, Boolean(body.force)));
        await emitEvent('radar.sweep_completed', { sweepId: result.sweep.id, findingCount: result.sweep.findingCount });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/security/rotate-signing-key') {
        assertPermission(actor, 'admin:security');
        const rotated = store.mutate((s) => rotateSigningKeys(s, actor));
        return sendJson(res, 200, rotated);
      }

      if (method === 'GET' && pathname === '/api/audit') {
        assertPermission(actor, 'read');
        const st = store.getState();
        const logs = (st.auditLog || []).filter(
          (e) => !Array.isArray(actor.partnerIds) || !e.partnerId || actor.partnerIds.includes(e.partnerId)
        );
        return sendJson(res, 200, { chain: verifyAuditChain(st.auditLog), entries: logs.slice(-100).reverse() });
      }

      // Encrypted 7-Year Rebate Contract & PoP Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        assertPermission(actor, 'vault:read');
        const partnerId = urlObj.searchParams.get('partnerId');
        if (partnerId) assertPartnerScope(actor, partnerId);
        const artifacts = listVaultArtifacts(store.getState(), {
          partnerId,
          allowedPartnerIds: actor.partnerIds,
        });
        return sendJson(res, 200, { activeKekId: store.getState().vault.activeKekId, artifacts });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        assertPermission(actor, 'vault:write');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const artifact = store.mutate((s) => storeVaultArtifact(s, body, actor));
        return sendJson(res, 201, { artifact });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        assertPermission(actor, 'admin:security');
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, result);
      }

      const decVaultMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'GET' && decVaultMatch) {
        assertPermission(actor, 'vault:decrypt');
        const artifactId = decodeURIComponent(decVaultMatch[1]);
        const target = (store.getState().vault.artifacts || []).find((a) => a.id === artifactId);
        if (target) assertPartnerScope(actor, target.partnerId);
        const artifact = store.mutate((s) => decryptVaultArtifact(s, artifactId, actor));
        return sendJson(res, 200, { artifact });
      }

      const holdVaultMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && holdVaultMatch) {
        assertPermission(actor, 'admin:security');
        const artifactId = decodeURIComponent(holdVaultMatch[1]);
        const body = await readJsonBody(req);
        const artifact = store.mutate((s) =>
          setArtifactLegalHold(s, artifactId, Boolean(body.legalHold), actor, body.retentionYears || 7)
        );
        return sendJson(res, 200, { artifact });
      }

      const shredVaultMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && shredVaultMatch) {
        assertPermission(actor, 'admin:security');
        const artifactId = decodeURIComponent(shredVaultMatch[1]);
        const artifact = store.mutate((s) => shredVaultArtifact(s, artifactId, actor));
        return sendJson(res, 200, { artifact });
      }

      // Admin Portal Invites & JTI Revocation
      if (method === 'GET' && pathname === '/api/portal/invites') {
        assertPermission(actor, 'read');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => !Array.isArray(actor.partnerIds) || actor.partnerIds.includes(i.partnerId))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        assertPermission(actor, 'portal:invite');
        const body = await readJsonBody(req);
        assertPartnerScope(actor, body.partnerId);
        const st = store.getState();
        const partner = (st.partners || []).find((p) => p.id === body.partnerId);
        if (!partner) return sendJson(res, 404, { error: 'PARTNER_NOT_FOUND', message: 'Partner not found' });
        const pin = String(body.pin || crypto.randomInt(100000, 999999));
        const inviteCode = String(body.inviteCode || `${partner.code}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`);
        const invite = store.mutate((s) => {
          const rec = {
            id: `inv_${crypto.randomBytes(5).toString('hex')}`,
            inviteCode,
            partnerId: partner.id,
            partnerName: partner.name,
            contactEmail: String(body.contactEmail || partner.contactEmail || 'partner@example.com'),
            pinHash: hashPin(pin),
            active: true,
            createdBy: actorLabel(actor),
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.push(rec);
          appendAudit(s, {
            action: 'portal.invite_created',
            actor,
            partnerId: partner.id,
            targetId: rec.id,
            details: { inviteCode },
          });
          return rec;
        });
        const { pinHash, ...safe } = invite;
        return sendJson(res, 201, { invite: safe, oneTimePin: pin });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        assertPermission(actor, 'portal:invite');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'MISSING_JTI', message: 'jti is required' });
        store.mutate((s) => {
          if (!s.security.revokedPortalJtis.includes(jti)) {
            s.security.revokedPortalJtis.push(jti);
          }
          appendAudit(s, { action: 'portal.token_revoked', actor, targetId: jti, details: { jti } });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        assertPermission(actor, 'read');
        const st = store.getState();
        return sendJson(res, 200, {
          webhooks: (st.webhooks || []).map(({ secret, previousSecret, ...rest }) => ({
            ...rest,
            hasPreviousSecret: Boolean(previousSecret),
          })),
          deliveries: (st.webhookDeliveries || []).slice(-50).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        assertPermission(actor, 'admin:webhooks');
        const body = await readJsonBody(req);
        const webhook = store.mutate((s) =>
          registerWebhook(s, body, actor, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, { webhook });
      }

      const rotWhMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && rotWhMatch) {
        assertPermission(actor, 'admin:webhooks');
        const result = store.mutate((s) => rotateWebhookSecret(s, decodeURIComponent(rotWhMatch[1]), actor));
        return sendJson(res, 200, result);
      }

      const repWhMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && repWhMatch) {
        assertPermission(actor, 'admin:webhooks');
        const delivery = await replayDelivery(store.getState(), decodeURIComponent(repWhMatch[1]), actor, {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.persist();
        return sendJson(res, 200, { delivery });
      }

      // Exports (Raw UTF-8 BOM CSV + XSS-safe A4 HTML Dossier)
      if (method === 'GET' && pathname === '/api/exports/agreements.csv') {
        assertPermission(actor, 'read');
        return sendText(res, 200, exportAgreementsCsv(store.getState(), actor.partnerIds), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="rebateforge-agreements.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/accruals.csv') {
        assertPermission(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q4';
        return sendText(res, 200, exportAccrualsCsv(store.getState(), period, actor.partnerIds), 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="rebateforge-accruals-${period}.csv"`,
        });
      }

      if (method === 'GET' && pathname === '/api/exports/settlements.csv') {
        assertPermission(actor, 'read');
        return sendText(res, 200, exportSettlementsCsv(store.getState(), actor.partnerIds), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="rebateforge-settlements.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        assertPermission(actor, 'read');
        const period = urlObj.searchParams.get('period') || '2026-Q4';
        return sendText(res, 200, exportDossierHtml(store.getState(), period, actor.partnerIds), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Unknown API route: ${method} ${pathname}` });
    } catch (err) {
      const status = Number.isInteger(err.status) ? err.status : 500;
      return sendJson(res, status, {
        error: err.code || 'INTERNAL_ERROR',
        message: err.message || 'Unexpected error',
        details: err.details || undefined,
      });
    }
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => server.close(resolve));
  }

  return { server, store, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3078);
  const dataFile = process.env.REBATEFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'rebateforge-state.json');
  const app = createApp({
    dataFile,
    allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === '1',
  });
  app.server.listen(port, '127.0.0.1', () => {
    console.log(`RebateForge v1.0.0 running at http://127.0.0.1:${port}`);
    console.log(`Partner Portal at http://127.0.0.1:${port}/portal`);
  });
}

module.exports = { createApp };
