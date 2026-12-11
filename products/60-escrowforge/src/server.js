'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');

const {
  ROLES,
  randomId,
  sha256Hex,
  sanitizeObject,
  normalizeSlug,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  verifyCertificateWithJwks,
  generateApiKey,
  actorLabel,
} = require('./security');
const { EscrowForgeStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  storeVaultArtifact,
  summarizeArtifact,
  decryptVaultArtifact,
  rotateVaultKey,
  shredVaultArtifact,
} = require('./vault-engine');
const {
  lintAgreement,
  createAgreement,
  setAgreementLegalHold,
  enrollBeneficiary,
} = require('./agreement-engine');
const { submitDeposit } = require('./deposit-engine');
const { verifyDeposit } = require('./verification-engine');
const {
  requestRelease,
  submitDepositorObjection,
  resolveArbitration,
  executeRelease,
  consumeReleaseDownload,
} = require('./release-engine');
const {
  requestWaiver,
  decideWaiver,
  evaluateContinuityGate,
} = require('./waiver-engine');
const { runContinuityRadarSweep } = require('./radar-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  deliverSingleWebhook,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportDepositsCsv,
  exportAgreementsCsv,
  exportReleasesCsv,
  renderContinuityPackHtml,
  buildForensicBundleJson,
  renderPrometheusMetrics,
} = require('./exporters');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
].join('; ');

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendHtml(res, statusCode, html) {
  const body = Buffer.from(String(html), 'utf8');
  res.writeHead(statusCode, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': body.length,
    'Content-Security-Policy': STRICT_CSP,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendBuffer(res, statusCode, buf, contentType, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload exceeds 2MB limit');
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
        const parsed = JSON.parse(raw);
        resolve(sanitizeObject(parsed));
      } catch (_) {
        const err = new Error('Invalid JSON request body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function redactAgreementForRole(agr, role) {
  const copy = { ...agr };
  if (role === 'observer') {
    copy.internalNotes = '[REDACTED]';
    copy.annualContractValueCents = null;
  }
  return copy;
}

function redactBeneficiaryForRole(ben, role) {
  const copy = { ...ben };
  if (role === 'observer') {
    copy.contactEmail = '[REDACTED]';
    copy.internalBillingCode = '[REDACTED]';
    copy.arrCoveredCents = null;
  }
  return copy;
}

function createServer({
  dataFile = null,
  seedDemo = true,
  allowLocalhostWebhooks = false,
} = {}) {
  const store = new EscrowForgeStore({ filePath: dataFile });
  const sseHub = new SseHub();
  const seedResult = seedDemo ? seedDemoWorkspace(store) : { seeded: false, apiKeys: {} };

  function authenticateRequest(req, urlObj) {
    const authHeader = String(req.headers.authorization || '').trim();
    const xApiKey = String(req.headers['x-api-key'] || '').trim();
    const queryKey = urlObj.searchParams.get('apiKey') || '';
    const token = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : (xApiKey || queryKey);

    if (!token) {
      return null;
    }
    const keyHash = sha256Hex(token);
    const keyRec = store.state.apiKeys.find((k) => k.active && k.keyHash === keyHash);
    if (!keyRec) {
      return null;
    }
    const overrideActor = String(req.headers['x-actor-id'] || '').trim();
    return {
      keyId: keyRec.id,
      name: keyRec.name,
      role: keyRec.role,
      agreementScope: keyRec.agreementScope || null,
      actorId: overrideActor || `${keyRec.role}:${keyRec.id}`,
    };
  }

  function requireAuth(req, res, urlObj, allowedRoles = ROLES) {
    const actor = authenticateRequest(req, urlObj);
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

  function enforceAgreementScope(actor, agreementId, res) {
    if (actor.agreementScope && agreementId && actor.agreementScope !== agreementId) {
      sendJson(res, 403, { error: 'API key is scoped to a different escrow agreement', code: 'AGREEMENT_SCOPE_DENIED' });
      return false;
    }
    return true;
  }

  function serveStatic(res, fileName, contentType) {
    const filePath = path.join(PUBLIC_DIR, fileName);
    if (!fs.existsSync(filePath)) {
      sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
      return;
    }
    const content = fs.readFileSync(filePath);
    if (contentType.startsWith('text/html')) {
      sendHtml(res, 200, content.toString('utf8'));
    } else {
      sendBuffer(res, 200, content, contentType);
    }
  }

  function buildPublicSummary(slugFilter = null) {
    const agreements = slugFilter
      ? store.state.agreements.filter((a) => a.slug === slugFilter || a.id === slugFilter)
      : store.state.agreements.filter((a) => a.status === 'active');
    const gate = evaluateContinuityGate(store, {
      agreementId: slugFilter && agreements[0] ? agreements[0].id : null,
    });
    const verifiedDeposits = store.state.deposits.filter(
      (d) =>
        d.verificationStatus === 'VERIFIED' &&
        (!slugFilter || agreements.some((a) => a.id === d.agreementId))
    );
    const latestDeposit = verifiedDeposits.length > 0 ? verifiedDeposits[verifiedDeposits.length - 1] : null;
    return {
      product: 'EscrowForge',
      workspaceName: store.state.workspaceName,
      readinessScore: gate.score,
      verdict: gate.verdict,
      activeAgreements: agreements.length,
      verifiedDepositsCount: verifiedDeposits.length,
      latestVerifiedTag: latestDeposit ? latestDeposit.releaseTag : null,
      latestVerifiedLevel: latestDeposit ? latestDeposit.verifiedLevel : null,
      splitCustodyProtected: agreements.some((a) => a.splitCustody),
      jwksEndpoint: '/.well-known/jwks.json',
      activeKid: store.state.signingKeys.active.kid,
      updatedAt: store.state.updatedAt,
    };
  }

  async function handleRequest(req, res) {
    const method = (req.method || 'GET').toUpperCase();
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;

    try {
      // --- Static UI, Portal & Widget ---
      if (method === 'GET' && pathname === '/') {
        return serveStatic(res, 'index.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStatic(res, 'styles.css', 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStatic(res, 'app.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStatic(res, 'portal.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && (/^\/portal\/[a-z0-9-_]+$/i.test(pathname) || pathname === '/portal')) {
        return serveStatic(res, 'portal.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && (pathname === '/widget.js' || /^\/widget\/[a-z0-9-_]+\.js$/i.test(pathname))) {
        return serveStatic(res, 'widget.js', 'application/javascript; charset=utf-8');
      }

      // --- Public Health, JWKS, Public Summary, Release Package Downloads ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'escrowforge',
          version: '1.0.0',
          agreements: store.state.agreements.length,
          deposits: store.state.deposits.length,
          uptimeSec: Math.round(process.uptime()),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/api/public/summary') {
        const slug = urlObj.searchParams.get('slug') || null;
        return sendJson(res, 200, buildPublicSummary(slug));
      }

      const relDownloadMatch = pathname.match(/^\/api\/release-downloads\/([^/]+)$/);
      if (method === 'GET' && relDownloadMatch) {
        const dl = consumeReleaseDownload(store, decodeURIComponent(relDownloadMatch[1]));
        return sendBuffer(res, 200, dl.buffer, 'application/json; charset=utf-8', {
          'Content-Disposition': `attachment; filename="${dl.filename}"`,
          'X-EscrowForge-Watermark': dl.watermark,
          'X-EscrowForge-Payload-SHA256': dl.payloadSha256,
          'X-EscrowForge-Remaining-Downloads': String(dl.remainingDownloads),
        });
      }

      // --- Zero-Leakage PIN-Gated Beneficiary Continuity Portal ---
      const portalUnlockMatch = pathname.match(/^\/api\/portals\/([^/]+)\/unlock$/);
      if (method === 'POST' && portalUnlockMatch) {
        const slug = decodeURIComponent(portalUnlockMatch[1]);
        const portal = store.state.portals.find((p) => p.slug === slug && p.active);
        if (!portal) {
          return sendJson(res, 404, { error: 'Beneficiary continuity portal not found', code: 'PORTAL_NOT_FOUND' });
        }
        const body = await readJsonBody(req);
        if (!verifyPin(body.pin, portal.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal PIN', code: 'INVALID_PIN' });
        }
        const signed = signPortalToken(
          {
            portalId: portal.id,
            slug: portal.slug,
            agreementId: portal.agreementId,
            beneficiaryId: portal.beneficiaryId,
          },
          store.state.portalSecret
        );
        store.appendAudit({
          action: 'portal.unlocked',
          actor: `beneficiary:${portal.beneficiaryId}`,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { slug: portal.slug, jti: signed.jti },
        });
        store.save();
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.jti,
          expiresAt: new Date(signed.exp * 1000).toISOString(),
          portal: { id: portal.id, slug: portal.slug, title: portal.title },
        });
      }

      const portalBundleMatch = pathname.match(/^\/api\/portals\/([^/]+)\/bundle$/);
      if (method === 'GET' && portalBundleMatch) {
        const slug = decodeURIComponent(portalBundleMatch[1]);
        const authHeader = String(req.headers.authorization || '').trim();
        const rawTok = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
        const verified = verifyPortalToken(rawTok, store.state.portalSecret, new Set(store.state.revokedJtis));
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'Portal token invalid or revoked', code: verified.code });
        }
        if (verified.claims.slug !== slug) {
          return sendJson(res, 403, { error: 'Portal token does not match requested portal slug', code: 'PORTAL_SCOPE_DENIED' });
        }
        const agr = store.state.agreements.find((a) => a.id === verified.claims.agreementId);
        const ben = store.state.beneficiaries.find((b) => b.id === verified.claims.beneficiaryId);
        if (!agr || !ben) {
          return sendJson(res, 404, { error: 'Scoped agreement or beneficiary not found', code: 'NOT_FOUND' });
        }
        const deposits = store.state.deposits
          .filter((d) => d.agreementId === agr.id)
          .map((d) => ({
            id: d.id,
            depositNumber: d.depositNumber,
            releaseTag: d.releaseTag,
            gitCommitSha: d.gitCommitSha,
            manifestSha256: d.manifestSha256,
            fileCount: d.fileCount,
            totalSizeBytes: d.totalSizeBytes,
            coveredArtifactKinds: d.coveredArtifactKinds,
            verificationStatus: d.verificationStatus,
            verifiedLevel: d.verifiedLevel,
            splitCustodyEnabled: Boolean(d.splitCustody && d.splitCustody.enabled),
            depositedAt: d.depositedAt,
            certificate: d.certificate,
          }));
        const verifications = store.state.verifications
          .filter((v) => v.agreementId === agr.id)
          .map((v) => ({
            id: v.id,
            depositNumber: v.depositNumber,
            level: v.level,
            status: v.status,
            readinessScore: v.readinessScore,
            verifiedAt: v.verifiedAt,
            certificate: v.certificate,
          }));
        const releases = store.state.releaseRequests
          .filter((r) => r.agreementId === agr.id && r.beneficiaryId === ben.id)
          .map((r) => ({
            id: r.id,
            releaseNumber: r.releaseNumber,
            triggerType: r.triggerType,
            status: r.status,
            requestedAt: r.requestedAt,
            noticeDeadlineAt: r.noticeDeadlineAt,
            executedAt: r.executedAt,
            certificate: r.certificate,
          }));
        const gate = evaluateContinuityGate(store, { agreementId: agr.id });

        // Strictly zero-leakage projection: NO internalNotes, NO ACV, NO other beneficiaries, NO billing codes
        return sendJson(res, 200, {
          beneficiary: {
            id: ben.id,
            organizationName: ben.organizationName,
            contactName: ben.contactName,
            tier: ben.tier,
            status: ben.status,
          },
          agreement: {
            id: agr.id,
            name: agr.name,
            depositorName: agr.depositorName,
            applicationName: agr.applicationName,
            depositCadenceDays: agr.depositCadenceDays,
            requiredVerificationLevel: agr.requiredVerificationLevel,
            disputeWindowDays: agr.disputeWindowDays,
            releaseTriggers: agr.releaseTriggers,
            splitCustody: agr.splitCustody,
            legalHold: agr.legalHold,
            status: agr.status,
          },
          continuityGate: { verdict: gate.verdict, score: gate.score, reasons: gate.reasons },
          deposits,
          verifications,
          releaseRequests: releases,
          jwks: store.getJwks(),
        });
      }

      const portalReleaseMatch = pathname.match(/^\/api\/portals\/([^/]+)\/release-requests$/);
      if (method === 'POST' && portalReleaseMatch) {
        const slug = decodeURIComponent(portalReleaseMatch[1]);
        const authHeader = String(req.headers.authorization || '').trim();
        const rawTok = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
        const verified = verifyPortalToken(rawTok, store.state.portalSecret, new Set(store.state.revokedJtis));
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'Portal token invalid or revoked', code: verified.code });
        }
        if (verified.claims.slug !== slug) {
          return sendJson(res, 403, { error: 'Portal slug mismatch', code: 'PORTAL_SCOPE_DENIED' });
        }
        const body = await readJsonBody(req);
        const rel = requestRelease(
          store,
          {
            agreementId: verified.claims.agreementId,
            beneficiaryId: verified.claims.beneficiaryId,
            triggerType: body.triggerType,
            evidenceSummary: body.evidenceSummary,
            depositId: body.depositId || null,
          },
          `beneficiary:${verified.claims.beneficiaryId}`
        );
        sseHub.broadcast('release.requested', { releaseId: rel.id, agreementId: rel.agreementId, releaseNumber: rel.releaseNumber });
        await emitWebhookEvent(store, 'release.requested', { releaseId: rel.id, releaseNumber: rel.releaseNumber, agreementId: rel.agreementId });
        return sendJson(res, 201, { release: rel });
      }

      // --- Authenticated SSE Stream ---
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        sseHub.subscribe(req, res, { role: actor.role, agreementScope: actor.agreementScope });
        return;
      }

      // --- Prometheus Metrics ---
      if (method === 'GET' && pathname === '/metrics') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const txt = renderPrometheusMetrics(store);
        return sendBuffer(res, 200, Buffer.from(txt, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // --- Summary & Governance ---
      if (method === 'GET' && pathname === '/api/summary') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const gate = evaluateContinuityGate(store, { agreementId: actor.agreementScope });
        const audit = store.verifyAuditChain();
        const agreements = actor.agreementScope
          ? store.state.agreements.filter((a) => a.id === actor.agreementScope)
          : store.state.agreements;
        const deposits = actor.agreementScope
          ? store.state.deposits.filter((d) => d.agreementId === actor.agreementScope)
          : store.state.deposits;
        const beneficiaries = actor.agreementScope
          ? store.state.beneficiaries.filter((b) => b.agreementId === actor.agreementScope)
          : store.state.beneficiaries;
        const openReleases = store.state.releaseRequests.filter(
          (r) =>
            (!actor.agreementScope || r.agreementId === actor.agreementScope) &&
            ['PENDING_NOTICE', 'DISPUTED', 'ARBITRATION_GRANTED'].includes(r.status)
        );
        return sendJson(res, 200, {
          workspaceName: store.state.workspaceName,
          actor: { role: actor.role, actorId: actor.actorId, agreementScope: actor.agreementScope },
          readinessScore: gate.score,
          verdict: gate.verdict,
          workspaceFreeze: store.state.workspaceFreeze,
          counts: {
            agreements: agreements.length,
            beneficiaries: beneficiaries.length,
            deposits: deposits.length,
            verifiedDeposits: deposits.filter((d) => d.verificationStatus === 'VERIFIED').length,
            splitCustodyDeposits: deposits.filter((d) => d.splitCustody && d.splitCustody.enabled).length,
            openReleases: openReleases.length,
            activeWaivers: store.state.waivers.filter((w) => w.status === 'APPROVED').length,
            portals: store.state.portals.filter((p) => p.active).length,
            alerts: store.state.alerts.length,
          },
          totalArrCoveredCents: actor.role === 'observer'
            ? null
            : beneficiaries.reduce((s, b) => s + (Number(b.arrCoveredCents) || 0), 0),
          activeKid: store.state.signingKeys.active.kid,
          activeVaultKek: store.state.vaultKeys.activeVersion,
          auditChain: audit,
          alerts: store.state.alerts.slice(-20).reverse(),
          latestPostureCert: store.state.postureCerts[store.state.postureCerts.length - 1] || null,
        });
      }

      // --- Agreements & Beneficiaries ---
      if (method === 'POST' && pathname === '/api/agreements/lint') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintAgreement(body));
      }

      if (method === 'GET' && pathname === '/api/agreements') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const list = store.state.agreements
          .filter((a) => !actor.agreementScope || a.id === actor.agreementScope)
          .map((a) => redactAgreementForRole(a, actor.role));
        return sendJson(res, 200, { agreements: list });
      }

      if (method === 'POST' && pathname === '/api/agreements') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const agr = createAgreement(store, body, actor);
        sseHub.broadcast('agreement.created', { agreementId: agr.id, name: agr.name });
        await emitWebhookEvent(store, 'agreement.created', { agreementId: agr.id, name: agr.name });
        return sendJson(res, 201, { agreement: agr });
      }

      const legalHoldMatch = pathname.match(/^\/api\/agreements\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && legalHoldMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const agrId = decodeURIComponent(legalHoldMatch[1]);
        if (!enforceAgreementScope(actor, agrId, res)) return;
        const body = await readJsonBody(req);
        const agr = setAgreementLegalHold(store, agrId, body, actor);
        sseHub.broadcast('agreement.legal_hold', { agreementId: agr.id, legalHold: agr.legalHold });
        return sendJson(res, 200, { agreement: agr });
      }

      if (method === 'GET' && pathname === '/api/beneficiaries') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const agrFilter = urlObj.searchParams.get('agreementId');
        const list = store.state.beneficiaries
          .filter((b) => (!actor.agreementScope || b.agreementId === actor.agreementScope) && (!agrFilter || b.agreementId === agrFilter))
          .map((b) => redactBeneficiaryForRole(b, actor.role));
        return sendJson(res, 200, { beneficiaries: list });
      }

      const enrollMatch = pathname.match(/^\/api\/agreements\/([^/]+)\/beneficiaries$/);
      if (method === 'POST' && enrollMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const agrId = decodeURIComponent(enrollMatch[1]);
        if (!enforceAgreementScope(actor, agrId, res)) return;
        const body = await readJsonBody(req);
        const ben = enrollBeneficiary(store, agrId, body, actor);
        sseHub.broadcast('beneficiary.enrolled', { agreementId: agrId, beneficiaryId: ben.id, organizationName: ben.organizationName });
        await emitWebhookEvent(store, 'beneficiary.enrolled', { agreementId: agrId, beneficiaryId: ben.id, organizationName: ben.organizationName });
        return sendJson(res, 201, { beneficiary: ben });
      }

      // --- Release Deposits ---
      if (method === 'GET' && pathname === '/api/deposits') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const agrFilter = urlObj.searchParams.get('agreementId');
        const list = store.state.deposits.filter(
          (d) => (!actor.agreementScope || d.agreementId === actor.agreementScope) && (!agrFilter || d.agreementId === agrFilter)
        );
        return sendJson(res, 200, { deposits: list });
      }

      if (method === 'POST' && pathname === '/api/deposits') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'depositor']);
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!enforceAgreementScope(actor, body.agreementId, res)) return;
        const result = submitDeposit(store, body, actor);
        sseHub.broadcast('deposit.submitted', {
          depositId: result.deposit.id,
          depositNumber: result.deposit.depositNumber,
          agreementId: result.deposit.agreementId,
          releaseTag: result.deposit.releaseTag,
        });
        await emitWebhookEvent(store, 'deposit.submitted', {
          depositId: result.deposit.id,
          depositNumber: result.deposit.depositNumber,
          agreementId: result.deposit.agreementId,
          releaseTag: result.deposit.releaseTag,
          manifestSha256: result.deposit.manifestSha256,
        });
        return sendJson(res, 201, result);
      }

      // --- L1-L3 Independent Deposit Verification ---
      if (method === 'GET' && pathname === '/api/verifications') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const list = store.state.verifications.filter(
          (v) => !actor.agreementScope || v.agreementId === actor.agreementScope
        );
        return sendJson(res, 200, { verifications: list });
      }

      const verifyDepMatch = pathname.match(/^\/api\/deposits\/([^/]+)\/verify$/);
      if (method === 'POST' && verifyDepMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'verifier']);
        if (!actor) return;
        const depId = decodeURIComponent(verifyDepMatch[1]);
        const dep = store.state.deposits.find((d) => d.id === depId);
        if (dep && !enforceAgreementScope(actor, dep.agreementId, res)) return;
        const body = await readJsonBody(req);
        const verification = verifyDeposit(store, depId, body, actor);
        sseHub.broadcast('deposit.verified', {
          verificationId: verification.id,
          depositId: verification.depositId,
          agreementId: verification.agreementId,
          status: verification.status,
          level: verification.level,
        });
        await emitWebhookEvent(store, 'deposit.verified', {
          verificationId: verification.id,
          depositId: verification.depositId,
          agreementId: verification.agreementId,
          status: verification.status,
          level: verification.level,
        });
        return sendJson(res, 201, { verification });
      }

      // --- Release Trigger Governance & Statutory Dispute Window ---
      if (method === 'GET' && pathname === '/api/releases') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const list = store.state.releaseRequests.filter(
          (r) => !actor.agreementScope || r.agreementId === actor.agreementScope
        );
        return sendJson(res, 200, { releases: list });
      }

      if (method === 'POST' && pathname === '/api/releases') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!enforceAgreementScope(actor, body.agreementId, res)) return;
        const rel = requestRelease(store, body, actor);
        sseHub.broadcast('release.requested', { releaseId: rel.id, agreementId: rel.agreementId, releaseNumber: rel.releaseNumber });
        await emitWebhookEvent(store, 'release.requested', { releaseId: rel.id, releaseNumber: rel.releaseNumber, agreementId: rel.agreementId });
        return sendJson(res, 201, { release: rel });
      }

      const objectMatch = pathname.match(/^\/api\/releases\/([^/]+)\/object$/);
      if (method === 'POST' && objectMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'depositor', 'legal']);
        if (!actor) return;
        const relId = decodeURIComponent(objectMatch[1]);
        const relRef = store.state.releaseRequests.find((r) => r.id === relId);
        if (relRef && !enforceAgreementScope(actor, relRef.agreementId, res)) return;
        const body = await readJsonBody(req);
        const rel = submitDepositorObjection(store, relId, body, actor);
        sseHub.broadcast('release.disputed', { releaseId: rel.id, agreementId: rel.agreementId, releaseNumber: rel.releaseNumber });
        await emitWebhookEvent(store, 'release.disputed', { releaseId: rel.id, releaseNumber: rel.releaseNumber, agreementId: rel.agreementId });
        return sendJson(res, 200, { release: rel });
      }

      const arbitrateMatch = pathname.match(/^\/api\/releases\/([^/]+)\/arbitrate$/);
      if (method === 'POST' && arbitrateMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const relId = decodeURIComponent(arbitrateMatch[1]);
        const relRef = store.state.releaseRequests.find((r) => r.id === relId);
        if (relRef && !enforceAgreementScope(actor, relRef.agreementId, res)) return;
        const body = await readJsonBody(req);
        const rel = resolveArbitration(store, relId, body, actor);
        sseHub.broadcast('release.arbitrated', { releaseId: rel.id, agreementId: rel.agreementId, status: rel.status });
        return sendJson(res, 200, { release: rel });
      }

      const executeMatch = pathname.match(/^\/api\/releases\/([^/]+)\/execute$/);
      if (method === 'POST' && executeMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const relId = decodeURIComponent(executeMatch[1]);
        const relRef = store.state.releaseRequests.find((r) => r.id === relId);
        if (relRef && !enforceAgreementScope(actor, relRef.agreementId, res)) return;
        const body = await readJsonBody(req);
        const result = executeRelease(store, relId, body, actor);
        sseHub.broadcast('release.executed', { releaseId: result.release.id, agreementId: result.release.agreementId, certId: result.certificate.certId });
        await emitWebhookEvent(store, 'release.executed', {
          releaseId: result.release.id,
          releaseNumber: result.release.releaseNumber,
          agreementId: result.release.agreementId,
          certId: result.certificate.certId,
        });
        return sendJson(res, 200, result);
      }

      // --- Dual-Control SoD Waivers, Freeze Controls & CI/CD Continuity Gate ---
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const list = store.state.waivers.filter(
          (w) => !actor.agreementScope || w.agreementId === actor.agreementScope
        );
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'depositor', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!enforceAgreementScope(actor, body.agreementId, res)) return;
        const waiver = requestWaiver(store, body, actor);
        sseHub.broadcast('waiver.requested', { waiverId: waiver.id, agreementId: waiver.agreementId });
        return sendJson(res, 201, { waiver });
      }

      const decideWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/decide$/);
      if (method === 'POST' && decideWaiverMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const waiverId = decodeURIComponent(decideWaiverMatch[1]);
        const body = await readJsonBody(req);
        const waiver = decideWaiver(store, waiverId, body, actor);
        sseHub.broadcast('waiver.decided', { waiverId: waiver.id, status: waiver.status, agreementId: waiver.agreementId });
        return sendJson(res, 200, { waiver });
      }

      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const body = await readJsonBody(req);
        const targetAgreement = body.agreementId || actor.agreementScope || null;
        if (targetAgreement && !enforceAgreementScope(actor, targetAgreement, res)) return;
        const gate = evaluateContinuityGate(store, {
          agreementId: targetAgreement,
          strictWarn: Boolean(body.strictWarn),
          nowIso: body.nowIso || null,
        });
        const strictHttp = urlObj.searchParams.get('strict') === '1';
        if (strictHttp && !gate.allowed) {
          return sendJson(res, 409, { error: 'Escrow continuity gate blocked', code: 'ESCROW_GATE_BLOCKED', ...gate });
        }
        return sendJson(res, 200, gate);
      }

      if (method === 'POST' && pathname === '/api/freeze/workspace') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent']);
        if (!actor) return;
        const body = await readJsonBody(req);
        store.state.workspaceFreeze = {
          frozen: Boolean(body.frozen),
          reason: String(body.reason || '').trim(),
          updatedAt: new Date().toISOString(),
          updatedBy: actorLabel(actor),
        };
        store.appendAudit({
          action: store.state.workspaceFreeze.frozen ? 'workspace.frozen' : 'workspace.unfrozen',
          actor,
          resourceType: 'workspace',
          resourceId: 'freeze',
          details: store.state.workspaceFreeze,
        });
        store.save();
        sseHub.broadcast('workspace.freeze_changed', store.state.workspaceFreeze);
        return sendJson(res, 200, { workspaceFreeze: store.state.workspaceFreeze });
      }

      const agrFreezeMatch = pathname.match(/^\/api\/freeze\/agreements\/([^/]+)$/);
      if (method === 'POST' && agrFreezeMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const agrId = decodeURIComponent(agrFreezeMatch[1]);
        if (!enforceAgreementScope(actor, agrId, res)) return;
        const body = await readJsonBody(req);
        store.state.agreementFreezes[agrId] = {
          frozen: Boolean(body.frozen),
          reason: String(body.reason || '').trim(),
          updatedAt: new Date().toISOString(),
          updatedBy: actorLabel(actor),
        };
        store.appendAudit({
          action: body.frozen ? 'agreement.frozen' : 'agreement.unfrozen',
          actor,
          resourceType: 'agreement',
          resourceId: agrId,
          details: store.state.agreementFreezes[agrId],
        });
        store.save();
        return sendJson(res, 200, { agreementId: agrId, freeze: store.state.agreementFreezes[agrId] });
      }

      // --- Radar Sweep, Signing Key Rotation, Offline Cert Verify ---
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'verifier', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const sweep = runContinuityRadarSweep(store, { nowIso: body.nowIso || null, actor });
        sseHub.broadcast('radar.swept', { readinessScore: sweep.readinessScore, newAlertsCount: sweep.newAlertsCount });
        return sendJson(res, 200, sweep);
      }

      if (method === 'POST' && pathname === '/api/signing-keys/rotate') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const rotated = store.rotateSigningKey(actor);
        sseHub.broadcast('signing_key.rotated', rotated);
        return sendJson(res, 200, { ...rotated, jwks: store.getJwks() });
      }

      if (method === 'POST' && pathname === '/api/certs/verify') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.certificate, store.getJwks());
        return sendJson(res, 200, result);
      }

      // --- AES-256-GCM AAD Split-Custody Vault ---
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'verifier', 'legal']);
        if (!actor) return;
        const list = store.state.vaultArtifacts
          .filter((a) => !actor.agreementScope || a.agreementId === actor.agreementScope)
          .map(summarizeArtifact);
        return sendJson(res, 200, { activeKekVersion: store.state.vaultKeys.activeVersion, artifacts: list });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'depositor', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!enforceAgreementScope(actor, body.agreementId, res)) return;
        const stored = storeVaultArtifact(store, {
          title: body.title,
          kind: body.kind || 'legal_schedule',
          agreementId: body.agreementId || 'workspace',
          depositId: body.depositId || null,
          contentType: body.contentType || 'text/plain',
          content: body.content,
          splitCustody: Boolean(body.splitCustody),
          threshold: Number(body.threshold ?? 2),
          totalShares: Number(body.totalShares ?? 3),
          actor,
        });
        return sendJson(res, 201, stored);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'verifier', 'legal']);
        if (!actor) return;
        const artId = decodeURIComponent(vaultDecryptMatch[1]);
        const artRef = store.state.vaultArtifacts.find((a) => a.id === artId);
        if (artRef && !enforceAgreementScope(actor, artRef.agreementId, res)) return;
        const body = await readJsonBody(req);
        const decrypted = decryptVaultArtifact(store, artId, {
          reason: body.reason,
          custodianShares: body.custodianShares || null,
          actor,
        });
        return sendJson(res, 200, { artifact: decrypted.artifact, content: decrypted.content });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent']);
        if (!actor) return;
        const artId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const shredded = shredVaultArtifact(store, artId, { reason: body.reason, actor });
        return sendJson(res, 200, { artifact: shredded });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const rotated = rotateVaultKey(store, actor);
        return sendJson(res, 200, rotated);
      }

      // --- Beneficiary Portals Management ---
      if (method === 'GET' && pathname === '/api/portals') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const list = store.state.portals
          .filter((p) => !actor.agreementScope || p.agreementId === actor.agreementScope)
          .map((p) => ({
            id: p.id,
            slug: p.slug,
            title: p.title,
            agreementId: p.agreementId,
            beneficiaryId: p.beneficiaryId,
            active: p.active,
            createdAt: p.createdAt,
            portalUrl: `/portal/${p.slug}`,
          }));
        return sendJson(res, 200, { portals: list, revokedJtisCount: store.state.revokedJtis.length });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const slug = normalizeSlug(body.slug || body.title);
        const pin = String(body.pin || '').trim();
        if (!slug || pin.length < 4) {
          return sendJson(res, 400, { error: 'slug and PIN (>= 4 chars) are required', code: 'INVALID_PORTAL_INPUT' });
        }
        if (store.state.portals.some((p) => p.slug === slug)) {
          return sendJson(res, 409, { error: 'Portal slug already exists', code: 'PORTAL_SLUG_EXISTS' });
        }
        const agr = store.state.agreements.find((a) => a.id === body.agreementId);
        const ben = store.state.beneficiaries.find((b) => b.id === body.beneficiaryId && b.agreementId === body.agreementId);
        if (!agr || !ben) {
          return sendJson(res, 404, { error: 'Agreement or enrolled beneficiary not found', code: 'NOT_FOUND' });
        }
        const portal = {
          id: randomId('prt', 6),
          slug,
          title: String(body.title || `${ben.organizationName} Continuity Portal`).trim(),
          agreementId: agr.id,
          beneficiaryId: ben.id,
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
          details: { slug: portal.slug, agreementId: agr.id, beneficiaryId: ben.id },
        });
        store.save();
        return sendJson(res, 201, {
          portal: {
            id: portal.id,
            slug: portal.slug,
            title: portal.title,
            agreementId: portal.agreementId,
            beneficiaryId: portal.beneficiaryId,
            portalUrl: `/portal/${portal.slug}`,
          },
        });
      }

      if (method === 'POST' && pathname === '/api/portals/tokens/revoke') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) {
          return sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
        }
        if (!store.state.revokedJtis.includes(jti)) {
          store.state.revokedJtis.push(jti);
        }
        store.appendAudit({
          action: 'portal.token_revoked',
          actor,
          resourceType: 'portal_token',
          resourceId: jti,
          details: { revoked: true },
        });
        store.save();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // --- Webhooks ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent']);
        if (!actor) return;
        const hooks = store.state.webhooks.map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          format: w.format,
          active: w.active,
          rotatedAt: w.rotatedAt,
          createdAt: w.createdAt,
        }));
        return sendJson(res, 200, { webhooks: hooks, deliveries: store.state.webhookDeliveries.slice(-30).reverse() });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const hook = registerWebhook(store, {
          name: body.name,
          url: body.url,
          events: body.events,
          format: body.format,
          allowLocalhost: Boolean(allowLocalhostWebhooks && body.allowLocalhost),
          actor,
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent']);
        if (!actor) return;
        const rotated = rotateWebhookSecret(store, decodeURIComponent(whRotateMatch[1]), actor);
        return sendJson(res, 200, rotated);
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
      if (method === 'POST' && whTestMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent']);
        if (!actor) return;
        const hook = store.state.webhooks.find((w) => w.id === decodeURIComponent(whTestMatch[1]));
        if (!hook) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const delivery = await deliverSingleWebhook(store, hook, 'webhook.test', { workspaceName: store.state.workspaceName, testedBy: actorLabel(actor) });
        return sendJson(res, 200, { delivery });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent']);
        if (!actor) return;
        const delivery = await replayDelivery(store, decodeURIComponent(whReplayMatch[1]), actor);
        return sendJson(res, 200, { delivery });
      }

      // --- API Keys ---
      if (method === 'GET' && pathname === '/api/keys') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const keys = store.state.apiKeys.map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          agreementScope: k.agreementScope,
          keyPrefix: k.keyPrefix,
          active: k.active,
          createdAt: k.createdAt,
        }));
        return sendJson(res, 200, { keys });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const role = String(body.role || '').trim();
        if (!ROLES.includes(role)) {
          return sendJson(res, 400, { error: `role must be one of: ${ROLES.join(', ')}`, code: 'INVALID_ROLE' });
        }
        const gen = generateApiKey(role);
        const rec = {
          id: randomId('key', 6),
          name: String(body.name || `${role} key`).trim(),
          role,
          agreementScope: body.agreementScope ? String(body.agreementScope) : null,
          keyHash: gen.keyHash,
          keyPrefix: gen.keyPrefix,
          active: true,
          createdAt: new Date().toISOString(),
          createdBy: actorLabel(actor),
        };
        store.state.apiKeys.push(rec);
        store.appendAudit({
          action: 'api_key.created',
          actor,
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { role: rec.role, agreementScope: rec.agreementScope },
        });
        store.save();
        return sendJson(res, 201, {
          key: { id: rec.id, name: rec.name, role: rec.role, agreementScope: rec.agreementScope, keyPrefix: rec.keyPrefix },
          rawKey: gen.rawKey,
        });
      }

      const revokeKeyMatch = pathname.match(/^\/api\/keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeKeyMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const keyRec = store.state.apiKeys.find((k) => k.id === decodeURIComponent(revokeKeyMatch[1]));
        if (!keyRec) return sendJson(res, 404, { error: 'API key not found', code: 'KEY_NOT_FOUND' });
        keyRec.active = false;
        store.appendAudit({
          action: 'api_key.revoked',
          actor,
          resourceType: 'api_key',
          resourceId: keyRec.id,
          details: { role: keyRec.role },
        });
        store.save();
        return sendJson(res, 200, { revoked: true, id: keyRec.id });
      }

      // --- Exports & Audit Ledger ---
      if (method === 'GET' && pathname === '/api/exports/deposits.csv') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const csvBuf = exportDepositsCsv(store);
        return sendBuffer(res, 200, csvBuf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="escrowforge-deposits.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/agreements.csv') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const csvBuf = exportAgreementsCsv(store);
        return sendBuffer(res, 200, csvBuf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="escrowforge-agreements.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/releases.csv') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        const csvBuf = exportReleasesCsv(store);
        return sendBuffer(res, 200, csvBuf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="escrowforge-releases.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/continuity-pack.html') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        return sendHtml(res, 200, renderContinuityPackHtml(store));
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'escrow_agent', 'legal', 'verifier']);
        if (!actor) return;
        return sendJson(res, 200, buildForensicBundleJson(store));
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        return sendJson(res, 200, {
          verification: store.verifyAuditChain(),
          entries: store.state.auditLog.slice(-100).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        const actor = requireAuth(req, res, urlObj, ROLES);
        if (!actor) return;
        return sendJson(res, 200, store.verifyAuditChain());
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.details ? { details: err.details } : {}),
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      sendJson(res, 500, { error: err.message || 'Unhandled server error', code: 'INTERNAL_ERROR' });
    });
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return {
    server,
    store,
    sseHub,
    seedResult,
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4060);
  const dataFile = process.env.ESCROWFORGE_DATA || path.join(__dirname, '..', 'data', 'escrowforge-state.json');
  const { server, seedResult } = createServer({ dataFile, seedDemo: true });
  server.listen(port, '127.0.0.1', () => {
    console.log(`EscrowForge Enterprise Continuity Vault listening on http://127.0.0.1:${port}`);
    if (seedResult.seeded) {
      console.log('Seeded Demo API Keys:', JSON.stringify(seedResult.apiKeys, null, 2));
      console.log('Seeded Beneficiary Portal:', JSON.stringify(seedResult.demoPortal));
    }
  });
}

module.exports = { createServer, STRICT_CSP };
