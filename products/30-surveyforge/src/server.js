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
  hashPin,
  verifyPin,
  generateApiKey,
  generateEd25519Keypair,
  signToken,
  verifyToken,
  verifyAttestationCertificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  evaluateEligibility,
  recordFatigueEvent
} = require('./targeting-engine');
const {
  createSurvey,
  updateSurvey,
  cloneSurvey,
  verifySurveyPin,
  validateAndSubmitResponse,
  shredResponsePii,
  toPublicSurveySchema,
  toObserverMaskedResponse,
  toPortalSafeTestimonial
} = require('./survey-engine');
const { BUILTIN_THEMES } = require('./sentiment-engine');
const {
  maybeCreateFollowUpCase,
  updateFollowUpCase,
  acceptResponseSaveOffer,
  runFollowUpSlaSweep
} = require('./workflow-engine');
const {
  computeVocAnalytics,
  toPortalSafeAnalytics,
  issueAttestationCertificate
} = require('./analytics-engine');
const {
  dispatchWebhooks,
  deliverSingleWebhook,
  rotateWebhookSecret
} = require('./webhook-engine');
const {
  exportResponsesCsv,
  exportFollowUpsCsv,
  exportThemesCsv,
  exportAuditCsv,
  renderVocReportHtml,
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

function serveStaticFile(res, fileName, contentType, extraHeaders = {}) {
  const fullPath = path.join(PUBLIC_DIR, fileName);
  if (!fs.existsSync(fullPath)) {
    sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
    return;
  }
  const content = fs.readFileSync(fullPath);
  sendBuffer(res, 200, content, contentType, extraHeaders);
}

function createSurveyForgeServer(options = {}) {
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : path.join(__dirname, '..', 'data', 'surveyforge-state.json');

  const store = new AtomicJsonStore(dataFile, () => createInitialState({
    allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks)
  }));
  const state = store.load();
  if (options.allowLoopbackWebhooks !== undefined) {
    state.workspace.allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  }
  const sseHub = new SseHub();

  function persist() {
    store.save();
  }

  function authenticateRequest(req, parsedUrl) {
    const authHeader = req.headers.authorization || '';
    let rawKey = req.headers['x-api-key'] || '';
    if (!rawKey && authHeader.toLowerCase().startsWith('bearer ')) {
      rawKey = authHeader.slice(7).trim();
    }
    if (!rawKey && parsedUrl.searchParams.get('apiKey')) {
      rawKey = parsedUrl.searchParams.get('apiKey').trim();
    }
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const keyRec = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
    if (!keyRec) return null;
    return {
      keyId: keyRec.id,
      name: keyRec.name,
      role: keyRec.role,
      prefix: keyRec.prefix
    };
  }

  function requireAuth(req, parsedUrl, allowedRoles = ['admin', 'cs_pm', 'observer']) {
    const principal = authenticateRequest(req, parsedUrl);
    if (!principal) {
      const err = new Error('Missing or invalid API key');
      err.statusCode = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (!allowedRoles.includes(principal.role)) {
      const err = new Error(`Role '${principal.role}' is not permitted for this action`);
      err.statusCode = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
    return principal;
  }

  function sanitizeFollowUpForRole(item, role) {
    if (role === 'observer') {
      const clone = { ...item };
      delete clone.internalNotes;
      delete clone.respondentEmail;
      return clone;
    }
    return item;
  }

  function getPortalFromRequest(req, parsedUrl) {
    const token = parsedUrl.searchParams.get('token') || req.headers['x-portal-token'] || '';
    const verified = verifyToken(token, state.workspace.tokenSecret, state.revokedJtis || [], 'SFPT1');
    if (!verified.valid) {
      const status = verified.code === 'TOKEN_REVOKED' ? 401 : (verified.code === 'TOKEN_EXPIRED' ? 410 : 401);
      const err = new Error(verified.error);
      err.statusCode = status;
      err.code = verified.code;
      throw err;
    }
    const portal = (state.portals || []).find((p) => p.jti === verified.payload.jti || p.id === verified.payload.portalId);
    if (!portal) {
      const err = new Error('Portal link not found');
      err.statusCode = 404;
      err.code = 'PORTAL_NOT_FOUND';
      throw err;
    }
    return { portal, tokenPayload: verified.payload };
  }

  function checkPortalPinUnlock(req, portal) {
    if (!portal.requirePin) return true;
    const unlockTok = req.headers['x-portal-unlock'] || '';
    if (!unlockTok) return false;
    const v = verifyToken(unlockTok, state.workspace.tokenSecret, state.revokedJtis || [], 'SFPU1');
    return v.valid && v.payload.targetId === portal.id;
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    // CORS headers for embeddable widget & portal calls
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-Portal-Token, X-Portal-Unlock, X-Survey-Unlock');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // ─── Static & Discovery Routes ────────────────────────────────────────────
    if (method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, {
        status: 'ok',
        product: 'SurveyForge',
        version: '1.0.0',
        workspace: state.workspace.name,
        surveys: state.surveys.length,
        responses: state.responses.length,
        ts: new Date().toISOString()
      });
    }

    if (method === 'GET' && pathname === '/metrics') {
      return sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
    }

    if (method === 'GET' && pathname === '/.well-known/surveyforge-keys.json') {
      return sendJson(res, 200, {
        issuer: state.workspace.name,
        keys: (state.signingKeys || []).map((k) => ({ ...k.jwk, status: k.status, createdAt: k.createdAt }))
      });
    }

    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
    }
    if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
      return serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/app.js') {
      return serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/portal.js') {
      return serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/styles.css') {
      return serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
    }
    if (method === 'GET' && (pathname === '/widget.js' || /^\/widget\/[^/]+\.js$/.test(pathname))) {
      return serveStaticFile(res, 'widget.js', 'application/javascript; charset=utf-8', {
        'Cache-Control': 'public, max-age=60'
      });
    }

    // ─── Public Widget & Survey Respondent Routes ─────────────────────────────
    if (method === 'POST' && pathname === '/api/public/eligibility') {
      const body = await readJsonBody(req);
      const nowMs = body.nowMs ? Number(body.nowMs) : Date.now();
      const result = evaluateEligibility(state, body, { nowMs });
      const respondentKey = String(body.respondentKey || body.userId || body.email || '').trim().toLowerCase();

      if (result.eligible && result.survey) {
        if (respondentKey && body.recordImpression !== false) {
          recordFatigueEvent(state, {
            surveyId: result.survey.id,
            respondentKey,
            type: 'impression',
            metadata: { pageUrl: body.pageUrl || body.traits?.pageUrl || '' },
            nowIso: new Date(nowMs).toISOString()
          });
          persist();
        }
        return sendJson(res, 200, {
          eligible: true,
          reason: 'MATCHED',
          survey: toPublicSurveySchema(result.survey)
        });
      }

      if (respondentKey && ['GLOBAL_FATIGUE_COOLDOWN', 'SURVEY_COOLDOWN_ACTIVE', 'DISMISS_COOLDOWN_ACTIVE', 'ALREADY_COMPLETED', 'RESPONDENT_OPTED_OUT'].includes(result.reason)) {
        const matchedEval = (result.evaluations || []).find((e) => e.reason === result.reason);
        recordFatigueEvent(state, {
          surveyId: matchedEval?.surveyId || 'global',
          respondentKey,
          type: 'fatigue_blocked',
          metadata: { reason: result.reason },
          nowIso: new Date(nowMs).toISOString()
        });
        persist();
      }
      return sendJson(res, 200, {
        eligible: false,
        reason: result.reason,
        detail: result.detail,
        nextEligibleAt: result.nextEligibleAt,
        survey: null
      });
    }

    if (method === 'POST' && pathname === '/api/public/dismiss') {
      const body = await readJsonBody(req);
      const survey = state.surveys.find((s) => s.id === body.surveyId || s.slug === body.surveySlug);
      if (!survey) {
        return sendJson(res, 404, { error: 'Survey not found', code: 'SURVEY_NOT_FOUND' });
      }
      const respondentKey = String(body.respondentKey || body.userId || body.email || '').trim().toLowerCase();
      if (!respondentKey) {
        return sendJson(res, 400, { error: 'respondentKey is required', code: 'RESPONDENT_REQUIRED' });
      }
      const entry = recordFatigueEvent(state, {
        surveyId: survey.id,
        respondentKey,
        type: 'dismissed',
        nowIso: body.nowIso || new Date().toISOString()
      });
      persist();
      sseHub.broadcast('survey.dismissed', { surveyId: survey.id, surveySlug: survey.slug });
      return sendJson(res, 200, { dismissed: true, entry });
    }

    const pubSurveyUnlockMatch = pathname.match(/^\/api\/public\/surveys\/([^/]+)\/unlock$/);
    if (method === 'POST' && pubSurveyUnlockMatch) {
      const slugOrId = decodeURIComponent(pubSurveyUnlockMatch[1]);
      const survey = state.surveys.find((s) => s.slug === slugOrId || s.id === slugOrId);
      if (!survey) return sendJson(res, 404, { error: 'Survey not found', code: 'SURVEY_NOT_FOUND' });
      const body = await readJsonBody(req);
      if (!verifySurveyPin(survey, body.pin)) {
        return sendJson(res, 401, { error: 'Invalid survey PIN', code: 'INVALID_PIN' });
      }
      const unlock = signToken({ targetId: survey.id, scope: 'survey_unlock' }, state.workspace.tokenSecret, 3600, 'SFPU1');
      return sendJson(res, 200, { unlocked: true, unlockToken: unlock.token, survey: toPublicSurveySchema(survey) });
    }

    const pubSurveyMatch = pathname.match(/^\/api\/public\/surveys\/([^/]+)$/);
    if (method === 'GET' && pubSurveyMatch) {
      const slugOrId = decodeURIComponent(pubSurveyMatch[1]);
      const inviteToken = parsedUrl.searchParams.get('invite') || '';
      let inviteContext = null;
      let survey = state.surveys.find((s) => s.slug === slugOrId || s.id === slugOrId);

      if (inviteToken) {
        const v = verifyToken(inviteToken, state.workspace.tokenSecret, state.revokedJtis || [], 'SFSV1');
        if (!v.valid) {
          return sendJson(res, v.code === 'TOKEN_EXPIRED' ? 410 : 401, { error: v.error, code: v.code });
        }
        if ((state.usedInviteJtis || []).includes(v.payload.jti)) {
          return sendJson(res, 409, { error: 'Invite link already submitted', code: 'INVITE_ALREADY_USED' });
        }
        survey = state.surveys.find((s) => s.id === v.payload.surveyId);
        inviteContext = {
          respondentName: v.payload.respondentName || null,
          accountName: v.payload.accountName || null,
          plan: v.payload.plan || null
        };
      }

      if (!survey) return sendJson(res, 404, { error: 'Survey not found', code: 'SURVEY_NOT_FOUND' });
      if (survey.requirePin && !inviteToken) {
        const unlockTok = req.headers['x-survey-unlock'] || '';
        const v = unlockTok ? verifyToken(unlockTok, state.workspace.tokenSecret, state.revokedJtis || [], 'SFPU1') : { valid: false };
        if (!v.valid || v.payload.targetId !== survey.id) {
          return sendJson(res, 200, {
            locked: true,
            requirePin: true,
            survey: { id: survey.id, slug: survey.slug, title: survey.title, requirePin: true, branding: survey.branding }
          });
        }
      }
      return sendJson(res, 200, {
        locked: false,
        survey: toPublicSurveySchema(survey),
        inviteContext
      });
    }

    if (method === 'POST' && pathname === '/api/public/responses') {
      const body = await readJsonBody(req);
      let survey = state.surveys.find((s) => s.id === body.surveyId || s.slug === body.surveySlug);
      let inviteJti = null;
      const mergedPayload = { ...body };

      if (body.inviteToken) {
        const v = verifyToken(body.inviteToken, state.workspace.tokenSecret, state.revokedJtis || [], 'SFSV1');
        if (!v.valid) {
          return sendJson(res, v.code === 'TOKEN_EXPIRED' ? 410 : 401, { error: v.error, code: v.code });
        }
        if ((state.usedInviteJtis || []).includes(v.payload.jti)) {
          return sendJson(res, 409, { error: 'This personalized invite has already been submitted', code: 'INVITE_ALREADY_USED' });
        }
        survey = state.surveys.find((s) => s.id === v.payload.surveyId);
        inviteJti = v.payload.jti;
        mergedPayload.channel = 'email_invite';
        mergedPayload.respondent = {
          ...(body.respondent || {}),
          respondentKey: v.payload.respondentKey || body.respondent?.respondentKey,
          email: v.payload.respondentEmail || body.respondent?.email,
          name: v.payload.respondentName || body.respondent?.name,
          role: v.payload.role || body.respondent?.role,
          country: v.payload.country || body.respondent?.country
        };
        mergedPayload.account = {
          ...(body.account || {}),
          id: v.payload.accountId || body.account?.id,
          name: v.payload.accountName || body.account?.name,
          plan: v.payload.plan || body.account?.plan,
          arrCents: v.payload.arrCents !== undefined ? v.payload.arrCents : body.account?.arrCents
        };
      }

      if (!survey) return sendJson(res, 404, { error: 'Survey not found', code: 'SURVEY_NOT_FOUND' });

      if (survey.requirePin && !inviteJti) {
        const unlockTok = req.headers['x-survey-unlock'] || body.unlockToken || '';
        const v = unlockTok ? verifyToken(unlockTok, state.workspace.tokenSecret, state.revokedJtis || [], 'SFPU1') : { valid: false };
        if (!v.valid || v.payload.targetId !== survey.id) {
          return sendJson(res, 401, { error: 'PIN unlock required before submitting', code: 'PIN_REQUIRED' });
        }
      }

      const { response, duplicate, matchedSaveOffer } = validateAndSubmitResponse(state, survey, mergedPayload, {
        inviteJti,
        nowIso: body.nowIso || new Date().toISOString()
      });

      if (duplicate) {
        return sendJson(res, 200, {
          duplicate: true,
          responseId: response.id,
          scoreBucket: response.scoreBucket,
          thankYouMessage: survey.branding.thankYouMessage
        });
      }

      if (inviteJti) {
        if (!Array.isArray(state.usedInviteJtis)) state.usedInviteJtis = [];
        state.usedInviteJtis.push(inviteJti);
      }

      recordFatigueEvent(state, {
        surveyId: survey.id,
        respondentKey: response.respondent.respondentKey,
        type: 'completed',
        nowIso: response.submittedAt
      });

      const followUp = maybeCreateFollowUpCase(state, response);
      appendAudit(state, 'response.submitted', response.respondent.hashedId, {
        responseId: response.id,
        surveySlug: survey.slug,
        scoreBucket: response.scoreBucket,
        churnRisk: response.churnRisk.score,
        followUpCaseId: followUp ? followUp.id : null
      });
      persist();

      sseHub.broadcast('response.submitted', {
        responseId: response.id,
        surveySlug: survey.slug,
        surveyType: survey.type,
        primaryScore: response.primaryScore,
        scoreBucket: response.scoreBucket,
        sentiment: response.sentiment.label,
        churnRisk: response.churnRisk.score
      });

      const whData = {
        responseId: response.id,
        surveyId: survey.id,
        surveySlug: survey.slug,
        surveyType: survey.type,
        primaryScore: response.primaryScore,
        scoreBucket: response.scoreBucket,
        sentiment: response.sentiment,
        churnRisk: response.churnRisk,
        account: response.account,
        followUpCaseId: followUp ? followUp.id : null
      };
      await dispatchWebhooks(state, 'response.submitted', whData);
      if (followUp) {
        sseHub.broadcast('detractor.alert', {
          caseId: followUp.id,
          accountName: followUp.accountName,
          priority: followUp.priority,
          arrCents: followUp.arrCents
        });
        await dispatchWebhooks(state, 'detractor.alert', {
          caseId: followUp.id,
          responseId: response.id,
          accountName: followUp.accountName,
          arrCents: followUp.arrCents,
          priority: followUp.priority,
          triggerReason: followUp.triggerReason
        });
      }
      persist();

      return sendJson(res, 201, {
        submitted: true,
        responseId: response.id,
        surveySlug: survey.slug,
        primaryScore: response.primaryScore,
        scoreBucket: response.scoreBucket,
        sentimentLabel: response.sentiment.label,
        saveOffer: matchedSaveOffer && !response.saveOffer?.accepted ? matchedSaveOffer : null,
        saveOfferAccepted: Boolean(response.saveOffer?.accepted),
        thankYouMessage: survey.branding.thankYouMessage
      });
    }

    const acceptOfferMatch = pathname.match(/^\/api\/public\/responses\/([^/]+)\/accept-offer$/);
    if (method === 'POST' && acceptOfferMatch) {
      const responseId = decodeURIComponent(acceptOfferMatch[1]);
      const { response, followUp } = acceptResponseSaveOffer(state, responseId);
      appendAudit(state, 'retention.offer_accepted', response.respondent.hashedId, {
        responseId: response.id,
        offerId: response.saveOffer.offerId,
        savedArrCents: response.account.arrCents
      });
      persist();
      sseHub.broadcast('retention.saved', {
        responseId: response.id,
        accountName: response.account.name,
        savedArrCents: response.account.arrCents
      });
      await dispatchWebhooks(state, 'retention.saved', {
        responseId: response.id,
        account: response.account,
        saveOffer: response.saveOffer,
        followUpCaseId: followUp ? followUp.id : null
      });
      persist();
      return sendJson(res, 200, {
        accepted: true,
        responseId: response.id,
        saveOffer: response.saveOffer,
        followUpStatus: followUp ? followUp.status : null
      });
    }

    if (method === 'POST' && pathname === '/api/public/opt-out') {
      const body = await readJsonBody(req);
      let respondentKey = '';
      if (body.token) {
        const v = verifyToken(body.token, state.workspace.tokenSecret, state.revokedJtis || [], 'SFUN1');
        if (!v.valid) {
          return sendJson(res, 401, { error: v.error, code: v.code });
        }
        respondentKey = String(v.payload.respondentKey || '').trim().toLowerCase();
      } else if (body.respondentKey) {
        respondentKey = String(body.respondentKey).trim().toLowerCase();
      }
      if (!respondentKey) {
        return sendJson(res, 400, { error: 'Valid opt-out token or respondentKey required', code: 'OPT_OUT_KEY_REQUIRED' });
      }
      if (!Array.isArray(state.optOuts)) state.optOuts = [];
      let rec = state.optOuts.find((o) => o.respondentKey === respondentKey);
      if (!rec) {
        rec = {
          respondentKey,
          reason: String(body.reason || 'user_unsubscribed').slice(0, 200),
          optedOutAt: new Date().toISOString()
        };
        state.optOuts.push(rec);
        appendAudit(state, 'respondent.opted_out', 'public', { respondentKeyHash: sha256Hex(respondentKey).slice(0, 16) });
        persist();
      }
      return sendJson(res, 200, { optedOut: true, optedOutAt: rec.optedOutAt });
    }

    // ─── Zero-Leakage Stakeholder / Customer Feedback Portal Routes ──────────
    if (method === 'POST' && pathname === '/api/portal/unlock') {
      const { portal } = getPortalFromRequest(req, parsedUrl);
      const body = await readJsonBody(req);
      if (!portal.requirePin) {
        return sendJson(res, 200, { unlocked: true, unlockToken: null });
      }
      if (!verifyPin(body.pin, portal.pinHash)) {
        return sendJson(res, 401, { error: 'Invalid portal PIN', code: 'INVALID_PIN' });
      }
      const unlock = signToken({ targetId: portal.id, scope: 'portal_unlock' }, state.workspace.tokenSecret, 3600, 'SFPU1');
      return sendJson(res, 200, { unlocked: true, unlockToken: unlock.token });
    }

    if (method === 'GET' && pathname === '/api/portal/summary') {
      const { portal } = getPortalFromRequest(req, parsedUrl);
      if (portal.requirePin && !checkPortalPinUnlock(req, portal)) {
        return sendJson(res, 200, {
          locked: true,
          requirePin: true,
          portal: { id: portal.id, label: portal.label, workspaceName: state.workspace.name }
        });
      }
      const rawAnalytics = computeVocAnalytics(state);
      const safeAnalytics = toPortalSafeAnalytics(rawAnalytics);
      const testimonials = (state.responses || [])
        .filter((r) => r.publicTestimonialApproved && r.comment)
        .map(toPortalSafeTestimonial)
        .slice(0, 20);
      const latestAttestation = (state.attestations || []).length > 0
        ? (() => {
          const a = state.attestations[state.attestations.length - 1];
          return {
            certId: a.certId,
            periodLabel: a.periodLabel,
            kid: a.kid,
            issuedAt: a.issuedAt,
            npsScore: a.claims.npsScore,
            csatPct: a.claims.csatPct,
            token: a.token
          };
        })()
        : null;

      return sendJson(res, 200, {
        locked: false,
        portal: {
          id: portal.id,
          label: portal.label,
          workspaceName: state.workspace.name,
          expiresAt: portal.expiresAt
        },
        analytics: safeAnalytics,
        testimonials,
        latestAttestation
      });
    }

    if (method === 'GET' && pathname === '/api/portal/report.html') {
      const { portal } = getPortalFromRequest(req, parsedUrl);
      if (portal.requirePin && !checkPortalPinUnlock(req, portal)) {
        return sendJson(res, 401, { error: 'Portal PIN unlock required', code: 'PIN_REQUIRED' });
      }
      return sendText(res, 200, renderVocReportHtml(state, 'portal'), 'text/html; charset=utf-8');
    }

    // ─── Public or Auth Attestation Verification ──────────────────────────────
    if (method === 'POST' && pathname === '/api/attestations/verify') {
      const body = await readJsonBody(req);
      const result = verifyAttestationCertificate(body.token, state.signingKeys || []);
      return sendJson(res, result.valid ? 200 : 400, result);
    }

    // ─── Authenticated Operations Studio & API Routes ─────────────────────────
    if (method === 'GET' && pathname === '/api/stream') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      sseHub.subscribe(res, { actor: principal.name, role: principal.role });
      return;
    }

    if (method === 'GET' && pathname === '/api/workspace') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      return sendJson(res, 200, {
        principal,
        workspace: {
          id: state.workspace.id,
          name: state.workspace.name,
          globalCooldownDays: state.workspace.globalCooldownDays,
          dismissCooldownDays: state.workspace.dismissCooldownDays,
          defaultCsmOwner: state.workspace.defaultCsmOwner,
          slaHoursByPriority: state.workspace.slaHoursByPriority,
          allowLoopbackWebhooks: state.workspace.allowLoopbackWebhooks,
          createdAt: state.workspace.createdAt
        }
      });
    }

    if (method === 'PATCH' && pathname === '/api/workspace') {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      const body = await readJsonBody(req);
      if (body.name !== undefined) state.workspace.name = String(body.name).trim().slice(0, 120) || state.workspace.name;
      if (body.globalCooldownDays !== undefined) state.workspace.globalCooldownDays = Math.max(0, Math.round(Number(body.globalCooldownDays)));
      if (body.dismissCooldownDays !== undefined) state.workspace.dismissCooldownDays = Math.max(0, Math.round(Number(body.dismissCooldownDays)));
      if (body.defaultCsmOwner !== undefined) state.workspace.defaultCsmOwner = String(body.defaultCsmOwner).trim().slice(0, 120);
      if (body.slaHoursByPriority && typeof body.slaHoursByPriority === 'object') {
        state.workspace.slaHoursByPriority = { ...state.workspace.slaHoursByPriority, ...body.slaHoursByPriority };
      }
      if (body.allowLoopbackWebhooks !== undefined) {
        state.workspace.allowLoopbackWebhooks = Boolean(body.allowLoopbackWebhooks);
      }
      appendAudit(state, 'workspace.updated', principal.name, { globalCooldownDays: state.workspace.globalCooldownDays });
      persist();
      return sendJson(res, 200, {
        workspace: {
          id: state.workspace.id,
          name: state.workspace.name,
          globalCooldownDays: state.workspace.globalCooldownDays,
          dismissCooldownDays: state.workspace.dismissCooldownDays,
          defaultCsmOwner: state.workspace.defaultCsmOwner,
          slaHoursByPriority: state.workspace.slaHoursByPriority,
          allowLoopbackWebhooks: state.workspace.allowLoopbackWebhooks
        }
      });
    }

    // Surveys CRUD
    if (method === 'GET' && pathname === '/api/surveys') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const statusFilter = parsedUrl.searchParams.get('status');
      const typeFilter = parsedUrl.searchParams.get('type');
      let list = state.surveys.map((s) => {
        const resps = state.responses.filter((r) => r.surveyId === s.id);
        const clone = { ...s };
        delete clone.accessPinHash;
        return {
          ...clone,
          responseCount: resps.length
        };
      });
      if (statusFilter) list = list.filter((s) => s.status === statusFilter);
      if (typeFilter) list = list.filter((s) => s.type === typeFilter);
      return sendJson(res, 200, { surveys: list });
    }

    if (method === 'POST' && pathname === '/api/surveys') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const body = await readJsonBody(req);
      const survey = createSurvey(state, body);
      appendAudit(state, 'survey.created', principal.name, { surveyId: survey.id, slug: survey.slug, type: survey.type });
      persist();
      sseHub.broadcast('survey.created', { surveyId: survey.id, slug: survey.slug, type: survey.type });
      const out = { ...survey };
      delete out.accessPinHash;
      return sendJson(res, 201, { survey: out });
    }

    const surveyCloneMatch = pathname.match(/^\/api\/surveys\/([^/]+)\/clone$/);
    if (method === 'POST' && surveyCloneMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const body = await readJsonBody(req);
      const cloned = cloneSurvey(state, decodeURIComponent(surveyCloneMatch[1]), body);
      appendAudit(state, 'survey.cloned', principal.name, { sourceId: surveyCloneMatch[1], clonedId: cloned.id });
      persist();
      const out = { ...cloned };
      delete out.accessPinHash;
      return sendJson(res, 201, { survey: out });
    }

    const surveyInviteMatch = pathname.match(/^\/api\/surveys\/([^/]+)\/invite-link$/);
    if (method === 'POST' && surveyInviteMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const surveyId = decodeURIComponent(surveyInviteMatch[1]);
      const survey = state.surveys.find((s) => s.id === surveyId || s.slug === surveyId);
      if (!survey) return sendJson(res, 404, { error: 'Survey not found', code: 'SURVEY_NOT_FOUND' });
      const body = await readJsonBody(req);
      const respondentKey = String(body.respondentKey || body.email || randomId('inv')).trim().toLowerCase();
      const ttlSeconds = Math.max(300, Number(body.ttlDays ?? 14) * 86400);
      const invite = signToken(
        {
          surveyId: survey.id,
          surveySlug: survey.slug,
          respondentKey,
          respondentEmail: body.email || null,
          respondentName: body.name || null,
          role: body.role || 'user',
          country: body.country || 'US',
          accountId: body.accountId || null,
          accountName: body.accountName || null,
          plan: body.plan || 'unknown',
          arrCents: Math.max(0, Math.round(Number(body.arrCents || 0)))
        },
        state.workspace.tokenSecret,
        ttlSeconds,
        'SFSV1'
      );
      const optOut = signToken({ respondentKey }, state.workspace.tokenSecret, 86400 * 180, 'SFUN1');
      appendAudit(state, 'survey.invite_issued', principal.name, { surveySlug: survey.slug, jti: invite.payload.jti });
      persist();
      return sendJson(res, 201, {
        surveySlug: survey.slug,
        jti: invite.payload.jti,
        inviteToken: invite.token,
        inviteUrl: `/portal?survey=${encodeURIComponent(survey.slug)}&invite=${encodeURIComponent(invite.token)}`,
        optOutToken: optOut.token,
        expiresAt: new Date(invite.payload.exp * 1000).toISOString()
      });
    }

    const surveyIdMatch = pathname.match(/^\/api\/surveys\/([^/]+)$/);
    if (surveyIdMatch) {
      const idOrSlug = decodeURIComponent(surveyIdMatch[1]);
      if (method === 'GET') {
        requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
        const survey = state.surveys.find((s) => s.id === idOrSlug || s.slug === idOrSlug);
        if (!survey) return sendJson(res, 404, { error: 'Survey not found', code: 'SURVEY_NOT_FOUND' });
        const out = { ...survey };
        delete out.accessPinHash;
        return sendJson(res, 200, { survey: out });
      }
      if (method === 'PATCH') {
        const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
        const body = await readJsonBody(req);
        const updated = updateSurvey(state, idOrSlug, body);
        appendAudit(state, 'survey.updated', principal.name, { surveyId: updated.id, status: updated.status, version: updated.version });
        persist();
        const out = { ...updated };
        delete out.accessPinHash;
        return sendJson(res, 200, { survey: out });
      }
    }

    // Responses & Sentiment
    if (method === 'GET' && pathname === '/api/responses') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      let list = [...state.responses];
      const surveyId = parsedUrl.searchParams.get('surveyId');
      const bucket = parsedUrl.searchParams.get('bucket');
      const sentiment = parsedUrl.searchParams.get('sentiment');
      const theme = parsedUrl.searchParams.get('theme');
      if (surveyId) list = list.filter((r) => r.surveyId === surveyId || r.surveySlug === surveyId);
      if (bucket) list = list.filter((r) => r.scoreBucket === bucket);
      if (sentiment) list = list.filter((r) => r.sentiment?.label === sentiment);
      if (theme) list = list.filter((r) => (r.sentiment?.themes || []).includes(theme));
      list.sort((a, b) => Date.parse(b.submittedAt) - Date.parse(a.submittedAt));
      const mapped = principal.role === 'observer' ? list.map(toObserverMaskedResponse) : list;
      return sendJson(res, 200, { total: mapped.length, responses: mapped });
    }

    const respShredMatch = pathname.match(/^\/api\/responses\/([^/]+)\/shred-pii$/);
    if (method === 'POST' && respShredMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      const resp = shredResponsePii(state, decodeURIComponent(respShredMatch[1]), principal.name);
      appendAudit(state, 'response.pii_shredded', principal.name, { responseId: resp.id });
      persist();
      return sendJson(res, 200, { shredded: true, response: resp });
    }

    const respTestimMatch = pathname.match(/^\/api\/responses\/([^/]+)\/testimonial$/);
    if (method === 'PATCH' && respTestimMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const resp = state.responses.find((r) => r.id === decodeURIComponent(respTestimMatch[1]));
      if (!resp) return sendJson(res, 404, { error: 'Response not found', code: 'RESPONSE_NOT_FOUND' });
      const body = await readJsonBody(req);
      resp.publicTestimonialApproved = Boolean(body.approved);
      appendAudit(state, 'response.testimonial_updated', principal.name, { responseId: resp.id, approved: resp.publicTestimonialApproved });
      persist();
      return sendJson(res, 200, { response: resp });
    }

    const respIdMatch = pathname.match(/^\/api\/responses\/([^/]+)$/);
    if (method === 'GET' && respIdMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const resp = state.responses.find((r) => r.id === decodeURIComponent(respIdMatch[1]));
      if (!resp) return sendJson(res, 404, { error: 'Response not found', code: 'RESPONSE_NOT_FOUND' });
      return sendJson(res, 200, { response: principal.role === 'observer' ? toObserverMaskedResponse(resp) : resp });
    }

    // Targeting Simulator, Fatigue & Custom Themes
    if (method === 'POST' && pathname === '/api/targeting/simulate') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const body = await readJsonBody(req);
      const nowMs = body.nowMs ? Number(body.nowMs) : Date.now();
      const sim = evaluateEligibility(state, body, { nowMs });
      return sendJson(res, 200, {
        dryRun: true,
        eligible: sim.eligible,
        reason: sim.reason,
        detail: sim.detail || null,
        nextEligibleAt: sim.nextEligibleAt || null,
        matchedSurvey: sim.survey ? { id: sim.survey.id, slug: sim.survey.slug, title: sim.survey.title, type: sim.survey.type } : null,
        evaluations: sim.evaluations
      });
    }

    if (method === 'GET' && pathname === '/api/fatigue') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      return sendJson(res, 200, {
        globalCooldownDays: state.workspace.globalCooldownDays,
        dismissCooldownDays: state.workspace.dismissCooldownDays,
        optOuts: state.optOuts || [],
        recentEvents: (state.fatigueLog || []).slice(-100).reverse()
      });
    }

    const optOutDelMatch = pathname.match(/^\/api\/opt-outs\/([^/]+)$/);
    if (method === 'DELETE' && optOutDelMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const key = decodeURIComponent(optOutDelMatch[1]).toLowerCase();
      const before = (state.optOuts || []).length;
      state.optOuts = (state.optOuts || []).filter((o) => o.respondentKey !== key);
      appendAudit(state, 'respondent.opt_out_removed', principal.name, { removed: before - state.optOuts.length });
      persist();
      return sendJson(res, 200, { removed: before - state.optOuts.length });
    }

    if (method === 'GET' && pathname === '/api/themes') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      return sendJson(res, 200, { builtinThemes: BUILTIN_THEMES, customThemes: state.customThemes || [] });
    }

    if (method === 'POST' && pathname === '/api/themes') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const body = await readJsonBody(req);
      const id = String(body.id || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '_');
      const label = String(body.label || '').trim();
      const keywords = Array.isArray(body.keywords)
        ? body.keywords.map((k) => String(k).trim().toLowerCase()).filter(Boolean)
        : String(body.keywords || '').split(',').map((k) => k.trim().toLowerCase()).filter(Boolean);
      if (!id || !label || keywords.length === 0) {
        return sendJson(res, 400, { error: 'id, label, and at least one keyword are required', code: 'INVALID_THEME' });
      }
      if (!Array.isArray(state.customThemes)) state.customThemes = [];
      state.customThemes = state.customThemes.filter((t) => t.id !== id);
      const theme = { id, label, keywords };
      state.customThemes.push(theme);
      appendAudit(state, 'theme.created', principal.name, { id, label });
      persist();
      return sendJson(res, 201, { theme });
    }

    // Close-the-Loop Cases
    if (method === 'GET' && pathname === '/api/followups') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      let list = [...(state.followUps || [])];
      const status = parsedUrl.searchParams.get('status');
      const priority = parsedUrl.searchParams.get('priority');
      if (status) list = list.filter((f) => f.status === status);
      if (priority) list = list.filter((f) => f.priority === priority);
      list.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      return sendJson(res, 200, {
        total: list.length,
        followUps: list.map((f) => sanitizeFollowUpForRole(f, principal.role))
      });
    }

    if (method === 'POST' && pathname === '/api/followups/sweep') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const body = await readJsonBody(req);
      const sweep = runFollowUpSlaSweep(state, {
        nowMs: body.nowMs ? Number(body.nowMs) : Date.now(),
        nudgeCooldownMinutes: body.nudgeCooldownMinutes ?? 240
      });
      if (sweep.newlyBreachedCount > 0 || sweep.nudgedCount > 0) {
        appendAudit(state, 'followups.sla_sweep', principal.name, {
          newlyBreachedCount: sweep.newlyBreachedCount,
          nudgedCount: sweep.nudgedCount
        });
        persist();
        await dispatchWebhooks(state, 'followup.sla_breached', sweep);
        persist();
      }
      return sendJson(res, 200, { sweep });
    }

    const followUpIdMatch = pathname.match(/^\/api\/followups\/([^/]+)$/);
    if (method === 'PATCH' && followUpIdMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const body = await readJsonBody(req);
      const updated = updateFollowUpCase(state, decodeURIComponent(followUpIdMatch[1]), body, principal.name);
      appendAudit(state, 'followup.updated', principal.name, { caseId: updated.id, status: updated.status, savedArrCents: updated.savedArrCents });
      persist();
      sseHub.broadcast('followup.updated', { caseId: updated.id, status: updated.status, savedArrCents: updated.savedArrCents });
      return sendJson(res, 200, { followUp: updated });
    }

    // Analytics & Attestations
    if (method === 'GET' && pathname === '/api/analytics') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const analytics = computeVocAnalytics(state, {
        surveyId: parsedUrl.searchParams.get('surveyId') || undefined,
        plan: parsedUrl.searchParams.get('plan') || undefined,
        from: parsedUrl.searchParams.get('from') || undefined,
        to: parsedUrl.searchParams.get('to') || undefined
      });
      return sendJson(res, 200, { analytics });
    }

    if (method === 'GET' && pathname === '/api/attestations') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      return sendJson(res, 200, { attestations: (state.attestations || []).slice().reverse() });
    }

    if (method === 'POST' && pathname === '/api/attestations') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const body = await readJsonBody(req);
      const attestation = issueAttestationCertificate(state, {
        periodLabel: body.periodLabel || 'Executive Snapshot',
        filters: body.filters || {}
      });
      appendAudit(state, 'attestation.issued', principal.name, { certId: attestation.certId, kid: attestation.kid });
      persist();
      return sendJson(res, 201, { attestation });
    }

    // Exports & Forensic Bundle
    if (method === 'GET' && pathname === '/api/exports/responses.csv') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const buf = exportResponsesCsv(state, { maskPii: principal.role === 'observer' });
      return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="surveyforge-responses.csv"'
      });
    }

    if (method === 'GET' && pathname === '/api/exports/followups.csv') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const buf = exportFollowUpsCsv(state);
      return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="surveyforge-followups.csv"'
      });
    }

    if (method === 'GET' && pathname === '/api/exports/themes.csv') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const buf = exportThemesCsv(state);
      return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="surveyforge-themes.csv"'
      });
    }

    if (method === 'GET' && pathname === '/api/exports/audit.csv') {
      requireAuth(req, parsedUrl, ['admin', 'observer']);
      const buf = exportAuditCsv(state);
      return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="surveyforge-audit.csv"'
      });
    }

    if (method === 'GET' && pathname === '/api/exports/report.html') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const mode = parsedUrl.searchParams.get('mode') === 'portal' ? 'portal' : 'executive';
      return sendText(res, 200, renderVocReportHtml(state, mode), 'text/html; charset=utf-8');
    }

    if (method === 'GET' && pathname === '/api/forensic-bundle') {
      requireAuth(req, parsedUrl, ['admin', 'observer']);
      return sendJson(res, 200, buildForensicBundle(state));
    }

    // Zero-Leakage Feedback Portal Management
    if (method === 'GET' && pathname === '/api/portals') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      const list = (state.portals || []).map((p) => ({
        id: p.id,
        jti: p.jti,
        label: p.label,
        requirePin: Boolean(p.requirePin),
        revoked: (state.revokedJtis || []).includes(p.jti),
        token: p.token,
        portalUrl: `/portal?token=${encodeURIComponent(p.token)}`,
        createdBy: p.createdBy,
        createdAt: p.createdAt,
        expiresAt: p.expiresAt
      }));
      return sendJson(res, 200, { portals: list });
    }

    if (method === 'POST' && pathname === '/api/portals') {
      const principal = requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      const body = await readJsonBody(req);
      const id = randomId('prt');
      const label = String(body.label || 'Customer Feedback Summary Portal').trim().slice(0, 120);
      const ttlSeconds = Math.max(300, Number(body.ttlDays ?? 30) * 86400);
      const signed = signToken({ portalId: id, label, scope: 'portal_summary' }, state.workspace.tokenSecret, ttlSeconds, 'SFPT1');
      const requirePin = Boolean(body.pin && String(body.pin).length >= 4);
      const portalRec = {
        id,
        jti: signed.payload.jti,
        label,
        requirePin,
        pinHash: requirePin ? hashPin(body.pin) : null,
        token: signed.token,
        createdBy: principal.name,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(signed.payload.exp * 1000).toISOString()
      };
      state.portals.push(portalRec);
      appendAudit(state, 'portal.created', principal.name, { portalId: id, jti: portalRec.jti, requirePin });
      persist();
      return sendJson(res, 201, {
        portal: {
          id: portalRec.id,
          jti: portalRec.jti,
          label: portalRec.label,
          requirePin: portalRec.requirePin,
          token: portalRec.token,
          portalUrl: `/portal?token=${encodeURIComponent(portalRec.token)}`,
          expiresAt: portalRec.expiresAt
        }
      });
    }

    const portalRevokeMatch = pathname.match(/^\/api\/portals\/([^/]+)\/revoke$/);
    if (method === 'POST' && portalRevokeMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      const jti = decodeURIComponent(portalRevokeMatch[1]);
      if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
      if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
      appendAudit(state, 'token.revoked', principal.name, { jti });
      persist();
      return sendJson(res, 200, { revoked: true, jti });
    }

    // RBAC API Keys Management
    if (method === 'GET' && pathname === '/api/keys') {
      requireAuth(req, parsedUrl, ['admin']);
      return sendJson(res, 200, {
        keys: state.apiKeys.map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          active: k.active,
          createdAt: k.createdAt
        }))
      });
    }

    if (method === 'POST' && pathname === '/api/keys') {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      const body = await readJsonBody(req);
      const role = ['admin', 'cs_pm', 'public_widget', 'observer'].includes(body.role) ? body.role : 'cs_pm';
      const generated = generateApiKey(role);
      const rec = {
        id: randomId('key'),
        name: String(body.name || `${role} API Key`).trim().slice(0, 120),
        role: generated.role,
        prefix: generated.prefix,
        hash: generated.hash,
        active: true,
        createdAt: new Date().toISOString()
      };
      state.apiKeys.push(rec);
      appendAudit(state, 'apikey.created', principal.name, { keyId: rec.id, role: rec.role, prefix: rec.prefix });
      persist();
      return sendJson(res, 201, {
        apiKey: generated.raw,
        key: { id: rec.id, name: rec.name, role: rec.role, prefix: rec.prefix, active: rec.active, createdAt: rec.createdAt }
      });
    }

    const keyRevokeMatch = pathname.match(/^\/api\/keys\/([^/]+)\/revoke$/);
    if (method === 'POST' && keyRevokeMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      const rec = state.apiKeys.find((k) => k.id === decodeURIComponent(keyRevokeMatch[1]));
      if (!rec) return sendJson(res, 404, { error: 'API key not found', code: 'KEY_NOT_FOUND' });
      rec.active = false;
      appendAudit(state, 'apikey.revoked', principal.name, { keyId: rec.id });
      persist();
      return sendJson(res, 200, { revoked: true, keyId: rec.id });
    }

    // Ed25519 Signing Key Dual-Key Rotation
    if (method === 'POST' && pathname === '/api/signing-keys/rotate') {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      for (const k of state.signingKeys) {
        if (k.status === 'active') k.status = 'previous';
      }
      const nextKey = generateEd25519Keypair();
      state.signingKeys.push(nextKey);
      appendAudit(state, 'signing_key.rotated', principal.name, { newKid: nextKey.kid, totalKeys: state.signingKeys.length });
      persist();
      return sendJson(res, 201, {
        rotated: true,
        activeKid: nextKey.kid,
        keys: state.signingKeys.map((k) => ({ kid: k.kid, status: k.status, createdAt: k.createdAt }))
      });
    }

    // Webhooks Management
    if (method === 'GET' && pathname === '/api/webhooks') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm']);
      return sendJson(res, 200, {
        webhooks: (state.webhooks || []).map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          format: w.format,
          events: w.events,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret && Date.now() < Date.parse(w.previousSecretExpiresAt || 0)),
          createdAt: w.createdAt,
          updatedAt: w.updatedAt
        })),
        deliveries: (state.webhookDeliveries || []).slice(-50).reverse()
      });
    }

    if (method === 'POST' && pathname === '/api/webhooks') {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      const body = await readJsonBody(req);
      const safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: state.workspace.allowLoopbackWebhooks });
      const hook = {
        id: randomId('wh'),
        name: String(body.name || 'Webhook Destination').trim().slice(0, 120),
        url: safeUrl,
        format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
        events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
        secret: `whsec_${crypto.randomBytes(24).toString('hex')}`,
        previousSecret: null,
        previousSecretExpiresAt: null,
        active: true,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };
      state.webhooks.push(hook);
      appendAudit(state, 'webhook.created', principal.name, { webhookId: hook.id, url: hook.url, format: hook.format });
      persist();
      return sendJson(res, 201, { webhook: hook });
    }

    const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
    if (method === 'POST' && whRotateMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      const body = await readJsonBody(req);
      const hook = rotateWebhookSecret(state, decodeURIComponent(whRotateMatch[1]), body.graceHours ?? 24);
      appendAudit(state, 'webhook.secret_rotated', principal.name, { webhookId: hook.id });
      persist();
      return sendJson(res, 200, {
        webhookId: hook.id,
        secret: hook.secret,
        previousSecretExpiresAt: hook.previousSecretExpiresAt
      });
    }

    const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
    if (method === 'POST' && whTestMatch) {
      requireAuth(req, parsedUrl, ['admin']);
      const hook = state.webhooks.find((w) => w.id === decodeURIComponent(whTestMatch[1]));
      if (!hook) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
      const delivery = await deliverSingleWebhook(state, hook, 'webhook.test', {
        message: 'SurveyForge webhook connectivity test',
        workspace: state.workspace.name
      });
      persist();
      return sendJson(res, 200, { delivery });
    }

    const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
    if (method === 'POST' && whReplayMatch) {
      const principal = requireAuth(req, parsedUrl, ['admin']);
      const orig = (state.webhookDeliveries || []).find((d) => d.id === decodeURIComponent(whReplayMatch[1]));
      if (!orig) return sendJson(res, 404, { error: 'Delivery not found', code: 'DELIVERY_NOT_FOUND' });
      const hook = state.webhooks.find((w) => w.id === orig.webhookId);
      if (!hook) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
      const replayed = await deliverSingleWebhook(state, hook, orig.event, orig.payload || {});
      appendAudit(state, 'webhook.replayed', principal.name, { originalDeliveryId: orig.id, replayedDeliveryId: replayed.id });
      persist();
      return sendJson(res, 200, { delivery: replayed });
    }

    // Audit Ledger
    if (method === 'GET' && pathname === '/api/audit/verify') {
      requireAuth(req, parsedUrl, ['admin', 'cs_pm', 'observer']);
      return sendJson(res, 200, { verification: verifyAuditChain(state.auditLog || []) });
    }

    if (method === 'GET' && pathname === '/api/audit') {
      requireAuth(req, parsedUrl, ['admin', 'observer']);
      const limit = Math.max(1, Math.min(200, Number(parsedUrl.searchParams.get('limit') || 50)));
      return sendJson(res, 200, {
        verification: verifyAuditChain(state.auditLog || []),
        entries: (state.auditLog || []).slice(-limit).reverse()
      });
    }

    return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'ROUTE_NOT_FOUND' });
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      const status = err.statusCode || 500;
      if (!res.headersSent) {
        sendJson(res, status, {
          error: err.message || 'Internal Server Error',
          code: err.code || 'INTERNAL_ERROR'
        });
      } else {
        try { res.end(); } catch { /* ignore */ }
      }
    });
  });

  function close() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return { server, state, store, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3030);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createSurveyForgeServer({
    dataFile: process.env.SURVEYFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'surveyforge-state.json'),
    allowLoopbackWebhooks: process.env.SURVEYFORGE_ALLOW_LOOPBACK === '1'
  });
  server.listen(port, host, () => {
    console.log(`SurveyForge VoC Studio running on http://${host}:${port}`);
  });
}

module.exports = { createSurveyForgeServer };
