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
  verifyPin,
  generateApiKey,
  verifyToken,
  generateEd25519Keypair,
  verifyEd25519Certificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  computeVendorRiskProfile,
  recalculateVendorRisk,
  computePortfolioRiskPosture
} = require('./risk-engine');
const {
  evaluateContractRadar,
  createOrUpdateContract,
  issueRenewalKillSwitchToken,
  recordRenewalDecision,
  computeSpendAndOverlapAnalytics,
  runRadarAndComplianceSweep
} = require('./contract-engine');
const {
  createTemplate,
  dispatchAssessment,
  gradeAndSubmitAssessment,
  uploadVendorEvidence,
  sanitizeEvidenceMetadata,
  readVendorEvidenceContent,
  rotateEvidenceVaultKey,
  approveOrRejectVendor
} = require('./assessment-engine');
const {
  deliverSingleWebhook,
  dispatchWebhookEvent,
  rotateWebhookSecret
} = require('./webhook-engine');
const {
  exportVendorsCsv,
  exportRenewalRadarCsv,
  exportFindingsCsv,
  exportAuditCsv,
  getPublicSubprocessors,
  renderEvidencePackHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const STARTED_AT_MS = Date.now();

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
        reject(Object.assign(new Error('Request payload too large'), { status: 413, code: 'PAYLOAD_TOO_LARGE' }));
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
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function getJwksPublicPayload(state) {
  const keys = [state.keys.activeSigningKey, ...(state.keys.previousSigningKeys || [])]
    .filter(Boolean)
    .map((k) => ({
      kid: k.kid,
      alg: k.alg || 'EdDSA',
      kty: k.kty || 'OKP',
      crv: k.crv || 'Ed25519',
      x: k.x,
      use: 'sig',
      createdAt: k.createdAt
    }));
  return { keys };
}

function maskForObserverVendor(vendor) {
  const { internalNotes, securityContactEmail, ...safe } = vendor;
  return {
    ...safe,
    internalNotes: '[REDACTED_FOR_OBSERVER]',
    securityContactEmail: securityContactEmail ? '***@redacted' : ''
  };
}

function maskForObserverFinding(finding) {
  const { internalWhisperNotes, ...safe } = finding;
  return {
    ...safe,
    internalWhisperNotesCount: Array.isArray(internalWhisperNotes) ? internalWhisperNotes.length : 0
  };
}

function maskForObserverContract(contract) {
  const { internalNotes, ...safe } = contract;
  return {
    ...safe,
    internalNotes: '[REDACTED_FOR_OBSERVER]'
  };
}

function toPortalSafeAssessment(state, assessment) {
  const vendor = (state.vendors || []).find((v) => v.id === assessment.vendorId);
  return {
    id: assessment.id,
    title: assessment.title,
    framework: assessment.framework,
    templateName: assessment.templateName,
    workspaceName: state.workspace.name,
    vendorName: vendor ? vendor.name : 'Vendor',
    vendorDomain: vendor ? vendor.domain : '',
    status: assessment.status,
    dueDate: assessment.dueDate,
    pinProtected: Boolean(assessment.pinProtected),
    questions: (assessment.questionsSnapshot || []).map((q) => ({
      id: q.id,
      domain: q.domain,
      prompt: q.prompt,
      type: q.type,
      options: q.options
    })),
    answers: assessment.answers || {},
    submittedAt: assessment.submittedAt,
    submittedBy: assessment.submittedBy,
    scorePercent: assessment.status === 'submitted' || assessment.status === 'reviewed' ? assessment.scorePercent : null
  };
}

function toPortalSafeRenewal(state, contract) {
  const vendor = (state.vendors || []).find((v) => v.id === contract.vendorId);
  const evaluated = evaluateContractRadar(contract);
  return {
    id: evaluated.id,
    contractTitle: evaluated.contractTitle,
    workspaceName: state.workspace.name,
    vendorName: vendor ? vendor.name : 'Vendor',
    vendorCategory: vendor ? vendor.category : '',
    annualSpendCents: evaluated.annualSpendCents,
    currency: evaluated.currency,
    seatCount: evaluated.seatCount,
    renewalDate: evaluated.renewalDate,
    noticeWindowDays: evaluated.noticeWindowDays,
    cancelByDate: evaluated.cancelByDate,
    daysUntilCancelDeadline: evaluated.daysUntilCancelDeadline,
    urgency: evaluated.urgency,
    autoRenew: evaluated.autoRenew,
    status: evaluated.status,
    department: evaluated.department
  };
}

function serveStaticFile(res, filePath, contentType) {
  if (!fs.existsSync(filePath)) {
    return sendText(res, 404, 'Not Found');
  }
  const content = fs.readFileSync(filePath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Cache-Control': 'no-cache'
  });
  res.end(content);
}

function createServer(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.join(__dirname, '..', 'data', 'vendorforge.json');
  const adminKeyRaw = options.adminKey || process.env.VENDORFORGE_ADMIN_KEY || 'vfg_adm_demo_master_key_2026_vendorforge';
  const store = new AtomicJsonStore(dataFile, () =>
    createInitialState({
      adminKey: adminKeyRaw,
      workspaceName: options.workspaceName,
      workspaceSlug: options.workspaceSlug,
      allowLoopbackWebhooks: options.allowLoopbackWebhooks
    })
  );
  const state = store.load();
  const sseHub = new SseHub();

  function authenticate(req, urlObj) {
    const authHeader = req.headers.authorization || '';
    let rawKey = '';
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      rawKey = authHeader.slice(7).trim();
    } else if (req.headers['x-api-key']) {
      rawKey = String(req.headers['x-api-key']).trim();
    } else if (urlObj.searchParams.get('apiKey')) {
      rawKey = String(urlObj.searchParams.get('apiKey')).trim();
    }
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const matched = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
    if (!matched) return null;
    matched.lastUsedAt = new Date().toISOString();
    return matched;
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) {
      const err = new Error('Missing or invalid API key');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (!allowedRoles.includes(auth.role)) {
      const err = new Error(`Role "${auth.role}" is not permitted for this action`);
      err.status = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
  }

  function assertVendorScope(auth, vendorId) {
    if (auth && Array.isArray(auth.vendorIds) && auth.vendorIds.length > 0 && !auth.vendorIds.includes(vendorId)) {
      const err = new Error('API key is not authorized for this vendor');
      err.status = 403;
      err.code = 'VENDOR_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function filterByVendorScope(auth, items, idField = 'id') {
    if (!auth || !Array.isArray(auth.vendorIds) || auth.vendorIds.length === 0) return items;
    return items.filter((item) => auth.vendorIds.includes(item[idField]));
  }

  async function emitEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    try {
      await dispatchWebhookEvent(state, eventName, payload);
    } catch {
      // webhook errors are already recorded in state.webhookDeliveries
    }
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS headers for widgets & portals
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-Portal-Pin, X-Idempotency-Key');

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // Static UI assets
      if (method === 'GET' && pathname === '/') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'styles.css'), 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'app.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/subprocessors') {
        const html = renderEvidencePackHtml(state, 'public_subprocessor');
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }
      if (method === 'GET' && /^\/widget\/[a-zA-Z0-9_-]+\.js$/.test(pathname)) {
        const widgetPath = path.join(PUBLIC_DIR, 'widget.js');
        if (!fs.existsSync(widgetPath)) return sendText(res, 404, '// widget not found', 'application/javascript');
        const raw = fs.readFileSync(widgetPath, 'utf8');
        const hydrated = raw.replace(/__WORKSPACE_NAME__/g, JSON.stringify(state.workspace.name));
        return sendText(res, 200, hydrated, 'application/javascript; charset=utf-8');
      }

      // Public Health, JWKS, Metrics, Subprocessor Directory
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'VendorForge',
          version: '1.0.0',
          workspace: state.workspace.slug,
          uptimeSec: Math.round((Date.now() - STARTED_AT_MS) / 1000),
          vendors: state.vendors.length,
          contracts: state.contracts.length
        });
      }

      if (method === 'GET' && pathname === '/.well-known/vendorforge-keys.json') {
        return sendJson(res, 200, getJwksPublicPayload(state));
      }

      if (method === 'GET' && pathname === '/api/public/subprocessors') {
        return sendJson(res, 200, {
          workspace: {
            name: state.workspace.name,
            slug: state.workspace.slug,
            domain: state.workspace.domain
          },
          generatedAt: new Date().toISOString(),
          subprocessors: getPublicSubprocessors(state)
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // ------------------------------------------------------------------
      // ZERO-LEAKAGE VENDOR SELF-ASSESSMENT PORTAL & RENEWAL KILL-SWITCH
      // ------------------------------------------------------------------
      if (method === 'GET' && pathname === '/api/portal/assessment') {
        const token = urlObj.searchParams.get('token') || '';
        const verified = verifyToken(token, state.secrets.tokenSecret, state.revokedJtis, 'VFVA1');
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error, code: verified.code });
        }
        const assessment = (state.assessments || []).find(
          (a) => a.id === verified.payload.assessmentId && a.vendorId === verified.payload.vendorId
        );
        if (!assessment) {
          return sendJson(res, 404, { error: 'Assessment not found', code: 'ASSESSMENT_NOT_FOUND' });
        }
        if (assessment.pinProtected) {
          const suppliedPin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '';
          if (!suppliedPin) {
            return sendJson(res, 403, {
              error: 'PIN required to unlock vendor assessment',
              code: 'PIN_REQUIRED',
              pinProtected: true,
              title: assessment.title,
              workspaceName: state.workspace.name
            });
          }
          if (!verifyPin(suppliedPin, assessment.pinHash)) {
            return sendJson(res, 403, { error: 'Invalid portal PIN', code: 'PIN_INVALID', pinProtected: true });
          }
        }
        return sendJson(res, 200, { assessment: toPortalSafeAssessment(state, assessment) });
      }

      if (method === 'POST' && pathname === '/api/portal/unlock') {
        const body = await readJsonBody(req);
        const verified = verifyToken(body.token || '', state.secrets.tokenSecret, state.revokedJtis, 'VFVA1');
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error, code: verified.code });
        }
        const assessment = (state.assessments || []).find(
          (a) => a.id === verified.payload.assessmentId && a.vendorId === verified.payload.vendorId
        );
        if (!assessment) {
          return sendJson(res, 404, { error: 'Assessment not found', code: 'ASSESSMENT_NOT_FOUND' });
        }
        if (assessment.pinProtected && !verifyPin(body.pin || '', assessment.pinHash)) {
          return sendJson(res, 403, { error: 'Invalid portal PIN', code: 'PIN_INVALID' });
        }
        return sendJson(res, 200, { unlocked: true, assessment: toPortalSafeAssessment(state, assessment) });
      }

      if (method === 'POST' && pathname === '/api/portal/assessment/submit') {
        const body = await readJsonBody(req);
        const token = body.token || urlObj.searchParams.get('token') || '';
        const verified = verifyToken(token, state.secrets.tokenSecret, state.revokedJtis, 'VFVA1');
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error, code: verified.code });
        }
        const assessment = (state.assessments || []).find(
          (a) => a.id === verified.payload.assessmentId && a.vendorId === verified.payload.vendorId
        );
        if (!assessment) {
          return sendJson(res, 404, { error: 'Assessment not found', code: 'ASSESSMENT_NOT_FOUND' });
        }
        if (assessment.pinProtected) {
          const pin = body.pin || req.headers['x-portal-pin'] || '';
          if (!verifyPin(pin, assessment.pinHash)) {
            return sendJson(res, 403, { error: 'Invalid or missing portal PIN', code: 'PIN_INVALID' });
          }
        }
        const result = gradeAndSubmitAssessment(state, assessment, body, body.submittedBy || 'vendor_portal');
        store.save();
        await emitEvent('assessment.submitted', {
          assessmentId: assessment.id,
          vendorId: assessment.vendorId,
          scorePercent: result.scorePercent,
          knockoutFailureCount: result.knockoutFailures.length
        });
        return sendJson(res, 200, {
          submitted: true,
          assessment: toPortalSafeAssessment(state, assessment),
          scorePercent: result.scorePercent,
          knockoutFailuresCount: result.knockoutFailures.length
        });
      }

      if (method === 'GET' && pathname === '/api/portal/renewal') {
        const token = urlObj.searchParams.get('token') || '';
        const verified = verifyToken(token, state.secrets.tokenSecret, state.revokedJtis, 'VFRK1');
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error, code: verified.code });
        }
        const contract = (state.contracts || []).find((c) => c.id === verified.payload.contractId);
        if (!contract) {
          return sendJson(res, 404, { error: 'Contract not found', code: 'CONTRACT_NOT_FOUND' });
        }
        return sendJson(res, 200, { contract: toPortalSafeRenewal(state, contract) });
      }

      if (method === 'POST' && pathname === '/api/portal/renewal/decide') {
        const body = await readJsonBody(req);
        const token = body.token || urlObj.searchParams.get('token') || '';
        const verified = verifyToken(token, state.secrets.tokenSecret, state.revokedJtis, 'VFRK1');
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error, code: verified.code });
        }
        const result = recordRenewalDecision(state, verified.payload.contractId, body, body.decidedBy || 'renewal_owner');
        store.save();
        await emitEvent('contract.renewal_decision', {
          contractId: result.contract.id,
          vendorId: result.contract.vendorId,
          decision: result.decision.decision,
          newStatus: result.contract.status
        });
        return sendJson(res, 200, {
          contract: toPortalSafeRenewal(state, result.contract),
          decision: result.decision
        });
      }

      // ------------------------------------------------------------------
      // AUTHENTICATED API ROUTES
      // ------------------------------------------------------------------
      const auth = authenticate(req, urlObj);

      // SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        sseHub.subscribe(res, { role: auth.role, keyId: auth.id });
        return;
      }

      // Overview / Analytics
      if (method === 'GET' && pathname === '/api/overview') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const nowMs = urlObj.searchParams.get('now') ? Date.parse(urlObj.searchParams.get('now')) : Date.now();
        const posture = computePortfolioRiskPosture(state, nowMs);
        const spend = computeSpendAndOverlapAnalytics(state, nowMs);
        const auditStatus = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          workspace: {
            name: state.workspace.name,
            slug: state.workspace.slug,
            domain: state.workspace.domain,
            complianceFrameworks: state.workspace.complianceFrameworks
          },
          posture,
          spend: auth.role === 'observer'
            ? {
                totalAnnualSpendCents: spend.totalAnnualSpendCents,
                upcoming90dExposureCents: spend.upcoming90dExposureCents,
                autoRenewAtRiskCents: spend.autoRenewAtRiskCents,
                urgencyCounts: spend.urgencyCounts,
                overlapsCount: spend.overlaps.length
              }
            : spend,
          auditStatus,
          activeSigningKid: state.keys.activeSigningKey?.kid,
          activeVaultKid: state.keys.activeVaultKey?.kid
        });
      }

      // VENDORS CRUD & RISK SCORING
      if (method === 'GET' && pathname === '/api/vendors') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        let list = filterByVendorScope(auth, state.vendors || [], 'id');
        const tierFilter = urlObj.searchParams.get('tier');
        const statusFilter = urlObj.searchParams.get('status');
        const subprocOnly = urlObj.searchParams.get('subprocessor');
        if (tierFilter) list = list.filter((v) => v.inherentTier === tierFilter);
        if (statusFilter) list = list.filter((v) => v.status === statusFilter);
        if (subprocOnly === 'true') list = list.filter((v) => v.isSubprocessor);
        list.forEach((v) => recalculateVendorRisk(state, v));
        const output = auth.role === 'observer' ? list.map(maskForObserverVendor) : list;
        return sendJson(res, 200, { vendors: output });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance']);
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) {
          return sendJson(res, 400, { error: 'Vendor name is required', code: 'INVALID_VENDOR' });
        }
        const nowIso = new Date().toISOString();
        const vendor = {
          id: randomId('vnd'),
          name,
          domain: String(body.domain || '').trim().toLowerCase(),
          category: String(body.category || 'SaaS'),
          department: String(body.department || 'Engineering'),
          ownerEmail: String(body.ownerEmail || 'owner@acmecloud.io'),
          securityContactEmail: String(body.securityContactEmail || ''),
          dataClassification: String(body.dataClassification || 'internal'),
          accessPrivilege: String(body.accessPrivilege || 'read_only'),
          operationalCriticality: String(body.operationalCriticality || 'moderate'),
          isSubprocessor: Boolean(body.isSubprocessor),
          subprocessorPurpose: String(body.subprocessorPurpose || ''),
          hostingRegion: String(body.hostingRegion || 'US-East'),
          aiTrainingExposure: Boolean(body.aiTrainingExposure),
          customerFacing: Boolean(body.customerFacing),
          crossBorderTransfer: Boolean(body.crossBorderTransfer),
          status: 'pending_review',
          lastReviewedAt: null,
          lastReviewedBy: null,
          nextReviewAt: body.nextReviewAt || null,
          internalNotes: String(body.internalNotes || ''),
          inherentScore: 0,
          inherentTier: 'medium',
          residualScore: 0,
          residualTier: 'medium',
          reviewCadenceDays: 365,
          riskSummary: {},
          riskAcceptanceOverride: null,
          latestCertificateId: null,
          createdAt: nowIso,
          updatedAt: nowIso
        };
        state.vendors.push(vendor);
        const riskProfile = recalculateVendorRisk(state, vendor);
        appendAudit(state, 'vendor.created', auth.name, 'vendor', vendor.id, {
          name: vendor.name,
          inherentScore: riskProfile.inherentScore,
          inherentTier: riskProfile.inherentTier,
          isSubprocessor: vendor.isSubprocessor
        });
        store.save();
        await emitEvent('vendor.created', {
          vendorId: vendor.id,
          name: vendor.name,
          inherentTier: vendor.inherentTier,
          inherentScore: vendor.inherentScore
        });
        return sendJson(res, 201, { vendor, riskProfile });
      }

      const vendorDetailMatch = pathname.match(/^\/api\/vendors\/([a-zA-Z0-9_-]+)$/);
      if (vendorDetailMatch && method === 'GET') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const vendorId = vendorDetailMatch[1];
        assertVendorScope(auth, vendorId);
        const vendor = (state.vendors || []).find((v) => v.id === vendorId);
        if (!vendor) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
        const riskProfile = computeVendorRiskProfile(state, vendor);
        const contracts = (state.contracts || []).filter((c) => c.vendorId === vendorId).map((c) => evaluateContractRadar(c));
        const evidence = (state.evidence || []).filter((e) => e.vendorId === vendorId && !e.archived).map(sanitizeEvidenceMetadata);
        const findings = (state.findings || []).filter((f) => f.vendorId === vendorId);
        const certificates = (state.certificates || []).filter((c) => c.vendorId === vendorId);
        return sendJson(res, 200, {
          vendor: auth.role === 'observer' ? maskForObserverVendor(vendor) : vendor,
          riskProfile,
          contracts: auth.role === 'observer' ? contracts.map(maskForObserverContract) : contracts,
          evidence,
          findings: auth.role === 'observer' ? findings.map(maskForObserverFinding) : findings,
          certificates
        });
      }

      if (vendorDetailMatch && method === 'PATCH') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance']);
        const vendorId = vendorDetailMatch[1];
        assertVendorScope(auth, vendorId);
        const vendor = (state.vendors || []).find((v) => v.id === vendorId);
        if (!vendor) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
        const body = await readJsonBody(req);
        const editable = [
          'name', 'domain', 'category', 'department', 'ownerEmail', 'securityContactEmail',
          'dataClassification', 'accessPrivilege', 'operationalCriticality', 'isSubprocessor',
          'subprocessorPurpose', 'hostingRegion', 'aiTrainingExposure', 'customerFacing',
          'crossBorderTransfer', 'nextReviewAt', 'internalNotes'
        ];
        for (const field of editable) {
          if (body[field] !== undefined) vendor[field] = body[field];
        }
        vendor.updatedAt = new Date().toISOString();
        const riskProfile = recalculateVendorRisk(state, vendor);
        appendAudit(state, 'vendor.updated', auth.name, 'vendor', vendor.id, {
          inherentScore: riskProfile.inherentScore,
          residualScore: riskProfile.residualScore
        });
        store.save();
        return sendJson(res, 200, { vendor, riskProfile });
      }

      // VENDOR APPROVAL GATE & ED25519 CERTIFICATE ISSUANCE
      const vendorApproveMatch = pathname.match(/^\/api\/vendors\/([a-zA-Z0-9_-]+)\/decision$/);
      if (vendorApproveMatch && method === 'POST') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const vendorId = vendorApproveMatch[1];
        assertVendorScope(auth, vendorId);
        const body = await readJsonBody(req);
        const result = approveOrRejectVendor(state, vendorId, body, auth.name, auth.role);
        store.save();
        await emitEvent(`vendor.${result.vendor.status}`, {
          vendorId: result.vendor.id,
          vendorName: result.vendor.name,
          decision: result.vendor.status,
          certificateId: result.certificate.id,
          residualScore: result.riskProfile.residualScore
        });
        return sendJson(res, 200, result);
      }

      // VENDOR EVIDENCE VAULT (AES-256-GCM ENCRYPTED)
      const vendorEvidenceMatch = pathname.match(/^\/api\/vendors\/([a-zA-Z0-9_-]+)\/evidence$/);
      if (vendorEvidenceMatch && method === 'GET') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const vendorId = vendorEvidenceMatch[1];
        assertVendorScope(auth, vendorId);
        const list = (state.evidence || []).filter((e) => e.vendorId === vendorId && !e.archived).map(sanitizeEvidenceMetadata);
        return sendJson(res, 200, { evidence: list });
      }

      if (vendorEvidenceMatch && method === 'POST') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const vendorId = vendorEvidenceMatch[1];
        assertVendorScope(auth, vendorId);
        const body = await readJsonBody(req);
        const result = uploadVendorEvidence(state, vendorId, body, auth.name);
        store.save();
        await emitEvent('evidence.uploaded', {
          vendorId,
          evidenceId: result.evidence.id,
          evidenceType: result.evidence.evidenceType,
          verified: result.evidence.verified
        });
        return sendJson(res, 201, result);
      }

      const evidenceVerifyMatch = pathname.match(/^\/api\/evidence\/([a-zA-Z0-9_-]+)\/verify$/);
      if (evidenceVerifyMatch && method === 'POST') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const ev = (state.evidence || []).find((e) => e.id === evidenceVerifyMatch[1]);
        if (!ev) return sendJson(res, 404, { error: 'Evidence not found', code: 'EVIDENCE_NOT_FOUND' });
        assertVendorScope(auth, ev.vendorId);
        const body = await readJsonBody(req);
        ev.verified = body.verified !== false;
        ev.verifiedBy = ev.verified ? auth.name : null;
        ev.verifiedAt = ev.verified ? new Date().toISOString() : null;
        if (body.expiresAt) ev.expiresAt = body.expiresAt;
        const vendor = (state.vendors || []).find((v) => v.id === ev.vendorId);
        const riskProfile = vendor ? recalculateVendorRisk(state, vendor) : null;
        appendAudit(state, 'evidence.verified', auth.name, 'evidence', ev.id, {
          vendorId: ev.vendorId,
          verified: ev.verified
        });
        store.save();
        return sendJson(res, 200, { evidence: sanitizeEvidenceMetadata(ev), riskProfile });
      }

      const evidenceContentMatch = pathname.match(/^\/api\/evidence\/([a-zA-Z0-9_-]+)\/content$/);
      if (evidenceContentMatch && method === 'GET') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const ev = (state.evidence || []).find((e) => e.id === evidenceContentMatch[1]);
        if (!ev) return sendJson(res, 404, { error: 'Evidence not found', code: 'EVIDENCE_NOT_FOUND' });
        assertVendorScope(auth, ev.vendorId);
        const decrypted = readVendorEvidenceContent(state, ev.id, auth.name);
        store.save();
        return sendJson(res, 200, decrypted);
      }

      // CONTRACTS & AUTO-RENEWAL KILL-SWITCH RADAR
      if (method === 'GET' && pathname === '/api/contracts') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const nowMs = urlObj.searchParams.get('now') ? Date.parse(urlObj.searchParams.get('now')) : Date.now();
        const analytics = computeSpendAndOverlapAnalytics(state, nowMs);
        let radar = filterByVendorScope(auth, analytics.radar, 'vendorId');
        if (auth.role === 'observer') radar = radar.map(maskForObserverContract);
        return sendJson(res, 200, {
          contracts: radar,
          summary: {
            totalAnnualSpendCents: analytics.totalAnnualSpendCents,
            totalMonthlySpendCents: analytics.totalMonthlySpendCents,
            upcoming90dExposureCents: analytics.upcoming90dExposureCents,
            autoRenewAtRiskCents: analytics.autoRenewAtRiskCents,
            terminatedSavingsCents: analytics.terminatedSavingsCents,
            urgencyCounts: analytics.urgencyCounts,
            potentialConsolidationSavingsCents: analytics.potentialConsolidationSavingsCents,
            overlaps: analytics.overlaps
          }
        });
      }

      if (method === 'POST' && pathname === '/api/contracts') {
        requireRole(auth, ['admin', 'procurement_finance']);
        const body = await readJsonBody(req);
        assertVendorScope(auth, body.vendorId);
        const contract = createOrUpdateContract(state, body, auth.name);
        store.save();
        await emitEvent('contract.created', {
          contractId: contract.id,
          vendorId: contract.vendorId,
          annualSpendCents: contract.annualSpendCents,
          cancelByDate: contract.cancelByDate
        });
        return sendJson(res, 201, { contract });
      }

      const contractKillLinkMatch = pathname.match(/^\/api\/contracts\/([a-zA-Z0-9_-]+)\/killswitch-link$/);
      if (contractKillLinkMatch && method === 'POST') {
        requireRole(auth, ['admin', 'procurement_finance']);
        const contract = (state.contracts || []).find((c) => c.id === contractKillLinkMatch[1]);
        if (!contract) return sendJson(res, 404, { error: 'Contract not found', code: 'CONTRACT_NOT_FOUND' });
        assertVendorScope(auth, contract.vendorId);
        const body = await readJsonBody(req);
        const issued = issueRenewalKillSwitchToken(state, contract.id, auth.name, body.ttlSeconds);
        store.save();
        return sendJson(res, 200, {
          ...issued,
          portalUrl: `/portal?mode=renewal&token=${encodeURIComponent(issued.token)}`
        });
      }

      const contractDecisionMatch = pathname.match(/^\/api\/contracts\/([a-zA-Z0-9_-]+)\/decision$/);
      if (contractDecisionMatch && method === 'POST') {
        requireRole(auth, ['admin', 'procurement_finance']);
        const contract = (state.contracts || []).find((c) => c.id === contractDecisionMatch[1]);
        if (!contract) return sendJson(res, 404, { error: 'Contract not found', code: 'CONTRACT_NOT_FOUND' });
        assertVendorScope(auth, contract.vendorId);
        const body = await readJsonBody(req);
        const result = recordRenewalDecision(state, contract.id, body, auth.name);
        store.save();
        await emitEvent('contract.renewal_decision', {
          contractId: result.contract.id,
          vendorId: result.contract.vendorId,
          decision: result.decision.decision,
          newStatus: result.contract.status
        });
        return sendJson(res, 200, result);
      }

      // RADAR & COMPLIANCE SWEEP (RENEWALS + RE-REVIEWS + CERT EXPIRY + FINDING SLAS)
      if (method === 'POST' && pathname === '/api/radar/tick') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance']);
        const body = await readJsonBody(req);
        const nowMs = body.now ? Date.parse(body.now) : Date.now();
        const sweep = runRadarAndComplianceSweep(state, Number.isFinite(nowMs) ? nowMs : Date.now(), auth.name);
        store.save();
        for (const alert of sweep.alerts) {
          await emitEvent(alert.eventName, alert.payload);
        }
        return sendJson(res, 200, sweep);
      }

      // QUESTIONNAIRE TEMPLATES & VENDOR ASSESSMENTS
      if (method === 'GET' && pathname === '/api/templates') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        return sendJson(res, 200, { templates: state.templates || [] });
      }

      if (method === 'POST' && pathname === '/api/templates') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const body = await readJsonBody(req);
        const template = createTemplate(state, body, auth.name);
        store.save();
        return sendJson(res, 201, { template });
      }

      if (method === 'GET' && pathname === '/api/assessments') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const list = filterByVendorScope(auth, state.assessments || [], 'vendorId').map((a) => {
          const { pinHash, ...rest } = a;
          if (auth.role === 'observer') {
            return { ...rest, internalNotes: '[REDACTED_FOR_OBSERVER]', portalToken: '[REDACTED]' };
          }
          return rest;
        });
        return sendJson(res, 200, { assessments: list });
      }

      if (method === 'POST' && pathname === '/api/assessments') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const body = await readJsonBody(req);
        assertVendorScope(auth, body.vendorId);
        if (!body.idempotencyKey && req.headers['x-idempotency-key']) {
          body.idempotencyKey = String(req.headers['x-idempotency-key']);
        }
        const dispatched = dispatchAssessment(state, body, auth.name);
        store.save();
        if (!dispatched.deduplicated) {
          await emitEvent('assessment.dispatched', {
            assessmentId: dispatched.assessment.id,
            vendorId: dispatched.assessment.vendorId,
            dueDate: dispatched.assessment.dueDate
          });
        }
        const { pinHash, ...safeAsm } = dispatched.assessment;
        return sendJson(res, dispatched.deduplicated ? 200 : 201, {
          assessment: safeAsm,
          deduplicated: dispatched.deduplicated,
          portalUrl: dispatched.portalUrl || `/portal?token=${encodeURIComponent(safeAsm.portalToken)}`
        });
      }

      // REVOKE PORTAL OR KILL-SWITCH TOKEN JTI
      if (method === 'POST' && pathname === '/api/tokens/revoke') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance']);
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti is required', code: 'INVALID_JTI' });
        if (!state.revokedJtis.includes(jti)) {
          state.revokedJtis.push(jti);
        }
        appendAudit(state, 'token.revoked', auth.name, 'token', jti, { reason: body.reason || 'manual_revocation' });
        store.save();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // RISK FINDINGS & REMEDIATION SLA TRACKER
      if (method === 'GET' && pathname === '/api/findings') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        let list = filterByVendorScope(auth, state.findings || [], 'vendorId');
        const statusFilter = urlObj.searchParams.get('status');
        if (statusFilter) list = list.filter((f) => f.status === statusFilter);
        if (auth.role === 'observer') list = list.map(maskForObserverFinding);
        return sendJson(res, 200, { findings: list });
      }

      if (method === 'POST' && pathname === '/api/findings') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const body = await readJsonBody(req);
        assertVendorScope(auth, body.vendorId);
        const vendor = (state.vendors || []).find((v) => v.id === body.vendorId);
        if (!vendor) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
        const title = String(body.title || '').trim();
        if (!title) return sendJson(res, 400, { error: 'Finding title is required', code: 'INVALID_FINDING' });
        const nowIso = new Date().toISOString();
        const finding = {
          id: randomId('fnd'),
          vendorId: vendor.id,
          assessmentId: body.assessmentId || null,
          questionId: body.questionId || null,
          title,
          description: String(body.description || ''),
          severity: ['critical', 'high', 'medium', 'low'].includes(body.severity) ? body.severity : 'medium',
          status: 'open',
          dueDate: body.dueDate || null,
          ownerEmail: String(body.ownerEmail || vendor.ownerEmail || 'security@acmecloud.io'),
          internalWhisperNotes: body.internalWhisperNote
            ? [{ id: randomId('wn'), author: auth.name, text: String(body.internalWhisperNote), createdAt: nowIso }]
            : [],
          createdAt: nowIso,
          updatedAt: nowIso
        };
        state.findings.push(finding);
        const riskProfile = recalculateVendorRisk(state, vendor);
        appendAudit(state, 'finding.created', auth.name, 'finding', finding.id, {
          vendorId: vendor.id,
          severity: finding.severity
        });
        store.save();
        await emitEvent('finding.created', {
          findingId: finding.id,
          vendorId: vendor.id,
          severity: finding.severity,
          title: finding.title
        });
        return sendJson(res, 201, { finding, riskProfile });
      }

      const findingPatchMatch = pathname.match(/^\/api\/findings\/([a-zA-Z0-9_-]+)$/);
      if (findingPatchMatch && method === 'PATCH') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const finding = (state.findings || []).find((f) => f.id === findingPatchMatch[1]);
        if (!finding) return sendJson(res, 404, { error: 'Finding not found', code: 'FINDING_NOT_FOUND' });
        assertVendorScope(auth, finding.vendorId);
        const body = await readJsonBody(req);
        const nowIso = new Date().toISOString();
        if (body.status && ['open', 'in_remediation', 'accepted_risk', 'resolved'].includes(body.status)) {
          finding.status = body.status;
          if (body.status === 'resolved') finding.resolvedAt = nowIso;
        }
        if (body.severity && ['critical', 'high', 'medium', 'low'].includes(body.severity)) {
          finding.severity = body.severity;
        }
        if (body.dueDate !== undefined) finding.dueDate = body.dueDate;
        if (body.remediationNotes !== undefined) finding.remediationNotes = String(body.remediationNotes);
        if (body.internalWhisperNote) {
          if (!Array.isArray(finding.internalWhisperNotes)) finding.internalWhisperNotes = [];
          finding.internalWhisperNotes.push({
            id: randomId('wn'),
            author: auth.name,
            text: String(body.internalWhisperNote),
            createdAt: nowIso
          });
        }
        finding.updatedAt = nowIso;
        const vendor = (state.vendors || []).find((v) => v.id === finding.vendorId);
        const riskProfile = vendor ? recalculateVendorRisk(state, vendor) : null;
        appendAudit(state, 'finding.updated', auth.name, 'finding', finding.id, {
          vendorId: finding.vendorId,
          status: finding.status
        });
        store.save();
        return sendJson(res, 200, { finding, riskProfile });
      }

      // CERTIFICATES & OFFLINE/ONLINE VERIFICATION + KEY ROTATIONS
      if (method === 'GET' && pathname === '/api/certificates') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const list = filterByVendorScope(auth, state.certificates || [], 'vendorId');
        return sendJson(res, 200, { certificates: list });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const body = await readJsonBody(req);
        const jwks = getJwksPublicPayload(state);
        const result = verifyEd25519Certificate(body.certificate || '', jwks, 'VFRA1');
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate-signing') {
        requireRole(auth, ['admin']);
        const prev = state.keys.activeSigningKey;
        const next = generateEd25519Keypair();
        if (!Array.isArray(state.keys.previousSigningKeys)) state.keys.previousSigningKeys = [];
        if (prev) {
          state.keys.previousSigningKeys.unshift(prev);
          if (state.keys.previousSigningKeys.length > 5) state.keys.previousSigningKeys.length = 5;
        }
        state.keys.activeSigningKey = next;
        appendAudit(state, 'keys.signing_rotated', auth.name, 'workspace', state.workspace.slug, {
          newKid: next.kid,
          previousKid: prev ? prev.kid : null
        });
        store.save();
        return sendJson(res, 200, {
          activeKid: next.kid,
          jwks: getJwksPublicPayload(state)
        });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate-vault') {
        requireRole(auth, ['admin']);
        const result = rotateEvidenceVaultKey(state, auth.name);
        store.save();
        return sendJson(res, 200, result);
      }

      // API KEYS RBAC MANAGEMENT
      if (method === 'GET' && pathname === '/api/api-keys') {
        requireRole(auth, ['admin']);
        const safeKeys = (state.apiKeys || []).map(({ hash, ...rest }) => rest);
        return sendJson(res, 200, { apiKeys: safeKeys });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'security_reviewer', 'procurement_finance', 'public_directory', 'observer'].includes(body.role)
          ? body.role
          : 'security_reviewer';
        const generated = generateApiKey(role);
        const record = {
          id: randomId('key'),
          name: String(body.name || `${role} key`),
          role: generated.role,
          prefix: generated.prefix,
          hash: generated.hash,
          vendorIds: Array.isArray(body.vendorIds) ? body.vendorIds.map(String) : [],
          active: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(record);
        appendAudit(state, 'apikey.created', auth.name, 'apikey', record.id, {
          role: record.role,
          scopedVendorCount: record.vendorIds.length
        });
        store.save();
        const { hash, ...safeRec } = record;
        return sendJson(res, 201, { apiKey: safeRec, rawKey: generated.raw });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/api-keys\/([a-zA-Z0-9_-]+)\/revoke$/);
      if (keyRevokeMatch && method === 'POST') {
        requireRole(auth, ['admin']);
        const target = (state.apiKeys || []).find((k) => k.id === keyRevokeMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'API key not found', code: 'API_KEY_NOT_FOUND' });
        target.active = false;
        target.revokedAt = new Date().toISOString();
        appendAudit(state, 'apikey.revoked', auth.name, 'apikey', target.id, { prefix: target.prefix });
        store.save();
        return sendJson(res, 200, { revoked: true, id: target.id });
      }

      // WEBHOOKS (SSRF GUARDED + DUAL SECRET ROTATION + REPLAY)
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance']);
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map((w) => ({
            ...w,
            secretPreview: `${String(w.secret || '').slice(0, 12)}...`,
            hasPreviousSecret: Boolean(w.previousSecret)
          })),
          deliveries: (state.webhookDeliveries || []).slice(-50).reverse()
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const allowLoopback = Boolean(state.workspace.allowLoopbackWebhooks);
        const safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback });
        const wh = {
          id: randomId('wh'),
          name: String(body.name || 'Webhook Endpoint'),
          url: safeUrl,
          format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret: `whsec_${crypto.randomBytes(24).toString('hex')}`,
          previousSecret: null,
          previousSecretExpiresAt: null,
          enabled: body.enabled !== false,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(wh);
        appendAudit(state, 'webhook.created', auth.name, 'webhook', wh.id, { url: safeUrl, format: wh.format });
        store.save();
        return sendJson(res, 201, { webhook: wh });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)\/rotate$/);
      if (whRotateMatch && method === 'POST') {
        requireRole(auth, ['admin']);
        const wh = (state.webhooks || []).find((w) => w.id === whRotateMatch[1]);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const body = await readJsonBody(req);
        rotateWebhookSecret(wh, Number(body.graceHours) || 24);
        appendAudit(state, 'webhook.secret_rotated', auth.name, 'webhook', wh.id, {
          previousSecretExpiresAt: wh.previousSecretExpiresAt
        });
        store.save();
        return sendJson(res, 200, { webhook: wh });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([a-zA-Z0-9_-]+)\/replay$/);
      if (whReplayMatch && method === 'POST') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const delivery = (state.webhookDeliveries || []).find((d) => d.id === whReplayMatch[1]);
        if (!delivery) return sendJson(res, 404, { error: 'Delivery not found', code: 'DELIVERY_NOT_FOUND' });
        const wh = (state.webhooks || []).find((w) => w.id === delivery.webhookId);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const replayed = await deliverSingleWebhook(state, wh, delivery.event, delivery.payload);
        store.save();
        return sendJson(res, 200, { delivery: replayed });
      }

      // AUDIT CHAIN & EXPORTS (BOM CSV, A4 HTML, FORENSIC JSON)
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const verification = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          verification,
          entries: (state.auditLog || []).slice(-100).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/exports/vendors.csv') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const buf = exportVendorsCsv(state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="vendorforge-vendors.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/radar.csv') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const buf = exportRenewalRadarCsv(state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="vendorforge-renewal-radar.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/findings.csv') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const buf = exportFindingsCsv(state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="vendorforge-findings.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requireRole(auth, ['admin', 'security_reviewer', 'observer']);
        const buf = exportAuditCsv(state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="vendorforge-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/evidence-pack.html') {
        requireRole(auth, ['admin', 'security_reviewer', 'procurement_finance', 'observer']);
        const mode = urlObj.searchParams.get('mode') === 'public_subprocessor' ? 'public_subprocessor' : 'executive';
        const html = renderEvidencePackHtml(state, mode);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        requireRole(auth, ['admin', 'security_reviewer']);
        const bundle = buildForensicBundle(state);
        return sendJson(res, 200, bundle);
      }

      return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 400 : 500);
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || (status === 400 ? 'BAD_REQUEST' : 'INTERNAL_ERROR'),
        ...(err.blockers ? { blockers: err.blockers } : {})
      });
    }
  });

  function shutdown() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, state, store, sseHub, shutdown };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3200;
  const host = process.env.HOST || '127.0.0.1';
  const instance = createServer();
  instance.server.listen(port, host, () => {
    console.log(`VendorForge TPRM & SaaS Renewal Studio listening on http://${host}:${port}`);
    console.log(`Demo Admin API Key: ${process.env.VENDORFORGE_ADMIN_KEY || 'vfg_adm_demo_master_key_2026_vendorforge'}`);
  });
  process.on('SIGINT', async () => {
    await instance.shutdown();
    process.exit(0);
  });
}

module.exports = { createServer };
