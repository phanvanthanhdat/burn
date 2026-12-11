'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicJsonStore } = require('./store');
const { createSeedState } = require('./seed');
const { SseHub } = require('./sse-hub');
const { WebhookEngine } = require('./webhook-engine');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  hashPin,
  verifyPin,
  generateApiKey,
  signToken,
  verifyToken,
  generateEd25519Keypair,
  verifyEd25519Certificate,
  generateVaultKey,
  encryptVaultBlob,
  decryptVaultBlob,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  createPolicy,
  publishPolicyVersion,
  getPublishedVersion,
  getPolicyDiff,
  getPolicyReviewRadar,
  stripQuizAnswers,
  computeLineDiff
} = require('./policy-engine');
const {
  upsertEmployee,
  createCampaign,
  acknowledgeAssignment,
  getCampaignSummary,
  closeAndCertifyCampaign,
  computeCompliancePosture,
  runGovernanceSweep
} = require('./attestation-engine');
const {
  requestWaiver,
  decideWaiver,
  revokeWaiver
} = require('./waiver-engine');
const {
  exportAcknowledgementsCsv,
  exportWaiversCsv,
  exportAuditLogCsv,
  renderEvidencePackHtml,
  renderReceiptHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function setSecurityHeaders(res, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (!isWidget) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    );
  } else {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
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
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      const raw = Buffer.concat(chunks).toString('utf8');
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        const err = new Error('Invalid JSON body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
  if (urlObj.searchParams.get('apiKey')) return urlObj.searchParams.get('apiKey').trim();
  return '';
}

function createPolicyForgeServer(options = {}) {
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : (process.env.POLICYFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'policyforge-state.json'));

  const store = new AtomicJsonStore(dataFile, () => createSeedState({
    adminKey: options.adminKey
  }));
  const state = store.load();
  const sseHub = new SseHub(100);
  const webhookEngine = new WebhookEngine({
    allowLoopback: Boolean(options.allowLoopbackWebhooks),
    timeoutMs: options.webhookTimeoutMs || 4000
  });

  function authenticate(req, urlObj) {
    const rawKey = extractApiKey(req, urlObj);
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const keyRec = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
    if (!keyRec) return null;
    return {
      keyId: keyRec.id,
      name: keyRec.name,
      role: keyRec.role,
      actor: req.headers['x-actor-email']
        ? String(req.headers['x-actor-email']).trim().toLowerCase()
        : `${keyRec.role}:${keyRec.id}`
    };
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) {
      const err = new Error('Authentication required');
      err.statusCode = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (allowedRoles && !allowedRoles.includes(auth.role)) {
      const err = new Error(`Role "${auth.role}" is not permitted for this operation`);
      err.statusCode = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
  }

  function authenticatePortal(req, urlObj) {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : (urlObj.searchParams.get('token') || '');
    const verified = verifyToken(token, state.workspace.portalSecret, state.revokedJtis || [], 'PFSP1');
    if (!verified.valid) {
      const err = new Error(verified.error || 'Invalid portal token');
      err.statusCode = 401;
      err.code = verified.code || 'TOKEN_INVALID';
      throw err;
    }
    const linkRec = (state.portalLinks || []).find((l) => l.jti === verified.payload.jti);
    if (linkRec && linkRec.pinRequired) {
      const suppliedPin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '';
      if (!suppliedPin) {
        const err = new Error('PIN required to unlock Staff Policy Portal');
        err.statusCode = 401;
        err.code = 'PIN_REQUIRED';
        throw err;
      }
      if (!verifyPin(suppliedPin, linkRec.pinHash)) {
        const err = new Error('Invalid portal PIN');
        err.statusCode = 403;
        err.code = 'INVALID_PIN';
        throw err;
      }
    }
    return verified.payload;
  }

  function serveStatic(res, filePath, isWidget = false) {
    const resolved = path.resolve(PUBLIC_DIR, filePath);
    if (!resolved.startsWith(path.resolve(PUBLIC_DIR))) {
      sendJson(res, 403, { error: 'FORBIDDEN_PATH' });
      return;
    }
    if (!fs.existsSync(resolved)) {
      sendJson(res, 404, { error: 'NOT_FOUND' });
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    const content = fs.readFileSync(resolved);
    setSecurityHeaders(res, isWidget);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache'
    });
    res.end(content);
  }

  function persistAndBroadcast(eventName, payload) {
    store.save();
    sseHub.broadcast(eventName, payload);
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Public static routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStatic(res, 'widget.js', true);
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      const isPublicCors = pathname === '/api/public/summary' || pathname === '/.well-known/jwks.json';
      setSecurityHeaders(res, isPublicCors);

      // Health & JWKS & Public Widget Summary
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'policyforge',
          version: '1.0.0',
          workspace: state.workspace.name,
          ts: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, {
          keys: (state.signingKeys || []).map((k) => ({
            kid: k.kid,
            alg: k.alg,
            kty: k.kty,
            crv: k.crv,
            x: k.x,
            use: k.use
          }))
        });
      }

      if (method === 'GET' && pathname === '/api/public/summary') {
        const posture = computeCompliancePosture(state);
        const chain = verifyAuditChain(state.auditLog || []);
        const frameworks = [...new Set((state.policies || []).filter((p) => p.status === 'PUBLISHED').flatMap((p) => p.frameworks || []))];
        return sendJson(res, 200, {
          workspaceName: state.workspace.name,
          compliancePct: posture.acknowledgements.completionPct,
          publishedPolicies: posture.policies.published,
          receiptsIssued: posture.acknowledgements.receiptsIssued,
          frameworks,
          activeSigningKid: state.activeSigningKid,
          auditChainValid: chain.valid,
          evaluatedAt: posture.evaluatedAt
        });
      }

      if (method === 'POST' && pathname === '/api/public/verify-certificate') {
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.certificate, state.signingKeys, body.expectedTyp || null);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // ============================================================
      // ZERO-LEAKAGE PIN-GATED STAFF SIGN-OFF PORTAL (/api/portal/*)
      // ============================================================
      if (pathname.startsWith('/api/portal/')) {
        const portalClaims = authenticatePortal(req, urlObj);
        const empEmail = portalClaims.employeeEmail;
        const emp = (state.employees || []).find((e) => e.email === empEmail);

        if (method === 'GET' && pathname === '/api/portal/session') {
          const myAssignments = (state.assignments || [])
            .filter((a) => a.employeeEmail === empEmail)
            .map((a) => {
              const pol = (state.policies || []).find((p) => p.id === a.policyId);
              const ver = pol ? (pol.versions || []).find((v) => v.version === a.policyVersion) : null;
              const prevVer = pol && pol.versions.length > 1
                ? pol.versions[pol.versions.findIndex((v) => v.version === a.policyVersion) - 1]
                : null;
              return {
                id: a.id,
                campaignId: a.campaignId,
                policyId: a.policyId,
                policySlug: a.policySlug,
                policyTitle: a.policyTitle,
                policyVersion: a.policyVersion,
                contentSha256: a.contentSha256,
                contentMarkdown: ver ? ver.contentMarkdown : '',
                changeSummary: ver ? ver.changeSummary : '',
                diffFromPrevious: prevVer && ver ? computeLineDiff(prevVer.contentMarkdown, ver.contentMarkdown) : null,
                previousVersion: prevVer ? prevVer.version : null,
                frameworks: pol ? pol.frameworks : [],
                minReadSeconds: pol ? pol.minReadSeconds : 0,
                strictReadTimer: pol ? pol.strictReadTimer : false,
                quiz: ver ? stripQuizAnswers(ver.quiz) : null,
                status: a.status,
                dueAt: a.dueAt,
                acknowledgedAt: a.acknowledgedAt,
                receiptId: a.receiptId,
                quizScorePct: a.quizScorePct
              };
            });

          const myReceipts = (state.receipts || [])
            .filter((r) => r.employeeEmail === empEmail)
            .map((r) => ({
              id: r.id,
              policySlug: r.policySlug,
              policyTitle: r.policyTitle,
              policyVersion: r.policyVersion,
              contentSha256: r.contentSha256,
              acknowledgedAt: r.acknowledgedAt,
              quizScorePct: r.quizScorePct,
              fingerprint: r.fingerprint,
              certificate: r.certificate
            }));

          // Strip internalRiskNotes for strict zero-leakage
          const myWaivers = (state.waivers || [])
            .filter((w) => w.requesterEmail === empEmail)
            .map((w) => ({
              id: w.id,
              policySlug: w.policySlug,
              policyTitle: w.policyTitle,
              riskLevel: w.riskLevel,
              status: w.status,
              justification: w.justification,
              compensatingControls: w.compensatingControls,
              expiresAt: w.expiresAt,
              approvedAt: w.approvedAt,
              certificateFingerprint: w.certificateFingerprint
            }));

          return sendJson(res, 200, {
            workspaceName: state.workspace.name,
            employee: emp
              ? { email: emp.email, fullName: emp.fullName, department: emp.department, roleTitle: emp.roleTitle, status: emp.status }
              : { email: empEmail, fullName: empEmail, department: 'Staff', status: 'ACTIVE' },
            assignments: myAssignments,
            receipts: myReceipts,
            waivers: myWaivers
          });
        }

        const portalAckMatch = pathname.match(/^\/api\/portal\/assignments\/([^/]+)\/acknowledge$/);
        if (method === 'POST' && portalAckMatch) {
          const assignmentId = decodeURIComponent(portalAckMatch[1]);
          const target = (state.assignments || []).find((a) => a.id === assignmentId);
          if (!target) {
            return sendJson(res, 404, { error: 'Assignment not found' });
          }
          if (target.employeeEmail !== empEmail) {
            return sendJson(res, 403, { error: 'CROSS_EMPLOYEE_ACCESS_DENIED', message: 'You can only sign your own policy assignments' });
          }
          const body = await readJsonBody(req);
          const result = acknowledgeAssignment(state, assignmentId, body, {
            channel: 'STAFF_PORTAL',
            remoteIp: req.socket.remoteAddress || '127.0.0.1'
          });
          appendAudit(state, 'POLICY_ACKNOWLEDGED', empEmail, 'assignment', assignmentId, {
            policySlug: result.assignment.policySlug,
            policyVersion: result.assignment.policyVersion,
            receiptId: result.receipt.id,
            fingerprint: result.receipt.fingerprint,
            rubberStampSuspected: result.receipt.rubberStampSuspected
          });
          persistAndBroadcast('policy.acknowledged', {
            assignmentId,
            employeeEmail: empEmail,
            policySlug: result.assignment.policySlug,
            policyVersion: result.assignment.policyVersion,
            receiptId: result.receipt.id
          });
          await webhookEngine.dispatch(state, 'policy.acknowledged', {
            assignmentId,
            employeeEmail: empEmail,
            policySlug: result.assignment.policySlug,
            policyVersion: result.assignment.policyVersion,
            receiptId: result.receipt.id,
            fingerprint: result.receipt.fingerprint
          });
          store.save();
          return sendJson(res, 200, {
            assignment: result.assignment,
            receipt: result.receipt,
            quizResult: result.quizResult
          });
        }

        if (method === 'POST' && pathname === '/api/portal/waivers') {
          const body = await readJsonBody(req);
          const waiver = requestWaiver(state, {
            ...body,
            requesterEmail: empEmail,
            internalRiskNotes: ''
          }, empEmail);
          appendAudit(state, 'WAIVER_REQUESTED', empEmail, 'waiver', waiver.id, {
            policySlug: waiver.policySlug,
            riskLevel: waiver.riskLevel,
            channel: 'STAFF_PORTAL'
          });
          persistAndBroadcast('waiver.requested', { waiverId: waiver.id, policySlug: waiver.policySlug, riskLevel: waiver.riskLevel });
          await webhookEngine.dispatch(state, 'waiver.requested', {
            waiverId: waiver.id,
            policySlug: waiver.policySlug,
            requesterEmail: empEmail,
            riskLevel: waiver.riskLevel
          });
          store.save();
          const { internalRiskNotes: _omit, ...safeWaiver } = waiver;
          return sendJson(res, 201, { waiver: safeWaiver });
        }

        return sendJson(res, 404, { error: 'PORTAL_ROUTE_NOT_FOUND' });
      }

      // ============================================================
      // AUTHENTICATED ADMIN / COMPLIANCE / HR / OBSERVER API ROUTES
      // ============================================================
      const auth = authenticate(req, urlObj);

      if (method === 'GET' && pathname === '/metrics') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', renderPrometheusMetrics(state));
      }

      if (method === 'GET' && pathname === '/api/events') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        sseHub.subscribe(res);
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        const posture = computeCompliancePosture(state);
        const radar = getPolicyReviewRadar(state);
        const chain = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          workspace: {
            id: state.workspace.id,
            name: state.workspace.name,
            domain: state.workspace.domain,
            complianceContact: state.workspace.complianceContact
          },
          role: auth.role,
          posture,
          reviewRadar: radar,
          auditChain: chain,
          activeSigningKid: state.activeSigningKid,
          activeVaultKid: state.activeVaultKid,
          lastSweepAt: state.lastSweepAt,
          recentAudit: (state.auditLog || []).slice(-10).reverse()
        });
      }

      // --- POLICIES ---
      if (method === 'GET' && pathname === '/api/policies/radar') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        return sendJson(res, 200, getPolicyReviewRadar(state));
      }

      if (method === 'GET' && pathname === '/api/policies') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        return sendJson(res, 200, { policies: state.policies || [] });
      }

      if (method === 'POST' && pathname === '/api/policies') {
        requireRole(auth, ['admin', 'compliance_lead', 'policy_owner']);
        const body = await readJsonBody(req);
        const policy = createPolicy(state, body, auth.actor);
        appendAudit(state, 'POLICY_CREATED', auth.actor, 'policy', policy.id, {
          slug: policy.slug,
          status: policy.status,
          version: policy.currentVersion || policy.latestDraftVersion
        });
        persistAndBroadcast('policy.created', { policyId: policy.id, slug: policy.slug, status: policy.status });
        return sendJson(res, 201, { policy });
      }

      const policyDiffMatch = pathname.match(/^\/api\/policies\/([^/]+)\/diff$/);
      if (method === 'GET' && policyDiffMatch) {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        const policyId = decodeURIComponent(policyDiffMatch[1]);
        const policy = (state.policies || []).find((p) => p.id === policyId || p.slug === policyId);
        if (!policy) return sendJson(res, 404, { error: 'Policy not found' });
        const fromV = urlObj.searchParams.get('from') || policy.versions[0]?.version;
        const toV = urlObj.searchParams.get('to') || policy.currentVersion || policy.versions[policy.versions.length - 1]?.version;
        return sendJson(res, 200, getPolicyDiff(policy, fromV, toV));
      }

      const policyPublishMatch = pathname.match(/^\/api\/policies\/([^/]+)\/publish$/);
      if (method === 'POST' && policyPublishMatch) {
        requireRole(auth, ['admin', 'compliance_lead', 'policy_owner']);
        const policyId = decodeURIComponent(policyPublishMatch[1]);
        const body = await readJsonBody(req);
        const result = publishPolicyVersion(state, policyId, body, auth.actor);
        appendAudit(state, 'POLICY_PUBLISHED', auth.actor, 'policy', result.policy.id, {
          slug: result.policy.slug,
          version: result.version.version,
          changeType: result.version.changeType,
          requiresReattestation: result.requiresReattestation
        });
        persistAndBroadcast('policy.published', {
          policyId: result.policy.id,
          slug: result.policy.slug,
          version: result.version.version,
          requiresReattestation: result.requiresReattestation
        });
        await webhookEngine.dispatch(state, 'policy.published', {
          policyId: result.policy.id,
          slug: result.policy.slug,
          version: result.version.version,
          requiresReattestation: result.requiresReattestation
        });
        store.save();
        return sendJson(res, 200, result);
      }

      const policyRetireMatch = pathname.match(/^\/api\/policies\/([^/]+)\/retire$/);
      if (method === 'POST' && policyRetireMatch) {
        requireRole(auth, ['admin', 'compliance_lead']);
        const policyId = decodeURIComponent(policyRetireMatch[1]);
        const policy = (state.policies || []).find((p) => p.id === policyId || p.slug === policyId);
        if (!policy) return sendJson(res, 404, { error: 'Policy not found' });
        policy.status = 'RETIRED';
        policy.updatedAt = new Date().toISOString();
        appendAudit(state, 'POLICY_RETIRED', auth.actor, 'policy', policy.id, { slug: policy.slug });
        persistAndBroadcast('policy.retired', { policyId: policy.id, slug: policy.slug });
        return sendJson(res, 200, { policy });
      }

      const policyGetMatch = pathname.match(/^\/api\/policies\/([^/]+)$/);
      if (method === 'GET' && policyGetMatch) {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        const policyId = decodeURIComponent(policyGetMatch[1]);
        const policy = (state.policies || []).find((p) => p.id === policyId || p.slug === policyId);
        if (!policy) return sendJson(res, 404, { error: 'Policy not found' });
        return sendJson(res, 200, { policy });
      }

      // --- EMPLOYEES ---
      if (method === 'GET' && pathname === '/api/employees') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        const enriched = (state.employees || []).map((e) => {
          const empAsgs = (state.assignments || []).filter((a) => a.employeeEmail === e.email);
          const acked = empAsgs.filter((a) => a.status === 'ACKNOWLEDGED').length;
          return {
            ...e,
            assignmentsTotal: empAsgs.length,
            assignmentsAcknowledged: acked,
            assignmentsPending: empAsgs.length - acked
          };
        });
        return sendJson(res, 200, { employees: enriched });
      }

      if (method === 'POST' && pathname === '/api/employees') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops']);
        const body = await readJsonBody(req);
        const { employee, created } = upsertEmployee(state, body);
        appendAudit(state, created ? 'EMPLOYEE_CREATED' : 'EMPLOYEE_UPDATED', auth.actor, 'employee', employee.id, {
          email: employee.email,
          department: employee.department,
          status: employee.status
        });
        persistAndBroadcast('employee.upserted', { employeeId: employee.id, email: employee.email, status: employee.status });
        return sendJson(res, created ? 201 : 200, { employee, created });
      }

      // --- CAMPAIGNS & ASSIGNMENTS ---
      if (method === 'GET' && pathname === '/api/campaigns') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        const campaigns = (state.campaigns || []).map((c) => getCampaignSummary(state, c));
        return sendJson(res, 200, { campaigns });
      }

      if (method === 'POST' && pathname === '/api/campaigns') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops']);
        const body = await readJsonBody(req);
        const { campaign, assignments } = createCampaign(state, body, auth.actor);
        const summary = getCampaignSummary(state, campaign);
        appendAudit(state, 'CAMPAIGN_LAUNCHED', auth.actor, 'campaign', campaign.id, {
          name: campaign.name,
          type: campaign.type,
          assignmentsCount: assignments.length
        });
        persistAndBroadcast('campaign.launched', { campaignId: campaign.id, name: campaign.name, assignmentsCount: assignments.length });
        await webhookEngine.dispatch(state, 'campaign.launched', {
          campaignId: campaign.id,
          name: campaign.name,
          type: campaign.type,
          assignmentsCount: assignments.length
        });
        store.save();
        return sendJson(res, 201, { campaign: summary, assignmentsCount: assignments.length });
      }

      const campaignCloseMatch = pathname.match(/^\/api\/campaigns\/([^/]+)\/close$/);
      if (method === 'POST' && campaignCloseMatch) {
        requireRole(auth, ['admin', 'compliance_lead']);
        const campaignId = decodeURIComponent(campaignCloseMatch[1]);
        const result = closeAndCertifyCampaign(state, campaignId, auth.actor);
        appendAudit(state, 'CAMPAIGN_CERTIFIED', auth.actor, 'campaign', campaignId, {
          completionPct: result.campaign.metrics.completionPct,
          fingerprint: result.certificate.fingerprint
        });
        persistAndBroadcast('campaign.certified', { campaignId, fingerprint: result.certificate.fingerprint });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/assignments') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        let list = state.assignments || [];
        const campaignId = urlObj.searchParams.get('campaignId');
        const employeeEmail = urlObj.searchParams.get('employeeEmail');
        const status = urlObj.searchParams.get('status');
        const policyId = urlObj.searchParams.get('policyId');
        if (campaignId) list = list.filter((a) => a.campaignId === campaignId);
        if (employeeEmail) list = list.filter((a) => a.employeeEmail === employeeEmail.toLowerCase());
        if (status) list = list.filter((a) => a.status === status.toUpperCase());
        if (policyId) list = list.filter((a) => a.policyId === policyId || a.policySlug === policyId);
        return sendJson(res, 200, { assignments: list });
      }

      const asgAckMatch = pathname.match(/^\/api\/assignments\/([^/]+)\/acknowledge$/);
      if (method === 'POST' && asgAckMatch) {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops']);
        const assignmentId = decodeURIComponent(asgAckMatch[1]);
        const body = await readJsonBody(req);
        const result = acknowledgeAssignment(state, assignmentId, body, {
          channel: 'API',
          remoteIp: req.socket.remoteAddress || '127.0.0.1'
        });
        appendAudit(state, 'POLICY_ACKNOWLEDGED', auth.actor, 'assignment', assignmentId, {
          employeeEmail: result.assignment.employeeEmail,
          policySlug: result.assignment.policySlug,
          policyVersion: result.assignment.policyVersion,
          receiptId: result.receipt.id,
          fingerprint: result.receipt.fingerprint
        });
        persistAndBroadcast('policy.acknowledged', {
          assignmentId,
          employeeEmail: result.assignment.employeeEmail,
          policySlug: result.assignment.policySlug,
          receiptId: result.receipt.id
        });
        return sendJson(res, 200, result);
      }

      const asgRemindMatch = pathname.match(/^\/api\/assignments\/([^/]+)\/remind$/);
      if (method === 'POST' && asgRemindMatch) {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops']);
        const assignmentId = decodeURIComponent(asgRemindMatch[1]);
        const asg = (state.assignments || []).find((a) => a.id === assignmentId);
        if (!asg) return sendJson(res, 404, { error: 'Assignment not found' });
        if (asg.status === 'ACKNOWLEDGED') {
          return sendJson(res, 409, { error: 'Assignment already acknowledged' });
        }
        asg.reminderCount = (asg.reminderCount || 0) + 1;
        asg.lastRemindedAt = new Date().toISOString();
        appendAudit(state, 'ASSIGNMENT_REMINDER_SENT', auth.actor, 'assignment', asg.id, {
          employeeEmail: asg.employeeEmail,
          policySlug: asg.policySlug,
          reminderCount: asg.reminderCount
        });
        persistAndBroadcast('assignment.reminded', { assignmentId: asg.id, employeeEmail: asg.employeeEmail, reminderCount: asg.reminderCount });
        await webhookEngine.dispatch(state, 'assignment.reminded', {
          assignmentId: asg.id,
          employeeEmail: asg.employeeEmail,
          policySlug: asg.policySlug,
          dueAt: asg.dueAt,
          reminderCount: asg.reminderCount
        });
        store.save();
        return sendJson(res, 200, { assignment: asg });
      }

      if (method === 'GET' && pathname === '/api/receipts') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        let list = state.receipts || [];
        const employeeEmail = urlObj.searchParams.get('employeeEmail');
        const policySlug = urlObj.searchParams.get('policySlug');
        if (employeeEmail) list = list.filter((r) => r.employeeEmail === employeeEmail.toLowerCase());
        if (policySlug) list = list.filter((r) => r.policySlug === policySlug);
        return sendJson(res, 200, { receipts: list });
      }

      const receiptHtmlMatch = pathname.match(/^\/api\/receipts\/([^/]+)\/html$/);
      if (method === 'GET' && receiptHtmlMatch) {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        const receiptId = decodeURIComponent(receiptHtmlMatch[1]);
        const receipt = (state.receipts || []).find((r) => r.id === receiptId);
        if (!receipt) return sendJson(res, 404, { error: 'Receipt not found' });
        return sendText(res, 200, 'text/html; charset=utf-8', renderReceiptHtml(receipt, state.workspace.name));
      }

      // --- STAFF PORTAL MAGIC LINKS ---
      if (method === 'GET' && pathname === '/api/portal-links') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops']);
        const links = (state.portalLinks || []).map((l) => ({
          id: l.id,
          employeeEmail: l.employeeEmail,
          jti: l.jti,
          pinRequired: l.pinRequired,
          revoked: (state.revokedJtis || []).includes(l.jti),
          expiresAt: l.expiresAt,
          createdBy: l.createdBy,
          createdAt: l.createdAt
        }));
        return sendJson(res, 200, { portalLinks: links });
      }

      if (method === 'POST' && pathname === '/api/portal-links') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops']);
        const body = await readJsonBody(req);
        const employeeEmail = String(body.employeeEmail || '').trim().toLowerCase();
        const emp = (state.employees || []).find((e) => e.email === employeeEmail);
        if (!emp) return sendJson(res, 404, { error: 'Employee not found in directory' });
        if (emp.status === 'TERMINATED') return sendJson(res, 409, { error: 'Cannot issue portal link for terminated employee' });

        const ttlSeconds = Math.max(300, Math.min(86400 * 90, Number(body.ttlSeconds) || 86400 * 14));
        const signed = signToken({ employeeEmail, employeeId: emp.id }, state.workspace.portalSecret, ttlSeconds, 'PFSP1');
        const pinRequired = Boolean(body.pin && String(body.pin).trim().length > 0);
        const linkRecord = {
          id: randomId('plk'),
          employeeEmail,
          jti: signed.payload.jti,
          pinRequired,
          pinHash: pinRequired ? hashPin(String(body.pin).trim()) : null,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          createdBy: auth.actor,
          createdAt: new Date().toISOString()
        };
        state.portalLinks.push(linkRecord);
        appendAudit(state, 'PORTAL_LINK_ISSUED', auth.actor, 'portal_link', linkRecord.id, {
          employeeEmail,
          jti: linkRecord.jti,
          pinRequired
        });
        persistAndBroadcast('portal.link_issued', { employeeEmail, jti: linkRecord.jti, pinRequired });
        return sendJson(res, 201, {
          id: linkRecord.id,
          jti: linkRecord.jti,
          employeeEmail,
          pinRequired,
          expiresAt: linkRecord.expiresAt,
          token: signed.token,
          portalUrl: `/portal?token=${encodeURIComponent(signed.token)}`
        });
      }

      if (method === 'POST' && pathname === '/api/portal-links/revoke') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops']);
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti is required' });
        if (!state.revokedJtis.includes(jti)) {
          state.revokedJtis.push(jti);
        }
        appendAudit(state, 'PORTAL_LINK_REVOKED', auth.actor, 'portal_link', jti, {});
        persistAndBroadcast('portal.link_revoked', { jti });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // --- EXCEPTION WAIVERS ---
      if (method === 'GET' && pathname === '/api/waivers') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        return sendJson(res, 200, { waivers: state.waivers || [] });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner']);
        const body = await readJsonBody(req);
        const waiver = requestWaiver(state, body, auth.actor);
        appendAudit(state, 'WAIVER_REQUESTED', auth.actor, 'waiver', waiver.id, {
          policySlug: waiver.policySlug,
          requesterEmail: waiver.requesterEmail,
          riskLevel: waiver.riskLevel,
          requiresDualControl: waiver.requiresDualControl
        });
        persistAndBroadcast('waiver.requested', { waiverId: waiver.id, policySlug: waiver.policySlug, riskLevel: waiver.riskLevel });
        await webhookEngine.dispatch(state, 'waiver.requested', {
          waiverId: waiver.id,
          policySlug: waiver.policySlug,
          requesterEmail: waiver.requesterEmail,
          riskLevel: waiver.riskLevel
        });
        store.save();
        return sendJson(res, 201, { waiver });
      }

      const waiverDecideMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/decide$/);
      if (method === 'POST' && waiverDecideMatch) {
        requireRole(auth, ['admin', 'compliance_lead', 'policy_owner']);
        const waiverId = decodeURIComponent(waiverDecideMatch[1]);
        const body = await readJsonBody(req);
        const result = decideWaiver(state, waiverId, body, auth.actor, auth.role);
        appendAudit(state, `WAIVER_${result.waiver.status}`, auth.actor, 'waiver', waiverId, {
          decision: body.decision,
          approvalsCount: result.waiver.approvals.length,
          fingerprint: result.waiver.certificateFingerprint
        });
        persistAndBroadcast('waiver.updated', { waiverId, status: result.waiver.status });
        await webhookEngine.dispatch(state, `waiver.${result.waiver.status.toLowerCase()}`, {
          waiverId,
          policySlug: result.waiver.policySlug,
          status: result.waiver.status,
          fingerprint: result.waiver.certificateFingerprint
        });
        store.save();
        return sendJson(res, 200, result);
      }

      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        requireRole(auth, ['admin', 'compliance_lead']);
        const waiverId = decodeURIComponent(waiverRevokeMatch[1]);
        const body = await readJsonBody(req);
        const waiver = revokeWaiver(state, waiverId, body.reason, auth.actor);
        appendAudit(state, 'WAIVER_REVOKED', auth.actor, 'waiver', waiverId, { reason: waiver.revocationReason });
        persistAndBroadcast('waiver.revoked', { waiverId });
        return sendJson(res, 200, { waiver });
      }

      // --- CONFIDENTIAL ANNEX AES-256-GCM VAULT ---
      if (method === 'GET' && pathname === '/api/annexes') {
        requireRole(auth, ['admin', 'compliance_lead', 'policy_owner', 'observer']);
        const list = (state.annexes || []).map((a) => ({
          id: a.id,
          policyId: a.policyId,
          policySlug: a.policySlug,
          title: a.title,
          classification: a.classification,
          mimeType: a.mimeType,
          sizeBytes: a.sizeBytes,
          contentSha256: a.contentSha256,
          vaultKid: a.envelope?.kid,
          uploadedBy: a.uploadedBy,
          createdAt: a.createdAt
        }));
        return sendJson(res, 200, { annexes: list });
      }

      if (method === 'POST' && pathname === '/api/annexes') {
        requireRole(auth, ['admin', 'compliance_lead', 'policy_owner']);
        const body = await readJsonBody(req);
        const policy = (state.policies || []).find((p) => p.id === body.policyId || p.slug === body.policySlug);
        if (!policy) return sendJson(res, 404, { error: 'Associated policy not found' });
        const title = String(body.title || '').trim();
        const content = String(body.content || '');
        if (!title || !content) return sendJson(res, 400, { error: 'title and content are required' });

        const activeVaultKey = (state.vaultKeys || []).find((k) => k.kid === state.activeVaultKid) || state.vaultKeys[0];
        const annexId = randomId('anx');
        const aad = `policyforge:annex:${annexId}:${policy.id}`;
        const annex = {
          id: annexId,
          policyId: policy.id,
          policySlug: policy.slug,
          title,
          classification: String(body.classification || 'CONFIDENTIAL').toUpperCase(),
          mimeType: String(body.mimeType || 'text/plain'),
          sizeBytes: Buffer.byteLength(content, 'utf8'),
          contentSha256: sha256Hex(content),
          envelope: encryptVaultBlob(content, activeVaultKey, aad),
          uploadedBy: auth.actor,
          createdAt: new Date().toISOString()
        };
        state.annexes.push(annex);
        appendAudit(state, 'ANNEX_ENCRYPTED', auth.actor, 'annex', annex.id, {
          policySlug: policy.slug,
          vaultKid: activeVaultKey.kid,
          sizeBytes: annex.sizeBytes
        });
        persistAndBroadcast('annex.created', { annexId: annex.id, policySlug: policy.slug });
        return sendJson(res, 201, {
          annex: {
            id: annex.id,
            policyId: annex.policyId,
            policySlug: annex.policySlug,
            title: annex.title,
            classification: annex.classification,
            sizeBytes: annex.sizeBytes,
            contentSha256: annex.contentSha256,
            vaultKid: annex.envelope.kid,
            createdAt: annex.createdAt
          }
        });
      }

      const annexDecryptMatch = pathname.match(/^\/api\/annexes\/([^/]+)\/decrypt$/);
      if (method === 'POST' && annexDecryptMatch) {
        requireRole(auth, ['admin', 'compliance_lead']);
        const annexId = decodeURIComponent(annexDecryptMatch[1]);
        const annex = (state.annexes || []).find((a) => a.id === annexId);
        if (!annex) return sendJson(res, 404, { error: 'Annex not found' });
        const aad = `policyforge:annex:${annex.id}:${annex.policyId}`;
        const plaintext = decryptVaultBlob(annex.envelope, state.vaultKeys, aad);
        appendAudit(state, 'ANNEX_DECRYPTED', auth.actor, 'annex', annex.id, { policySlug: annex.policySlug });
        store.save();
        return sendJson(res, 200, {
          id: annex.id,
          title: annex.title,
          classification: annex.classification,
          contentSha256: annex.contentSha256,
          vaultKid: annex.envelope.kid,
          content: plaintext
        });
      }

      // --- KEY ROTATIONS (Ed25519 JWKS + AES-256-GCM VAULT) ---
      if (method === 'POST' && pathname === '/api/keys/signing/rotate') {
        requireRole(auth, ['admin']);
        const nextKey = generateEd25519Keypair();
        state.signingKeys.push(nextKey);
        const previousKid = state.activeSigningKid;
        state.activeSigningKid = nextKey.kid;
        appendAudit(state, 'ED25519_KEY_ROTATED', auth.actor, 'signing_key', nextKey.kid, { previousKid });
        persistAndBroadcast('keys.signing_rotated', { activeSigningKid: nextKey.kid, previousKid });
        return sendJson(res, 200, {
          activeSigningKid: nextKey.kid,
          previousKid,
          totalVerifyKeys: state.signingKeys.length
        });
      }

      if (method === 'POST' && pathname === '/api/keys/vault/rotate') {
        requireRole(auth, ['admin']);
        const nextVaultKey = generateVaultKey();
        const previousKid = state.activeVaultKid;
        state.vaultKeys.push(nextVaultKey);
        let rewrapped = 0;
        for (const annex of state.annexes || []) {
          const aad = `policyforge:annex:${annex.id}:${annex.policyId}`;
          const plain = decryptVaultBlob(annex.envelope, state.vaultKeys, aad);
          annex.envelope = encryptVaultBlob(plain, nextVaultKey, aad);
          rewrapped += 1;
        }
        state.activeVaultKid = nextVaultKey.kid;
        appendAudit(state, 'VAULT_KEY_ROTATED', auth.actor, 'vault_key', nextVaultKey.kid, { previousKid, rewrapped });
        persistAndBroadcast('keys.vault_rotated', { activeVaultKid: nextVaultKey.kid, rewrapped });
        return sendJson(res, 200, { activeVaultKid: nextVaultKey.kid, previousKid, rewrapped });
      }

      // --- GOVERNANCE SWEEP ---
      if (method === 'POST' && pathname === '/api/sweep') {
        requireRole(auth, ['admin', 'compliance_lead']);
        const body = await readJsonBody(req);
        const report = runGovernanceSweep(state, { force: Boolean(body.force), nowMs: body.nowMs ? Number(body.nowMs) : Date.now() });
        appendAudit(state, 'GOVERNANCE_SWEEP_EXECUTED', auth.actor, 'workspace', state.workspace.id, {
          alertsCount: report.alertsCount,
          expiredWaivers: report.expiredWaiverIds.length
        });
        persistAndBroadcast('governance.swept', { alertsCount: report.alertsCount, expiredWaivers: report.expiredWaiverIds.length });
        if (report.alertsCount > 0) {
          await webhookEngine.dispatch(state, 'governance.alerts', report);
          store.save();
        }
        return sendJson(res, 200, report);
      }

      // --- API KEYS ---
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(auth, ['admin']);
        const keys = (state.apiKeys || []).map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          active: k.active,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const role = String(body.role || 'observer').toLowerCase();
        if (!['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer'].includes(role)) {
          return sendJson(res, 400, { error: 'Invalid role' });
        }
        const generated = generateApiKey(role);
        const rec = {
          id: randomId('key'),
          name: String(body.name || `${role} key`).trim(),
          role: generated.role,
          prefix: generated.prefix,
          hash: generated.hash,
          active: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(rec);
        appendAudit(state, 'API_KEY_CREATED', auth.actor, 'api_key', rec.id, { role: rec.role, prefix: rec.prefix });
        store.save();
        return sendJson(res, 201, {
          id: rec.id,
          name: rec.name,
          role: rec.role,
          prefix: rec.prefix,
          apiKey: generated.raw
        });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && keyRevokeMatch) {
        requireRole(auth, ['admin']);
        const keyId = decodeURIComponent(keyRevokeMatch[1]);
        const keyRec = (state.apiKeys || []).find((k) => k.id === keyId);
        if (!keyRec) return sendJson(res, 404, { error: 'API key not found' });
        if (keyRec.id === auth.keyId) {
          return sendJson(res, 409, { error: 'Cannot revoke currently active authentication key' });
        }
        keyRec.active = false;
        appendAudit(state, 'API_KEY_REVOKED', auth.actor, 'api_key', keyRec.id, { prefix: keyRec.prefix });
        store.save();
        return sendJson(res, 200, { revoked: true, id: keyRec.id });
      }

      // --- WEBHOOKS ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'compliance_lead']);
        const webhooks = (state.webhooks || []).map((w) => ({
          id: w.id,
          url: w.url,
          events: w.events,
          active: w.active,
          hasSecondarySecret: Boolean(w.secondarySecret),
          lastDeliveryAt: w.lastDeliveryAt,
          lastStatus: w.lastStatus,
          createdAt: w.createdAt
        }));
        return sendJson(res, 200, { webhooks, deliveries: (state.webhookDeliveries || []).slice(0, 30) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'compliance_lead']);
        const body = await readJsonBody(req);
        const safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: Boolean(options.allowLoopbackWebhooks) });
        const secret = body.secret ? String(body.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;
        const wh = {
          id: randomId('whk'),
          url: safeUrl,
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ['*'],
          secret,
          secondarySecret: null,
          active: true,
          lastDeliveryAt: null,
          lastStatus: null,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(wh);
        appendAudit(state, 'WEBHOOK_CREATED', auth.actor, 'webhook', wh.id, { url: wh.url, events: wh.events });
        store.save();
        return sendJson(res, 201, {
          webhook: {
            id: wh.id,
            url: wh.url,
            events: wh.events,
            active: wh.active,
            secret: wh.secret,
            createdAt: wh.createdAt
          }
        });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(auth, ['admin', 'compliance_lead']);
        const whId = decodeURIComponent(whRotateMatch[1]);
        const wh = (state.webhooks || []).find((w) => w.id === whId);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found' });
        const body = await readJsonBody(req);
        wh.secondarySecret = body.promoteNew ? null : wh.secret;
        wh.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
        appendAudit(state, 'WEBHOOK_SECRET_ROTATED', auth.actor, 'webhook', wh.id, { dualSecretActive: Boolean(wh.secondarySecret) });
        store.save();
        return sendJson(res, 200, { id: wh.id, secret: wh.secret, dualSecretActive: Boolean(wh.secondarySecret) });
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
      if (method === 'POST' && whTestMatch) {
        requireRole(auth, ['admin', 'compliance_lead']);
        const whId = decodeURIComponent(whTestMatch[1]);
        const wh = (state.webhooks || []).find((w) => w.id === whId);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found' });
        const delivery = await webhookEngine.deliverOne(wh, 'webhook.test', { workspace: state.workspace.name, ping: true });
        state.webhookDeliveries.unshift(delivery);
        wh.lastDeliveryAt = delivery.createdAt;
        wh.lastStatus = delivery.ok ? 'DELIVERED' : 'FAILED';
        store.save();
        return sendJson(res, 200, { delivery });
      }

      const whDeleteMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDeleteMatch) {
        requireRole(auth, ['admin', 'compliance_lead']);
        const whId = decodeURIComponent(whDeleteMatch[1]);
        const idx = (state.webhooks || []).findIndex((w) => w.id === whId);
        if (idx === -1) return sendJson(res, 404, { error: 'Webhook not found' });
        state.webhooks.splice(idx, 1);
        appendAudit(state, 'WEBHOOK_DELETED', auth.actor, 'webhook', whId, {});
        store.save();
        return sendJson(res, 200, { deleted: true, id: whId });
      }

      // --- AUDIT & EXPORTS ---
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'policy_owner', 'observer']);
        const verification = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          verification,
          entries: (state.auditLog || []).slice().reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/exports/acknowledgements.csv') {
        requireRole(auth, ['admin', 'compliance_lead', 'hr_ops', 'observer']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportAcknowledgementsCsv(state), {
          'Content-Disposition': 'attachment; filename="policyforge-acknowledgements.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/waivers.csv') {
        requireRole(auth, ['admin', 'compliance_lead', 'observer']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportWaiversCsv(state), {
          'Content-Disposition': 'attachment; filename="policyforge-waivers.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requireRole(auth, ['admin', 'compliance_lead', 'observer']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportAuditLogCsv(state), {
          'Content-Disposition': 'attachment; filename="policyforge-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/evidence-pack.html') {
        requireRole(auth, ['admin', 'compliance_lead', 'observer']);
        return sendText(res, 200, 'text/html; charset=utf-8', renderEvidencePackHtml(state));
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        requireRole(auth, ['admin', 'compliance_lead', 'observer']);
        return sendJson(res, 200, buildForensicBundle(state));
      }

      return sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', path: pathname });
    } catch (err) {
      const status = err.statusCode || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 400 : 400);
      return sendJson(res, status, {
        error: err.code || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 'SSRF_BLOCKED' : 'REQUEST_ERROR'),
        message: err.message,
        ...(err.details ? { details: err.details } : {})
      });
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, state, sseHub };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3535;
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createPolicyForgeServer({
    allowLoopbackWebhooks: process.env.POLICYFORGE_ALLOW_LOOPBACK_WEBHOOKS === 'true'
  });
  server.listen(port, host, () => {
    console.log(`PolicyForge listening on http://${host}:${port}`);
  });
}

module.exports = { createPolicyForgeServer };
