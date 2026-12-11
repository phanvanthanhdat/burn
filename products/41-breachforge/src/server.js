'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicJsonStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { WebhookEngine } = require('./webhook-engine');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  verifyEd25519Certificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  listJurisdictions,
  scoreBreachRisk
} = require('./jurisdiction-engine');
const {
  addForensicEvidence,
  transferCustody,
  setLegalHold,
  deleteEvidence,
  decryptForensicEvidence,
  rotateVaultKeys,
  sanitizeEvidenceSummary
} = require('./forensics-vault');
const {
  getJwksPublicPayload,
  rotateSigningKeys,
  enrichIncident,
  createIncident,
  getIncidentOrThrow,
  reassessIncident,
  appendTimelineEntry,
  proposeNonReportable,
  approveNonReportable,
  fileRegulatorNotification,
  recordSubjectNotificationBatch,
  issueCounselPortal,
  revokeCounselPortal,
  authenticateCounselPortal,
  buildZeroLeakagePortalView,
  submitCounselPortalNote
} = require('./breach-engine');
const {
  computeWorkspacePosture,
  evaluateReadinessGate,
  certifyWorkspacePosture,
  runGovernanceSweep
} = require('./compliance-engine');
const {
  exportIncidentsCsv,
  exportDeadlinesCsv,
  exportCustodyCsv,
  exportIncidentFilingBundleJson,
  renderIncidentDossierHtml,
  renderWorkspaceRegisterHtml,
  renderPrometheusMetrics
} = require('./exporters');
const { createSeedState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const STATIC_FILES = {
  '/': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/portal': { file: 'portal.html', contentType: 'text/html; charset=utf-8' },
  '/portal.html': { file: 'portal.html', contentType: 'text/html; charset=utf-8' },
  '/styles.css': { file: 'styles.css', contentType: 'text/css; charset=utf-8' },
  '/app.js': { file: 'app.js', contentType: 'application/javascript; charset=utf-8' },
  '/portal.js': { file: 'portal.js', contentType: 'application/javascript; charset=utf-8' },
  '/widget.js': { file: 'widget.js', contentType: 'application/javascript; charset=utf-8' }
};

function applySecurityHeaders(res, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (!isWidget) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
    );
  } else {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  applySecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(text);
}

function sendCsv(res, filename, csvString) {
  applySecurityHeaders(res);
  const buf = Buffer.from(csvString, 'utf8');
  res.writeHead(200, {
    'Content-Type': 'text/csv; charset=utf-8',
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Cache-Control': 'no-store'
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
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(sanitizeObject(parsed));
      } catch {
        const err = new Error('Invalid JSON body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function authenticateRequest(req, urlObj, state) {
  const headerKey = req.headers['x-api-key'];
  const authHeader = req.headers.authorization || '';
  const bearerKey = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const queryKey = urlObj.pathname === '/api/events' ? (urlObj.searchParams.get('apiKey') || '') : '';
  const rawKey = String(headerKey || bearerKey || queryKey || '').trim();
  if (!rawKey) return null;
  const hash = sha256Hex(rawKey);
  const matched = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
  if (!matched) return null;
  return {
    id: matched.id,
    role: matched.role,
    label: matched.label,
    actor: `${matched.role}:${matched.id}`
  };
}

function requireRole(auth, allowedRoles) {
  if (!auth) {
    const err = new Error('Authentication required (provide X-API-Key header)');
    err.statusCode = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (allowedRoles && !allowedRoles.includes(auth.role)) {
    const err = new Error(`Forbidden for role "${auth.role}"; requires one of: ${allowedRoles.join(', ')}`);
    err.statusCode = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function createBreachForgeServer(options = {}) {
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : (process.env.BREACHFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'breachforge.json'));
  const demoMode = options.demoMode !== undefined
    ? Boolean(options.demoMode)
    : (process.env.BREACHFORGE_DEMO_MODE !== 'false');
  const allowLoopbackWebhooks = options.allowLoopbackWebhooks !== undefined
    ? Boolean(options.allowLoopbackWebhooks)
    : (process.env.BREACHFORGE_ALLOW_LOOPBACK_WEBHOOKS === 'true');

  const store = new AtomicJsonStore(dataFile, createSeedState);
  const state = store.load();
  const sse = new SseHub(100);
  const webhooks = new WebhookEngine({ allowLoopback: allowLoopbackWebhooks });

  function persistAndNotify(eventType, payload) {
    store.save();
    sse.broadcast(eventType, payload);
  }

  async function dispatchWebhooks(eventType, payload) {
    const deliveries = await webhooks.dispatch(state, eventType, payload);
    if (deliveries.length > 0) {
      store.save();
    }
    return deliveries;
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method || 'GET';

    try {
      // 1. Static Assets (Studio UI, Counsel Portal, Shadow-DOM Widget)
      if (method === 'GET' && STATIC_FILES[pathname]) {
        const asset = STATIC_FILES[pathname];
        const filePath = path.join(PUBLIC_DIR, asset.file);
        if (!fs.existsSync(filePath)) {
          return sendJson(res, 404, { error: 'ASSET_NOT_FOUND' });
        }
        const content = fs.readFileSync(filePath);
        applySecurityHeaders(res, pathname === '/widget.js');
        res.writeHead(200, {
          'Content-Type': asset.contentType,
          'Cache-Control': 'no-cache'
        });
        res.end(content);
        return;
      }

      // 2. Public Endpoints (Health, JWKS, Public Posture Badge, Prometheus Metrics, Demo Credentials)
      if (method === 'GET' && pathname === '/health') {
        const posture = computeWorkspacePosture(state);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'BreachForge',
          version: '1.0.0',
          workspace: state.workspace.name,
          readinessScore: posture.readinessScore,
          activeIncidents: posture.counts.activeIncidents,
          overdueClocks: posture.counts.overdueClocks,
          auditChainValid: posture.auditChainValid
        });
      }

      if (method === 'GET' && pathname === '/.well-known/breachforge-keys.json') {
        return sendJson(res, 200, getJwksPublicPayload(state), {
          'Access-Control-Allow-Origin': '*'
        });
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const posture = computeWorkspacePosture(state);
        return sendJson(res, 200, {
          workspace: state.workspace.name,
          readinessScore: posture.readinessScore,
          grade: posture.grade,
          status: posture.status,
          overdueClocks: posture.counts.overdueClocks,
          auditChainValid: posture.auditChainValid,
          supportedRegimes: ['GDPR Art. 33', 'VN PDPD', 'SEC 8-K', 'NIS2', 'HIPAA'],
          evaluatedAt: posture.evaluatedAt
        }, { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/demo/credentials') {
        if (!demoMode) {
          return sendJson(res, 404, { error: 'DEMO_MODE_DISABLED' });
        }
        return sendJson(res, 200, {
          demoMode: true,
          workspace: state.workspace.name,
          keys: {
            admin: state.demoCredentials.adminKey,
            dpo: state.demoCredentials.dpoKey,
            counsel: state.demoCredentials.counselKey,
            ir_lead: state.demoCredentials.irKey,
            auditor: state.demoCredentials.auditorKey,
            observer: state.demoCredentials.observerKey
          },
          counselPortal: {
            token: state.demoCredentials.counselPortalToken,
            pin: state.demoCredentials.counselPortalPin
          }
        });
      }

      // 3. Zero-Leakage External Counsel / Regulator Portal Endpoints (BFCP1 + PIN)
      if (method === 'POST' && pathname === '/api/portal/session') {
        const body = await readJsonBody(req);
        const { portal, incident } = authenticateCounselPortal(state, body.token, body.pin);
        store.save();
        return sendJson(res, 200, buildZeroLeakagePortalView(state, portal, incident));
      }

      if (method === 'POST' && pathname === '/api/portal/review-note') {
        const body = await readJsonBody(req);
        const note = submitCounselPortalNote(state, body.token, body.pin, body.note);
        persistAndNotify('counsel.note_submitted', { noteId: note.id, author: note.author });
        return sendJson(res, 201, { note });
      }

      if (method === 'POST' && pathname === '/api/portal/dossier.html') {
        const body = await readJsonBody(req);
        const { incident } = authenticateCounselPortal(state, body.token, body.pin);
        const html = renderIncidentDossierHtml(state, incident);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      // 4. Authenticated API Endpoints
      const auth = authenticateRequest(req, urlObj, state);

      if (method === 'GET' && pathname === '/api/events') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        applySecurityHeaders(res);
        sse.subscribe(res);
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        const posture = computeWorkspacePosture(state);
        const incidents = (state.incidents || []).map((i) => enrichIncident(state, i));
        return sendJson(res, 200, {
          workspace: state.workspace,
          actor: auth,
          posture,
          incidents,
          recentFilings: (state.filings || []).slice(0, 10),
          recentSubjectNotices: (state.subjectNotices || []).slice(0, 10),
          lastSweepAt: state.lastSweepAt,
          lastPostureCertificate: state.lastPostureCertificate
        });
      }

      if (method === 'GET' && pathname === '/api/jurisdictions') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendJson(res, 200, { jurisdictions: listJurisdictions() });
      }

      if (method === 'POST' && pathname === '/api/risk/simulate') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        const body = await readJsonBody(req);
        return sendJson(res, 200, { simulation: scoreBreachRisk(body) });
      }

      // Incidents CRUD & Lifecycle
      if (method === 'GET' && pathname === '/api/incidents') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        const statusFilter = urlObj.searchParams.get('status');
        let list = (state.incidents || []).map((i) => enrichIncident(state, i));
        if (statusFilter) {
          list = list.filter((i) => i.status === statusFilter.toUpperCase());
        }
        return sendJson(res, 200, { incidents: list });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead']);
        const body = await readJsonBody(req);
        const incident = createIncident(state, body, body.actorOverride || auth.actor);
        persistAndNotify('incident.created', {
          incidentId: incident.id,
          referenceCode: incident.referenceCode,
          riskTier: incident.assessment.riskTier
        });
        await dispatchWebhooks('incident.created', {
          incidentId: incident.id,
          referenceCode: incident.referenceCode,
          title: incident.title,
          jurisdictions: incident.jurisdictions,
          riskTier: incident.assessment.riskTier,
          residualScore: incident.assessment.residualScore
        });
        return sendJson(res, 201, { incident });
      }

      // Incident-scoped subroutes
      const incMatch = pathname.match(/^\/api\/incidents\/([^/]+)(?:\/(.*))?$/);
      if (incMatch) {
        const incId = decodeURIComponent(incMatch[1]);
        const sub = incMatch[2] || '';

        if (method === 'GET' && sub === '') {
          requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
          const raw = getIncidentOrThrow(state, incId);
          return sendJson(res, 200, {
            incident: enrichIncident(state, raw),
            filings: (state.filings || []).filter((f) => f.incidentId === raw.id),
            subjectNotices: (state.subjectNotices || []).filter((n) => n.incidentId === raw.id),
            evidence: (state.evidence || []).filter((e) => e.incidentId === raw.id).map(sanitizeEvidenceSummary),
            portals: (state.counselPortals || []).filter((p) => p.incidentId === raw.id).map((p) => ({
              id: p.id,
              jti: p.jti,
              recipientName: p.recipientName,
              recipientOrg: p.recipientOrg,
              scope: p.scope,
              createdAt: p.createdAt,
              expiresAt: p.expiresAt,
              revoked: p.revoked,
              lastAccessedAt: p.lastAccessedAt
            }))
          });
        }

        if (method === 'PATCH' && sub === 'reassess') {
          requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead']);
          const body = await readJsonBody(req);
          const incident = reassessIncident(state, incId, body, body.actorOverride || auth.actor);
          persistAndNotify('incident.reassessed', {
            incidentId: incident.id,
            riskTier: incident.assessment.riskTier,
            residualScore: incident.assessment.residualScore
          });
          return sendJson(res, 200, { incident });
        }

        if (method === 'POST' && sub === 'timeline') {
          requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead']);
          const body = await readJsonBody(req);
          const entry = appendTimelineEntry(state, incId, body, auth.actor);
          persistAndNotify('incident.timeline_updated', { incidentId: incId, entryId: entry.id });
          return sendJson(res, 201, { entry });
        }

        if (method === 'POST' && sub === 'non-reportable/propose') {
          requireRole(auth, ['admin', 'dpo', 'counsel']);
          const body = await readJsonBody(req);
          const proposal = proposeNonReportable(state, incId, body, body.actorOverride || auth.actor);
          persistAndNotify('incident.non_reportable_proposed', { incidentId: incId, proposalId: proposal.id });
          return sendJson(res, 201, { proposal });
        }

        if (method === 'POST' && sub === 'non-reportable/approve') {
          requireRole(auth, ['admin', 'dpo', 'counsel']);
          const body = await readJsonBody(req);
          const result = approveNonReportable(state, incId, body, body.actorOverride || auth.actor);
          persistAndNotify('incident.non_reportable_sealed', {
            incidentId: incId,
            fingerprint: result.fingerprint
          });
          await dispatchWebhooks('assessment.non_reportable_sealed', {
            incidentId: incId,
            fingerprint: result.fingerprint,
            typ: 'BFAC1'
          });
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && sub === 'filings') {
          requireRole(auth, ['admin', 'dpo', 'counsel']);
          const body = await readJsonBody(req);
          const filing = fileRegulatorNotification(state, incId, body, body.actorOverride || auth.actor);
          persistAndNotify('filing.sealed', {
            filingId: filing.id,
            incidentId: incId,
            jurisdiction: filing.jurisdiction,
            onTime: filing.onTime
          });
          await dispatchWebhooks('regulator.filing_sealed', {
            filingId: filing.id,
            incidentId: incId,
            jurisdiction: filing.jurisdiction,
            stage: filing.stage,
            onTime: filing.onTime,
            fingerprint: filing.fingerprint
          });
          return sendJson(res, 201, { filing });
        }

        if (method === 'POST' && sub === 'subject-notices') {
          requireRole(auth, ['admin', 'dpo', 'counsel']);
          const body = await readJsonBody(req);
          const batch = recordSubjectNotificationBatch(state, incId, body, auth.actor);
          persistAndNotify('subject_notice.sealed', {
            batchId: batch.id,
            incidentId: incId,
            recipientCount: batch.recipientCount
          });
          await dispatchWebhooks('subject_notice.sealed', {
            batchId: batch.id,
            incidentId: incId,
            recipientCount: batch.recipientCount,
            fingerprint: batch.fingerprint
          });
          return sendJson(res, 201, { batch });
        }

        if (method === 'POST' && sub === 'evidence') {
          requireRole(auth, ['admin', 'ir_lead', 'dpo', 'counsel']);
          const raw = getIncidentOrThrow(state, incId);
          const body = await readJsonBody(req);
          const evidence = addForensicEvidence(state, raw, body, auth.actor);
          persistAndNotify('evidence.sealed', {
            evidenceId: evidence.id,
            incidentId: raw.id,
            contentSha256: evidence.contentSha256
          });
          return sendJson(res, 201, { evidence });
        }

        if (method === 'POST' && sub === 'portals') {
          requireRole(auth, ['admin', 'dpo', 'counsel']);
          const body = await readJsonBody(req);
          const issued = issueCounselPortal(state, incId, body, auth.actor);
          persistAndNotify('portal.issued', { portalId: issued.portal.id, incidentId: incId });
          return sendJson(res, 201, issued);
        }

        if (method === 'GET' && sub === 'dossier.html') {
          requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
          const raw = getIncidentOrThrow(state, incId);
          return sendText(res, 200, renderIncidentDossierHtml(state, raw), 'text/html; charset=utf-8');
        }

        if (method === 'GET' && sub === 'filing-bundle.json') {
          requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
          const raw = getIncidentOrThrow(state, incId);
          return sendJson(res, 200, exportIncidentFilingBundleJson(state, raw));
        }
      }

      // Filings & Subject Notices Lists
      if (method === 'GET' && pathname === '/api/filings') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendJson(res, 200, { filings: state.filings || [] });
      }

      if (method === 'GET' && pathname === '/api/subject-notices') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendJson(res, 200, { subjectNotices: state.subjectNotices || [] });
      }

      // Forensics Chain-of-Custody Vault Endpoints
      if (method === 'GET' && pathname === '/api/evidence') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        const filterInc = urlObj.searchParams.get('incidentId');
        let list = (state.evidence || []).map(sanitizeEvidenceSummary);
        if (filterInc) {
          list = list.filter((e) => e.incidentId === filterInc);
        }
        return sendJson(res, 200, { evidence: list });
      }

      const evdMatch = pathname.match(/^\/api\/evidence\/([^/]+)(?:\/(.*))?$/);
      if (evdMatch) {
        const evdId = decodeURIComponent(evdMatch[1]);
        const sub = evdMatch[2] || '';

        if (method === 'POST' && sub === 'transfer') {
          requireRole(auth, ['admin', 'ir_lead', 'counsel', 'dpo']);
          const body = await readJsonBody(req);
          const evidence = transferCustody(state, evdId, body, auth.actor);
          persistAndNotify('evidence.custody_transferred', { evidenceId: evdId, toCustodian: evidence.currentCustodian });
          return sendJson(res, 200, { evidence });
        }

        if (method === 'POST' && sub === 'legal-hold') {
          requireRole(auth, ['admin', 'counsel', 'dpo']);
          const body = await readJsonBody(req);
          const evidence = setLegalHold(state, evdId, body.legalHold, body.reason, auth.actor);
          persistAndNotify('evidence.legal_hold_updated', { evidenceId: evdId, legalHold: evidence.legalHold });
          return sendJson(res, 200, { evidence });
        }

        if (method === 'POST' && sub === 'decrypt') {
          requireRole(auth, ['admin', 'counsel', 'dpo', 'ir_lead']);
          const body = await readJsonBody(req);
          const decrypted = decryptForensicEvidence(state, evdId, auth.actor, body.purpose);
          store.save();
          return sendJson(res, 200, { evidence: decrypted });
        }

        if (method === 'DELETE' && sub === '') {
          requireRole(auth, ['admin']);
          const result = deleteEvidence(state, evdId, auth.actor);
          persistAndNotify('evidence.deleted', { evidenceId: evdId });
          return sendJson(res, 200, result);
        }
      }

      // Portals Management
      if (method === 'GET' && pathname === '/api/portals') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        const portals = (state.counselPortals || []).map((p) => ({
          id: p.id,
          jti: p.jti,
          incidentId: p.incidentId,
          referenceCode: p.referenceCode,
          recipientName: p.recipientName,
          recipientOrg: p.recipientOrg,
          scope: p.scope,
          createdAt: p.createdAt,
          expiresAt: p.expiresAt,
          revoked: p.revoked,
          revokedAt: p.revokedAt,
          lastAccessedAt: p.lastAccessedAt
        }));
        return sendJson(res, 200, { portals });
      }

      const prtRevokeMatch = pathname.match(/^\/api\/portals\/([^/]+)\/revoke$/);
      if (method === 'POST' && prtRevokeMatch) {
        requireRole(auth, ['admin', 'dpo', 'counsel']);
        const portalId = decodeURIComponent(prtRevokeMatch[1]);
        const result = revokeCounselPortal(state, portalId, auth.actor);
        persistAndNotify('portal.revoked', { portalId });
        return sendJson(res, 200, result);
      }

      // Compliance Posture, Readiness Gate, Certify & Sweep
      if (method === 'GET' && pathname === '/api/compliance/posture') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendJson(res, 200, computeWorkspacePosture(state));
      }

      if (method === 'GET' && pathname === '/api/compliance/readiness-gate') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        const incidentId = urlObj.searchParams.get('incidentId') || null;
        return sendJson(res, 200, evaluateReadinessGate(state, incidentId));
      }

      if (method === 'POST' && pathname === '/api/compliance/certify') {
        requireRole(auth, ['admin', 'dpo', 'counsel']);
        const result = certifyWorkspacePosture(state, auth.actor);
        persistAndNotify('compliance.certified', { fingerprint: result.fingerprint });
        return sendJson(res, 201, result);
      }

      if (method === 'POST' && pathname === '/api/compliance/sweep') {
        requireRole(auth, ['admin', 'dpo', 'ir_lead']);
        const body = await readJsonBody(req);
        const result = runGovernanceSweep(state, { force: Boolean(body.force), actor: auth.actor });
        persistAndNotify('compliance.swept', {
          findingsCount: result.findingsCount,
          emittedAlertsCount: result.emittedAlertsCount
        });
        if (result.emittedAlertsCount > 0) {
          await dispatchWebhooks('sla.sweep_alerts', {
            sweptAt: result.sweptAt,
            alerts: result.emittedAlerts
          });
        }
        return sendJson(res, 200, result);
      }

      // Cryptographic Certificates & Key Rotation
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        const body = await readJsonBody(req);
        const check = verifyEd25519Certificate(body.certificate, getJwksPublicPayload(state), body.expectedTyp || null);
        return sendJson(res, 200, check);
      }

      if (method === 'POST' && pathname === '/api/keys/signing/rotate') {
        requireRole(auth, ['admin']);
        const result = rotateSigningKeys(state, auth.actor);
        persistAndNotify('keys.signing_rotated', result);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/keys/vault/rotate') {
        requireRole(auth, ['admin']);
        const result = rotateVaultKeys(state, auth.actor);
        persistAndNotify('keys.vault_rotated', result);
        return sendJson(res, 200, result);
      }

      // Webhooks Management (SSRF-Guarded + Dual-Secret Rotation)
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor']);
        const list = (state.webhooks || []).map((w) => ({
          id: w.id,
          url: w.url,
          events: w.events,
          active: w.active,
          hasSecondarySecret: Boolean(w.secondarySecret),
          secondaryExpiresAt: w.secondaryExpiresAt || null,
          lastDeliveryAt: w.lastDeliveryAt || null,
          lastStatus: w.lastStatus || null,
          createdAt: w.createdAt
        }));
        return sendJson(res, 200, { webhooks: list });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'dpo', 'ir_lead']);
        const body = await readJsonBody(req);
        let safeUrl;
        try {
          safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: allowLoopbackWebhooks });
        } catch (err) {
          return sendJson(res, 400, { error: 'SSRF_BLOCKED', message: err.message });
        }
        const secret = `bfwh_${crypto.randomBytes(24).toString('hex')}`;
        const wh = {
          id: randomId('wh'),
          url: safeUrl,
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret,
          secondarySecret: null,
          secondaryExpiresAt: null,
          active: true,
          createdBy: auth.actor,
          createdAt: new Date().toISOString(),
          lastDeliveryAt: null,
          lastStatus: null
        };
        if (!Array.isArray(state.webhooks)) state.webhooks = [];
        state.webhooks.unshift(wh);
        appendAudit(state, 'WEBHOOK_CREATED', auth.actor, 'webhook', wh.id, { url: safeUrl, events: wh.events });
        store.save();
        return sendJson(res, 201, {
          webhook: {
            id: wh.id,
            url: wh.url,
            events: wh.events,
            active: wh.active,
            createdAt: wh.createdAt
          },
          secret
        });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(auth, ['admin']);
        const whId = decodeURIComponent(whRotateMatch[1]);
        const wh = (state.webhooks || []).find((w) => w.id === whId);
        if (!wh) return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Webhook not found' });
        const nextSecret = `bfwh_${crypto.randomBytes(24).toString('hex')}`;
        wh.secondarySecret = wh.secret;
        wh.secondaryExpiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
        wh.secret = nextSecret;
        appendAudit(state, 'WEBHOOK_SECRET_ROTATED', auth.actor, 'webhook', wh.id, {
          secondaryExpiresAt: wh.secondaryExpiresAt
        });
        store.save();
        return sendJson(res, 200, {
          webhookId: wh.id,
          secret: nextSecret,
          secondaryExpiresAt: wh.secondaryExpiresAt
        });
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
      if (method === 'POST' && whTestMatch) {
        requireRole(auth, ['admin', 'dpo', 'ir_lead']);
        const whId = decodeURIComponent(whTestMatch[1]);
        const wh = (state.webhooks || []).find((w) => w.id === whId);
        if (!wh) return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Webhook not found' });
        const rec = await webhooks.deliverOne(wh, 'breachforge.ping', {
          workspace: state.workspace.name,
          triggeredBy: auth.actor
        });
        if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
        state.webhookDeliveries.unshift(rec);
        wh.lastDeliveryAt = rec.createdAt;
        wh.lastStatus = rec.ok ? 'DELIVERED' : 'FAILED';
        store.save();
        return sendJson(res, 200, { delivery: rec });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor']);
        return sendJson(res, 200, { deliveries: (state.webhookDeliveries || []).slice(0, 50) });
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        const limit = Math.max(1, Math.min(200, Number(urlObj.searchParams.get('limit') || 60)));
        const entries = (state.auditLog || []).slice(-limit).reverse();
        return sendJson(res, 200, { entries, total: (state.auditLog || []).length });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendJson(res, 200, verifyAuditChain(state.auditLog || []));
      }

      // Exports (UTF-8 BOM CSVs & A4 Art. 33(5) Register HTML)
      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendCsv(res, 'breachforge-incidents.csv', exportIncidentsCsv(state));
      }

      if (method === 'GET' && pathname === '/api/exports/deadlines.csv') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendCsv(res, 'breachforge-deadlines.csv', exportDeadlinesCsv(state));
      }

      if (method === 'GET' && pathname === '/api/exports/custody.csv') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendCsv(res, 'breachforge-custody.csv', exportCustodyCsv(state));
      }

      if (method === 'GET' && pathname === '/api/exports/register.html') {
        requireRole(auth, ['admin', 'dpo', 'counsel', 'ir_lead', 'auditor', 'observer']);
        return sendText(res, 200, renderWorkspaceRegisterHtml(state), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', path: pathname });
    } catch (err) {
      const status = Number(err.statusCode) || 500;
      const code = err.code || (status === 500 ? 'INTERNAL_ERROR' : 'REQUEST_ERROR');
      return sendJson(res, status, { error: code, message: err.message });
    }
  });

  server.on('close', () => {
    sse.closeAll();
  });

  return {
    server,
    store,
    state,
    sse,
    webhooks
  };
}

if (require.main === module) {
  const port = Number(process.env.BREACHFORGE_PORT || process.env.PORT || 3941);
  const host = process.env.BREACHFORGE_HOST || '127.0.0.1';
  const { server } = createBreachForgeServer();
  server.listen(port, host, () => {
    process.stdout.write(`BreachForge v1.0.0 listening on http://${host}:${port}\n`);
  });
}

module.exports = { createBreachForgeServer };
