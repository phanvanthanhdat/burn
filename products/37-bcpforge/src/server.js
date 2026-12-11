'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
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
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const { AtomicJsonStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { WebhookEngine } = require('./webhook-engine');
const { createSeedState } = require('./seed');
const {
  TIER_DEFAULTS,
  evaluateServiceDependencies,
  createService,
  updateService,
  createRunbook
} = require('./service-engine');
const {
  createDrill,
  startDrill,
  updateDrillStep,
  finishDrillExecution,
  createActionItem,
  updateActionItem,
  certifyDrillSignOff
} = require('./drill-engine');
const {
  logBackupRestoreTest,
  certifyBackupRestore,
  decryptVaultItem,
  rotateVaultKey
} = require('./restore-engine');
const {
  evaluateServiceReadiness,
  evaluateOrganizationReadiness,
  createWaiver,
  runGovernanceSweep,
  issuePostureCertificate
} = require('./compliance-engine');
const {
  exportServicesCsv,
  exportDrillsCsv,
  exportRestoresCsv,
  exportActionsCsv,
  exportAuditCsv,
  exportEvidencePackHtml,
  exportCertificateHtml,
  exportForensicBundle,
  exportPrometheusMetrics
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1MB

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders
  });
  res.end(text);
}

function sendStaticFile(res, filePath, isWidget = false) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'NOT_FOUND', message: 'Asset not found' });
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const headers = {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  };
  if (isWidget) {
    headers['Access-Control-Allow-Origin'] = '*';
    headers['Cache-Control'] = 'public, max-age=60';
  } else {
    headers['Cache-Control'] = 'no-cache';
    headers['X-Frame-Options'] = 'DENY';
    headers['Content-Security-Policy'] = [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'"
    ].join('; ');
  }
  const buf = fs.readFileSync(filePath);
  res.writeHead(200, headers);
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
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
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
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

function buildPublicPosture(state) {
  const readiness = evaluateOrganizationReadiness(state);
  const certifiedDrills = (state.drills || [])
    .filter((d) => d.status === 'COMPLETED_PASS' || d.status === 'COMPLETED_BREACH')
    .sort((a, b) => Date.parse(b.completedAt || 0) - Date.parse(a.completedAt || 0));
  const tier0 = readiness.services.filter((s) => s.tier === 'TIER_0_MISSION_CRITICAL');
  const tier0Ready = tier0.filter((s) => s.drillFresh && s.restoreFresh).length;
  return {
    organization: state.workspace.name,
    publicBadgeEnabled: Boolean(state.workspace.publicBadgeEnabled),
    readinessScore: readiness.readinessScore,
    grade: readiness.grade,
    totalServices: readiness.totalServices,
    auditReadyServices: readiness.auditReadyServices,
    tier0Count: tier0.length,
    tier0Compliant: tier0Ready,
    certifiedDrills: readiness.certifiedDrills,
    drillPassRate: readiness.drillPassRate,
    verifiedRestores: readiness.verifiedRestores,
    restorePassRate: readiness.restorePassRate,
    latestCertifiedDrillAt: certifiedDrills[0] ? certifiedDrills[0].completedAt : null,
    frameworks: readiness.frameworks.map((f) => ({
      code: f.code,
      coveragePct: f.coveragePct,
      passing: f.passing
    })),
    evaluatedAt: readiness.evaluatedAt
  };
}

function buildPortalDrillView(state, drill, participantEmail, sessionMeta) {
  const service = (state.services || []).find((s) => s.id === drill.serviceId);
  const actions = (state.actionItems || [])
    .filter((a) => a.drillId === drill.id)
    .map((a) => ({
      id: a.id,
      title: a.title,
      severity: a.severity,
      status: a.status,
      ownerEmail: a.ownerEmail,
      dueAt: a.dueAt
    }));
  const me = (drill.participants || []).find((p) => p.email === participantEmail) || {
    email: participantEmail,
    name: participantEmail,
    role: 'Participant',
    checkedInAt: null,
    observations: []
  };

  // Zero-leakage projection: NO hourly downtime cost, NO vault items, NO other drills, NO API keys/webhooks
  return {
    organization: state.workspace.name,
    session: {
      jti: sessionMeta.jti,
      participantEmail,
      expiresAt: sessionMeta.expiresAt
    },
    participant: me,
    drill: {
      id: drill.id,
      title: drill.title,
      serviceName: drill.serviceName,
      serviceTier: drill.serviceTier,
      primaryRegion: service ? service.primaryRegion : null,
      failoverRegion: service ? service.failoverRegion : null,
      scenario: drill.scenario,
      mode: drill.mode,
      status: drill.status,
      scheduledAt: drill.scheduledAt,
      startedAt: drill.startedAt,
      completedAt: drill.completedAt,
      targetRtoMinutes: drill.targetRtoMinutes,
      targetRpoMinutes: drill.targetRpoMinutes,
      slaMetrics: drill.slaMetrics ? {
        actualRtoMinutes: drill.slaMetrics.actualRtoMinutes,
        actualRpoMinutes: drill.slaMetrics.actualRpoMinutes,
        rtoBreached: drill.slaMetrics.rtoBreached,
        rpoBreached: drill.slaMetrics.rpoBreached,
        slaPassed: drill.slaMetrics.slaPassed
      } : null,
      facilitatorEmail: drill.facilitatorEmail,
      stepLogs: (drill.stepLogs || []).map((st) => ({
        stepId: st.stepId,
        order: st.order,
        title: st.title,
        role: st.role,
        expectedMinutes: st.expectedMinutes,
        verificationCheck: st.verificationCheck,
        status: st.status,
        durationSeconds: st.durationSeconds,
        actorEmail: st.actorEmail,
        notes: st.notes
      })),
      participants: (drill.participants || []).map((p) => ({
        name: p.name,
        role: p.role,
        checkedInAt: p.checkedInAt
      })),
      actions
    }
  };
}

function createBcpForgeServer(options = {}) {
  const dataFile = options.dataFile === null
    ? null
    : (options.dataFile || process.env.BCPFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'bcpforge-state.json'));

  const store = new AtomicJsonStore(dataFile, createSeedState);
  const state = store.load();
  const sseHub = new SseHub();
  const webhookEngine = new WebhookEngine({
    allowLoopback: Boolean(options.allowLoopbackWebhooks)
  });

  function persist() {
    store.save();
  }

  function authenticateApiKey(req, urlObj) {
    let raw = req.headers['x-api-key'];
    if (!raw && req.headers.authorization && req.headers.authorization.startsWith('Bearer ')) {
      raw = req.headers.authorization.slice(7).trim();
    }
    if (!raw && urlObj.searchParams.get('apiKey')) {
      raw = urlObj.searchParams.get('apiKey').trim();
    }
    if (!raw) return null;
    const h = sha256Hex(raw);
    const keyRec = (state.apiKeys || []).find((k) => k.active && k.hash === h);
    if (!keyRec) return null;
    return {
      keyId: keyRec.id,
      role: keyRec.role,
      label: keyRec.label,
      actor: `${keyRec.role}:${keyRec.label}`
    };
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) {
      const err = new Error('Missing or invalid API key');
      err.statusCode = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (allowedRoles && !allowedRoles.includes(auth.role)) {
      const err = new Error(`Role "${auth.role}" is not permitted for this operation`);
      err.statusCode = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
  }

  function resolvePortalAuth(req, urlObj) {
    let token = urlObj.searchParams.get('token');
    if (!token && req.headers.authorization && req.headers.authorization.startsWith('Bearer ')) {
      token = req.headers.authorization.slice(7).trim();
    }
    if (!token && req.headers['x-portal-token']) {
      token = String(req.headers['x-portal-token']).trim();
    }
    const verified = verifyToken(token, state.tokenSecret, state.revokedJtis || [], 'BCFP1');
    if (!verified.valid) {
      const err = new Error(verified.error || 'Invalid portal token');
      err.statusCode = 401;
      err.code = verified.code || 'TOKEN_INVALID';
      throw err;
    }
    const session = (state.portalSessions || []).find((s) => s.jti === verified.payload.jti);
    const drill = (state.drills || []).find((d) => d.id === verified.payload.drillId);
    if (!drill) {
      const err = new Error('Associated DR drill not found');
      err.statusCode = 404;
      err.code = 'DRILL_NOT_FOUND';
      throw err;
    }
    return {
      payload: verified.payload,
      session: session || { jti: verified.payload.jti, pinHash: null, expiresAt: new Date(verified.payload.exp * 1000).toISOString() },
      drill
    };
  }

  function enforcePortalPin(req, session, providedPin) {
    if (!session.pinHash) return true;
    const pin = providedPin !== undefined ? providedPin : req.headers['x-portal-pin'];
    if (!pin) return false;
    return verifyPin(pin, session.pinHash);
  }

  async function emitDomainEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    try {
      await webhookEngine.dispatch(state, eventType, payload);
      persist();
    } catch {
      // webhook errors are recorded in delivery history and never break primary domain writes
    }
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // 1. Public Health, JWKS, Metrics, Public Posture & Static Assets
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, {
          status: 'ok',
          product: 'BCPForge',
          version: '1.0.0',
          workspace: state.workspace.name,
          uptimeSeconds: Math.round(process.uptime())
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, {
          activeKid: state.activeSigningKid,
          keys: (state.signingKeys || []).map((k) => ({
            kid: k.kid,
            alg: k.alg,
            kty: k.kty,
            crv: k.crv,
            x: k.x,
            use: k.use,
            createdAt: k.createdAt
          }))
        }, { 'Access-Control-Allow-Origin': '*' });
        return;
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        sendJson(res, 200, buildPublicPosture(state), { 'Access-Control-Allow-Origin': '*' });
        return;
      }

      if (method === 'GET' && pathname === '/metrics') {
        sendText(res, 200, exportPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
        return;
      }

      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        sendStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
        return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        sendStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
        return;
      }
      if (method === 'GET' && pathname === '/styles.css') {
        sendStaticFile(res, path.join(PUBLIC_DIR, 'styles.css'));
        return;
      }
      if (method === 'GET' && pathname === '/app.js') {
        sendStaticFile(res, path.join(PUBLIC_DIR, 'app.js'));
        return;
      }
      if (method === 'GET' && pathname === '/portal.js') {
        sendStaticFile(res, path.join(PUBLIC_DIR, 'portal.js'));
        return;
      }
      if (method === 'GET' && (pathname === '/widget/bcpforge.js' || pathname === '/widget.js')) {
        sendStaticFile(res, path.join(PUBLIC_DIR, 'widget.js'), true);
        return;
      }

      // 2. Zero-Leakage Participant Portal API (/api/portal/* except admin revoke)
      if (pathname === '/api/portal/session' && method === 'GET') {
        const { payload, session, drill } = resolvePortalAuth(req, urlObj);
        if (session.pinHash && !enforcePortalPin(req, session)) {
          sendJson(res, 200, {
            pinRequired: true,
            organization: state.workspace.name,
            drillTitle: drill.title,
            participantEmail: payload.participantEmail
          });
          return;
        }
        sendJson(res, 200, {
          pinRequired: false,
          ...buildPortalDrillView(state, drill, payload.participantEmail, session)
        });
        return;
      }

      if (pathname === '/api/portal/unlock' && method === 'POST') {
        const { payload, session, drill } = resolvePortalAuth(req, urlObj);
        const body = await readJsonBody(req);
        if (session.pinHash && !enforcePortalPin(req, session, body.pin)) {
          sendJson(res, 403, { error: 'INVALID_PIN', message: 'Invalid participant portal PIN' });
          return;
        }
        sendJson(res, 200, {
          unlocked: true,
          ...buildPortalDrillView(state, drill, payload.participantEmail, session)
        });
        return;
      }

      if (pathname === '/api/portal/checkin' && method === 'POST') {
        const { payload, session, drill } = resolvePortalAuth(req, urlObj);
        const body = await readJsonBody(req);
        if (session.pinHash && !enforcePortalPin(req, session, body.pin)) {
          sendJson(res, 403, { error: 'INVALID_PIN', message: 'PIN verification required' });
          return;
        }
        const now = new Date().toISOString();
        let participant = (drill.participants || []).find((p) => p.email === payload.participantEmail);
        if (!participant) {
          participant = {
            email: payload.participantEmail,
            name: String(body.name || payload.participantEmail).trim(),
            role: String(body.role || 'Responder').trim(),
            checkedInAt: now,
            signedOffAt: null,
            observations: []
          };
          drill.participants.push(participant);
        } else {
          if (!participant.checkedInAt) participant.checkedInAt = now;
        }
        if (body.observation && String(body.observation).trim()) {
          participant.observations.push({
            ts: now,
            text: String(body.observation).trim()
          });
        }
        if (body.signOff) {
          participant.signedOffAt = now;
        }
        drill.updatedAt = now;
        appendAudit(state, 'portal.participant_checkin', `portal:${payload.participantEmail}`, 'drill', drill.id, {
          observationLogged: Boolean(body.observation),
          signedOff: Boolean(body.signOff)
        });
        persist();
        await emitDomainEvent('drill.participant_updated', { drillId: drill.id, participantEmail: payload.participantEmail });
        sendJson(res, 200, buildPortalDrillView(state, drill, payload.participantEmail, session));
        return;
      }

      const portalStepMatch = pathname.match(/^\/api\/portal\/steps\/([^/]+)$/);
      if (portalStepMatch && method === 'POST') {
        const { payload, session, drill } = resolvePortalAuth(req, urlObj);
        const body = await readJsonBody(req);
        if (session.pinHash && !enforcePortalPin(req, session, body.pin)) {
          sendJson(res, 403, { error: 'INVALID_PIN', message: 'PIN verification required' });
          return;
        }
        const { step } = updateDrillStep(state, drill.id, decodeURIComponent(portalStepMatch[1]), {
          status: body.status,
          notes: body.notes,
          durationSeconds: body.durationSeconds,
          actorEmail: payload.participantEmail
        });
        appendAudit(state, 'portal.step_updated', `portal:${payload.participantEmail}`, 'drill', drill.id, {
          stepId: step.stepId,
          status: step.status
        });
        persist();
        await emitDomainEvent('drill.step_updated', { drillId: drill.id, stepId: step.stepId, status: step.status });
        sendJson(res, 200, {
          step,
          ...buildPortalDrillView(state, drill, payload.participantEmail, session)
        });
        return;
      }

      if (pathname === '/api/portal/actions' && method === 'POST') {
        const { payload, session, drill } = resolvePortalAuth(req, urlObj);
        const body = await readJsonBody(req);
        if (session.pinHash && !enforcePortalPin(req, session, body.pin)) {
          sendJson(res, 403, { error: 'INVALID_PIN', message: 'PIN verification required' });
          return;
        }
        const item = createActionItem(state, {
          drillId: drill.id,
          serviceId: drill.serviceId,
          title: body.title,
          description: body.description,
          severity: body.severity || 'P1_HIGH',
          ownerEmail: body.ownerEmail || payload.participantEmail,
          dueAt: body.dueAt
        });
        appendAudit(state, 'portal.action_logged', `portal:${payload.participantEmail}`, 'action_item', item.id, {
          drillId: drill.id,
          severity: item.severity
        });
        persist();
        await emitDomainEvent('action_item.created', { actionId: item.id, drillId: drill.id, severity: item.severity });
        sendJson(res, 201, {
          action: item,
          ...buildPortalDrillView(state, drill, payload.participantEmail, session)
        });
        return;
      }

      // 3. Authenticated Workspace REST API
      const auth = authenticateApiKey(req, urlObj);
      const ALL_ROLES = ['admin', 'sre_lead', 'compliance_officer', 'dr_coordinator', 'observer'];
      const OPS_ROLES = ['admin', 'sre_lead', 'compliance_officer', 'dr_coordinator'];
      const SRE_CMP_ROLES = ['admin', 'sre_lead', 'compliance_officer'];

      // SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        requireRole(auth, ALL_ROLES);
        sseHub.subscribe(res);
        return;
      }

      // Dashboard
      if (method === 'GET' && pathname === '/api/dashboard') {
        requireRole(auth, ALL_ROLES);
        const readiness = evaluateOrganizationReadiness(state);
        const auditStatus = verifyAuditChain(state.auditLog || []);
        sendJson(res, 200, {
          workspace: state.workspace,
          role: auth.role,
          readiness,
          auditStatus,
          activeSigningKid: state.activeSigningKid,
          activeVaultKid: state.activeVaultKid,
          signingKeysCount: (state.signingKeys || []).length,
          vaultItemsCount: (state.vaultItems || []).length,
          certificatesCount: (state.certificates || []).length,
          webhooksCount: (state.webhooks || []).length,
          lastSweepAt: state.lastSweepAt,
          tierDefaults: TIER_DEFAULTS
        });
        return;
      }

      // Services
      if (method === 'GET' && pathname === '/api/services') {
        requireRole(auth, ALL_ROLES);
        const services = (state.services || []).map((svc) => ({
          ...svc,
          dependencyCheck: evaluateServiceDependencies(svc, state.services),
          readiness: evaluateServiceReadiness(state, svc)
        }));
        sendJson(res, 200, { services });
        return;
      }

      if (method === 'POST' && pathname === '/api/services') {
        requireRole(auth, SRE_CMP_ROLES);
        const body = await readJsonBody(req);
        const service = createService(state, body);
        appendAudit(state, 'service.created', auth.actor, 'service', service.id, {
          name: service.name,
          tier: service.tier,
          targetRtoMinutes: service.targetRtoMinutes,
          targetRpoMinutes: service.targetRpoMinutes
        });
        persist();
        await emitDomainEvent('service.created', { serviceId: service.id, name: service.name, tier: service.tier });
        sendJson(res, 201, {
          service,
          dependencyCheck: evaluateServiceDependencies(service, state.services),
          readiness: evaluateServiceReadiness(state, service)
        });
        return;
      }

      const svcReadinessMatch = pathname.match(/^\/api\/services\/([^/]+)\/readiness$/);
      if (svcReadinessMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const svcId = decodeURIComponent(svcReadinessMatch[1]);
        const service = (state.services || []).find((s) => s.id === svcId);
        if (!service) {
          sendJson(res, 404, { error: 'SERVICE_NOT_FOUND', message: `Service not found: ${svcId}` });
          return;
        }
        sendJson(res, 200, {
          service,
          readiness: evaluateServiceReadiness(state, service)
        });
        return;
      }

      const svcMatch = pathname.match(/^\/api\/services\/([^/]+)$/);
      if (svcMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const svcId = decodeURIComponent(svcMatch[1]);
        const service = (state.services || []).find((s) => s.id === svcId);
        if (!service) {
          sendJson(res, 404, { error: 'SERVICE_NOT_FOUND', message: `Service not found: ${svcId}` });
          return;
        }
        sendJson(res, 200, {
          service,
          dependencyCheck: evaluateServiceDependencies(service, state.services),
          readiness: evaluateServiceReadiness(state, service),
          runbooks: (state.runbooks || []).filter((r) => r.serviceId === service.id)
        });
        return;
      }

      if (svcMatch && method === 'PATCH') {
        requireRole(auth, SRE_CMP_ROLES);
        const svcId = decodeURIComponent(svcMatch[1]);
        const body = await readJsonBody(req);
        const service = updateService(state, svcId, body);
        appendAudit(state, 'service.updated', auth.actor, 'service', service.id, {
          tier: service.tier,
          targetRtoMinutes: service.targetRtoMinutes,
          targetRpoMinutes: service.targetRpoMinutes
        });
        persist();
        sendJson(res, 200, {
          service,
          dependencyCheck: evaluateServiceDependencies(service, state.services),
          readiness: evaluateServiceReadiness(state, service)
        });
        return;
      }

      // Runbooks
      if (method === 'GET' && pathname === '/api/runbooks') {
        requireRole(auth, ALL_ROLES);
        const serviceId = urlObj.searchParams.get('serviceId');
        const list = serviceId
          ? (state.runbooks || []).filter((r) => r.serviceId === serviceId)
          : (state.runbooks || []);
        sendJson(res, 200, { runbooks: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/runbooks') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const runbook = createRunbook(state, body);
        appendAudit(state, 'runbook.created', auth.actor, 'runbook', runbook.id, {
          serviceId: runbook.serviceId,
          scenario: runbook.scenario,
          version: runbook.version
        });
        persist();
        sendJson(res, 201, { runbook });
        return;
      }

      // Drills
      if (method === 'GET' && pathname === '/api/drills') {
        requireRole(auth, ALL_ROLES);
        const serviceId = urlObj.searchParams.get('serviceId');
        const drills = serviceId
          ? (state.drills || []).filter((d) => d.serviceId === serviceId)
          : (state.drills || []);
        sendJson(res, 200, { drills });
        return;
      }

      if (method === 'POST' && pathname === '/api/drills') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const drill = createDrill(state, body);
        appendAudit(state, 'drill.scheduled', auth.actor, 'drill', drill.id, {
          serviceId: drill.serviceId,
          scenario: drill.scenario,
          mode: drill.mode
        });
        persist();
        await emitDomainEvent('drill.scheduled', { drillId: drill.id, serviceId: drill.serviceId, title: drill.title });
        sendJson(res, 201, { drill });
        return;
      }

      const drillStartMatch = pathname.match(/^\/api\/drills\/([^/]+)\/start$/);
      if (drillStartMatch && method === 'POST') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const drill = startDrill(state, decodeURIComponent(drillStartMatch[1]), body);
        appendAudit(state, 'drill.started', auth.actor, 'drill', drill.id, { startedAt: drill.startedAt });
        persist();
        await emitDomainEvent('drill.started', { drillId: drill.id, serviceId: drill.serviceId, startedAt: drill.startedAt });
        sendJson(res, 200, { drill });
        return;
      }

      const drillStepMatch = pathname.match(/^\/api\/drills\/([^/]+)\/steps\/([^/]+)$/);
      if (drillStepMatch && method === 'POST') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const { drill, step } = updateDrillStep(
          state,
          decodeURIComponent(drillStepMatch[1]),
          decodeURIComponent(drillStepMatch[2]),
          body
        );
        appendAudit(state, 'drill.step_updated', auth.actor, 'drill', drill.id, {
          stepId: step.stepId,
          status: step.status
        });
        persist();
        await emitDomainEvent('drill.step_updated', { drillId: drill.id, stepId: step.stepId, status: step.status });
        sendJson(res, 200, { drill, step });
        return;
      }

      const drillFinishMatch = pathname.match(/^\/api\/drills\/([^/]+)\/finish$/);
      if (drillFinishMatch && method === 'POST') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const drill = finishDrillExecution(state, decodeURIComponent(drillFinishMatch[1]), body);
        appendAudit(state, 'drill.execution_finished', auth.actor, 'drill', drill.id, {
          actualRtoMinutes: drill.slaMetrics.actualRtoMinutes,
          actualRpoMinutes: drill.slaMetrics.actualRpoMinutes,
          slaPassed: drill.slaMetrics.slaPassed
        });
        persist();
        await emitDomainEvent('drill.finished', {
          drillId: drill.id,
          serviceId: drill.serviceId,
          slaPassed: drill.slaMetrics.slaPassed,
          actualRtoMinutes: drill.slaMetrics.actualRtoMinutes,
          actualRpoMinutes: drill.slaMetrics.actualRpoMinutes
        });
        sendJson(res, 200, { drill });
        return;
      }

      const drillCertifyMatch = pathname.match(/^\/api\/drills\/([^/]+)\/certify$/);
      if (drillCertifyMatch && method === 'POST') {
        requireRole(auth, SRE_CMP_ROLES);
        const body = await readJsonBody(req);
        const { drill, certificate } = certifyDrillSignOff(state, decodeURIComponent(drillCertifyMatch[1]), body);
        appendAudit(state, 'drill.certified', auth.actor, 'drill', drill.id, {
          outcome: drill.status,
          approverEmail: drill.approverEmail,
          certificateId: certificate.id
        });
        persist();
        await emitDomainEvent('drill.certified', {
          drillId: drill.id,
          serviceId: drill.serviceId,
          outcome: drill.status,
          certificateId: certificate.id
        });
        sendJson(res, 200, { drill, certificate });
        return;
      }

      const drillPortalLinkMatch = pathname.match(/^\/api\/drills\/([^/]+)\/portal-link$/);
      if (drillPortalLinkMatch && method === 'POST') {
        requireRole(auth, OPS_ROLES);
        const drillId = decodeURIComponent(drillPortalLinkMatch[1]);
        const drill = (state.drills || []).find((d) => d.id === drillId);
        if (!drill) {
          sendJson(res, 404, { error: 'DRILL_NOT_FOUND', message: `Drill not found: ${drillId}` });
          return;
        }
        const body = await readJsonBody(req);
        const participantEmail = String(body.participantEmail || '').trim().toLowerCase();
        if (!participantEmail) {
          sendJson(res, 400, { error: 'PARTICIPANT_EMAIL_REQUIRED', message: 'participantEmail is required' });
          return;
        }
        const ttlSeconds = Math.max(300, Math.min(86400 * 30, Number(body.ttlSeconds) || 86400 * 7));
        const signed = signToken({ drillId: drill.id, participantEmail }, state.tokenSecret, ttlSeconds, 'BCFP1');
        const pinHash = body.pin ? hashPin(body.pin) : null;
        const sessionMeta = {
          jti: signed.payload.jti,
          drillId: drill.id,
          participantEmail,
          pinProtected: Boolean(pinHash),
          pinHash,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          createdBy: auth.actor,
          createdAt: new Date().toISOString()
        };
        if (!Array.isArray(state.portalSessions)) state.portalSessions = [];
        state.portalSessions.unshift(sessionMeta);
        appendAudit(state, 'portal.link_issued', auth.actor, 'drill', drill.id, {
          jti: sessionMeta.jti,
          participantEmail,
          pinProtected: sessionMeta.pinProtected
        });
        persist();
        sendJson(res, 201, {
          jti: sessionMeta.jti,
          token: signed.token,
          portalPath: `/portal?token=${encodeURIComponent(signed.token)}`,
          pinProtected: sessionMeta.pinProtected,
          expiresAt: sessionMeta.expiresAt
        });
        return;
      }

      if (pathname === '/api/portal/revoke' && method === 'POST') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) {
          sendJson(res, 400, { error: 'JTI_REQUIRED', message: 'jti is required' });
          return;
        }
        if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
        if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
        appendAudit(state, 'portal.link_revoked', auth.actor, 'portal_session', jti, {});
        persist();
        sendJson(res, 200, { revoked: true, jti });
        return;
      }

      const drillGetMatch = pathname.match(/^\/api\/drills\/([^/]+)$/);
      if (drillGetMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const drillId = decodeURIComponent(drillGetMatch[1]);
        const drill = (state.drills || []).find((d) => d.id === drillId);
        if (!drill) {
          sendJson(res, 404, { error: 'DRILL_NOT_FOUND', message: `Drill not found: ${drillId}` });
          return;
        }
        sendJson(res, 200, {
          drill,
          actionItems: (state.actionItems || []).filter((a) => a.drillId === drill.id)
        });
        return;
      }

      // Backup Restores
      if (method === 'GET' && pathname === '/api/restores') {
        requireRole(auth, ALL_ROLES);
        const serviceId = urlObj.searchParams.get('serviceId');
        const restores = serviceId
          ? (state.restores || []).filter((r) => r.serviceId === serviceId)
          : (state.restores || []);
        sendJson(res, 200, { restores });
        return;
      }

      if (method === 'POST' && pathname === '/api/restores') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const restore = logBackupRestoreTest(state, body);
        appendAudit(state, 'restore.logged', auth.actor, 'restore', restore.id, {
          serviceId: restore.serviceId,
          restoreType: restore.restoreType,
          integrityPassed: restore.integrityPassed,
          rtoMet: restore.rtoMet,
          rpoMet: restore.rpoMet,
          vaultItemId: restore.vaultItemId
        });
        persist();
        await emitDomainEvent('restore.logged', {
          restoreId: restore.id,
          serviceId: restore.serviceId,
          status: restore.status,
          integrityPassed: restore.integrityPassed
        });
        sendJson(res, 201, { restore });
        return;
      }

      const restoreCertMatch = pathname.match(/^\/api\/restores\/([^/]+)\/certify$/);
      if (restoreCertMatch && method === 'POST') {
        requireRole(auth, SRE_CMP_ROLES);
        const body = await readJsonBody(req);
        const { restore, certificate } = certifyBackupRestore(state, decodeURIComponent(restoreCertMatch[1]), body);
        appendAudit(state, 'restore.certified', auth.actor, 'restore', restore.id, {
          status: restore.status,
          verifierEmail: restore.verifierEmail,
          certificateId: certificate.id
        });
        persist();
        await emitDomainEvent('restore.certified', {
          restoreId: restore.id,
          serviceId: restore.serviceId,
          status: restore.status,
          certificateId: certificate.id
        });
        sendJson(res, 200, { restore, certificate });
        return;
      }

      // Encrypted Restore Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        requireRole(auth, ALL_ROLES);
        const items = (state.vaultItems || []).map((v) => ({
          id: v.id,
          targetType: v.targetType,
          targetId: v.targetId,
          serviceId: v.serviceId,
          label: v.label,
          kid: v.envelope ? v.envelope.kid : null,
          alg: v.envelope ? v.envelope.alg : null,
          contentSha256: v.contentSha256,
          byteLength: v.byteLength,
          createdBy: v.createdBy,
          createdAt: v.createdAt
        }));
        sendJson(res, 200, {
          activeVaultKid: state.activeVaultKid,
          vaultKeysCount: (state.vaultKeys || []).length,
          items
        });
        return;
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (vaultDecryptMatch && method === 'GET') {
        requireRole(auth, SRE_CMP_ROLES);
        const item = decryptVaultItem(state, decodeURIComponent(vaultDecryptMatch[1]));
        appendAudit(state, 'vault.decrypted', auth.actor, 'vault_item', item.id, {
          targetId: item.targetId,
          kid: item.kid
        });
        persist();
        sendJson(res, 200, { item });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        requireRole(auth, ['admin']);
        const result = rotateVaultKey(state);
        appendAudit(state, 'vault.key_rotated', auth.actor, 'vault', result.activeVaultKid, result);
        persist();
        await emitDomainEvent('vault.key_rotated', result);
        sendJson(res, 200, result);
        return;
      }

      // Action Items
      if (method === 'GET' && pathname === '/api/actions') {
        requireRole(auth, ALL_ROLES);
        sendJson(res, 200, { actionItems: state.actionItems || [] });
        return;
      }

      if (method === 'POST' && pathname === '/api/actions') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const actionItem = createActionItem(state, body);
        appendAudit(state, 'action_item.created', auth.actor, 'action_item', actionItem.id, {
          drillId: actionItem.drillId,
          severity: actionItem.severity,
          ownerEmail: actionItem.ownerEmail
        });
        persist();
        await emitDomainEvent('action_item.created', {
          actionId: actionItem.id,
          drillId: actionItem.drillId,
          severity: actionItem.severity
        });
        sendJson(res, 201, { actionItem });
        return;
      }

      const actionMatch = pathname.match(/^\/api\/actions\/([^/]+)$/);
      if (actionMatch && method === 'PATCH') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const actionItem = updateActionItem(state, decodeURIComponent(actionMatch[1]), body);
        appendAudit(state, 'action_item.updated', auth.actor, 'action_item', actionItem.id, {
          status: actionItem.status,
          verifiedBy: actionItem.verifiedBy
        });
        persist();
        await emitDomainEvent('action_item.updated', {
          actionId: actionItem.id,
          status: actionItem.status
        });
        sendJson(res, 200, { actionItem });
        return;
      }

      // Compliance Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        requireRole(auth, ALL_ROLES);
        sendJson(res, 200, { waivers: state.waivers || [] });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requireRole(auth, ['admin', 'compliance_officer']);
        const body = await readJsonBody(req);
        const waiver = createWaiver(state, body);
        appendAudit(state, 'waiver.created', auth.actor, 'waiver', waiver.id, {
          serviceId: waiver.serviceId,
          controlType: waiver.controlType,
          expiresAt: waiver.expiresAt
        });
        persist();
        sendJson(res, 201, { waiver });
        return;
      }

      // Governance Sweep
      if (method === 'POST' && pathname === '/api/governance/sweep') {
        requireRole(auth, SRE_CMP_ROLES);
        const body = await readJsonBody(req);
        const sweep = runGovernanceSweep(state, {
          force: Boolean(body.force),
          nowMs: body.nowMs ? Number(body.nowMs) : undefined
        });
        appendAudit(state, 'governance.sweep_executed', auth.actor, 'workspace', state.workspace.name, {
          emittedCount: sweep.emittedCount,
          suppressedCount: sweep.suppressedCount,
          expiredWaivers: sweep.expiredWaivers.length
        });
        persist();
        for (const alert of sweep.emitted) {
          await emitDomainEvent(alert.event, alert);
        }
        sendJson(res, 200, { sweep });
        return;
      }

      // Certificates & JWKS Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        requireRole(auth, ALL_ROLES);
        sendJson(res, 200, { certificates: state.certificates || [] });
        return;
      }

      if (method === 'POST' && pathname === '/api/certificates/posture') {
        requireRole(auth, SRE_CMP_ROLES);
        const body = await readJsonBody(req);
        const certificate = issuePostureCertificate(state, body.issuerEmail || auth.actor);
        appendAudit(state, 'certificate.posture_issued', auth.actor, 'certificate', certificate.id, {
          readinessScore: certificate.payload.readinessScore,
          kid: certificate.kid
        });
        persist();
        await emitDomainEvent('certificate.posture_issued', {
          certificateId: certificate.id,
          readinessScore: certificate.payload.readinessScore
        });
        sendJson(res, 201, { certificate });
        return;
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.certificate, state.signingKeys || [], body.expectedTyp || null);
        sendJson(res, 200, result);
        return;
      }

      const certPrintMatch = pathname.match(/^\/api\/certificates\/([^/]+)\/print\.html$/);
      if (certPrintMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const certId = decodeURIComponent(certPrintMatch[1]);
        const cert = (state.certificates || []).find((c) => c.id === certId);
        if (!cert) {
          sendJson(res, 404, { error: 'CERTIFICATE_NOT_FOUND', message: `Certificate not found: ${certId}` });
          return;
        }
        sendText(res, 200, exportCertificateHtml(state, cert), 'text/html; charset=utf-8');
        return;
      }

      if (method === 'POST' && pathname === '/api/jwks/rotate') {
        requireRole(auth, ['admin']);
        const newKey = generateEd25519Keypair();
        const previousKid = state.activeSigningKid;
        state.signingKeys.unshift(newKey);
        state.activeSigningKid = newKey.kid;
        appendAudit(state, 'jwks.rotated', auth.actor, 'jwks', newKey.kid, {
          previousKid,
          totalKeysRetained: state.signingKeys.length
        });
        persist();
        sendJson(res, 200, {
          previousKid,
          activeSigningKid: newKey.kid,
          totalKeysRetained: state.signingKeys.length
        });
        return;
      }

      // Exports
      if (method === 'GET' && pathname === '/api/exports/services.csv') {
        requireRole(auth, ALL_ROLES);
        sendText(res, 200, exportServicesCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="bcpforge-services.csv"'
        });
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/drills.csv') {
        requireRole(auth, ALL_ROLES);
        sendText(res, 200, exportDrillsCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="bcpforge-drills.csv"'
        });
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/restores.csv') {
        requireRole(auth, ALL_ROLES);
        sendText(res, 200, exportRestoresCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="bcpforge-restores.csv"'
        });
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/actions.csv') {
        requireRole(auth, ALL_ROLES);
        sendText(res, 200, exportActionsCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="bcpforge-actions.csv"'
        });
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requireRole(auth, ALL_ROLES);
        sendText(res, 200, exportAuditCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="bcpforge-audit.csv"'
        });
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/evidence-pack.html') {
        requireRole(auth, ALL_ROLES);
        sendText(res, 200, exportEvidencePackHtml(state), 'text/html; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        requireRole(auth, ALL_ROLES);
        sendJson(res, 200, exportForensicBundle(state), {
          'Content-Disposition': 'attachment; filename="bcpforge-forensic-bundle.json"'
        });
        return;
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(auth, ALL_ROLES);
        const limit = Math.max(1, Math.min(500, Number(urlObj.searchParams.get('limit')) || 100));
        const entries = (state.auditLog || []).slice(-limit).reverse();
        sendJson(res, 200, {
          total: (state.auditLog || []).length,
          verification: verifyAuditChain(state.auditLog || []),
          entries
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireRole(auth, ALL_ROLES);
        sendJson(res, 200, verifyAuditChain(state.auditLog || []));
        return;
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(auth, ALL_ROLES);
        const webhooks = (state.webhooks || []).map((w) => ({
          id: w.id,
          label: w.label,
          url: w.url,
          events: w.events,
          active: w.active,
          hasSecondarySecret: Boolean(w.secondarySecret),
          lastDeliveryAt: w.lastDeliveryAt,
          lastStatus: w.lastStatus,
          createdAt: w.createdAt
        }));
        sendJson(res, 200, {
          webhooks,
          deliveries: (state.webhookDeliveries || []).slice(0, 50)
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'sre_lead']);
        const body = await readJsonBody(req);
        const safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: Boolean(options.allowLoopbackWebhooks) });
        const wh = {
          id: randomId('whk'),
          label: String(body.label || 'BCDR Alert Webhook').trim(),
          url: safeUrl,
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret: body.secret ? String(body.secret) : `whsec_${randomId('bf')}`,
          secondarySecret: null,
          active: true,
          lastDeliveryAt: null,
          lastStatus: 'IDLE',
          createdAt: new Date().toISOString()
        };
        if (!Array.isArray(state.webhooks)) state.webhooks = [];
        state.webhooks.unshift(wh);
        appendAudit(state, 'webhook.created', auth.actor, 'webhook', wh.id, { url: wh.url, events: wh.events });
        persist();
        sendJson(res, 201, { webhook: wh });
        return;
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (whRotateMatch && method === 'POST') {
        requireRole(auth, ['admin', 'sre_lead']);
        const wh = (state.webhooks || []).find((w) => w.id === decodeURIComponent(whRotateMatch[1]));
        if (!wh) {
          sendJson(res, 404, { error: 'WEBHOOK_NOT_FOUND', message: 'Webhook not found' });
          return;
        }
        const body = await readJsonBody(req);
        wh.secondarySecret = body.secondarySecret ? String(body.secondarySecret) : `whsec_${randomId('bf2')}`;
        appendAudit(state, 'webhook.secret_rotated', auth.actor, 'webhook', wh.id, {});
        persist();
        sendJson(res, 200, {
          id: wh.id,
          secondarySecret: wh.secondarySecret,
          dualSigningActive: true
        });
        return;
      }

      const whDeleteMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (whDeleteMatch && method === 'DELETE') {
        requireRole(auth, ['admin', 'sre_lead']);
        const whId = decodeURIComponent(whDeleteMatch[1]);
        const idx = (state.webhooks || []).findIndex((w) => w.id === whId);
        if (idx === -1) {
          sendJson(res, 404, { error: 'WEBHOOK_NOT_FOUND', message: 'Webhook not found' });
          return;
        }
        state.webhooks.splice(idx, 1);
        appendAudit(state, 'webhook.deleted', auth.actor, 'webhook', whId, {});
        persist();
        sendJson(res, 200, { deleted: true, id: whId });
        return;
      }

      // API Keys
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(auth, ['admin']);
        sendJson(res, 200, {
          keys: (state.apiKeys || []).map((k) => ({
            id: k.id,
            label: k.label,
            role: k.role,
            prefix: k.prefix,
            active: k.active,
            createdAt: k.createdAt
          }))
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/keys') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const generated = generateApiKey(body.role || 'sre_lead');
        const keyRec = {
          id: randomId('key'),
          label: String(body.label || `${generated.role} key`).trim(),
          role: generated.role,
          prefix: generated.prefix,
          hash: generated.hash,
          active: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.unshift(keyRec);
        appendAudit(state, 'api_key.created', auth.actor, 'api_key', keyRec.id, { role: keyRec.role, label: keyRec.label });
        persist();
        sendJson(res, 201, {
          key: {
            id: keyRec.id,
            label: keyRec.label,
            role: keyRec.role,
            prefix: keyRec.prefix,
            rawKey: generated.raw
          }
        });
        return;
      }

      const keyDelMatch = pathname.match(/^\/api\/keys\/([^/]+)$/);
      if (keyDelMatch && method === 'DELETE') {
        requireRole(auth, ['admin']);
        const keyId = decodeURIComponent(keyDelMatch[1]);
        const keyRec = (state.apiKeys || []).find((k) => k.id === keyId);
        if (!keyRec) {
          sendJson(res, 404, { error: 'KEY_NOT_FOUND', message: 'API key not found' });
          return;
        }
        keyRec.active = false;
        appendAudit(state, 'api_key.revoked', auth.actor, 'api_key', keyRec.id, {});
        persist();
        sendJson(res, 200, { revoked: true, id: keyRec.id });
        return;
      }

      sendJson(res, 404, { error: 'NOT_FOUND', message: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.statusCode || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 400 : 500);
      const code = err.code || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 'SSRF_BLOCKED' : 'INTERNAL_ERROR');
      sendJson(res, status, { error: code, message: err.message });
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return {
    server,
    state,
    store,
    sseHub
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3737;
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createBcpForgeServer();
  server.listen(port, host, () => {
    console.log(`[BCPForge] BCDR Studio listening on http://${host}:${port}`);
  });
}

module.exports = { createBcpForgeServer };
