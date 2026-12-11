'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicJsonStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { WebhookEngine } = require('./webhook-engine');
const { createInitialState } = require('./seed');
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
  signEd25519Certificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  generateX509Certificate,
  inspectPem,
  verifyChain,
  evaluateCertPolicy,
  probeTlsEndpoint
} = require('./x509-engine');
const { computeBlastRadius, computePriorityQueue } = require('./blast-radius-engine');
const {
  initiateRotation,
  completeRunbookStep,
  stageReplacementPem,
  approveAndCompleteRotation,
  createExceptionWaiver,
  approveExceptionWaiver
} = require('./rotation-engine');
const {
  storeVaultArtifact,
  sanitizeArtifactMeta,
  decryptVaultArtifact,
  rotateVaultKey
} = require('./vault-engine');
const {
  computeCompliancePosture,
  evaluateCertGate,
  runRadarSweep,
  issuePostureSnapshot
} = require('./compliance-engine');
const {
  exportCertificatesCsv,
  exportRotationsCsv,
  exportBlastRadiusCsv,
  exportAuditCsv,
  exportComplianceJson,
  generateAuditPackHtml
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const STRICT_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, status, data, extraHeaders = {}) {
  setSecurityHeaders(res, false);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, status, text, contentType, extraHeaders = {}) {
  setSecurityHeaders(res, contentType.startsWith('text/html'));
  res.writeHead(status, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 2MB limit');
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        const err = new Error('Malformed JSON request body');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function createCertForgeServer(options = {}) {
  const dataFile = options.dataFile === undefined
    ? path.join(__dirname, '..', 'data', 'certforge-state.json')
    : options.dataFile;
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const allowLoopbackProbe = Boolean(options.allowLoopbackProbe);

  const store = new AtomicJsonStore(dataFile, createInitialState);
  const state = store.load();
  const sseHub = new SseHub(100);
  const webhookEngine = new WebhookEngine({ allowLoopback: allowLoopbackWebhooks });

  function saveAndBroadcast(eventName, payload) {
    store.save();
    if (eventName) {
      sseHub.broadcast(eventName, payload || {});
    }
  }

  function authenticate(req) {
    const rawKey = req.headers['x-api-key']
      || (String(req.headers.authorization || '').startsWith('Bearer ')
        ? String(req.headers.authorization).slice(7).trim()
        : '');
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const keyRec = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
    if (!keyRec) return null;
    const actorEmail = String(req.headers['x-actor-email'] || '').trim()
      || `${keyRec.role}@cloudpay.io`;
    return {
      keyId: keyRec.id,
      role: keyRec.role,
      actor: actorEmail
    };
  }

  function requireRoles(auth, allowedRoles, res) {
    if (!auth) {
      sendJson(res, 401, { code: 'UNAUTHORIZED', error: 'Valid X-API-Key header required' });
      return false;
    }
    if (allowedRoles && !allowedRoles.includes(auth.role)) {
      sendJson(res, 403, {
        code: 'FORBIDDEN_ROLE',
        error: `Role "${auth.role}" lacks permission (allowed: ${allowedRoles.join(', ')})`
      });
      return false;
    }
    return true;
  }

  function enrichCertificate(cert) {
    const evaluation = evaluateCertPolicy(cert, cert, state.policy || {});
    const blastRadius = computeBlastRadius(state, cert.id);
    return {
      ...cert,
      daysRemaining: evaluation.daysRemaining,
      expiryTier: evaluation.expiryTier,
      riskScore: evaluation.riskScore,
      grade: evaluation.grade,
      findings: evaluation.findings,
      hasCriticalCrypto: evaluation.hasCriticalCrypto,
      compliant: evaluation.compliant,
      blastRadius
    };
  }

  function serveStatic(res, relFile) {
    const fullPath = path.join(PUBLIC_DIR, relFile);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      sendJson(res, 404, { code: 'NOT_FOUND', error: 'Static asset not found' });
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(fullPath, 'utf8');
    setSecurityHeaders(res, ext === '.html');
    res.writeHead(200, {
      'Content-Type': mime,
      'Cache-Control': 'no-cache'
    });
    res.end(content);
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    // CORS for widget.js public endpoint
    if (pathname === '/api/public/posture' || pathname === '/widget.js') {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
      if (method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
    }

    // Static assets & public endpoints
    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return serveStatic(res, 'index.html');
    }
    if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
      return serveStatic(res, 'portal.html');
    }
    if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
      return serveStatic(res, pathname.slice(1));
    }

    if (method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, {
        status: 'ok',
        product: 'CertForge',
        version: '1.0.0',
        workspace: state.workspace.name,
        certificates: state.certificates.length,
        timestamp: new Date().toISOString()
      });
    }

    if (method === 'GET' && pathname === '/.well-known/jwks.json') {
      const keys = (state.ed25519Keys || []).map((k) => ({
        kid: k.kid,
        kty: k.kty,
        crv: k.crv,
        alg: k.alg,
        use: k.use,
        x: k.x
      }));
      return sendJson(res, 200, { keys });
    }

    if (method === 'GET' && pathname === '/api/public/posture') {
      const posture = computeCompliancePosture(state);
      return sendJson(res, 200, {
        product: 'CertForge',
        workspaceName: state.workspace.name,
        readinessScore: posture.readinessScore,
        grade: posture.grade,
        monitoredCertificates: posture.counts.total,
        expiredCount: posture.counts.expired,
        healthyCount: posture.counts.healthy,
        auditChainVerified: posture.auditIntegrity.valid,
        evaluatedAt: posture.evaluatedAt
      });
    }

    // ---------------- Zero-Leakage Partner Rotation Portal Public API ----------------
    if (method === 'POST' && pathname === '/api/portal/unlock') {
      const body = await readJsonBody(req);
      const tokenCheck = verifyToken(body.token, state.tokenSecret, state.revokedPortalJtis, 'CFPP1');
      if (!tokenCheck.valid) {
        return sendJson(res, 401, { code: tokenCheck.code, error: tokenCheck.error });
      }
      const portalRec = (state.portals || []).find((p) => p.jti === tokenCheck.payload.jti);
      if (!portalRec || portalRec.revoked) {
        return sendJson(res, 401, { code: 'TOKEN_REVOKED', error: 'Partner portal link has been revoked' });
      }
      if (!verifyPin(body.pin, portalRec.pinHash)) {
        return sendJson(res, 403, { code: 'INVALID_PIN', error: 'Invalid portal PIN' });
      }
      const cert = (state.certificates || []).find((c) => c.id === portalRec.certId);
      if (!cert) {
        return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Scoped certificate not found' });
      }
      const ev = evaluateCertPolicy(cert, cert, state.policy || {});
      appendAudit(state, 'portal.unlocked', portalRec.partnerEmail, 'portal', portalRec.jti, {
        certId: cert.id,
        partnerName: portalRec.partnerName
      });
      store.save();

      // STRICT ZERO-LEAKAGE DTO: ONLY scoped public certificate fields
      return sendJson(res, 200, {
        portal: {
          jti: portalRec.jti,
          partnerName: portalRec.partnerName,
          partnerEmail: portalRec.partnerEmail,
          expiresAt: portalRec.expiresAt,
          submissionsCount: (portalRec.submissions || []).length
        },
        certificate: {
          certId: cert.id,
          commonName: cert.commonName,
          category: cert.category,
          issuerCn: cert.issuerCn,
          serialNumber: cert.serialNumber,
          fingerprint256: cert.fingerprint256,
          validFrom: cert.validFrom,
          validTo: cert.validTo,
          daysRemaining: ev.daysRemaining,
          expiryTier: ev.expiryTier,
          publicKeyAlgorithm: cert.publicKeyAlgorithm,
          publicKeyBits: cert.publicKeyBits,
          signatureAlgorithm: cert.signatureAlgorithm,
          sans: cert.sans,
          publicPem: cert.pem
        }
      });
    }

    if (method === 'POST' && pathname === '/api/portal/submit-pem') {
      const body = await readJsonBody(req);
      const tokenCheck = verifyToken(body.token, state.tokenSecret, state.revokedPortalJtis, 'CFPP1');
      if (!tokenCheck.valid) {
        return sendJson(res, 401, { code: tokenCheck.code, error: tokenCheck.error });
      }
      const portalRec = (state.portals || []).find((p) => p.jti === tokenCheck.payload.jti);
      if (!portalRec || portalRec.revoked) {
        return sendJson(res, 401, { code: 'TOKEN_REVOKED', error: 'Partner portal link has been revoked' });
      }
      if (!verifyPin(body.pin, portalRec.pinHash)) {
        return sendJson(res, 403, { code: 'INVALID_PIN', error: 'Invalid portal PIN' });
      }
      if (!body.pem) {
        return sendJson(res, 400, { code: 'MISSING_PEM', error: 'Replacement X.509 PEM is required' });
      }
      const inspected = inspectPem(body.pem);
      const ev = evaluateCertPolicy(inspected, { category: 'API_CLIENT' }, state.policy || {});
      if (ev.daysRemaining <= 0 || ev.hasCriticalCrypto) {
        return sendJson(res, 422, {
          code: 'PARTNER_PEM_REJECTED',
          error: 'Submitted certificate is expired or violates cryptographic baseline',
          findings: ev.findings
        });
      }
      const submission = {
        id: randomId('psub'),
        submittedAt: new Date().toISOString(),
        submittedBy: portalRec.partnerEmail,
        notes: String(body.notes || ''),
        commonName: inspected.commonName,
        fingerprint256: inspected.fingerprint256,
        validTo: inspected.validTo,
        pem: body.pem
      };
      if (!Array.isArray(portalRec.submissions)) portalRec.submissions = [];
      portalRec.submissions.unshift(submission);
      appendAudit(state, 'portal.pem_submitted', portalRec.partnerEmail, 'portal', portalRec.jti, {
        certId: portalRec.certId,
        submissionId: submission.id,
        fingerprint256: inspected.fingerprint256
      });
      saveAndBroadcast('portal.submission', { certId: portalRec.certId, submissionId: submission.id });
      await webhookEngine.dispatch(state, 'portal.pem_submitted', {
        certId: portalRec.certId,
        partnerName: portalRec.partnerName,
        fingerprint256: inspected.fingerprint256
      });
      store.save();
      return sendJson(res, 201, {
        submissionId: submission.id,
        commonName: submission.commonName,
        fingerprint256: submission.fingerprint256,
        validTo: submission.validTo,
        status: 'RECEIVED_FOR_PKI_REVIEW'
      });
    }

    // ---------------- Authenticated API Routes ----------------
    const auth = authenticate(req);
    const ALL_ROLES = ['admin', 'pki_lead', 'secops', 'sre_owner', 'auditor', 'observer'];
    const OPS_ROLES = ['admin', 'pki_lead', 'secops', 'sre_owner'];
    const APPROVER_ROLES = ['admin', 'pki_lead', 'secops'];
    const EXPORT_ROLES = ['admin', 'pki_lead', 'secops', 'sre_owner', 'auditor'];

    if (method === 'GET' && pathname === '/api/events') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      return sseHub.subscribe(res);
    }

    if (method === 'GET' && pathname === '/api/summary') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      const posture = computeCompliancePosture(state);
      return sendJson(res, 200, {
        workspace: state.workspace,
        policy: state.policy,
        posture,
        rotationsSummary: {
          total: state.rotations.length,
          awaitingApproval: state.rotations.filter((r) => r.status === 'AWAITING_APPROVAL').length,
          completed: state.rotations.filter((r) => r.status === 'COMPLETED').length
        },
        vaultArtifactsCount: state.vaultArtifacts.length,
        activePortalsCount: state.portals.filter((p) => !p.revoked).length,
        lastSweepAt: state.lastSweepAt
      });
    }

    // Native X.509 PEM & Chain Inspector
    if (method === 'POST' && pathname === '/api/inspect') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      const body = await readJsonBody(req);
      if (!body.pem) {
        return sendJson(res, 400, { code: 'MISSING_PEM', error: 'Field "pem" is required' });
      }
      const chain = verifyChain(body.pem, { hostname: body.hostname || null });
      if (!chain.leaf) {
        return sendJson(res, 400, { code: 'INVALID_PEM', error: 'No valid X.509 certificates found in PEM' });
      }
      const evaluation = evaluateCertPolicy(
        chain.leaf,
        { category: body.category || 'TLS_PUBLIC', environment: body.environment || 'production' },
        state.policy || {}
      );
      return sendJson(res, 200, { chain, evaluation });
    }

    // Live TLS Endpoint Probe (SSRF-guarded)
    if (method === 'POST' && pathname === '/api/probe') {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const body = await readJsonBody(req);
      if (!body.host) {
        return sendJson(res, 400, { code: 'MISSING_HOST', error: 'Field "host" is required' });
      }
      const report = await probeTlsEndpoint(body.host, body.port || 443, {
        allowLoopback: allowLoopbackProbe,
        servername: body.servername || undefined,
        timeoutMs: body.timeoutMs || 5000
      });
      let registeredCert = null;
      if (body.register) {
        const leaf = report.chain.leaf;
        const nowIso = new Date().toISOString();
        const cert = {
          id: randomId('cert'),
          pem: report.pemBundle,
          ...leaf,
          category: body.category || 'TLS_PUBLIC',
          environment: body.environment || 'production',
          ownerEmail: body.ownerEmail || auth.actor,
          endpointHost: report.host,
          endpointPort: report.port,
          serviceIds: Array.isArray(body.serviceIds) ? body.serviceIds : [],
          autoRenewProvider: body.autoRenewProvider || 'live-probe',
          status: 'ACTIVE',
          rotationHistory: [],
          createdAt: nowIso,
          updatedAt: nowIso
        };
        state.certificates.unshift(cert);
        appendAudit(state, 'certificate.probed_registered', auth.actor, 'certificate', cert.id, {
          host: report.host,
          port: report.port,
          fingerprint256: cert.fingerprint256
        });
        saveAndBroadcast('certificate.registered', { certId: cert.id, commonName: cert.commonName });
        registeredCert = enrichCertificate(cert);
      }
      return sendJson(res, 200, { probe: report, registeredCertificate: registeredCert });
    }

    // Certificates CRUD
    if (method === 'GET' && pathname === '/api/certificates') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      const category = parsedUrl.searchParams.get('category');
      const expiryTier = parsedUrl.searchParams.get('expiryTier');
      const environment = parsedUrl.searchParams.get('environment');
      let list = state.certificates.map(enrichCertificate);
      if (category) list = list.filter((c) => c.category === category);
      if (expiryTier) list = list.filter((c) => c.expiryTier === expiryTier);
      if (environment) list = list.filter((c) => c.environment === environment);
      return sendJson(res, 200, { certificates: list });
    }

    if (method === 'POST' && pathname === '/api/certificates') {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const body = await readJsonBody(req);
      let pemBundle = body.pem;
      if (!pemBundle && body.generateManaged) {
        const days = Math.max(1, Number(body.validityDays) || 90);
        const generated = generateX509Certificate({
          subject: { CN: body.commonName || 'service.internal', O: body.organization || state.workspace.name },
          keyType: body.keyType || 'ec-p256',
          sigAlg: body.sigAlg || null,
          notBefore: new Date(Date.now() - 3600 * 1000),
          notAfter: new Date(Date.now() + days * 86400000),
          sans: Array.isArray(body.sans) && body.sans.length > 0 ? body.sans : [body.commonName || 'service.internal']
        });
        pemBundle = generated.pem;
      }
      if (!pemBundle) {
        return sendJson(res, 400, { code: 'MISSING_PEM', error: 'Provide X.509 "pem" or set generateManaged: true' });
      }
      const chain = verifyChain(pemBundle);
      if (!chain.leaf) {
        return sendJson(res, 400, { code: 'INVALID_PEM', error: 'Invalid X.509 PEM certificate' });
      }
      const nowIso = new Date().toISOString();
      const cert = {
        id: body.id || randomId('cert'),
        pem: pemBundle,
        ...chain.leaf,
        category: body.category || 'TLS_PUBLIC',
        environment: body.environment || 'production',
        ownerEmail: body.ownerEmail || auth.actor,
        endpointHost: body.endpointHost || chain.leaf.commonName,
        endpointPort: Number(body.endpointPort) || 443,
        serviceIds: Array.isArray(body.serviceIds) ? body.serviceIds : [],
        autoRenewProvider: body.autoRenewProvider || 'manual',
        status: 'ACTIVE',
        rotationHistory: [],
        createdAt: nowIso,
        updatedAt: nowIso
      };
      state.certificates.unshift(cert);
      appendAudit(state, 'certificate.registered', auth.actor, 'certificate', cert.id, {
        commonName: cert.commonName,
        category: cert.category,
        fingerprint256: cert.fingerprint256
      });
      saveAndBroadcast('certificate.registered', { certId: cert.id, commonName: cert.commonName });
      return sendJson(res, 201, { certificate: enrichCertificate(cert), chain });
    }

    const certMatch = pathname.match(/^\/api\/certificates\/([^/]+)$/);
    if (certMatch) {
      const certId = decodeURIComponent(certMatch[1]);
      const cert = state.certificates.find((c) => c.id === certId);
      if (method === 'GET') {
        if (!requireRoles(auth, ALL_ROLES, res)) return;
        if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found' });
        const chain = verifyChain(cert.pem);
        return sendJson(res, 200, { certificate: enrichCertificate(cert), chain });
      }
      if (method === 'PATCH') {
        if (!requireRoles(auth, OPS_ROLES, res)) return;
        if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found' });
        const body = await readJsonBody(req);
        if (body.ownerEmail !== undefined) cert.ownerEmail = String(body.ownerEmail);
        if (body.environment !== undefined) cert.environment = String(body.environment);
        if (body.category !== undefined) cert.category = String(body.category);
        if (body.autoRenewProvider !== undefined) cert.autoRenewProvider = String(body.autoRenewProvider);
        if (Array.isArray(body.serviceIds)) cert.serviceIds = body.serviceIds;
        if (body.status && ['ACTIVE', 'RETIRED'].includes(body.status)) cert.status = body.status;
        cert.updatedAt = new Date().toISOString();
        appendAudit(state, 'certificate.updated', auth.actor, 'certificate', cert.id, { status: cert.status });
        saveAndBroadcast('certificate.updated', { certId: cert.id });
        return sendJson(res, 200, { certificate: enrichCertificate(cert) });
      }
    }

    const certVerifyChainMatch = pathname.match(/^\/api\/certificates\/([^/]+)\/verify-chain$/);
    if (method === 'POST' && certVerifyChainMatch) {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const certId = decodeURIComponent(certVerifyChainMatch[1]);
      const cert = state.certificates.find((c) => c.id === certId);
      if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found' });
      const body = await readJsonBody(req);
      const chain = verifyChain(cert.pem, { hostname: body.hostname || null });
      const ev = evaluateCertPolicy(cert, cert, state.policy || {});
      const signed = signEd25519Certificate({
        certType: 'CFCA1',
        workspaceId: state.workspace.id,
        certId: cert.id,
        commonName: cert.commonName,
        fingerprint256: cert.fingerprint256,
        chainDepth: chain.depth,
        chainValid: chain.valid,
        hostnameChecked: body.hostname || null,
        hostnameMatch: chain.hostnameMatch,
        policyCompliant: ev.compliant,
        verifiedBy: auth.actor,
        verifiedAt: new Date().toISOString()
      }, state.ed25519Keys[0], 'CFCA1');
      appendAudit(state, 'certificate.chain_verified', auth.actor, 'certificate', cert.id, {
        chainValid: chain.valid,
        certificateFingerprint: signed.fingerprint
      });
      store.save();
      return sendJson(res, 200, { chain, evaluation: ev, attestation: signed });
    }

    const certBlastMatch = pathname.match(/^\/api\/certificates\/([^/]+)\/blast-radius$/);
    if (method === 'GET' && certBlastMatch) {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      const certId = decodeURIComponent(certBlastMatch[1]);
      const blastRadius = computeBlastRadius(state, certId);
      if (!blastRadius) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found' });
      return sendJson(res, 200, { blastRadius });
    }

    const certAuditPackMatch = pathname.match(/^\/api\/certificates\/([^/]+)\/audit-pack$/);
    if (method === 'GET' && certAuditPackMatch) {
      if (!requireRoles(auth, EXPORT_ROLES, res)) return;
      const certId = decodeURIComponent(certAuditPackMatch[1]);
      const cert = state.certificates.find((c) => c.id === certId);
      if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found' });
      return sendText(res, 200, generateAuditPackHtml(state, certId), 'text/html; charset=utf-8');
    }

    // Blast-Radius Services & Priority Queue
    if (method === 'GET' && pathname === '/api/services') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      return sendJson(res, 200, { services: state.services });
    }

    if (method === 'POST' && pathname === '/api/services') {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const body = await readJsonBody(req);
      if (!body.name) return sendJson(res, 400, { code: 'MISSING_NAME', error: 'Service name is required' });
      const svc = {
        id: body.id || randomId('svc'),
        name: String(body.name),
        tier: body.tier || 'TIER_1_HIGH',
        ownerTeam: String(body.ownerTeam || 'Platform SRE'),
        hourlyImpactUsd: Math.max(0, Number(body.hourlyImpactUsd) || 0),
        activeCustomers: Math.max(0, Number(body.activeCustomers) || 0),
        hasFallbackCert: Boolean(body.hasFallbackCert),
        dependsOnServiceIds: Array.isArray(body.dependsOnServiceIds) ? body.dependsOnServiceIds : [],
        certificateIds: Array.isArray(body.certificateIds) ? body.certificateIds : []
      };
      state.services.push(svc);
      for (const cid of svc.certificateIds) {
        const c = state.certificates.find((x) => x.id === cid);
        if (c && !c.serviceIds.includes(svc.id)) c.serviceIds.push(svc.id);
      }
      appendAudit(state, 'service.created', auth.actor, 'service', svc.id, { name: svc.name, tier: svc.tier });
      saveAndBroadcast('service.created', { serviceId: svc.id, name: svc.name });
      return sendJson(res, 201, { service: svc });
    }

    if (method === 'GET' && pathname === '/api/blast-radius/priority-queue') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      return sendJson(res, 200, { priorityQueue: computePriorityQueue(state) });
    }

    // Rotations & Dual-Control SoD
    if (method === 'GET' && pathname === '/api/rotations') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      return sendJson(res, 200, { rotations: state.rotations });
    }

    if (method === 'POST' && pathname === '/api/rotations') {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const body = await readJsonBody(req);
      const rotation = initiateRotation(state, {
        certId: body.certId,
        targetDate: body.targetDate,
        notes: body.notes,
        initiatedBy: auth.actor
      });
      saveAndBroadcast('rotation.initiated', { rotationId: rotation.id, certId: rotation.certId });
      await webhookEngine.dispatch(state, 'rotation.initiated', {
        rotationId: rotation.id,
        certId: rotation.certId,
        commonName: rotation.commonName
      });
      store.save();
      return sendJson(res, 201, { rotation });
    }

    const rotStepMatch = pathname.match(/^\/api\/rotations\/([^/]+)\/steps\/(\d+)\/complete$/);
    if (method === 'POST' && rotStepMatch) {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const rot = completeRunbookStep(state, decodeURIComponent(rotStepMatch[1]), rotStepMatch[2], auth.actor);
      saveAndBroadcast('rotation.step_completed', { rotationId: rot.id, stepNumber: Number(rotStepMatch[2]) });
      return sendJson(res, 200, { rotation: rot });
    }

    const rotStageMatch = pathname.match(/^\/api\/rotations\/([^/]+)\/stage$/);
    if (method === 'POST' && rotStageMatch) {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const body = await readJsonBody(req);
      const rot = stageReplacementPem(state, decodeURIComponent(rotStageMatch[1]), {
        pem: body.pem,
        actor: auth.actor
      });
      saveAndBroadcast('rotation.staged', { rotationId: rot.id, certId: rot.certId });
      return sendJson(res, 200, { rotation: rot });
    }

    const rotApproveMatch = pathname.match(/^\/api\/rotations\/([^/]+)\/approve$/);
    if (method === 'POST' && rotApproveMatch) {
      if (!requireRoles(auth, APPROVER_ROLES, res)) return;
      const body = await readJsonBody(req);
      const result = approveAndCompleteRotation(state, decodeURIComponent(rotApproveMatch[1]), {
        approverEmail: auth.actor,
        approverNotes: body.notes || ''
      });
      saveAndBroadcast('rotation.completed', {
        rotationId: result.rotation.id,
        certId: result.certificate.id,
        certificateFingerprint: result.signedCertificate.fingerprint
      });
      await webhookEngine.dispatch(state, 'rotation.completed', {
        rotationId: result.rotation.id,
        certId: result.certificate.id,
        commonName: result.certificate.commonName,
        newFingerprint256: result.certificate.fingerprint256,
        certificateFingerprint: result.signedCertificate.fingerprint
      });
      store.save();
      return sendJson(res, 200, {
        rotation: result.rotation,
        certificate: enrichCertificate(result.certificate),
        attestation: result.signedCertificate
      });
    }

    // AES-256-GCM Vault
    if (method === 'GET' && pathname === '/api/vault') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      return sendJson(res, 200, {
        activeVaultKid: state.vaultKeys[0] ? state.vaultKeys[0].kid : null,
        artifacts: (state.vaultArtifacts || []).map(sanitizeArtifactMeta)
      });
    }

    if (method === 'POST' && pathname === '/api/vault') {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const body = await readJsonBody(req);
      const artifact = storeVaultArtifact(state, {
        certId: body.certId,
        artifactType: body.artifactType,
        label: body.label,
        content: body.content,
        actor: auth.actor
      });
      saveAndBroadcast('vault.stored', { artifactId: artifact.id, certId: artifact.certId });
      return sendJson(res, 201, { artifact });
    }

    const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
    if (method === 'POST' && vaultDecryptMatch) {
      if (!requireRoles(auth, APPROVER_ROLES, res)) return;
      const body = await readJsonBody(req);
      const decrypted = decryptVaultArtifact(state, decodeURIComponent(vaultDecryptMatch[1]), {
        reason: body.reason,
        actor: auth.actor
      });
      store.save();
      return sendJson(res, 200, { artifact: decrypted });
    }

    // Policy Exception Waivers (CFEX1)
    if (method === 'GET' && pathname === '/api/waivers') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      return sendJson(res, 200, { waivers: state.waivers });
    }

    if (method === 'POST' && pathname === '/api/waivers') {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const body = await readJsonBody(req);
      const waiver = createExceptionWaiver(state, {
        certId: body.certId,
        findingCode: body.findingCode,
        justification: body.justification,
        expiresInDays: body.expiresInDays,
        requestedBy: auth.actor
      });
      saveAndBroadcast('waiver.requested', { waiverId: waiver.id, certId: waiver.certId });
      return sendJson(res, 201, { waiver });
    }

    const waiverDecideMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/decide$/);
    if (method === 'POST' && waiverDecideMatch) {
      if (!requireRoles(auth, APPROVER_ROLES, res)) return;
      const body = await readJsonBody(req);
      const waiver = approveExceptionWaiver(state, decodeURIComponent(waiverDecideMatch[1]), {
        approverEmail: auth.actor,
        decision: body.decision || 'APPROVE'
      });
      saveAndBroadcast('waiver.decided', { waiverId: waiver.id, status: waiver.status });
      return sendJson(res, 200, { waiver });
    }

    // Compliance, Health Gate & Radar Sweep
    if (method === 'GET' && pathname === '/api/compliance') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      return sendJson(res, 200, {
        posture: computeCompliancePosture(state),
        snapshots: state.postureSnapshots.slice(0, 10)
      });
    }

    if (method === 'POST' && pathname === '/api/compliance/snapshot') {
      if (!requireRoles(auth, APPROVER_ROLES, res)) return;
      const snapshot = issuePostureSnapshot(state, auth.actor);
      saveAndBroadcast('compliance.snapshot', { snapshotId: snapshot.id, readinessScore: snapshot.readinessScore });
      return sendJson(res, 201, { snapshot });
    }

    if (method === 'POST' && pathname === '/api/health-gate') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      const body = await readJsonBody(req);
      const gate = evaluateCertGate(state, {
        certId: body.certId || null,
        serviceId: body.serviceId || null,
        minDaysRemaining: body.minDaysRemaining || state.policy.gateDefaultMinDays || 14
      });
      return sendJson(res, 200, gate);
    }

    if (method === 'POST' && pathname === '/api/sweep') {
      if (!requireRoles(auth, OPS_ROLES, res)) return;
      const body = await readJsonBody(req);
      const report = runRadarSweep(state, { force: Boolean(body.force), actor: auth.actor });
      saveAndBroadcast('radar.sweep', { alertsTriggered: report.alertsTriggered, suppressedCount: report.suppressedCount });
      if (report.alerts.length > 0) {
        await webhookEngine.dispatch(state, 'radar.expiry_alert', {
          alertsTriggered: report.alerts.length,
          alerts: report.alerts
        });
        store.save();
      }
      return sendJson(res, 200, report);
    }

    // Partner Rotation Portals Management
    if (method === 'GET' && pathname === '/api/portals') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      const sanitized = (state.portals || []).map((p) => ({
        jti: p.jti,
        certId: p.certId,
        commonName: p.commonName,
        partnerName: p.partnerName,
        partnerEmail: p.partnerEmail,
        createdBy: p.createdBy,
        createdAt: p.createdAt,
        expiresAt: p.expiresAt,
        revoked: Boolean(p.revoked),
        submissionsCount: (p.submissions || []).length,
        submissions: (p.submissions || []).map((s) => ({
          id: s.id,
          submittedAt: s.submittedAt,
          commonName: s.commonName,
          fingerprint256: s.fingerprint256,
          validTo: s.validTo
        }))
      }));
      return sendJson(res, 200, { portals: sanitized });
    }

    if (method === 'POST' && pathname === '/api/portals') {
      if (!requireRoles(auth, APPROVER_ROLES, res)) return;
      const body = await readJsonBody(req);
      const cert = state.certificates.find((c) => c.id === body.certId);
      if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found' });
      const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
      const ttlDays = Math.max(1, Math.min(90, Number(body.ttlDays) || 30));
      const minted = signToken({
        certId: cert.id,
        partnerName: String(body.partnerName || 'External Partner'),
        partnerEmail: String(body.partnerEmail || 'partner@example.com')
      }, state.tokenSecret, ttlDays * 86400, 'CFPP1');
      const rec = {
        jti: minted.payload.jti,
        certId: cert.id,
        commonName: cert.commonName,
        partnerName: minted.payload.partnerName,
        partnerEmail: minted.payload.partnerEmail,
        pinHash: hashPin(pin),
        token: minted.token,
        createdBy: auth.actor,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(minted.payload.exp * 1000).toISOString(),
        revoked: false,
        submissions: []
      };
      state.portals.unshift(rec);
      appendAudit(state, 'portal.minted', auth.actor, 'portal', rec.jti, {
        certId: cert.id,
        partnerName: rec.partnerName
      });
      saveAndBroadcast('portal.minted', { jti: rec.jti, certId: cert.id });
      return sendJson(res, 201, {
        portal: {
          jti: rec.jti,
          certId: rec.certId,
          commonName: rec.commonName,
          partnerName: rec.partnerName,
          partnerEmail: rec.partnerEmail,
          expiresAt: rec.expiresAt,
          token: minted.token,
          pin,
          portalUrl: `/portal?token=${encodeURIComponent(minted.token)}`
        }
      });
    }

    const portalRevokeMatch = pathname.match(/^\/api\/portals\/([^/]+)\/revoke$/);
    if (method === 'POST' && portalRevokeMatch) {
      if (!requireRoles(auth, APPROVER_ROLES, res)) return;
      const jti = decodeURIComponent(portalRevokeMatch[1]);
      const rec = (state.portals || []).find((p) => p.jti === jti);
      if (!rec) return sendJson(res, 404, { code: 'PORTAL_NOT_FOUND', error: 'Portal link not found' });
      rec.revoked = true;
      if (!state.revokedPortalJtis.includes(jti)) state.revokedPortalJtis.push(jti);
      appendAudit(state, 'portal.revoked', auth.actor, 'portal', jti, { certId: rec.certId });
      saveAndBroadcast('portal.revoked', { jti });
      return sendJson(res, 200, { revoked: true, jti });
    }

    // Key Rotations (Ed25519 Dual-Key JWKS & Vault KEK Re-Wrap)
    if (method === 'POST' && pathname === '/api/keys/rotate-ed25519') {
      if (!requireRoles(auth, ['admin'], res)) return;
      const nextKey = generateEd25519Keypair();
      state.ed25519Keys.unshift(nextKey);
      appendAudit(state, 'keys.ed25519_rotated', auth.actor, 'keys', nextKey.kid, {
        totalActiveKeys: state.ed25519Keys.length
      });
      saveAndBroadcast('keys.rotated', { type: 'ed25519', newKid: nextKey.kid });
      return sendJson(res, 200, { newKid: nextKey.kid, totalKeysInJwks: state.ed25519Keys.length });
    }

    if (method === 'POST' && pathname === '/api/keys/rotate-vault') {
      if (!requireRoles(auth, ['admin'], res)) return;
      const result = rotateVaultKey(state, auth.actor);
      saveAndBroadcast('keys.rotated', { type: 'vault_kek', newKid: result.newKid });
      return sendJson(res, 200, result);
    }

    // API Keys Management
    if (method === 'GET' && pathname === '/api/api-keys') {
      if (!requireRoles(auth, ['admin'], res)) return;
      return sendJson(res, 200, {
        apiKeys: state.apiKeys.map((k) => ({
          id: k.id, name: k.name, role: k.role, prefix: k.prefix, active: k.active, createdAt: k.createdAt
        }))
      });
    }

    if (method === 'POST' && pathname === '/api/api-keys') {
      if (!requireRoles(auth, ['admin'], res)) return;
      const body = await readJsonBody(req);
      const role = body.role || 'sre_owner';
      const gen = generateApiKey(role);
      const rec = {
        id: randomId('key'),
        name: String(body.name || `${role} key`),
        role: gen.role,
        prefix: gen.prefix,
        hash: gen.hash,
        active: true,
        createdAt: new Date().toISOString()
      };
      state.apiKeys.unshift(rec);
      appendAudit(state, 'api_key.created', auth.actor, 'api_key', rec.id, { role: rec.role, name: rec.name });
      store.save();
      return sendJson(res, 201, {
        apiKey: { id: rec.id, name: rec.name, role: rec.role, prefix: rec.prefix, rawKey: gen.raw }
      });
    }

    // Webhooks CRUD + Secret Rotation + Test Delivery
    if (method === 'GET' && pathname === '/api/webhooks') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      const sanitized = (state.webhooks || []).map((w) => ({
        id: w.id,
        url: w.url,
        events: w.events,
        active: w.active,
        secretPrefix: `${String(w.secret).slice(0, 8)}...`,
        hasSecondarySecret: Boolean(w.secondarySecret),
        secondaryExpiresAt: w.secondaryExpiresAt || null,
        lastDeliveryAt: w.lastDeliveryAt || null,
        lastStatus: w.lastStatus || null,
        createdAt: w.createdAt
      }));
      return sendJson(res, 200, { webhooks: sanitized, deliveries: (state.webhookDeliveries || []).slice(0, 30) });
    }

    if (method === 'POST' && pathname === '/api/webhooks') {
      if (!requireRoles(auth, ['admin', 'pki_lead', 'secops'], res)) return;
      const body = await readJsonBody(req);
      if (!body.url) return sendJson(res, 400, { code: 'MISSING_URL', error: 'Webhook url is required' });
      const safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: allowLoopbackWebhooks });
      const wh = {
        id: randomId('whk'),
        url: safeUrl,
        events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ['*'],
        secret: `cfwh_${randomId('sec')}`,
        secondarySecret: null,
        secondaryExpiresAt: null,
        active: true,
        createdBy: auth.actor,
        createdAt: new Date().toISOString()
      };
      state.webhooks.unshift(wh);
      appendAudit(state, 'webhook.created', auth.actor, 'webhook', wh.id, { url: wh.url, events: wh.events });
      store.save();
      return sendJson(res, 201, { webhook: wh });
    }

    const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
    if (method === 'POST' && whRotateMatch) {
      if (!requireRoles(auth, ['admin', 'pki_lead', 'secops'], res)) return;
      const wh = state.webhooks.find((w) => w.id === decodeURIComponent(whRotateMatch[1]));
      if (!wh) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Webhook not found' });
      const body = await readJsonBody(req);
      const graceHours = Math.max(1, Math.min(168, Number(body.graceHours) || 24));
      wh.secondarySecret = wh.secret;
      wh.secondaryExpiresAt = new Date(Date.now() + graceHours * 3600 * 1000).toISOString();
      wh.secret = `cfwh_${randomId('sec')}`;
      appendAudit(state, 'webhook.secret_rotated', auth.actor, 'webhook', wh.id, { graceHours });
      store.save();
      return sendJson(res, 200, {
        id: wh.id,
        secret: wh.secret,
        secondarySecret: wh.secondarySecret,
        secondaryExpiresAt: wh.secondaryExpiresAt
      });
    }

    const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
    if (method === 'POST' && whTestMatch) {
      if (!requireRoles(auth, ['admin', 'pki_lead', 'secops'], res)) return;
      const wh = state.webhooks.find((w) => w.id === decodeURIComponent(whTestMatch[1]));
      if (!wh) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Webhook not found' });
      const delivery = await webhookEngine.deliverOne(wh, 'webhook.test', {
        workspace: state.workspace.name,
        triggeredBy: auth.actor
      });
      state.webhookDeliveries.unshift(delivery);
      wh.lastDeliveryAt = delivery.createdAt;
      wh.lastStatus = delivery.ok ? 'DELIVERED' : 'FAILED';
      store.save();
      return sendJson(res, 200, { delivery });
    }

    const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
    if (method === 'DELETE' && whDelMatch) {
      if (!requireRoles(auth, ['admin', 'pki_lead'], res)) return;
      const id = decodeURIComponent(whDelMatch[1]);
      const idx = state.webhooks.findIndex((w) => w.id === id);
      if (idx === -1) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Webhook not found' });
      state.webhooks.splice(idx, 1);
      appendAudit(state, 'webhook.deleted', auth.actor, 'webhook', id, {});
      store.save();
      return sendJson(res, 200, { deleted: true, id });
    }

    // Audit Ledger
    if (method === 'GET' && pathname === '/api/audit') {
      if (!requireRoles(auth, EXPORT_ROLES, res)) return;
      const limit = Math.min(200, Number(parsedUrl.searchParams.get('limit')) || 100);
      return sendJson(res, 200, {
        entries: state.auditLog.slice(-limit).reverse(),
        total: state.auditLog.length
      });
    }

    if (method === 'GET' && pathname === '/api/audit/verify') {
      if (!requireRoles(auth, ALL_ROLES, res)) return;
      return sendJson(res, 200, verifyAuditChain(state.auditLog));
    }

    // Exports (UTF-8 BOM Formula-Safe CSV + A4 Audit Pack HTML + Compliance JSON)
    if (method === 'GET' && pathname === '/api/exports/certificates.csv') {
      if (!requireRoles(auth, EXPORT_ROLES, res)) return;
      return sendText(res, 200, exportCertificatesCsv(state), 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="certforge-certificates.csv"'
      });
    }
    if (method === 'GET' && pathname === '/api/exports/rotations.csv') {
      if (!requireRoles(auth, EXPORT_ROLES, res)) return;
      return sendText(res, 200, exportRotationsCsv(state), 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="certforge-rotations.csv"'
      });
    }
    if (method === 'GET' && pathname === '/api/exports/blast-radius.csv') {
      if (!requireRoles(auth, EXPORT_ROLES, res)) return;
      return sendText(res, 200, exportBlastRadiusCsv(state), 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="certforge-blast-radius.csv"'
      });
    }
    if (method === 'GET' && pathname === '/api/exports/audit.csv') {
      if (!requireRoles(auth, EXPORT_ROLES, res)) return;
      return sendText(res, 200, exportAuditCsv(state), 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="certforge-audit.csv"'
      });
    }
    if (method === 'GET' && pathname === '/api/exports/compliance.json') {
      if (!requireRoles(auth, EXPORT_ROLES, res)) return;
      return sendJson(res, 200, exportComplianceJson(state));
    }
    if (method === 'GET' && pathname === '/api/audit-pack') {
      if (!requireRoles(auth, EXPORT_ROLES, res)) return;
      return sendText(res, 200, generateAuditPackHtml(state), 'text/html; charset=utf-8');
    }

    return sendJson(res, 404, { code: 'ROUTE_NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
  }

  const server = http.createServer((req, res) => {
    Promise.resolve(handleRequest(req, res)).catch((err) => {
      const msg = err && err.message ? err.message : 'Internal server error';
      let status = err && err.status ? err.status : 500;
      let code = err && err.code ? err.code : 'INTERNAL_ERROR';
      if (msg.startsWith('SSRF_BLOCKED:')) {
        status = 400;
        code = 'SSRF_BLOCKED';
      } else if (msg.startsWith('TLS_PROBE_')) {
        status = 502;
        code = 'TLS_PROBE_FAILED';
      } else if (msg.includes('error:') && msg.includes('PEM')) {
        status = 400;
        code = 'INVALID_X509_PEM';
      }
      if (!res.headersSent) {
        sendJson(res, status, { code, error: msg, details: err.details || undefined });
      }
    });
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, state, store, sseHub };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 4343;
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createCertForgeServer({
    dataFile: process.env.CERTFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'certforge-state.json'),
    allowLoopbackWebhooks: process.env.CERTFORGE_ALLOW_LOOPBACK === '1',
    allowLoopbackProbe: process.env.CERTFORGE_ALLOW_LOOPBACK === '1'
  });
  server.listen(port, host, () => {
    console.log(`CertForge PKI Command Studio listening on http://${host}:${port}`);
  });
}

module.exports = { createCertForgeServer };
