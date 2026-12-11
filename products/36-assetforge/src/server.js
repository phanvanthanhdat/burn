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
  createAsset,
  assignAsset,
  signHandoverReceipt,
  certifyWipe,
  reportLostStolen,
  enrichAssetView,
  getActiveVaultKey
} = require('./asset-engine');
const {
  getCompliancePolicy,
  evaluateAssetCompliance,
  updateEndpointPosture,
  grantComplianceException,
  computeFleetSummary,
  issueFleetComplianceCertificate
} = require('./compliance-engine');
const {
  startOffboarding,
  recordReturnShipment,
  receiveReturnedAsset,
  approveEmployeeBuyout,
  syncWipeToOffboardingCases,
  runGovernanceSweep
} = require('./offboarding-engine');
const {
  exportAssetsCsv,
  exportOffboardingCsv,
  exportAuditCsv,
  renderAuditPackHtml,
  renderCertificateHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');
const { DEMO_KEYS, createSeedState } = require('./seed');

const MAX_BODY_BYTES = 2 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function setSecurityHeaders(res, isApi = false, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (!isWidget) {
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'self'"
    );
  }
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store');
  }
}

function sendJson(res, statusCode, body) {
  setSecurityHeaders(res, true);
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function sendText(res, statusCode, contentType, text, extraHeaders = {}) {
  setSecurityHeaders(res, true);
  res.writeHead(statusCode, { 'Content-Type': contentType, ...extraHeaders });
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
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
        reject(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function buildZeroLeakagePortalAsset(asset, offboardingCase) {
  const caseItem = offboardingCase
    ? (offboardingCase.items || []).find((i) => i.assetId === asset.id)
    : null;
  return {
    id: asset.id,
    assetTag: asset.assetTag,
    category: asset.category,
    manufacturer: asset.manufacturer,
    model: asset.model,
    specs: asset.specs,
    serialMask: asset.serialNumber.length > 4
      ? `${'•'.repeat(Math.max(2, asset.serialNumber.length - 4))}${asset.serialNumber.slice(-4)}`
      : '••••',
    status: asset.status,
    conditionGrade: asset.conditionGrade,
    assignedAt: asset.assignedAt,
    handoverSignedAt: asset.handoverSignedAt,
    handoverCertificateId: asset.handoverCertificateId,
    requiresHandoverSignature: asset.status === 'PENDING_HANDOVER' || (asset.status === 'ASSIGNED' && !asset.handoverCertificateId),
    returnWorkflow: caseItem ? {
      caseId: offboardingCase.id,
      returnDueAt: offboardingCase.returnDueAt,
      shippingAddress: offboardingCase.shippingAddress,
      returnStatus: caseItem.returnStatus,
      carrier: caseItem.carrier,
      trackingNumber: caseItem.trackingNumber,
      shippedAt: caseItem.shippedAt
    } : null
  };
}

function createApp(options = {}) {
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : path.join(__dirname, '..', 'data', 'assetforge-state.json');
  const publicDir = options.publicDir || path.join(__dirname, '..', 'public');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);

  const store = new AtomicJsonStore(dataFile, createSeedState);
  const state = store.load();
  const sseHub = new SseHub();
  const webhookEngine = new WebhookEngine({ allowLoopback: allowLoopbackWebhooks });

  function saveState() {
    store.save();
  }

  async function emitEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    try {
      await webhookEngine.dispatch(state, eventType, payload);
      saveState();
    } catch {
      // webhook errors are logged in delivery history
    }
  }

  function authenticateApiKey(req) {
    const authHeader = req.headers.authorization || '';
    const apiKeyHeader = req.headers['x-api-key'] || '';
    let rawKey = '';
    if (authHeader.startsWith('Bearer ')) {
      rawKey = authHeader.slice(7).trim();
    } else if (apiKeyHeader) {
      rawKey = String(apiKeyHeader).trim();
    }
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const matched = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
    if (!matched) return null;
    return {
      keyId: matched.id,
      role: matched.role,
      label: matched.label,
      actor: `${matched.role}:${matched.prefix}`
    };
  }

  function requireRoles(auth, allowedRoles) {
    if (!auth) {
      throw Object.assign(new Error('Unauthorized: valid X-API-Key or Bearer token required'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    if (allowedRoles && allowedRoles.length > 0 && !allowedRoles.includes(auth.role)) {
      throw Object.assign(
        new Error(`Forbidden: role "${auth.role}" lacks permission for this action`),
        { statusCode: 403, code: 'FORBIDDEN' }
      );
    }
    return auth;
  }

  function resolvePortalContext(req, urlObj, requireUnlocked = true) {
    const token = req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
    const verified = verifyToken(token, state.portalSecret, state.revokedJtis || [], 'AFEP1');
    if (!verified.valid) {
      throw Object.assign(new Error(verified.error), { statusCode: 401, code: verified.code });
    }
    const linkRec = (state.portalLinks || []).find((l) => l.jti === verified.payload.jti);
    if (!linkRec || linkRec.revokedAt) {
      throw Object.assign(new Error('Portal link has been revoked or does not exist'), { statusCode: 401, code: 'TOKEN_REVOKED' });
    }
    const employee = (state.employees || []).find((e) => e.id === verified.payload.employeeId);
    if (!employee) {
      throw Object.assign(new Error('Employee record not found'), { statusCode: 404, code: 'EMPLOYEE_NOT_FOUND' });
    }
    const pinRequired = Boolean(linkRec.pinHash);
    let pinUnlocked = !pinRequired;
    if (pinRequired) {
      const unlockToken = req.headers['x-portal-unlock'] || '';
      if (unlockToken) {
        const uVer = verifyToken(unlockToken, state.portalSecret, state.revokedJtis || [], 'AFPU1');
        if (uVer.valid && uVer.payload.parentJti === verified.payload.jti && uVer.payload.employeeId === employee.id) {
          pinUnlocked = true;
        }
      }
    }
    if (requireUnlocked && pinRequired && !pinUnlocked) {
      throw Object.assign(new Error('PIN unlock required before accessing employee hardware portal'), { statusCode: 403, code: 'PIN_REQUIRED' });
    }
    return { tokenPayload: verified.payload, linkRec, employee, pinRequired, pinUnlocked };
  }

  const server = http.createServer(async (req, res) => {
    const method = req.method || 'GET';
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;

    try {
      // --- PUBLIC & SYSTEM ENDPOINTS ---
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'AssetForge',
          version: '1.0.0',
          workspace: state.workspace?.name,
          uptimeSec: Math.round(process.uptime()),
          assets: state.assets.length,
          employees: state.employees.length,
          certificates: state.certificates.length
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        const keys = (state.signingKeys || []).map((k) => ({
          kid: k.kid,
          alg: k.alg,
          kty: k.kty,
          crv: k.crv,
          x: k.x,
          use: k.use,
          active: k.kid === state.activeSigningKid,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { keys });
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const s = computeFleetSummary(state);
        return sendJson(res, 200, {
          workspace: state.workspace?.name || 'AssetForge',
          framework: state.workspace?.soc2Framework || 'SOC2 CC6.1 / CC6.7',
          complianceRatePct: s.complianceRatePct,
          encryptionCoveragePct: s.encryptionCoveragePct,
          mdmCoveragePct: s.mdmCoveragePct,
          edrCoveragePct: s.edrCoveragePct,
          activeEndpoints: s.activeEndpoints,
          certificatesIssued: s.certificatesIssued,
          verifiedAt: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', renderPrometheusMetrics(state));
      }

      if (method === 'GET' && pathname === '/widget/assetforge.js') {
        const widgetPath = path.join(publicDir, 'widget.js');
        if (!fs.existsSync(widgetPath)) {
          return sendJson(res, 404, { error: 'WIDGET_NOT_FOUND' });
        }
        setSecurityHeaders(res, false, true);
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        return res.end(fs.readFileSync(widgetPath, 'utf8'));
      }

      // --- ZERO-LEAKAGE EMPLOYEE HANDOVER & RETURN PORTAL ---
      if (method === 'GET' && pathname === '/api/portal/session') {
        const ctx = resolvePortalContext(req, urlObj, false);
        if (ctx.pinRequired && !ctx.pinUnlocked) {
          return sendJson(res, 200, {
            workspace: state.workspace?.name,
            pinRequired: true,
            pinUnlocked: false,
            employeeFirstName: String(ctx.employee.name || '').split(' ')[0]
          });
        }
        const offCase = (state.offboardingCases || []).find(
          (c) => c.employeeId === ctx.employee.id && c.status !== 'CLOSED_VERIFIED'
        );
        const myAssets = (state.assets || [])
          .filter((a) => a.assignedToEmployeeId === ctx.employee.id && a.status !== 'RETIRED')
          .map((a) => buildZeroLeakagePortalAsset(a, offCase));
        const myCerts = (state.certificates || [])
          .filter((c) => c.employeeId === ctx.employee.id && c.typ === 'AFHC1')
          .map((c) => ({
            id: c.id,
            typ: c.typ,
            assetTag: c.assetTag,
            fingerprint: c.fingerprint,
            issuedAt: c.issuedAt,
            summary: c.summary,
            certificate: c.certificate
          }));
        return sendJson(res, 200, {
          workspace: state.workspace?.name,
          pinRequired: ctx.pinRequired,
          pinUnlocked: true,
          employee: {
            id: ctx.employee.id,
            name: ctx.employee.name,
            email: ctx.employee.email,
            department: ctx.employee.department,
            status: ctx.employee.status
          },
          offboardingActive: Boolean(offCase),
          shippingAddress: offCase ? offCase.shippingAddress : null,
          returnDueAt: offCase ? offCase.returnDueAt : null,
          assets: myAssets,
          handoverCertificates: myCerts
        });
      }

      if (method === 'POST' && pathname === '/api/portal/unlock') {
        const ctx = resolvePortalContext(req, urlObj, false);
        const body = await readJsonBody(req);
        if (!ctx.pinRequired) {
          return sendJson(res, 200, { unlocked: true, unlockToken: null });
        }
        if (!verifyPin(body.pin, ctx.linkRec.pinHash)) {
          return sendJson(res, 403, { error: 'Invalid portal PIN', code: 'INVALID_PIN' });
        }
        const unlocked = signToken(
          { parentJti: ctx.tokenPayload.jti, employeeId: ctx.employee.id },
          state.portalSecret,
          3600 * 4,
          'AFPU1'
        );
        return sendJson(res, 200, { unlocked: true, unlockToken: unlocked.token });
      }

      const portalHandoverMatch = pathname.match(/^\/api\/portal\/handover\/([^/]+)$/);
      if (method === 'POST' && portalHandoverMatch) {
        const ctx = resolvePortalContext(req, urlObj, true);
        const body = await readJsonBody(req);
        const result = signHandoverReceipt(state, decodeURIComponent(portalHandoverMatch[1]), ctx.employee, body, ctx.employee.email);
        saveState();
        await emitEvent('asset.handover_signed', {
          assetId: result.asset.id,
          assetTag: result.asset.assetTag,
          employeeEmail: ctx.employee.email,
          certificateId: result.certificate.id
        });
        return sendJson(res, 201, {
          asset: buildZeroLeakagePortalAsset(result.asset, null),
          certificate: {
            id: result.certificate.id,
            typ: result.certificate.typ,
            fingerprint: result.certificate.fingerprint,
            issuedAt: result.certificate.issuedAt,
            summary: result.certificate.summary,
            certificate: result.certificate.certificate
          }
        });
      }

      const portalReturnMatch = pathname.match(/^\/api\/portal\/return-shipment\/([^/]+)$/);
      if (method === 'POST' && portalReturnMatch) {
        const ctx = resolvePortalContext(req, urlObj, true);
        const assetId = decodeURIComponent(portalReturnMatch[1]);
        const body = await readJsonBody(req);
        const offCase = (state.offboardingCases || []).find(
          (c) => c.employeeId === ctx.employee.id && c.status !== 'CLOSED_VERIFIED'
        );
        if (!offCase) {
          return sendJson(res, 404, { error: 'No active offboarding return case for this employee', code: 'OFFBOARDING_NOT_FOUND' });
        }
        const updated = recordReturnShipment(state, offCase.id, assetId, body, ctx.employee.email);
        saveState();
        await emitEvent('offboarding.shipment_recorded', {
          caseId: updated.id,
          assetId,
          employeeEmail: ctx.employee.email,
          carrier: body.carrier,
          trackingNumber: body.trackingNumber
        });
        const asset = state.assets.find((a) => a.id === assetId);
        return sendJson(res, 200, {
          caseStatus: updated.status,
          asset: buildZeroLeakagePortalAsset(asset, updated)
        });
      }

      // --- AUTHENTICATED API ROUTES ---
      if (pathname.startsWith('/api/')) {
        const auth = authenticateApiKey(req);

        if (method === 'GET' && pathname === '/api/events') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          return sseHub.subscribe(res);
        }

        if (method === 'GET' && pathname === '/api/dashboard') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          const summary = computeFleetSummary(state);
          const chain = verifyAuditChain(state.auditLog || []);
          return sendJson(res, 200, {
            workspace: state.workspace,
            policy: getCompliancePolicy(state),
            summary,
            auditChain: chain,
            lastSweepAt: state.lastSweepAt,
            activeSigningKid: state.activeSigningKid,
            activeVaultKid: state.activeVaultKid,
            role: auth.role
          });
        }

        // --- EMPLOYEES ---
        if (method === 'GET' && pathname === '/api/employees') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          const list = (state.employees || []).map((e) => {
            const held = (state.assets || []).filter((a) => a.assignedToEmployeeId === e.id && a.status !== 'RETIRED');
            return { ...e, assignedAssetCount: held.length };
          });
          return sendJson(res, 200, { employees: list });
        }

        if (method === 'POST' && pathname === '/api/employees') {
          requireRoles(auth, ['admin', 'it_ops', 'hr_ops']);
          const body = await readJsonBody(req);
          const name = String(body.name || '').trim();
          const email = String(body.email || '').trim().toLowerCase();
          if (!name || !email || !email.includes('@')) {
            return sendJson(res, 400, { error: 'Valid name and email are required', code: 'INVALID_EMPLOYEE' });
          }
          if ((state.employees || []).some((e) => e.email.toLowerCase() === email)) {
            return sendJson(res, 409, { error: `Employee with email ${email} already exists`, code: 'DUPLICATE_EMPLOYEE' });
          }
          const nowIso = new Date().toISOString();
          const emp = {
            id: randomId('emp'),
            name,
            email,
            department: String(body.department || 'Engineering').trim(),
            title: String(body.title || 'Team Member').trim(),
            location: String(body.location || 'Remote').trim(),
            status: 'ACTIVE',
            hiredAt: body.hiredAt || nowIso.slice(0, 10),
            terminationDate: null,
            createdAt: nowIso,
            updatedAt: nowIso
          };
          state.employees.push(emp);
          appendAudit(state, 'employee.created', auth.actor, 'employee', emp.id, { name, email, department: emp.department });
          saveState();
          await emitEvent('employee.created', { employeeId: emp.id, email: emp.email });
          return sendJson(res, 201, { employee: emp });
        }

        // --- ASSETS ---
        if (method === 'GET' && pathname === '/api/assets') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          const policy = getCompliancePolicy(state);
          const statusFilter = urlObj.searchParams.get('status');
          const categoryFilter = urlObj.searchParams.get('category');
          const complianceFilter = urlObj.searchParams.get('compliance');
          const search = (urlObj.searchParams.get('q') || '').trim().toLowerCase();

          let items = (state.assets || []).map((a) => enrichAssetView(a, (asset, now) => evaluateAssetCompliance(asset, policy, now)));
          if (statusFilter) items = items.filter((a) => a.status === statusFilter.toUpperCase());
          if (categoryFilter) items = items.filter((a) => a.category === categoryFilter.toUpperCase());
          if (complianceFilter) items = items.filter((a) => a.compliance?.status === complianceFilter.toUpperCase());
          if (search) {
            items = items.filter((a) =>
              `${a.assetTag} ${a.serialNumber} ${a.manufacturer} ${a.model} ${a.assignedToName || ''} ${a.assignedToEmail || ''}`
                .toLowerCase()
                .includes(search)
            );
          }
          return sendJson(res, 200, { assets: items, total: items.length });
        }

        if (method === 'POST' && pathname === '/api/assets') {
          requireRoles(auth, ['admin', 'it_ops']);
          const body = await readJsonBody(req);
          const asset = createAsset(state, body, auth.actor);
          saveState();
          await emitEvent('asset.created', { assetId: asset.id, assetTag: asset.assetTag, serialNumber: asset.serialNumber });
          return sendJson(res, 201, { asset: enrichAssetView(asset, (a) => evaluateAssetCompliance(a, getCompliancePolicy(state))) });
        }

        const assetDetailMatch = pathname.match(/^\/api\/assets\/([^/]+)$/);
        if (method === 'GET' && assetDetailMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          const asset = (state.assets || []).find((a) => a.id === decodeURIComponent(assetDetailMatch[1]));
          if (!asset) return sendJson(res, 404, { error: 'Asset not found', code: 'ASSET_NOT_FOUND' });
          return sendJson(res, 200, { asset: enrichAssetView(asset, (a) => evaluateAssetCompliance(a, getCompliancePolicy(state))) });
        }

        const assetAssignMatch = pathname.match(/^\/api\/assets\/([^/]+)\/assign$/);
        if (method === 'POST' && assetAssignMatch) {
          requireRoles(auth, ['admin', 'it_ops']);
          const body = await readJsonBody(req);
          const asset = assignAsset(state, decodeURIComponent(assetAssignMatch[1]), body, auth.actor);
          saveState();
          await emitEvent('asset.assigned', { assetId: asset.id, assetTag: asset.assetTag, employeeEmail: asset.assignedToEmail, status: asset.status });
          return sendJson(res, 200, { asset: enrichAssetView(asset, (a) => evaluateAssetCompliance(a, getCompliancePolicy(state))) });
        }

        const assetPostureMatch = pathname.match(/^\/api\/assets\/([^/]+)\/posture$/);
        if (method === 'POST' && assetPostureMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead']);
          const body = await readJsonBody(req);
          const result = updateEndpointPosture(state, decodeURIComponent(assetPostureMatch[1]), body, auth.actor);
          saveState();
          await emitEvent('asset.compliance_updated', {
            assetId: result.asset.id,
            assetTag: result.asset.assetTag,
            complianceStatus: result.compliance.status,
            score: result.compliance.score
          });
          return sendJson(res, 200, { asset: enrichAssetView(result.asset, (a) => evaluateAssetCompliance(a, getCompliancePolicy(state))) });
        }

        const assetExceptionMatch = pathname.match(/^\/api\/assets\/([^/]+)\/exception$/);
        if (method === 'POST' && assetExceptionMatch) {
          requireRoles(auth, ['admin', 'security_lead']);
          const body = await readJsonBody(req);
          const asset = grantComplianceException(state, decodeURIComponent(assetExceptionMatch[1]), body, auth.actor);
          saveState();
          await emitEvent('asset.compliance_exception_granted', { assetId: asset.id, assetTag: asset.assetTag });
          return sendJson(res, 200, { asset: enrichAssetView(asset, (a) => evaluateAssetCompliance(a, getCompliancePolicy(state))) });
        }

        const assetWipeMatch = pathname.match(/^\/api\/assets\/([^/]+)\/wipe$/);
        if (method === 'POST' && assetWipeMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead']);
          const body = await readJsonBody(req);
          const result = certifyWipe(state, decodeURIComponent(assetWipeMatch[1]), body, auth.actor);
          syncWipeToOffboardingCases(state, result.asset.id, result.certificate.id);
          saveState();
          await emitEvent('asset.wiped', {
            assetId: result.asset.id,
            assetTag: result.asset.assetTag,
            certificateId: result.certificate.id,
            method: result.certificate.payload.method
          });
          return sendJson(res, 201, {
            asset: enrichAssetView(result.asset, (a) => evaluateAssetCompliance(a, getCompliancePolicy(state))),
            certificate: result.certificate,
            vaultItemId: result.vaultItemId
          });
        }

        const assetLostMatch = pathname.match(/^\/api\/assets\/([^/]+)\/lost-stolen$/);
        if (method === 'POST' && assetLostMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead']);
          const body = await readJsonBody(req);
          const asset = reportLostStolen(state, decodeURIComponent(assetLostMatch[1]), body, auth.actor);
          saveState();
          await emitEvent('asset.lost_stolen', {
            assetId: asset.id,
            assetTag: asset.assetTag,
            incidentType: asset.lostStolenReport.incidentType,
            bookValueAtLossCents: asset.lostStolenReport.bookValueAtLossCents
          });
          return sendJson(res, 200, { asset: enrichAssetView(asset, (a) => evaluateAssetCompliance(a, getCompliancePolicy(state))) });
        }

        const assetCustodyMatch = pathname.match(/^\/api\/assets\/([^/]+)\/custody$/);
        if (method === 'GET' && assetCustodyMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          const asset = (state.assets || []).find((a) => a.id === decodeURIComponent(assetCustodyMatch[1]));
          if (!asset) return sendJson(res, 404, { error: 'Asset not found', code: 'ASSET_NOT_FOUND' });
          return sendJson(res, 200, { assetId: asset.id, assetTag: asset.assetTag, custodyHistory: asset.custodyHistory || [] });
        }

        // --- OFFBOARDING ---
        if (method === 'GET' && pathname === '/api/offboarding') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          return sendJson(res, 200, { offboardingCases: state.offboardingCases || [] });
        }

        if (method === 'POST' && pathname === '/api/offboarding/start') {
          requireRoles(auth, ['admin', 'it_ops', 'hr_ops']);
          const body = await readJsonBody(req);
          const offCase = startOffboarding(state, body, auth.actor);
          saveState();
          await emitEvent('offboarding.started', {
            caseId: offCase.id,
            employeeEmail: offCase.employeeEmail,
            assetCount: offCase.items.length,
            atRiskBookValueCents: offCase.atRiskBookValueCents
          });
          return sendJson(res, 201, { offboardingCase: offCase });
        }

        const offShipMatch = pathname.match(/^\/api\/offboarding\/([^/]+)\/assets\/([^/]+)\/ship$/);
        if (method === 'POST' && offShipMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'hr_ops']);
          const body = await readJsonBody(req);
          const offCase = recordReturnShipment(state, decodeURIComponent(offShipMatch[1]), decodeURIComponent(offShipMatch[2]), body, auth.actor);
          saveState();
          await emitEvent('offboarding.shipment_recorded', { caseId: offCase.id, assetId: decodeURIComponent(offShipMatch[2]) });
          return sendJson(res, 200, { offboardingCase: offCase });
        }

        const offRecvMatch = pathname.match(/^\/api\/offboarding\/([^/]+)\/assets\/([^/]+)\/receive$/);
        if (method === 'POST' && offRecvMatch) {
          requireRoles(auth, ['admin', 'it_ops']);
          const body = await readJsonBody(req);
          const offCase = receiveReturnedAsset(state, decodeURIComponent(offRecvMatch[1]), decodeURIComponent(offRecvMatch[2]), body, auth.actor);
          saveState();
          await emitEvent('offboarding.asset_received', { caseId: offCase.id, assetId: decodeURIComponent(offRecvMatch[2]) });
          return sendJson(res, 200, { offboardingCase: offCase });
        }

        const offBuyoutMatch = pathname.match(/^\/api\/offboarding\/([^/]+)\/assets\/([^/]+)\/buyout$/);
        if (method === 'POST' && offBuyoutMatch) {
          requireRoles(auth, ['admin', 'security_lead']);
          const body = await readJsonBody(req);
          const offCase = approveEmployeeBuyout(state, decodeURIComponent(offBuyoutMatch[1]), decodeURIComponent(offBuyoutMatch[2]), body, auth.actor);
          saveState();
          await emitEvent('offboarding.buyout_approved', { caseId: offCase.id, assetId: decodeURIComponent(offBuyoutMatch[2]) });
          return sendJson(res, 200, { offboardingCase: offCase });
        }

        // --- COMPLIANCE POLICY & GOVERNANCE SWEEP ---
        if (method === 'GET' && pathname === '/api/compliance/policy') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          return sendJson(res, 200, { policy: getCompliancePolicy(state) });
        }

        if (method === 'PUT' && pathname === '/api/compliance/policy') {
          requireRoles(auth, ['admin', 'security_lead']);
          const body = await readJsonBody(req);
          state.compliancePolicy = {
            ...getCompliancePolicy(state),
            requireDiskEncryption: body.requireDiskEncryption !== undefined ? Boolean(body.requireDiskEncryption) : state.compliancePolicy.requireDiskEncryption,
            requireMdm: body.requireMdm !== undefined ? Boolean(body.requireMdm) : state.compliancePolicy.requireMdm,
            requireEdrForLaptops: body.requireEdrForLaptops !== undefined ? Boolean(body.requireEdrForLaptops) : state.compliancePolicy.requireEdrForLaptops,
            requireFirewallForLaptops: body.requireFirewallForLaptops !== undefined ? Boolean(body.requireFirewallForLaptops) : state.compliancePolicy.requireFirewallForLaptops,
            requireOsUpToDate: body.requireOsUpToDate !== undefined ? Boolean(body.requireOsUpToDate) : state.compliancePolicy.requireOsUpToDate,
            requireSignedHandover: body.requireSignedHandover !== undefined ? Boolean(body.requireSignedHandover) : state.compliancePolicy.requireSignedHandover,
            maxScreenLockSeconds: body.maxScreenLockSeconds !== undefined ? Math.max(30, Number(body.maxScreenLockSeconds)) : state.compliancePolicy.maxScreenLockSeconds,
            maxCheckinStaleDays: body.maxCheckinStaleDays !== undefined ? Math.max(1, Number(body.maxCheckinStaleDays)) : state.compliancePolicy.maxCheckinStaleDays
          };
          appendAudit(state, 'compliance.policy_updated', auth.actor, 'workspace', state.workspace.id, state.compliancePolicy);
          saveState();
          return sendJson(res, 200, { policy: state.compliancePolicy });
        }

        if (method === 'POST' && pathname === '/api/compliance/snapshot') {
          requireRoles(auth, ['admin', 'security_lead']);
          const cert = issueFleetComplianceCertificate(state, auth.actor);
          saveState();
          await emitEvent('compliance.snapshot_signed', { certificateId: cert.id, complianceRatePct: cert.payload.complianceRatePct });
          return sendJson(res, 201, { certificate: cert });
        }

        if (method === 'POST' && pathname === '/api/governance/sweep') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead']);
          const body = await readJsonBody(req);
          const nowMs = body.simulateNowIso ? Date.parse(body.simulateNowIso) : Date.now();
          const sweep = runGovernanceSweep(state, auth.actor, Number.isFinite(nowMs) ? nowMs : Date.now());
          saveState();
          if (sweep.alertsEmitted > 0) {
            await emitEvent('governance.sweep_alerts', sweep);
          }
          return sendJson(res, 200, { sweep });
        }

        // --- CERTIFICATES & JWKS ---
        if (method === 'GET' && pathname === '/api/certificates') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          return sendJson(res, 200, { certificates: state.certificates || [] });
        }

        const certHtmlMatch = pathname.match(/^\/api\/certificates\/([^/]+)\/html$/);
        if (method === 'GET' && certHtmlMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          const cert = (state.certificates || []).find((c) => c.id === decodeURIComponent(certHtmlMatch[1]));
          if (!cert) return sendJson(res, 404, { error: 'Certificate not found', code: 'CERT_NOT_FOUND' });
          return sendText(res, 200, 'text/html; charset=utf-8', renderCertificateHtml(cert, state.workspace?.name));
        }

        if (method === 'POST' && pathname === '/api/certificates/verify') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          const body = await readJsonBody(req);
          const result = verifyEd25519Certificate(body.certificate, state.signingKeys, body.expectedTyp || null);
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && pathname === '/api/jwks/rotate') {
          requireRoles(auth, ['admin']);
          const newKey = generateEd25519Keypair(randomId('afk'));
          state.signingKeys.unshift(newKey);
          state.activeSigningKid = newKey.kid;
          appendAudit(state, 'jwks.rotated', auth.actor, 'signing_key', newKey.kid, { totalKeys: state.signingKeys.length });
          saveState();
          await emitEvent('jwks.rotated', { activeSigningKid: newKey.kid, totalKeys: state.signingKeys.length });
          return sendJson(res, 201, {
            activeSigningKid: newKey.kid,
            totalKeys: state.signingKeys.length
          });
        }

        // --- AES-256-GCM ENCRYPTED EVIDENCE VAULT ---
        if (method === 'GET' && pathname === '/api/vault') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'observer']);
          const items = (state.vaultItems || []).map((v) => ({
            id: v.id,
            assetId: v.assetId,
            assetTag: v.assetTag,
            kind: v.kind,
            title: v.title,
            kid: v.envelope?.kid,
            alg: v.envelope?.alg,
            sha256: v.sha256,
            createdBy: v.createdBy,
            createdAt: v.createdAt
          }));
          return sendJson(res, 200, { activeVaultKid: state.activeVaultKid, vaultItems: items });
        }

        if (method === 'POST' && pathname === '/api/vault') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead']);
          const body = await readJsonBody(req);
          const title = String(body.title || '').trim();
          const plaintext = String(body.plaintext || '');
          if (!title || !plaintext) {
            return sendJson(res, 400, { error: 'title and plaintext are required', code: 'INVALID_VAULT_ITEM' });
          }
          const asset = body.assetId ? (state.assets || []).find((a) => a.id === body.assetId) : null;
          const kind = String(body.kind || 'PURCHASE_INVOICE').toUpperCase();
          const itemId = randomId('vlt');
          const aadContext = `assetforge:vault:${itemId}:asset:${asset ? asset.id : 'WORKSPACE'}:${kind}`;
          const vaultKey = getActiveVaultKey(state);
          const envelope = encryptVaultBlob(plaintext, vaultKey, aadContext);
          const rec = {
            id: itemId,
            assetId: asset ? asset.id : null,
            assetTag: asset ? asset.assetTag : 'WORKSPACE',
            kind,
            title,
            aadContext,
            envelope,
            sha256: sha256Hex(plaintext),
            createdBy: auth.actor,
            createdAt: new Date().toISOString()
          };
          state.vaultItems.unshift(rec);
          appendAudit(state, 'vault.item_stored', auth.actor, 'vault_item', itemId, { kind, assetTag: rec.assetTag, kid: vaultKey.kid });
          saveState();
          return sendJson(res, 201, {
            vaultItem: {
              id: rec.id,
              assetId: rec.assetId,
              assetTag: rec.assetTag,
              kind: rec.kind,
              title: rec.title,
              kid: envelope.kid,
              alg: envelope.alg,
              sha256: rec.sha256,
              createdAt: rec.createdAt
            }
          });
        }

        const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
        if (method === 'POST' && vaultDecryptMatch) {
          requireRoles(auth, ['admin', 'security_lead']);
          const item = (state.vaultItems || []).find((v) => v.id === decodeURIComponent(vaultDecryptMatch[1]));
          if (!item) return sendJson(res, 404, { error: 'Vault item not found', code: 'VAULT_ITEM_NOT_FOUND' });
          const plaintext = decryptVaultBlob(item.envelope, state.vaultKeys, item.aadContext);
          appendAudit(state, 'vault.item_decrypted', auth.actor, 'vault_item', item.id, { assetTag: item.assetTag, kind: item.kind });
          saveState();
          return sendJson(res, 200, {
            id: item.id,
            title: item.title,
            kind: item.kind,
            assetTag: item.assetTag,
            kid: item.envelope.kid,
            plaintext
          });
        }

        if (method === 'POST' && pathname === '/api/vault/rotate-key') {
          requireRoles(auth, ['admin']);
          const newKey = generateVaultKey(randomId('afv'));
          state.vaultKeys.unshift(newKey);
          state.activeVaultKid = newKey.kid;
          let rewrapped = 0;
          for (const item of state.vaultItems || []) {
            const plain = decryptVaultBlob(item.envelope, state.vaultKeys, item.aadContext);
            item.envelope = encryptVaultBlob(plain, newKey, item.aadContext);
            rewrapped += 1;
          }
          appendAudit(state, 'vault.key_rotated', auth.actor, 'vault_key', newKey.kid, { rewrappedItems: rewrapped });
          saveState();
          return sendJson(res, 201, { activeVaultKid: newKey.kid, rewrappedItems: rewrapped });
        }

        // --- PORTAL LINKS MANAGEMENT ---
        if (method === 'GET' && pathname === '/api/portal-links') {
          requireRoles(auth, ['admin', 'it_ops', 'hr_ops', 'security_lead', 'observer']);
          const links = (state.portalLinks || []).map((l) => ({
            id: l.id,
            jti: l.jti,
            employeeId: l.employeeId,
            employeeName: l.employeeName,
            employeeEmail: l.employeeEmail,
            pinProtected: Boolean(l.pinHash),
            expiresAt: l.expiresAt,
            revokedAt: l.revokedAt,
            createdBy: l.createdBy,
            createdAt: l.createdAt
          }));
          return sendJson(res, 200, { portalLinks: links });
        }

        if (method === 'POST' && pathname === '/api/portal-links') {
          requireRoles(auth, ['admin', 'it_ops', 'hr_ops']);
          const body = await readJsonBody(req);
          const employee = (state.employees || []).find(
            (e) => e.id === body.employeeId || (body.employeeEmail && e.email.toLowerCase() === String(body.employeeEmail).toLowerCase())
          );
          if (!employee) return sendJson(res, 404, { error: 'Employee not found', code: 'EMPLOYEE_NOT_FOUND' });
          const ttlHours = Math.min(24 * 60, Math.max(1, Number(body.ttlHours || 24 * 14)));
          const signed = signToken({ employeeId: employee.id, employeeEmail: employee.email }, state.portalSecret, ttlHours * 3600, 'AFEP1');
          const pin = body.pin ? String(body.pin).trim() : '';
          const linkRec = {
            id: randomId('plk'),
            jti: signed.payload.jti,
            employeeId: employee.id,
            employeeName: employee.name,
            employeeEmail: employee.email,
            pinHash: pin ? hashPin(pin) : null,
            expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
            revokedAt: null,
            createdBy: auth.actor,
            createdAt: new Date().toISOString()
          };
          state.portalLinks.unshift(linkRec);
          appendAudit(state, 'portal_link.created', auth.actor, 'employee', employee.id, {
            linkId: linkRec.id,
            pinProtected: Boolean(pin),
            expiresAt: linkRec.expiresAt
          });
          saveState();
          return sendJson(res, 201, {
            portalLink: {
              id: linkRec.id,
              jti: linkRec.jti,
              employeeId: employee.id,
              employeeName: employee.name,
              employeeEmail: employee.email,
              pinProtected: Boolean(pin),
              expiresAt: linkRec.expiresAt,
              token: signed.token,
              portalUrl: `/portal.html?token=${encodeURIComponent(signed.token)}`
            }
          });
        }

        const revokeLinkMatch = pathname.match(/^\/api\/portal-links\/([^/]+)\/revoke$/);
        if (method === 'POST' && revokeLinkMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'hr_ops', 'security_lead']);
          const link = (state.portalLinks || []).find((l) => l.id === decodeURIComponent(revokeLinkMatch[1]));
          if (!link) return sendJson(res, 404, { error: 'Portal link not found', code: 'PORTAL_LINK_NOT_FOUND' });
          link.revokedAt = new Date().toISOString();
          if (!state.revokedJtis.includes(link.jti)) {
            state.revokedJtis.push(link.jti);
          }
          appendAudit(state, 'portal_link.revoked', auth.actor, 'portal_link', link.id, { jti: link.jti });
          saveState();
          return sendJson(res, 200, { revoked: true, id: link.id, jti: link.jti });
        }

        // --- API KEYS ---
        if (method === 'GET' && pathname === '/api/keys') {
          requireRoles(auth, ['admin']);
          const keys = (state.apiKeys || []).map((k) => ({
            id: k.id,
            label: k.label,
            role: k.role,
            prefix: k.prefix,
            active: k.active,
            createdAt: k.createdAt
          }));
          return sendJson(res, 200, { apiKeys: keys });
        }

        if (method === 'POST' && pathname === '/api/keys') {
          requireRoles(auth, ['admin']);
          const body = await readJsonBody(req);
          const role = String(body.role || 'it_ops');
          if (!['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer'].includes(role)) {
            return sendJson(res, 400, { error: 'Invalid role', code: 'INVALID_ROLE' });
          }
          const gen = generateApiKey(role);
          const rec = {
            id: randomId('key'),
            label: String(body.label || `${role} key`).trim(),
            role: gen.role,
            prefix: gen.prefix,
            hash: gen.hash,
            active: true,
            createdAt: new Date().toISOString()
          };
          state.apiKeys.unshift(rec);
          appendAudit(state, 'api_key.created', auth.actor, 'api_key', rec.id, { role: rec.role, prefix: rec.prefix });
          saveState();
          return sendJson(res, 201, { apiKey: { ...rec, hash: undefined, rawKey: gen.raw } });
        }

        const keyDelMatch = pathname.match(/^\/api\/keys\/([^/]+)$/);
        if (method === 'DELETE' && keyDelMatch) {
          requireRoles(auth, ['admin']);
          const rec = (state.apiKeys || []).find((k) => k.id === decodeURIComponent(keyDelMatch[1]));
          if (!rec) return sendJson(res, 404, { error: 'API key not found', code: 'KEY_NOT_FOUND' });
          rec.active = false;
          appendAudit(state, 'api_key.revoked', auth.actor, 'api_key', rec.id, { prefix: rec.prefix });
          saveState();
          return sendJson(res, 200, { revoked: true, id: rec.id });
        }

        // --- WEBHOOKS ---
        if (method === 'GET' && pathname === '/api/webhooks') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'observer']);
          const hooks = (state.webhooks || []).map((w) => ({
            id: w.id,
            url: w.url,
            events: w.events,
            active: w.active,
            hasSecondarySecret: Boolean(w.secondarySecret),
            lastDeliveryAt: w.lastDeliveryAt,
            lastStatus: w.lastStatus,
            createdAt: w.createdAt
          }));
          return sendJson(res, 200, { webhooks: hooks, deliveries: (state.webhookDeliveries || []).slice(0, 30) });
        }

        if (method === 'POST' && pathname === '/api/webhooks') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead']);
          const body = await readJsonBody(req);
          const safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: allowLoopbackWebhooks });
          const secret = body.secret ? String(body.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;
          const wh = {
            id: randomId('wh'),
            url: safeUrl,
            secret,
            secondarySecret: null,
            events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ['*'],
            active: true,
            lastDeliveryAt: null,
            lastStatus: null,
            createdAt: new Date().toISOString()
          };
          state.webhooks.unshift(wh);
          appendAudit(state, 'webhook.created', auth.actor, 'webhook', wh.id, { url: safeUrl, events: wh.events });
          saveState();
          return sendJson(res, 201, { webhook: { ...wh } });
        }

        const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
        if (method === 'POST' && whRotateMatch) {
          requireRoles(auth, ['admin']);
          const wh = (state.webhooks || []).find((w) => w.id === decodeURIComponent(whRotateMatch[1]));
          if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
          wh.secondarySecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
          appendAudit(state, 'webhook.secret_rotated', auth.actor, 'webhook', wh.id, { url: wh.url });
          saveState();
          return sendJson(res, 200, { id: wh.id, secret: wh.secret, secondarySecret: wh.secondarySecret });
        }

        const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
        if (method === 'POST' && whTestMatch) {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead']);
          const wh = (state.webhooks || []).find((w) => w.id === decodeURIComponent(whTestMatch[1]));
          if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
          const delivery = await webhookEngine.deliverOne(wh, 'webhook.ping', { workspace: state.workspace?.name, message: 'AssetForge test event' });
          state.webhookDeliveries.unshift(delivery);
          wh.lastDeliveryAt = delivery.createdAt;
          wh.lastStatus = delivery.ok ? 'DELIVERED' : 'FAILED';
          saveState();
          return sendJson(res, 200, { delivery });
        }

        const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
        if (method === 'DELETE' && whDelMatch) {
          requireRoles(auth, ['admin']);
          const idx = (state.webhooks || []).findIndex((w) => w.id === decodeURIComponent(whDelMatch[1]));
          if (idx === -1) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
          const [removed] = state.webhooks.splice(idx, 1);
          appendAudit(state, 'webhook.deleted', auth.actor, 'webhook', removed.id, { url: removed.url });
          saveState();
          return sendJson(res, 200, { deleted: true, id: removed.id });
        }

        // --- AUDIT & EXPORTS ---
        if (method === 'GET' && pathname === '/api/audit') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit') || 100)));
          const entries = [...(state.auditLog || [])].reverse().slice(0, limit);
          return sendJson(res, 200, { auditLog: entries, total: (state.auditLog || []).length });
        }

        if (method === 'GET' && pathname === '/api/audit/verify') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          return sendJson(res, 200, verifyAuditChain(state.auditLog || []));
        }

        if (method === 'GET' && pathname === '/api/exports/assets.csv') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          return sendText(res, 200, 'text/csv; charset=utf-8', exportAssetsCsv(state), {
            'Content-Disposition': 'attachment; filename="assetforge-assets.csv"'
          });
        }

        if (method === 'GET' && pathname === '/api/exports/offboarding.csv') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          return sendText(res, 200, 'text/csv; charset=utf-8', exportOffboardingCsv(state), {
            'Content-Disposition': 'attachment; filename="assetforge-offboarding.csv"'
          });
        }

        if (method === 'GET' && pathname === '/api/exports/audit.csv') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'hr_ops', 'observer']);
          return sendText(res, 200, 'text/csv; charset=utf-8', exportAuditCsv(state), {
            'Content-Disposition': 'attachment; filename="assetforge-audit.csv"'
          });
        }

        if (method === 'GET' && pathname === '/api/exports/soc2-pack.html') {
          requireRoles(auth, ['admin', 'it_ops', 'security_lead', 'observer']);
          return sendText(res, 200, 'text/html; charset=utf-8', renderAuditPackHtml(state));
        }

        if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
          requireRoles(auth, ['admin', 'security_lead']);
          return sendJson(res, 200, buildForensicBundle(state));
        }

        return sendJson(res, 404, { error: 'API route not found', code: 'NOT_FOUND' });
      }

      // --- STATIC ASSETS ---
      const requested = pathname === '/' ? '/index.html' : pathname;
      const safeRel = path.normalize(requested).replace(/^(\.\.(\/|\\|$))+/, '');
      const fullPath = path.join(publicDir, safeRel);
      if (!fullPath.startsWith(publicDir) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
        return sendJson(res, 404, { error: 'Not found' });
      }
      const ext = path.extname(fullPath).toLowerCase();
      setSecurityHeaders(res, false, false);
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      return res.end(fs.readFileSync(fullPath));
    } catch (err) {
      const statusCode = err.statusCode || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 400 : 500);
      const code = err.code || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 'SSRF_BLOCKED' : 'INTERNAL_ERROR');
      return sendJson(res, statusCode, { error: err.message || 'Internal Server Error', code });
    }
  });

  return {
    server,
    state,
    store,
    sseHub,
    DEMO_KEYS,
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    }
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3636);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.server.listen(port, host, () => {
    console.log(`AssetForge server running at http://${host}:${port}`);
    console.log(`Demo Admin Key: ${DEMO_KEYS.admin}`);
  });
}

module.exports = { createApp, DEMO_KEYS };
