'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { DmarcStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  randomId,
  sanitizeObject,
  normalizeDomain,
  isValidDomain,
  hashPin,
  verifyPin,
  signToken,
  verifyToken,
  verifyEd25519Certificate,
  buildJwks
} = require('./security');
const { ingestRuaReport, aggregateDomainTelemetry, ingestRufSample } = require('./rua-engine');
const { analyzeSpfRecord, flattenSpfRecord } = require('./spf-engine');
const {
  evaluateDomainPosture,
  promoteDmarcPolicy,
  requestDkimRotation,
  approveDkimRotation,
  inspectDkimPublicKey
} = require('./policy-engine');
const {
  buildPortfolioSummary,
  issuePortfolioPostureCertificate,
  runDeliverabilitySweep
} = require('./radar-engine');
const { storeVaultDocument, revealVaultDocument, rotateVaultKey } = require('./vault-engine');
const { registerWebhook, rotateWebhookSecret, dispatchWebhookEvent } = require('./webhook-engine');
const {
  exportDomainsCsv,
  exportRuaSendersCsv,
  exportDkimCsv,
  exportAuditCsv,
  exportDomainBindZone,
  exportExecutivePackHtml,
  exportPrometheusMetrics
} = require('./exporters');
const { seedDemoData } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const ROLE_WEIGHT = {
  observer: 1,
  auditor: 2,
  dns_operator: 3,
  security_engineer: 4,
  deliverability_lead: 5,
  admin: 6
};

function setSecurityHeaders(res, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  if (!isWidget) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
  } else {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
}

function sendJson(res, status, data, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': contentType, ...extraHeaders });
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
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

function requireRole(auth, allowedRoles) {
  if (!auth) {
    const err = new Error('Authentication required (provide X-API-Key or Bearer token)');
    err.status = 401;
    err.code = 'AUTH_REQUIRED';
    throw err;
  }
  if (!allowedRoles.includes(auth.role)) {
    const err = new Error(`Role "${auth.role}" is not permitted for this operation (requires: ${allowedRoles.join(', ')})`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function createApp(options = {}) {
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : path.join(__dirname, '..', 'data', 'dmarcforge-state.json');
  const allowLocalTestWebhooks = Boolean(options.allowLocalTestWebhooks);
  const store = new DmarcStore(dataFile);
  const sseHub = new SseHub();

  let seedInfo = { seeded: false };
  if (options.seedDemo !== false) {
    seedInfo = seedDemoData(store);
  }

  function findDomainByIdOrName(idOrName) {
    const target = String(idOrName || '').trim();
    const norm = normalizeDomain(target);
    return store.state.domains.find((d) => d.id === target || d.domain === norm) || null;
  }

  function authenticateRequest(req) {
    const apiKeyHeader = req.headers['x-api-key'];
    const authHeader = req.headers.authorization || '';
    let rawKey = null;
    if (apiKeyHeader) {
      rawKey = String(apiKeyHeader).trim();
    } else if (authHeader.toLowerCase().startsWith('bearer ')) {
      rawKey = authHeader.slice(7).trim();
    }
    if (!rawKey) return null;
    const keyRec = store.authenticateApiKey(rawKey);
    if (!keyRec) return null;
    const actorEmail = req.headers['x-actor-email']
      ? String(req.headers['x-actor-email']).trim()
      : `${keyRec.role}@${store.state.workspace.id}.local`;
    return {
      keyId: keyRec.id,
      role: keyRec.role,
      label: keyRec.label,
      actorEmail,
      weight: ROLE_WEIGHT[keyRec.role] || 0
    };
  }

  function serveStatic(req, res, pathname) {
    const rel = pathname === '/' ? '/index.html'
      : pathname === '/portal' ? '/portal.html'
        : pathname;
    const safePath = path.normalize(rel).replace(/^(\.\.(\/|\\|$))+/, '');
    const fullPath = path.join(PUBLIC_DIR, safePath);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
      return false;
    }
    const ext = path.extname(fullPath);
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const isWidget = safePath.endsWith('widget.js');
    setSecurityHeaders(res, isWidget);
    res.writeHead(200, { 'Content-Type': mime });
    fs.createReadStream(fullPath).pipe(res);
    return true;
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // Static assets & UI routes
      if (method === 'GET' && !pathname.startsWith('/api/') && !pathname.startsWith('/.well-known/') && pathname !== '/metrics') {
        if (serveStatic(req, res, pathname)) return;
      }

      // Public Health & JWKS
      if (method === 'GET' && pathname === '/api/v1/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'dmarcforge',
          version: '1.0.0',
          workspace: store.state.workspace.name,
          domains: store.state.domains.length,
          ruaReports: store.state.ruaReports.length,
          activeKid: store.state.signingKeys.activeKid,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && (pathname === '/.well-known/jwks.json' || pathname === '/api/v1/jwks')) {
        return sendJson(res, 200, buildJwks(store.state.signingKeys.keys));
      }

      // Public Trust Badge API (Zero-Leakage for Widget)
      const badgeMatch = /^\/api\/v1\/public\/badge\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && badgeMatch) {
        const domObj = findDomainByIdOrName(decodeURIComponent(badgeMatch[1]));
        if (!domObj) {
          return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' }, { 'Access-Control-Allow-Origin': '*' });
        }
        const posture = await evaluateDomainPosture(store, domObj);
        return sendJson(res, 200, {
          domain: posture.domain,
          score: posture.score,
          grade: posture.grade,
          dmarcPolicy: posture.dmarc.policy,
          dmarcPct: posture.dmarc.pct,
          spfStatus: posture.spf.permError ? 'PERMERROR' : 'PASS',
          spfLookups: posture.spf.dnsLookups,
          bulkSenderCompliant: posture.googleYahooBulkSender.compliant,
          bimiReady: posture.bimi.ready,
          mtaStsEnforced: posture.mtaSts.enforced,
          verifiedAt: posture.evaluatedAt
        }, { 'Access-Control-Allow-Origin': '*' });
      }

      // Public Zero-Leakage Client Deliverability Portal (PIN-Gated DMCP1 Token)
      if (method === 'POST' && pathname === '/api/v1/portal/unlock') {
        const body = await readJsonBody(req);
        const tokenCheck = verifyToken(
          body.token,
          store.state.workspace.portalSigningSecret,
          store.state.revokedJtis,
          'DMCP1'
        );
        if (!tokenCheck.valid) {
          return sendJson(res, 401, { error: tokenCheck.error, code: tokenCheck.code });
        }
        const portal = store.state.portals.find((p) => p.id === tokenCheck.payload.portalId);
        if (!portal || portal.revoked) {
          return sendJson(res, 401, { error: 'Portal link has been revoked', code: 'PORTAL_REVOKED' });
        }
        if (!verifyPin(body.pin, portal.pinHash)) {
          return sendJson(res, 403, { error: 'Invalid portal PIN', code: 'PORTAL_PIN_INVALID' });
        }
        const domObj = findDomainByIdOrName(portal.domainId || portal.domain);
        if (!domObj) {
          return sendJson(res, 404, { error: 'Assigned domain not found', code: 'DOMAIN_NOT_FOUND' });
        }
        const posture = await evaluateDomainPosture(store, domObj);
        const dnsZone = await exportDomainBindZone(store, domObj);
        const latestCert = store.state.certificates
          .filter((c) => c.domain === domObj.domain)
          .slice(-1)[0] || null;

        store.appendAudit({
          action: 'portal.unlocked',
          actor: portal.recipientEmail || 'client-portal',
          role: 'external_client',
          resourceType: 'portal',
          resourceId: portal.id,
          details: { domain: domObj.domain }
        });

        // Strict Zero-Leakage projection: ONLY this single domain's posture & DNS fix guide
        return sendJson(res, 200, {
          portalId: portal.id,
          clientName: portal.clientName,
          domain: posture.domain,
          score: posture.score,
          grade: posture.grade,
          gateDecision: posture.gateDecision,
          blockers: posture.blockers,
          nextRecommendedPolicy: posture.nextRecommendedPolicy,
          googleYahooBulkSender: posture.googleYahooBulkSender,
          dmarc: posture.dmarc,
          spf: {
            rawRecord: posture.spf.rawRecord,
            dnsLookups: posture.spf.dnsLookups,
            maxAllowedLookups: posture.spf.maxAllowedLookups,
            permError: posture.spf.permError,
            issues: posture.spf.issues
          },
          dkim: posture.dkim,
          telemetry: posture.telemetry,
          bimi: posture.bimi,
          mtaSts: posture.mtaSts,
          dnsZoneBlueprint: dnsZone,
          latestCertificate: latestCert ? { id: latestCert.id, certType: latestCert.certType, token: latestCert.token, issuedAt: latestCert.issuedAt } : null
        });
      }

      // Public Offline Certificate Verifier Endpoint
      if (method === 'POST' && pathname === '/api/v1/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = buildJwks(store.state.signingKeys.keys);
        const result = verifyEd25519Certificate(body.token, jwks, body.expectedType || null);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Prometheus metrics (authenticated or observer+)
      if (method === 'GET' && pathname === '/metrics') {
        const auth = authenticateRequest(req);
        requireRole(auth, ['admin', 'deliverability_lead', 'security_engineer', 'dns_operator', 'auditor', 'observer']);
        const text = await exportPrometheusMetrics(store);
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', text);
      }

      // SSE Stream (supports query ?apiKey=... for browser EventSource)
      if (method === 'GET' && pathname === '/api/v1/events/stream') {
        const qKey = parsedUrl.searchParams.get('apiKey');
        if (qKey && !req.headers['x-api-key']) req.headers['x-api-key'] = qKey;
        const auth = authenticateRequest(req);
        requireRole(auth, ['admin', 'deliverability_lead', 'security_engineer', 'dns_operator', 'auditor', 'observer']);
        sseHub.addClient(res);
        return;
      }

      // All remaining /api/v1/* endpoints require authentication
      const auth = authenticateRequest(req);
      const ALL_ROLES = ['admin', 'deliverability_lead', 'security_engineer', 'dns_operator', 'auditor', 'observer'];
      const OPS_ROLES = ['admin', 'deliverability_lead', 'security_engineer', 'dns_operator'];
      const LEAD_SEC_ROLES = ['admin', 'deliverability_lead', 'security_engineer'];

      // 1. Portfolio Summary & Dashboard
      if (method === 'GET' && pathname === '/api/v1/summary') {
        requireRole(auth, ALL_ROLES);
        const asOfDate = parsedUrl.searchParams.get('asOfDate') || null;
        const summary = await buildPortfolioSummary(store, { asOfDate });
        return sendJson(res, 200, summary);
      }

      if (method === 'POST' && pathname === '/api/v1/posture/certificate') {
        requireRole(auth, LEAD_SEC_ROLES);
        const result = await issuePortfolioPostureCertificate(store, auth.actorEmail);
        sseHub.broadcast('posture.certificate.issued', { certId: result.certificate.certId, grade: result.summary.portfolioGrade });
        return sendJson(res, 201, result);
      }

      // 2. Domains CRUD + Posture + DNS Zone
      if (method === 'GET' && pathname === '/api/v1/domains') {
        requireRole(auth, ALL_ROLES);
        const summary = await buildPortfolioSummary(store);
        return sendJson(res, 200, { domains: summary.domains });
      }

      if (method === 'POST' && pathname === '/api/v1/domains') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const domain = normalizeDomain(body.domain);
        if (!isValidDomain(domain)) {
          return sendJson(res, 400, { error: 'Invalid domain name format', code: 'DOMAIN_INVALID' });
        }
        if (store.state.domains.some((d) => d.domain === domain)) {
          return sendJson(res, 409, { error: `Domain "${domain}" is already registered`, code: 'DOMAIN_DUPLICATE' });
        }
        const domObj = {
          id: randomId('dom'),
          domain,
          clientName: String(body.clientName || domain),
          ownerEmail: String(body.ownerEmail || auth.actorEmail),
          spfRecord: String(body.spfRecord || 'v=spf1 ~all'),
          dmarcRecord: String(body.dmarcRecord || `v=DMARC1; p=none; adkim=r; aspf=r; rua=mailto:dmarc-rua@${domain};`),
          bimiRecord: body.bimiRecord ? String(body.bimiRecord) : null,
          mtaStsPolicy: body.mtaStsPolicy || null,
          tlsRptRecord: body.tlsRptRecord ? String(body.tlsRptRecord) : null,
          authorizedSenders: Array.isArray(body.authorizedSenders) ? body.authorizedSenders.map(String) : ['Google Workspace'],
          status: 'MONITORING',
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        store.state.domains.push(domObj);
        store.appendAudit({
          action: 'domain.created',
          actor: auth.actorEmail,
          role: auth.role,
          resourceType: 'domain',
          resourceId: domObj.id,
          details: { domain: domObj.domain, clientName: domObj.clientName }
        });
        store.save();
        const posture = await evaluateDomainPosture(store, domObj);
        sseHub.broadcast('domain.created', { domain: domObj.domain, score: posture.score });
        return sendJson(res, 201, { domain: domObj, posture });
      }

      const domSingleMatch = /^\/api\/v1\/domains\/([^/]+)$/.exec(pathname);
      if (domSingleMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const domObj = findDomainByIdOrName(decodeURIComponent(domSingleMatch[1]));
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const posture = await evaluateDomainPosture(store, domObj);
        return sendJson(res, 200, { domain: domObj, posture });
      }

      if (domSingleMatch && method === 'PATCH') {
        requireRole(auth, OPS_ROLES);
        const domObj = findDomainByIdOrName(decodeURIComponent(domSingleMatch[1]));
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const body = await readJsonBody(req);
        if (body.clientName !== undefined) domObj.clientName = String(body.clientName);
        if (body.ownerEmail !== undefined) domObj.ownerEmail = String(body.ownerEmail);
        if (body.spfRecord !== undefined) domObj.spfRecord = String(body.spfRecord);
        if (body.dmarcRecord !== undefined) domObj.dmarcRecord = String(body.dmarcRecord);
        if (body.bimiRecord !== undefined) domObj.bimiRecord = body.bimiRecord ? String(body.bimiRecord) : null;
        if (body.mtaStsPolicy !== undefined) domObj.mtaStsPolicy = body.mtaStsPolicy;
        if (body.tlsRptRecord !== undefined) domObj.tlsRptRecord = body.tlsRptRecord ? String(body.tlsRptRecord) : null;
        if (Array.isArray(body.authorizedSenders)) domObj.authorizedSenders = body.authorizedSenders.map(String);
        domObj.updatedAt = new Date().toISOString();

        store.appendAudit({
          action: 'domain.updated',
          actor: auth.actorEmail,
          role: auth.role,
          resourceType: 'domain',
          resourceId: domObj.id,
          details: { domain: domObj.domain }
        });
        store.save();
        const posture = await evaluateDomainPosture(store, domObj);
        sseHub.broadcast('domain.updated', { domain: domObj.domain, score: posture.score });
        return sendJson(res, 200, { domain: domObj, posture });
      }

      // 3. Domain SPF Analysis & Automated Flattening Guard
      const spfAnalyzeMatch = /^\/api\/v1\/domains\/([^/]+)\/spf\/analyze$/.exec(pathname);
      if (spfAnalyzeMatch && method === 'POST') {
        requireRole(auth, ALL_ROLES);
        const domObj = findDomainByIdOrName(decodeURIComponent(spfAnalyzeMatch[1]));
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const body = await readJsonBody(req);
        const recordToTest = body.spfRecord || domObj.spfRecord;
        const mergedDns = { ...(store.state.dnsDirectory || {}), ...(body.dnsOverrides || {}) };
        const analysis = await analyzeSpfRecord(domObj.domain, recordToTest, {
          dnsDirectory: mergedDns,
          allowLiveDns: Boolean(body.allowLiveDns)
        });
        return sendJson(res, 200, analysis);
      }

      const spfFlattenMatch = /^\/api\/v1\/domains\/([^/]+)\/spf\/flatten$/.exec(pathname);
      if (spfFlattenMatch && method === 'POST') {
        requireRole(auth, OPS_ROLES);
        const domObj = findDomainByIdOrName(decodeURIComponent(spfFlattenMatch[1]));
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const body = await readJsonBody(req);
        const result = await flattenSpfRecord(store, domObj, {
          qualifier: body.qualifier || null,
          applyToDomain: Boolean(body.applyToDomain),
          actorEmail: auth.actorEmail
        });
        sseHub.broadcast('spf.flattened', { domain: domObj.domain, beforeLookups: result.before.dnsLookups, afterLookups: result.after.dnsLookups });
        await dispatchWebhookEvent(store, 'spf.flattened', {
          domain: domObj.domain,
          beforeLookups: result.before.dnsLookups,
          afterLookups: result.after.dnsLookups,
          appliedToDomain: result.appliedToDomain
        }, { allowLocalTestWebhooks });
        return sendJson(res, 200, result);
      }

      // Custom Workspace DNS Directory (for testing custom SPF includes / loops / client DNS overrides)
      if (method === 'PUT' && pathname === '/api/v1/dns-directory') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const domain = normalizeDomain(body.domain);
        if (!domain) return sendJson(res, 400, { error: 'domain is required', code: 'DNS_DOMAIN_REQUIRED' });
        store.state.dnsDirectory[domain] = {
          txt: Array.isArray(body.txt) ? body.txt.map(String) : (body.spf ? [String(body.spf)] : []),
          a: Array.isArray(body.a) ? body.a.map(String) : [],
          mx: Array.isArray(body.mx) ? body.mx.map(String) : []
        };
        store.save();
        return sendJson(res, 200, { domain, entry: store.state.dnsDirectory[domain] });
      }

      // 4. Safe DMARC Policy Promotion Gate
      const promoteMatch = /^\/api\/v1\/domains\/([^/]+)\/dmarc\/promote$/.exec(pathname);
      if (promoteMatch && method === 'POST') {
        requireRole(auth, LEAD_SEC_ROLES);
        const domObj = findDomainByIdOrName(decodeURIComponent(promoteMatch[1]));
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const body = await readJsonBody(req);
        const result = await promoteDmarcPolicy(store, domObj, body, {
          actorEmail: auth.actorEmail,
          actorRole: auth.role
        });
        sseHub.broadcast('dmarc.policy.promoted', { domain: domObj.domain, newDmarcRecord: result.newDmarcRecord });
        await dispatchWebhookEvent(store, 'dmarc.policy.promoted', {
          domain: domObj.domain,
          newDmarcRecord: result.newDmarcRecord,
          certId: result.certificate.certId
        }, { allowLocalTestWebhooks });
        return sendJson(res, 200, result);
      }

      // 5. Domain DNS Zone Blueprint Export
      const zoneMatch = /^\/api\/v1\/domains\/([^/]+)\/dns-zone$/.exec(pathname);
      if (zoneMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const domObj = findDomainByIdOrName(decodeURIComponent(zoneMatch[1]));
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const zoneText = await exportDomainBindZone(store, domObj);
        return sendText(res, 200, 'text/plain; charset=utf-8', zoneText, {
          'Content-Disposition': `attachment; filename="${domObj.domain}-dns-zone.txt"`
        });
      }

      // 6. CI/CD & Sending Deliverability Gate (ALLOW / BLOCK)
      const gateMatch = /^\/api\/v1\/gate\/([^/]+)$/.exec(pathname);
      if (gateMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const domObj = findDomainByIdOrName(decodeURIComponent(gateMatch[1]));
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const minScore = Number(parsedUrl.searchParams.get('minScore') || 75);
        const requireEnforcement = parsedUrl.searchParams.get('requireEnforcement') === 'true';
        const posture = await evaluateDomainPosture(store, domObj);
        const blockers = [...posture.blockers];
        if (posture.score < minScore) {
          blockers.push(`SCORE_BELOW_MINIMUM (${posture.score} < ${minScore})`);
        }
        if (requireEnforcement && posture.dmarc.policy === 'none') {
          blockers.push('DMARC_ENFORCEMENT_REQUIRED (currently p=none)');
        }
        const decision = blockers.length === 0 ? 'ALLOW' : 'BLOCK';
        return sendJson(res, 200, {
          domain: posture.domain,
          decision,
          score: posture.score,
          grade: posture.grade,
          dmarcPolicy: posture.dmarc.policy,
          spfLookups: posture.spf.dnsLookups,
          spfPermError: posture.spf.permError,
          alignedPassRatePct: posture.telemetry.alignedPassRatePct,
          bulkSenderCompliant: posture.googleYahooBulkSender.compliant,
          blockers
        });
      }

      // 7. RUA XML/Gzip/Zip Ingestion & RUF Forensic Samples
      if (method === 'GET' && pathname === '/api/v1/rua/reports') {
        requireRole(auth, ALL_ROLES);
        const domFilter = parsedUrl.searchParams.get('domain');
        const list = domFilter
          ? store.state.ruaReports.filter((r) => r.domain === normalizeDomain(domFilter))
          : store.state.ruaReports;
        return sendJson(res, 200, { reports: list });
      }

      if (method === 'POST' && pathname === '/api/v1/rua/ingest') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const report = ingestRuaReport(store, body, auth.actorEmail);
        sseHub.broadcast('rua.report.ingested', {
          domain: report.domain,
          reportId: report.reportId,
          totalMessages: report.summary.totalMessages,
          spoofingMessages: report.summary.spoofingMessages
        });
        if (report.summary.spoofingMessages > 0) {
          await dispatchWebhookEvent(store, 'dmarc.spoofing.detected', {
            domain: report.domain,
            reportId: report.reportId,
            spoofingMessages: report.summary.spoofingMessages,
            spoofingRatePct: report.summary.spoofingRatePct
          }, { allowLocalTestWebhooks });
        }
        return sendJson(res, 201, { report });
      }

      const telemetryMatch = /^\/api\/v1\/domains\/([^/]+)\/telemetry$/.exec(pathname);
      if (telemetryMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const domObj = findDomainByIdOrName(decodeURIComponent(telemetryMatch[1]));
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const telemetry = aggregateDomainTelemetry(store, domObj.domain);
        return sendJson(res, 200, telemetry);
      }

      if (method === 'GET' && pathname === '/api/v1/ruf/samples') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { samples: store.state.rufSamples });
      }

      if (method === 'POST' && pathname === '/api/v1/ruf/ingest') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const sample = ingestRufSample(store, body, auth.actorEmail);
        sseHub.broadcast('ruf.sample.ingested', { domain: sample.domain, sourceIp: sample.sourceIp });
        return sendJson(res, 201, { sample });
      }

      // 8. DKIM Key Inventory & Dual-Control SoD Rotation Studio
      if (method === 'GET' && pathname === '/api/v1/dkim/keys') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, {
          keys: store.state.dkimKeys,
          rotations: store.state.dkimRotations
        });
      }

      if (method === 'POST' && pathname === '/api/v1/dkim/keys') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const domObj = findDomainByIdOrName(body.domain || body.domainId);
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const inspected = inspectDkimPublicKey(body.publicKeyRecord, body.keyBits);
        const keyRec = {
          id: randomId('dkim'),
          domain: domObj.domain,
          selector: String(body.selector || 's1'),
          provider: String(body.provider || 'Custom Mailer'),
          keyType: inspected.keyType,
          keyBits: inspected.keyBits || Number(body.keyBits || 2048),
          publicKeyRecord: String(body.publicKeyRecord || ''),
          status: 'ACTIVE',
          createdDate: body.createdDate || new Date().toISOString().slice(0, 10),
          createdAt: new Date().toISOString()
        };
        store.state.dkimKeys.push(keyRec);
        store.appendAudit({
          action: 'dkim.key.registered',
          actor: auth.actorEmail,
          role: auth.role,
          resourceType: 'dkim_key',
          resourceId: keyRec.id,
          details: { domain: domObj.domain, selector: keyRec.selector, keyBits: keyRec.keyBits }
        });
        store.save();
        return sendJson(res, 201, { key: keyRec, inspection: inspected });
      }

      if (method === 'POST' && pathname === '/api/v1/dkim/rotations') {
        requireRole(auth, OPS_ROLES);
        const body = await readJsonBody(req);
        const domObj = findDomainByIdOrName(body.domain || body.domainId);
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const rotation = requestDkimRotation(store, domObj, body, auth.actorEmail);
        sseHub.broadcast('dkim.rotation.requested', { domain: domObj.domain, newSelector: rotation.newSelector });
        return sendJson(res, 201, { rotation });
      }

      const dkimApproveMatch = /^\/api\/v1\/dkim\/rotations\/([^/]+)\/approve$/.exec(pathname);
      if (dkimApproveMatch && method === 'POST') {
        requireRole(auth, LEAD_SEC_ROLES);
        const body = await readJsonBody(req);
        const result = approveDkimRotation(store, dkimApproveMatch[1], {
          actorEmail: auth.actorEmail,
          actorRole: auth.role,
          dnsVerifiedNote: body.dnsVerifiedNote
        });
        sseHub.broadcast('dkim.rotation.completed', {
          domain: result.rotation.domain,
          newSelector: result.rotation.newSelector,
          certId: result.certificate.certId
        });
        await dispatchWebhookEvent(store, 'dkim.rotation.completed', {
          domain: result.rotation.domain,
          oldSelector: result.rotation.oldSelector,
          newSelector: result.rotation.newSelector,
          certId: result.certificate.certId
        }, { allowLocalTestWebhooks });
        return sendJson(res, 200, result);
      }

      // 9. 24-Hour Idempotent Deliverability Sweep
      if (method === 'POST' && pathname === '/api/v1/sweep') {
        requireRole(auth, LEAD_SEC_ROLES);
        const body = await readJsonBody(req);
        const sweep = await runDeliverabilitySweep(store, {
          asOfDate: body.asOfDate || null,
          force: Boolean(body.force),
          actorEmail: auth.actorEmail
        });
        for (const alert of sweep.triggeredAlerts) {
          await dispatchWebhookEvent(store, alert.eventType, alert, { allowLocalTestWebhooks });
        }
        sseHub.broadcast('deliverability.sweep.executed', {
          triggeredCount: sweep.triggeredAlerts.length,
          suppressedCount: sweep.suppressedAlerts.length
        });
        return sendJson(res, 200, sweep);
      }

      // 10. AES-256-GCM Encrypted Forensic Vault
      if (method === 'GET' && pathname === '/api/v1/vault/documents') {
        requireRole(auth, ALL_ROLES);
        const docs = store.state.vaultDocuments.map((d) => ({
          id: d.id,
          domain: d.domain,
          title: d.title,
          docType: d.docType,
          classification: d.classification,
          keyId: d.keyId,
          plaintextSha256: d.plaintextSha256,
          byteLength: d.byteLength,
          uploadedBy: d.uploadedBy,
          createdAt: d.createdAt,
          rewrappedAt: d.rewrappedAt || null
        }));
        return sendJson(res, 200, { activeKeyId: store.state.vaultKeys.activeKeyId, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/documents') {
        requireRole(auth, LEAD_SEC_ROLES);
        const body = await readJsonBody(req);
        const doc = storeVaultDocument(store, body, auth.actorEmail);
        return sendJson(res, 201, { document: doc });
      }

      const vaultRevealMatch = /^\/api\/v1\/vault\/documents\/([^/]+)\/reveal$/.exec(pathname);
      if (vaultRevealMatch && method === 'POST') {
        requireRole(auth, ['admin', 'deliverability_lead', 'security_engineer', 'auditor']);
        const body = await readJsonBody(req);
        const revealed = revealVaultDocument(store, vaultRevealMatch[1], {
          actorEmail: auth.actorEmail,
          reason: body.reason
        });
        return sendJson(res, 200, revealed);
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-key') {
        requireRole(auth, ['admin']);
        const result = rotateVaultKey(store, auth.actorEmail);
        return sendJson(res, 200, result);
      }

      // 11. Zero-Leakage Client Deliverability Portal Management
      if (method === 'GET' && pathname === '/api/v1/portals') {
        requireRole(auth, ALL_ROLES);
        const portals = store.state.portals.map((p) => ({
          id: p.id,
          jti: p.jti,
          domainId: p.domainId,
          domain: p.domain,
          clientName: p.clientName,
          recipientEmail: p.recipientEmail,
          revoked: p.revoked,
          createdAt: p.createdAt,
          revokedAt: p.revokedAt || null
        }));
        return sendJson(res, 200, { portals });
      }

      if (method === 'POST' && pathname === '/api/v1/portals') {
        requireRole(auth, LEAD_SEC_ROLES);
        const body = await readJsonBody(req);
        const domObj = findDomainByIdOrName(body.domain || body.domainId);
        if (!domObj) return sendJson(res, 404, { error: 'Domain not found', code: 'DOMAIN_NOT_FOUND' });
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        if (pin.length < 4) {
          return sendJson(res, 400, { error: 'Portal PIN must be at least 4 characters', code: 'PORTAL_PIN_TOO_SHORT' });
        }
        const ttlSeconds = Math.max(300, Number(body.ttlSeconds || 86400 * 30));
        const portalId = randomId('prt');
        const signed = signToken(
          { portalId, domainId: domObj.id, domain: domObj.domain, clientName: domObj.clientName },
          store.state.workspace.portalSigningSecret,
          ttlSeconds,
          'DMCP1'
        );
        const record = {
          id: portalId,
          jti: signed.payload.jti,
          domainId: domObj.id,
          domain: domObj.domain,
          clientName: domObj.clientName,
          recipientEmail: String(body.recipientEmail || domObj.ownerEmail),
          pinHash: hashPin(pin),
          token: signed.token,
          revoked: false,
          createdBy: auth.actorEmail,
          createdAt: new Date().toISOString()
        };
        store.state.portals.push(record);
        store.appendAudit({
          action: 'portal.created',
          actor: auth.actorEmail,
          role: auth.role,
          resourceType: 'portal',
          resourceId: portalId,
          details: { domain: domObj.domain, recipientEmail: record.recipientEmail }
        });
        store.save();
        return sendJson(res, 201, {
          portalId,
          jti: record.jti,
          domain: domObj.domain,
          pin,
          token: signed.token,
          portalUrl: `/portal?token=${encodeURIComponent(signed.token)}`
        });
      }

      const portalRevokeMatch = /^\/api\/v1\/portals\/([^/]+)\/revoke$/.exec(pathname);
      if (portalRevokeMatch && method === 'POST') {
        requireRole(auth, LEAD_SEC_ROLES);
        const portal = store.state.portals.find((p) => p.id === portalRevokeMatch[1]);
        if (!portal) return sendJson(res, 404, { error: 'Portal not found', code: 'PORTAL_NOT_FOUND' });
        portal.revoked = true;
        portal.revokedAt = new Date().toISOString();
        if (!store.state.revokedJtis.includes(portal.jti)) {
          store.state.revokedJtis.push(portal.jti);
        }
        store.appendAudit({
          action: 'portal.revoked',
          actor: auth.actorEmail,
          role: auth.role,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { domain: portal.domain, jti: portal.jti }
        });
        store.save();
        return sendJson(res, 200, { portalId: portal.id, jti: portal.jti, revoked: true });
      }

      // 12. Certificates & Dual-Key JWKS Rotation
      if (method === 'GET' && pathname === '/api/v1/certificates') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { certificates: store.state.certificates });
      }

      if (method === 'POST' && pathname === '/api/v1/signing-keys/rotate') {
        requireRole(auth, ['admin']);
        const nextKey = store.rotateSigningKey(auth.actorEmail);
        return sendJson(res, 200, {
          activeKid: nextKey.kid,
          retainedKids: store.state.signingKeys.keys.map((k) => k.kid),
          jwks: buildJwks(store.state.signingKeys.keys)
        });
      }

      // 13. Webhooks & API Keys
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        requireRole(auth, ALL_ROLES);
        const hooks = store.state.webhooks.map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          createdAt: w.createdAt
        }));
        return sendJson(res, 200, { webhooks: hooks, deliveries: store.state.webhookDeliveries.slice(-30) });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        requireRole(auth, ['admin', 'deliverability_lead', 'security_engineer']);
        const body = await readJsonBody(req);
        const hook = registerWebhook(store, body, { allowLocalTestWebhooks, actorEmail: auth.actorEmail });
        return sendJson(res, 201, hook);
      }

      const whRotateMatch = /^\/api\/v1\/webhooks\/([^/]+)\/rotate-secret$/.exec(pathname);
      if (whRotateMatch && method === 'POST') {
        requireRole(auth, ['admin', 'deliverability_lead', 'security_engineer']);
        const rotated = rotateWebhookSecret(store, whRotateMatch[1], auth.actorEmail);
        return sendJson(res, 200, rotated);
      }

      const whTestMatch = /^\/api\/v1\/webhooks\/([^/]+)\/test$/.exec(pathname);
      if (whTestMatch && method === 'POST') {
        requireRole(auth, ['admin', 'deliverability_lead', 'security_engineer']);
        const deliveries = await dispatchWebhookEvent(
          store,
          'webhook.test',
          { message: 'DMARCForge connectivity test', triggeredBy: auth.actorEmail },
          { allowLocalTestWebhooks, targetWebhookId: whTestMatch[1] }
        );
        return sendJson(res, 200, { deliveries });
      }

      if (method === 'GET' && pathname === '/api/v1/api-keys') {
        requireRole(auth, ['admin', 'auditor']);
        const keys = store.state.apiKeys.map((k) => ({
          id: k.id,
          label: k.label,
          role: k.role,
          prefix: k.prefix,
          active: k.active,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/v1/api-keys') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const { record, rawKey } = store.registerApiKey({
          label: body.label,
          role: body.role || 'deliverability_lead',
          createdBy: auth.actorEmail
        });
        store.appendAudit({
          action: 'api_key.created',
          actor: auth.actorEmail,
          role: auth.role,
          resourceType: 'api_key',
          resourceId: record.id,
          details: { label: record.label, role: record.role, prefix: record.prefix }
        });
        return sendJson(res, 201, { id: record.id, label: record.label, role: record.role, prefix: record.prefix, rawKey });
      }

      // 14. Audit Chain & Exports (BOM CSV + A4 HTML Evidence Pack)
      if (method === 'GET' && pathname === '/api/v1/audit') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, {
          verification: store.verifyAuditChain(),
          entries: store.state.auditLog.slice(-100).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, store.verifyAuditChain());
      }

      if (method === 'GET' && pathname === '/api/v1/exports/domains.csv') {
        requireRole(auth, ALL_ROLES);
        const csv = await exportDomainsCsv(store);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="dmarcforge-domains.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/rua-senders.csv') {
        requireRole(auth, ALL_ROLES);
        const dom = parsedUrl.searchParams.get('domain');
        const csv = exportRuaSendersCsv(store, dom ? normalizeDomain(dom) : null);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="dmarcforge-rua-senders.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/dkim.csv') {
        requireRole(auth, ALL_ROLES);
        const csv = exportDkimCsv(store);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="dmarcforge-dkim.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/audit.csv') {
        requireRole(auth, ALL_ROLES);
        const csv = exportAuditCsv(store);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="dmarcforge-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/executive-pack.html') {
        requireRole(auth, ALL_ROLES);
        const html = await exportExecutivePackHtml(store);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code,
        ...(err.details ? { details: err.details } : {})
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      sendJson(res, 500, { error: err.message || 'Unhandled error', code: 'UNHANDLED_ERROR' });
    });
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, sseHub, seedInfo, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4046);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.server.listen(port, host, () => {
    console.log(`DMARCForge v1.0.0 listening on http://${host}:${port}`);
    if (app.seedInfo && app.seedInfo.seeded) {
      console.log(`Demo Admin API Key: ${app.seedInfo.keys.admin}`);
      console.log(`Demo Client Portal PIN (${app.seedInfo.demoPortal.domain}): ${app.seedInfo.demoPortal.pin}`);
    }
  });
}

module.exports = { createApp };
