import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  appendAuditEntry,
  generateEd25519KeyRecord,
  generateId,
  signCertificate,
  timingSafeEqualStr,
  verifyAuditChain,
  verifyCertificate,
} from './security.js';
import {
  analyzeInboundCbom,
  classifyPqcProfile,
  compileCycloneDxCbom,
  evaluateMoscaHndl,
  evaluatePqcArtifactGate,
  evaluatePqcIncident,
  evaluatePqcReleaseGate,
  inspectX509Pem,
  PQC_OID_REGISTRY,
  validateCbomRef,
  validateFips140ModuleId,
  validateLei,
  validateOid,
} from './pqc-engine.js';
import {
  decryptVaultArtifact,
  rotateVaultKek,
  sanitizeVaultMeta,
  shredVaultArtifact,
  storeVaultArtifact,
  toggleVaultLegalHold,
} from './vault-engine.js';
import {
  assessVendorReadiness,
  buildDefaultControlStates,
  buildZeroLeakagePortalView,
  computeComplianceSummary,
  generateAuditPack,
  issueDualControlWaiver,
  issuePortalToken,
  revokePortalToken,
  updateProfileControl,
} from './compliance-engine.js';
import {
  deleteWebhook,
  dispatchWebhookEvent,
  redactWebhook,
  registerWebhook,
} from './webhook-engine.js';
import { exportProfileCsv, renderExecutiveDossierHtml } from './exporters.js';
import { buildOpenApiSpec } from './openapi.js';
import { createInitialState } from './seed.js';
import { JsonStore } from './store.js';
import { SseHub } from './sse-hub.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function baseSecurityHeaders(extra = {}) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cache-Control': 'no-store',
    ...extra,
  };
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(
    statusCode,
    baseSecurityHeaders({
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(body, 'utf8'),
      ...extraHeaders,
    })
  );
  res.end(body);
}

function sendText(res, statusCode, contentType, text, extraHeaders = {}) {
  res.writeHead(
    statusCode,
    baseSecurityHeaders({
      'Content-Type': contentType,
      'Content-Length': Buffer.byteLength(text, 'utf8'),
      ...extraHeaders,
    })
  );
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request payload exceeds 2MB limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed && typeof parsed === 'object' ? parsed : {});
      } catch {
        reject(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400 }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function getActiveSigningKey(storeData) {
  return storeData.signingKeys.find((k) => k.status === 'active') || storeData.signingKeys[0];
}

function authenticateRequest(req, urlObj, storeData) {
  const rawHeaderKey = req.headers['x-api-key'];
  const authHeader = req.headers.authorization || '';
  const bearerKey = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const queryKey = urlObj.searchParams.get('apiKey') || '';
  const supplied = String(rawHeaderKey || bearerKey || queryKey || '').trim();
  if (!supplied) return null;

  for (const rec of storeData.security.apiKeys) {
    if (timingSafeEqualStr(supplied, rec.key)) {
      return { role: rec.role, label: rec.label };
    }
  }
  return null;
}

function serveStaticFile(res, filename, extraCsp) {
  const safePath = path.resolve(PUBLIC_DIR, filename);
  if (!safePath.startsWith(PUBLIC_DIR) || !fs.existsSync(safePath)) {
    return sendJson(res, 404, { error: 'Asset not found' });
  }
  const ext = path.extname(safePath).toLowerCase();
  const content = fs.readFileSync(safePath, 'utf8');
  const csp =
    extraCsp ||
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
  sendText(res, 200, STATIC_MIME[ext] || 'text/plain; charset=utf-8', content, {
    'Content-Security-Policy': csp,
  });
}

export function createPqcForgeServer(options = {}) {
  const dataFile =
    options.dataFile !== undefined
      ? options.dataFile
      : process.env.PQCFORGE_DATA_FILE || path.resolve(__dirname, '..', 'data', 'pqcforge-state.json');

  const store = new JsonStore(dataFile, () => createInitialState(options));
  const sseHub = new SseHub();

  const emitEvent = (eventType, payload) => {
    sseHub.broadcast(eventType, payload);
    dispatchWebhookEvent(store.data, eventType, payload).catch(() => {});
  };

  const server = http.createServer(async (req, res) => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = urlObj.pathname;

      // ---- Public Health, JWKS, OpenAPI, Cert Verify, Static UI & Portal ----
      if (method === 'GET' && pathname === '/health') {
        const chainCheck = verifyAuditChain(store.data.auditChain);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'PQCForge',
          version: store.data.meta.version,
          profiles: store.data.profiles.length,
          vaultArtifacts: store.data.vaultArtifacts.length,
          auditChainValid: chainCheck.valid,
          auditEntries: chainCheck.count,
          activeSigningKid: getActiveSigningKey(store.data).kid,
          uptimeSec: Math.round(process.uptime()),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, {
          keys: store.data.signingKeys.map((k) => ({
            ...k.publicJwk,
            status: k.status,
            createdAt: k.createdAt,
          })),
        });
      }

      if (method === 'GET' && pathname === '/api/v1/openapi.json') {
        const proto = req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
        return sendJson(res, 200, buildOpenApiSpec(req.headers.host, proto));
      }

      if (method === 'POST' && pathname === '/api/v1/certs/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificate(body.token, store.data.signingKeys, {
          expectedPrefix: body.expectedPrefix || undefined,
          revokedJtis: store.data.revokedJtis,
        });
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Public Zero-Leakage Auditor / CISO Portal API
      if (method === 'GET' && pathname === '/api/v1/portal/view') {
        const token =
          urlObj.searchParams.get('token') ||
          String(req.headers['x-portal-token'] || '').trim();
        const pin =
          urlObj.searchParams.get('pin') ||
          String(req.headers['x-portal-pin'] || '').trim();
        if (!token) {
          return sendJson(res, 401, { error: 'Portal token (PQPT1) is required' });
        }
        const verified = verifyCertificate(token, store.data.signingKeys, {
          expectedPrefix: 'PQPT1',
          revokedJtis: store.data.revokedJtis,
        });
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error });
        }
        const profile = store.data.profiles.find((p) => p.id === verified.payload.profileId);
        if (!profile) {
          return sendJson(res, 404, { error: 'Profile referenced by portal token not found' });
        }
        const tokenRec = store.data.portalTokens.find((t) => t.jti === verified.jti);
        const view = buildZeroLeakagePortalView(store.data, profile, tokenRec, pin);
        if (!view.ok) {
          return sendJson(res, view.statusCode || 401, { error: view.error });
        }
        return sendJson(res, 200, view.portal);
      }

      // Static UI Assets
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // ---- Authenticated API Boundary ----
      if (!pathname.startsWith('/api/v1/')) {
        return sendJson(res, 404, { error: 'Route not found' });
      }

      const auth = authenticateRequest(req, urlObj, store.data);
      if (!auth) {
        return sendJson(res, 401, { error: 'Unauthorized: valid X-API-Key or Bearer token required' });
      }
      const actor = `${auth.role}:${auth.label}`;

      // SSE Real-Time Telemetry Stream
      if (method === 'GET' && pathname === '/api/v1/events') {
        return sseHub.subscribe(req, res);
      }

      // Portfolio Summary
      if (method === 'GET' && pathname === '/api/v1/summary') {
        const profiles = store.data.profiles.map((p) => {
          const cbom = compileCycloneDxCbom(p, p.cryptoAssets || []);
          const comp = computeComplianceSummary(p);
          const latestMosca = p.moscaAssessments[p.moscaAssessments.length - 1] || null;
          return {
            id: p.id,
            name: p.name,
            sector: p.sector,
            region: p.region,
            lei: p.lei,
            tier: p.classification?.tier,
            pqcReadinessPercent: cbom.summary.pqcReadinessPercent,
            vulnerableAssets: cbom.summary.vulnerableAssets,
            complianceScorePercent: comp.scorePercent,
            auditReady: comp.auditReady,
            moscaRiskLevel: latestMosca?.riskLevel || 'UNASSESSED',
            releaseFreezeActive: Boolean(p.releaseFreeze?.active),
          };
        });
        return sendJson(res, 200, {
          product: 'PQCForge',
          version: store.data.meta.version,
          totalProfiles: profiles.length,
          vaultArtifacts: store.data.vaultArtifacts.length,
          activeSigningKid: getActiveSigningKey(store.data).kid,
          oidRegistryCount: Object.keys(PQC_OID_REGISTRY).length,
          auditChain: verifyAuditChain(store.data.auditChain),
          profiles,
        });
      }

      // Ed25519 Key Rotation (Admin only)
      if (method === 'POST' && pathname === '/api/v1/keys/rotate') {
        if (auth.role !== 'admin') {
          return sendJson(res, 403, { error: 'Admin role required for signing key rotation' });
        }
        const prev = getActiveSigningKey(store.data);
        for (const k of store.data.signingKeys) {
          if (k.status === 'active') k.status = 'retired';
        }
        const nextKey = generateEd25519KeyRecord('pqcforge-sig');
        store.data.signingKeys.push(nextKey);
        appendAuditEntry(store.data.auditChain, actor, 'SIGNING_KEY_ROTATE', 'key', nextKey.kid, {
          previousKid: prev?.kid || null,
        });
        store.save();
        emitEvent('key.rotated', { previousKid: prev?.kid, activeKid: nextKey.kid });
        return sendJson(res, 200, {
          previousKid: prev?.kid || null,
          activeKid: nextKey.kid,
          totalKeysInJwks: store.data.signingKeys.length,
        });
      }

      // ---- Domain Validators & X.509 Inspector ----
      if (method === 'POST' && pathname === '/api/v1/validate/oid') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateOid(body.oid));
      }
      if (method === 'POST' && pathname === '/api/v1/validate/fips140') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateFips140ModuleId(body.moduleId));
      }
      if (method === 'POST' && pathname === '/api/v1/validate/lei') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateLei(body.lei));
      }
      if (method === 'POST' && pathname === '/api/v1/validate/cbom-ref') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateCbomRef(body.cbomRef));
      }
      if (method === 'POST' && pathname === '/api/v1/inspect/x509') {
        const body = await readJsonBody(req);
        const result = inspectX509Pem(body.pem);
        return sendJson(res, result.valid ? 200 : 400, result);
      }
      if (method === 'POST' && pathname === '/api/v1/cbom/analyze') {
        const body = await readJsonBody(req);
        const result = analyzeInboundCbom(body.cbom || body);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // ---- Profiles ----
      if (method === 'GET' && pathname === '/api/v1/profiles') {
        return sendJson(res, 200, {
          profiles: store.data.profiles.map((p) => ({
            id: p.id,
            slug: p.slug,
            name: p.name,
            sector: p.sector,
            region: p.region,
            lei: p.lei,
            cbomRef: p.cbomRef,
            classification: p.classification,
            compliance: computeComplianceSummary(p),
            cbomSummary: compileCycloneDxCbom(p, p.cryptoAssets || []).summary,
            releaseFreeze: p.releaseFreeze,
            scopeCertificate: p.scopeCertificate,
            createdAt: p.createdAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/profiles') {
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) return sendJson(res, 400, { error: 'Profile name is required' });
        if (body.lei) {
          const leiRes = validateLei(body.lei);
          if (!leiRes.valid) return sendJson(res, 400, { error: leiRes.error });
        }
        if (body.cbomRef) {
          const cbomCheck = validateCbomRef(body.cbomRef);
          if (!cbomCheck.valid) return sendJson(res, 400, { error: cbomCheck.error });
        }

        const id = generateId('prof');
        const slug = String(body.slug || name)
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '')
          .slice(0, 32) || id;

        const classification = classifyPqcProfile(body);
        const signingKey = getActiveSigningKey(store.data);
        const scopeCert = signCertificate(
          'PQSC1',
          {
            profileId: id,
            name,
            lei: body.lei ? String(body.lei).toUpperCase() : null,
            tier: classification.tier,
            frameworks: classification.frameworks,
          },
          signingKey
        );

        const profile = {
          id,
          slug,
          name,
          sector: String(body.sector || 'saas-b2b'),
          region: String(body.region || 'global'),
          lei: body.lei ? String(body.lei).toUpperCase() : null,
          cbomRef: body.cbomRef || `cbom:${slug}:prod:system:root`,
          dataShelfLifeYears: Number(body.dataShelfLifeYears ?? 10),
          annualTurnoverUsd: Number(body.annualTurnoverUsd ?? 50_000_000),
          isNssOrDefense: Boolean(body.isNssOrDefense),
          isEuCritical: Boolean(body.isEuCritical),
          classification,
          scopeCertificate: scopeCert.token,
          cryptoAssets: [],
          moscaAssessments: [],
          releaseGates: [],
          artifactGates: [],
          controls: buildDefaultControlStates(),
          baselineComplianceScore: 0,
          waivers: [],
          vendors: [],
          incidents: [],
          auditPacks: [],
          releaseFreeze: { active: false, reason: null, updatedAt: null },
          createdAt: new Date().toISOString(),
        };

        store.data.profiles.push(profile);
        appendAuditEntry(store.data.auditChain, actor, 'PROFILE_CREATE', 'profile', id, {
          name,
          tier: classification.tier,
        });
        store.save();
        emitEvent('profile.created', { profileId: id, name, tier: classification.tier });
        return sendJson(res, 201, { profile, scopeCertificate: scopeCert });
      }

      // Profile-scoped routes: /api/v1/profiles/:id/...
      const profMatch = /^\/api\/v1\/profiles\/([^/]+)(\/.*)?$/.exec(pathname);
      if (profMatch) {
        const profileId = decodeURIComponent(profMatch[1]);
        const subPath = profMatch[2] || '';
        const profile = store.data.profiles.find((p) => p.id === profileId);
        if (!profile) return sendJson(res, 404, { error: `Profile ${profileId} not found` });

        if (method === 'GET' && subPath === '') {
          return sendJson(res, 200, {
            profile,
            cbomSummary: compileCycloneDxCbom(profile, profile.cryptoAssets || []).summary,
            compliance: computeComplianceSummary(profile),
          });
        }

        if (method === 'GET' && subPath === '/cbom') {
          return sendJson(res, 200, compileCycloneDxCbom(profile, profile.cryptoAssets || []));
        }

        if (method === 'POST' && subPath === '/cbom/assets') {
          const body = await readJsonBody(req);
          let oidInfo = null;
          if (body.oid) {
            const oidRes = validateOid(body.oid);
            if (!oidRes.valid) return sendJson(res, 400, { error: oidRes.error });
            oidInfo = oidRes.knownAlgorithm;
          }
          if (body.fipsModuleId) {
            const fipsRes = validateFips140ModuleId(body.fipsModuleId);
            if (!fipsRes.valid) return sendJson(res, 400, { error: fipsRes.error });
          }
          if (body.cbomRef) {
            const refRes = validateCbomRef(body.cbomRef);
            if (!refRes.valid) return sendJson(res, 400, { error: refRes.error });
          }
          const asset = {
            id: generateId('ast'),
            cbomRef: body.cbomRef || `cbom:${profile.slug}:prod:${body.assetType || 'algorithm'}:${Date.now()}`,
            name: String(body.name || oidInfo?.name || 'Unnamed Asset').trim(),
            assetType: String(body.assetType || 'algorithm'),
            oid: body.oid || null,
            primitive: body.primitive || oidInfo?.primitive || 'unknown',
            parameterSet: body.parameterSet || body.name || oidInfo?.name || null,
            classicalBits: Number(body.classicalBits ?? oidInfo?.classicalBits ?? 112),
            pqLevel: Number(body.pqLevel ?? oidInfo?.pqLevel ?? 0),
            quantumSafe: Boolean(body.quantumSafe ?? oidInfo?.quantumSafe ?? false),
            cnsa20Approved: Boolean(body.cnsa20Approved ?? oidInfo?.cnsa20Approved ?? false),
            fipsModuleId: body.fipsModuleId || null,
            location: String(body.location || 'tls-ingress'),
          };
          profile.cryptoAssets.push(asset);
          const cbom = compileCycloneDxCbom(profile, profile.cryptoAssets);
          appendAuditEntry(store.data.auditChain, actor, 'CBOM_ASSET_ADD', 'cbom-asset', asset.id, {
            profileId,
            oid: asset.oid,
            quantumSafe: asset.quantumSafe,
          });
          store.save();
          emitEvent('cbom.updated', { profileId, summary: cbom.summary });
          return sendJson(res, 201, { asset, cbomSummary: cbom.summary });
        }

        if (method === 'POST' && subPath === '/mosca') {
          const body = await readJsonBody(req);
          const mosca = evaluateMoscaHndl({
            dataShelfLifeYears: body.dataShelfLifeYears ?? profile.dataShelfLifeYears,
            migrationLeadYears: body.migrationLeadYears ?? 3,
            crqcHorizonYears: body.crqcHorizonYears ?? 10,
            currentPrimitive: body.currentPrimitive || 'RSA-2048',
            annualTurnoverUsd: body.annualTurnoverUsd ?? profile.annualTurnoverUsd,
            recordsAtRisk: body.recordsAtRisk ?? 1_000_000,
          });
          const cbom = compileCycloneDxCbom(profile, profile.cryptoAssets || []);
          const cert = signCertificate(
            'PQCB1',
            {
              profileId,
              moscaEquation: mosca.moscaEquation,
              riskLevel: mosca.riskLevel,
              hndlUrgent: mosca.hndlUrgent,
              totalExposureUsd: mosca.exposureUsd.totalExposureUsd,
              pqcReadinessPercent: cbom.summary.pqcReadinessPercent,
            },
            getActiveSigningKey(store.data)
          );
          const record = { id: generateId('mosca'), evaluatedAt: cert.issuedAt, ...mosca, certificate: cert.token };
          profile.moscaAssessments.push(record);
          appendAuditEntry(store.data.auditChain, actor, 'MOSCA_HNDL_EVAL', 'mosca', record.id, {
            profileId,
            riskLevel: mosca.riskLevel,
            totalExposureUsd: mosca.exposureUsd.totalExposureUsd,
          });
          store.save();
          return sendJson(res, 200, { assessment: record, cert });
        }

        if (method === 'POST' && subPath === '/gates/freeze') {
          const body = await readJsonBody(req);
          const active = Boolean(body.active);
          profile.releaseFreeze = {
            active,
            reason: active ? String(body.reason || 'Emergency PQC Crypto-Agility Freeze triggered') : null,
            updatedBy: actor,
            updatedAt: new Date().toISOString(),
          };
          appendAuditEntry(store.data.auditChain, actor, active ? 'RELEASE_FREEZE_ON' : 'RELEASE_FREEZE_OFF', 'profile', profileId, {
            reason: profile.releaseFreeze.reason,
          });
          store.save();
          emitEvent('gate.freeze', { profileId, releaseFreeze: profile.releaseFreeze });
          return sendJson(res, 200, { profileId, releaseFreeze: profile.releaseFreeze });
        }

        if (method === 'POST' && subPath === '/gates/release') {
          const body = await readJsonBody(req);
          if (profile.releaseFreeze?.active) {
            return sendJson(res, 423, {
              decision: 'BLOCKED_FREEZE',
              error: `Emergency PQC Release Freeze is active: ${profile.releaseFreeze.reason}`,
            });
          }
          const evaluation = evaluatePqcReleaseGate({
            ...body,
            cnsa20Mode: body.cnsa20Mode ?? profile.isNssOrDefense,
          });
          const cert = signCertificate(
            'PQGT1',
            {
              profileId,
              decision: evaluation.decision,
              hardBlockCodes: evaluation.hardBlocks.map((b) => b.code),
              telemetry: evaluation.telemetry,
            },
            getActiveSigningKey(store.data)
          );
          const record = { id: generateId('pqgt'), ...evaluation, certificate: cert.token };
          profile.releaseGates.push(record);
          appendAuditEntry(store.data.auditChain, actor, 'RELEASE_GATE_EVAL', 'release-gate', record.id, {
            profileId,
            decision: evaluation.decision,
            hardBlocks: evaluation.hardBlocks.map((b) => b.code),
          });
          store.save();
          emitEvent(evaluation.passed ? 'gate.approved' : 'gate.blocked', {
            profileId,
            gateId: record.id,
            decision: evaluation.decision,
            hardBlockCount: evaluation.hardBlocks.length,
          });
          return sendJson(res, evaluation.passed ? 200 : 422, { gate: record });
        }

        if (method === 'POST' && subPath === '/gates/artifact') {
          const body = await readJsonBody(req);
          if (profile.releaseFreeze?.active) {
            return sendJson(res, 423, {
              decision: 'RELEASE_BLOCKED_FREEZE',
              error: `Emergency PQC Release Freeze is active: ${profile.releaseFreeze.reason}`,
            });
          }
          const evaluation = evaluatePqcArtifactGate({
            ...body,
            cnsa20Mode: body.cnsa20Mode ?? profile.isNssOrDefense,
          });
          const cert = signCertificate(
            'PQFW1',
            {
              profileId,
              decision: evaluation.decision,
              artifact: evaluation.artifact,
              failureCount: evaluation.failures.length,
            },
            getActiveSigningKey(store.data)
          );
          const record = { id: generateId('pqfw'), ...evaluation, certificate: cert.token };
          profile.artifactGates.push(record);
          appendAuditEntry(store.data.auditChain, actor, 'ARTIFACT_GATE_EVAL', 'artifact-gate', record.id, {
            profileId,
            decision: evaluation.decision,
            artifactName: evaluation.artifact.artifactName,
          });
          store.save();
          return sendJson(res, evaluation.passed ? 200 : 422, { artifactGate: record });
        }

        if (method === 'GET' && subPath === '/controls') {
          return sendJson(res, 200, {
            profileId,
            compliance: computeComplianceSummary(profile),
            controls: profile.controls,
            waivers: profile.waivers,
          });
        }

        const ctrlMatch = /^\/controls\/([^/]+)$/.exec(subPath);
        if (method === 'PUT' && ctrlMatch) {
          const body = await readJsonBody(req);
          const result = updateProfileControl(store.data, profile, decodeURIComponent(ctrlMatch[1]), body, actor);
          if (!result.ok) return sendJson(res, result.statusCode || 400, { error: result.error });
          store.save();
          return sendJson(res, 200, { control: result.control, compliance: result.compliance });
        }

        if (method === 'POST' && subPath === '/waivers') {
          const body = await readJsonBody(req);
          const result = issueDualControlWaiver(
            store.data,
            profile,
            body,
            getActiveSigningKey(store.data),
            actor
          );
          if (!result.ok) return sendJson(res, result.statusCode || 400, { error: result.error });
          store.save();
          emitEvent('waiver.issued', { profileId, waiverId: result.waiver.id, controlId: result.waiver.controlId });
          return sendJson(res, 201, { waiver: result.waiver, compliance: result.compliance });
        }

        if (method === 'GET' && subPath === '/vendors') {
          return sendJson(res, 200, { profileId, vendors: profile.vendors });
        }

        if (method === 'POST' && subPath === '/vendors') {
          const body = await readJsonBody(req);
          const result = assessVendorReadiness(
            store.data,
            profile,
            body,
            getActiveSigningKey(store.data),
            actor
          );
          if (!result.ok) return sendJson(res, result.statusCode || 400, { error: result.error });
          store.save();
          return sendJson(res, 201, { vendor: result.vendor });
        }

        if (method === 'GET' && subPath === '/incidents') {
          return sendJson(res, 200, { profileId, incidents: profile.incidents });
        }

        if (method === 'POST' && subPath === '/incidents') {
          const body = await readJsonBody(req);
          const evaluated = evaluatePqcIncident({
            ...body,
            annualTurnoverUsd: body.annualTurnoverUsd ?? profile.annualTurnoverUsd,
          });
          const incId = generateId('pqin');
          const cert = signCertificate(
            'PQIN1',
            {
              incidentId: incId,
              profileId,
              incidentType: evaluated.incidentType,
              severity: evaluated.severity,
              deadlines: evaluated.deadlines,
              totalExposureUsd: evaluated.exposureUsd.totalExposureUsd,
            },
            getActiveSigningKey(store.data)
          );
          const record = {
            id: incId,
            profileId,
            title: String(body.title || evaluated.incidentType),
            ...evaluated,
            certificate: cert.token,
            loggedAt: cert.issuedAt,
          };
          profile.incidents.push(record);
          appendAuditEntry(store.data.auditChain, actor, 'INCIDENT_LOGGED', 'incident', incId, {
            profileId,
            incidentType: evaluated.incidentType,
            severity: evaluated.severity,
          });
          store.save();
          emitEvent('incident.created', { profileId, incidentId: incId, severity: evaluated.severity });
          return sendJson(res, 201, { incident: record });
        }

        if (method === 'POST' && subPath === '/audit-pack') {
          const pack = generateAuditPack(store.data, profile, getActiveSigningKey(store.data), actor);
          store.save();
          return sendJson(res, 201, { auditPack: pack });
        }

        if (method === 'GET' && subPath === '/dossier.html') {
          const { html, cspStyleHash } = renderExecutiveDossierHtml(profile, store.data);
          return sendText(res, 200, 'text/html; charset=utf-8', html, {
            'Content-Security-Policy': `default-src 'none'; style-src '${cspStyleHash}'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
          });
        }

        if (method === 'GET' && subPath === '/export.csv') {
          const section = urlObj.searchParams.get('section') || 'cbom';
          const csv = exportProfileCsv(profile, section);
          return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
            'Content-Disposition': `attachment; filename="pqcforge-${profile.slug}-${section}.csv"`,
          });
        }

        if (method === 'POST' && subPath === '/portal-tokens') {
          const body = await readJsonBody(req);
          const issued = issuePortalToken(
            store.data,
            profile,
            body,
            getActiveSigningKey(store.data),
            actor
          );
          store.save();
          return sendJson(res, 201, issued);
        }
      }

      // Revoke Portal Token
      const revokeMatch = /^\/api\/v1\/portal-tokens\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && revokeMatch) {
        const result = revokePortalToken(store.data, decodeURIComponent(revokeMatch[1]), actor);
        if (!result.found) return sendJson(res, 404, { error: 'Portal token JTI not found' });
        store.save();
        return sendJson(res, 200, result);
      }

      // ---- 10-Year AES-256-GCM AAD Evidence Vault ----
      if (method === 'GET' && pathname === '/api/v1/vault') {
        const profileFilter = urlObj.searchParams.get('profileId');
        const list = store.data.vaultArtifacts
          .filter((v) => !profileFilter || v.profileId === profileFilter)
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: store.data.vaultKeys.find((k) => k.status === 'active')?.keyId || null,
          totalKeys: store.data.vaultKeys.length,
          artifacts: list,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/vault') {
        const body = await readJsonBody(req);
        if (!body.profileId) return sendJson(res, 400, { error: 'profileId is required' });
        const meta = storeVaultArtifact(store.data, { ...body, actor });
        store.save();
        return sendJson(res, 201, { artifact: meta });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-kek') {
        if (auth.role !== 'admin') {
          return sendJson(res, 403, { error: 'Admin role required for Vault KEK rotation' });
        }
        const rotated = rotateVaultKek(store.data, actor);
        store.save();
        return sendJson(res, 200, rotated);
      }

      const vaultDecryptMatch = /^\/api\/v1\/vault\/([^/]+)\/decrypt$/.exec(pathname);
      if (method === 'GET' && vaultDecryptMatch) {
        try {
          const resDec = decryptVaultArtifact(store.data, decodeURIComponent(vaultDecryptMatch[1]), actor);
          if (!resDec.found) return sendJson(res, 404, { error: 'Vault artifact not found' });
          store.save();
          return sendJson(res, 200, resDec);
        } catch (err) {
          return sendJson(res, 409, { error: `Vault AAD/GCM integrity verification failed: ${err.message}` });
        }
      }

      const vaultHoldMatch = /^\/api\/v1\/vault\/([^/]+)\/legal-hold$/.exec(pathname);
      if (method === 'PATCH' && vaultHoldMatch) {
        const body = await readJsonBody(req);
        const updated = toggleVaultLegalHold(
          store.data,
          decodeURIComponent(vaultHoldMatch[1]),
          Boolean(body.legalHold),
          actor
        );
        if (!updated.found) return sendJson(res, 404, { error: 'Vault artifact not found' });
        store.save();
        return sendJson(res, 200, updated);
      }

      const vaultItemMatch = /^\/api\/v1\/vault\/([^/]+)$/.exec(pathname);
      if (method === 'DELETE' && vaultItemMatch) {
        const body = await readJsonBody(req);
        const totpCode = body.totpCode || req.headers['x-totp-code'] || '';
        const resShred = shredVaultArtifact(
          store.data,
          decodeURIComponent(vaultItemMatch[1]),
          totpCode,
          store.data.security.totpSecret,
          actor
        );
        if (!resShred.found) return sendJson(res, 404, { error: 'Vault artifact not found' });
        if (resShred.blocked) {
          return sendJson(res, resShred.statusCode || 403, { error: resShred.error });
        }
        store.save();
        return sendJson(res, 200, resShred);
      }

      // ---- Webhooks (SSRF-Hardened + Redacted) ----
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        return sendJson(res, 200, {
          webhooks: store.data.webhooks.map(redactWebhook),
          recentDeliveries: store.data.webhookDeliveries.slice(-20),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        const body = await readJsonBody(req);
        const created = registerWebhook(store.data, body, actor);
        if (!created.ok) return sendJson(res, created.statusCode || 400, { error: created.error });
        store.save();
        return sendJson(res, 201, created);
      }

      const whMatch = /^\/api\/v1\/webhooks\/([^/]+)$/.exec(pathname);
      if (method === 'DELETE' && whMatch) {
        const del = deleteWebhook(store.data, decodeURIComponent(whMatch[1]), actor);
        if (!del.found) return sendJson(res, 404, { error: 'Webhook not found' });
        store.save();
        return sendJson(res, 200, del);
      }

      // ---- Audit Chain ----
      if (method === 'GET' && pathname === '/api/v1/audit') {
        const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit') || 50)));
        return sendJson(res, 200, {
          total: store.data.auditChain.length,
          entries: store.data.auditChain.slice(-limit),
        });
      }

      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(store.data.auditChain));
      }

      return sendJson(res, 404, { error: 'API endpoint not found' });
    } catch (err) {
      const status = err?.statusCode || 500;
      return sendJson(res, status, { error: err?.message || 'Internal server error' });
    }
  });

  return {
    server,
    store,
    sseHub,
    async listen(port = Number(process.env.PORT || 4135), host = process.env.HOST || '127.0.0.1') {
      await new Promise((resolve) => server.listen(port, host, resolve));
      const addr = server.address();
      return { port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` };
    },
    async close() {
      sseHub.closeAll();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

// Direct CLI entrypoint
const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectRun) {
  const instance = createPqcForgeServer();
  instance.listen().then(({ url }) => {
    console.log(`[PQCForge v1.0.0] Quantum-Readiness & CBOM Compliance Studio listening on ${url}`);
  });
}
