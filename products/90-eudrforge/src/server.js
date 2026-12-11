'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  randomId,
  assertNoPrototypePollution,
  toBigIntInt,
  hasPermission,
  canAccessRegion,
  actorLabel,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const {
  EUDR_COMMODITIES,
  validateEoriNumber,
  validateCommodityAndHsCode,
  validatePlotGeoJson,
} = require('./geo-engine');
const {
  registerPlot,
  certifyPlot,
  evaluateShipmentRisk,
  createRiskAssessment,
  certifyRiskAssessment,
  fileSubstantiatedConcern,
  resolveSubstantiatedConcern,
} = require('./risk-engine');
const {
  compileDdsStatement,
  certifyDdsStatement,
  evaluateCustomsGate,
  createWaiver,
  approveWaiver,
  revokeWaiver,
  setRegionFreeze,
  computePortfolioSummary,
  runPostureRadar,
} = require('./dds-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  createWebhookEndpoint,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportShipmentsCsv,
  exportPlotsCsv,
  exportDdsCsv,
  exportDdsXml,
  exportGeoJsonBuffer,
  exportAuditPackHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const STATIC_FILES = {
  '/': { file: 'index.html', mime: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', mime: 'text/html; charset=utf-8' },
  '/portal': { file: 'portal.html', mime: 'text/html; charset=utf-8' },
  '/portal.html': { file: 'portal.html', mime: 'text/html; charset=utf-8' },
  '/app.js': { file: 'app.js', mime: 'application/javascript; charset=utf-8' },
  '/portal.js': { file: 'portal.js', mime: 'application/javascript; charset=utf-8' },
  '/widget.js': { file: 'widget.js', mime: 'application/javascript; charset=utf-8' },
  '/styles.css': { file: 'styles.css', mime: 'text/css; charset=utf-8' },
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendBuffer(res, status, buf, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Request payload exceeds limit');
        err.status = 413;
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
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Malformed JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function createServer(options = {}) {
  const dataFile = options.dataFile || process.env.EUDRFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'eudrforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks || process.env.EUDRFORGE_ALLOW_LOCALHOST_WEBHOOKS === '1');
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();
  const startedAt = Date.now();
  let requestCount = 0;

  function authenticate(req, urlObj) {
    const key = req.headers['x-api-key'] || urlObj.searchParams.get('apiKey') || '';
    if (!key) return null;
    const state = store.getState();
    const record = state.apiKeys?.[key];
    if (!record) return null;
    return { ...record, apiKey: key };
  }

  function requirePerm(actor, perm) {
    if (!actor) {
      const err = new Error('Missing or invalid X-Api-Key');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (!hasPermission(actor, perm)) {
      const err = new Error(`Role ${actor.role} lacks required permission: ${perm}`);
      err.status = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
  }

  function enforceRegion(actor, regionCode) {
    if (!canAccessRegion(actor, regionCode)) {
      const err = new Error(`Actor region scope (${actor.regionScope}) cannot access region ${regionCode}`);
      err.status = 403;
      err.code = 'REGION_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function emitLive(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const state = store.getState();
    dispatchEvent(state, eventName, payload, { allowLocalhost: allowLocalhostWebhooks })
      .then((deliveries) => {
        if (deliveries.length > 0) store.save();
      })
      .catch(() => {});
  }

  async function handleRequest(req, res) {
    requestCount += 1;
    const urlObj = new URL(req.url, 'http://localhost');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // 1. Static UI & Widget Files
      if (method === 'GET' && STATIC_FILES[pathname]) {
        const entry = STATIC_FILES[pathname];
        const filePath = path.join(PUBLIC_DIR, entry.file);
        const content = fs.readFileSync(filePath);
        return sendBuffer(res, 200, content, entry.mime);
      }

      // 2. Public Health, JWKS, Posture & Prometheus Metrics
      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'EUDRForge',
          version: '1.0.0',
          regulation: 'EU 2023/1115 (EUDR)',
          uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
          shipmentsCount: (state.shipments || []).length,
          plotsCount: (state.plots || []).length,
          ddsCount: (state.ddsStatements || []).length,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const summary = computePortfolioSummary(store.getState(), year);
        return sendJson(res, 200, {
          product: 'EUDRForge',
          regulation: 'EU 2023/1115',
          reportingYear: summary.reportingYear,
          readinessPct: summary.readinessPct,
          shipmentsTotal: summary.shipmentsTotal,
          shipmentsPassingGate: summary.shipmentsPassingGate,
          plotsTotal: summary.plotsTotal,
          deforestationFreePlots: summary.deforestationFreePlots,
          ddsCertifiedCount: summary.ddsCertifiedCount,
          openConcernsCount: summary.openConcernsCount,
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const summary = computePortfolioSummary(store.getState(), 2026);
        const lines = [
          '# HELP eudrforge_http_requests_total Total HTTP requests handled',
          '# TYPE eudrforge_http_requests_total counter',
          `eudrforge_http_requests_total ${requestCount}`,
          '# HELP eudrforge_shipments_passing_gate Shipments passing EU Customs EUDR Gate',
          '# TYPE eudrforge_shipments_passing_gate gauge',
          `eudrforge_shipments_passing_gate ${summary.shipmentsPassingGate}`,
          '# HELP eudrforge_shipments_blocked Shipments blocked by EUDR Gate',
          '# TYPE eudrforge_shipments_blocked gauge',
          `eudrforge_shipments_blocked ${summary.shipmentsBlocked}`,
          '# HELP eudrforge_plots_deforestation_free Plots verified deforestation-free post-2020',
          '# TYPE eudrforge_plots_deforestation_free gauge',
          `eudrforge_plots_deforestation_free ${summary.deforestationFreePlots}`,
          '# HELP eudrforge_dds_certified_total Certified TRACES NT Due Diligence Statements',
          '# TYPE eudrforge_dds_certified_total gauge',
          `eudrforge_dds_certified_total ${summary.ddsCertifiedCount}`,
          '# HELP eudrforge_open_concerns_total Open Art. 31 substantiated concerns',
          '# TYPE eudrforge_open_concerns_total gauge',
          `eudrforge_open_concerns_total ${summary.openConcernsCount}`,
        ];
        return sendBuffer(res, 200, Buffer.from(`${lines.join('\n')}\n`, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // 3. Public Upstream Exporter Portal Auth + Scoped Portal Endpoints (EDEP1)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const inviteId = String(body.inviteId || '').trim();
        const pin = String(body.pin || '').trim();
        const state = store.getState();
        const inv = (state.portalInvites || []).find((i) => i.id === inviteId && i.active);
        if (!inv || !verifyPin(pin, inv.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid Exporter Portal invite ID or PIN', code: 'PORTAL_AUTH_FAILED' });
        }
        const issued = issuePortalToken(state, {
          inviteId: inv.id,
          exporterId: inv.exporterId,
          exporterName: inv.exporterName,
          regionCode: inv.regionCode,
          scope: 'EXPORTER_PORTAL',
        });
        store.mutate((st) => {
          appendAudit(st, {
            action: 'portal.exporter_login',
            actor: { id: inv.exporterId, email: inv.contactEmail, role: 'EXPORTER_PORTAL' },
            regionCode: inv.regionCode,
            targetId: inv.id,
            details: { jti: issued.jti },
          });
        });
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          exporterId: inv.exporterId,
          exporterName: inv.exporterName,
        });
      }

      if (pathname === '/api/portal/workspace' || pathname === '/api/portal/submit-plot') {
        const authHeader = String(req.headers.authorization || '');
        const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
        const check = verifyPortalToken(store.getState(), token);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Invalid or revoked Exporter Portal token', code: check.code });
        }
        const claims = check.payload;

        if (method === 'GET' && pathname === '/api/portal/workspace') {
          const requestedExporter = urlObj.searchParams.get('exporterId');
          if (requestedExporter && requestedExporter !== claims.exporterId) {
            return sendJson(res, 403, { error: 'Cross-exporter access forbidden', code: 'EXPORTER_ISOLATION_VIOLATION' });
          }
          const state = store.getState();
          const exporter = (state.exporters || []).find((e) => e.id === claims.exporterId);
          const plots = (state.plots || []).filter((p) => p.exporterId === claims.exporterId);
          const shipments = (state.shipments || []).filter((s) => s.exporterId === claims.exporterId);
          const submissions = (state.portalSubmissions || []).filter((s) => s.exporterId === claims.exporterId);
          return sendJson(res, 200, {
            exporter: exporter
              ? {
                  id: exporter.id,
                  name: exporter.name,
                  countryCode: exporter.countryCode,
                  regionCode: exporter.regionCode,
                  commodities: exporter.commodities,
                  status: exporter.status,
                }
              : null,
            plots: plots.map((p) => ({
              id: p.id,
              plotCode: p.plotCode,
              name: p.name,
              commodity: p.commodity,
              countryCode: p.countryCode,
              areaHectares: p.validation?.areaHectaresDisplay,
              geoValid: p.validation?.valid,
              deforestationFree: p.cutoffEvaluation?.deforestationFree,
              status: p.status,
            })),
            shipments: shipments.map((s) => ({
              id: s.id,
              shipmentRef: s.shipmentRef,
              commodity: s.commodity,
              hsCode: s.hsCode,
              netMassGrams: s.netMassGrams,
              reportingYear: s.reportingYear,
            })),
            submissions,
          });
        }

        if (method === 'POST' && pathname === '/api/portal/submit-plot') {
          const body = await readJsonBody(req);
          if (body.exporterId && body.exporterId !== claims.exporterId) {
            return sendJson(res, 403, { error: 'Cross-exporter plot submission forbidden', code: 'EXPORTER_ISOLATION_VIOLATION' });
          }
          const portalActor = {
            id: `portal_${claims.exporterId}`,
            name: claims.exporterName,
            email: `portal+${claims.exporterId}@exporter.local`,
            role: 'EXPORTER_PORTAL',
          };
          const created = store.mutate((st) => {
            const plot = registerPlot(st, portalActor, {
              ...body,
              exporterId: claims.exporterId,
              regionCode: claims.regionCode,
            });
            const sub = {
              id: randomId('psub'),
              exporterId: claims.exporterId,
              plotId: plot.id,
              plotCode: plot.plotCode,
              geoValid: plot.validation.valid,
              areaHectares: plot.validation.areaHectaresDisplay,
              submittedAt: new Date().toISOString(),
            };
            st.portalSubmissions.push(sub);
            return { plot, submission: sub };
          });
          emitLive('portal.plot_submitted', { exporterId: claims.exporterId, plotId: created.plot.id, plotCode: created.plot.plotCode });
          return sendJson(res, 201, created);
        }
      }

      // 4. Authenticated API Endpoints
      const actor = authenticate(req, urlObj);

      // SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        requirePerm(actor, 'overview:read');
        return sseHub.subscribe(req, res);
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm(actor, 'overview:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const state = store.getState();
        const summary = computePortfolioSummary(state, year);
        const scopedGates = summary.shipmentGates.filter((g) => canAccessRegion(actor, g.regionCode));
        const scopedPassing = scopedGates.filter((g) => g.gateStatus === 'PASS').length;
        const scopedPlots = (state.plots || []).filter((p) => canAccessRegion(actor, p.regionCode));
        const scopedDds = (state.ddsStatements || []).filter(
          (d) => Number(d.reportingYear) === year && canAccessRegion(actor, d.regionCode)
        );
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, email: actor.email, role: actor.role, regionScope: actor.regionScope },
          reportingYear: year,
          kpis: {
            readinessPct: scopedGates.length > 0 ? Math.round((scopedPassing / scopedGates.length) * 100) : 100,
            shipmentsTotal: scopedGates.length,
            shipmentsPassingGate: scopedPassing,
            shipmentsBlocked: scopedGates.length - scopedPassing,
            plotsTotal: scopedPlots.length,
            geoValidPlots: scopedPlots.filter((p) => p.validation?.valid).length,
            deforestationFreePlots: scopedPlots.filter((p) => p.cutoffEvaluation?.deforestationFree).length,
            ddsTotal: scopedDds.length,
            ddsCertifiedCount: scopedDds.filter((d) => d.status === 'CERTIFIED').length,
            openConcernsCount: (state.substantiatedConcerns || []).filter(
              (c) => c.status === 'OPEN' && canAccessRegion(actor, c.regionCode)
            ).length,
            vaultDocsCount: (state.vault?.documents || []).filter(
              (d) => !d.shredded && canAccessRegion(actor, d.regionCode)
            ).length,
            activeFreezes: summary.activeFreezes,
          },
          shipmentGates: scopedGates,
          commodities: Object.keys(EUDR_COMMODITIES),
        });
      }

      // Country Benchmarks
      if (method === 'GET' && pathname === '/api/benchmarks') {
        requirePerm(actor, 'benchmarks:read');
        return sendJson(res, 200, { benchmarks: store.getState().countryBenchmarks || [], protectedZones: store.getState().protectedZones || [] });
      }

      if (method === 'POST' && pathname === '/api/benchmarks') {
        requirePerm(actor, 'benchmarks:write');
        const body = await readJsonBody(req);
        const cc = String(body.countryCode || '').trim().toUpperCase();
        const tier = String(body.tier || 'STANDARD').trim().toUpperCase();
        if (!/^[A-Z]{2}$/.test(cc) || !['LOW', 'STANDARD', 'HIGH'].includes(tier)) {
          return sendJson(res, 400, { error: 'Valid ISO-2 countryCode and tier (LOW/STANDARD/HIGH) required', code: 'INVALID_BENCHMARK' });
        }
        const sub = body.subnationalCode ? String(body.subnationalCode).trim().toUpperCase() : null;
        const quota = tier === 'HIGH' ? 9 : tier === 'LOW' ? 1 : 3;
        const record = store.mutate((st) => {
          const existing = st.countryBenchmarks.find((b) => b.countryCode === cc && b.subnationalCode === sub);
          if (existing) {
            existing.tier = tier;
            existing.inspectionQuotaPct = quota;
            existing.notes = String(body.notes || existing.notes);
            appendAudit(st, { action: 'benchmark.updated', actor, targetId: `${cc}${sub ? `-${sub}` : ''}`, details: { tier, quota } });
            return existing;
          }
          const created = { countryCode: cc, subnationalCode: sub, tier, inspectionQuotaPct: quota, notes: String(body.notes || '') };
          st.countryBenchmarks.push(created);
          appendAudit(st, { action: 'benchmark.created', actor, targetId: `${cc}${sub ? `-${sub}` : ''}`, details: { tier, quota } });
          return created;
        });
        return sendJson(res, 201, record);
      }

      // Exporters
      if (method === 'GET' && pathname === '/api/exporters') {
        requirePerm(actor, 'exporters:read');
        const list = (store.getState().exporters || []).filter((e) => canAccessRegion(actor, e.regionCode));
        return sendJson(res, 200, { exporters: list });
      }

      if (method === 'POST' && pathname === '/api/exporters') {
        requirePerm(actor, 'exporters:write');
        const body = await readJsonBody(req);
        const regionCode = String(body.regionCode || 'SEA').trim().toUpperCase();
        enforceRegion(actor, regionCode);
        const exporter = store.mutate((st) => {
          const rec = {
            id: body.id || randomId('exp'),
            name: String(body.name || 'Unnamed Upstream Exporter').trim(),
            countryCode: String(body.countryCode || 'VN').trim().toUpperCase(),
            regionCode,
            commodities: Array.isArray(body.commodities) ? body.commodities.map((c) => String(c).toUpperCase()) : ['COFFEE'],
            contactEmail: String(body.contactEmail || '').trim(),
            registrationNumber: String(body.registrationNumber || '').trim(),
            status: 'VERIFIED',
            createdBy: actorLabel(actor),
            createdAt: new Date().toISOString(),
          };
          st.exporters.push(rec);
          appendAudit(st, { action: 'exporter.registered', actor, regionCode, targetId: rec.id, details: { name: rec.name, countryCode: rec.countryCode } });
          return rec;
        });
        return sendJson(res, 201, exporter);
      }

      // Plots & Live GeoJSON Validator
      if (method === 'POST' && pathname === '/api/plots/validate') {
        requirePerm(actor, 'plots:read');
        const body = await readJsonBody(req);
        const result = validatePlotGeoJson(body.geometry, {
          commodity: body.commodity || 'COFFEE',
          declaredAreaSqm: body.declaredAreaSqm,
          protectedZones: store.getState().protectedZones || [],
          minDecimals: body.minDecimals !== undefined ? Number(body.minDecimals) : 6,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/plots') {
        requirePerm(actor, 'plots:read');
        const plots = (store.getState().plots || []).filter((p) => canAccessRegion(actor, p.regionCode));
        return sendJson(res, 200, { plots });
      }

      if (method === 'POST' && pathname === '/api/plots') {
        requirePerm(actor, 'plots:write');
        const body = await readJsonBody(req);
        const exp = (store.getState().exporters || []).find((e) => e.id === body.exporterId);
        const regionCode = String(body.regionCode || exp?.regionCode || 'SEA').trim().toUpperCase();
        enforceRegion(actor, regionCode);
        const plot = store.mutate((st) => registerPlot(st, actor, { ...body, regionCode }));
        emitLive('plot.registered', { plotId: plot.id, plotCode: plot.plotCode, geoValid: plot.validation.valid });
        return sendJson(res, 201, plot);
      }

      const plotCertMatch = pathname.match(/^\/api\/plots\/([^/]+)\/certify$/);
      if (method === 'POST' && plotCertMatch) {
        requirePerm(actor, 'plots:certify');
        const plotId = decodeURIComponent(plotCertMatch[1]);
        const existing = (store.getState().plots || []).find((p) => p.id === plotId);
        if (existing) enforceRegion(actor, existing.regionCode);
        const plot = store.mutate((st) => certifyPlot(st, actor, plotId));
        emitLive('plot.certified', { plotId: plot.id, plotCode: plot.plotCode, kid: plot.certificate.kid });
        return sendJson(res, 200, plot);
      }

      const plotGroundTruthMatch = pathname.match(/^\/api\/plots\/([^/]+)\/ground-truth$/);
      if (method === 'POST' && plotGroundTruthMatch) {
        requirePerm(actor, 'plots:certify');
        const plotId = decodeURIComponent(plotGroundTruthMatch[1]);
        const body = await readJsonBody(req);
        const plot = store.mutate((st) => {
          const p = (st.plots || []).find((x) => x.id === plotId);
          if (!p) {
            const err = new Error('Plot not found');
            err.status = 404;
            err.code = 'PLOT_NOT_FOUND';
            throw err;
          }
          enforceRegion(actor, p.regionCode);
          p.groundTruthCleared = Boolean(body.cleared);
          p.groundTruthNotes = String(body.notes || 'High-res 50cm satellite + field verification confirmed shade-tree pruning').trim();
          const { evaluatePlotCutoffAndLegality } = require('./risk-engine');
          p.cutoffEvaluation = evaluatePlotCutoffAndLegality(p, st);
          if (p.groundTruthCleared && p.cutoffEvaluation.deforestationFree) {
            p.status = 'PENDING_CERTIFICATION';
          }
          appendAudit(st, {
            action: 'plot.ground_truth_updated',
            actor,
            regionCode: p.regionCode,
            targetId: p.id,
            details: { cleared: p.groundTruthCleared, notes: p.groundTruthNotes },
          });
          return p;
        });
        return sendJson(res, 200, plot);
      }

      // Shipments
      if (method === 'GET' && pathname === '/api/shipments') {
        requirePerm(actor, 'shipments:read');
        const year = urlObj.searchParams.get('year') ? Number(urlObj.searchParams.get('year')) : null;
        const state = store.getState();
        const list = (state.shipments || [])
          .filter((s) => canAccessRegion(actor, s.regionCode) && (year === null || Number(s.reportingYear) === year))
          .map((s) => ({
            ...s,
            riskSummary: evaluateShipmentRisk(state, s),
            customsGate: evaluateCustomsGate(state, s.shipmentRef, s.reportingYear),
          }));
        return sendJson(res, 200, { shipments: list });
      }

      if (method === 'POST' && pathname === '/api/shipments') {
        requirePerm(actor, 'shipments:write');
        const body = await readJsonBody(req);
        const regionCode = String(body.regionCode || 'SEA').trim().toUpperCase();
        enforceRegion(actor, regionCode);

        const commCheck = validateCommodityAndHsCode(body.commodity, body.hsCode);
        if (!commCheck.valid) {
          return sendJson(res, 400, { error: commCheck.reason, code: commCheck.code });
        }
        const eoriCheck = validateEoriNumber(body.operatorEori || 'DE8492017462910');
        if (!eoriCheck.valid) {
          return sendJson(res, 400, { error: eoriCheck.reason, code: eoriCheck.code });
        }
        const netMassGrams = toBigIntInt(body.netMassGrams, 'netMassGrams');
        if (netMassGrams <= 0n) {
          return sendJson(res, 400, { error: 'netMassGrams must be positive integer grams', code: 'INVALID_NET_MASS' });
        }

        const allocations = Array.isArray(body.plotAllocations)
          ? body.plotAllocations.map((a) => ({
              plotId: String(a.plotId),
              allocatedMassGrams: toBigIntInt(a.allocatedMassGrams, 'allocatedMassGrams').toString(),
            }))
          : [];

        const shipment = store.mutate((st) => {
          const rec = {
            id: body.id || randomId('shp'),
            shipmentRef: String(body.shipmentRef || `SHP-${Date.now().toString(36).toUpperCase()}`).trim(),
            exporterId: body.exporterId || null,
            regionCode,
            reportingYear: Number(body.reportingYear || 2026),
            commodity: commCheck.commodity,
            hsCode: commCheck.hsCode,
            description: String(body.description || 'EUDR Regulated Commodity Shipment').trim(),
            scientificName: body.scientificName ? String(body.scientificName).trim() : null,
            operatorName: String(body.operatorName || 'Hanseatic Sustainable Commodities GmbH').trim(),
            operatorEori: eoriCheck.normalized,
            netMassGrams: netMassGrams.toString(),
            plotAllocations: allocations,
            upstreamDdsRefs: Array.isArray(body.upstreamDdsRefs) ? body.upstreamDdsRefs : [],
            createdBy: actorLabel(actor),
            createdAt: new Date().toISOString(),
          };
          st.shipments.push(rec);
          appendAudit(st, {
            action: 'shipment.registered',
            actor,
            regionCode,
            targetId: rec.id,
            details: { shipmentRef: rec.shipmentRef, commodity: rec.commodity, hsCode: rec.hsCode, netMassGrams: rec.netMassGrams },
          });
          return rec;
        });
        const state = store.getState();
        const riskSummary = evaluateShipmentRisk(state, shipment);
        emitLive('shipment.registered', { shipmentId: shipment.id, shipmentRef: shipment.shipmentRef, riskConclusion: riskSummary.riskConclusion });
        return sendJson(res, 201, { ...shipment, riskSummary });
      }

      // Risk Assessments / RMAPs
      if (method === 'GET' && pathname === '/api/risk-assessments') {
        requirePerm(actor, 'risks:read');
        const list = (store.getState().riskAssessments || []).filter((r) => canAccessRegion(actor, r.regionCode));
        return sendJson(res, 200, { riskAssessments: list });
      }

      if (method === 'POST' && pathname === '/api/risk-assessments') {
        requirePerm(actor, 'risks:write');
        const body = await readJsonBody(req);
        const sh = (store.getState().shipments || []).find((s) => s.id === body.shipmentId);
        if (sh) enforceRegion(actor, sh.regionCode);
        const assessment = store.mutate((st) => createRiskAssessment(st, actor, body));
        return sendJson(res, 201, assessment);
      }

      const rmapCertMatch = pathname.match(/^\/api\/risk-assessments\/([^/]+)\/certify$/);
      if (method === 'POST' && rmapCertMatch) {
        requirePerm(actor, 'risks:certify');
        const id = decodeURIComponent(rmapCertMatch[1]);
        const existing = (store.getState().riskAssessments || []).find((r) => r.id === id);
        if (existing) enforceRegion(actor, existing.regionCode);
        const assessment = store.mutate((st) => certifyRiskAssessment(st, actor, id));
        emitLive('risk_assessment.certified', { assessmentId: assessment.id, shipmentRef: assessment.shipmentRef });
        return sendJson(res, 200, assessment);
      }

      // Art. 31 Substantiated Concerns
      if (method === 'GET' && pathname === '/api/concerns') {
        requirePerm(actor, 'concerns:read');
        const list = (store.getState().substantiatedConcerns || []).filter((c) => canAccessRegion(actor, c.regionCode));
        return sendJson(res, 200, { concerns: list });
      }

      if (method === 'POST' && pathname === '/api/concerns') {
        requirePerm(actor, 'concerns:write');
        const body = await readJsonBody(req);
        const sh = body.shipmentId ? (store.getState().shipments || []).find((s) => s.id === body.shipmentId) : null;
        if (sh) enforceRegion(actor, sh.regionCode);
        const concern = store.mutate((st) => fileSubstantiatedConcern(st, actor, body));
        emitLive('concern.filed', { concernId: concern.id, severity: concern.severity, shipmentId: concern.shipmentId });
        return sendJson(res, 201, concern);
      }

      const concernResolveMatch = pathname.match(/^\/api\/concerns\/([^/]+)\/resolve$/);
      if (method === 'POST' && concernResolveMatch) {
        requirePerm(actor, 'concerns:resolve');
        const id = decodeURIComponent(concernResolveMatch[1]);
        const existing = (store.getState().substantiatedConcerns || []).find((c) => c.id === id);
        if (existing) enforceRegion(actor, existing.regionCode);
        const body = await readJsonBody(req);
        const concern = store.mutate((st) => resolveSubstantiatedConcern(st, actor, id, body));
        emitLive('concern.resolved', { concernId: concern.id });
        return sendJson(res, 200, concern);
      }

      // TRACES NT DDS Statements
      if (method === 'GET' && pathname === '/api/dds') {
        requirePerm(actor, 'dds:read');
        const year = urlObj.searchParams.get('year') ? Number(urlObj.searchParams.get('year')) : null;
        const list = (store.getState().ddsStatements || []).filter(
          (d) => canAccessRegion(actor, d.regionCode) && (year === null || Number(d.reportingYear) === year)
        );
        return sendJson(res, 200, { ddsStatements: list });
      }

      if (method === 'POST' && pathname === '/api/dds') {
        requirePerm(actor, 'dds:write');
        const body = await readJsonBody(req);
        const sh = (store.getState().shipments || []).find((s) => s.id === body.shipmentId || s.shipmentRef === body.shipmentRef);
        if (sh) enforceRegion(actor, sh.regionCode);
        const dds = store.mutate((st) => compileDdsStatement(st, actor, body));
        emitLive('dds.compiled', { ddsId: dds.id, referenceNumber: dds.referenceNumber, shipmentRef: dds.shipmentRef });
        return sendJson(res, 201, dds);
      }

      const ddsCertMatch = pathname.match(/^\/api\/dds\/([^/]+)\/certify$/);
      if (method === 'POST' && ddsCertMatch) {
        requirePerm(actor, 'dds:certify');
        const id = decodeURIComponent(ddsCertMatch[1]);
        const existing = (store.getState().ddsStatements || []).find((d) => d.id === id);
        if (existing) enforceRegion(actor, existing.regionCode);
        const dds = store.mutate((st) => certifyDdsStatement(st, actor, id));
        emitLive('dds.certified', { ddsId: dds.id, referenceNumber: dds.referenceNumber, shipmentRef: dds.shipmentRef });
        return sendJson(res, 200, dds);
      }

      const ddsXmlMatch = pathname.match(/^\/api\/dds\/([^/]+)\/xml$/);
      if (method === 'GET' && ddsXmlMatch) {
        requirePerm(actor, 'dds:read');
        const id = decodeURIComponent(ddsXmlMatch[1]);
        const dds = (store.getState().ddsStatements || []).find((d) => d.id === id || d.referenceNumber === id);
        if (!dds) return sendJson(res, 404, { error: 'DDS not found', code: 'DDS_NOT_FOUND' });
        enforceRegion(actor, dds.regionCode);
        return sendBuffer(res, 200, Buffer.from(exportDdsXml(dds), 'utf8'), 'application/xml; charset=utf-8');
      }

      // EU Customs Release Gate
      if (method === 'GET' && pathname === '/api/gate/customs') {
        requirePerm(actor, 'shipments:read');
        const shipmentRef = urlObj.searchParams.get('shipmentRef') || urlObj.searchParams.get('shipment');
        if (!shipmentRef) {
          return sendJson(res, 400, { error: 'Missing shipmentRef query parameter', code: 'MISSING_SHIPMENT_REF' });
        }
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const gate = evaluateCustomsGate(store.getState(), shipmentRef, year);
        enforceRegion(actor, gate.regionCode);
        return sendJson(res, 200, gate);
      }

      // Waivers & Regional Freezes
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:read');
        const list = (store.getState().waivers || []).filter((w) => canAccessRegion(actor, w.regionCode));
        return sendJson(res, 200, { waivers: list, regionFreezes: store.getState().regionFreezes || {} });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:write');
        const body = await readJsonBody(req);
        const sh = body.shipmentId && body.shipmentId !== '*'
          ? (store.getState().shipments || []).find((s) => s.id === body.shipmentId)
          : null;
        if (sh) enforceRegion(actor, sh.regionCode);
        const waiver = store.mutate((st) => createWaiver(st, actor, body));
        return sendJson(res, 201, waiver);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        requirePerm(actor, 'waivers:approve');
        const id = decodeURIComponent(waiverApproveMatch[1]);
        const existing = (store.getState().waivers || []).find((w) => w.id === id);
        if (existing) enforceRegion(actor, existing.regionCode);
        const waiver = store.mutate((st) => approveWaiver(st, actor, id));
        emitLive('waiver.approved', { waiverId: waiver.id, waivedCode: waiver.waivedCode });
        return sendJson(res, 200, waiver);
      }

      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        requirePerm(actor, 'waivers:approve');
        const id = decodeURIComponent(waiverRevokeMatch[1]);
        const existing = (store.getState().waivers || []).find((w) => w.id === id);
        if (existing) enforceRegion(actor, existing.regionCode);
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => revokeWaiver(st, actor, id, body.reason));
        return sendJson(res, 200, waiver);
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setRegionFreeze(st, actor, body.regionCode || 'GLOBAL', body.active !== false, body.reason));
        emitLive('governance.freeze_changed', freeze);
        return sendJson(res, 200, freeze);
      }

      // 24h Posture Radar
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requirePerm(actor, 'radar:run');
        const body = await readJsonBody(req);
        const sweep = store.mutate((st) => runPostureRadar(st, actor, body));
        emitLive('radar.sweep_completed', { sweepId: sweep.id, readinessPct: sweep.summary.readinessPct });
        return sendJson(res, 201, sweep);
      }

      if (method === 'GET' && pathname === '/api/radar/sweeps') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, { sweeps: store.getState().radarSweeps || [] });
      }

      // 5-Year AES-256-GCM AAD Land-Tenure Vault
      if (method === 'GET' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:read');
        const state = store.getState();
        const docs = (state.vault?.documents || [])
          .filter((d) => canAccessRegion(actor, d.regionCode))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: state.vault?.activeKekId,
          kekCount: (state.vault?.keks || []).length,
          documents: docs,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        const exp = body.exporterId ? (store.getState().exporters || []).find((e) => e.id === body.exporterId) : null;
        const regionCode = String(body.regionCode || exp?.regionCode || 'SEA').toUpperCase();
        enforceRegion(actor, regionCode);
        const meta = store.mutate((st) => storeVaultDocument(st, actor, { ...body, regionCode }));
        return sendJson(res, 201, meta);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, 'vault:rotate');
        const result = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, result);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requirePerm(actor, 'vault:decrypt');
        const id = decodeURIComponent(vaultDecryptMatch[1]);
        const doc = (store.getState().vault?.documents || []).find((d) => d.id === id);
        if (doc) enforceRegion(actor, doc.regionCode);
        const result = store.mutate((st) => decryptVaultDocument(st, actor, id));
        return sendJson(res, 200, result);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requirePerm(actor, 'vault:hold');
        const id = decodeURIComponent(vaultHoldMatch[1]);
        const doc = (store.getState().vault?.documents || []).find((d) => d.id === id);
        if (doc) enforceRegion(actor, doc.regionCode);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => setLegalHold(st, actor, id, body.enabled !== false, body.reason));
        return sendJson(res, 200, meta);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requirePerm(actor, 'vault:shred');
        const id = decodeURIComponent(vaultShredMatch[1]);
        const doc = (store.getState().vault?.documents || []).find((d) => d.id === id);
        if (doc) enforceRegion(actor, doc.regionCode);
        const meta = store.mutate((st) => shredVaultDocument(st, actor, id));
        return sendJson(res, 200, meta);
      }

      // Admin Portal Invites & Instant JTI Revocation
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessRegion(actor, i.regionCode))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites, revokedJtisCount: (store.getState().security?.revokedPortalJtis || []).length });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const exporter = (store.getState().exporters || []).find((e) => e.id === body.exporterId);
        if (!exporter) {
          return sendJson(res, 404, { error: 'Exporter not found', code: 'EXPORTER_NOT_FOUND' });
        }
        enforceRegion(actor, exporter.regionCode);
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        const created = store.mutate((st) => {
          const inv = {
            id: body.id || randomId('inv'),
            exporterId: exporter.id,
            exporterName: exporter.name,
            regionCode: exporter.regionCode,
            contactEmail: String(body.contactEmail || exporter.contactEmail || ''),
            pinHash: hashPin(pin),
            active: true,
            createdBy: actorLabel(actor),
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.push(inv);
          appendAudit(st, { action: 'portal.invite_created', actor, regionCode: exporter.regionCode, targetId: inv.id, details: { exporterId: exporter.id } });
          return inv;
        });
        const { pinHash, ...safeInv } = created;
        return sendJson(res, 201, { ...safeInv, pin });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
        store.mutate((st) => {
          if (!st.security.revokedPortalJtis.includes(jti)) {
            st.security.revokedPortalJtis.push(jti);
          }
          appendAudit(st, { action: 'portal.token_revoked', actor, targetId: jti, details: { jti } });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Webhooks & Dual-Secret Rotation + Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, { webhooks: state.webhooks || [], deliveries: (state.webhookDeliveries || []).slice(-50) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((st) => createWebhookEndpoint(st, actor, body, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, ep);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        requirePerm(actor, 'webhooks:write');
        const id = decodeURIComponent(whRotateMatch[1]);
        const ep = store.mutate((st) => rotateWebhookSecret(st, actor, id));
        return sendJson(res, 200, ep);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requirePerm(actor, 'webhooks:write');
        const id = decodeURIComponent(whReplayMatch[1]);
        const replayed = await replayDelivery(store.getState(), actor, id, { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        return sendJson(res, 200, replayed);
      }

      // JWKS Rotation & Offline Certificate Verification Endpoint
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm(actor, 'keys:rotate');
        const jwks = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, jwks);
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        const resVerify = verifyCertificateWithJwks(body.token, getJwks(store.getState()), body.expectedPrefix || null);
        return sendJson(res, 200, resVerify);
      }

      // Exports (Region-Scoped UTF-8 BOM CSV, GeoJSON, A4 HTML Dossier)
      if (method === 'GET' && pathname === '/api/exports/shipments.csv') {
        requirePerm(actor, 'exports:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const buf = exportShipmentsCsv(store.getState(), actor, year);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="eudrforge-shipments-${year}.csv"`,
        });
      }

      if (method === 'GET' && pathname === '/api/exports/plots.csv') {
        requirePerm(actor, 'exports:read');
        const buf = exportPlotsCsv(store.getState(), actor);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eudrforge-plots.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/dds.csv') {
        requirePerm(actor, 'exports:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const buf = exportDdsCsv(store.getState(), actor, year);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="eudrforge-dds-${year}.csv"`,
        });
      }

      if (method === 'GET' && pathname === '/api/exports/traces.geojson') {
        requirePerm(actor, 'exports:read');
        const shipmentId = urlObj.searchParams.get('shipmentId');
        const buf = exportGeoJsonBuffer(store.getState(), actor, shipmentId);
        return sendBuffer(res, 200, buf, 'application/geo+json; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eudrforge-traces-nt.geojson"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        requirePerm(actor, 'exports:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const html = exportAuditPackHtml(store.getState(), actor, year);
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'audit:read');
        const state = store.getState();
        const chain = verifyAuditChain(state.auditLog);
        const entries = (state.auditLog || [])
          .filter((e) => !e.regionCode || canAccessRegion(actor, e.regionCode))
          .slice(-100);
        return sendJson(res, 200, { chain, entries });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.details ? { details: err.details } : {}),
      });
    }
  }

  const server = http.createServer(handleRequest);

  return {
    server,
    store,
    sseHub,
    listen(port = Number(process.env.PORT || 3090), host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const instance = createServer();
  instance.listen().then(({ url }) => {
    console.log(`EUDRForge (EU 2023/1115 Deforestation Compliance Studio) listening on ${url}`);
  });
}

module.exports = { createServer };
