import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  applySecurityHeaders,
  canonicalJson,
  createRateLimiter,
  generateId,
  hashPin,
  safeEqual,
  sanitizeHostHeader,
  sha256Hex,
  signCertificate,
  stripDangerousKeys,
  verifyCertificate,
  verifyPin,
  verifyTotp
} from './security.js';
import { SubseaStore } from './store.js';
import { SseHub } from './sse-hub.js';
import { seedInitialData } from './seed.js';
import {
  buildIncidentRecord,
  classifySubseaScope,
  evaluateFirmwareRelease,
  evaluateMaritimeIntrusion,
  evaluateSubseaHardBlockGate,
  evaluateTelemetrySample,
  validateEicCode,
  validateFccSclFileNumber,
  validateIcpcSystemId,
  validateImoVessel,
  validateMmsi,
  validateSubseaAssetId,
  validateUnLocode
} from './subsea-engine.js';
import {
  createControlWaiver,
  evaluateCompliancePosture,
  updateControlStatus
} from './compliance-engine.js';
import {
  auditVaultIntegrity,
  retrieveVaultEvidence,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultEvidence,
  storeVaultEvidence
} from './vault-engine.js';
import {
  dispatchWebhookEvent,
  redactWebhook,
  registerWebhook,
  rotateWebhookSecret
} from './webhook-engine.js';
import {
  exportCablesCsv,
  exportControlsCsv,
  exportIncidentsCsv,
  exportMaritimeCsv,
  renderSubseaDossierHtml
} from './exporters.js';
import { buildOpenApiSpec } from './openapi.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const PROHIBITED_HRV_SET = new Set(['HUAWEI-MARINE', 'HMN-TECH', 'ZTE-SUBSEA', 'SANCTIONED-SLTE']);

const STATIC_FILES = new Map([
  ['/', { file: 'index.html', mime: 'text/html; charset=utf-8' }],
  ['/index.html', { file: 'index.html', mime: 'text/html; charset=utf-8' }],
  ['/portal', { file: 'portal.html', mime: 'text/html; charset=utf-8' }],
  ['/portal.html', { file: 'portal.html', mime: 'text/html; charset=utf-8' }],
  ['/styles.css', { file: 'styles.css', mime: 'text/css; charset=utf-8' }],
  ['/app.js', { file: 'app.js', mime: 'application/javascript; charset=utf-8' }],
  ['/portal.js', { file: 'portal.js', mime: 'application/javascript; charset=utf-8' }],
  ['/widget.js', { file: 'widget.js', mime: 'application/javascript; charset=utf-8' }]
]);

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    ...extraHeaders
  });
  res.end(payload);
}

async function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('PAYLOAD_TOO_LARGE'), { status: 413 }));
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
        const parsed = JSON.parse(raw);
        resolve(stripDangerousKeys(parsed));
      } catch {
        reject(Object.assign(new Error('INVALID_JSON_BODY'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req, urlObj) {
  const headerKey = req.headers['x-api-key'];
  if (headerKey) return String(headerKey).trim();
  const auth = String(req.headers.authorization || '').trim();
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  const queryKey = urlObj.searchParams.get('api_key');
  if (queryKey) return String(queryKey).trim();
  return '';
}

function computeDashboard(store) {
  const posture = evaluateCompliancePosture(store);
  const vaultAudit = auditVaultIntegrity(store);
  const chainAudit = store.verifyAuditChain();

  let totalDailyImpactUsd = 0n;
  let totalFiberTbps = 0n;
  let totalHvdcMw = 0n;
  for (const c of store.state.cables) {
    totalDailyImpactUsd += BigInt(c.scope?.metrics_bigint?.estimated_daily_outage_impact_usd || '0');
    totalFiberTbps += BigInt(c.scope?.metrics_bigint?.capacity_tbps || '0');
    totalHvdcMw += BigInt(c.scope?.metrics_bigint?.hvdc_capacity_mw || '0');
  }

  let openIncidentExposureUsd = 0n;
  for (const inc of store.state.incidents) {
    if (inc.status === 'OPEN') {
      openIncidentExposureUsd += BigInt(inc.exposure_bigint?.combined_usd_exposure || '0');
    }
  }

  return {
    product: 'SubseaSecForge',
    version: '1.0.0',
    generated_at: new Date().toISOString(),
    active_kid: store.state.keys.active_kid,
    emergency_freeze: store.state.emergency_freeze,
    fleet: {
      total_cables: store.state.cables.length,
      total_fiber_tbps: totalFiberTbps.toString(),
      total_hvdc_mw: totalHvdcMw.toString(),
      daily_economic_value_at_risk_usd: totalDailyImpactUsd.toString()
    },
    compliance: posture,
    security_posture: {
      gate_evaluations_total: store.state.gate_evaluations.length,
      gate_blocked_count: store.state.gate_evaluations.filter((g) => g.verdict === 'BLOCKED').length,
      firmware_releases_total: store.state.firmware_releases.length,
      telemetry_alerts_count: store.state.telemetry_samples.filter((t) => t.status === 'ALERT').length,
      maritime_critical_alerts: store.state.maritime_intrusions.filter((m) => m.threat_level === 'CRITICAL_SABOTAGE_OR_ANCHOR_DRAG').length,
      open_incidents: store.state.incidents.filter((i) => i.status === 'OPEN').length,
      open_incident_exposure_usd: openIncidentExposureUsd.toString(),
      hrv_vendors_blocked: store.state.vendors.filter((v) => v.hrv_restricted).length,
      certificates_issued: store.state.certificates.length
    },
    vault: vaultAudit,
    audit_chain: chainAudit
  };
}

export function createSubseaServer(options = {}) {
  const apiKey = options.apiKey || process.env.SUBSEASEC_API_KEY || 'subsea-dev-key-change-me';
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.resolve(__dirname, '../data/subseasecforge.json');
  const webhookOptions = {
    allowLocalhostForTest: Boolean(options.allowLocalhostWebhooksForTest),
    dryRun: Boolean(options.dryRunWebhooks)
  };
  const store = new SubseaStore(dataFile);
  if (options.seed !== false) {
    seedInitialData(store);
  }
  const sseHub = new SseHub(options.maxSseClients || 100);
  const checkRateLimit = createRateLimiter({
    windowMs: options.rateWindowMs || 60_000,
    maxRequests: options.rateMaxRequests || 600
  });

  const server = http.createServer(async (req, res) => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const safeHost = sanitizeHostHeader(req.headers.host, 'localhost:4128');
      const urlObj = new URL(req.url || '/', `http://${safeHost}`);
      const pathname = urlObj.pathname;

      applySecurityHeaders(res);

      // Rate limit per remote address
      const clientIp = req.socket?.remoteAddress || 'unknown';
      const rl = checkRateLimit(clientIp);
      res.setHeader('X-RateLimit-Remaining', String(rl.remaining));
      if (!rl.allowed) {
        sendJson(res, 429, { error: 'RATE_LIMIT_EXCEEDED', reset_at: new Date(rl.resetAt).toISOString() });
        return;
      }

      // Static UI assets (public)
      if (method === 'GET' && STATIC_FILES.has(pathname)) {
        const meta = STATIC_FILES.get(pathname);
        const fullPath = path.join(PUBLIC_DIR, meta.file);
        if (!fs.existsSync(fullPath)) {
          sendJson(res, 404, { error: 'STATIC_ASSET_NOT_FOUND' });
          return;
        }
        const content = fs.readFileSync(fullPath);
        res.writeHead(200, { 'Content-Type': meta.mime, 'Content-Length': content.length });
        res.end(content);
        return;
      }

      // Public endpoints (no operator API key required)
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          status: 'OK',
          product: 'SubseaSecForge',
          version: '1.0.0',
          uptime_sec: Math.floor(process.uptime()),
          active_kid: store.state.keys.active_kid,
          emergency_freeze_active: Boolean(store.state.emergency_freeze.active),
          cables_monitored: store.state.cables.length
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, store.getJwks());
        return;
      }

      if (method === 'GET' && pathname === '/api/openapi.json') {
        sendJson(res, 200, buildOpenApiSpec(req.headers.host, 'http'));
        return;
      }

      if (method === 'GET' && pathname === '/api/widget/summary') {
        const posture = evaluateCompliancePosture(store);
        const chainAudit = store.verifyAuditChain();
        sendJson(res, 200, {
          product: 'SubseaSecForge',
          compliance_score_pct: posture.compliance_score_pct,
          audit_regression_gate: posture.audit_regression_gate,
          cables_monitored: store.state.cables.length,
          controls_passed: posture.passed,
          controls_total: posture.total_controls,
          audit_chain_valid: chainAudit.valid,
          emergency_freeze_active: Boolean(store.state.emergency_freeze.active),
          active_kid: store.state.keys.active_kid
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/verify') {
        const body = await parseJsonBody(req);
        const result = verifyCertificate(body.certificate, store.state.keys.ed25519, body.expected_prefix || null);
        if (result.valid && result.payload?.jti && store.state.revoked_jtis.includes(result.payload.jti)) {
          sendJson(res, 200, { valid: false, reason: 'CERTIFICATE_REVOKED', jti: result.payload.jti });
          return;
        }
        sendJson(res, 200, result);
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const authHeader = String(req.headers.authorization || '').trim();
        const bearerToken = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
        const token =
          String(req.headers['x-portal-token'] || '').trim() ||
          bearerToken ||
          String(urlObj.searchParams.get('token') || '').trim();
        const pin =
          String(req.headers['x-portal-pin'] || '').trim() ||
          String(urlObj.searchParams.get('pin') || '').trim();
        const verified = verifyCertificate(token, store.state.keys.ed25519, 'SSPA1');
        if (!verified.valid) {
          sendJson(res, 401, { error: 'INVALID_PORTAL_TOKEN', reason: verified.reason });
          return;
        }
        const jti = verified.payload.jti;
        if (store.state.revoked_jtis.includes(jti)) {
          sendJson(res, 403, { error: 'PORTAL_TOKEN_REVOKED', jti });
          return;
        }
        const tokenRecord = store.state.portal_tokens.find((t) => t.jti === jti);
        if (tokenRecord?.pin_hash && !verifyPin(pin, tokenRecord.pin_hash)) {
          sendJson(res, 403, { error: 'PORTAL_PIN_REQUIRED_OR_INVALID' });
          return;
        }
        const scopedCableId = verified.payload.cable_system_id || null;
        let scopedCables;
        if (scopedCableId) {
          const matched = store.state.cables.find((c) => c.cable_system_id === scopedCableId);
          if (!matched) {
            sendJson(res, 404, { error: 'SCOPED_CABLE_NOT_FOUND' });
            return;
          }
          scopedCables = [matched];
        } else {
          scopedCables = store.state.cables;
        }
        const projectedCables = scopedCables.map((c) => ({
          cable_system_id: c.cable_system_id,
          name: c.name,
          cable_type: c.cable_type,
          landing_station_a: c.landing_station_a,
          landing_station_b: c.landing_station_b,
          fcc_scl_file_number: c.fcc_scl_file_number,
          entsoe_eic: c.entsoe_eic,
          criticality_tier: c.scope?.criticality_tier,
          applicable_regimes: c.scope?.applicable_regimes
        }));
        const posture = evaluateCompliancePosture(store);
        const vaultAudit = auditVaultIntegrity(store);
        const chainAudit = store.verifyAuditChain();
        const latestGate = [...store.state.gate_evaluations]
          .reverse()
          .find((g) => !scopedCableId || g.cable_system_id === scopedCableId);
        const scopedCerts = store.state.certificates
          .filter((c) => c.prefix !== 'SSPA1' && (!scopedCableId || c.subject === scopedCableId))
          .map((c) => ({ jti: c.jti, prefix: c.prefix, subject: c.subject, kid: c.kid, issued_at: c.issued_at }));
        const scopedIncidents = store.state.incidents
          .filter((i) => !scopedCableId || i.cable_system_id === scopedCableId)
          .map((i) => ({
            incident_id: i.incident_id,
            cable_system_id: i.cable_system_id,
            title: i.title,
            category: i.category,
            severity: i.severity,
            status: i.status,
            detected_at: i.detected_at,
            statutory_deadlines: i.statutory_deadlines
          }));

        const audience = verified.payload.audience || 'REGULATOR';
        // Strict Zero-Leakage projection: no vault ciphertexts, no KEKs, no webhook secrets, no TOTP secrets, no unscoped cables
        sendJson(res, 200, {
          portal_mode: 'ZERO_LEAKAGE_REGULATOR_CONSORTIUM',
          audience,
          recipient_org: audience,
          token_jti: jti,
          expires_at: new Date(verified.payload.exp * 1000).toISOString(),
          cable_system: scopedCableId ? projectedCables[0] : null,
          cables: projectedCables,
          compliance_summary: {
            compliance_score_pct: posture.compliance_score_pct,
            audit_regression_gate: posture.audit_regression_gate,
            controls_passed: posture.passed,
            controls_total: posture.total_controls
          },
          cryptographic_integrity: {
            audit_chain_valid: chainAudit.valid,
            vault_integrity_valid: vaultAudit.valid,
            active_kid: store.state.keys.active_kid
          },
          latest_hard_block_gate: latestGate
            ? {
                evaluation_id: latestGate.evaluation_id,
                cable_system_id: latestGate.cable_system_id,
                verdict: latestGate.verdict,
                evaluated_at: latestGate.evaluated_at,
                hard_blocks_triggered: latestGate.hard_blocks_triggered
              }
            : null,
          incidents: scopedIncidents,
          certificates: scopedCerts
        });
        return;
      }

      // Operator API Authentication Gate (Timing-Safe)
      const providedKey = extractApiKey(req, urlObj);
      if (!safeEqual(providedKey, apiKey)) {
        sendJson(res, 401, { error: 'UNAUTHORIZED_API_KEY' });
        return;
      }

      // Dashboard & SSE
      if (method === 'GET' && pathname === '/api/dashboard') {
        sendJson(res, 200, computeDashboard(store));
        return;
      }

      if (method === 'GET' && pathname === '/api/events') {
        sseHub.subscribe(req, res);
        return;
      }

      if (method === 'GET' && pathname === '/api/totp/status') {
        sendJson(res, 200, {
          enrolled: true,
          algorithm: 'SHA1',
          digits: 6,
          period_sec: 30,
          secret_configured: Boolean(store.state.totp_secret)
        });
        return;
      }

      // Domain Validators
      if (method === 'POST' && pathname === '/api/validators/check') {
        const body = await parseJsonBody(req);
        const results = {};
        if (body.icpc_system_id !== undefined) results.icpc_system_id = validateIcpcSystemId(body.icpc_system_id);
        if (body.un_locode !== undefined) results.un_locode = validateUnLocode(body.un_locode);
        if (body.fcc_scl_file_number !== undefined) results.fcc_scl_file_number = validateFccSclFileNumber(body.fcc_scl_file_number);
        if (body.imo_vessel !== undefined) results.imo_vessel = validateImoVessel(body.imo_vessel);
        if (body.mmsi !== undefined) results.mmsi = validateMmsi(body.mmsi);
        if (body.entsoe_eic !== undefined) results.entsoe_eic = validateEicCode(body.entsoe_eic);
        if (body.subsea_asset_id !== undefined) results.subsea_asset_id = validateSubseaAssetId(body.subsea_asset_id);
        const allValid = Object.values(results).every((r) => r.valid);
        sendJson(res, 200, { all_valid: allValid, results });
        return;
      }

      // Cables CRUD
      if (method === 'GET' && pathname === '/api/cables') {
        sendJson(res, 200, { cables: store.state.cables });
        return;
      }

      if (method === 'POST' && pathname === '/api/cables') {
        const body = await parseJsonBody(req);
        const icpcCheck = validateIcpcSystemId(body.cable_system_id);
        if (!icpcCheck.valid) {
          sendJson(res, 400, { error: 'INVALID_ICPC_SYSTEM_ID', detail: icpcCheck });
          return;
        }
        const locA = validateUnLocode(body.landing_station_a);
        const locB = validateUnLocode(body.landing_station_b);
        if (!locA.valid || !locB.valid) {
          sendJson(res, 400, { error: 'INVALID_UN_LOCODE', landing_station_a: locA, landing_station_b: locB });
          return;
        }
        if (body.fcc_scl_file_number) {
          const fccCheck = validateFccSclFileNumber(body.fcc_scl_file_number);
          if (!fccCheck.valid) {
            sendJson(res, 400, { error: 'INVALID_FCC_SCL_FILE_NUMBER', detail: fccCheck });
            return;
          }
        }
        if (body.entsoe_eic) {
          const eicCheck = validateEicCode(body.entsoe_eic);
          if (!eicCheck.valid) {
            sendJson(res, 400, { error: 'INVALID_ENTSOE_EIC', detail: eicCheck });
            return;
          }
        }
        if (body.repair_vessel_imo) {
          const imoCheck = validateImoVessel(body.repair_vessel_imo);
          if (!imoCheck.valid) {
            sendJson(res, 400, { error: 'INVALID_IMO_VESSEL', detail: imoCheck });
            return;
          }
        }
        if (store.state.cables.some((c) => c.cable_system_id === icpcCheck.normalized)) {
          sendJson(res, 409, { error: 'CABLE_SYSTEM_ID_ALREADY_EXISTS' });
          return;
        }
        const cable = {
          cable_system_id: icpcCheck.normalized,
          name: String(body.name || icpcCheck.normalized),
          cable_type: String(body.cable_type || 'telecom_fiber').toLowerCase(),
          landing_station_a: locA.normalized,
          landing_station_b: locB.normalized,
          fcc_scl_file_number: body.fcc_scl_file_number ? String(body.fcc_scl_file_number).toUpperCase() : null,
          entsoe_eic: body.entsoe_eic ? String(body.entsoe_eic).toUpperCase() : null,
          length_km: Number(body.length_km || 0),
          capacity_tbps: Number(body.capacity_tbps || 0),
          hvdc_capacity_mw: Number(body.hvdc_capacity_mw || 0),
          pfe_voltage_v: Number(body.pfe_voltage_v || 0),
          repeater_count: Number(body.repeater_count || 0),
          wet_plant_vendor: String(body.wet_plant_vendor || 'UNSPECIFIED').toUpperCase(),
          cls_operator: String(body.cls_operator || 'Consortium Operator'),
          repair_vessel_imo: body.repair_vessel_imo ? validateImoVessel(body.repair_vessel_imo).normalized : null,
          created_at: new Date().toISOString()
        };
        cable.scope = classifySubseaScope(cable);
        store.state.cables.push(cable);
        store.appendAudit('CABLE_REGISTERED', body.actor || 'operator', {
          cable_system_id: cable.cable_system_id,
          criticality_tier: cable.scope.criticality_tier
        });
        store.save();
        sseHub.broadcast('cable.registered', { cable_system_id: cable.cable_system_id, tier: cable.scope.criticality_tier });
        sendJson(res, 201, { cable });
        return;
      }

      if (method === 'GET' && pathname.startsWith('/api/cables/')) {
        const cableId = decodeURIComponent(pathname.slice('/api/cables/'.length)).toUpperCase();
        const cable = store.state.cables.find((c) => c.cable_system_id === cableId);
        if (!cable) {
          sendJson(res, 404, { error: 'CABLE_NOT_FOUND' });
          return;
        }
        sendJson(res, 200, { cable });
        return;
      }

      // 5-Rule Subsea Hard-Block Gate
      if (method === 'GET' && pathname === '/api/gates') {
        sendJson(res, 200, { evaluations: store.state.gate_evaluations });
        return;
      }

      if (method === 'POST' && pathname === '/api/gates/evaluate') {
        const body = await parseJsonBody(req);
        const evaluation = evaluateSubseaHardBlockGate(body);
        let certObj = null;
        if (evaluation.verdict === 'PASS') {
          certObj = signCertificate(
            'SSCG1',
            {
              cable_system_id: evaluation.cable_system_id,
              evaluation_id: evaluation.evaluation_id,
              verdict: 'PASS',
              hard_blocks_triggered: 0
            },
            store.getActiveSigningKey()
          );
          evaluation.certificate_jti = certObj.jti;
          store.recordCertificate(certObj);
        }
        store.state.gate_evaluations.push(evaluation);
        store.appendAudit('HARD_BLOCK_GATE_EVALUATED', body.actor || 'operator', {
          cable_system_id: evaluation.cable_system_id,
          verdict: evaluation.verdict,
          blocks: evaluation.hard_blocks.map((b) => b.code)
        });
        store.save();
        sseHub.broadcast('gate.evaluated', {
          cable_system_id: evaluation.cable_system_id,
          verdict: evaluation.verdict,
          hard_blocks_triggered: evaluation.hard_blocks_triggered
        });
        if (evaluation.verdict === 'BLOCKED') {
          await dispatchWebhookEvent(store, 'gate.blocked', evaluation, webhookOptions);
        }
        sendJson(res, evaluation.http_status_recommendation, {
          evaluation,
          certificate: certObj ? certObj.certificate : null,
          certificate_jti: certObj ? certObj.jti : null
        });
        return;
      }

      // Firmware OTA Gate & Global Emergency Freeze
      if (method === 'GET' && pathname === '/api/firmware') {
        sendJson(res, 200, {
          emergency_freeze: store.state.emergency_freeze,
          releases: store.state.firmware_releases
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/firmware/evaluate') {
        const body = await parseJsonBody(req);
        if (body.asset_id) {
          const assetCheck = validateSubseaAssetId(body.asset_id);
          if (!assetCheck.valid) {
            sendJson(res, 400, { error: 'INVALID_SUBSEA_ASSET_ID', detail: assetCheck });
            return;
          }
        }
        const totpValid = verifyTotp(store.state.totp_secret, body.totp_code);
        const result = evaluateFirmwareRelease(body, {
          emergencyFreezeActive: Boolean(store.state.emergency_freeze.active),
          totpValid
        });
        let certObj = null;
        if (result.verdict === 'APPROVED') {
          certObj = signCertificate(
            'SSFW1',
            {
              cable_system_id: result.cable_system_id,
              release_id: result.release_id,
              asset_id: result.asset_id,
              firmware_version: result.firmware_version,
              sha256_digest: body.sha256_digest,
              loto_permit_id: body.loto_permit_id
            },
            store.getActiveSigningKey()
          );
          result.certificate_jti = certObj.jti;
          store.recordCertificate(certObj);
        }
        store.state.firmware_releases.push(result);
        store.appendAudit('FIRMWARE_GATE_EVALUATED', body.approver_id || 'operator', {
          release_id: result.release_id,
          verdict: result.verdict,
          failure_codes: result.failures.map((f) => f.code)
        });
        store.save();
        sseHub.broadcast('firmware.evaluated', {
          release_id: result.release_id,
          cable_system_id: result.cable_system_id,
          verdict: result.verdict
        });
        sendJson(res, result.http_status, {
          release: result,
          certificate: certObj ? certObj.certificate : null,
          certificate_jti: certObj ? certObj.jti : null
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/emergency-freeze') {
        const body = await parseJsonBody(req);
        if (!body.actor || !body.approver_id || body.actor === body.approver_id) {
          sendJson(res, 400, { error: 'DUAL_CONTROL_REQUIRED' });
          return;
        }
        if (!verifyTotp(store.state.totp_secret, body.totp_code)) {
          sendJson(res, 401, { error: 'INVALID_TOTP_2FA' });
          return;
        }
        const active = Boolean(body.active);
        store.state.emergency_freeze = {
          active,
          reason: active ? String(body.reason || 'Subsea OT Threat / Maritime Alert') : null,
          activated_by: active ? `${body.actor} + ${body.approver_id}` : null,
          activated_at: active ? new Date().toISOString() : null
        };
        store.appendAudit(active ? 'EMERGENCY_FREEZE_ACTIVATED' : 'EMERGENCY_FREEZE_RELEASED', body.actor, {
          approver_id: body.approver_id,
          reason: body.reason || null
        });
        store.save();
        sseHub.broadcast('emergency.freeze', store.state.emergency_freeze);
        await dispatchWebhookEvent(store, 'emergency.freeze', store.state.emergency_freeze, webhookOptions);
        sendJson(res, 200, { emergency_freeze: store.state.emergency_freeze });
        return;
      }

      // Telemetry & Physics Engine
      if (method === 'GET' && pathname === '/api/telemetry') {
        sendJson(res, 200, { samples: store.state.telemetry_samples });
        return;
      }

      if (method === 'POST' && pathname === '/api/telemetry') {
        const body = await parseJsonBody(req);
        const evaluated = evaluateTelemetrySample(body, store.state.telemetry_samples);
        store.state.telemetry_samples.push(evaluated);
        store.appendAudit('TELEMETRY_INGESTED', body.actor || 'otdr-sensor', {
          sample_id: evaluated.sample_id,
          cable_system_id: evaluated.cable_system_id,
          status: evaluated.status,
          anomalies: evaluated.anomalies.map((a) => a.code)
        });
        store.save();
        sseHub.broadcast('telemetry.ingested', {
          sample_id: evaluated.sample_id,
          cable_system_id: evaluated.cable_system_id,
          status: evaluated.status
        });
        if (evaluated.status === 'ALERT') {
          await dispatchWebhookEvent(store, 'telemetry.alert', evaluated, webhookOptions);
        }
        sendJson(res, 201, { sample: evaluated });
        return;
      }

      // Maritime AIS Corridor Intrusion Radar
      if (method === 'GET' && pathname === '/api/maritime/intrusions') {
        sendJson(res, 200, { intrusions: store.state.maritime_intrusions });
        return;
      }

      if (method === 'POST' && pathname === '/api/maritime/intrusions') {
        const body = await parseJsonBody(req);
        const alert = evaluateMaritimeIntrusion(body);
        let certObj = null;
        if (alert.threat_level === 'CRITICAL_SABOTAGE_OR_ANCHOR_DRAG' || alert.threat_level === 'HIGH_CORRIDOR_INTRUSION') {
          certObj = signCertificate(
            'SSMR1',
            {
              cable_system_id: alert.cable_system_id,
              alert_id: alert.alert_id,
              vessel_imo: alert.vessel.imo,
              threat_level: alert.threat_level,
              total_estimated_usd_exposure: alert.blast_radius_bigint.total_estimated_usd_exposure
            },
            store.getActiveSigningKey()
          );
          alert.certificate_jti = certObj.jti;
          store.recordCertificate(certObj);
        }
        store.state.maritime_intrusions.push(alert);
        store.appendAudit('MARITIME_INTRUSION_EVALUATED', body.actor || 'ais-radar', {
          alert_id: alert.alert_id,
          cable_system_id: alert.cable_system_id,
          threat_level: alert.threat_level
        });
        store.save();
        sseHub.broadcast('maritime.intrusion', {
          alert_id: alert.alert_id,
          cable_system_id: alert.cable_system_id,
          threat_level: alert.threat_level
        });
        if (alert.threat_level !== 'LOW') {
          await dispatchWebhookEvent(store, 'maritime.intrusion', alert, webhookOptions);
        }
        sendJson(res, 201, {
          intrusion: alert,
          certificate: certObj ? certObj.certificate : null,
          certificate_jti: certObj ? certObj.jti : null
        });
        return;
      }

      // Cyber-Physical Incidents Studio
      if (method === 'GET' && pathname === '/api/incidents') {
        sendJson(res, 200, { incidents: store.state.incidents });
        return;
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const body = await parseJsonBody(req);
        const incident = buildIncidentRecord(body);
        const certObj = signCertificate(
          'SSIN1',
          {
            cable_system_id: incident.cable_system_id,
            incident_id: incident.incident_id,
            severity: incident.severity,
            fcc_nors_dirt_2h: incident.statutory_deadlines.fcc_nors_dirt_2h,
            eu_nis2_early_warning_24h: incident.statutory_deadlines.eu_nis2_cer_cisa_early_warning_24h,
            combined_usd_exposure: incident.exposure_bigint.combined_usd_exposure
          },
          store.getActiveSigningKey()
        );
        incident.certificate_jti = certObj.jti;
        store.state.incidents.push(incident);
        store.recordCertificate(certObj);
        store.appendAudit('INCIDENT_DECLARED', body.actor || 'soc-commander', {
          incident_id: incident.incident_id,
          cable_system_id: incident.cable_system_id,
          severity: incident.severity
        });
        store.save();
        sseHub.broadcast('incident.declared', {
          incident_id: incident.incident_id,
          cable_system_id: incident.cable_system_id,
          severity: incident.severity
        });
        await dispatchWebhookEvent(store, 'incident.declared', incident, webhookOptions);
        sendJson(res, 201, { incident, certificate: certObj.certificate, certificate_jti: certObj.jti });
        return;
      }

      if (method === 'POST' && pathname.startsWith('/api/incidents/') && pathname.endsWith('/acknowledge')) {
        const id = decodeURIComponent(pathname.slice('/api/incidents/'.length, -'/acknowledge'.length));
        const body = await parseJsonBody(req);
        const inc = store.state.incidents.find((i) => i.incident_id === id);
        if (!inc) {
          sendJson(res, 404, { error: 'INCIDENT_NOT_FOUND' });
          return;
        }
        inc.status = body.status === 'RESOLVED' ? 'RESOLVED' : 'ACKNOWLEDGED';
        inc.acknowledged_by = String(body.actor || 'operator');
        inc.acknowledged_at = new Date().toISOString();
        store.appendAudit('INCIDENT_UPDATED', inc.acknowledged_by, { incident_id: id, status: inc.status });
        store.save();
        sendJson(res, 200, { incident: inc });
        return;
      }

      // 18 Controls & Waivers & Posture
      if (method === 'GET' && pathname === '/api/controls') {
        sendJson(res, 200, { controls: store.state.controls });
        return;
      }

      if (method === 'PATCH' && pathname.startsWith('/api/controls/')) {
        const controlId = decodeURIComponent(pathname.slice('/api/controls/'.length)).toUpperCase();
        const body = await parseJsonBody(req);
        const result = updateControlStatus(store, controlId, body.status, body.actor || 'operator', body.evidence_note || '');
        if (!result.ok) {
          sendJson(res, result.status, { error: result.error });
          return;
        }
        sseHub.broadcast('control.updated', { control_id: controlId, status: result.control.status });
        sendJson(res, 200, { control: result.control });
        return;
      }

      if (method === 'GET' && pathname === '/api/compliance/posture') {
        const posture = evaluateCompliancePosture(store);
        let certObj = null;
        if (urlObj.searchParams.get('sign') === 'true') {
          certObj = signCertificate(
            'SSAU1',
            {
              subject: 'FLEET_COMPLIANCE_POSTURE',
              compliance_score_pct: posture.compliance_score_pct,
              audit_regression_gate: posture.audit_regression_gate,
              passed: posture.passed,
              waived: posture.waived,
              failing: posture.failing
            },
            store.getActiveSigningKey()
          );
          store.recordCertificate(certObj);
          store.save();
        }
        sendJson(res, 200, {
          posture,
          certificate: certObj ? certObj.certificate : null,
          certificate_jti: certObj ? certObj.jti : null
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/waivers') {
        sendJson(res, 200, { waivers: store.state.waivers });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const body = await parseJsonBody(req);
        const totpValid = verifyTotp(store.state.totp_secret, body.totp_code);
        const result = createControlWaiver(store, body, totpValid);
        if (!result.ok) {
          sendJson(res, result.status, { error: result.error, message: result.message });
          return;
        }
        const certObj = signCertificate(
          'SSWV1',
          {
            subject: result.waiver.control_id,
            waiver_id: result.waiver.waiver_id,
            control_id: result.waiver.control_id,
            approver_id: result.waiver.approver_id,
            expires_at: result.waiver.expires_at
          },
          store.getActiveSigningKey()
        );
        result.waiver.certificate_jti = certObj.jti;
        store.recordCertificate(certObj);
        store.save();
        sendJson(res, 201, { waiver: result.waiver, certificate: certObj.certificate, certificate_jti: certObj.jti });
        return;
      }

      // Supply-Chain Vendors (HRV Screening)
      if (method === 'GET' && pathname === '/api/vendors') {
        sendJson(res, 200, { vendors: store.state.vendors });
        return;
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const body = await parseJsonBody(req);
        const normalizedName = String(body.name || '').trim().toUpperCase();
        if (!normalizedName) {
          sendJson(res, 400, { error: 'VENDOR_NAME_REQUIRED' });
          return;
        }
        const isHrv = PROHIBITED_HRV_SET.has(normalizedName) || Boolean(body.hrv_flag);
        const vendor = {
          vendor_id: generateId('vnd'),
          name: normalizedName,
          category: String(body.category || 'WET_PLANT_SLTE_PFE').toUpperCase(),
          jurisdiction: String(body.jurisdiction || 'UNKNOWN').toUpperCase(),
          hrv_restricted: isHrv,
          clearance_status: isHrv ? 'BLOCKED_HRV' : 'APPROVED',
          eu_2024_779_compliant: !isHrv,
          team_telecom_cleared: !isHrv,
          last_audited_at: new Date().toISOString()
        };
        let certObj = null;
        if (!isHrv) {
          certObj = signCertificate(
            'SSVN1',
            {
              subject: vendor.name,
              vendor_id: vendor.vendor_id,
              category: vendor.category,
              jurisdiction: vendor.jurisdiction,
              clearance_status: vendor.clearance_status
            },
            store.getActiveSigningKey()
          );
          vendor.certificate_jti = certObj.jti;
          store.recordCertificate(certObj);
        }
        store.state.vendors.push(vendor);
        store.appendAudit('VENDOR_SCREENED', body.actor || 'supply-chain-officer', {
          vendor_id: vendor.vendor_id,
          name: vendor.name,
          clearance_status: vendor.clearance_status
        });
        store.save();
        sendJson(res, isHrv ? 423 : 201, {
          vendor,
          certificate: certObj ? certObj.certificate : null,
          certificate_jti: certObj ? certObj.jti : null
        });
        return;
      }

      // 15-Year AES-256-GCM AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault/audit') {
        sendJson(res, 200, auditVaultIntegrity(store));
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const body = await parseJsonBody(req);
        const rotated = rotateVaultKek(store, body.actor || 'security-admin');
        sendJson(res, 200, rotated);
        return;
      }

      if (method === 'GET' && pathname === '/api/vault') {
        const metadata = store.state.vault_records.map((r) => ({
          record_id: r.record_id,
          cable_system_id: r.cable_system_id,
          classification: r.classification,
          evidence_type: r.evidence_type,
          retention_days: r.retention_days,
          retention_until: r.retention_until,
          legal_hold: r.legal_hold,
          kek_id: r.kek_id,
          plaintext_sha256: r.plaintext_sha256,
          shredded: r.shredded,
          created_at: r.created_at
        }));
        sendJson(res, 200, { active_kek_id: store.state.keys.active_kek_id, records: metadata });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const body = await parseJsonBody(req);
        const record = storeVaultEvidence(store, body, body.actor || 'operator');
        sendJson(res, 201, {
          record: {
            record_id: record.record_id,
            cable_system_id: record.cable_system_id,
            classification: record.classification,
            evidence_type: record.evidence_type,
            retention_days: record.retention_days,
            retention_until: record.retention_until,
            legal_hold: record.legal_hold,
            kek_id: record.kek_id,
            plaintext_sha256: record.plaintext_sha256
          }
        });
        return;
      }

      if (method === 'PATCH' && pathname.startsWith('/api/vault/') && pathname.endsWith('/legal-hold')) {
        const recordId = decodeURIComponent(pathname.slice('/api/vault/'.length, -'/legal-hold'.length));
        const body = await parseJsonBody(req);
        const updated = setVaultLegalHold(store, recordId, body.legal_hold, body.actor || 'legal-counsel');
        if (!updated.ok) {
          sendJson(res, updated.status, { error: updated.error });
          return;
        }
        sendJson(res, 200, updated);
        return;
      }

      if (method === 'POST' && pathname.startsWith('/api/vault/') && pathname.endsWith('/shred')) {
        const recordId = decodeURIComponent(pathname.slice('/api/vault/'.length, -'/shred'.length));
        const body = await parseJsonBody(req);
        const totpValid = verifyTotp(store.state.totp_secret, body.totp_code);
        const result = shredVaultEvidence(store, recordId, {
          actor: body.actor,
          approver_id: body.approver_id,
          totpValid
        });
        if (!result.ok) {
          sendJson(res, result.status, { error: result.error, message: result.message });
          return;
        }
        sendJson(res, 200, result);
        return;
      }

      if (method === 'GET' && pathname.startsWith('/api/vault/')) {
        const recordId = decodeURIComponent(pathname.slice('/api/vault/'.length));
        const retrieved = retrieveVaultEvidence(store, recordId);
        if (!retrieved.ok) {
          sendJson(res, retrieved.status, { error: retrieved.error, detail: retrieved.detail });
          return;
        }
        sendJson(res, 200, { record: retrieved.record });
        return;
      }

      // Certificates & Ed25519 Key Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        sendJson(res, 200, { active_kid: store.state.keys.active_kid, certificates: store.state.certificates });
        return;
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const fresh = store.rotateSigningKey();
        sendJson(res, 200, { active_kid: fresh.kid, total_keys_in_jwks: store.state.keys.ed25519.length });
        return;
      }

      // Zero-Leakage Regulator / Consortium Portal Token Minting & Revocation
      if (method === 'POST' && pathname === '/api/portal/tokens') {
        const body = await parseJsonBody(req);
        const rawCableId = String(body.cable_system_id || '').trim().toUpperCase();
        const cableId = rawCableId || null;
        if (cableId) {
          const cable = store.state.cables.find((c) => c.cable_system_id === cableId);
          if (!cable) {
            sendJson(res, 404, { error: 'CABLE_NOT_FOUND' });
            return;
          }
        }
        const ttlHours = Math.min(720, Math.max(1, Number(body.ttl_hours || 24)));
        const exp = Math.floor(Date.now() / 1000) + ttlHours * 3600;
        const audience = String(body.audience || body.recipient_org || 'REGULATOR_INSPECTOR');
        const certObj = signCertificate(
          'SSPA1',
          {
            cable_system_id: cableId,
            audience,
            exp
          },
          store.getActiveSigningKey()
        );
        const tokenMeta = {
          jti: certObj.jti,
          cable_system_id: cableId,
          audience,
          issued_at: certObj.issued_at,
          expires_at: new Date(exp * 1000).toISOString(),
          pin_hash: body.pin ? hashPin(body.pin) : null,
          revoked: false
        };
        store.state.portal_tokens.push(tokenMeta);
        store.recordCertificate(certObj);
        store.appendAudit('PORTAL_TOKEN_MINTED', body.actor || 'compliance-officer', {
          jti: certObj.jti,
          cable_system_id: cableId || 'FLEET',
          pin_protected: Boolean(body.pin)
        });
        store.save();
        sendJson(res, 201, {
          jti: certObj.jti,
          token: certObj.certificate,
          cable_system_id: cableId,
          audience,
          expires_at: tokenMeta.expires_at,
          pin_protected: Boolean(body.pin)
        });
        return;
      }

      if (method === 'POST' && pathname.startsWith('/api/portal/tokens/') && pathname.endsWith('/revoke')) {
        const jti = decodeURIComponent(pathname.slice('/api/portal/tokens/'.length, -'/revoke'.length));
        if (!store.state.revoked_jtis.includes(jti)) {
          store.state.revoked_jtis.push(jti);
        }
        const meta = store.state.portal_tokens.find((t) => t.jti === jti);
        if (meta) meta.revoked = true;
        store.appendAudit('PORTAL_TOKEN_REVOKED', 'compliance-officer', { jti });
        store.save();
        sendJson(res, 200, { revoked: true, jti });
        return;
      }

      // Webhooks (SSRF-hardened + Secret Redaction + Dual-HMAC Rotation)
      if (method === 'GET' && pathname === '/api/webhooks') {
        sendJson(res, 200, { webhooks: store.state.webhooks.map(redactWebhook) });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const body = await parseJsonBody(req);
        const created = registerWebhook(store, body, webhookOptions);
        if (!created.ok) {
          sendJson(res, created.status, { error: created.error });
          return;
        }
        sendJson(res, 201, created);
        return;
      }

      if (method === 'POST' && pathname.startsWith('/api/webhooks/') && pathname.endsWith('/rotate-secret')) {
        const webhookId = decodeURIComponent(pathname.slice('/api/webhooks/'.length, -'/rotate-secret'.length));
        const rotated = rotateWebhookSecret(store, webhookId);
        if (!rotated.ok) {
          sendJson(res, rotated.status, { error: rotated.error });
          return;
        }
        sendJson(res, 200, rotated);
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks/test') {
        const body = await parseJsonBody(req);
        const deliveries = await dispatchWebhookEvent(
          store,
          String(body.event || 'subsea.test'),
          { message: 'SubseaSecForge signed test webhook', ts: new Date().toISOString() },
          webhookOptions
        );
        sendJson(res, 200, { deliveries });
        return;
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        sendJson(res, 200, { deliveries: store.state.webhook_deliveries });
        return;
      }

      // Exports (A4 HTML Dossier with SHA-256 CSP style hash & OWASP Formula-Neutralized CSV)
      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        const cableId = urlObj.searchParams.get('cable_system_id') || null;
        const { html, csp } = renderSubseaDossierHtml(store, cableId);
        applySecurityHeaders(res, { csp });
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(html)
        });
        res.end(html);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/csv') {
        const type = String(urlObj.searchParams.get('type') || 'cables').toLowerCase();
        let csv;
        if (type === 'incidents') csv = exportIncidentsCsv(store);
        else if (type === 'controls') csv = exportControlsCsv(store);
        else if (type === 'maritime') csv = exportMaritimeCsv(store);
        else csv = exportCablesCsv(store);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="subseasecforge-${type}.csv"`,
          'Content-Length': Buffer.byteLength(csv)
        });
        res.end(csv);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/bundle.json') {
        const posture = evaluateCompliancePosture(store);
        const vaultAudit = auditVaultIntegrity(store);
        const chainAudit = store.verifyAuditChain();
        const exportedCertificates = store.state.certificates.filter((c) => c.prefix !== 'SSPA1');
        const bundleBody = {
          product: 'SubseaSecForge',
          version: '1.0.0',
          exported_at: new Date().toISOString(),
          jwks: store.getJwks(),
          posture,
          vault_audit: vaultAudit,
          audit_chain: {
            ...chainAudit,
            entries: store.state.audit_ledger
          },
          certificates: exportedCertificates
        };
        const bundleSha256 = sha256Hex(canonicalJson(bundleBody));
        const bundleCert = signCertificate(
          'SSAU1',
          {
            subject: 'OFFLINE_AUDIT_BUNDLE',
            bundle_sha256: bundleSha256,
            compliance_score_pct: posture.compliance_score_pct,
            audit_chain_tip: chainAudit.tip_hash,
            certificate_count: exportedCertificates.length
          },
          store.getActiveSigningKey()
        );
        sendJson(res, 200, {
          ...bundleBody,
          bundle_sha256: bundleSha256,
          bundle_certificate: bundleCert.certificate,
          bundle_certificate_jti: bundleCert.jti
        });
        return;
      }

      // Tamper-Evident Audit Ledger
      if (method === 'GET' && pathname === '/api/audit-ledger') {
        sendJson(res, 200, { entries: store.state.audit_ledger });
        return;
      }

      if (method === 'GET' && pathname === '/api/audit-ledger/verify') {
        sendJson(res, 200, store.verifyAuditChain());
        return;
      }

      sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', method, path: pathname });
    } catch (err) {
      const status = err.status || 500;
      sendJson(res, status, { error: err.message || 'INTERNAL_SERVER_ERROR' });
    }
  });

  server.on('close', () => {
    sseHub.close();
  });

  return { server, store, sseHub, apiKey };
}

export function startServer(options = {}) {
  const host = options.host || process.env.HOST || '127.0.0.1';
  const port = Number(options.port ?? process.env.PORT ?? 4128);
  const instance = createSubseaServer(options);
  return new Promise((resolve) => {
    instance.server.listen(port, host, () => {
      const addr = instance.server.address();
      resolve({ ...instance, host, port: typeof addr === 'object' && addr ? addr.port : port });
    });
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  startServer().then(({ host, port }) => {
    console.log(`SubseaSecForge v1.0.0 listening on http://${host}:${port}`);
  });
}
