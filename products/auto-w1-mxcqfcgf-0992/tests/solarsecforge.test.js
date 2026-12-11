'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const execFileAsync = promisify(execFile);

const { createServer } = require('../src/server');
const {
  validateEiaPlantCode,
  validateNercNcrId,
  computeEntsoeEicCheckChar,
  validateEntsoeEicCode,
  validateLfdi,
  deriveSfdiFromLfdi,
  validateSfdi,
  validateSunSpecModels,
  classifySolarRegulatoryScope,
  evaluateInverterOtGate,
  evaluateFirmwareOtaGate,
  computeSolarIncidentExposure,
} = require('../src/solarsec-engine');
const { verifyCertificateToken, verifyAuditChain } = require('../src/security');
const { SolarSecForgeClient, createSolarReleaseGateMiddleware } = require('../sdk');

const ADMIN_KEY = 'ssf_admin_local_dev_key';
const CISO_KEY = 'ssf_ciso_dev_key';
const DIRECTOR_KEY = 'ssf_director_dev_key';
const ENGINEER_KEY = 'ssf_engineer_dev_key';
const AUDITOR_KEY = 'ssf_auditor_dev_key';

const CISO_ESIG = { pin: '112233', mfaCode: '654321', meaning: 'GRID_OT_CISO_APPROVAL' };
const DIRECTOR_ESIG = { pin: '445566', mfaCode: '123456', meaning: 'PLANT_DIRECTOR_APPROVAL' };

let tmpDir;
let app;
let baseUrl;

async function api(method, urlPath, { apiKey = ADMIN_KEY, body = undefined, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (apiKey !== null) reqHeaders['x-api-key'] = apiKey;
  if (body !== undefined && !reqHeaders['Content-Type']) reqHeaders['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: reqHeaders,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test.before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'solarsecforge-test-'));
  app = createServer({ dataDir: tmpDir, port: 0, allowLoopbackWebhooksForTest: true });
  const addr = await app.start();
  baseUrl = `http://${addr.host}:${addr.port}`;
});

test.after(async () => {
  if (app) await app.stop();
  if (tmpDir && fs.existsSync(tmpDir)) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('01. Health endpoint reports OK, active Ed25519 kid, and valid audit chain', async () => {
  const res = await api('GET', '/health', { apiKey: null });
  assert.equal(res.status, 200);
  assert.equal(res.json.status, 'OK');
  assert.equal(res.json.service, 'SolarSecForge');
  assert.equal(res.json.auditChainValid, true);
  assert.ok(res.json.activeSigningKid.startsWith('ssf-'));
});

test('02. EIA-860 Plant Code validator accepts valid codes and rejects invalid inputs', () => {
  assert.deepEqual(validateEiaPlantCode('64821'), { valid: true, normalized: 'EIA-64821', numericId: 64821 });
  assert.equal(validateEiaPlantCode('eia-90412').normalized, 'EIA-90412');
  assert.equal(validateEiaPlantCode('999').valid, false);
  assert.equal(validateEiaPlantCode('EIA-ABCDE').valid, false);
});

test('03. NERC NCR ID validator accepts NCR-NNNNN and rejects malformed IDs', () => {
  assert.deepEqual(validateNercNcrId('NCR-11842'), { valid: true, normalized: 'NCR-11842' });
  assert.equal(validateNercNcrId('NCR11842').normalized, 'NCR-11842');
  assert.equal(validateNercNcrId('NCR-123').valid, false);
});

test('04. ENTSO-E EIC Mod-37 check-character generator and validator enforce integrity', () => {
  const base15 = '18WSOLARFARM001';
  const check = computeEntsoeEicCheckChar(base15);
  assert.ok(check && /^[0-9A-Z]$/.test(check));
  const full = `${base15}${check}`;
  const validRes = validateEntsoeEicCode(full);
  assert.equal(validRes.valid, true);
  assert.equal(validRes.objectType, 'W');

  const wrongChar = check === 'A' ? 'B' : 'A';
  const badRes = validateEntsoeEicCode(`${base15}${wrongChar}`);
  assert.equal(badRes.valid, false);
  assert.equal(badRes.expectedCheckChar, check);
});

test('05. IEEE 2030.5 §6.3.3 LFDI -> SFDI derivation matches spec and rejects bad Mod-10 checksum', () => {
  const lfdi = '3E4F45AB31EDFE5B67E343E5E4562E31984E23E5';
  const lfdiRes = validateLfdi(lfdi);
  assert.equal(lfdiRes.valid, true);
  const derived = deriveSfdiFromLfdi(lfdi);
  // 0x3E4F45AB3 = 16726121139, sum=39, checkDigit=1 -> 1672-6121-1391
  assert.equal(derived.digits, '167261211391');
  assert.equal(derived.formatted, '1672-6121-1391');
  assert.equal(validateSfdi(derived.formatted, lfdi).valid, true);
  assert.equal(validateSfdi('1672-6121-1392', lfdi).valid, false);
  assert.equal(validateSfdi('1672-6121-1300', lfdi).valid, false);
});

test('06. SunSpec Modbus model validator identifies critical write-control and ride-through models', () => {
  const res = validateSunSpecModels([1, 103, 123, 701, 704, 707]);
  assert.equal(res.valid, true);
  assert.equal(res.hasImmediateControls, true);
  assert.equal(res.hasRideThroughCurves, true);
  assert.deepEqual(res.criticalControlModels, [123, 704, 707]);
  assert.equal(validateSunSpecModels([0]).valid, false);
});

test('07. Regulatory Scope Classifier detects US NERC Category 2 IBR and BES high thresholds', () => {
  const scope = classifySolarRegulatoryScope({
    jurisdiction: 'US_NERC_CA_RULE21',
    acCapacityMw: 120,
    interconnectionKv: 230,
    ieee2030_5Enabled: true,
  });
  assert.equal(scope.nercCat2Ibr, true);
  assert.equal(scope.nercBesHighThreshold, true);
  assert.equal(scope.csip2030Required, true);
  assert.equal(scope.criticalityTier, 'CRITICAL_BULK_IBR_HIGH_IMPACT');
});

test('08. Regulatory Scope Classifier detects EU NCCS (2024/1366) & NIS2 VPP DER Aggregator', () => {
  const scope = classifySolarRegulatoryScope({
    jurisdiction: 'EU_ENTSOE_NCCS',
    architectureType: 'VPP_DER_AGGREGATOR',
    isDerAggregator: true,
    acCapacityMw: 40,
    aggregateVppMw: 150,
    interconnectionKv: 66,
  });
  assert.equal(scope.euNccsHighImpact, true);
  assert.equal(scope.euNis2Essential, true);
  assert.equal(scope.csip2030Required, true);
});

test('09. Inverter OT Gate returns ALLOW for hardened UL 2941 / IEEE 2030.5 asset', () => {
  const lfdi = '3E4F45AB31EDFE5B67E343E5E4562E31984E23E5';
  const sfdi = deriveSfdiFromLfdi(lfdi).formatted;
  const gate = evaluateInverterOtGate({
    sunspecModels: [1, 103, 123, 704],
    hasUndocumentedCellularModem: false,
    directVendorCloudCellularEnabled: false,
    publicInternetExposed: false,
    dnp3OrIec104TripEnabled: true,
    dnp3SaV5OrIec62351Enabled: true,
    tls13MtlsEnforced: true,
    ieee2030_5Enabled: true,
    lfdi,
    sfdi,
    tlsCipherSuite: 'TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8',
    certExpiresAt: new Date(Date.now() + 90 * 86400 * 1000).toISOString(),
    singleCredentialBlastRadiusMw: 35,
    dualControlRampRateInterlock: true,
    corporateVlanWritable: false,
    rideThroughSettingsRemoteWritable: false,
    physicalLocalLockoutSwitch: true,
    ul2941Certified: true,
    unidirectionalTelemetryDiode: true,
  });
  assert.equal(gate.decision, 'ALLOW');
  assert.equal(gate.hardBlockCount, 0);
});

test('10. Inverter OT Gate triggers HB-PV-01 on undocumented/direct cellular backdoor modem', () => {
  const gate = evaluateInverterOtGate({
    hasUndocumentedCellularModem: true,
    singleCredentialBlastRadiusMw: 10,
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.hardBlocks.some((h) => h.code === 'HB-PV-01'));
});

test('11. Inverter OT Gate triggers HB-PV-02 on unauthenticated SunSpec 123/704 or public exposure', () => {
  const gate = evaluateInverterOtGate({
    sunspecModels: [1, 103, 123],
    dnp3SaV5OrIec62351Enabled: false,
    tls13MtlsEnforced: false,
    publicInternetExposed: true,
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.hardBlocks.some((h) => h.code === 'HB-PV-02'));
});

test('12. Inverter OT Gate triggers HB-PV-03 on expired IEEE 2030.5 cert or weak cipher', () => {
  const lfdi = '3E4F45AB31EDFE5B67E343E5E4562E31984E23E5';
  const gate = evaluateInverterOtGate({
    ieee2030_5Enabled: true,
    lfdi,
    sfdi: '0000-0000-0000',
    tlsCipherSuite: 'TLS_RSA_WITH_RC4_128_SHA',
    certExpiresAt: '2020-01-01T00:00:00Z',
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.hardBlocks.some((h) => h.code === 'HB-PV-03'));
});

test('13. Inverter OT Gate triggers HB-PV-04 on >=50 MW mass-trip blast radius without dual-control interlock', () => {
  const gate = evaluateInverterOtGate({
    singleCredentialBlastRadiusMw: 85,
    dualControlRampRateInterlock: false,
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.hardBlocks.some((h) => h.code === 'HB-PV-04'));
});

test('14. Inverter OT Gate triggers HB-PV-05 on corporate VLAN write or ride-through without physical lockout', () => {
  const gate = evaluateInverterOtGate({
    corporateVlanWritable: true,
    rideThroughSettingsRemoteWritable: true,
    physicalLocalLockoutSwitch: false,
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.hardBlocks.some((h) => h.code === 'HB-PV-05'));
});

test('15. Firmware OTA Gate returns ALLOW for compliant signed package with HIL pass and <=10% canary', () => {
  const sha = crypto.createHash('sha256').update('fw-bin').digest('hex');
  const sbom = crypto.createHash('sha256').update('fw-sbom').digest('hex');
  const gate = evaluateFirmwareOtaGate({
    signatureAlgorithm: 'Ed25519',
    sha256Digest: sha,
    sbomFormat: 'CycloneDX',
    sbomSha256: sbom,
    unmitigatedCisaKevCount: 0,
    unmitigatedCriticalCveCount: 0,
    hilRideThroughPassed: true,
    canaryInverterPct: 5,
    currentPlantOutputPct: 20,
    isoGridAlertLevel: 'NORMAL',
    rollbackImageVerified: true,
  });
  assert.equal(gate.decision, 'ALLOW');
  assert.equal(gate.blockerCount, 0);
});

test('16. Firmware OTA Gate blocks weak signature algorithm and missing SHA-256 digest', () => {
  const gate = evaluateFirmwareOtaGate({
    signatureAlgorithm: 'MD5-RSA',
    sha256Digest: 'not-a-hash',
    sbomFormat: 'SPDX',
    sbomSha256: 'a'.repeat(64),
    hilRideThroughPassed: true,
    canaryInverterPct: 5,
    currentPlantOutputPct: 10,
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.blockers.some((b) => b.code === 'OTA-WEAK-SIGNATURE'));
  assert.ok(gate.blockers.some((b) => b.code === 'OTA-MISSING-DIGEST'));
});

test('17. Firmware OTA Gate blocks missing SBOM and unmitigated CISA KEV vulnerabilities', () => {
  const gate = evaluateFirmwareOtaGate({
    signatureAlgorithm: 'ECDSA-P256',
    sha256Digest: 'b'.repeat(64),
    sbomFormat: '',
    sbomSha256: '',
    unmitigatedCisaKevCount: 1,
    hilRideThroughPassed: true,
    canaryInverterPct: 5,
    currentPlantOutputPct: 10,
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.blockers.some((b) => b.code === 'OTA-MISSING-SBOM'));
  assert.ok(gate.blockers.some((b) => b.code === 'OTA-CRITICAL-VULNS'));
});

test('18. Firmware OTA Gate blocks missing HIL ride-through test and >10% canary blast radius', () => {
  const gate = evaluateFirmwareOtaGate({
    signatureAlgorithm: 'Ed25519',
    sha256Digest: 'c'.repeat(64),
    sbomFormat: 'CycloneDX',
    sbomSha256: 'd'.repeat(64),
    hilRideThroughPassed: false,
    canaryInverterPct: 25,
    currentPlantOutputPct: 10,
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.blockers.some((b) => b.code === 'OTA-HIL-REQUIRED'));
  assert.ok(gate.blockers.some((b) => b.code === 'OTA-CANARY-BLAST-RADIUS'));
});

test('19. Firmware OTA Gate enforces Solar-Noon Peak Irradiance Freeze (>60% output) and ISO EEA-2 alert', () => {
  const gate = evaluateFirmwareOtaGate({
    signatureAlgorithm: 'Ed25519',
    sha256Digest: 'e'.repeat(64),
    sbomFormat: 'CycloneDX',
    sbomSha256: 'f'.repeat(64),
    hilRideThroughPassed: true,
    canaryInverterPct: 5,
    currentPlantOutputPct: 78,
    isoGridAlertLevel: 'EEA-2',
  });
  assert.equal(gate.decision, 'BLOCK');
  assert.ok(gate.blockers.some((b) => b.code === 'OTA-PEAK-IRRADIANCE-FREEZE'));
  assert.ok(gate.blockers.some((b) => b.code === 'OTA-GRID-EMERGENCY-ALERT'));
});

test('20. Global Emergency Grid Freeze Kill-Switch blocks OTA submission & clears cleanly via API', async () => {
  const onRes = await api('POST', '/api/v1/governance/freeze', {
    apiKey: CISO_KEY,
    body: { active: true, reason: 'CAISO EEA-3 Grid Emergency' },
  });
  assert.equal(onRes.status, 200);
  assert.equal(onRes.json.governance.emergencyGridFreeze, true);

  const subRes = await api('POST', '/api/v1/firmware/ota', {
    apiKey: ENGINEER_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      inverterModel: 'SunCore SG-4200MV',
      version: 'v4.14.0-freeze-test',
      signatureAlgorithm: 'Ed25519',
      sha256Digest: '1'.repeat(64),
      sbomFormat: 'CycloneDX',
      sbomSha256: '2'.repeat(64),
      hilRideThroughPassed: true,
      canaryInverterPct: 5,
      currentPlantOutputPct: 5,
      isoGridAlertLevel: 'NORMAL',
    },
  });
  assert.equal(subRes.status, 201);
  assert.equal(subRes.json.gate.decision, 'BLOCK');
  assert.ok(subRes.json.gate.blockers.some((b) => b.code === 'OTA-FREEZE-GLOBAL'));

  const offRes = await api('POST', '/api/v1/governance/freeze', {
    apiKey: CISO_KEY,
    body: { active: false, reason: 'Emergency cleared' },
  });
  assert.equal(offRes.status, 200);
  assert.equal(offRes.json.governance.emergencyGridFreeze, false);
});

test('21. Firmware OTA Dual-Control 2FA e-Sig blocks self-approval & bad PIN, succeeds with distinct CISO and issues PVFW1', async () => {
  const sub = await api('POST', '/api/v1/firmware/ota', {
    apiKey: ENGINEER_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      inverterModel: 'SunCore SG-4200MV',
      version: 'v4.15.0-signed',
      signatureAlgorithm: 'Ed25519',
      sha256Digest: '3'.repeat(64),
      sbomFormat: 'CycloneDX',
      sbomSha256: '4'.repeat(64),
      hilRideThroughPassed: true,
      canaryInverterPct: 6,
      currentPlantOutputPct: 10,
      isoGridAlertLevel: 'NORMAL',
      rollbackImageVerified: true,
    },
  });
  assert.equal(sub.status, 201);
  const pkgId = sub.json.package.id;

  // Wrong PIN by CISO
  const badPin = await api('POST', `/api/v1/firmware/ota/${pkgId}/approve`, {
    apiKey: CISO_KEY,
    body: { esig: { pin: '000000', mfaCode: '123456' } },
  });
  assert.equal(badPin.status, 403);
  assert.equal(badPin.json.error.code, 'INVALID_ESIG_PIN');

  // Self-approval attempt if CISO submits & tries to approve
  const cisoSub = await api('POST', '/api/v1/firmware/ota', {
    apiKey: CISO_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      inverterModel: 'SunCore SG-4200MV',
      version: 'v4.15.1-self',
      signatureAlgorithm: 'Ed25519',
      sha256Digest: '5'.repeat(64),
      sbomFormat: 'CycloneDX',
      sbomSha256: '6'.repeat(64),
      hilRideThroughPassed: true,
      canaryInverterPct: 5,
      currentPlantOutputPct: 5,
    },
  });
  const selfAttempt = await api('POST', `/api/v1/firmware/ota/${cisoSub.json.package.id}/approve`, {
    apiKey: CISO_KEY,
    body: { esig: CISO_ESIG },
  });
  assert.equal(selfAttempt.status, 403);
  assert.equal(selfAttempt.json.error.code, 'DUAL_CONTROL_VIOLATION');

  // Valid distinct CISO approval of engineer's submission
  const ok = await api('POST', `/api/v1/firmware/ota/${pkgId}/approve`, {
    apiKey: CISO_KEY,
    body: { esig: CISO_ESIG },
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.package.status, 'APPROVED');
  assert.equal(ok.json.certificate.certType, 'PVFW1');
});

test('22. Grid-Impact Incident Engine computes exact BigInt USD/EUR exposure and 1h/4h/24h/72h clocks', () => {
  const exp = computeSolarIncidentExposure({
    detectedAt: '2026-12-07T00:00:00.000Z',
    curtailedCapacityMw: 100,
    outageDurationHours: 4,
    ppaRateUsdPerMwh: 50,
    ppaLiquidatedDamagesUsdPerMwh: 30,
    imbalancePenaltyUsdPerMwh: 20,
    nercViolationDays: 2,
    euNis2Applicable: true,
    globalAnnualTurnoverEur: 800_000_000, // 2% = €16,000,000 > €10M floor
  });
  // Unserved MWh = 400
  // PPA loss = 400 * $50 = $20,000 (2,000,000 cents)
  // PPA LD   = 400 * $30 = $12,000 (1,200,000 cents)
  // Imbal    = 400 * $20 = $8,000  (800,000 cents)
  // NERC 2d  = 2 * $1,544,521 = $3,089,042 (308,904,200 cents)
  // Total USD = $3,129,042.00 (312,904,200 cents)
  assert.equal(exp.unservedMwh, '400');
  assert.equal(exp.totalUsdExposureCents, '312904200');
  assert.equal(exp.totalUsdExposureFormatted, '$3,129,042.00');
  assert.equal(exp.euNis2ReserveCeilingFormatted, '€16,000,000.00');
  assert.equal(exp.statutoryDeadlines.tsoControlRoom1h, '2026-12-07T01:00:00.000Z');
  assert.equal(exp.statutoryDeadlines.doeOe417AndEisac4h, '2026-12-07T04:00:00.000Z');
  assert.equal(exp.statutoryDeadlines.euNccsEarlyWarning24h, '2026-12-08T00:00:00.000Z');
  assert.equal(exp.statutoryDeadlines.csirtFullReport72h, '2026-12-10T00:00:00.000Z');
});

test('23. Opening & certifying a Grid-Impact Incident issues offline-verifiable PVIN1 certificate', async () => {
  const open = await api('POST', '/api/v1/incidents', {
    apiKey: CISO_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      title: 'Unauthorized Modbus Write Attempt on Block-A Combiner',
      severity: 'HIGH',
      curtailedCapacityMw: 42,
      outageDurationHours: 2,
      nercViolationDays: 1,
    },
  });
  assert.equal(open.status, 201);
  const incId = open.json.incident.id;

  const certRes = await api('POST', `/api/v1/incidents/${incId}/certify`, {
    apiKey: CISO_KEY,
    body: { closeIncident: true, tsoNotifiedAt: new Date().toISOString() },
  });
  assert.equal(certRes.status, 201);
  assert.equal(certRes.json.certificate.certType, 'PVIN1');
  const ver = await api('POST', '/api/v1/certificates/verify', {
    apiKey: null,
    body: { token: certRes.json.certificate.token },
  });
  assert.equal(ver.json.valid, true);
  assert.equal(ver.json.certType, 'PVIN1');
});

test('24. Plant creation validates EIA/NCR/EIC and seeds 18 controls', async () => {
  const bad = await api('POST', '/api/v1/plants', {
    apiKey: CISO_KEY,
    body: { name: 'Bad EIA Plant', eiaPlantCode: 'BAD' },
  });
  assert.equal(bad.status, 400);

  const validEic = `18WSUNVALLEY099${computeEntsoeEicCheckChar('18WSUNVALLEY099')}`;
  const ok = await api('POST', '/api/v1/plants', {
    apiKey: CISO_KEY,
    body: {
      name: 'SunValley 90 MW Hybrid PV',
      eiaPlantCode: 'EIA-77201',
      nercNcrId: 'NCR-20491',
      entsoeEicCode: validEic,
      jurisdiction: 'US_NERC',
      acCapacityMw: 90,
      dcCapacityMw: 117,
      interconnectionKv: 138,
    },
  });
  assert.equal(ok.status, 201);
  const ctrls = await api('GET', `/api/v1/controls?plantId=${ok.json.plant.id}`, { apiKey: CISO_KEY });
  assert.equal(ctrls.json.controls.length, 18);
});

test('25. Non-waivable grid-safety invariants (PV-01..PV-04) reject waiver requests with HTTP 409', async () => {
  for (const cid of ['PV-01', 'PV-02', 'PV-03', 'PV-04']) {
    const res = await api('POST', '/api/v1/waivers', {
      apiKey: ENGINEER_KEY,
      body: { plantId: 'plt_mojave_mesa', controlId: cid, justification: 'Temporary exception' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error.code, 'NON_WAIVABLE_SAFETY_INVARIANT');
  }
});

test('26. Waivable control (PV-12) supports dual-control 2FA approval and issues PVWV1 certificate', async () => {
  const reqRes = await api('POST', '/api/v1/waivers', {
    apiKey: ENGINEER_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      controlId: 'PV-12',
      justification: 'Cabinet door sensor awaiting replacement part',
      compensatingControl: '24/7 CCTV and roving security patrol',
    },
  });
  assert.equal(reqRes.status, 201);
  const appRes = await api('POST', `/api/v1/waivers/${reqRes.json.waiver.id}/approve`, {
    apiKey: CISO_KEY,
    body: { esig: CISO_ESIG },
  });
  assert.equal(appRes.status, 200);
  assert.equal(appRes.json.waiver.status, 'APPROVED');
  assert.equal(appRes.json.certificate.certType, 'PVWV1');
});

test('27. Audit Regression Gate fails on non-waivable failure and blocks PVSC1 certification (HTTP 409)', async () => {
  await api('PATCH', '/api/v1/controls/plt_mojave_mesa/PV-01', {
    apiKey: CISO_KEY,
    body: { status: 'FAILED', notes: 'Temporary RF test failure' },
  });
  const reg = await api('POST', '/api/v1/plants/plt_mojave_mesa/audit-regression', { apiKey: CISO_KEY, body: {} });
  assert.equal(reg.status, 200);
  assert.equal(reg.json.gateStatus, 'FAIL');

  const blocked = await api('POST', '/api/v1/plants/plt_mojave_mesa/certify', {
    apiKey: CISO_KEY,
    body: { certType: 'PVSC1', esig: CISO_ESIG },
  });
  assert.equal(blocked.status, 409);
  assert.equal(blocked.json.error.code, 'CERTIFICATION_BLOCKED_BY_REGRESSION');

  // Restore PV-01
  await api('PATCH', '/api/v1/controls/plt_mojave_mesa/PV-01', {
    apiKey: CISO_KEY,
    body: { status: 'IMPLEMENTED', notes: 'RF sweep clean' },
  });
});

test('28. Plant certification issues both PVSC1 and PVPA1 certificates when audit regression passes', async () => {
  const pvsc = await api('POST', '/api/v1/plants/plt_mojave_mesa/certify', {
    apiKey: CISO_KEY,
    body: { certType: 'PVSC1', esig: CISO_ESIG },
  });
  assert.equal(pvsc.status, 201);
  assert.equal(pvsc.json.certificate.certType, 'PVSC1');

  const pvpa = await api('POST', '/api/v1/plants/plt_mojave_mesa/certify', {
    apiKey: DIRECTOR_KEY,
    body: { certType: 'PVPA1', esig: DIRECTOR_ESIG },
  });
  assert.equal(pvpa.status, 201);
  assert.equal(pvpa.json.certificate.certType, 'PVPA1');
});

test('29. Inverter Gate evaluation issues PVIG1 Ed25519 certificate on ALLOW asset', async () => {
  const res = await api('POST', '/api/v1/inverters/inv_mojave_blk_a/evaluate', {
    apiKey: CISO_KEY,
    body: { issueCertificate: true },
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.gate.decision, 'ALLOW');
  assert.equal(res.json.certificate.certType, 'PVIG1');
});

test('30. IEEE 2030.5 PKI endpoint registration validates LFDI/SFDI and issues PVPK1 certificate', async () => {
  const lfdi = 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678';
  const bad = await api('POST', '/api/v1/pki/endpoints', {
    apiKey: CISO_KEY,
    body: { plantId: 'plt_mojave_mesa', deviceName: 'Bad SFDI Unit', lfdi, sfdi: '1111-1111-1111' },
  });
  assert.equal(bad.status, 400);
  assert.equal(bad.json.error.code, 'INVALID_SFDI');

  const ok = await api('POST', '/api/v1/pki/endpoints', {
    apiKey: CISO_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      deviceName: 'Mojave Block-B CSIP Gateway',
      lfdi,
      tlsCipherSuite: 'TLS_AES_256_GCM_SHA384',
      controlledCapacityMw: 32,
    },
  });
  assert.equal(ok.status, 201);
  assert.equal(ok.json.endpoint.sfdi, deriveSfdiFromLfdi(lfdi).formatted);

  const cert = await api('POST', '/api/v1/pki/certify', {
    apiKey: CISO_KEY,
    body: { plantId: 'plt_mojave_mesa' },
  });
  assert.equal(cert.status, 201);
  assert.equal(cert.json.certificate.certType, 'PVPK1');
});

test('31. Inverter OEM supply-chain vendor vetting issues PVVN1 certificate', async () => {
  const res = await api('POST', '/api/v1/vendors', {
    apiKey: CISO_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      name: 'NordicGrid Power Electronics AB',
      country: 'SE',
      hardwareCategory: 'POWER_PLANT_CONTROLLER',
      ul2941Listed: true,
      sbomSupplied: true,
      cellularModemAttestationSigned: true,
      issueCertificate: true,
    },
  });
  assert.equal(res.status, 201);
  assert.equal(res.json.vendor.riskTier, 'LOW');
  assert.equal(res.json.certificate.certType, 'PVVN1');
});

test('32. Ed25519 key rotation preserves offline JWKS verification of historical certificates', async () => {
  const certsBefore = await api('GET', '/api/v1/certificates', { apiKey: CISO_KEY });
  const oldToken = certsBefore.json.certificates[0].token;

  const rot = await api('POST', '/api/v1/keys/rotate', { apiKey: CISO_KEY, body: {} });
  assert.equal(rot.status, 200);
  assert.ok(rot.json.retainedKeys.length >= 2);

  const jwksRes = await api('GET', '/.well-known/jwks.json', { apiKey: null });
  assert.equal(jwksRes.status, 200);
  const offlineVerify = verifyCertificateToken(oldToken, jwksRes.json);
  assert.equal(offlineVerify.valid, true);
});

test('33. Offline Ed25519 certificate verifier rejects tampered payload tokens', async () => {
  const certs = await api('GET', '/api/v1/certificates', { apiKey: CISO_KEY });
  const orig = certs.json.certificates[0].token;
  const parts = orig.split('.');
  // Flip one character in payload
  const mutatedPayload = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
  const tampered = `${parts[0]}.${parts[1]}.${mutatedPayload}.${parts[3]}`;
  const jwksRes = await api('GET', '/.well-known/jwks.json', { apiKey: null });
  const check = verifyCertificateToken(tampered, jwksRes.json);
  assert.equal(check.valid, false);
});

test('34. 10-Year AES-256-GCM Vault enforces >=3652-day retention and decrypts faithfully', async () => {
  const storeRes = await api('POST', '/api/v1/vault/documents', {
    apiKey: ENGINEER_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      category: 'RF_MODEM_SWEEP_EVIDENCE',
      title: 'Block-A Cellular Modem Disconnection Photo & RF Scan',
      content: 'ZERO-ROGUE-MODEMS-CONFIRMED-2026',
      retentionDays: 30, // Should be clamped up to 3652 days (10 years)
    },
  });
  assert.equal(storeRes.status, 201);
  assert.equal(storeRes.json.document.retentionDays, 3652);

  const decRes = await api('POST', `/api/v1/vault/documents/${storeRes.json.document.id}/decrypt`, {
    apiKey: CISO_KEY,
    body: {},
  });
  assert.equal(decRes.status, 200);
  assert.equal(decRes.json.content, 'ZERO-ROGUE-MODEMS-CONFIRMED-2026');
});

test('35. Vault Live-Metadata AAD detects direct tampering with record metadata', async () => {
  const storeRes = await api('POST', '/api/v1/vault/documents', {
    apiKey: ENGINEER_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      category: 'TAMPER_TEST',
      title: 'AAD Integrity Check Doc',
      content: 'CONFIDENTIAL_SOLAR_GRID_SECRET',
    },
  });
  const docId = storeRes.json.document.id;
  const rawDoc = app.state.vaultDocuments.find((d) => d.id === docId);
  rawDoc.plantId = 'plt_tampered_evil'; // Tamper metadata without re-encrypting AAD

  const decRes = await api('POST', `/api/v1/vault/documents/${docId}/decrypt`, {
    apiKey: CISO_KEY,
    body: {},
  });
  assert.equal(decRes.status, 409);
  assert.equal(decRes.json.error.code, 'VAULT_TAMPER_DETECTED');

  // Restore metadata so subsequent KEK rotation test operates on valid state
  rawDoc.plantId = 'plt_mojave_mesa';
});

test('36. Vault KEK rotation re-wraps all documents atomically and preserves decryptability', async () => {
  const rot = await api('POST', '/api/v1/vault/rotate-kek', { apiKey: CISO_KEY, body: {} });
  assert.equal(rot.status, 200);
  assert.ok(rot.json.rewrappedDocuments >= 2);

  const docs = await api('GET', '/api/v1/vault/documents', { apiKey: CISO_KEY });
  const firstDoc = docs.json.documents.find((d) => !d.shredded);
  assert.equal(firstDoc.kekId, rot.json.activeKekId);
  const dec = await api('POST', `/api/v1/vault/documents/${firstDoc.id}/decrypt`, { apiKey: CISO_KEY, body: {} });
  assert.equal(dec.status, 200);
});

test('37. Vault Legal Hold blocks shred (409), and release + distinct 2FA e-Sig shreds document (410)', async () => {
  const created = await api('POST', '/api/v1/vault/documents', {
    apiKey: ENGINEER_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      category: 'SHRED_TEST',
      title: 'Ephemeral Diagnostic Packet Capture',
      content: 'SENSITIVE_PCAP_PAYLOAD',
      legalHold: true,
    },
  });
  const docId = created.json.document.id;

  const held = await api('POST', `/api/v1/vault/documents/${docId}/shred`, {
    apiKey: CISO_KEY,
    body: { reason: 'Attempt while held', esig: CISO_ESIG },
  });
  assert.equal(held.status, 409);
  assert.equal(held.json.error.code, 'LEGAL_HOLD_ACTIVE');

  // Release legal hold (re-encrypts live AAD cleanly)
  const rel = await api('POST', `/api/v1/vault/documents/${docId}/legal-hold`, {
    apiKey: CISO_KEY,
    body: { legalHold: false },
  });
  assert.equal(rel.status, 200);
  assert.equal(rel.json.document.legalHold, false);

  const shredded = await api('POST', `/api/v1/vault/documents/${docId}/shred`, {
    apiKey: CISO_KEY,
    body: { reason: 'Approved purge', esig: CISO_ESIG },
  });
  assert.equal(shredded.status, 200);
  assert.equal(shredded.json.document.shredded, true);

  const afterShred = await api('POST', `/api/v1/vault/documents/${docId}/decrypt`, {
    apiKey: CISO_KEY,
    body: {},
  });
  assert.equal(afterShred.status, 410);
});

test('38. Zero-Leakage Utility/TSO Portal enforces PIN and never leaks internal secrets/vault/audit logs', async () => {
  const mint = await api('POST', '/api/v1/portal/tokens', {
    apiKey: CISO_KEY,
    body: {
      plantId: 'plt_mojave_mesa',
      audience: 'CAISO_INTERCONNECTION_ENGINEER',
      label: 'CAISO Interconnection Review',
      pin: '884422',
      ttlHours: 24,
    },
  });
  assert.equal(mint.status, 201);
  const { token, jti } = mint.json.portalToken;

  const noPin = await api('GET', `/api/v1/portal/view?token=${encodeURIComponent(token)}`, { apiKey: null });
  assert.equal(noPin.status, 403);

  const ok = await api('GET', `/api/v1/portal/view?token=${encodeURIComponent(token)}`, {
    apiKey: null,
    headers: { 'x-portal-pin': '884422' },
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.plant.eiaPlantCode, 'EIA-64821');
  // Strict zero-leakage check
  const serialized = JSON.stringify(ok.json);
  assert.equal(serialized.includes('ssf_admin_local_dev_key'), false);
  assert.equal(serialized.includes('vaultDocuments'), false);
  assert.equal(serialized.includes('auditLog'), false);
  assert.equal(serialized.includes('webhooks'), false);

  // Store jti for test 39
  app._lastPortalToken = token;
  app._lastPortalJti = jti;
});

test('39. Portal token instant JTI revocation blocks subsequent access with HTTP 401', async () => {
  const rev = await api('POST', `/api/v1/portal/tokens/${app._lastPortalJti}/revoke`, {
    apiKey: CISO_KEY,
    body: {},
  });
  assert.equal(rev.status, 200);
  assert.equal(rev.json.revoked, true);

  const view = await api('GET', `/api/v1/portal/view?token=${encodeURIComponent(app._lastPortalToken)}`, {
    apiKey: null,
    headers: { 'x-portal-pin': '884422' },
  });
  assert.equal(view.status, 401);
  assert.equal(view.json.error.code, 'PORTAL_TOKEN_REVOKED');
});

test('40. SSRF-Hardened Webhooks block private, loopback, IMDS, IPv6, decimal & hex obfuscated hosts', async () => {
  const badUrls = [
    'http://example.com/hook',
    'https://localhost/hook',
    'https://127.0.0.1/hook',
    'https://169.254.169.254/latest/meta-data',
    'https://10.0.0.5/internal',
    'https://[::1]/hook',
    'https://2130706433/hook',
    'https://0x7f000001/hook',
  ];
  for (const url of badUrls) {
    const res = await api('POST', '/api/v1/webhooks', {
      apiKey: CISO_KEY,
      body: { name: 'Evil SSRF', url },
    });
    assert.equal(res.status, 400, `Expected SSRF block for ${url}`);
  }
});

test('41. Webhook redacts secret on GET, supports dual-secret rotation grace & delivers signed payload', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        event: req.headers['x-solarsecforge-event'],
        sig: req.headers['x-solarsecforge-signature'],
        body: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkPort = sink.address().port;

  try {
    const created = await api('POST', '/api/v1/webhooks', {
      apiKey: CISO_KEY,
      body: {
        name: 'SOC SIEM Sink',
        url: `http://127.0.0.1:${sinkPort}/hook`,
        events: ['radar.swept'],
        allowLoopbackForTest: true,
      },
    });
    assert.equal(created.status, 201);
    const hookId = created.json.webhook.id;
    const origSecret = created.json.webhook.signingSecretOnce;
    assert.ok(origSecret.startsWith('whsec_'));

    const listRes = await api('GET', '/api/v1/webhooks', { apiKey: CISO_KEY });
    assert.equal(JSON.stringify(listRes.json.webhooks).includes(origSecret), false);

    // Rotate secret with 60-min dual-secret grace window
    const rotRes = await api('POST', `/api/v1/webhooks/${hookId}/rotate-secret`, {
      apiKey: CISO_KEY,
      body: { graceMinutes: 60 },
    });
    assert.equal(rotRes.status, 200);
    assert.equal(rotRes.json.webhook.hasPreviousSecretInGrace, true);

    // Trigger radar.swept event
    await api('POST', '/api/v1/radar/sweep', { apiKey: CISO_KEY, body: {} });
    await new Promise((r) => setTimeout(r, 150));

    assert.ok(received.length >= 1);
    assert.ok(received[0].sig.includes('v1='));
    assert.ok(received[0].sig.includes('v1_prev='));
  } finally {
    await new Promise((r) => sink.close(r));
  }
});

test('42. Printable A4 HTML Dossier sets SHA-256 CSP style hash with zero unsafe-inline', async () => {
  const res = await api('GET', '/api/v1/exports/dossier/plt_mojave_mesa.html', { apiKey: CISO_KEY });
  assert.equal(res.status, 200);
  const csp = res.headers.get('content-security-policy') || '';
  assert.ok(csp.includes("style-src 'sha256-"));
  assert.equal(csp.includes('unsafe-inline'), false);
  assert.ok(res.text.includes('Mojave Mesa Utility Solar PV Park'));
});

test('43. OWASP Formula-Neutralized UTF-8 BOM CSV exporters neutralize =, +, -, @ injection', async () => {
  await api('PATCH', '/api/v1/controls/plt_mojave_mesa/PV-18', {
    apiKey: CISO_KEY,
    body: { owner: '=HYPERLINK("http://evil.local")' },
  });
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);

  const rawControls = await fetch(`${baseUrl}/api/v1/exports/controls.csv?plantId=plt_mojave_mesa`, {
    headers: { 'x-api-key': CISO_KEY },
  });
  assert.equal(rawControls.status, 200);
  const ctrlBuf = Buffer.from(await rawControls.arrayBuffer());
  assert.deepEqual(ctrlBuf.subarray(0, 3), bom);
  assert.ok(ctrlBuf.toString('utf8').includes("'=HYPERLINK"));

  const rawInv = await fetch(`${baseUrl}/api/v1/exports/inverters.csv`, {
    headers: { 'x-api-key': CISO_KEY },
  });
  assert.equal(rawInv.status, 200);
  assert.deepEqual(Buffer.from(await rawInv.arrayBuffer()).subarray(0, 3), bom);

  const rawInc = await fetch(`${baseUrl}/api/v1/exports/incidents.csv`, {
    headers: { 'x-api-key': CISO_KEY },
  });
  assert.equal(rawInc.status, 200);
  assert.deepEqual(Buffer.from(await rawInc.arrayBuffer()).subarray(0, 3), bom);
});

test('44. OpenAPI 3.1 spec sanitizes malicious Host headers', async () => {
  const res = await api('GET', '/openapi.json', {
    apiKey: null,
    headers: { Host: 'evil.com/injected"script' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.openapi, '3.1.0');
  assert.equal(res.json.servers[0].url.includes('evil.com'), false);
});

test('45. Prototype Pollution guard rejects __proto__ and constructor keys with HTTP 400', async () => {
  const res = await api('POST', '/api/v1/validators/solar-ids', {
    apiKey: CISO_KEY,
    body: '{"eiaPlantCode":"EIA-64821","__proto__":{"polluted":true}}',
  });
  assert.equal(res.status, 400);
  assert.equal(res.json.error.code, 'PROTOTYPE_POLLUTION_BLOCKED');
});

test('46. RBAC enforces 401 on missing/invalid key and 403 for read-only auditor on write routes', async () => {
  const noKey = await api('GET', '/api/v1/overview', { apiKey: null });
  assert.equal(noKey.status, 401);

  const badKey = await api('GET', '/api/v1/overview', { apiKey: 'invalid_key' });
  assert.equal(badKey.status, 401);

  const auditorRead = await api('GET', '/api/v1/overview', { apiKey: AUDITOR_KEY });
  assert.equal(auditorRead.status, 200);

  const auditorWrite = await api('POST', '/api/v1/keys/rotate', { apiKey: AUDITOR_KEY, body: {} });
  assert.equal(auditorWrite.status, 403);
  assert.equal(auditorWrite.json.error.code, 'FORBIDDEN');
});

test('47. SHA-256 Audit Chain passes full lifecycle verification and detects payload tampering', async () => {
  const ver = await api('GET', '/api/v1/audit/verify', { apiKey: CISO_KEY });
  assert.equal(ver.status, 200);
  assert.equal(ver.json.valid, true);
  assert.ok(ver.json.checked >= 15);

  const cloned = JSON.parse(JSON.stringify(app.state.auditLog));
  cloned[1].action = 'tampered.action';
  const tampered = verifyAuditChain(cloned);
  assert.equal(tampered.valid, false);
});

test('48. Automated Radar Sweep flags expiring IEEE 2030.5 certs (<30d) and blocked inverters', async () => {
  const badInv = await api('POST', '/api/v1/inverters', {
    apiKey: ENGINEER_KEY,
    body: {
      plantId: 'plt_iberia_vpp',
      name: 'Rogue Modem Test Inverter',
      hasUndocumentedCellularModem: true,
      singleCredentialBlastRadiusMw: 15,
    },
  });
  assert.equal(badInv.status, 201);
  assert.equal(badInv.json.gate.decision, 'BLOCK');

  const sweep = await api('POST', '/api/v1/radar/sweep', { apiKey: CISO_KEY, body: {} });
  assert.equal(sweep.status, 200);
  assert.ok(sweep.json.alerts.some((a) => a.category === 'OT_HARD_BLOCK'));
  assert.ok(sweep.json.alerts.some((a) => a.category === 'PKI_CERT_EXPIRING'));
});

test('49. SDK client & Express/Connect Release-Gate middleware return 200/423/451 accurately', async () => {
  const sdk = new SolarSecForgeClient({ baseUrl, apiKey: CISO_KEY });
  const health = await sdk.health();
  assert.equal(health.status, 'OK');

  const mwPass = createSolarReleaseGateMiddleware({ baseUrl, apiKey: CISO_KEY, plantId: 'plt_mojave_mesa' });
  let nextCalled = false;
  await mwPass({ headers: {} }, { setHeader() {}, end() {} }, (err) => {
    assert.ifError(err);
    nextCalled = true;
  });
  assert.equal(nextCalled, true);

  // Iberia VPP currently has a blocked inverter -> middleware must block with HTTP 451
  const mwBlock = createSolarReleaseGateMiddleware({ baseUrl, apiKey: CISO_KEY, plantId: 'plt_iberia_vpp' });
  const fakeRes451 = { statusCode: 200, headers: {}, body: '', setHeader(k, v) { this.headers[k] = v; }, end(b) { this.body = b; } };
  await mwBlock({ headers: {} }, fakeRes451, () => { assert.fail('Should have blocked with 451'); });
  assert.equal(fakeRes451.statusCode, 451);

  // Activate global freeze -> middleware must block Mojave with HTTP 423
  await sdk.setEmergencyGridFreeze(true, 'Test freeze');
  const fakeRes423 = { statusCode: 200, headers: {}, body: '', setHeader(k, v) { this.headers[k] = v; }, end(b) { this.body = b; } };
  await mwPass({ headers: {} }, fakeRes423, () => { assert.fail('Should have blocked with 423'); });
  assert.equal(fakeRes423.statusCode, 423);
  await sdk.setEmergencyGridFreeze(false, 'Clear test freeze');
});

test('50. CLI executes lfdi-sfdi, validate-eic, health, and audit-gate cleanly', async () => {
  const cliPath = path.join(__dirname, '..', 'bin', 'solarsecforge.js');
  const sfdiRes = await execFileAsync(process.execPath, [cliPath, 'lfdi-sfdi', '3E4F45AB31EDFE5B67E343E5E4562E31984E23E5'], { encoding: 'utf8' });
  const sfdiOut = JSON.parse(sfdiRes.stdout);
  assert.equal(sfdiOut.formatted, '1672-6121-1391');

  const validEic = `18WSUNGRID140PV${computeEntsoeEicCheckChar('18WSUNGRID140PV')}`;
  const eicRes = await execFileAsync(process.execPath, [cliPath, 'validate-eic', validEic], { encoding: 'utf8' });
  const eicOut = JSON.parse(eicRes.stdout);
  assert.equal(eicOut.valid, true);

  const env = { ...process.env, SOLARSEC_URL: baseUrl, SOLARSEC_API_KEY: CISO_KEY };
  const healthRes = await execFileAsync(process.execPath, [cliPath, 'health'], { encoding: 'utf8', env });
  const healthOut = JSON.parse(healthRes.stdout);
  assert.equal(healthOut.status, 'OK');

  const gateRes = await execFileAsync(process.execPath, [cliPath, 'audit-gate', 'plt_mojave_mesa'], { encoding: 'utf8', env });
  const gateOut = JSON.parse(gateRes.stdout);
  assert.equal(gateOut.gateStatus, 'PASS');
});
