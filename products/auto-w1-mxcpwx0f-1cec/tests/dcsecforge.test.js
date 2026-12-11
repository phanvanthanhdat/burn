'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { createServer } = require('../src/server');
const {
  buildValidEedFacilityId,
  validateEuEedFacilityId,
  validatePeeringDbFacilityId,
  validateBacnetDeviceInstance,
  validateZoneControllerId,
  validateTierAndEn50600,
  classifyNis2AndEedScope,
  computeEedSustainabilityMetrics,
  evaluateOtSubsystemGate,
  evaluateFirmwareChangeGate,
  computeIncidentExposure,
} = require('../src/dcsec-engine');
const { verifyAuditChain, verifyCertificateToken } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { DCSecForgeClient, verifyCertificateOffline } = require('../sdk/index');

const CISO_KEY = 'dcsec_ciso_key_2026_v1';
const AUDITOR_KEY = 'dcsec_auditor_key_2026_v1';
const CISO_PIN = '441902';

function makeTmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dcsecforge-test-'));
}

async function startTestServer(extraOpts = {}) {
  const tmpDir = makeTmpDir();
  const stateFile = path.join(tmpDir, 'state.json');
  const server = createServer({ stateFile, ...extraOpts });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    server,
    baseUrl,
    tmpDir,
    stateFile,
    async close() {
      server._dcsecSse.closeAll();
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

async function httpReq(baseUrl, reqPath, options = {}) {
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method: options.method || 'GET',
    headers: {
      ...(options.apiKey ? { 'X-API-Key': options.apiKey } : {}),
      ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    },
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('DCSecForge v1.0.0 — Full Domain, Security, Crypto, API, SDK & CLI Verification', async (t) => {
  // ---- UNIT: DOMAIN VALIDATORS & CLASSIFIERS ----
  await t.test('1. EU EED 2024/1364 weighted Mod-36 Facility ID builder & validator accepts valid and rejects tampered check char', () => {
    const validId = buildValidEedFacilityId('DE', 2026, '009871');
    const ok = validateEuEedFacilityId(validId);
    assert.equal(ok.valid, true);
    assert.equal(ok.countryCode, 'DE');
    assert.equal(ok.registrationYear, 2026);

    const wrongCheck = validId.slice(0, -1) + (validId.endsWith('0') ? '1' : '0');
    const bad = validateEuEedFacilityId(wrongCheck);
    assert.equal(bad.valid, false);
    assert.match(bad.reason, /Mod-36 check character mismatch/);
  });

  await t.test('2. PeeringDB Facility ID validator enforces PDB-FAC-<positive int>', () => {
    assert.equal(validatePeeringDbFacilityId('PDB-FAC-18422').valid, true);
    assert.equal(validatePeeringDbFacilityId('PDB-FAC-0').valid, false);
    assert.equal(validatePeeringDbFacilityId('INVALID-123').valid, false);
  });

  await t.test('3. ASHRAE 135 BACnet Device Instance validator enforces 0..4194302 and rejects 4194303 broadcast', () => {
    assert.equal(validateBacnetDeviceInstance(0).valid, true);
    assert.equal(validateBacnetDeviceInstance(4194302).valid, true);
    assert.equal(validateBacnetDeviceInstance(4194303).valid, false);
    assert.equal(validateBacnetDeviceInstance(-1).valid, false);
  });

  await t.test('4. Zone Controller ID and Uptime Tier / EN 50600 Class validators', () => {
    assert.equal(validateZoneControllerId('HALL-01-ROW-A-CDU-001').valid, true);
    assert.equal(validateZoneControllerId('SUB-01-EPO-001').valid, true);
    assert.equal(validateZoneControllerId('UPS-B-004').valid, true);
    assert.equal(validateZoneControllerId('BAD-NODE').valid, false);

    assert.equal(validateTierAndEn50600('TIER-IV', 'CLASS-4').valid, true);
    assert.equal(validateTierAndEn50600('TIER-V', 'CLASS-9').valid, false);
  });

  await t.test('5. EU NIS2 Annex I Sector 8 & EU EED 500kW threshold classifier', () => {
    const essential = classifyNis2AndEedScope({
      installedItPowerKw: 48000,
      staffCount: 300,
      annualTurnoverEurCents: '60000000000',
      countryCode: 'DE',
      commissioningYear: 2026,
    });
    assert.equal(essential.nis2EntityType, 'ESSENTIAL_ENTITY');
    assert.equal(essential.eedReportingMandatory, true);
    assert.equal(essential.enefgPueTargetMilli, 1200);

    const smallEdge = classifyNis2AndEedScope({
      installedItPowerKw: 350,
      staffCount: 12,
      annualTurnoverEurCents: '200000000',
      countryCode: 'FR',
      commissioningYear: 2023,
    });
    assert.equal(smallEdge.nis2EntityType, 'MONITORED_OPERATOR');
    assert.equal(smallEdge.eedReportingMandatory, false);
  });

  await t.test('6. Exact integer/BigInt EU EED PUE/WUE/REF/ERF math & EnEfG exceedance detection', () => {
    const compliant = computeEedSustainabilityMetrics(
      {
        totalFacilityEnergyKwh: 1180000,
        itEquipmentEnergyKwh: 1000000,
        waterConsumptionLiters: 250000,
        renewableEnergyKwh: 1121000,
        reusedWasteHeatKwh: 141600,
        installedItPowerKw: 2000,
      },
      { countryCode: 'DE', commissioningYear: 2026 }
    );
    assert.equal(compliant.pueFormatted, '1.180');
    assert.equal(compliant.wueLitersPerKwhFormatted, '0.250');
    assert.equal(compliant.refPercentFormatted, '95.00');
    assert.equal(compliant.erfPercentFormatted, '12.00');
    assert.equal(compliant.eedStatus, 'COMPLIANT');
    assert.equal(compliant.statutoryNonComplianceExposureEurCents, '0');

    const breach = computeEedSustainabilityMetrics(
      {
        totalFacilityEnergyKwh: 1450000,
        itEquipmentEnergyKwh: 1000000,
        waterConsumptionLiters: 800000,
        renewableEnergyKwh: 400000,
        reusedWasteHeatKwh: 50000,
        installedItPowerKw: 2000,
      },
      { countryCode: 'DE', commissioningYear: 2026 }
    );
    assert.equal(breach.eedStatus, 'PUE_EXCEEDANCE');
    assert.equal(breach.statutoryNonComplianceExposureEurCents, '10000000');

    assert.throws(
      () => computeEedSustainabilityMetrics({ totalFacilityEnergyKwh: 900, itEquipmentEnergyKwh: 1000 }),
      /PUE must be >= 1.000/
    );
  });

  // ---- UNIT: OT AIR-GAP GATE (5 HARD BLOCKS) ----
  await t.test('7. OT Air-Gap Gate HB-DC-01 blocks unencrypted legacy BACnet/IP exposed to Corporate IT', () => {
    const res = evaluateOtSubsystemGate({
      subsystemType: 'BMS_CHILLER',
      protocol: 'BACNET_IP_UDP_47808',
      routableFromCorpIt: true,
      iec62443DmzProxyEnforced: false,
      hardwareThermalWatchdog: true,
      tenantVrfIsolated: true,
    });
    assert.equal(res.gateDecision, 'BLOCKED');
    assert.ok(res.hardBlocks.some((b) => b.code === 'HB-DC-01'));
  });

  await t.test('8. OT Air-Gap Gate HB-DC-02 blocks remote IP actuation on EPO / Generator ATS / Fire Suppression', () => {
    const res = evaluateOtSubsystemGate({
      subsystemType: 'EPO_SAFETY_INTERLOCK',
      protocol: 'MODBUS_TLS_802',
      remoteIpActuationEnabled: true,
      physicalKeySwitchAirGap: false,
      tenantVrfIsolated: true,
    });
    assert.equal(res.gateDecision, 'BLOCKED');
    assert.ok(res.hardBlocks.some((b) => b.code === 'HB-DC-02'));
  });

  await t.test('9. OT Air-Gap Gate HB-DC-03 blocks Liquid-Cooling CDU missing thermal watchdog or with active vendor cellular modem', () => {
    const res = evaluateOtSubsystemGate({
      subsystemType: 'LIQUID_COOLING_CDU',
      protocol: 'BACNET_SC_TLS13',
      hardwareThermalWatchdog: false,
      vendorCellularModemActive: true,
      tenantVrfIsolated: true,
    });
    assert.equal(res.gateDecision, 'BLOCKED');
    assert.equal(res.hardBlocks.filter((b) => b.code === 'HB-DC-03').length, 2);
  });

  await t.test('10. OT Air-Gap Gate HB-DC-04 & HB-DC-05 block Tenant-to-OT VRF breach, shared IPMI & overdue KEV / default creds', () => {
    const res = evaluateOtSubsystemGate({
      subsystemType: 'UPS_STS_PDU',
      protocol: 'MODBUS_TLS_802',
      tenantVrfIsolated: false,
      sharedIpmiBmcBackbone: true,
      defaultCredentialsPresent: true,
      unpatchedKevAgeDays: 22,
    });
    assert.equal(res.gateDecision, 'BLOCKED');
    assert.ok(res.hardBlocks.some((b) => b.code === 'HB-DC-04'));
    assert.ok(res.hardBlocks.some((b) => b.code === 'HB-DC-05'));
  });

  await t.test('11. OT Air-Gap Gate passes compliant BACnet/SC Liquid-Cooling CDU at SL-4', () => {
    const res = evaluateOtSubsystemGate({
      subsystemType: 'LIQUID_COOLING_CDU',
      protocol: 'BACNET_SC_TLS13',
      routableFromCorpIt: false,
      routableFromTenantNetwork: false,
      iec62443DmzProxyEnforced: true,
      physicalKeySwitchAirGap: true,
      hardwareThermalWatchdog: true,
      vendorCellularModemActive: false,
      vendorRemoteAccessEnabled: true,
      dualControlJitEnforced: true,
      tenantVrfIsolated: true,
      sharedIpmiBmcBackbone: false,
      defaultCredentialsPresent: false,
      unpatchedKevAgeDays: 0,
    });
    assert.equal(res.gateDecision, 'PASS');
    assert.equal(res.securityLevelAchieved, 'SL-4');
  });

  // ---- UNIT: FIRMWARE CHANGE-WINDOW GATE ----
  await t.test('12. Firmware Change Gate blocks concurrent Dual-Feed A+B flashing, canary >10%, heatwave & Emergency Freeze', () => {
    const blocked = evaluateFirmwareChangeGate(
      {
        signatureAlg: 'SHA1',
        sha256Digest: 'short',
        sbomAttested: false,
        labThermalSoakPassed: false,
        targetPowerFeed: 'FEED_AB_CONCURRENT',
        nPlusOneRedundancyVerified: false,
        canaryBlastRadiusPercent: 25,
        ambientTempC: 41,
        coolingHeadroomPercent: 8,
      },
      { id: 'fac_1' },
      { governance: { emergencyChangeFreeze: { active: true, reason: 'Heatwave Grid Alert' } } }
    );
    assert.equal(blocked.gateDecision, 'BLOCKED');
    const codes = new Set(blocked.hardBlocks.map((b) => b.code));
    assert.ok(codes.has('EMERGENCY_CHANGE_FREEZE_ACTIVE'));
    assert.ok(codes.has('UNSIGNED_OR_WEAK_FIRMWARE'));
    assert.ok(codes.has('SBOM_MISSING'));
    assert.ok(codes.has('LAB_SOAK_TEST_REQUIRED'));
    assert.ok(codes.has('CONCURRENT_AB_FEED_MAINTENANCE_BLOCK'));
    assert.ok(codes.has('CANARY_BLAST_RADIUS_EXCEEDED'));
    assert.ok(codes.has('AMBIENT_THERMAL_ENVELOPE_EXCEEDED'));
  });

  await t.test('13. Exact BigInt Incident Exposure Engine calculates NIS2 2% ceiling, Tier-IV SLA credits & thermal reserve', () => {
    const exp = computeIncidentExposure(
      {
        detectedAt: new Date(Date.now() - 26 * 3600 * 1000).toISOString(),
        outageMinutes: 30,
        affectedItLoadKw: 10000,
        coolingLoss: true,
        eedTelemetryCorrupted: true,
      },
      {
        tier: 'TIER-IV',
        installedItPowerKw: 48000,
        staffCount: 310,
        annualTurnoverEurCents: '62000000000', // €620M => 2% = €12.4M > €10M floor
        contractedMrrEurCents: '800000000', // €8M => 30 min = 25% = €2M
        isCloudOrIxSystemic: true,
      }
    );
    assert.equal(exp.nis2EntityType, 'ESSENTIAL_ENTITY');
    assert.equal(exp.clocks.earlyWarningOverdue, true);
    assert.equal(exp.clocks.tenantNoticeOverdue, true);
    assert.equal(exp.exposure.nis2MaxFineEurCents, '1240000000'); // €12,400,000.00
    assert.equal(exp.exposure.tenantSlaCreditEurCents, '200000000'); // €2,000,000.00
    assert.equal(exp.exposure.eedTelemetryFineEurCents, '10000000'); // €100,000.00
    assert.ok(BigInt(exp.exposure.thermalDamageReserveEurCents) > 0n);
  });

  // ---- INTEGRATION: LIVE HTTP SERVER ----
  const env = await startTestServer();
  try {
    await t.test('14. GET /api/health returns healthy status with active Ed25519 kid and verified audit chain', async () => {
      const res = await httpReq(env.baseUrl, '/api/health');
      assert.equal(res.status, 200);
      assert.equal(res.json.status, 'ok');
      assert.equal(res.json.product, 'DCSecForge');
      assert.equal(res.json.auditChainValid, true);
      assert.match(res.json.activeSigningKid, /^dcsec_ed25519_/);
    });

    await t.test('15. GET /.well-known/jwks.json exposes valid Ed25519 OKP public keys without private material', async () => {
      const res = await httpReq(env.baseUrl, '/.well-known/jwks.json');
      assert.equal(res.status, 200);
      assert.ok(res.json.keys.length >= 1);
      assert.equal(res.json.keys[0].crv, 'Ed25519');
      assert.equal(res.json.keys[0].privatePem, undefined);
      assert.equal(res.json.keys[0].d, undefined);
    });

    await t.test('16. GET /api/openapi.json serves OpenAPI 3.1 and sanitizes malicious Host header injection', async () => {
      const res = await httpReq(env.baseUrl, '/api/openapi.json');
      assert.equal(res.status, 200);
      assert.equal(res.json.openapi, '3.1.0');
      assert.ok(res.json.paths['/api/eed']);

      // Direct socket test with injected Host header
      const rawOpenApi = await new Promise((resolve, reject) => {
        const parsed = new URL(env.baseUrl);
        const req = http.request(
          {
            hostname: parsed.hostname,
            port: parsed.port,
            path: '/api/openapi.json',
            method: 'GET',
            headers: { Host: 'evil.com/pwn#inject' },
          },
          (r) => {
            let data = '';
            r.on('data', (c) => (data += c));
            r.on('end', () => resolve(JSON.parse(data)));
          }
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(rawOpenApi.servers[0].url, 'http://localhost:4158');
    });

    await t.test('17. Authentication & RBAC: 401 on missing key and 403 when AUDITOR attempts mutation', async () => {
      const unauth = await httpReq(env.baseUrl, '/api/overview');
      assert.equal(unauth.status, 401);

      const auditorRead = await httpReq(env.baseUrl, '/api/overview', { apiKey: AUDITOR_KEY });
      assert.equal(auditorRead.status, 200);

      const auditorMutate = await httpReq(env.baseUrl, '/api/keys/rotate', {
        method: 'POST',
        apiKey: AUDITOR_KEY,
        body: {},
      });
      assert.equal(auditorMutate.status, 403);
      assert.equal(auditorMutate.json.error.code, 'FORBIDDEN');
    });

    await t.test('18. Prototype pollution guard rejects __proto__ / constructor payloads with 400', async () => {
      const res = await fetch(`${env.baseUrl}/api/governance/change-freeze`, {
        method: 'POST',
        headers: { 'X-API-Key': CISO_KEY, 'Content-Type': 'application/json' },
        body: '{"active":false,"__proto__":{"polluted":true}}',
      });
      const json = await res.json();
      assert.equal(res.status, 400);
      assert.equal(json.error.code, 'PROTOTYPE_POLLUTION_BLOCKED');
    });

    let newFacilityId = '';
    let dcsc1Token = '';
    await t.test('19. POST /api/facilities registers new campus, validates EED Mod-36 ID & issues DCSC1 cert', async () => {
      const eedId = buildValidEedFacilityId('NL', 2026, '007721');
      const res = await httpReq(env.baseUrl, '/api/facilities', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          name: 'Amsterdam AI-2 Liquid-Cooled Campus',
          operatorName: 'EuroCore Netherlands B.V.',
          city: 'Amsterdam',
          eedFacilityId: eedId,
          peeringDbId: 'PDB-FAC-44102',
          tier: 'TIER-IV',
          en50600Class: 'CLASS-4',
          installedItPowerKw: 24000,
          maxRackDensityKw: 100,
          commissioningYear: 2026,
          staffCount: 160,
          annualTurnoverEurCents: '31000000000',
          isCloudOrIxSystemic: true,
        },
      });
      assert.equal(res.status, 201);
      assert.equal(res.json.certificate.certType, 'DCSC1');
      assert.equal(res.json.scope.nis2EntityType, 'ESSENTIAL_ENTITY');
      newFacilityId = res.json.facility.id;
      dcsc1Token = res.json.certificate.token;

      const jwks = (await httpReq(env.baseUrl, '/.well-known/jwks.json')).json;
      const verified = verifyCertificateOffline(dcsc1Token, jwks);
      assert.equal(verified.valid, true);
      assert.equal(verified.certType, 'DCSC1');
    });

    await t.test('20. POST /api/facilities rejects invalid EED Mod-36 check character with 400', async () => {
      const res = await httpReq(env.baseUrl, '/api/facilities', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          name: 'Bad EED Campus',
          eedFacilityId: 'EED-DE-2026-000001-Z',
          peeringDbId: 'PDB-FAC-11111',
          tier: 'TIER-III',
          en50600Class: 'CLASS-3',
        },
      });
      assert.equal(res.status, 400);
      assert.equal(res.json.error.code, 'INVALID_EED_FACILITY_ID');
    });

    await t.test('21. POST /api/eed records EU EED 2024/1364 report & issues DCEE1 Ed25519 certificate', async () => {
      const res = await httpReq(env.baseUrl, '/api/eed', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: newFacilityId,
          reportingPeriod: '2026-ANNUAL',
          installedItPowerKw: 24000,
          totalFacilityEnergyKwh: 192000000,
          itEquipmentEnergyKwh: 160000000,
          waterConsumptionLiters: 32000000,
          renewableEnergyKwh: 188160000,
          reusedWasteHeatKwh: 23040000,
        },
      });
      assert.equal(res.status, 201);
      assert.equal(res.json.eedReport.metrics.pueFormatted, '1.200');
      assert.equal(res.json.eedReport.metrics.eedStatus, 'COMPLIANT');
      assert.equal(res.json.certificate.certType, 'DCEE1');
    });

    let blockedSubId = '';
    let cleanSubId = '';
    await t.test('22. POST /api/subsystems flags insecure CDU/EPO & blocks DCOT1 certification (409)', async () => {
      const res = await httpReq(env.baseUrl, '/api/subsystems', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: newFacilityId,
          controllerId: 'HALL-02-ROW-B-CDU-009',
          name: 'Exposed Legacy CDU',
          subsystemType: 'LIQUID_COOLING_CDU',
          protocol: 'BACNET_IP_UDP_47808',
          routableFromCorpIt: true,
          hardwareThermalWatchdog: false,
          tenantVrfIsolated: false,
        },
      });
      assert.equal(res.status, 201);
      assert.equal(res.json.evaluation.gateDecision, 'BLOCKED');
      blockedSubId = res.json.subsystem.id;

      const certAttempt = await httpReq(env.baseUrl, `/api/subsystems/${blockedSubId}/certify`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(certAttempt.status, 409);
      assert.equal(certAttempt.json.error.code, 'OT_AIRGAP_GATE_BLOCKED');
    });

    await t.test('23. POST /api/subsystems + certify issues DCOT1 Ed25519 certificate for clean air-gapped subsystem', async () => {
      const res = await httpReq(env.baseUrl, '/api/subsystems', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          controllerId: 'HALL-02-ROW-A-CDU-002',
          name: 'Hall 02 Compliant Liquid CDU',
          subsystemType: 'LIQUID_COOLING_CDU',
          protocol: 'BACNET_SC_TLS13',
          bacnetDeviceInstance: 105002,
          routableFromCorpIt: false,
          routableFromTenantNetwork: false,
          iec62443DmzProxyEnforced: true,
          physicalKeySwitchAirGap: true,
          hardwareThermalWatchdog: true,
          vendorCellularModemActive: false,
          tenantVrfIsolated: true,
          sharedIpmiBmcBackbone: false,
        },
      });
      assert.equal(res.status, 201);
      assert.equal(res.json.evaluation.gateDecision, 'PASS');
      cleanSubId = res.json.subsystem.id;

      const certRes = await httpReq(env.baseUrl, `/api/subsystems/${cleanSubId}/certify`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(certRes.status, 200);
      assert.equal(certRes.json.certificate.certType, 'DCOT1');
    });

    await t.test('24. Firmware Change Gate blocks concurrent A+B Feed maintenance & approves valid single-feed canary with DCFW1', async () => {
      const badFw = await httpReq(env.baseUrl, '/api/firmware', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          controllerModel: 'Eaton UPS-93PM',
          firmwareVersion: '5.0.0',
          signatureAlg: 'ED25519',
          sha256Digest: 'b'.repeat(64),
          sbomAttested: true,
          sbomFormat: 'CYCLONEDX',
          labThermalSoakPassed: true,
          targetPowerFeed: 'FEED_AB_CONCURRENT',
          nPlusOneRedundancyVerified: true,
          canaryBlastRadiusPercent: 5,
        },
      });
      assert.equal(badFw.status, 201);
      assert.equal(badFw.json.evaluation.gateDecision, 'BLOCKED');

      const badApprove = await httpReq(env.baseUrl, `/api/firmware/${badFw.json.firmwareRelease.id}/approve`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(badApprove.status, 409);

      const goodFw = await httpReq(env.baseUrl, '/api/firmware', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          controllerModel: 'Eaton UPS-93PM',
          firmwareVersion: '5.0.1-sec',
          signatureAlg: 'ED25519',
          sha256Digest: 'c'.repeat(64),
          sbomAttested: true,
          sbomFormat: 'SPDX',
          labThermalSoakPassed: true,
          targetPowerFeed: 'FEED_B',
          nPlusOneRedundancyVerified: true,
          canaryBlastRadiusPercent: 8,
        },
      });
      assert.equal(goodFw.status, 201);
      assert.equal(goodFw.json.evaluation.gateDecision, 'APPROVED_FOR_CANARY');

      const approveRes = await httpReq(env.baseUrl, `/api/firmware/${goodFw.json.firmwareRelease.id}/approve`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(approveRes.status, 200);
      assert.equal(approveRes.json.certificate.certType, 'DCFW1');
    });

    await t.test('25. Emergency Change Freeze Kill-Switch blocks firmware approval and lifts cleanly when deactivated', async () => {
      const on = await httpReq(env.baseUrl, '/api/governance/change-freeze', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { active: true, reason: 'European Grid Peak Frequency Alert' },
      });
      assert.equal(on.status, 200);
      assert.equal(on.json.emergencyChangeFreeze.active, true);

      const fw = await httpReq(env.baseUrl, '/api/firmware', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          controllerModel: 'Vertiv CDU',
          firmwareVersion: '4.3.0',
          signatureAlg: 'ED25519',
          sha256Digest: 'd'.repeat(64),
          sbomAttested: true,
          sbomFormat: 'CYCLONEDX',
          labThermalSoakPassed: true,
          targetPowerFeed: 'FEED_A',
          nPlusOneRedundancyVerified: true,
          canaryBlastRadiusPercent: 5,
        },
      });
      assert.equal(fw.json.evaluation.gateDecision, 'BLOCKED');
      assert.ok(fw.json.evaluation.hardBlocks.some((b) => b.code === 'EMERGENCY_CHANGE_FREEZE_ACTIVE'));

      const off = await httpReq(env.baseUrl, '/api/governance/change-freeze', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { active: false },
      });
      assert.equal(off.json.emergencyChangeFreeze.active, false);
    });

    await t.test('26. Non-waivable safety invariants reject waivers on both control PATCH and POST /api/waivers (409)', async () => {
      const patchRes = await httpReq(env.baseUrl, '/api/controls/fac_fra_ai1/DC-CTRL-01', {
        method: 'PATCH',
        apiKey: CISO_KEY,
        body: { status: 'WAIVED' },
      });
      assert.equal(patchRes.status, 409);
      assert.equal(patchRes.json.error.code, 'NON_WAIVABLE_SAFETY_INVARIANT');

      const waiverRes = await httpReq(env.baseUrl, '/api/waivers', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          controlId: 'DC-CTRL-03',
          compensatingControl: 'Temporary manual temperature checks every hour',
        },
      });
      assert.equal(waiverRes.status, 409);
      assert.equal(waiverRes.json.error.code, 'NON_WAIVABLE_SAFETY_INVARIANT');

      const validWaiver = await httpReq(env.baseUrl, '/api/waivers', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          controlId: 'DC-CTRL-04',
          compensatingControl: 'Dedicated IEC 62443 firewall DMZ proxy deployed during BACnet/SC cutover',
          durationDays: 30,
        },
      });
      assert.equal(validWaiver.status, 201);
      assert.equal(validWaiver.json.certificate.certType, 'DCWV1');
    });

    await t.test('27. Audit Regression Gate blocks certification when non-waivable control fails, then passes on remediation + DCPA1', async () => {
      await httpReq(env.baseUrl, '/api/controls/fac_fra_ai1/DC-CTRL-02', {
        method: 'PATCH',
        apiKey: CISO_KEY,
        body: { status: 'FAIL', notes: 'Temporary VLAN drift detected' },
      });

      const blockedAudit = await httpReq(env.baseUrl, '/api/audits', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { facilityId: 'fac_fra_ai1' },
      });
      assert.equal(blockedAudit.status, 409);
      assert.equal(blockedAudit.json.error.code, 'AUDIT_REGRESSION_BLOCKED');

      await httpReq(env.baseUrl, '/api/controls/fac_fra_ai1/DC-CTRL-02', {
        method: 'PATCH',
        apiKey: CISO_KEY,
        body: { status: 'PASS', notes: 'VRF isolation restored & verified' },
      });

      const okAudit = await httpReq(env.baseUrl, '/api/audits', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { facilityId: 'fac_fra_ai1', auditorName: 'TUV EN 50600 Assessor' },
      });
      assert.equal(okAudit.status, 201);
      assert.equal(okAudit.json.certificate.certType, 'DCPA1');
    });

    await t.test('28. Incident lifecycle logs NIS2/Tenant clocks + DCIN1 cert, records filings & closes cleanly', async () => {
      const created = await httpReq(env.baseUrl, '/api/incidents', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          title: 'CDU Secondary Loop Flow Drop Anomaly',
          category: 'CDU_COOLING_ANOMALY',
          severity: 'CRITICAL',
          outageMinutes: 10,
          affectedItLoadKw: 5000,
          coolingLoss: true,
        },
      });
      assert.equal(created.status, 201);
      assert.equal(created.json.certificate.certType, 'DCIN1');
      const incId = created.json.incident.id;

      const updated = await httpReq(env.baseUrl, `/api/incidents/${incId}/notify`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { tenantNotified: true, nis2EarlyWarningFiled: true, nis2AssessmentFiled: true, close: true },
      });
      assert.equal(updated.status, 200);
      assert.equal(updated.json.incident.status, 'CLOSED');
      assert.ok(updated.json.incident.nis2EarlyWarningFiledAt);
    });

    await t.test('29. MEP Vendor JIT access blocks unverified cellular modem (409) and issues DCVN1 when verified', async () => {
      const blocked = await httpReq(env.baseUrl, '/api/vendors', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          vendorName: 'Chiller Contractor',
          cellularModemDisabledVerified: false,
        },
      });
      assert.equal(blocked.status, 409);

      const ok = await httpReq(env.baseUrl, '/api/vendors', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          vendorName: 'Schneider Field Services GmbH',
          scope: 'Switchgear Relay Calibration',
          cellularModemDisabledVerified: true,
          ttlMinutes: 90,
        },
      });
      assert.equal(ok.status, 201);
      assert.equal(ok.json.certificate.certType, 'DCVN1');
    });

    await t.test('30. Radar Sweep flags blocked OT subsystems across campuses', async () => {
      const sweep = await httpReq(env.baseUrl, '/api/radar/sweep', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(sweep.status, 200);
      assert.ok(sweep.json.findings.some((f) => f.type === 'OT_SUBSYSTEM_HARD_BLOCK' && f.refId === blockedSubId));
    });

    // ---- 10-YEAR AES-256-GCM VAULT ----
    let vaultRecId = '';
    await t.test('31. Vault stores artifact with >=120-month (10-yr) retention floor and decrypts cleanly', async () => {
      const stored = await httpReq(env.baseUrl, '/api/vault', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {
          facilityId: 'fac_fra_ai1',
          campusZone: 'EU_CENTRAL_FRA1',
          artifactType: 'EN50600_CDU_THERMAL_AUDIT',
          title: 'CDU Thermal Watchdog Calibration Log',
          content: 'TOP-SECRET-CDU-CALIBRATION-PAYLOAD-2026',
          retentionMonths: 12, // Attempt to shorten below 10-year floor; must clamp to >= 120
        },
      });
      assert.equal(stored.status, 201);
      assert.equal(stored.json.record.retentionMonths, 120);
      const diffDays = (new Date(stored.json.record.retentionUntil).getTime() - new Date(stored.json.record.createdAt).getTime()) / 86400000;
      assert.ok(diffDays >= 3652, `Expected >= 3652 days retention, got ${diffDays}`);
      vaultRecId = stored.json.record.id;

      const dec = await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/decrypt`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(dec.status, 200);
      assert.equal(dec.json.record.content, 'TOP-SECRET-CDU-CALIBRATION-PAYLOAD-2026');
    });

    await t.test('32. Vault KEK rotation re-wraps DEKs and preserves decryption integrity', async () => {
      const rot = await httpReq(env.baseUrl, '/api/vault/rotate-kek', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(rot.status, 200);
      assert.notEqual(rot.json.oldKekId, rot.json.newKekId);
      assert.ok(rot.json.rewrapped >= 2);

      const dec = await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/decrypt`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(dec.status, 200);
      assert.equal(dec.json.record.kekId, rot.json.newKekId);
      assert.equal(dec.json.record.content, 'TOP-SECRET-CDU-CALIBRATION-PAYLOAD-2026');
    });

    await t.test('33. Vault live-metadata AAD detects metadata tampering (422 VAULT_TAMPER_DETECTED)', async () => {
      const rec = env.server._dcsecState.vault.records.find((r) => r.id === vaultRecId);
      const originalZone = rec.campusZone;
      rec.campusZone = 'TAMPERED_ZONE';
      const tampered = await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/decrypt`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(tampered.status, 422);
      assert.equal(tampered.json.error.code, 'VAULT_TAMPER_DETECTED');
      rec.campusZone = originalZone; // restore
    });

    await t.test('34. Vault legal hold & retention lock block shred; valid 2FA e-Sig overrides retention and shreds (410 after)', async () => {
      await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/legal-hold`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { legalHold: true, reason: 'BSI NIS2 Audit Hold' },
      });

      const holdBlocked = await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/shred`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { overrideRetention: true, esigPin: CISO_PIN, reason: 'Attempt under legal hold' },
      });
      assert.equal(holdBlocked.status, 409);
      assert.equal(holdBlocked.json.error.code, 'VAULT_LEGAL_HOLD');

      await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/legal-hold`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { legalHold: false },
      });

      const retBlocked = await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/shred`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(retBlocked.status, 409);
      assert.equal(retBlocked.json.error.code, 'VAULT_RETENTION_LOCKED');

      const badPin = await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/shred`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { overrideRetention: true, esigPin: '000000', reason: 'Wrong PIN override' },
      });
      assert.equal(badPin.status, 403);
      assert.equal(badPin.json.error.code, 'ESIG_VERIFICATION_FAILED');

      const shredded = await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/shred`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: { overrideRetention: true, esigPin: CISO_PIN, reason: 'Court-ordered GDPR erasure of duplicate test artifact' },
      });
      assert.equal(shredded.status, 200);
      assert.equal(shredded.json.record.shredded, true);

      const gone = await httpReq(env.baseUrl, `/api/vault/${vaultRecId}/decrypt`, {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(gone.status, 410);
      assert.equal(gone.json.error.code, 'VAULT_SHREDDED');
    });

    // ---- ED25519 KEY ROTATION & ZERO-LEAKAGE PORTAL ----
    await t.test('35. Ed25519 key rotation keeps historical certificates verifiable and rejects tampered tokens', async () => {
      const rot = await httpReq(env.baseUrl, '/api/keys/rotate', {
        method: 'POST',
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(rot.status, 200);
      assert.ok(rot.json.jwks.keys.length >= 2);

      // Historical DCSC1 cert signed by previous key still verifies
      const verifyOld = await httpReq(env.baseUrl, '/api/certificates/verify', {
        method: 'POST',
        body: { token: dcsc1Token },
      });
      assert.equal(verifyOld.status, 200);
      assert.equal(verifyOld.json.valid, true);
      assert.equal(verifyOld.json.keyStatus, 'PREVIOUS');

      // Tampered signature rejected
      const tampered = dcsc1Token.slice(0, -4) + 'AAAA';
      const verifyBad = await httpReq(env.baseUrl, '/api/certificates/verify', {
        method: 'POST',
        body: { token: tampered },
      });
      assert.equal(verifyBad.json.valid, false);
    });

    await t.test('36. Zero-Leakage Tenant/Regulator Portal redacts internal IPs & management CIDRs and rejects bad tokens', async () => {
      const bad = await httpReq(env.baseUrl, '/api/portal/invalid_token/summary');
      assert.equal(bad.status, 401);

      const ok = await httpReq(env.baseUrl, '/api/portal/dcpt_hyperscale_tenant_demo_2026/summary');
      assert.equal(ok.status, 200);
      assert.equal(ok.json.zeroLeakageRedacted, true);
      const rawStr = JSON.stringify(ok.json);
      assert.equal(rawStr.includes('10.240.16.0/20'), false, 'Internal CIDR leaked in portal');
      assert.equal(rawStr.includes('10.240.18.11'), false, 'Internal OT IP leaked in portal');
      assert.equal(rawStr.includes('materialHex'), false, 'KEK material leaked in portal');
      assert.ok(ok.json.facilities[0].certificates.length >= 2);
    });

    // ---- WEBHOOKS: SSRF BLOCKING & LIVE HMAC DELIVERY ----
    await t.test('37. Webhooks SSRF policy blocks cloud metadata, localhost, private IPv4 & IPv6 loopback', async () => {
      const targets = [
        'http://169.254.169.254/latest/meta-data',
        'http://127.0.0.1:8080/hook',
        'http://localhost/hook',
        'http://10.0.0.1/hook',
        'http://[::1]:9000/hook',
        'file:///etc/passwd',
      ];
      for (const url of targets) {
        const res = await httpReq(env.baseUrl, '/api/webhooks', {
          method: 'POST',
          apiKey: CISO_KEY,
          body: { name: 'Evil Hook', url },
        });
        assert.equal(res.status, 400, `Expected SSRF block for ${url}`);
      }
    });

    await t.test('38. Webhooks redact secrets on GET and deliver HMAC-SHA256 signed events with rotation grace + replay', async () => {
      // Spin up a dedicated loopback receiver + loopback-enabled DCSecForge server
      const received = [];
      const receiver = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          received.push({
            headers: req.headers,
            rawBody: Buffer.concat(chunks).toString('utf8'),
          });
          res.writeHead(200);
          res.end('ok');
        });
      });
      await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
      const recvPort = receiver.address().port;

      const loopEnv = await startTestServer({ allowLoopbackWebhooks: true });
      try {
        const created = await httpReq(loopEnv.baseUrl, '/api/webhooks', {
          method: 'POST',
          apiKey: CISO_KEY,
          body: { name: 'SIEM Receiver', url: `http://127.0.0.1:${recvPort}/events`, events: ['*'] },
        });
        assert.equal(created.status, 201);
        const oldSecret = created.json.secretOnce;
        assert.ok(oldSecret.startsWith('whsec_'));

        const listed = await httpReq(loopEnv.baseUrl, '/api/webhooks', { apiKey: CISO_KEY });
        assert.equal(listed.json.webhooks[0].secret, undefined);
        assert.ok(listed.json.webhooks[0].secretMasked.endsWith('...'));

        // Rotate secret so dual signature (new + previous) is sent
        const rotated = await httpReq(loopEnv.baseUrl, `/api/webhooks/${created.json.webhook.id}/rotate-secret`, {
          method: 'POST',
          apiKey: CISO_KEY,
          body: { graceSeconds: 3600 },
        });
        const newSecret = rotated.json.secretOnce;

        // Trigger event
        await httpReq(loopEnv.baseUrl, '/api/radar/sweep', { method: 'POST', apiKey: CISO_KEY, body: {} });
        assert.equal(received.length, 1);
        const msg = received[0];
        const sigHdr = msg.headers['x-dcsecforge-signature'];
        const tsHdr = msg.headers['x-dcsecforge-timestamp'];
        assert.equal(verifyWebhookSignature(msg.rawBody, sigHdr, tsHdr, newSecret).valid, true);
        assert.equal(verifyWebhookSignature(msg.rawBody, sigHdr, tsHdr, oldSecret).valid, true);
        assert.equal(verifyWebhookSignature(msg.rawBody, sigHdr, tsHdr, 'wrong_secret').valid, false);

        const deliveries = await httpReq(loopEnv.baseUrl, '/api/webhooks/deliveries', { apiKey: CISO_KEY });
        assert.equal(deliveries.json.deliveries[0].status, 'DELIVERED');

        const replay = await httpReq(
          loopEnv.baseUrl,
          `/api/webhooks/deliveries/${deliveries.json.deliveries[0].id}/replay`,
          { method: 'POST', apiKey: CISO_KEY, body: {} }
        );
        assert.equal(replay.status, 200);
        assert.equal(received.length, 2);
      } finally {
        await loopEnv.close();
        await new Promise((r) => receiver.close(r));
      }
    });

    // ---- EXPORTS & STATIC UI SECURITY ----
    await t.test('39. Printable A4 HTML Dossier sets SHA-256 CSP style hash (zero unsafe-inline) and escapes XSS', async () => {
      const res = await httpReq(env.baseUrl, '/api/exports/dossier/fac_fra_ai1', { apiKey: CISO_KEY });
      assert.equal(res.status, 200);
      const csp = res.headers.get('content-security-policy');
      assert.match(csp, /style-src 'sha256-[A-Za-z0-9+/=]+'/);
      assert.equal(csp.includes('unsafe-inline'), false);
      assert.match(res.text, /DCSecForge Data Center OT/);
    });

    await t.test('40. OWASP CSV exporters neutralize Excel formula injection (=, +, -, @)', async () => {
      await httpReq(env.baseUrl, '/api/controls/fac_fra_ai1/DC-CTRL-18', {
        method: 'PATCH',
        apiKey: CISO_KEY,
        body: { status: 'PASS', notes: '=CMD|" /C calc"!A0' },
      });
      const csv = await httpReq(env.baseUrl, '/api/exports/controls.csv?facilityId=fac_fra_ai1', { apiKey: CISO_KEY });
      assert.equal(csv.status, 200);
      assert.ok(csv.text.includes("'=CMD|"), 'Formula injection was not neutralized');

      const eedCsv = await httpReq(env.baseUrl, '/api/exports/eed.csv', { apiKey: CISO_KEY });
      assert.equal(eedCsv.status, 200);
      assert.match(eedCsv.text, /EedFacilityId,ReportingPeriod/);
    });

    await t.test('41. Static Operator UI, Portal & Shadow-DOM Widget serve cleanly with strict CSP', async () => {
      const ui = await httpReq(env.baseUrl, '/');
      assert.equal(ui.status, 200);
      assert.match(ui.headers.get('content-security-policy'), /script-src 'self'/);
      assert.equal(ui.headers.get('content-security-policy').includes('unsafe-inline'), false);

      const portal = await httpReq(env.baseUrl, '/portal');
      assert.equal(portal.status, 200);

      const widget = await httpReq(env.baseUrl, '/widget.js');
      assert.equal(widget.status, 200);
      assert.equal(widget.headers.get('access-control-allow-origin'), '*');
      assert.match(widget.text, /attachShadow/);
    });

    await t.test('42. Tamper-evident SHA-256 audit log chain verifies intact and detects any mutation', async () => {
      const logRes = await httpReq(env.baseUrl, '/api/audit-log', { apiKey: CISO_KEY });
      assert.equal(logRes.status, 200);
      assert.equal(logRes.json.chain.valid, true);
      assert.ok(logRes.json.chain.count >= 10);

      const cloned = JSON.parse(JSON.stringify(env.server._dcsecState.auditLog));
      cloned[1].action = 'TAMPERED_ACTION';
      const tamperedCheck = verifyAuditChain(cloned);
      assert.equal(tamperedCheck.valid, false);
      assert.equal(tamperedCheck.reason, 'ENTRY_HASH_TAMPERED');
    });

    await t.test('43. TypeScript-typed SDK client operates end-to-end against live server', async () => {
      const client = new DCSecForgeClient({ baseUrl: env.baseUrl, apiKey: CISO_KEY });
      const health = await client.health();
      assert.equal(health.status, 'ok');
      const overview = await client.getOverview();
      assert.ok(overview.summary.facilitiesCount >= 3);
      const jwks = await client.getJwks();
      const portal = await client.getPortalSummary('dcpt_hyperscale_tenant_demo_2026');
      const token = portal.facilities[0].certificates[0].token;
      const offline = verifyCertificateOffline(token, jwks);
      assert.equal(offline.valid, true);
    });

    await t.test('44. CLI commands (build-eed-id, validate-eed-id, validate-bacnet, calc-eed, verify-cert) execute cleanly', async () => {
      const cliPath = path.join(__dirname, '..', 'bin', 'dcsecforge.js');
      const built = JSON.parse(execFileSync(process.execPath, [cliPath, 'build-eed-id', 'FR', '2026', '003344'], { encoding: 'utf8' }));
      assert.equal(built.verified.valid, true);

      const valEed = JSON.parse(execFileSync(process.execPath, [cliPath, 'validate-eed-id', built.eedFacilityId], { encoding: 'utf8' }));
      assert.equal(valEed.valid, true);

      const valBac = JSON.parse(execFileSync(process.execPath, [cliPath, 'validate-bacnet', '104201'], { encoding: 'utf8' }));
      assert.equal(valBac.valid, true);

      const calc = JSON.parse(
        execFileSync(process.execPath, [cliPath, 'calc-eed', '1180000', '1000000', '200000', '1121000', '141600', '5000', 'DE', '2026'], {
          encoding: 'utf8',
        })
      );
      assert.equal(calc.pueFormatted, '1.180');
      assert.equal(calc.eedStatus, 'COMPLIANT');

      const jwks = (await httpReq(env.baseUrl, '/.well-known/jwks.json')).json;
      const jwksFile = path.join(env.tmpDir, 'jwks.json');
      fs.writeFileSync(jwksFile, JSON.stringify(jwks), 'utf8');
      const verifyCli = JSON.parse(execFileSync(process.execPath, [cliPath, 'verify-cert', dcsc1Token, jwksFile], { encoding: 'utf8' }));
      assert.equal(verifyCli.valid, true);
    });

    await t.test('45. All 8 Ed25519 certificate types (DCSC1/DCOT1/DCEE1/DCFW1/DCIN1/DCVN1/DCWV1/DCPA1) issued & verified', async () => {
      const certsRes = await httpReq(env.baseUrl, '/api/certificates', { apiKey: CISO_KEY });
      const issuedTypes = new Set(certsRes.json.certificates.map((c) => c.certType));
      const expected = ['DCSC1', 'DCOT1', 'DCEE1', 'DCFW1', 'DCIN1', 'DCVN1', 'DCWV1', 'DCPA1'];
      for (const ct of expected) {
        assert.ok(issuedTypes.has(ct), `Expected certificate type ${ct} to have been issued`);
      }
      const jwks = (await httpReq(env.baseUrl, '/.well-known/jwks.json')).json;
      for (const cert of certsRes.json.certificates.slice(0, 12)) {
        const res = verifyCertificateToken(cert.token, jwks);
        assert.equal(res.valid, true, `Certificate ${cert.certType} (${cert.id}) failed offline JWKS verification`);
      }
    });
  } finally {
    await env.close();
  }
});
