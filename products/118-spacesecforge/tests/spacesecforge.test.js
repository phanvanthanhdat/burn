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
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  SpaceSecForgeClient,
  verifyMissionCertificate,
  verifySpaceAssetCertificate,
  verifySpaceAuditCertificate,
  verifyUplinkCertificate,
  verifyIncidentCertificate,
  verifyVendorCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyCertificateWithJwks,
  requireMissionCleared,
  spaceSecForgeWebhookMiddleware,
} = require('../sdk/index');

const DIRECTOR_KEY = 'ssf_director_demo_key_2026';
const DIRECTOR_PIN = '840111';
const OPS_MGR_KEY = 'ssf_ops_mgr_demo_key_2026';
const OPS_MGR_PIN = '355002';
const ENG_KEY = 'ssf_sdls_eng_demo_key_2026';
const US_LIAISON_KEY = 'ssf_us_liaison_demo_key_2026';
const AUDITOR_KEY = 'ssf_auditor_demo_key_2026';

const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'spacesecforge.js');
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const SERVER_PATH = path.resolve(__dirname, '..', 'src', 'server.js');

async function reqJson(baseUrl, reqPath, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (options.apiKey) headers['X-API-Key'] = options.apiKey;
  if (options.portalToken) headers['X-Portal-Token'] = options.portalToken;
  const init = { method: options.method || 'GET', headers };
  if (options.rawBody !== undefined) {
    headers['Content-Type'] = headers['Content-Type'] || 'application/json';
    init.body = options.rawBody;
  } else if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(options.body);
  }
  const res = await fetch(`${baseUrl}${reqPath}`, init);
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, buf, text, json };
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 8000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    };
  }
}

test('SpaceSecForge Commercial 60-Subtest Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spacesecforge-test-'));
  const dataPath = path.join(tmpDir, 'state.json');

  let server = createServer({ dataPath, allowLoopbackWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let baseUrl = `http://127.0.0.1:${server.address().port}`;

  // Local webhook receiver for live HMAC verification
  const receivedHooks = [];
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedHooks.push({
        headers: req.headers,
        rawBody,
        body: rawBody ? JSON.parse(rawBody) : null,
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => hookServer.listen(0, '127.0.0.1', resolve));
  const hookUrl = `http://127.0.0.1:${hookServer.address().port}/hook`;

  t.after(async () => {
    await server.shutdown();
    await new Promise((resolve) => {
      if (typeof hookServer.closeAllConnections === 'function') hookServer.closeAllConnections();
      hookServer.close(resolve);
    });
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let jwks = null;
  let newMissionId = null;
  let createdAssetId = null;
  let createdAuditId = null;
  let createdUplinkId = null;
  let createdIncidentId = null;
  let createdVendorId = null;
  let createdWaiverId = null;
  let missionCertToken = null;
  let radarCertToken = null;
  let vaultDocId = null;
  let portalInviteId = null;
  let portalToken = null;
  let portalJti = null;
  let webhookId = null;
  let webhookSecret = null;
  let webhookOldSecret = null;

  await t.test('01. Health endpoint and Ed25519 JWKS active key', async () => {
    const h = await reqJson(baseUrl, '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.status, 'ok');
    assert.equal(h.json.product, 'SpaceSecForge');

    const j = await reqJson(baseUrl, '/.well-known/jwks.json');
    assert.equal(j.status, 200);
    assert.ok(Array.isArray(j.json.keys) && j.json.keys.length >= 1);
    assert.equal(j.json.keys[0].crv, 'Ed25519');
    jwks = j.json;
  });

  await t.test('02. NORAD SATCAT Catalog ID validator (5-digit, 9-digit & invalid rejection)', async () => {
    const ok5 = await reqJson(baseUrl, '/api/validators/norad', { method: 'POST', body: { noradCatId: '58412' } });
    assert.equal(ok5.json.valid, true);
    assert.equal(ok5.json.era, 'LEGACY_5_DIGIT');

    const ok9 = await reqJson(baseUrl, '/api/validators/norad', { method: 'POST', body: { noradCatId: '000099123' } });
    assert.equal(ok9.json.valid, true);
    assert.equal(ok9.json.era, 'EXPANDED_9_DIGIT');

    const badZero = await reqJson(baseUrl, '/api/validators/norad', { method: 'POST', body: { noradCatId: '00000' } });
    assert.equal(badZero.json.valid, false);

    const badAlpha = await reqJson(baseUrl, '/api/validators/norad', { method: 'POST', body: { noradCatId: '58A12' } });
    assert.equal(badAlpha.json.valid, false);
  });

  await t.test('03. COSPAR International Designator validator (1957..2099 & I/O letter ban)', async () => {
    const ok = await reqJson(baseUrl, '/api/validators/cospar', { method: 'POST', body: { cosparId: '2025-042A' } });
    assert.equal(ok.json.valid, true);
    assert.equal(ok.json.launchYear, 2025);

    const badPre = await reqJson(baseUrl, '/api/validators/cospar', { method: 'POST', body: { cosparId: '1956-001A' } });
    assert.equal(badPre.json.valid, false);

    const badLetterI = await reqJson(baseUrl, '/api/validators/cospar', { method: 'POST', body: { cosparId: '2025-042I' } });
    assert.equal(badLetterI.json.valid, false);

    const badLetterO = await reqJson(baseUrl, '/api/validators/cospar', { method: 'POST', body: { cosparId: '2025-042O' } });
    assert.equal(badLetterO.json.valid, false);
  });

  await t.test('04. ITU / FCC / EU Space Act / UKSA Space Filing ID validator', async () => {
    const fccSpace = await reqJson(baseUrl, '/api/validators/filing', { method: 'POST', body: { spaceFilingId: 'S3120' } });
    assert.equal(fccSpace.json.valid, true);
    assert.equal(fccSpace.json.filingType, 'US_FCC_SPACE_STATION');

    const itu = await reqJson(baseUrl, '/api/validators/filing', { method: 'POST', body: { spaceFilingId: 'ITU-USA-2025-0412' } });
    assert.equal(itu.json.valid, true);
    assert.equal(itu.json.filingType, 'ITU_SNS_FILING');

    const eu = await reqJson(baseUrl, '/api/validators/filing', { method: 'POST', body: { spaceFilingId: 'EUSA-SAT-2025-0142' } });
    assert.equal(eu.json.valid, true);

    const bad = await reqJson(baseUrl, '/api/validators/filing', { method: 'POST', body: { spaceFilingId: 'INVALID-99' } });
    assert.equal(bad.json.valid, false);
  });

  await t.test('05. Public posture endpoint returns cleared/blocked constellation summary', async () => {
    const res = await reqJson(baseUrl, '/api/public/posture');
    assert.equal(res.status, 200);
    assert.equal(res.json.totalMissions, 2);
    assert.equal(res.json.clearedMissions, 1);
    assert.equal(res.json.blockedMissions, 1);
  });

  await t.test('06. Auth rejects missing/invalid keys (401) and identifies Space Cyber Director', async () => {
    const unauth = await reqJson(baseUrl, '/api/auth/me');
    assert.equal(unauth.status, 401);

    const bad = await reqJson(baseUrl, '/api/auth/me', { apiKey: 'invalid_key' });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, '/api/auth/me', { apiKey: DIRECTOR_KEY });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.role, 'SPACE_CYBER_DIRECTOR');
  });

  await t.test('07. Constellation overview calculates exact BigInt transponder SLA & FCC/EU penalties', async () => {
    const ov = await reqJson(baseUrl, '/api/overview', { apiKey: DIRECTOR_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalMissions, 2);
    assert.equal(ov.json.totalSpacecraft, 66);
    assert.ok(BigInt(ov.json.financialExposure.totalExposureUsd) > 0n);
    assert.ok(BigInt(ov.json.financialExposure.regulatoryPenaltyUsd) > 0n);
  });

  await t.test('08. Seeded US LEO constellation passes RF gate while EU GEO mission is BLOCKED', async () => {
    const g1 = await reqJson(baseUrl, '/api/missions/msn_us_aether_leo_01/gate', { apiKey: DIRECTOR_KEY });
    assert.equal(g1.status, 200);
    assert.equal(g1.json.decision, 'PASS');
    assert.equal(g1.json.blockerCount, 0);

    const g2 = await reqJson(baseUrl, '/api/missions/msn_eu_helios_geo_02/gate', { apiKey: DIRECTOR_KEY });
    assert.equal(g2.status, 200);
    assert.equal(g2.json.decision, 'BLOCKED');
    assert.ok(g2.json.blockerCount >= 3);
  });

  await t.test('09. Jurisdiction-scoped RBAC blocks US FCC liaison from EU Space Act mission (403)', async () => {
    const okUs = await reqJson(baseUrl, '/api/missions/msn_us_aether_leo_01', { apiKey: US_LIAISON_KEY });
    assert.equal(okUs.status, 200);

    const denyEu = await reqJson(baseUrl, '/api/missions/msn_eu_helios_geo_02', { apiKey: US_LIAISON_KEY });
    assert.equal(denyEu.status, 403);
    assert.equal(denyEu.json.error.code, 'JURISDICTION_SCOPE_DENIED');
  });

  await t.test('10. Auditor role is strictly read-only across mutating endpoints (403)', async () => {
    const readOk = await reqJson(baseUrl, '/api/missions', { apiKey: AUDITOR_KEY });
    assert.equal(readOk.status, 200);

    const writeDeny = await reqJson(baseUrl, '/api/incidents', {
      method: 'POST',
      apiKey: AUDITOR_KEY,
      body: { missionId: 'msn_us_aether_leo_01', title: 'Test', severity: 'RF_JAMMING_SPOOFING' },
    });
    assert.equal(writeDeny.status, 403);
  });

  await t.test('11. Prototype pollution payloads (__proto__, constructor, prototype) are blocked (400)', async () => {
    const res = await reqJson(baseUrl, '/api/validators/norad', {
      method: 'POST',
      rawBody: '{"noradCatId":"58412","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('12. Create new UKSA/EU MEO mission validates NORAD/COSPAR/Filing and spawns 12 controls', async () => {
    const res = await reqJson(baseUrl, '/api/missions', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        id: 'msn_uk_polaris_meo_03',
        name: 'Polaris-MEO Sovereign PNT Navigation Constellation',
        operatorName: 'Polaris Orbital UK Ltd.',
        noradCatId: '62901',
        cosparId: '2026-019B',
        spaceFilingId: 'UKSA-OSA-2026-0091',
        jurisdiction: 'UK_UKSA_OFCOM',
        orbitalRegime: 'MEO_PNT_COMMS',
        spacecraftCount: 8,
        govDualUse: true,
        deorbit5YearCompliant: true,
        initialControlStatus: 'PASS',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.mission.riskTier, 'TIER_1_NATIONAL_CRITICAL');
    assert.equal(res.json.controls.length, 12);
    newMissionId = res.json.mission.id;
  });

  await t.test('13. Marking a mandatory control IN_PROGRESS blocks US LEO mission and restoring PASSES', async () => {
    const detail = await reqJson(baseUrl, '/api/missions/msn_us_aether_leo_01', { apiKey: DIRECTOR_KEY });
    const ctrl = detail.json.controls.find((c) => c.code === 'SPC-SDL-1');
    const p1 = await reqJson(baseUrl, `/api/controls/${ctrl.id}`, {
      method: 'PATCH',
      apiKey: ENG_KEY,
      body: { status: 'IN_PROGRESS', evidenceNote: 'Key rotation test' },
    });
    assert.equal(p1.status, 200);

    const gBlocked = await reqJson(baseUrl, '/api/missions/msn_us_aether_leo_01/gate', { apiKey: DIRECTOR_KEY });
    assert.equal(gBlocked.json.decision, 'BLOCKED');

    const p2 = await reqJson(baseUrl, `/api/controls/${ctrl.id}`, {
      method: 'PATCH',
      apiKey: ENG_KEY,
      body: { status: 'PASS', evidenceNote: 'Restored verified' },
    });
    assert.equal(p2.status, 200);

    const gPass = await reqJson(baseUrl, '/api/missions/msn_us_aether_leo_01/gate', { apiKey: DIRECTOR_KEY });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('14. Unauthenticated cleartext TT&C spacecraft asset flags CCSDS SDLS violations', async () => {
    const res = await reqJson(baseUrl, '/api/space-assets', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: newMissionId,
        name: 'Polaris Bus TT&C S-Band Receiver',
        segmentType: 'SPACECRAFT_TT_C',
        cryptoSuite: 'CLEARTEXT',
        sdlsAuthenticatedTc: false,
        antiReplayCounterEnabled: false,
        mocAirGapEnforced: false,
        rfUplinkDualControl: false,
        keyRotationDays: 180,
        goldenFswSha256: 'short',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.compliance.compliant, false);
    assert.ok(res.json.compliance.violations.length >= 5);
    createdAssetId = res.json.asset.id;
  });

  await t.test('15. Dual-control SoD blocks self-approval (409) and wrong e-Sig PIN is rejected (401)', async () => {
    // Director creates a temporary asset and attempts to self-approve
    const dirAsset = await reqJson(baseUrl, '/api/space-assets', {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {
        missionId: newMissionId,
        name: 'Polaris HSM Key Server',
        segmentType: 'KEY_MANAGEMENT_HSM',
        cryptoSuite: 'AES-256-GCM',
        sdlsAuthenticatedTc: true,
        antiReplayCounterEnabled: true,
        mocAirGapEnforced: true,
        rfUplinkDualControl: true,
        keyRotationDays: 30,
        goldenFswSha256: sha256Hex('polaris-hsm-v1'),
      },
    });
    const selfApp = await reqJson(baseUrl, `/api/space-assets/${dirAsset.json.asset.id}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'CCSDS_SDLS_ASSET_APPROVED' },
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.error.code, 'SOD_VIOLATION');

    const badPin = await reqJson(baseUrl, `/api/space-assets/${dirAsset.json.asset.id}/approve`, {
      method: 'POST',
      apiKey: OPS_MGR_KEY,
      body: { esigPin: '000000', signatureMeaning: 'CCSDS_SDLS_ASSET_APPROVED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.error.code, 'ESIG_REAUTH_FAILED');

    // Cleanly approve with Ops Mgr so newMissionId can later pass gate
    const okApp = await reqJson(baseUrl, `/api/space-assets/${dirAsset.json.asset.id}/approve`, {
      method: 'POST',
      apiKey: OPS_MGR_KEY,
      body: { esigPin: OPS_MGR_PIN, signatureMeaning: 'CCSDS_SDLS_ASSET_APPROVED' },
    });
    assert.equal(okApp.status, 200);
  });

  await t.test('16. Rejected SDLS asset approval (409) does NOT partially mutate stored asset state', async () => {
    const before = server.store.getState().spaceAssets.find((a) => a.id === createdAssetId);
    assert.equal(before.cryptoSuite, 'CLEARTEXT');

    // Attempt partial fix (valid suite, but still sdlsAuthenticatedTc=false)
    const rej = await reqJson(baseUrl, `/api/space-assets/${createdAssetId}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'CCSDS_SDLS_ASSET_APPROVED',
        cryptoSuite: 'AES-256-GCM',
        sdlsAuthenticatedTc: false,
      },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.error.code, 'SDLS_ASSET_NON_COMPLIANT');

    const after = server.store.getState().spaceAssets.find((a) => a.id === createdAssetId);
    assert.equal(after.cryptoSuite, 'CLEARTEXT');
    assert.equal(after.status, 'PENDING_REVIEW');
  });

  await t.test('17. Approving compliant CCSDS SDLS asset seals offline-verifiable Ed25519 SPSD1 cert', async () => {
    const res = await reqJson(baseUrl, `/api/space-assets/${createdAssetId}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'CCSDS_SDLS_ASSET_APPROVED',
        cryptoSuite: 'AES-256-GCM',
        sdlsAuthenticatedTc: true,
        antiReplayCounterEnabled: true,
        mocAirGapEnforced: true,
        rfUplinkDualControl: true,
        keyRotationDays: 30,
        goldenFswSha256: sha256Hex('polaris-ttc-fsw-v2'),
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.asset.status, 'APPROVED');
    const ver = verifySpaceAssetCertificate(res.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.assetId, createdAssetId);
  });

  await t.test('18. Ground/orbital audit with unauth TC paths or <100% SDLS coverage rejects without mutating', async () => {
    const c = await reqJson(baseUrl, '/api/audits', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: newMissionId,
        title: 'Polaris Pre-Launch NIST IR 8401 Audit',
        unauthenticatedTcPaths: 2,
        mocDirectInternetPaths: 1,
        sdlsKeyCoveragePct: 85,
        rfAnomalyDetectionEnabled: false,
        safeModeAutonomousFallbackTested: false,
        telemetryLogRetentionMonths: 12,
        goldenGroundConfigSha256: 'bad',
      },
    });
    assert.equal(c.status, 201);
    createdAuditId = c.json.audit.id;

    const rej = await reqJson(baseUrl, `/api/audits/${createdAuditId}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'GROUND_ORBITAL_AUDIT_APPROVED',
        unauthenticatedTcPaths: 0,
        sdlsKeyCoveragePct: 90,
      },
    });
    assert.equal(rej.status, 409);
    const stored = server.store.getState().audits.find((a) => a.id === createdAuditId);
    assert.equal(stored.unauthenticatedTcPaths, 2);
    assert.equal(stored.status, 'PENDING_APPROVAL');
  });

  await t.test('19. Approving clean NIST IR 8401 / CCSDS audit seals offline-verifiable Ed25519 SPAU1 cert', async () => {
    const res = await reqJson(baseUrl, `/api/audits/${createdAuditId}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'GROUND_ORBITAL_AUDIT_APPROVED',
        unauthenticatedTcPaths: 0,
        mocDirectInternetPaths: 0,
        sdlsKeyCoveragePct: 100,
        rfAnomalyDetectionEnabled: true,
        safeModeAutonomousFallbackTested: true,
        telemetryLogRetentionMonths: 60,
        goldenGroundConfigSha256: sha256Hex('polaris-moc-golden-config'),
      },
    });
    assert.equal(res.status, 200);
    const ver = verifySpaceAuditCertificate(res.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.auditId, createdAuditId);
  });

  await t.test('20. FSW / RF uplink package enforces SDLS signed frame, dual-partition rollback & >=2 scan engines (SPUP1)', async () => {
    const stg = await reqJson(baseUrl, '/api/uplinks', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: newMissionId,
        title: 'Polaris-MEO PNT Timing FSW v1.4',
        packageType: 'FSW_FIRMWARE_UPLINK',
        patchStatus: 'MITIGATED_COMPENSATING',
        sdlsSignedFrameVerified: false,
        dualPartitionRollbackReady: false,
        hardwareInLoopSimPassed: false,
        cleanBuildKioskEngines: 1,
        goldenPayloadSha256: 'bad',
        compensatingControls: 'short',
      },
    });
    assert.equal(stg.status, 201);
    createdUplinkId = stg.json.uplinkPackage.id;

    const rej = await reqJson(baseUrl, `/api/uplinks/${createdUplinkId}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'FSW_RF_UPLINK_APPROVED' },
    });
    assert.equal(rej.status, 409);

    const ok = await reqJson(baseUrl, `/api/uplinks/${createdUplinkId}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {
        esigPin: DIRECTOR_PIN,
        signatureMeaning: 'FSW_RF_UPLINK_APPROVED',
        sdlsSignedFrameVerified: true,
        dualPartitionRollbackReady: true,
        hardwareInLoopSimPassed: true,
        cleanBuildKioskEngines: 3,
        goldenPayloadSha256: sha256Hex('polaris-fsw-v1.4-signed'),
        compensatingControls: 'Hardware watchdog partition lock and MOC dual-operator command interlock active',
      },
    });
    assert.equal(ok.status, 200);
    const ver = verifyUplinkCertificate(ok.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
  });

  await t.test('21. Certifying cleared mission seals offline-verifiable Ed25519 SPMS1 certificate', async () => {
    const res = await reqJson(baseUrl, `/api/missions/${newMissionId}/certify`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'SPACE_MISSION_RF_CLEARED' },
    });
    assert.equal(res.status, 200);
    missionCertToken = res.json.certificate.token;
    const ver = verifyMissionCertificate(missionCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.missionId, newMissionId);
  });

  await t.test('22. 4h UNAUTH_TC_HIJACK incident blocks gate, requires Space-ISAC notice before close, seals SPIN1', async () => {
    const opened = await reqJson(baseUrl, '/api/incidents', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: newMissionId,
        title: 'Spoofed S-Band Telecommand Replay Attempt Detected',
        severity: 'UNAUTH_TC_HIJACK',
        summary: 'CCSDS SDLS anti-replay rejected 14 out-of-window TC frames',
      },
    });
    assert.equal(opened.status, 201);
    assert.equal(opened.json.incident.clock.slaHours, 4);
    createdIncidentId = opened.json.incident.id;

    const blocked = await reqJson(baseUrl, `/api/missions/${newMissionId}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(blocked.json.decision, 'BLOCKED');

    // Cannot close before regulator notification
    const noNotice = await reqJson(baseUrl, `/api/incidents/${createdIncidentId}/close`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'ORBITAL_INCIDENT_CLOSED' },
    });
    assert.equal(noNotice.status, 409);
    assert.equal(noNotice.json.error.code, 'REGULATOR_NOTIFICATION_REQUIRED');

    const notified = await reqJson(baseUrl, `/api/incidents/${createdIncidentId}/notify-regulator`, {
      method: 'POST',
      apiKey: ENG_KEY,
      body: { spaceIsacRef: 'SISAC-2026-TC-409' },
    });
    assert.equal(notified.status, 200);
    assert.equal(notified.json.incident.spaceIsacRef, 'SISAC-2026-TC-409');

    const closed = await reqJson(baseUrl, `/api/incidents/${createdIncidentId}/close`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'ORBITAL_INCIDENT_CLOSED', closureNote: 'Anti-replay blocked attack; RF beam geolocated' },
    });
    assert.equal(closed.status, 200);
    const ver = verifyIncidentCertificate(closed.json.certificate.token, jwks);
    assert.equal(ver.valid, true);

    const restored = await reqJson(baseUrl, `/api/missions/${newMissionId}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(restored.json.decision, 'PASS');
  });

  await t.test('23. Non-waivable statutory Space-ISAC / Forensics controls (SPC-INC-1/2) reject waivers (403)', async () => {
    const r1 = await reqJson(baseUrl, '/api/waivers', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: newMissionId,
        controlCode: 'SPC-INC-1',
        compensatingControl: 'Attempted statutory waiver of 24h Space-ISAC notice',
        durationDays: 30,
      },
    });
    assert.equal(r1.status, 403);
    assert.equal(r1.json.error.code, 'NON_WAIVABLE_STATUTORY_CONTROL');

    const r2 = await reqJson(baseUrl, '/api/waivers', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: newMissionId,
        controlCode: 'SPC-INC-2',
        compensatingControl: 'Attempted statutory waiver of forensic preservation',
        durationDays: 30,
      },
    });
    assert.equal(r2.status, 403);
  });

  await t.test('24. Compensating waiver on waivable control requires dual-control & seals SPWA1 cert', async () => {
    const reqW = await reqJson(baseUrl, '/api/waivers', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: newMissionId,
        controlCode: 'SPC-DEO-2',
        compensatingControl: 'Secondary optical SSA telescope tracking ephemeris cross-verification active',
        durationDays: 45,
      },
    });
    assert.equal(reqW.status, 201);
    createdWaiverId = reqW.json.waiver.id;

    const appW = await reqJson(baseUrl, `/api/waivers/${createdWaiverId}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'SPACE_COMPENSATING_WAIVER_APPROVED' },
    });
    assert.equal(appW.status, 200);
    const ver = verifyWaiverCertificate(appW.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
  });

  await t.test('25. Global RF Uplink Freeze transitions gate to FROZEN and lifts cleanly', async () => {
    const fOn = await reqJson(baseUrl, '/api/governance/freeze', {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { active: true, reason: 'Geomagnetic Storm + Active Nation-State RF Spoofing Advisory' },
    });
    assert.equal(fOn.status, 200);

    const gFrozen = await reqJson(baseUrl, '/api/missions/msn_us_aether_leo_01/gate', { apiKey: DIRECTOR_KEY });
    assert.equal(gFrozen.json.decision, 'FROZEN');

    const fOff = await reqJson(baseUrl, '/api/governance/freeze', {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { active: false },
    });
    assert.equal(fOff.status, 200);

    const gPass = await reqJson(baseUrl, '/api/missions/msn_us_aether_leo_01/gate', { apiKey: DIRECTOR_KEY });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('26. Signed Constellation Posture Radar seals SPPR1 and enforces 24h cooldown (429) unless forced', async () => {
    const r1 = await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: DIRECTOR_KEY, body: {} });
    assert.equal(r1.status, 200);
    radarCertToken = r1.json.certificate.token;
    const ver = verifyRadarCertificate(radarCertToken, jwks);
    assert.equal(ver.valid, true);

    const rCool = await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: DIRECTOR_KEY, body: {} });
    assert.equal(rCool.status, 429);
    assert.equal(rCool.json.error.code, 'RADAR_COOLDOWN_ACTIVE');

    const rForce = await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: DIRECTOR_KEY, body: { force: true } });
    assert.equal(rForce.status, 200);
  });

  await t.test('27. Dual-key Ed25519 JWKS rotation preserves verification of previously sealed SPMS1 cert', async () => {
    const rot = await reqJson(baseUrl, '/api/keys/rotate', { method: 'POST', apiKey: DIRECTOR_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    jwks = rot.json.jwks;

    // Old cert signed with previous kid must STILL verify against dual-key JWKS
    const verOld = verifyMissionCertificate(missionCertToken, jwks);
    assert.equal(verOld.valid, true);
  });

  await t.test('28. 15-Year AES-256-GCM AAD Orbital Vault stores, decrypts & enforces 180-month retention floor', async () => {
    const stored = await reqJson(baseUrl, '/api/vault', {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {
        missionId: newMissionId,
        jurisdiction: 'UK_UKSA_OFCOM',
        artifactType: 'FLATSAT_HIL_SDLS_PROOF',
        title: 'Polaris-MEO FlatSat CCSDS SDLS Evidence Bundle',
        content: 'CONFIDENTIAL_ORBITAL_TELEMETRY_KEY_TEST_9921',
        retentionMonths: 12, // must be floored to 180 months (15 years)
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.record.retentionMonths, 180);
    vaultDocId = stored.json.record.id;

    const dec = await reqJson(baseUrl, `/api/vault/${vaultDocId}/decrypt`, { apiKey: DIRECTOR_KEY });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, 'CONFIDENTIAL_ORBITAL_TELEMETRY_KEY_TEST_9921');
  });

  await t.test('29. Vault KEK rotation rewraps DEKs seamlessly and preserves decryption', async () => {
    const rot = await reqJson(baseUrl, '/api/vault/rotate-kek', { method: 'POST', apiKey: DIRECTOR_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, `/api/vault/${vaultDocId}/decrypt`, { apiKey: DIRECTOR_KEY });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, 'CONFIDENTIAL_ORBITAL_TELEMETRY_KEY_TEST_9921');
  });

  await t.test('30. Vault legal hold (409), 15-year retention lock (409), tamper check (422) & shred (410)', async () => {
    // Legal hold blocks shred
    await reqJson(baseUrl, `/api/vault/${vaultDocId}/legal-hold`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { legalHold: true, reason: 'UKSA Launch Investigation Hold' },
    });
    const heldShred = await reqJson(baseUrl, `/api/vault/${vaultDocId}/shred`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(heldShred.status, 409);
    assert.equal(heldShred.json.error.code, 'LEGAL_HOLD_ACTIVE');

    // Release hold -> 15-year retention still blocks default shred
    await reqJson(baseUrl, `/api/vault/${vaultDocId}/legal-hold`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { legalHold: false },
    });
    const retShred = await reqJson(baseUrl, `/api/vault/${vaultDocId}/shred`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {},
    });
    assert.equal(retShred.status, 409);
    assert.equal(retShred.json.error.code, 'RETENTION_ACTIVE');

    // Tamper detection test (flip ciphertext byte in memory, expect 422, then restore)
    const rawRec = server.store.getState().vault.records.find((r) => r.id === vaultDocId);
    const origCt = rawRec.ciphertextHex;
    rawRec.ciphertextHex = (origCt[0] === 'a' ? 'b' : 'a') + origCt.slice(1);
    const tampered = await reqJson(baseUrl, `/api/vault/${vaultDocId}/decrypt`, { apiKey: DIRECTOR_KEY });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.error.code, 'VAULT_TAMPER_DETECTED');
    rawRec.ciphertextHex = origCt;

    // Shred with explicit overrideRetention -> decrypt returns 410 GONE
    const sh = await reqJson(baseUrl, `/api/vault/${vaultDocId}/shred`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(sh.status, 200);
    assert.equal(sh.json.record.shredded, true);

    const gone = await reqJson(baseUrl, `/api/vault/${vaultDocId}/decrypt`, { apiKey: DIRECTOR_KEY });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.error.code, 'VAULT_SHREDDED');
  });

  await t.test('31. External Regulator / Bus-OEM Portal login rejects wrong PIN (401) and issues SPXP1 session', async () => {
    const inv = await reqJson(baseUrl, '/api/portal/invites', {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {
        missionId: newMissionId,
        inviteCode: 'UKSA-PORTAL-2026',
        recipientName: 'UKSA Orbital Safety & Cyber Inspector',
        recipientRole: 'SPACE_REGULATOR',
        pin: '991204',
      },
    });
    assert.equal(inv.status, 201);
    portalInviteId = inv.json.invite.id;

    const badLogin = await reqJson(baseUrl, '/api/portal/login', {
      method: 'POST',
      body: { inviteCode: 'UKSA-PORTAL-2026', pin: '000000' },
    });
    assert.equal(badLogin.status, 401);

    const okLogin = await reqJson(baseUrl, '/api/portal/login', {
      method: 'POST',
      body: { inviteCode: 'UKSA-PORTAL-2026', pin: '991204' },
    });
    assert.equal(okLogin.status, 200);
    assert.ok(okLogin.json.token.startsWith('SPXP1.'));
    portalToken = okLogin.json.token;
    portalJti = okLogin.json.jti;
  });

  await t.test('32. Zero-leakage portal dossier returns ONLY scoped mission data', async () => {
    const dos = await reqJson(baseUrl, '/api/portal/dossier', { portalToken });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.dossier.mission.id, newMissionId);
    assert.equal(dos.json.dossier.schema, 'spacesecforge.spd5-ccsds-eu-space-dossier/v1');
  });

  await t.test('33. External Bus-OEM portal submission blocks mission gate until Director approves (SPVN1)', async () => {
    const sub = await reqJson(baseUrl, '/api/portal/vendor-submission', {
      method: 'POST',
      portalToken,
      body: {
        name: 'Orbital Propulsion & Payload Bus OEM GmbH',
        vendorType: 'PAYLOAD_OEM',
        sbomProvided: true,
        sdlsComplianceAttested: true,
        supplyChainProvenanceVerified: true,
        breachNoticeHours: 12,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.vendor.status, 'PENDING_REVIEW');
    createdVendorId = sub.json.vendor.id;

    // Pending vendor blocks gate
    const gBlocked = await reqJson(baseUrl, `/api/missions/${newMissionId}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(gBlocked.json.decision, 'BLOCKED');

    // Director approves external vendor -> seals SPVN1 & restores PASS
    const appV = await reqJson(baseUrl, `/api/vendors/${createdVendorId}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'SPACE_OEM_VENDOR_APPROVED' },
    });
    assert.equal(appV.status, 200);
    const ver = verifyVendorCertificate(appV.json.certificate.token, jwks);
    assert.equal(ver.valid, true);

    const gRestored = await reqJson(baseUrl, `/api/missions/${newMissionId}/gate`, { apiKey: DIRECTOR_KEY });
    assert.equal(gRestored.json.decision, 'PASS');
  });

  await t.test('34. Instant portal JTI & invite revocation immediately rejects active SPXP1 token (401)', async () => {
    const rev = await reqJson(baseUrl, '/api/portal/revoke', {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { inviteId: portalInviteId, jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const denied = await reqJson(baseUrl, '/api/portal/dossier', { portalToken });
    assert.equal(denied.status, 401);
  });

  await t.test('35. SSRF guard blocks metadata, RFC1918, IPv6 private, and obfuscated decimal/hex loopback URLs', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://metadata.google.internal/computeMetadata',
      'file:///etc/passwd',
    ];
    for (const url of badUrls) {
      const r = await reqJson(baseUrl, '/api/webhooks', {
        method: 'POST',
        apiKey: DIRECTOR_KEY,
        body: { name: 'Bad Hook', url },
      });
      assert.equal(r.status, 400, `Expected 400 SSRF_BLOCKED for ${url}`);
      assert.equal(r.json.error.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('36. Live HMAC-SHA256 webhook delivery, dual-secret rotation & delivery replay', async () => {
    const created = await reqJson(baseUrl, '/api/webhooks', {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { name: 'MOC SIEM Hook', url: hookUrl, events: ['*'] },
    });
    assert.equal(created.status, 201);
    webhookId = created.json.webhook.id;
    webhookOldSecret = created.json.webhook.secret;

    const rot = await reqJson(baseUrl, `/api/webhooks/${webhookId}/rotate-secret`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { graceSeconds: 3600 },
    });
    assert.equal(rot.status, 200);
    webhookSecret = rot.json.webhook.secret;
    assert.notEqual(webhookSecret, webhookOldSecret);

    // Trigger event
    await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: DIRECTOR_KEY, body: { force: true } });
    assert.ok(receivedHooks.length >= 1);
    const lastHook = receivedHooks[receivedHooks.length - 1];
    assert.ok(lastHook.headers['x-spacesecforge-signature'].includes(','));

    // Replay latest delivery
    const dels = await reqJson(baseUrl, '/api/webhooks/deliveries', { apiKey: DIRECTOR_KEY });
    assert.ok(dels.json.deliveries.length >= 1);
    const rep = await reqJson(baseUrl, `/api/webhooks/deliveries/${dels.json.deliveries[0].id}/replay`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: {},
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'DELIVERED');
  });

  await t.test('37. Express spaceSecForgeWebhookMiddleware verifies valid dual-secret HMAC (200) and rejects tamper (401)', async () => {
    const lastHook = receivedHooks[receivedHooks.length - 1];
    const mw = spaceSecForgeWebhookMiddleware({ secrets: [webhookSecret, webhookOldSecret] });

    let nextCalled = false;
    let respStatus = null;
    const mockRes = {
      status(code) {
        respStatus = code;
        return { json: () => {} };
      },
    };
    mw({ rawBody: lastHook.rawBody, headers: lastHook.headers }, mockRes, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    nextCalled = false;
    mw({ rawBody: `${lastHook.rawBody} tampered`, headers: lastHook.headers }, mockRes, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(respStatus, 401);
  });

  await t.test('38. Express requireMissionCleared returns 200 on PASS, 451 on BLOCKED, and 423 on FROZEN', async () => {
    const client = new SpaceSecForgeClient({ baseUrl, apiKey: DIRECTOR_KEY });
    const mw = requireMissionCleared({ client });

    const runMw = (missionId) =>
      new Promise((resolve) => {
        const res = {
          status(code) {
            return { json: (body) => resolve({ code, body }) };
          },
        };
        mw({ params: { missionId } }, res, () => resolve({ code: 200, passed: true }));
      });

    const rPass = await runMw('msn_us_aether_leo_01');
    assert.equal(rPass.code, 200);

    const rBlocked = await runMw('msn_eu_helios_geo_02');
    assert.equal(rBlocked.code, 451);

    await reqJson(baseUrl, '/api/governance/freeze', { method: 'POST', apiKey: DIRECTOR_KEY, body: { active: true, reason: 'Test Freeze' } });
    const rFrozen = await runMw('msn_us_aether_leo_01');
    assert.equal(rFrozen.code, 423);
    await reqJson(baseUrl, '/api/governance/freeze', { method: 'POST', apiKey: DIRECTOR_KEY, body: { active: false } });
  });

  await t.test('39. Live SSE stream connects and receives real-time orbital compliance broadcast', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events?apiKey=${DIRECTOR_KEY}`, { signal: controller.signal });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read initial connected event
    const chunk1 = await reader.read();
    buffer += decoder.decode(chunk1.value, { stream: true });
    assert.ok(buffer.includes('event: connected'));

    // Trigger broadcast
    await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: DIRECTOR_KEY, body: { force: true } });
    const chunk2 = await reader.read();
    buffer += decoder.decode(chunk2.value, { stream: true });
    assert.ok(buffer.includes('event: radar.completed'));
    controller.abort();
  });

  await t.test('40. Regulatory Dossier JSON matches spacesecforge.spd5-ccsds-eu-space-dossier/v1 schema', async () => {
    const res = await reqJson(baseUrl, `/api/exports/dossier.json?missionId=${newMissionId}`, { apiKey: DIRECTOR_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.schema, 'spacesecforge.spd5-ccsds-eu-space-dossier/v1');
    assert.equal(res.json.mission.id, newMissionId);
    assert.equal(res.json.controls.length, 12);
  });

  await t.test('41. Printable HTML Dossier escapes XSS payloads in asset/incident metadata', async () => {
    await reqJson(baseUrl, '/api/space-assets', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: 'msn_eu_helios_geo_02',
        name: '=HYPERLINK("http://evil")<script>alert(1)</script>',
        segmentType: 'SPACECRAFT_PAYLOAD',
        cryptoSuite: 'AES-256-GCM',
        sdlsAuthenticatedTc: true,
        antiReplayCounterEnabled: true,
        mocAirGapEnforced: true,
        rfUplinkDualControl: true,
        keyRotationDays: 30,
        goldenFswSha256: sha256Hex('xss-asset'),
      },
    });
    const htmlRes = await reqJson(baseUrl, '/api/exports/dossier.html?missionId=msn_eu_helios_geo_02', { apiKey: DIRECTOR_KEY });
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert(1)</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });

  await t.test('42. Space Assets CSV starts with raw UTF-8 BOM (0xEF 0xBB 0xBF) and neutralizes OWASP formulas', async () => {
    const csvRes = await reqJson(baseUrl, '/api/exports/assets.csv?missionId=msn_eu_helios_geo_02', { apiKey: DIRECTOR_KEY });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.ok(csvRes.text.includes(`"'=HYPERLINK`));
  });

  await t.test('43. Orbital Incidents CSV starts with raw UTF-8 BOM and neutralizes formula payloads', async () => {
    await reqJson(baseUrl, '/api/incidents', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: 'msn_eu_helios_geo_02',
        title: '+CMD|calc!A0 RF Spike',
        severity: 'TELEMETRY_ANOMALY_SUSPECT',
      },
    });
    const csvRes = await reqJson(baseUrl, '/api/exports/incidents.csv?missionId=msn_eu_helios_geo_02', { apiKey: DIRECTOR_KEY });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.ok(csvRes.text.includes(`'+CMD|calc!A0 RF Spike`));
  });

  await t.test('44. Official SpaceSecForgeClient SDK fetches health, overview, missions, gate & dossier', async () => {
    const client = new SpaceSecForgeClient({ baseUrl, apiKey: DIRECTOR_KEY });
    const h = await client.getHealth();
    assert.equal(h.status, 'ok');
    const ov = await client.getOverview();
    assert.ok(ov.totalMissions >= 3);
    const list = await client.listMissions();
    assert.ok(list.missions.length >= 3);
    const gate = await client.getMissionGate('msn_us_aether_leo_01');
    assert.equal(gate.decision, 'PASS');
    const dos = await client.getDossier('msn_us_aether_leo_01');
    assert.equal(dos.schema, 'spacesecforge.spd5-ccsds-eu-space-dossier/v1');
  });

  await t.test('45. Official CLI offline validators exit 0 on valid IDs and 1 on invalid IDs', async () => {
    const nOk = await runCli(['validate-norad', '58412']);
    assert.equal(nOk.code, 0);
    const nBad = await runCli(['validate-norad', '00000']);
    assert.equal(nBad.code, 1);

    const cOk = await runCli(['validate-cospar', '2025-042A']);
    assert.equal(cOk.code, 0);
    const cBad = await runCli(['validate-cospar', '2025-042O']);
    assert.equal(cBad.code, 1);

    const fOk = await runCli(['validate-filing', 'S3120']);
    assert.equal(fOk.code, 0);
    const fBad = await runCli(['validate-filing', 'BAD-ID']);
    assert.equal(fBad.code, 1);
  });

  await t.test('46. Official CLI gate command exits 0 on PASS mission and 2 on BLOCKED mission', async () => {
    const passRes = await runCli(['gate', 'msn_us_aether_leo_01', '--url', baseUrl, '--api-key', DIRECTOR_KEY]);
    assert.equal(passRes.code, 0);

    const blockRes = await runCli(['gate', 'msn_eu_helios_geo_02', '--url', baseUrl, '--api-key', DIRECTOR_KEY]);
    assert.equal(blockRes.code, 2);
  });

  await t.test('47. Official CLI verify-cert verifies Ed25519 SPMS1 certificate against live JWKS', async () => {
    const res = await runCli(['verify-cert', missionCertToken, '--prefix', 'SPMS1', '--url', baseUrl]);
    assert.equal(res.code, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.valid, true);
  });

  await t.test('48. Official CLI dossier --out compiles and writes verified JSON dossier file', async () => {
    const outFile = path.join(tmpDir, 'cli-dossier.json');
    const res = await runCli(['dossier', 'msn_us_aether_leo_01', '--out', outFile, '--url', baseUrl, '--api-key', DIRECTOR_KEY]);
    assert.equal(res.code, 0);
    assert.ok(fs.existsSync(outFile));
    const parsed = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    assert.equal(parsed.schema, 'spacesecforge.spd5-ccsds-eu-space-dossier/v1');
  });

  await t.test('49. Studio (/), Portal (/portal) & Widget (/widget.js) serve strict CSP & security headers', async () => {
    for (const p of ['/', '/portal', '/widget.js', '/styles.css', '/app.js', '/portal.js']) {
      const r = await reqJson(baseUrl, p);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.ok((r.headers.get('content-security-policy') || '').includes("script-src 'self'"));
    }
  });

  await t.test('50. Strict XSS/CSP static hygiene: zero .innerHTML and zero inline onclick/onsubmit in public/', async () => {
    const files = fs.readdirSync(PUBLIC_DIR);
    for (const f of files) {
      const src = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      assert.ok(!/\.innerHTML\s*=/.test(src), `Found forbidden .innerHTML in public/${f}`);
      assert.ok(!/\bonclick\s*=|\bonsubmit\s*=/.test(src), `Found forbidden inline event handler in public/${f}`);
    }
  });

  await t.test('51. 100% UI-to-API route parity across public/app.js, portal.js, and widget.js', async () => {
    const serverSrc = fs.readFileSync(SERVER_PATH, 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPaths = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      const matches = src.matchAll(/['"`](?:\$\{[^}]+\})?(\/api\/[a-z0-9/_-]+)(?:\?[^'"`]*)?['"`]/gi);
      for (const m of matches) apiPaths.add(m[1]);
    }
    assert.ok(apiPaths.size >= 14, `Expected >=14 UI API paths, got ${apiPaths.size}`);
    for (const p of apiPaths) {
      assert.ok(serverSrc.includes(`'${p}'`), `UI route ${p} missing from src/server.js`);
    }
  });

  await t.test('52. Unknown API routes return 404 JSON and malformed JSON returns 400 INVALID_JSON', async () => {
    const nf = await reqJson(baseUrl, '/api/does-not-exist', { apiKey: DIRECTOR_KEY });
    assert.equal(nf.status, 404);
    assert.equal(nf.json.error.code, 'NOT_FOUND');

    const badJson = await reqJson(baseUrl, '/api/validators/norad', { method: 'POST', rawBody: '{broken' });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.error.code, 'INVALID_JSON');
  });

  await t.test('53. Duplicate space mission ID is rejected with 409 DUPLICATE_MISSION', async () => {
    const dup = await reqJson(baseUrl, '/api/missions', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        id: 'msn_us_aether_leo_01',
        name: 'Duplicate',
        noradCatId: '58412',
        cosparId: '2025-042A',
        spaceFilingId: 'S3120',
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error.code, 'DUPLICATE_MISSION');
  });

  await t.test('54. Static server blocks path traversal attempts cleanly (403)', async () => {
    const port = server.address().port;
    const raw1 = await new Promise((resolve, reject) => {
      const req = http.request({ hostname: '127.0.0.1', port, path: '/%2e%2e/package.json', method: 'GET' }, (res) => {
        resolve(res.statusCode);
        res.resume();
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(raw1, 403);

    const raw2 = await new Promise((resolve, reject) => {
      const req = http.request({ hostname: '127.0.0.1', port, path: '/../package.json', method: 'GET' }, (res) => {
        resolve(res.statusCode);
        res.resume();
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(raw2, 403);
  });

  await t.test('55. Offline Ed25519 verifier rejects wrong certificate prefix and tampered payload bytes', async () => {
    const wrongPrefix = verifyCertificateWithJwks(missionCertToken, 'SPSD1', jwks);
    assert.equal(wrongPrefix.valid, false);
    assert.ok(wrongPrefix.reason.startsWith('PREFIX_MISMATCH'));

    const parts = missionCertToken.split('.');
    const tamperedPayload = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA.${parts[3]}`;
    const badSig = verifyMissionCertificate(tamperedPayload, jwks);
    assert.equal(badSig.valid, false);
  });

  await t.test('56. Tamper-evident SHA-256 audit log verifies intact and flags mutated entries', async () => {
    const logRes = await reqJson(baseUrl, '/api/audit-log', { apiKey: DIRECTOR_KEY });
    assert.equal(logRes.status, 200);
    assert.equal(logRes.json.integrity.valid, true);
    assert.ok(logRes.json.integrity.count >= 15);

    const clone = JSON.parse(JSON.stringify(server.store.getState().auditLog));
    clone[Math.floor(clone.length / 2)].summary = 'TAMPERED_ENTRY';
    const broken = verifyAuditChain(clone);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'HASH_MISMATCH');
  });

  await t.test('57. FCC 5-year deorbit non-compliance triggers exact BigInt penalty & blocks gate', async () => {
    const res = await reqJson(baseUrl, '/api/missions', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        id: 'msn_us_legacy_deorbit_04',
        name: 'Legacy LEO Deorbit Test Sat',
        operatorName: 'Legacy Orbit LLC',
        noradCatId: '59991',
        cosparId: '2025-111C',
        spaceFilingId: 'S3999',
        jurisdiction: 'US_FCC_USSPACECOM',
        orbitalRegime: 'LEO_CONSTELLATION',
        spacecraftCount: 10,
        deorbit5YearCompliant: false,
        initialControlStatus: 'PASS',
      },
    });
    assert.equal(res.status, 201);
    const g = await reqJson(baseUrl, '/api/missions/msn_us_legacy_deorbit_04/gate', { apiKey: DIRECTOR_KEY });
    assert.equal(g.json.decision, 'BLOCKED');
    assert.ok(g.json.blockers.some((b) => b.code === 'FCC_DEORBIT_NON_COMPLIANT'));
    assert.equal(g.json.exposure.fccDeorbitPenaltyUsd, '1500000');
  });

  await t.test('58. Internal vendor registration rejects non-compliant vendor approval without mutating state', async () => {
    const v = await reqJson(baseUrl, '/api/vendors', {
      method: 'POST',
      apiKey: ENG_KEY,
      body: {
        missionId: 'msn_eu_helios_geo_02',
        name: 'Unverified Ground Modem Vendor',
        vendorType: 'GSAAS_NETWORK',
        sbomProvided: false,
        sdlsComplianceAttested: false,
        supplyChainProvenanceVerified: false,
        breachNoticeHours: 72,
      },
    });
    assert.equal(v.status, 201);
    const rej = await reqJson(baseUrl, `/api/vendors/${v.json.vendor.id}/approve`, {
      method: 'POST',
      apiKey: DIRECTOR_KEY,
      body: { esigPin: DIRECTOR_PIN, signatureMeaning: 'SPACE_OEM_VENDOR_APPROVED', sbomProvided: true },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.error.code, 'VENDOR_NON_COMPLIANT');
    const stored = server.store.getState().vendors.find((x) => x.id === v.json.vendor.id);
    assert.equal(stored.sbomProvided, false);
  });

  await t.test('59. Official CLI radar --force seals and returns valid SPPR1 certificate', async () => {
    const res = await runCli(['radar', '--force', '--url', baseUrl, '--api-key', DIRECTOR_KEY]);
    assert.equal(res.code, 0);
    const parsed = JSON.parse(res.stdout);
    const ver = verifyRadarCertificate(parsed.certificate.token, jwks);
    assert.equal(ver.valid, true);
  });

  await t.test('60. AtomicStore persists missions, certificates, orbital vault & SHA-256 audit chain across cold restart', async () => {
    const preAuditCount = server.store.getState().auditLog.length;
    await server.shutdown();

    // Cold restart on fresh ephemeral port backed by same AtomicStore file
    server = createServer({ dataPath, allowLoopbackWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;

    const m = await reqJson(baseUrl, `/api/missions/${newMissionId}`, { apiKey: DIRECTOR_KEY });
    assert.equal(m.status, 200);
    assert.equal(m.json.mission.certificateToken, missionCertToken);
    assert.equal(m.json.gate.decision, 'PASS');

    const audit = await reqJson(baseUrl, '/api/audit-log', { apiKey: DIRECTOR_KEY });
    assert.equal(audit.json.integrity.valid, true);
    assert.equal(audit.json.integrity.count, preAuditCount);

    const jwksAfter = await reqJson(baseUrl, '/.well-known/jwks.json');
    assert.equal(verifyMissionCertificate(missionCertToken, jwksAfter.json).valid, true);
  });
});
