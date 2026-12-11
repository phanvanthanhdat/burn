'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createServer } = require('../src/server');
const { verifyEd25519Certificate, verifyAuditChain, sha256Hex } = require('../src/security');
const {
  SemiSecForgeClient,
  verifyFabCertificate,
  verifyToolCertificate,
  verifyMfeiCertificate,
  verifyPatchCertificate,
  verifyIncidentCertificate,
  verifyVendorCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  requireFabCleared,
  semiSecForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.resolve(PRODUCT_DIR, 'bin', 'semisecforge.js');

const KEYS = {
  director: 'smf_director_demo_key_2026',
  otMgr: 'smf_ot_mgr_demo_key_2026',
  toolEng: 'smf_tool_eng_demo_key_2026',
  usLiaison: 'smf_us_liaison_demo_key_2026',
  auditor: 'smf_auditor_demo_key_2026',
};

const PINS = {
  director: '187001',
  otMgr: '188002',
};

function makeTmpPath(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'semisecforge-test-'));
  return { dir, file: path.join(dir, name) };
}

async function reqJson(baseUrl, method, route, { apiKey, portalToken, body, rawBody, headers = {} } = {}) {
  const hdrs = { ...headers };
  if (apiKey) hdrs['X-API-Key'] = apiKey;
  if (portalToken) hdrs.Authorization = `Bearer ${portalToken}`;
  let payload;
  if (rawBody !== undefined) {
    hdrs['Content-Type'] = hdrs['Content-Type'] || 'application/json';
    payload = rawBody;
  } else if (body !== undefined) {
    hdrs['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, { method, headers: hdrs, body: payload });
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, buf, text, json };
}

function startWebhookSink() {
  const received = [];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  return new Promise((resolve) => {
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}/hook`,
        received,
        close: () =>
          new Promise((r) => {
            if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
            srv.close(() => r());
          }),
      });
    });
  });
}

test('SemiSecForge Commercial 60-Subtest Verification Suite', async (t) => {
  const tmp = makeTmpPath('semisecforge-state.json');
  const server = createServer({ dataFile: tmp.file, allowLoopbackWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const webhookSink = await startWebhookSink();

  let jwksCache = null;
  let fabSmfbCert = null;
  let toolIdCreated = null;
  let mfeiIdCreated = null;
  let patchIdCreated = null;
  let incidentIdCreated = null;
  let waiverIdCreated = null;
  let vaultDocId = null;
  let webhookId = null;
  let webhookSecretOrig = null;
  let webhookDeliveryId = null;
  let portalInviteId = null;
  let portalSessionToken = null;
  let portalSessionJti = null;
  let portalVendorId = null;

  t.after(async () => {
    await webhookSink.close();
    await server.shutdown();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint and Ed25519 JWKS active key', async () => {
    const h = await reqJson(baseUrl, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.product, 'SemiSecForge');
    assert.ok(h.json.activeKid);
    const j = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(j.status, 200);
    assert.equal(j.json.keys.length, 1);
    assert.equal(j.json.keys[0].crv, 'Ed25519');
    jwksCache = j.json;
  });

  await t.test('02. Fab Tool EQPID validator accepts valid IDs and rejects invalid/zeroed IDs', async () => {
    const ok1 = await reqJson(baseUrl, 'POST', '/api/validators/eqpid', { body: { equipmentId: 'FAB12-LITH-EUV01' } });
    assert.equal(ok1.json.valid, true);
    assert.equal(ok1.json.facilityPrefix, 'FAB12');
    const ok2 = await reqJson(baseUrl, 'POST', '/api/validators/eqpid', { body: { equipmentId: 'OSAT01-TEST-042A' } });
    assert.equal(ok2.json.valid, true);
    const bad1 = await reqJson(baseUrl, 'POST', '/api/validators/eqpid', { body: { equipmentId: 'FAB00-LITH-EUV01' } });
    assert.equal(bad1.json.valid, false);
    const bad2 = await reqJson(baseUrl, 'POST', '/api/validators/eqpid', { body: { equipmentId: 'FAB12-ETCH-0000' } });
    assert.equal(bad2.json.valid, false);
  });

  await t.test('03. SEMI M12 Wafer Lot & E47 FOUP ID validator rejects I/O and invalid years', async () => {
    const ok1 = await reqJson(baseUrl, 'POST', '/api/validators/lot', { body: { lotId: 'LOT-2026-EUV-0042' } });
    assert.equal(ok1.json.valid, true);
    const ok2 = await reqJson(baseUrl, 'POST', '/api/validators/lot', { body: { lotId: 'FOUP-2026-300M-01842' } });
    assert.equal(ok2.json.valid, true);
    const ok3 = await reqJson(baseUrl, 'POST', '/api/validators/lot', { body: { lotId: 'A7K9M2P4Q8' } });
    assert.equal(ok3.json.valid, true);
    const bad1 = await reqJson(baseUrl, 'POST', '/api/validators/lot', { body: { lotId: 'LOT-1995-EUV-0042' } });
    assert.equal(bad1.json.valid, false);
    const bad2 = await reqJson(baseUrl, 'POST', '/api/validators/lot', { body: { lotId: 'A7I9O2P4Q8' } });
    assert.equal(bad2.json.valid, false);
  });

  await t.test('04. Foundry / CHIPS / TW / JP / KR Site Registration ID validator', async () => {
    const ok1 = await reqJson(baseUrl, 'POST', '/api/validators/site', { body: { siteRegistrationId: 'CHIPS-US-2026-0118' } });
    assert.equal(ok1.json.valid, true);
    assert.equal(ok1.json.registrationType, 'US_CHIPS_FAB');
    const ok2 = await reqJson(baseUrl, 'POST', '/api/validators/site', { body: { siteRegistrationId: 'EUCHIPS-DE-2026-0301' } });
    assert.equal(ok2.json.valid, true);
    const ok3 = await reqJson(baseUrl, 'POST', '/api/validators/site', { body: { siteRegistrationId: 'TWFAB-18-0412' } });
    assert.equal(ok3.json.valid, true);
    const bad = await reqJson(baseUrl, 'POST', '/api/validators/site', { body: { siteRegistrationId: 'CHIPS-US-2026-0000' } });
    assert.equal(bad.json.valid, false);
  });

  await t.test('05. Public posture endpoint returns cleared/blocked fab summary', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(res.status, 200);
    assert.equal(res.json.totalFabs, 2);
    assert.equal(res.json.clearedFabs, 1);
    assert.equal(res.json.blockedFabs, 1);
  });

  await t.test('06. Auth rejects missing/invalid keys (401) and identifies Fab Cyber Director', async () => {
    const noKey = await reqJson(baseUrl, 'GET', '/api/me');
    assert.equal(noKey.status, 401);
    const badKey = await reqJson(baseUrl, 'GET', '/api/me', { apiKey: 'invalid_key' });
    assert.equal(badKey.status, 401);
    const ok = await reqJson(baseUrl, 'GET', '/api/me', { apiKey: KEYS.director });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.role, 'FAB_CYBER_DIRECTOR');
    assert.equal(ok.json.hasPin, true);
  });

  await t.test('07. Fleet overview calculates exact BigInt wafer downtime & MSA/regulatory penalties', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: KEYS.director });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalFabs, 2);
    assert.ok(BigInt(ov.json.financialExposure.totalExposureUsd) > 0n);
    assert.ok(BigInt(ov.json.financialExposure.waferDowntimeExposureUsd) > 0n);
  });

  await t.test('08. Seeded US 300mm MegaFab PASSES move-in gate while EU SiC Fab is BLOCKED', async () => {
    const usGate = await reqJson(baseUrl, 'GET', '/api/fabs/fab_us_az_300mm_01/gate', { apiKey: KEYS.director });
    assert.equal(usGate.status, 200);
    assert.equal(usGate.json.gateStatus, 'PASS');
    assert.equal(usGate.json.cleared, true);
    const euGate = await reqJson(baseUrl, 'GET', '/api/fabs/fab_eu_de_sic_02/gate', { apiKey: KEYS.director });
    assert.equal(euGate.status, 200);
    assert.equal(euGate.json.gateStatus, 'BLOCKED');
    assert.ok(euGate.json.blockers.length >= 3);
  });

  await t.test('09. Jurisdiction-scoped RBAC blocks US CHIPS liaison from EU SiC fab (403)', async () => {
    const usOk = await reqJson(baseUrl, 'GET', '/api/fabs/fab_us_az_300mm_01', { apiKey: KEYS.usLiaison });
    assert.equal(usOk.status, 200);
    const euDeny = await reqJson(baseUrl, 'GET', '/api/fabs/fab_eu_de_sic_02', { apiKey: KEYS.usLiaison });
    assert.equal(euDeny.status, 403);
    assert.equal(euDeny.json.error, 'JURISDICTION_FORBIDDEN');
  });

  await t.test('10. Auditor role is strictly read-only across mutating endpoints (403)', async () => {
    const readOk = await reqJson(baseUrl, 'GET', '/api/fabs', { apiKey: KEYS.auditor });
    assert.equal(readOk.status, 200);
    const writeDeny = await reqJson(baseUrl, 'POST', '/api/fabs', {
      apiKey: KEYS.auditor,
      body: { name: 'Blocked', siteRegistrationId: 'TWFAB-18-0412', jurisdiction: 'TW_MOEA_SEMI' },
    });
    assert.equal(writeDeny.status, 403);
    assert.equal(writeDeny.json.error, 'FORBIDDEN_PERMISSION');
  });

  await t.test('11. Prototype pollution payloads (__proto__, constructor, prototype) are blocked (400)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/fabs', {
      apiKey: KEYS.director,
      rawBody: '{"name":"Evil","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('12. Create new TW 300mm Fab validates Site/Lot IDs and spawns 12 SEMI E187/E188 controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/fabs', {
      apiKey: KEYS.toolEng,
      body: {
        id: 'fab_tw_hsinchu_03',
        name: 'Hsinchu 2nm GAA Logic Fab 18',
        siteRegistrationId: 'TWFAB-18-0921',
        referenceLotId: 'LOT-2026-GAA-0501',
        jurisdiction: 'TW_MOEA_SEMI',
        fabType: 'LEADING_EDGE_300MM_LOGIC',
        processNodeNm: 2,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.gate.controlsTotal, 12);
    assert.equal(res.json.gate.riskTier, 'TIER_1_STRATEGIC_FOUNDRY');
  });

  await t.test('13. Marking a mandatory control IN_PROGRESS blocks US MegaFab and restoring PASSES', async () => {
    const down = await reqJson(baseUrl, 'PATCH', '/api/fabs/fab_us_az_300mm_01/controls/SEM-NET-1', {
      apiKey: KEYS.toolEng,
      body: { status: 'IN_PROGRESS' },
    });
    assert.equal(down.status, 200);
    assert.equal(down.json.gate.gateStatus, 'BLOCKED');

    const up = await reqJson(baseUrl, 'PATCH', '/api/fabs/fab_us_az_300mm_01/controls/SEM-NET-1', {
      apiKey: KEYS.toolEng,
      body: { status: 'IMPLEMENTED' },
    });
    assert.equal(up.status, 200);
    assert.equal(up.json.gate.gateStatus, 'PASS');
  });

  await t.test('14. Unmitigated EOL Windows XP / cleartext HSMS tool flags SEMI E187 violations', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/tools', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_us_az_300mm_01',
        equipmentId: 'FAB12-ETCH-088C',
        toolName: 'Plasma Etch Chamber #88',
        toolType: 'PLASMA_ETCH_CVD',
        oemVendor: 'Lam Research',
        controllerOs: 'Windows XP Embedded',
        eolCompensatingFirewall: false,
        hsmsCryptoSuite: 'CLEARTEXT',
        hsmsPortAllowlistEnforced: false,
        fabExternalRoutingBlocked: false,
        usbPhysicalLockEnabled: false,
        appAllowlistingEnabled: false,
        siemSyslogEnabled: false,
        goldenImageSha256: '',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.compliance.compliant, false);
    assert.equal(res.json.compliance.isEolOs, true);
    assert.ok(res.json.compliance.issues.some((i) => i.startsWith('UNMITIGATED_EOL_OS')));
    toolIdCreated = res.json.tool.id;
  });

  await t.test('15. Dual-control SoD blocks self-approval (409) and wrong e-Sig PIN is rejected (401)', async () => {
    const selfTool = await reqJson(baseUrl, 'POST', '/api/tools', {
      apiKey: KEYS.director,
      body: {
        fabId: 'fab_eu_de_sic_02',
        equipmentId: 'FAB04-ETCH-011A',
        toolType: 'PLASMA_ETCH_CVD',
        controllerOs: 'RHEL 9.4',
        hsmsCryptoSuite: 'TLS1.3-MTLS-AES256-GCM',
        hsmsPortAllowlistEnforced: true,
        fabExternalRoutingBlocked: true,
        usbPhysicalLockEnabled: true,
        appAllowlistingEnabled: true,
        siemSyslogEnabled: true,
        goldenImageSha256: sha256Hex('good-etch'),
      },
    });
    assert.equal(selfTool.status, 201);
    const sodDeny = await reqJson(baseUrl, 'POST', `/api/tools/${selfTool.json.tool.id}/approve`, {
      apiKey: KEYS.director,
      body: { pin: PINS.director },
    });
    assert.equal(sodDeny.status, 409);
    assert.equal(sodDeny.json.error, 'SOD_VIOLATION');

    const badPin = await reqJson(baseUrl, 'POST', `/api/tools/${selfTool.json.tool.id}/approve`, {
      apiKey: KEYS.otMgr,
      body: { pin: '000000' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.error, 'INVALID_ESIG_PIN');
  });

  await t.test('16. Rejected SEMI E187 tool approval (409) does NOT partially mutate stored tool state', async () => {
    const before = (await reqJson(baseUrl, 'GET', '/api/tools?fabId=fab_us_az_300mm_01', { apiKey: KEYS.director })).json.tools.find(
      (x) => x.id === toolIdCreated
    );
    const reject = await reqJson(baseUrl, 'POST', `/api/tools/${toolIdCreated}/approve`, {
      apiKey: KEYS.director,
      body: {
        pin: PINS.director,
        hsmsCryptoSuite: 'TLS1.3-MTLS-AES256-GCM',
        usbPhysicalLockEnabled: true,
      },
    });
    assert.equal(reject.status, 409);
    assert.equal(reject.json.error, 'TOOL_NON_COMPLIANT');

    const after = (await reqJson(baseUrl, 'GET', '/api/tools?fabId=fab_us_az_300mm_01', { apiKey: KEYS.director })).json.tools.find(
      (x) => x.id === toolIdCreated
    );
    assert.equal(after.hsmsCryptoSuite, before.hsmsCryptoSuite);
    assert.equal(after.usbPhysicalLockEnabled, before.usbPhysicalLockEnabled);
    assert.equal(after.status, 'PENDING_APPROVAL');
  });

  await t.test('17. Approving remediated SEMI E187 tool seals offline-verifiable Ed25519 SMTL1 cert', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/tools/${toolIdCreated}/approve`, {
      apiKey: KEYS.director,
      body: {
        pin: PINS.director,
        controllerOs: 'Windows 10 IoT Enterprise LTSC 2021',
        hsmsCryptoSuite: 'TLS1.3-MTLS-AES256-GCM',
        hsmsPortAllowlistEnforced: true,
        fabExternalRoutingBlocked: true,
        usbPhysicalLockEnabled: true,
        appAllowlistingEnabled: true,
        siemSyslogEnabled: true,
        goldenImageSha256: sha256Hex('FAB12-ETCH-088C-GOLDEN'),
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.prefix, 'SMTL1');
    const verdict = verifyToolCertificate(ok.json.certificate, jwksCache);
    assert.equal(verdict.valid, true);
    assert.equal(verdict.payload.equipmentId, 'FAB12-ETCH-088C');
  });

  await t.test('18. SEMI E188 MFEI audit with <2 scan engines or stale signatures rejects (409) without mutating', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/mfei-audits', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_us_az_300mm_01',
        equipmentId: 'FAB12-ETCH-088C',
        malwareScanEnginesCount: 1,
        signatureAgeHours: 36,
        malwareFindingsCount: 0,
        usbMediaSanitizedAtKiosk: false,
        unauthenticatedHsmsPaths: 1,
        fabDirectInternetPaths: 0,
        forensicLogRetentionMonths: 12,
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.compliance.compliant, false);
    mfeiIdCreated = created.json.audit.id;

    const reject = await reqJson(baseUrl, 'POST', `/api/mfei-audits/${mfeiIdCreated}/approve`, {
      apiKey: KEYS.director,
      body: { pin: PINS.director, malwareScanEnginesCount: 2 },
    });
    assert.equal(reject.status, 409);
    const check = (await reqJson(baseUrl, 'GET', '/api/mfei-audits?fabId=fab_us_az_300mm_01', { apiKey: KEYS.director })).json.mfeiAudits.find(
      (a) => a.id === mfeiIdCreated
    );
    assert.equal(check.malwareScanEnginesCount, 1);
  });

  await t.test('19. Approving clean SEMI E188 MFEI audit seals offline-verifiable Ed25519 SMMF1 cert', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/mfei-audits/${mfeiIdCreated}/approve`, {
      apiKey: KEYS.director,
      body: {
        pin: PINS.director,
        malwareScanEnginesCount: 2,
        signatureAgeHours: 5,
        malwareFindingsCount: 0,
        usbMediaSanitizedAtKiosk: true,
        unauthenticatedHsmsPaths: 0,
        fabDirectInternetPaths: 0,
        forensicLogRetentionMonths: 48,
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.prefix, 'SMMF1');
    const verdict = verifyMfeiCertificate(ok.json.certificate, jwksCache);
    assert.equal(verdict.valid, true);
  });

  await t.test('20. Cleanroom firmware/recipe patch enforces signed package, dry-run, rollback & dual-scan (SMPT1)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/patches', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_us_az_300mm_01',
        equipmentId: 'FAB12-ETCH-088C',
        packageTag: 'ETCH-FW-2026.12',
        patchType: 'TOOL_FIRMWARE_UPDATE',
        signedPackageVerified: false,
        chamberDryRunPassed: false,
        rollbackImageReady: false,
        kioskScanEnginesCount: 1,
      },
    });
    assert.equal(created.status, 201);
    patchIdCreated = created.json.patch.id;

    const fail = await reqJson(baseUrl, 'POST', `/api/patches/${patchIdCreated}/approve`, {
      apiKey: KEYS.director,
      body: { pin: PINS.director },
    });
    assert.equal(fail.status, 409);

    const pass = await reqJson(baseUrl, 'POST', `/api/patches/${patchIdCreated}/approve`, {
      apiKey: KEYS.director,
      body: {
        pin: PINS.director,
        signedPackageVerified: true,
        chamberDryRunPassed: true,
        rollbackImageReady: true,
        kioskScanEnginesCount: 2,
      },
    });
    assert.equal(pass.status, 200);
    assert.equal(pass.json.prefix, 'SMPT1');
    assert.equal(verifyPatchCertificate(pass.json.certificate, jwksCache).valid, true);
  });

  await t.test('21. Certifying cleared US MegaFab seals offline-verifiable Ed25519 SMFB1 certificate', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/fabs/fab_us_az_300mm_01/certify', {
      apiKey: KEYS.director,
      body: { pin: PINS.director },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.prefix, 'SMFB1');
    fabSmfbCert = res.json.certificate;
    assert.equal(verifyFabCertificate(fabSmfbCert, jwksCache).valid, true);
  });

  await t.test('22. Certifying BLOCKED EU SiC Fab is rejected (409 FAB_GATE_BLOCKED)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/fabs/fab_eu_de_sic_02/certify', {
      apiKey: KEYS.director,
      body: { pin: PINS.director },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'FAB_GATE_BLOCKED');
  });

  await t.test('23. Non-waivable statutory guard blocks waivers on SEM-INC-1 & SEM-INC-2 (403)', async () => {
    const w1 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_eu_de_sic_02',
        controlCode: 'SEM-INC-1',
        compensatingControl: 'Attempted bypass of statutory Fab-CSIRT notice',
      },
    });
    assert.equal(w1.status, 403);
    assert.equal(w1.json.error, 'NON_WAIVABLE_STATUTORY_CONTROL');

    const w2 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_eu_de_sic_02',
        controlCode: 'SEM-INC-2',
        compensatingControl: 'Attempted bypass of forensic log retention',
      },
    });
    assert.equal(w2.status, 403);
  });

  await t.test('24. Compensating waiver on SEM-OS-1 seals Ed25519 SMWA1 cert via dual control', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_eu_de_sic_02',
        controlCode: 'SEM-OS-1',
        compensatingControl: 'Hardware unidirectional L2 micro-segmentation firewall & TXOne IPS appliance installed',
      },
    });
    assert.equal(w.status, 201);
    waiverIdCreated = w.json.waiver.id;

    const app = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverIdCreated}/approve`, {
      apiKey: KEYS.director,
      body: { pin: PINS.director },
    });
    assert.equal(app.status, 200);
    assert.equal(app.json.prefix, 'SMWA1');
    assert.equal(verifyWaiverCertificate(app.json.certificate, jwksCache).valid, true);
  });

  await t.test('25. Opening 1h CLEANROOM_MALWARE_OUTBREAK incident blocks US MegaFab gate immediately', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_us_az_300mm_01',
        equipmentId: 'FAB12-ETCH-088C',
        severity: 'CLEANROOM_MALWARE_OUTBREAK',
        title: 'Suspicious unsigned binary blocked at Bay L01 kiosk',
      },
    });
    assert.equal(inc.status, 201);
    assert.equal(inc.json.incident.statutoryWindowHours, 1);
    assert.equal(inc.json.gate.gateStatus, 'BLOCKED');
    incidentIdCreated = inc.json.incident.id;
  });

  await t.test('26. Closing incident without Fab-CSIRT notification is rejected (409)', async () => {
    const fail = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentIdCreated}/close`, {
      apiKey: KEYS.director,
      body: { pin: PINS.director, rootCause: 'Quarantined USB media at air-gap scan station' },
    });
    assert.equal(fail.status, 409);
    assert.equal(fail.json.error, 'REGULATOR_NOTICE_REQUIRED');
  });

  await t.test('27. Logging Fab-CSIRT notice and dual-control closing incident seals SMIN1 & restores PASS', async () => {
    const notify = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentIdCreated}/notify`, {
      apiKey: KEYS.toolEng,
      body: { regulatorReference: 'FAB-CSIRT-2026-8812', notifiedAuthority: 'US CIRCIA / Fab-CSIRT' },
    });
    assert.equal(notify.status, 200);
    assert.ok(notify.json.incident.regulatorNotifiedAt);

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentIdCreated}/close`, {
      apiKey: KEYS.director,
      body: { pin: PINS.director, rootCause: 'Media quarantined before cleanroom entry; zero cleanroom infection' },
    });
    assert.equal(closed.status, 200);
    assert.equal(closed.json.prefix, 'SMIN1');
    assert.equal(verifyIncidentCertificate(closed.json.certificate, jwksCache).valid, true);
    assert.equal(closed.json.gate.gateStatus, 'PASS');
  });

  await t.test('28. Global cleanroom freeze blocks gate (FROZEN) and blocks certification (423)', async () => {
    const fz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.director,
      body: { frozen: true, reason: 'Zero-day SECS/GEM driver advisory' },
    });
    assert.equal(fz.status, 200);
    assert.equal(fz.json.globalFreeze, true);

    const gate = await reqJson(baseUrl, 'GET', '/api/fabs/fab_us_az_300mm_01/gate', { apiKey: KEYS.director });
    assert.equal(gate.json.gateStatus, 'FROZEN');

    const cert = await reqJson(baseUrl, 'POST', '/api/fabs/fab_us_az_300mm_01/certify', {
      apiKey: KEYS.director,
      body: { pin: PINS.director },
    });
    assert.equal(cert.status, 423);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.director,
      body: { frozen: false },
    });
  });

  await t.test('29. Fab Fleet Posture Radar seals SMPR1 and enforces 24h cooldown (429) unless forced', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.director, body: {} });
    assert.equal(r1.status, 200);
    assert.equal(r1.json.prefix, 'SMPR1');
    assert.equal(verifyRadarCertificate(r1.json.certificate, jwksCache).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.director, body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.error, 'RADAR_COOLDOWN_ACTIVE');

    const r3 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.director, body: { force: true } });
    assert.equal(r3.status, 200);
  });

  await t.test('30. Ed25519 JWKS key rotation preserves old key as PREVIOUS so prior SMFB1 still verifies', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: KEYS.director, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.publishedCount, 2);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyFabCertificate(fabSmfbCert, jwks).valid, true);
    jwksCache = jwks;
  });

  await t.test('31. 15-Year AES-256-GCM AAD Cleanroom Vault stores, decrypts & enforces 180m retention floor', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_us_az_300mm_01',
        artifactType: 'EUV_CONTROLLER_SBOM',
        title: 'Twinscan EUV Controller CycloneDX SBOM',
        content: '{"bomFormat":"CycloneDX","specVersion":"1.5","components":412}',
        retentionMonths: 12,
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.retentionMonths, 180);
    vaultDocId = stored.json.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { apiKey: KEYS.director, body: {} });
    assert.equal(dec.status, 200);
    assert.ok(dec.json.content.includes('CycloneDX'));
  });

  await t.test('32. Vault KEK rotation rewraps all active DEKs and preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: KEYS.director, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);
    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { apiKey: KEYS.director, body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.kekId, rot.json.newKekId);
  });

  await t.test('33. Vault legal hold & active 15-yr retention block shred (409); override shreds (410)', async () => {
    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      apiKey: KEYS.director,
      body: { hold: true, reason: 'US CHIPS Act compliance inspection' },
    });
    const holdDeny = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      apiKey: KEYS.director,
      body: { overrideRetention: true },
    });
    assert.equal(holdDeny.status, 409);
    assert.equal(holdDeny.json.error, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      apiKey: KEYS.director,
      body: { hold: false },
    });
    const retDeny = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      apiKey: KEYS.director,
      body: {},
    });
    assert.equal(retDeny.status, 409);
    assert.equal(retDeny.json.error, 'RETENTION_ACTIVE');

    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      apiKey: KEYS.director,
      body: { overrideRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const gone = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { apiKey: KEYS.director, body: {} });
    assert.equal(gone.status, 410);
  });

  await t.test('34. Vault ciphertext tamper detection triggers HTTP 422 VAULT_TAMPER_DETECTED', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: KEYS.toolEng,
      body: { fabId: 'fab_us_az_300mm_01', title: 'Tamper Probe', content: 'cleanroom-golden-proof' },
    });
    const rec = server.store.getState().vault.records.find((r) => r.id === stored.json.id);
    rec.ciphertextHex = `ff${rec.ciphertextHex.slice(2)}`;
    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${stored.json.id}/decrypt`, { apiKey: KEYS.director, body: {} });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.error, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('35. SSRF guard blocks obfuscated decimal/hex/octal IPs and private/metadata URLs (400)', async () => {
    const evilUrls = [
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.5/internal',
      'ftp://example.com/file',
    ];
    for (const url of evilUrls) {
      const res = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: KEYS.director,
        body: { url },
      });
      assert.equal(res.status, 400, `Expected SSRF block for ${url}`);
      assert.equal(res.json.error, 'SSRF_BLOCKED');
    }
  });

  await t.test('36. Live dual-secret HMAC webhook delivery, secret rotation & delivery replay', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: KEYS.director,
      body: { name: 'MES Alert Sink', url: webhookSink.url, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    webhookId = wh.json.id;
    webhookSecretOrig = wh.json.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, { apiKey: KEYS.director, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.previousSecret, webhookSecretOrig);

    await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.director, body: { force: true } });
    assert.ok(webhookSink.received.length >= 1);
    const last = webhookSink.received[webhookSink.received.length - 1];
    assert.ok(String(last.headers['x-semisecforge-signature']).includes(','));

    const list = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: KEYS.director });
    webhookDeliveryId = list.json.deliveries[0].id;
    const replay = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${webhookDeliveryId}/replay`, {
      apiKey: KEYS.director,
      body: {},
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.status, 'DELIVERED');
  });

  await t.test('37. Express semiSecForgeWebhookMiddleware accepts valid dual-secret signature and rejects tampered (401)', () => {
    const last = webhookSink.received[webhookSink.received.length - 1];
    const mw = semiSecForgeWebhookMiddleware({ secret: webhookSecretOrig });
    let nextCalled = false;
    let statusSet = 200;
    const fakeRes = {
      status(s) {
        statusSet = s;
        return this;
      },
      json() {},
    };
    mw({ headers: last.headers, rawBody: last.rawBody }, fakeRes, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    nextCalled = false;
    mw({ headers: last.headers, rawBody: `${last.rawBody}tampered` }, fakeRes, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(statusSet, 401);
  });

  await t.test('38. Express requireFabCleared middleware returns 200 on PASS, 451 on BLOCKED & 423 on FROZEN', async () => {
    const client = new SemiSecForgeClient({ baseUrl, apiKey: KEYS.director });
    const runMw = (fabId) =>
      new Promise((resolve) => {
        const mw = requireFabCleared({ client, fabId });
        let code = 200;
        let payload = null;
        const fakeRes = {
          status(s) {
            code = s;
            return this;
          },
          json(p) {
            payload = p;
            resolve({ code, payload });
          },
        };
        mw({}, fakeRes, () => resolve({ code: 200, next: true }));
      });

    const passRes = await runMw('fab_us_az_300mm_01');
    assert.equal(passRes.code, 200);
    assert.equal(passRes.next, true);

    const blockRes = await runMw('fab_eu_de_sic_02');
    assert.equal(blockRes.code, 451);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { apiKey: KEYS.director, body: { frozen: true } });
    const freezeRes = await runMw('fab_us_az_300mm_01');
    assert.equal(freezeRes.code, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { apiKey: KEYS.director, body: { frozen: false } });
  });

  await t.test('39. Zero-leakage External Portal login (SMXP1), scoped dossier, OEM submission blocks gate & Director approval restores PASS', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: KEYS.director,
      body: {
        fabId: 'fab_us_az_300mm_01',
        inviteCode: 'TEL-OEM-2026',
        partnerName: 'Tokyo Electron Limited',
        partnerRole: 'TOOL_OEM_ENGINEER',
        pin: '998877',
      },
    });
    assert.equal(inv.status, 201);
    portalInviteId = inv.json.id;

    const badLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'TEL-OEM-2026', pin: '000000' },
    });
    assert.equal(badLogin.status, 401);

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'TEL-OEM-2026', pin: '998877' },
    });
    assert.equal(login.status, 200);
    assert.ok(login.json.token.startsWith('SMXP1.'));
    portalSessionToken = login.json.token;
    portalSessionJti = login.json.jti;

    const dossier = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: portalSessionToken });
    assert.equal(dossier.status, 200);
    assert.equal(dossier.json.fab.id, 'fab_us_az_300mm_01');

    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      portalToken: portalSessionToken,
      body: {
        vendorName: 'Tokyo Electron Etch Systems',
        vendorRole: 'ETCH_CVD_OEM',
        semiE187Attested: true,
        mfeiCompliant: true,
        sbomDelivered: true,
        remoteAccessZeroStanding: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.gate.gateStatus, 'BLOCKED');
    portalVendorId = sub.json.vendor.id;

    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${portalVendorId}/approve`, {
      apiKey: KEYS.director,
      body: { pin: PINS.director },
    });
    assert.equal(app.status, 200);
    assert.equal(app.json.prefix, 'SMVN1');
    assert.equal(verifyVendorCertificate(app.json.certificate, jwksCache).valid, true);
    assert.equal(app.json.gate.gateStatus, 'PASS');
  });

  await t.test('40. Instant Portal JTI & invite revocation rejects active portal token (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: KEYS.director,
      body: { inviteId: portalInviteId, jti: portalSessionJti },
    });
    assert.equal(rev.status, 200);
    const denied = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: portalSessionToken });
    assert.equal(denied.status, 401);
  });

  await t.test('41. Printable HTML Dossier escapes XSS payloads in tool/incident metadata', async () => {
    await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_eu_de_sic_02',
        severity: 'MFEI_SCAN_ANOMALY_SUSPECT',
        title: '<script>alert("xss")</script>=CMD()',
      },
    });
    const html = await reqJson(baseUrl, 'GET', '/api/exports/fabs/fab_eu_de_sic_02/dossier.html', {
      apiKey: KEYS.director,
    });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert("xss")</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('42. Fab Tools CSV starts with raw UTF-8 BOM (0xEF 0xBB 0xBF) and neutralizes OWASP formulas', async () => {
    await reqJson(baseUrl, 'POST', '/api/tools', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_eu_de_sic_02',
        equipmentId: 'FAB04-METR-099Z',
        toolName: '=HYPERLINK("http://evil")',
        toolType: 'METROLOGY_INSPECTION',
        oemVendor: '+SUM(A1:A2)',
      },
    });
    const csv = await reqJson(baseUrl, 'GET', '/api/exports/tools.csv', { apiKey: KEYS.director });
    assert.equal(csv.status, 200);
    assert.equal(csv.buf[0], 0xef);
    assert.equal(csv.buf[1], 0xbb);
    assert.equal(csv.buf[2], 0xbf);
    assert.ok(csv.text.includes(`"'=HYPERLINK(""http://evil"")"`));
    assert.ok(csv.text.includes(`'+SUM(A1:A2)`));
  });

  await t.test('43. Incidents CSV starts with raw UTF-8 BOM, neutralizes formulas & enforces jurisdiction RBAC', async () => {
    const dirCsv = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: KEYS.director });
    assert.equal(dirCsv.status, 200);
    assert.equal(dirCsv.buf[0], 0xef);
    assert.equal(dirCsv.buf[1], 0xbb);
    assert.equal(dirCsv.buf[2], 0xbf);

    const usCsv = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: KEYS.usLiaison });
    assert.equal(usCsv.status, 200);
    assert.ok(!usCsv.text.includes('fab_eu_de_sic_02'));
  });

  await t.test('44. Official SemiSecForgeClient SDK fetches health, overview, fabs, gate & dossier', async () => {
    const client = new SemiSecForgeClient({ baseUrl, apiKey: KEYS.director });
    const h = await client.health();
    assert.equal(h.product, 'SemiSecForge');
    const ov = await client.overview();
    assert.ok(ov.totalFabs >= 3);
    const list = await client.listFabs();
    assert.ok(list.fabs.length >= 3);
    const gate = await client.getFabGate('fab_us_az_300mm_01');
    assert.equal(gate.cleared, true);
    const dossier = await client.getRegulatoryDossier('fab_us_az_300mm_01');
    assert.equal(dossier.schema, 'semisecforge.semi-e187-e188-fab-dossier/v1');
  });

  await t.test('45. Official CLI offline validators exit 0 on valid IDs and 1 on invalid IDs', async () => {
    const r1 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-eqpid', 'FAB12-LITH-EUV01']);
    assert.equal(JSON.parse(r1.stdout).valid, true);
    const r2 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-lot', 'LOT-2026-EUV-0042']);
    assert.equal(JSON.parse(r2.stdout).valid, true);
    const r3 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-site', 'CHIPS-US-2026-0118']);
    assert.equal(JSON.parse(r3.stdout).valid, true);

    await assert.rejects(
      execFileAsync(process.execPath, [CLI_PATH, 'validate-eqpid', 'BAD-ID']),
      (err) => err.code === 1
    );
  });

  await t.test('46. Official CLI gate command exits 0 on PASS fab and 2 on BLOCKED fab', async () => {
    const pass = await execFileAsync(process.execPath, [
      CLI_PATH,
      'gate',
      'fab_us_az_300mm_01',
      '--url',
      baseUrl,
      '--api-key',
      KEYS.director,
    ]);
    assert.equal(JSON.parse(pass.stdout).cleared, true);

    await assert.rejects(
      execFileAsync(process.execPath, [
        CLI_PATH,
        'gate',
        'fab_eu_de_sic_02',
        '--url',
        baseUrl,
        '--api-key',
        KEYS.director,
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('47. Official CLI verify-cert verifies Ed25519 SMFB1 certificate against live JWKS', async () => {
    const res = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      fabSmfbCert,
      '--prefix',
      'SMFB1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(res.stdout).valid, true);
  });

  await t.test('48. Official CLI dossier --out compiles and writes verified JSON dossier file', async () => {
    const outFile = path.join(tmp.dir, 'fab12-dossier.json');
    const res = await execFileAsync(process.execPath, [
      CLI_PATH,
      'dossier',
      'fab_us_az_300mm_01',
      '--out',
      outFile,
      '--url',
      baseUrl,
      '--api-key',
      KEYS.director,
    ]);
    assert.equal(JSON.parse(res.stdout).ok, true);
    const written = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    assert.equal(written.schema, 'semisecforge.semi-e187-e188-fab-dossier/v1');
  });

  await t.test('49. Studio (/), Portal (/portal) & Widget (/widget.js) serve strict CSP & security headers', async () => {
    for (const p of ['/', '/portal', '/widget.js', '/styles.css', '/app.js', '/portal.js']) {
      const r = await reqJson(baseUrl, 'GET', p);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      assert.ok(String(r.headers.get('content-security-policy')).includes("script-src 'self'"));
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    }
  });

  await t.test('50. Strict XSS/CSP static hygiene: zero .innerHTML and zero inline onclick/onsubmit in public/', () => {
    const publicDir = path.join(PRODUCT_DIR, 'public');
    for (const name of fs.readdirSync(publicDir)) {
      const content = fs.readFileSync(path.join(publicDir, name), 'utf8');
      assert.ok(!/\.innerHTML\b/.test(content), `Found .innerHTML in public/${name}`);
      assert.ok(!/\bon(click|submit|change|load)\s*=/i.test(content), `Found inline event handler in public/${name}`);
    }
  });

  await t.test('51. 100% UI-to-API route parity across public/app.js, portal.js, and widget.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8');
    const publicFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiCalls = [];
    for (const f of publicFiles) {
      const text = fs.readFileSync(path.join(PRODUCT_DIR, 'public', f), 'utf8');
      const matches = text.match(/['"`](\/api\/[a-z0-9/_${}().-]+)['"`]/gi) || [];
      for (const m of matches) {
        apiCalls.push(m.slice(1, -1));
      }
    }
    assert.ok(apiCalls.length >= 15);
    for (const route of apiCalls) {
      const normalized = route.replace(/\$\{[^}]+\}/g, 'PLACEHOLDER');
      const segments = normalized.split('/').filter(Boolean);
      const literalPrefix = `/${segments.slice(0, 2).join('/')}`;
      assert.ok(
        serverSrc.includes(literalPrefix),
        `UI route "${route}" prefix "${literalPrefix}" not found in src/server.js`
      );
    }
  });

  await t.test('52. Unknown API routes return 404 JSON and malformed JSON returns 400 INVALID_JSON', async () => {
    const nf = await reqJson(baseUrl, 'GET', '/api/does-not-exist', { apiKey: KEYS.director });
    assert.equal(nf.status, 404);
    assert.equal(nf.json.error, 'NOT_FOUND');

    const badJson = await reqJson(baseUrl, 'POST', '/api/fabs', {
      apiKey: KEYS.director,
      rawBody: '{bad-json',
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.error, 'INVALID_JSON');
  });

  await t.test('53. Duplicate fab ID is rejected with 409 DUPLICATE_FAB', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/fabs', {
      apiKey: KEYS.director,
      body: {
        id: 'fab_us_az_300mm_01',
        name: 'Duplicate',
        siteRegistrationId: 'CHIPS-US-2026-0999',
        jurisdiction: 'US_CHIPS_NIST',
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_FAB');
  });

  await t.test('54. Static server blocks path traversal attempts cleanly (403)', async () => {
    const port = server.address().port;
    const probe = (rawPath) =>
      new Promise((resolve, reject) => {
        const req = http.request({ hostname: '127.0.0.1', port, path: rawPath, method: 'GET' }, (r) => {
          r.resume();
          resolve(r.statusCode);
        });
        req.on('error', reject);
        req.end();
      });
    assert.equal(await probe('/../package.json'), 403);
    assert.equal(await probe('/%2e%2e/package.json'), 403);
  });

  await t.test('55. Offline Ed25519 verifier rejects wrong certificate prefix and tampered payload bytes', () => {
    const wrongPrefix = verifyEd25519Certificate(fabSmfbCert, jwksCache, 'SMTL1');
    assert.equal(wrongPrefix.valid, false);
    assert.equal(wrongPrefix.reason, 'PREFIX_MISMATCH');

    const parts = fabSmfbCert.split('.');
    parts[2] = `${parts[2].slice(0, -2)}AA`;
    const tampered = verifyEd25519Certificate(parts.join('.'), jwksCache, 'SMFB1');
    assert.equal(tampered.valid, false);
  });

  await t.test('56. Tamper-evident SHA-256 audit log verifies intact and flags mutated entries', async () => {
    const aud = await reqJson(baseUrl, 'GET', '/api/audit', { apiKey: KEYS.director });
    assert.equal(aud.status, 200);
    assert.equal(aud.json.integrity.valid, true);

    const cloned = JSON.parse(JSON.stringify(server.store.getState()));
    cloned.auditLog[0].action = 'TAMPERED_ACTION';
    const check = verifyAuditChain(cloned);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'ENTRY_HASH_TAMPERED');
  });

  await t.test('57. Live SSE /api/events stream connects and receives real-time fab security events', async () => {
    const received = await new Promise((resolve, reject) => {
      const req = http.request(
        `${baseUrl}/api/events`,
        { method: 'GET', headers: { 'X-API-Key': KEYS.director } },
        (res) => {
          assert.equal(res.statusCode, 200);
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected') && !buf.includes('radar.sealed')) {
              reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.director, body: { force: true } }).catch(reject);
            }
            if (buf.includes('event: radar.sealed')) {
              req.destroy();
              resolve(buf);
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      req.end();
    });
    assert.ok(received.includes('event: connected'));
    assert.ok(received.includes('event: radar.sealed'));
  });

  await t.test('58. Internal Tool OEM registration rejects non-compliant OEM approval without mutating state', async () => {
    const v = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: KEYS.toolEng,
      body: {
        fabId: 'fab_eu_de_sic_02',
        vendorName: 'Unverified Robotics Vendor',
        vendorRole: 'AMHS_ROBOTICS_OEM',
        semiE187Attested: false,
        mfeiCompliant: false,
        sbomDelivered: false,
      },
    });
    assert.equal(v.status, 201);

    const deny = await reqJson(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, {
      apiKey: KEYS.director,
      body: { pin: PINS.director, semiE187Attested: true },
    });
    assert.equal(deny.status, 409);
    const check = (await reqJson(baseUrl, 'GET', '/api/vendors?fabId=fab_eu_de_sic_02', { apiKey: KEYS.director })).json.vendors.find(
      (x) => x.id === v.json.vendor.id
    );
    assert.equal(check.semiE187Attested, false);
    assert.equal(check.status, 'PENDING_APPROVAL');
  });

  await t.test('59. Official CLI radar --force seals and returns valid SMPR1 certificate', async () => {
    const res = await execFileAsync(process.execPath, [
      CLI_PATH,
      'radar',
      '--force',
      '--url',
      baseUrl,
      '--api-key',
      KEYS.director,
    ]);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.prefix, 'SMPR1');
    assert.equal(verifyRadarCertificate(parsed.certificate, jwksCache).valid, true);
  });

  await t.test('60. AtomicStore persists fabs, certificates, cleanroom vault & SHA-256 audit chain across cold restart', async () => {
    const server2 = createServer({ dataFile: tmp.file, allowLoopbackWebhooks: true });
    await new Promise((resolve) => server2.listen(0, '127.0.0.1', resolve));
    const url2 = `http://127.0.0.1:${server2.address().port}`;
    try {
      const fabs = await reqJson(url2, 'GET', '/api/fabs', { apiKey: KEYS.director });
      assert.equal(fabs.status, 200);
      assert.ok(fabs.json.fabs.some((f) => f.id === 'fab_tw_hsinchu_03'));

      const aud = await reqJson(url2, 'GET', '/api/audit', { apiKey: KEYS.director });
      assert.equal(aud.status, 200);
      assert.equal(aud.json.integrity.valid, true);
      assert.ok(aud.json.integrity.total >= 20);
    } finally {
      await server2.shutdown();
    }
  });
});
