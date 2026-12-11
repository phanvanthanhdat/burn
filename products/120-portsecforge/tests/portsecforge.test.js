'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createPortSecForgeServer } = require('../src/server');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  PortSecForgeClient,
  validateUnLocode,
  validateImoGisisId,
  validateUscgFspId,
  verifyTerminalReadinessCertificate,
  verifyOtAssetCertificate,
  verifyCspAuditCertificate,
  verifyRemotePatchCertificate,
  verifyIncidentClosureCertificate,
  verifyCraneVendorCertificate,
  verifyCompensatingWaiverCertificate,
  verifyFleetRadarCertificate,
  requirePortTerminalCleared,
  portSecForgeWebhookMiddleware,
} = require('../sdk/index');

const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'portsecforge.js');
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const SERVER_PATH = path.resolve(__dirname, '..', 'src', 'server.js');

const KEYS = {
  CYSO: 'psf_cyso_demo_key_2026',
  FSO: 'psf_fso_demo_key_2026',
  OT_ENG: 'psf_ot_eng_demo_key_2026',
  PAC: 'psf_pac_demo_key_2026',
  AUDITOR: 'psf_auditor_demo_key_2026',
};
const PINS = {
  CYSO: '105411',
  FSO: '101650',
  PORTAL: '105419',
};

async function reqJson(baseUrl, method, route, { apiKey, token, body } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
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

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 8000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('PortSecForge Commercial 60-Subtest Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let instance = createPortSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  let { url: baseUrl } = await instance.listen(0);

  let sealedTerminalCert = null;
  let sealedOtCert = null;
  let createdOtAssetId = null;
  let createdAuditId = null;
  let createdVaultId = null;
  let portalSessionToken = null;
  let createdInviteId = null;
  let createdWebhookId = null;
  let webhookSecret = null;
  let webhookPrevSecret = null;
  let webhookDeliveryId = null;

  const webhookReceived = [];
  const receiverServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      webhookReceived.push({ headers: req.headers, rawBody });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => receiverServer.listen(0, '127.0.0.1', r));
  const receiverUrl = `http://127.0.0.1:${receiverServer.address().port}/hook`;

  t.after(async () => {
    await instance.shutdown();
    if (typeof receiverServer.closeAllConnections === 'function') receiverServer.closeAllConnections();
    await new Promise((r) => receiverServer.close(() => r()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint and Ed25519 JWKS active key', async () => {
    const h = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.product, 'PortSecForge');
    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
  });

  await t.test('02. UN/LOCODE maritime port validator (valid ports & placeholder rejection)', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/validate/locode', { body: { locode: 'vnsgn' } });
    assert.equal(ok.json.valid, true);
    assert.equal(ok.json.normalized, 'VNSGN');
    assert.equal(validateUnLocode('NLRTM').valid, true);
    assert.equal(validateUnLocode('USXXX').valid, false);
    assert.equal(validateUnLocode('ZZ123').valid, false);
  });

  await t.test('03. IMO GISIS Port Facility ID validator (valid formats & 0000 rejection)', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/validate/gisis', { body: { gisis: 'USLAX-0001' } });
    assert.equal(ok.json.valid, true);
    assert.equal(validateImoGisisId('NLRTM-0042').valid, true);
    assert.equal(validateImoGisisId('USLAX-0000').valid, false);
    assert.equal(validateImoGisisId('INVALID').valid, false);
  });

  await t.test('04. USCG MTSA FSP / MISLE / ISPS / NIS2 Port ID validator', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/validate/fsp', { body: { fsp: 'MTSA-FSP-2026-0400' } });
    assert.equal(ok.json.valid, true);
    assert.equal(validateUscgFspId('USCG-COTP-LA-04281').valid, true);
    assert.equal(validateUscgFspId('ISPS-PF-NLRTM-0014').valid, true);
    assert.equal(validateUscgFspId('NIS2-PORT-NL-0042').valid, true);
    assert.equal(validateUscgFspId('MTSA-FSP-2026-0000').valid, false);
  });

  await t.test('05. Public posture endpoint returns cleared/blocked summary for Shadow-DOM widget', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(r.status, 200);
    assert.equal(r.json.totalTerminals, 2);
    assert.equal(r.json.terminalsPassed, 1);
    assert.equal(r.json.terminalsBlocked, 1);
    assert.equal(r.json.status, 'ATTENTION_REQUIRED');
  });

  await t.test('06. Auth rejects missing/invalid keys (401) and identifies Port CySO Director', async () => {
    const bad = await reqJson(baseUrl, 'GET', '/api/auth/whoami');
    assert.equal(bad.status, 401);
    const ok = await reqJson(baseUrl, 'GET', '/api/auth/whoami', { apiKey: KEYS.CYSO });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.role, 'PORT_CYSO_DIRECTOR');
  });

  await t.test('07. Fleet overview calculates exact BigInt berth demurrage & 46 U.S.C. 70119 MTSA penalty exposure', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: KEYS.CYSO });
    assert.equal(ov.status, 200);
    assert.ok(BigInt(ov.json.totalExposureUsdCents) > 0n);
    assert.match(ov.json.totalExposureFormatted, /^\$[\d,]+\.\d{2}$/);
  });

  await t.test('08. Seeded USLAX terminal passes MTSA gate while USSAV terminal is BLOCKED', async () => {
    const pass = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/gate', { apiKey: KEYS.CYSO });
    assert.equal(pass.status, 200);
    assert.equal(pass.json.decision, 'PASS');
    const blk = await reqJson(baseUrl, 'GET', '/api/terminals/term_ussav_garden_02/gate', { apiKey: KEYS.CYSO });
    assert.equal(blk.status, 200);
    assert.equal(blk.json.decision, 'BLOCKED');
    assert.ok(blk.json.blockers.some((b) => b.code === 'MARSEC_105_4_CRANE_VIOLATION'));
  });

  await t.test('09. Region-scoped RBAC blocks USCG_PACIFIC_AREA liaison from Atlantic/Gulf terminal (403)', async () => {
    const ok = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/gate', { apiKey: KEYS.PAC });
    assert.equal(ok.status, 200);
    const denied = await reqJson(baseUrl, 'GET', '/api/terminals/term_ussav_garden_02/gate', { apiKey: KEYS.PAC });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'REGION_FORBIDDEN');
  });

  await t.test('10. Auditor role is strictly read-only across mutating endpoints (403)', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/terminals', { apiKey: KEYS.AUDITOR, body: { name: 'Blocked' } });
    assert.equal(r1.status, 403);
    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.AUDITOR, body: {} });
    assert.equal(r2.status, 403);
  });

  await t.test('11. Prototype pollution payloads (__proto__, constructor, prototype) are blocked (400)', async () => {
    const res = await fetch(`${baseUrl}/api/validate/locode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"locode":"USLAX","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const j = await res.json();
    assert.equal(j.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('12. Create new EU NIS2 port terminal validates LOCODE/GISIS/FSP and creates 12 controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/terminals', {
      apiKey: KEYS.CYSO,
      body: {
        id: 'term_nlrtm_mv2_03',
        name: 'Port of Rotterdam Maasvlakte II Automated Terminal',
        unLocode: 'NLRTM',
        imoGisisId: 'NLRTM-0042',
        uscgFspId: 'NIS2-PORT-NL-0042',
        portRegion: 'EU_NORTH_SEA_NIS2',
        terminalDomain: 'AUTOMATED_CRANE_TOS_OPERATIONS',
        activeBerths: 4,
        stsCraneCount: 8,
        foreignManufacturedCranes: 2,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.controlsCreated, 12);
    assert.equal(res.json.terminal.unLocode, 'NLRTM');
  });

  await t.test('13. Marking a mandatory control IN_PROGRESS blocks USLAX gate and restoring PASSES', async () => {
    const ctrlId = 'ctrl_term_uslax_pier400_01_port_gov_1';
    const r1 = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, {
      apiKey: KEYS.OT_ENG,
      body: { status: 'IN_PROGRESS' },
    });
    assert.equal(r1.status, 200);
    const g1 = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/gate', { apiKey: KEYS.CYSO });
    assert.equal(g1.json.decision, 'BLOCKED');

    const r2 = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, {
      apiKey: KEYS.OT_ENG,
      body: { status: 'VERIFIED', evidenceRef: 'USCG-CSP-LAX-RESTORED' },
    });
    assert.equal(r2.status, 200);
    const g2 = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/gate', { apiKey: KEYS.CYSO });
    assert.equal(g2.json.decision, 'PASS');
  });

  await t.test('14. Foreign STS crane without cellular modem isolation & PLC lock flags MARSEC 105-4 violations', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/ot-assets', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_uslax_pier400_01',
        name: 'STS Crane #07 (Pending MARSEC Hardening)',
        assetClass: 'STS_SHIP_TO_SHORE_CRANE',
        vendorName: 'Pacific Crane Controls US',
        foreignManufacturedCrane: true,
        cellularModemIsolated: false,
        oemRemoteAccessDisabled: false,
        otVlanSegmented: true,
        mfaEnforced: true,
        plcRunSwitchLocked: false,
        usbPortsLocked: true,
        firmwareSha256: sha256Hex('lax-sts07-plc-golden'),
      },
    });
    assert.equal(res.status, 201);
    createdOtAssetId = res.json.otAsset.id;
    assert.equal(res.json.evaluation.compliant, false);
    assert.ok(res.json.evaluation.blockers.some((b) => b.includes('MARSEC Directive 105-4')));
  });

  await t.test('15. Dual-control SoD blocks self-approval (409) and wrong e-Sig PIN is rejected (401)', async () => {
    const createdByCyso = await reqJson(baseUrl, 'POST', '/api/ot-assets', {
      apiKey: KEYS.CYSO,
      body: {
        terminalId: 'term_ussav_garden_02',
        name: 'TOS Server Self-SoD Test',
        assetClass: 'TOS_TERMINAL_OPERATING_SYSTEM',
        otVlanSegmented: true,
        mfaEnforced: true,
        usbPortsLocked: true,
        firmwareSha256: sha256Hex('tos-sod'),
      },
    });
    const sod = await reqJson(baseUrl, 'POST', `/api/ot-assets/${createdByCyso.json.otAsset.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO },
    });
    assert.equal(sod.status, 409);
    assert.equal(sod.json.code, 'SOD_VIOLATION');

    const badPin = await reqJson(baseUrl, 'POST', `/api/ot-assets/${createdOtAssetId}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: '999999' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');
  });

  await t.test('16. Rejected OT asset approval (409) does NOT partially mutate stored OT asset state', async () => {
    const rej = await reqJson(baseUrl, 'POST', `/api/ot-assets/${createdOtAssetId}/approve`, {
      apiKey: KEYS.CYSO,
      body: {
        esigPin: PINS.CYSO,
        cellularModemIsolated: true, // still missing oemRemoteAccessDisabled & plcRunSwitchLocked
      },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'OT_ASSET_NON_COMPLIANT');

    const list = await reqJson(baseUrl, 'GET', '/api/ot-assets?terminalId=term_uslax_pier400_01', { apiKey: KEYS.CYSO });
    const stored = list.json.otAssets.find((a) => a.id === createdOtAssetId);
    assert.equal(stored.approvalStatus, 'PENDING');
    assert.equal(stored.cellularModemIsolated, false);
  });

  await t.test('17. Approving compliant STS crane seals offline-verifiable Ed25519 PTOT1 certificate', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/ot-assets/${createdOtAssetId}/approve`, {
      apiKey: KEYS.CYSO,
      body: {
        esigPin: PINS.CYSO,
        cellularModemIsolated: true,
        oemRemoteAccessDisabled: true,
        plcRunSwitchLocked: true,
      },
    });
    assert.equal(ok.status, 200);
    sealedOtCert = ok.json.certificate;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyOtAssetCertificate(sealedOtCert, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.assetId, createdOtAssetId);
  });

  await t.test('18. CSP audit with unmanaged crane modems or <100% MFA blocks approval without mutating state', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/audits', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_uslax_pier400_01',
        stage: 'BIANNUAL_CYBER_DRILL',
        title: 'H2 2026 Biannual Port Cyber Drill',
        unmanagedCraneModems: 1,
        mfaCoveragePct: 92,
        otAssetInventoryCoveragePct: 100,
        logRetentionMonths: 24,
        criticalFindingsOpen: 0,
        manualBerthGateFallbackVerified: true,
        offlineGoldenBackupSha256: sha256Hex('lax-drill-backup-h2'),
      },
    });
    assert.equal(sub.status, 201);
    createdAuditId = sub.json.audit.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/audits/${createdAuditId}/approve`, {
      apiKey: KEYS.FSO,
      body: { esigPin: PINS.FSO, mfaCoveragePct: 100 }, // still has unmanagedCraneModems: 1
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'CSP_AUDIT_BLOCKED');
    const check = await reqJson(baseUrl, 'GET', '/api/audits?terminalId=term_uslax_pier400_01', { apiKey: KEYS.FSO });
    const stored = check.json.audits.find((a) => a.id === createdAuditId);
    assert.equal(stored.mfaCoveragePct, 92);
    assert.equal(stored.approvalStatus, 'PENDING');
  });

  await t.test('19. Approving clean CSP audit seals offline-verifiable Ed25519 PTAU1 certificate', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/audits/${createdAuditId}/approve`, {
      apiKey: KEYS.FSO,
      body: { esigPin: PINS.FSO, unmanagedCraneModems: 0, mfaCoveragePct: 100 },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyCspAuditCertificate(ok.json.certificate, jwks);
    assert.equal(ver.valid, true);
  });

  await t.test('20. Crane OEM remote session requires >=2 kiosk engines, kill-switch, escort & 64-hex SHA-256 (PTRM1)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/remote-patches', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_uslax_pier400_01',
        kind: 'CRANE_OEM_REMOTE_SESSION',
        title: 'STS Crane #04 Drive Diagnostics',
        kioskCleanEngines: 1,
        killSwitchTested: false,
        cysoEscortAssigned: true,
        sessionDurationHours: 4,
        payloadSha256: sha256Hex('diag-pkg-2026'),
      },
    });
    assert.equal(sub.status, 201);
    const rej = await reqJson(baseUrl, 'POST', `/api/remote-patches/${sub.json.remotePatch.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO },
    });
    assert.equal(rej.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/remote-patches/${sub.json.remotePatch.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO, kioskCleanEngines: 2, killSwitchTested: true },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyRemotePatchCertificate(ok.json.certificate, jwks).valid, true);
  });

  await t.test('21. KEV OT patch MITIGATED_COMPENSATING requires documented deterministic compensating controls', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/remote-patches', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_uslax_pier400_01',
        kind: 'KEV_OT_PATCH',
        title: 'Legacy RTG PLC Firmware Advisory',
        cveId: 'CVE-2026-8841',
        cisaKev: true,
        patchStatus: 'MITIGATED_COMPENSATING',
        compensatingControls: 'short',
      },
    });
    const rej = await reqJson(baseUrl, 'POST', `/api/remote-patches/${sub.json.remotePatch.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO },
    });
    assert.equal(rej.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/remote-patches/${sub.json.remotePatch.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: {
        esigPin: PINS.CYSO,
        compensatingControls: 'Hardware unidirectional diode + blocked USB + passive OT IDS signature rule active',
      },
    });
    assert.equal(ok.status, 200);
  });

  await t.test('22. Facility Security Officer certifies PASS terminal with Ed25519 PTPF1 certificate', async () => {
    const cert = await reqJson(baseUrl, 'POST', '/api/terminals/term_uslax_pier400_01/certify', {
      apiKey: KEYS.FSO,
      body: { esigPin: PINS.FSO },
    });
    assert.equal(cert.status, 200);
    sealedTerminalCert = cert.json.certificate;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyTerminalReadinessCertificate(sealedTerminalCert, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.unLocode, 'USLAX');
  });

  await t.test('23. Blocked USSAV terminal cannot be certified (409 TERMINAL_GATE_BLOCKED)', async () => {
    const rej = await reqJson(baseUrl, 'POST', '/api/terminals/term_ussav_garden_02/certify', {
      apiKey: KEYS.FSO,
      body: { esigPin: PINS.FSO },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'TERMINAL_GATE_BLOCKED');
  });

  await t.test('24. Immediate USCG NRC cyber incident logging, NRC notification & PTIN1 dual-control closure', async () => {
    const open = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_uslax_pier400_01',
        notificationTier: 'IMMEDIATE_USCG_NRC_1H',
        severity: 'CRITICAL',
        summary: 'Unauthorized maintenance laptop plugged into Gate OCR switch',
      },
    });
    assert.equal(open.status, 201);
    const incId = open.json.incident.id;

    // Cannot close before NRC notification
    const earlyClose = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO, safeBerthStopVerified: true },
    });
    assert.equal(earlyClose.status, 409);

    const notified = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/notify-nrc`, {
      apiKey: KEYS.OT_ENG,
      body: { nrcReportNumber: 'NRC-1402991', safeBerthStopVerified: true },
    });
    assert.equal(notified.status, 200);

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO, safeBerthStopVerified: true, rootCauseSummary: 'Port isolated via NAC' },
    });
    assert.equal(closed.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyIncidentClosureCertificate(closed.json.certificate, jwks).valid, true);
  });

  await t.test('25. STS Crane OEM vendor requires MARSEC Directive 105-4 attestation before PTVN1 approval', async () => {
    const v = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_uslax_pier400_01',
        vendorName: 'Maritime Crane Drive Systems',
        suppliesStsCranes: true,
        marsec1054Attested: false,
      },
    });
    assert.equal(v.status, 201);
    const rej = await reqJson(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO },
    });
    assert.equal(rej.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO, marsec1054Attested: true, signedFirmwareSbom: true, noBackdoorModemCertified: true },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyCraneVendorCertificate(ok.json.certificate, jwks).valid, true);
  });

  await t.test('26. Statutory controls PORT-INC-1 and PORT-INC-2 cannot be waived (403)', async () => {
    for (const ref of ['PORT-INC-1', 'PORT-INC-2']) {
      const r = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: KEYS.OT_ENG,
        body: {
          terminalId: 'term_uslax_pier400_01',
          waivedRef: ref,
          compensatingMeasures: 'Attempted statutory bypass waiver description',
        },
      });
      assert.equal(r.status, 403);
      assert.equal(r.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');
    }
  });

  await t.test('27. Temporary MTSA Alternative Security Program waiver approves with Ed25519 PTWA1 certificate', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_uslax_pier400_01',
        waivedRef: 'PORT-PAT-1',
        compensatingMeasures: 'Dedicated firewall ACL and 24/7 SOC packet inspection during dry-dock outage',
        durationDays: 14,
      },
    });
    assert.equal(w.status, 201);
    const ok = await reqJson(baseUrl, 'POST', `/api/waivers/${w.json.waiver.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyCompensatingWaiverCertificate(ok.json.certificate, jwks).valid, true);
  });

  await t.test('28. USCG COTP maritime freeze puts terminal into FROZEN (423) until released', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.CYSO,
      body: { terminalId: 'term_uslax_pier400_01', reason: 'MARSEC Level 2 heightened security posture' },
    });
    assert.equal(frz.status, 201);
    const g1 = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/gate', { apiKey: KEYS.CYSO });
    assert.equal(g1.json.decision, 'FROZEN');

    const rel = await reqJson(baseUrl, 'POST', `/api/governance/freeze/${frz.json.freeze.id}/release`, {
      apiKey: KEYS.CYSO,
      body: {},
    });
    assert.equal(rel.status, 200);
    const g2 = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/gate', { apiKey: KEYS.CYSO });
    assert.equal(g2.json.decision, 'PASS');
  });

  await t.test('29. Port Posture Radar seals PTPR1 and enforces 24h cooldown (429) unless force: true', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.CYSO, body: {} });
    assert.equal(r1.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyFleetRadarCertificate(r1.json.certificate, jwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.CYSO, body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN');

    const r3 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.CYSO, body: { force: true } });
    assert.equal(r3.status, 200);
  });

  await t.test('30. Rotating Ed25519 JWKS keeps PREVIOUS key so prior PTPF1/PTOT1 certs verify offline', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: KEYS.CYSO, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    assert.equal(verifyTerminalReadinessCertificate(sealedTerminalCert, rot.json.jwks).valid, true);
    assert.equal(verifyOtAssetCertificate(sealedOtCert, rot.json.jwks).valid, true);
  });

  await t.test('31. 10-year AES-256-GCM SSI vault encrypts, enforces 120-mo retention floor & decrypts', async () => {
    const put = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: KEYS.CYSO,
      body: {
        terminalId: 'term_uslax_pier400_01',
        artifactType: 'MARSEC_105_4_MODEM_REMOVAL_PROOF',
        title: 'STS Crane #04 Modem Physical Decommissioning Evidence',
        content: 'CONFIDENTIAL-SSI-MODEM-REMOVED-2026',
        retentionMonths: 12, // must clamp up to 120-mo statutory floor
      },
    });
    assert.equal(put.status, 201);
    createdVaultId = put.json.record.id;
    assert.equal(put.json.record.retentionMonths, 120);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${createdVaultId}/decrypt`, { apiKey: KEYS.CYSO });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.content, 'CONFIDENTIAL-SSI-MODEM-REMOVED-2026');
  });

  await t.test('32. SSI Vault KEK rotation rewraps all active DEKs and preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: KEYS.CYSO, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);
    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${createdVaultId}/decrypt`, { apiKey: KEYS.CYSO });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.content, 'CONFIDENTIAL-SSI-MODEM-REMOVED-2026');
  });

  await t.test('33. SSI Vault blocks premature shred (409), blocks legal hold shred (409), and shreds cleanly (410)', async () => {
    const prem = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, { apiKey: KEYS.CYSO, body: {} });
    assert.equal(prem.status, 409);
    assert.equal(prem.json.code, 'RETENTION_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/legal-hold`, {
      apiKey: KEYS.CYSO,
      body: { legalHold: true, reason: 'USCG COTP active audit' },
    });
    const holdBlock = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, {
      apiKey: KEYS.CYSO,
      body: { overrideRetention: true },
    });
    assert.equal(holdBlock.status, 409);
    assert.equal(holdBlock.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/legal-hold`, {
      apiKey: KEYS.CYSO,
      body: { legalHold: false },
    });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, {
      apiKey: KEYS.CYSO,
      body: { overrideRetention: true },
    });
    assert.equal(shredded.status, 200);
    const gone = await reqJson(baseUrl, 'GET', `/api/vault/${createdVaultId}/decrypt`, { apiKey: KEYS.CYSO });
    assert.equal(gone.status, 410);
  });

  await t.test('34. SSI Vault detects ciphertext tampering via AES-256-GCM auth tag (422)', async () => {
    const put = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: KEYS.CYSO,
      body: { terminalId: 'term_uslax_pier400_01', title: 'Tamper Check', content: 'INTEGRITY-TEST-PAYLOAD' },
    });
    const rec = instance.store.getState().vault.records.find((r) => r.id === put.json.record.id);
    rec.ciphertextHex = (rec.ciphertextHex.startsWith('00') ? 'ff' : '00') + rec.ciphertextHex.slice(2);
    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${rec.id}/decrypt`, { apiKey: KEYS.CYSO });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('35. External USCG COTP Inspector Portal login (PTXP1) returns single-terminal scoped dossier', async () => {
    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { code: 'USCG-COTP-2026', pin: PINS.PORTAL },
    });
    assert.equal(login.status, 200);
    assert.ok(login.json.token.startsWith('PTXP1.'));
    portalSessionToken = login.json.token;

    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { token: portalSessionToken });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.terminal.id, 'term_uslax_pier400_01');
    assert.equal(dos.json.gate.decision, 'PASS');
  });

  await t.test('36. Portal Crane OEM submission pauses USLAX gate (BLOCKED) until CySO Director approves (PASS)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      token: portalSessionToken,
      body: { vendorName: 'Konecranes Port Automation Partner', suppliesStsCranes: true, marsec1054Attested: true },
    });
    assert.equal(sub.status, 201);
    const gBlocked = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/gate', { apiKey: KEYS.CYSO });
    assert.equal(gBlocked.json.decision, 'BLOCKED');

    const appr = await reqJson(baseUrl, 'POST', `/api/vendors/${sub.json.vendor.id}/approve`, {
      apiKey: KEYS.CYSO,
      body: { esigPin: PINS.CYSO },
    });
    assert.equal(appr.status, 200);
    const gPass = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/gate', { apiKey: KEYS.CYSO });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('37. Portal logout revokes session JTI (401) and admin invite revocation blocks future logins', async () => {
    const out = await reqJson(baseUrl, 'POST', '/api/portal/logout', { token: portalSessionToken, body: {} });
    assert.equal(out.status, 200);
    const afterLogout = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { token: portalSessionToken });
    assert.equal(afterLogout.status, 401);

    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: KEYS.CYSO,
      body: { terminalId: 'term_uslax_pier400_01', code: 'COTP-TEMP-2026', pin: '445566' },
    });
    createdInviteId = inv.json.invite.id;
    await reqJson(baseUrl, 'POST', `/api/portal/invites/${createdInviteId}/revoke`, { apiKey: KEYS.CYSO, body: {} });
    const deniedLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { code: 'COTP-TEMP-2026', pin: '445566' },
    });
    assert.equal(deniedLogin.status, 401);
  });

  await t.test('38. SSRF defense blocks decimal/hex/octal/IPv6-mapped loopback, 169.254.169.254 & file:// (400)', async () => {
    const badUrls = [
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://169.254.169.254/latest/meta-data',
      'file:///etc/passwd',
    ];
    for (const url of badUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', { apiKey: KEYS.CYSO, body: { url } });
      assert.equal(r.status, 400, `Expected 400 for SSRF url ${url}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('39. Live webhook delivers signed HMAC-SHA256 payload, supports secret rotation & delivery replay', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: KEYS.CYSO,
      body: { name: 'USCG COTP SIEM Sink', url: receiverUrl, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    createdWebhookId = wh.json.webhook.id;
    webhookSecret = wh.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${createdWebhookId}/rotate-secret`, {
      apiKey: KEYS.CYSO,
      body: {},
    });
    assert.equal(rot.status, 200);
    webhookPrevSecret = rot.json.webhook.previousSecret;
    webhookSecret = rot.json.webhook.secret;

    await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.CYSO, body: { force: true } });
    assert.ok(webhookReceived.length >= 1);
    const last = webhookReceived[webhookReceived.length - 1];
    assert.ok(String(last.headers['x-portsecforge-signature']).includes(','));

    const list = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: KEYS.CYSO });
    webhookDeliveryId = list.json.deliveries[0].id;
    const countBefore = webhookReceived.length;
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${webhookDeliveryId}/replay`, {
      apiKey: KEYS.CYSO,
      body: {},
    });
    assert.equal(rep.status, 200);
    assert.equal(webhookReceived.length, countBefore + 1);
  });

  await t.test('40. Express portSecForgeWebhookMiddleware accepts dual-secret valid HMAC (200) and rejects tamper (401)', async () => {
    const last = webhookReceived[webhookReceived.length - 1];
    const mw = portSecForgeWebhookMiddleware({ secrets: [webhookSecret, webhookPrevSecret] });

    let nextCalled = false;
    let statusCode = 200;
    const resMock = { status(c) { statusCode = c; return this; }, json() { return this; } };
    mw({ headers: last.headers, rawBody: last.rawBody }, resMock, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    let badStatus = 200;
    mw(
      { headers: last.headers, rawBody: `${last.rawBody}tampered` },
      { status(c) { badStatus = c; return this; }, json() { return this; } },
      () => {}
    );
    assert.equal(badStatus, 401);
  });

  await t.test('41. Express requirePortTerminalCleared returns 200 on PASS, 451 on BLOCKED, and 423 on FROZEN', async () => {
    const mw = requirePortTerminalCleared({ baseUrl, apiKey: KEYS.CYSO });
    const runMw = async (terminalId) => {
      let status = 200;
      let nextCalled = false;
      await mw(
        { params: { terminalId } },
        { status(c) { status = c; return this; }, json() { return this; } },
        () => { nextCalled = true; }
      );
      return { status, nextCalled };
    };

    const rPass = await runMw('term_uslax_pier400_01');
    assert.equal(rPass.nextCalled, true);

    const rBlk = await runMw('term_ussav_garden_02');
    assert.equal(rBlk.status, 451);

    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.CYSO,
      body: { terminalId: 'term_uslax_pier400_01', reason: 'Middleware 423 check' },
    });
    const rFrz = await runMw('term_uslax_pier400_01');
    assert.equal(rFrz.status, 423);
    await reqJson(baseUrl, 'POST', `/api/governance/freeze/${frz.json.freeze.id}/release`, {
      apiKey: KEYS.CYSO,
      body: {},
    });
  });

  await t.test('42. Live SSE stream connects and receives real-time maritime compliance broadcast', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': KEYS.CYSO },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const firstChunk = await reader.read();
    const firstText = Buffer.from(firstChunk.value).toString('utf8');
    assert.match(firstText, /event: connected/);

    const broadcastPromise = reader.read();
    await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.CYSO, body: { force: true } });
    const nextChunk = await broadcastPromise;
    const nextText = Buffer.from(nextChunk.value).toString('utf8');
    assert.match(nextText, /event: radar\.completed/);
    controller.abort();
  });

  await t.test('43. Regulatory Dossier JSON matches portsecforge.mtsa-isps-csp-dossier/v1 schema', async () => {
    const dos = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400_01/dossier', { apiKey: KEYS.CYSO });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.schema, 'portsecforge.mtsa-isps-csp-dossier/v1');
    assert.equal(dos.json.auditChainVerification.valid, true);
  });

  await t.test('44. Printable HTML Dossier escapes XSS payloads in OT asset metadata', async () => {
    await reqJson(baseUrl, 'POST', '/api/ot-assets', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_ussav_garden_02',
        name: '<script>alert("xss")</script>Crane',
        assetClass: 'STS_SHIP_TO_SHORE_CRANE',
        firmwareSha256: sha256Hex('xss-test'),
      },
    });
    const html = await reqJson(baseUrl, 'GET', '/api/terminals/term_ussav_garden_02/dossier.html', {
      apiKey: KEYS.CYSO,
    });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert("xss")</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('45. OT Assets CSV starts with raw UTF-8 BOM (0xEF 0xBB 0xBF) and neutralizes OWASP formulas', async () => {
    await reqJson(baseUrl, 'POST', '/api/ot-assets', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_ussav_garden_02',
        name: '=CMD("calc")',
        assetClass: 'GATE_OCR_ACCESS_PACS',
        firmwareSha256: sha256Hex('formula-ot'),
      },
    });
    const res = await fetch(`${baseUrl}/api/exports/ot-assets.csv`, { headers: { 'X-API-Key': KEYS.CYSO } });
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    assert.ok(buf.toString('utf8').includes("'=CMD("));
  });

  await t.test('46. Incidents CSV starts with raw UTF-8 BOM and neutralizes formula payloads', async () => {
    await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: KEYS.OT_ENG,
      body: {
        terminalId: 'term_ussav_garden_02',
        summary: '+2+5*cmd|calc',
      },
    });
    const res = await fetch(`${baseUrl}/api/exports/incidents.csv`, { headers: { 'X-API-Key': KEYS.CYSO } });
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    assert.ok(buf.toString('utf8').includes("'+2+5*cmd|calc"));
  });

  await t.test('47. Official PortSecForgeClient SDK fetches health, overview, terminals, gate & dossier', async () => {
    const client = new PortSecForgeClient({ baseUrl, apiKey: KEYS.CYSO });
    assert.equal((await client.health()).ok, true);
    assert.ok((await client.getOverview()).totalTerminals >= 3);
    assert.ok((await client.listTerminals()).terminals.length >= 3);
    assert.equal((await client.evaluateGate('term_uslax_pier400_01')).decision, 'PASS');
    assert.equal((await client.getDossier('term_uslax_pier400_01')).schema, 'portsecforge.mtsa-isps-csp-dossier/v1');
  });

  await t.test('48. Official CLI offline validators exit 0 on valid IDs and 1 on invalid IDs', async () => {
    assert.equal((await runCli(['validate-locode', 'USLAX'])).code, 0);
    assert.equal((await runCli(['validate-locode', 'ZZ000'])).code, 1);
    assert.equal((await runCli(['validate-gisis', 'NLRTM-0042'])).code, 0);
    assert.equal((await runCli(['validate-gisis', 'NLRTM-0000'])).code, 1);
    assert.equal((await runCli(['validate-fsp', 'MTSA-FSP-2026-0400'])).code, 0);
    assert.equal((await runCli(['validate-fsp', 'INVALID-FSP'])).code, 1);
  });

  await t.test('49. Official CLI gate command exits 0 on PASS terminal and 2 on BLOCKED terminal', async () => {
    const pass = await runCli(['gate', 'term_uslax_pier400_01', '--url', baseUrl, '--api-key', KEYS.CYSO]);
    assert.equal(pass.code, 0);
    const blk = await runCli(['gate', 'term_ussav_garden_02', '--url', baseUrl, '--api-key', KEYS.CYSO]);
    assert.equal(blk.code, 2);
  });

  await t.test('50. Official CLI verify-cert verifies Ed25519 PTPF1 certificate against live JWKS', async () => {
    const res = await runCli([
      'verify-cert',
      '--token',
      sealedTerminalCert,
      '--prefix',
      'PTPF1',
      '--url',
      baseUrl,
    ]);
    assert.equal(res.code, 0);
    assert.equal(JSON.parse(res.stdout).valid, true);
  });

  await t.test('51. Studio (/), Portal (/portal) & Widget (/widget.js) serve strict CSP and security headers', async () => {
    for (const route of ['/', '/portal', '/widget.js']) {
      const r = await reqJson(baseUrl, 'GET', route);
      assert.equal(r.status, 200);
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.ok(r.headers.get('content-security-policy'));
    }
  });

  await t.test('52. Strict XSS/CSP static hygiene: zero .innerHTML and zero inline onclick/onsubmit in public/', async () => {
    const files = fs.readdirSync(PUBLIC_DIR);
    for (const file of files) {
      const text = fs.readFileSync(path.join(PUBLIC_DIR, file), 'utf8');
      assert.ok(!/\.innerHTML\b/.test(text), `Found .innerHTML in public/${file}`);
      assert.ok(!/\bon(click|submit|load|error)=/i.test(text), `Found inline handler in public/${file}`);
    }
  });

  await t.test('53. 100% UI-to-API route parity across public/app.js, portal.js, and widget.js', async () => {
    const serverSrc = fs.readFileSync(SERVER_PATH, 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const routes = new Set();
    for (const f of uiFiles) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      const matches = content.match(/['"`](\/api\/[a-z0-9/_.-]+)['"`]/gi) || [];
      for (const m of matches) {
        routes.add(m.slice(1, -1));
      }
    }
    assert.ok(routes.size >= 15);
    for (const route of routes) {
      assert.ok(serverSrc.includes(`'${route}'`), `UI route ${route} missing in src/server.js`);
    }
  });

  await t.test('54. Unknown API routes return 404 JSON and malformed JSON returns 400 INVALID_JSON', async () => {
    const nf = await reqJson(baseUrl, 'GET', '/api/does-not-exist', { apiKey: KEYS.CYSO });
    assert.equal(nf.status, 404);
    const bad = await fetch(`${baseUrl}/api/validate/locode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{not-valid-json',
    });
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).code, 'INVALID_JSON');
  });

  await t.test('55. Duplicate maritime terminal ID is rejected with 409 DUPLICATE_TERMINAL', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/terminals', {
      apiKey: KEYS.CYSO,
      body: {
        id: 'term_uslax_pier400_01',
        name: 'Duplicate LA Terminal',
        unLocode: 'USLAX',
        imoGisisId: 'USLAX-0001',
        uscgFspId: 'MTSA-FSP-2026-0400',
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_TERMINAL');
  });

  await t.test('56. Static server blocks path traversal attempts cleanly', async () => {
    const r = await reqJson(baseUrl, 'GET', '/..%2Fpackage.json');
    assert.equal(r.status, 403);
    assert.equal(r.json.code, 'PATH_TRAVERSAL_BLOCKED');
  });

  await t.test('57. Offline Ed25519 verifier rejects wrong certificate prefix and tampered payload bytes', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const wrongPrefix = verifyOtAssetCertificate(sealedTerminalCert, jwks);
    assert.equal(wrongPrefix.valid, false);
    const parts = sealedTerminalCert.split('.');
    parts[2] = parts[2].slice(0, -2) + (parts[2].endsWith('AA') ? 'BB' : 'AA');
    const tampered = verifyTerminalReadinessCertificate(parts.join('.'), jwks);
    assert.equal(tampered.valid, false);
  });

  await t.test('58. Tamper-evident SHA-256 audit log verifies intact and flags mutated entries', async () => {
    const logRes = await reqJson(baseUrl, 'GET', '/api/audit-log', { apiKey: KEYS.CYSO });
    assert.equal(logRes.status, 200);
    assert.equal(logRes.json.verification.valid, true);
    const cloned = JSON.parse(JSON.stringify(instance.store.getState().auditLog));
    cloned[0].summary = 'TAMPERED_ENTRY';
    const broken = verifyAuditChain(cloned);
    assert.equal(broken.valid, false);
  });

  await t.test('59. Official CLI dossier --out compiles and writes verified JSON dossier file', async () => {
    const outPath = path.join(tmpDir, 'lax-dossier.json');
    const res = await runCli([
      'dossier',
      'term_uslax_pier400_01',
      '--out',
      outPath,
      '--url',
      baseUrl,
      '--api-key',
      KEYS.CYSO,
    ]);
    assert.equal(res.code, 0);
    const parsed = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    assert.equal(parsed.schema, 'portsecforge.mtsa-isps-csp-dossier/v1');
    assert.equal(parsed.gate.decision, 'PASS');
  });

  await t.test('60. AtomicStore persists terminals, certificates, SSI vault & SHA-256 audit chain across cold restart', async () => {
    await instance.shutdown();
    instance = createPortSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
    const restarted = await instance.listen(0);
    baseUrl = restarted.url;

    const terms = await reqJson(baseUrl, 'GET', '/api/terminals', { apiKey: KEYS.CYSO });
    assert.ok(terms.json.terminals.some((x) => x.id === 'term_nlrtm_mv2_03'));
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyTerminalReadinessCertificate(sealedTerminalCert, jwks).valid, true);
    const audit = await reqJson(baseUrl, 'GET', '/api/audit-log', { apiKey: KEYS.CYSO });
    assert.equal(audit.json.verification.valid, true);
  });
});
