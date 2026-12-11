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

const { createPortSecForgeServer } = require('../src/server');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const { classifyPortTerminalScope } = require('../src/portsec-engine');
const {
  PortSecForgeClient,
  validateUnLocode,
  validateMtsaFacilityId,
  validateIso6346Container,
  verifyTerminalReadinessCertificate,
  verifyOtAssetCertificate,
  verifyComplianceAuditCertificate,
  verifyChangePatchCertificate,
  verifyIncidentClosureCertificate,
  verifyCraneVendorCertificate,
  verifyComplianceWaiverCertificate,
  verifyPortRadarCertificate,
  requirePortTerminalCleared,
  portSecForgeWebhookMiddleware,
} = require('../sdk/index');

const ADMIN_KEY = 'psf_admin_demo_key_2026';
const CYSO_KEY = 'psf_cyso_demo_key_2026';
const CYSO_PIN = '331901';
const OTDIR_KEY = 'psf_otdir_demo_key_2026';
const OTDIR_PIN = '681902';
const ENG_KEY = 'psf_eng_demo_key_2026';
const USCG_LIAISON_KEY = 'psf_uscg_demo_key_2026';
const AUDITOR_KEY = 'psf_auditor_demo_key_2026';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'portsecforge.js');

async function reqJson(baseUrl, method, route, { apiKey, portalToken, body, rawBody } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  if (body !== undefined || rawBody !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined,
  });
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, buf, json };
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 15000,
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

test('PortSecForge — Full Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createPortSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  const { url: baseUrl } = await app.listen(0);

  const ctx = {};

  t.after(async () => {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & strict CSP / security response headers', async () => {
    const res = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'PortSecForge');
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. JWKS public key discovery (/.well-known/jwks.json)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.json.keys) && res.json.keys.length >= 1);
    assert.equal(res.json.keys[0].crv, 'Ed25519');
    ctx.initialJwks = res.json;
  });

  await t.test('03. Public zero-leakage posture summary & static Studio/Portal/Widget assets', async () => {
    const posture = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(posture.status, 200);
    assert.equal(posture.json.totalTerminals, 2);
    assert.equal(posture.json.terminalsPassed, 1);
    assert.equal(posture.json.terminalsBlocked, 1);

    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await reqJson(baseUrl, 'GET', asset);
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    }
  });

  await t.test('04. Unauthenticated API request rejected with 401 UNAUTHORIZED', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(res.status, 401);
    assert.equal(res.json.code, 'UNAUTHORIZED');
  });

  await t.test('05. Authoritative UNECE UN/LOCODE port code validator', () => {
    assert.equal(validateUnLocode('USLAX').valid, true);
    assert.equal(validateUnLocode('US LAX').normalized, 'USLAX');
    assert.equal(validateUnLocode('NLRTM').country, 'Netherlands');
    assert.equal(validateUnLocode('SGSIN').defaultRegion, 'APAC_MPA_ISPS_PORT');
    assert.equal(validateUnLocode('XXLAX').valid, false);
    assert.equal(validateUnLocode('US000').valid, false);
    assert.equal(validateUnLocode('BAD').valid, false);
  });

  await t.test('06. Authoritative USCG-FSP / MISLE / IMO GISIS / EU-PORT facility ID validator', () => {
    assert.equal(validateMtsaFacilityId('USCG-FSP-048219').valid, true);
    assert.equal(validateMtsaFacilityId('MISLE-7891234').scheme, 'USCG_MISLE');
    assert.equal(validateMtsaFacilityId('GISIS-NLRTM-0014').scheme, 'IMO_GISIS_ISPS');
    assert.equal(validateMtsaFacilityId('EU-PORT-DE-0201').scheme, 'EU_NIS2_PORT_ID');
    assert.equal(validateMtsaFacilityId('USCG-FSP-000000').valid, false);
    assert.equal(validateMtsaFacilityId('GISIS-XX999-0001').valid, false);
    assert.equal(validateMtsaFacilityId('INVALID-123').valid, false);
  });

  await t.test('07. Authoritative ISO 6346 Shipping Container BIC check-digit validator', () => {
    const c1 = validateIso6346Container('CSQU3054383');
    assert.equal(c1.valid, true);
    assert.equal(c1.checkDigit, 3);
    assert.equal(c1.categoryName, 'FREIGHT_CONTAINER');

    const c2 = validateIso6346Container('MSKU 907032-3');
    assert.equal(c2.valid, true);
    assert.equal(c2.normalized, 'MSKU9070323');

    const bad = validateIso6346Container('CSQU3054389');
    assert.equal(bad.valid, false);
    assert.equal(bad.expectedCheckDigit, 3);
    assert.equal(validateIso6346Container('INVALID123').valid, false);
  });

  await t.test('08. Port terminal tier classifier & exact BigInt USD-cent USCG/NIS2 exposure math', () => {
    const usScope = classifyPortTerminalScope({
      annualTeu: 1200000,
      stsCraneCount: 10,
      portRegion: 'USCG_MTSA_PACIFIC',
      dailyBerthLossUsd: 500000,
      projectedOutageDays: 2,
      statutoryPenaltyDays: 10,
    });
    assert.equal(usScope.tier, 'MTSA_TIER1_STRATEGIC_CONTAINER');
    assert.ok(usScope.requiredRegimes.includes('USCG_MTSA_33CFR101_SUBPART_F'));
    assert.ok(usScope.requiredRegimes.includes('USCG_MARSEC_DIRECTIVE_105_4'));
    // 500,000 * 2 = $1,000,000 (100000000 cents) + 41,812 * 10 = $418,120 (41812000 cents) = 141812000 cents
    assert.equal(usScope.financialExposure.totalExposureUsdCents, '141812000');
    assert.equal(usScope.financialExposure.totalExposureFormatted, '$1,418,120.00');

    const euScope = classifyPortTerminalScope({
      annualTeu: 300000,
      stsCraneCount: 4,
      portRegion: 'EU_NIS2_TENT_PORT',
      dailyBerthLossUsd: 200000,
      projectedOutageDays: 1,
    });
    assert.equal(euScope.tier, 'MTSA_TIER2_REGIONAL_TERMINAL');
    assert.equal(euScope.financialExposure.nis2StatutoryExposureUsdCents, '1080000000');
  });

  await t.test('09. Fleet overview KPIs & seeded USLAX (PASS) vs NLRTM (BLOCKED) gates', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: CYSO_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalTerminals, 2);
    assert.equal(ov.json.terminalsPassed, 1);
    assert.equal(ov.json.terminalsBlocked, 1);

    const g1 = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400/gate', { apiKey: CYSO_KEY });
    assert.equal(g1.status, 200);
    assert.equal(g1.json.decision, 'PASS');

    const g2 = await reqJson(baseUrl, 'GET', '/api/terminals/term_nlrtm_maasvlakte/gate', { apiKey: CYSO_KEY });
    assert.equal(g2.status, 200);
    assert.equal(g2.json.decision, 'BLOCKED');
    assert.ok(g2.json.blockers.length >= 3);
  });

  await t.test('10. Regional Port Liaison RBAC scoping isolates USCG_MTSA_PACIFIC from EU_NIS2_TENT_PORT', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: USCG_LIAISON_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalTerminals, 1);
    assert.equal(ov.json.terminals[0].id, 'term_uslax_pier400');

    const denied = await reqJson(baseUrl, 'GET', '/api/terminals/term_nlrtm_maasvlakte/gate', {
      apiKey: USCG_LIAISON_KEY,
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'REGION_FORBIDDEN');
  });

  await t.test('11. Auditor read-only RBAC blocks write operations with 403 FORBIDDEN', async () => {
    const denied = await reqJson(baseUrl, 'POST', '/api/terminals', {
      apiKey: AUDITOR_KEY,
      body: { name: 'Blocked Write', unLocode: 'USSAV', mtsaFacilityId: 'USCG-FSP-998877' },
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'FORBIDDEN');
  });

  await t.test('12. Prototype pollution payload rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const raw = '{"name":"Evil","__proto__":{"polluted":true}}';
    const res = await reqJson(baseUrl, 'POST', '/api/terminals', { apiKey: CYSO_KEY, rawBody: raw });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('13. Register new port terminal with 12 auto-provisioned controls & reject invalid IDs', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/terminals', {
      apiKey: ENG_KEY,
      body: { name: 'Bad Port', unLocode: 'XX999', mtsaFacilityId: 'USCG-FSP-112233' },
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.code, 'INVALID_UN_LOCODE');

    const created = await reqJson(baseUrl, 'POST', '/api/terminals', {
      apiKey: ENG_KEY,
      body: {
        name: 'Savannah Garden City Terminal',
        operatorName: 'Georgia Ports Authority',
        unLocode: 'USSAV',
        mtsaFacilityId: 'USCG-FSP-774411',
        portRegion: 'USCG_MTSA_GULF_ATLANTIC',
        annualTeu: 950000,
        stsCraneCount: 8,
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.terminal.unLocode, 'USSAV');
    assert.equal(created.json.gate.controlsTotal, 12);
    assert.equal(created.json.gate.decision, 'BLOCKED');
    ctx.savTerminalId = created.json.terminal.id;
  });

  await t.test('14. Control status transitions & invalid status rejection', async () => {
    const list = await reqJson(baseUrl, 'GET', `/api/controls?terminalId=${ctx.savTerminalId}`, { apiKey: ENG_KEY });
    assert.equal(list.status, 200);
    assert.equal(list.json.controls.length, 12);
    ctx.savControls = list.json.controls;

    const bad = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctx.savControls[0].id}`, {
      apiKey: ENG_KEY,
      body: { status: 'BOGUS_STATUS' },
    });
    assert.equal(bad.status, 400);

    // Pass all controls except PORT-DRILL-2 (to test compensating waiver later)
    for (const c of ctx.savControls) {
      if (c.code === 'PORT-DRILL-2') continue;
      const patch = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: ENG_KEY,
        body: { status: 'PASSED', evidenceNote: 'Verified by engineering' },
      });
      assert.equal(patch.status, 200);
      assert.equal(patch.json.control.status, 'PASSED');
    }
  });

  await t.test('15. Register restricted-OEM STS crane with active modem triggers MARSEC 105-4 finding', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/ot-assets', {
      apiKey: ENG_KEY,
      body: {
        terminalId: ctx.savTerminalId,
        name: '=HYPERLINK("http://evil") STS Crane #04 PLC',
        assetClass: 'STS_CRANE_PLC',
        vendorName: 'ZPMC Cranes',
        restrictedOemCrane: true,
        externalModemDisabled: false,
        remoteOemAccessAirGapped: false,
        itOtDmzSegmented: true,
        mfaEnforced: true,
        defaultVendorCredsRemoved: true,
        physicalEmergencyStopIsolated: true,
        signedFirmwareSha256: sha256Hex('sav-crane-04-fw'),
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.evaluation.compliant, false);
    assert.ok(res.json.evaluation.issues.some((i) => i.code === 'MARSEC_105_4_CRANE_MODEM_ACTIVE'));
    ctx.savAssetId = res.json.otAsset.id;
  });

  await t.test('16. Atomic pre-mutation rejection (409) on non-compliant crane approval preserves state', async () => {
    const rej = await reqJson(baseUrl, 'POST', `/api/ot-assets/${ctx.savAssetId}/approve`, {
      apiKey: CYSO_KEY,
      body: {
        esigPin: CYSO_PIN,
        signatureMeaning: 'CRANE_TOS_OT_ASSET_APPROVED',
        externalModemDisabled: true,
        // remoteOemAccessAirGapped still false -> must reject 409 without mutating externalModemDisabled!
      },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'OT_ASSET_NON_COMPLIANT');

    const check = await reqJson(baseUrl, 'GET', `/api/ot-assets?terminalId=${ctx.savTerminalId}`, { apiKey: CYSO_KEY });
    const asset = check.json.otAssets.find((a) => a.id === ctx.savAssetId);
    assert.equal(asset.externalModemDisabled, false, 'State must remain unchanged after 409 rejection');
    assert.equal(asset.approvalStatus, 'PENDING_REVIEW');
  });

  await t.test('17. Separation of Duties (SoD 409) prevents creator from self-approving own asset', async () => {
    const createByCyso = await reqJson(baseUrl, 'POST', '/api/ot-assets', {
      apiKey: CYSO_KEY,
      body: {
        terminalId: ctx.savTerminalId,
        name: 'Self-Created Gate OCR Server',
        assetClass: 'GATE_OCR_TWIC',
        vendorName: 'GateVision',
        restrictedOemCrane: false,
        externalModemDisabled: true,
        remoteOemAccessAirGapped: true,
        itOtDmzSegmented: true,
        mfaEnforced: true,
        defaultVendorCredsRemoved: true,
        signedFirmwareSha256: sha256Hex('gate-ocr-v2'),
      },
    });
    assert.equal(createByCyso.status, 201);
    ctx.cysoAssetId = createByCyso.json.otAsset.id;

    const selfApprove = await reqJson(baseUrl, 'POST', `/api/ot-assets/${ctx.cysoAssetId}/approve`, {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'CRANE_TOS_OT_ASSET_APPROVED' },
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SOD_VIOLATION');

    // OT Director approves cleanly instead
    const otherApprove = await reqJson(baseUrl, 'POST', `/api/ot-assets/${ctx.cysoAssetId}/approve`, {
      apiKey: OTDIR_KEY,
      body: { esigPin: OTDIR_PIN, signatureMeaning: 'CRANE_TOS_OT_ASSET_APPROVED' },
    });
    assert.equal(otherApprove.status, 200);
  });

  await t.test('18. Salted-scrypt 2FA e-Sig PIN & signatureMeaning validation', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/ot-assets/${ctx.savAssetId}/approve`, {
      apiKey: CYSO_KEY,
      body: {
        esigPin: '000000',
        signatureMeaning: 'CRANE_TOS_OT_ASSET_APPROVED',
        externalModemDisabled: true,
        remoteOemAccessAirGapped: true,
      },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

    const badMeaning = await reqJson(baseUrl, 'POST', `/api/ot-assets/${ctx.savAssetId}/approve`, {
      apiKey: CYSO_KEY,
      body: {
        esigPin: CYSO_PIN,
        signatureMeaning: 'WRONG_MEANING',
        externalModemDisabled: true,
        remoteOemAccessAirGapped: true,
      },
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('19. Dual-control OT asset approval seals Ed25519 PSAS1 & verifies offline', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/ot-assets/${ctx.savAssetId}/approve`, {
      apiKey: CYSO_KEY,
      body: {
        esigPin: CYSO_PIN,
        signatureMeaning: 'CRANE_TOS_OT_ASSET_APPROVED',
        externalModemDisabled: true,
        remoteOemAccessAirGapped: true,
      },
    });
    assert.equal(ok.status, 200);
    ctx.psasCert = ok.json.certificateToken;
    const v = verifyOtAssetCertificate(ctx.psasCert, ctx.initialJwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.assetId, ctx.savAssetId);
  });

  await t.test('20. Overdue semi-annual cyber drill (>180d) rejected atomically on audit approval', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/audits', {
      apiKey: ENG_KEY,
      body: {
        terminalId: ctx.savTerminalId,
        stage: 'SEMI_ANNUAL_MTSA_ASSESSMENT',
        title: 'Savannah Q4 MTSA Assessment',
        cysoDesignated: true,
        networkDiagramCurrent: true,
        kevPatchedWithin14Days: true,
        offlineImmutableBackupVerified: true,
        daysSinceLastCyberDrill: 210,
        unmitigatedCriticalCotpFindings: 0,
        goldenTosRecoverySha256: sha256Hex('sav-tos-golden'),
      },
    });
    assert.equal(created.status, 201);
    ctx.savAuditId = created.json.audit.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/audits/${ctx.savAuditId}/approve`, {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'MTSA_ASSESSMENT_DRILL_APPROVED' },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'AUDIT_NON_COMPLIANT');
  });

  await t.test('21. Dual-control approval of compliant MTSA assessment seals Ed25519 PSAU1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/audits/${ctx.savAuditId}/approve`, {
      apiKey: CYSO_KEY,
      body: {
        esigPin: CYSO_PIN,
        signatureMeaning: 'MTSA_ASSESSMENT_DRILL_APPROVED',
        daysSinceLastCyberDrill: 30,
      },
    });
    assert.equal(ok.status, 200);
    ctx.psauCert = ok.json.certificateToken;
    assert.equal(verifyComplianceAuditCertificate(ctx.psauCert, ctx.initialJwks).valid, true);
  });

  await t.test('22. CISA KEV >14d without compensating control or invalid ISO 6346 BIC rejected (409)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/change-patches', {
      apiKey: ENG_KEY,
      body: {
        terminalId: ctx.savTerminalId,
        changeType: 'CISA_KEV_PATCH',
        title: 'Crane PLC Edge VPN KEV Patch',
        cveId: 'CVE-2026-30911',
        severity: 'CRITICAL',
        patchAgeDays: 19,
        cysoAuthorized: true,
        cotpChangeTicketValid: true,
        mfaJumpHostRecorded: true,
        plcRollbackPlanVerified: true,
        compensatingControlDocumented: false,
        sampleContainerBic: 'MSKU9070329', // bad check digit!
      },
    });
    assert.equal(created.status, 201);
    ctx.savChangeId = created.json.changePatch.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/change-patches/${ctx.savChangeId}/approve`, {
      apiKey: OTDIR_KEY,
      body: { esigPin: OTDIR_PIN, signatureMeaning: 'TOS_CRANE_CHANGE_KEV_APPROVED' },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'CHANGE_PATCH_NON_COMPLIANT');
  });

  await t.test('23. Dual-control approval of compliant KEV patch seals Ed25519 PSCH1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/change-patches/${ctx.savChangeId}/approve`, {
      apiKey: OTDIR_KEY,
      body: {
        esigPin: OTDIR_PIN,
        signatureMeaning: 'TOS_CRANE_CHANGE_KEV_APPROVED',
        patchAgeDays: 9,
        sampleContainerBic: 'MSKU9070323',
      },
    });
    assert.equal(ok.status, 200);
    ctx.pschCert = ok.json.certificateToken;
    assert.equal(verifyChangePatchCertificate(ctx.pschCert, ctx.initialJwks).valid, true);
  });

  await t.test('24. Non-waivable statutory guard blocks waiving PORT-CRANE-1 and PORT-INC-1 (403)', async () => {
    for (const code of ['PORT-CRANE-1', 'PORT-INC-1']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: ENG_KEY,
        body: { terminalId: ctx.savTerminalId, controlCode: code, justification: 'Try bypass' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');
    }
  });

  await t.test('25. Time-boxed compensating waiver request + dual-control approval seals PSWA1', async () => {
    const reqWav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: ENG_KEY,
      body: {
        terminalId: ctx.savTerminalId,
        controlCode: 'PORT-DRILL-2',
        justification: 'Third-party assessor scheduled in 14 days',
        durationDays: 21,
      },
    });
    assert.equal(reqWav.status, 201);
    ctx.waiverId = reqWav.json.waiver.id;

    const appWav = await reqJson(baseUrl, 'POST', `/api/waivers/${ctx.waiverId}/approve`, {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'PORT_COMPENSATING_WAIVER_APPROVED' },
    });
    assert.equal(appWav.status, 200);
    ctx.pswaCert = appWav.json.certificateToken;
    assert.equal(verifyComplianceWaiverCertificate(ctx.pswaCert, ctx.initialJwks).valid, true);
  });

  await t.test('26. Approved waiver unblocks Savannah terminal gate to PASS', async () => {
    const g = await reqJson(baseUrl, 'GET', `/api/terminals/${ctx.savTerminalId}/gate`, { apiKey: CYSO_KEY });
    assert.equal(g.status, 200);
    assert.equal(g.json.decision, 'PASS');
    assert.equal(g.json.controlsPassed, 12);
  });

  await t.test('27. High-severity cyber incident immediately blocks terminal gate', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: ENG_KEY,
      body: {
        terminalId: ctx.savTerminalId,
        category: 'TOS_GATE_SPOOFING',
        severity: 'CRITICAL',
        title: '+CMD("calc") Suspicious TWIC Gate OCR Replay',
        marsecLevel: 'MARSEC_2',
        berthOperationsSafe: false,
      },
    });
    assert.equal(created.status, 201);
    ctx.savIncidentId = created.json.incident.id;

    const g = await reqJson(baseUrl, 'GET', `/api/terminals/${ctx.savTerminalId}/gate`, { apiKey: CYSO_KEY });
    assert.equal(g.json.decision, 'BLOCKED');
    assert.ok(g.json.blockers.some((b) => b.code === 'ACTIVE_PORT_CYBER_INCIDENT'));
  });

  await t.test('28. Incident closure blocked (409) before USCG NRC notification is recorded', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.savIncidentId}/close`, {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'NRC_CISA_PORT_INCIDENT_CLOSED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'NRC_NOTIFICATION_REQUIRED');
  });

  await t.test('29. Record NRC immediate & 24h CISA/NIS2 statutory filings', async () => {
    const n1 = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.savIncidentId}/notify`, {
      apiKey: CYSO_KEY,
      body: { channel: 'NRC_IMMEDIATE' },
    });
    assert.equal(n1.status, 200);
    assert.equal(n1.json.clocks.nrcStatus, 'NOTIFIED');

    const n2 = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.savIncidentId}/notify`, {
      apiKey: CYSO_KEY,
      body: { channel: 'CISA_NIS2_24H' },
    });
    assert.equal(n2.status, 200);
    assert.equal(n2.json.clocks.cisaNis24hStatus, 'NOTIFIED');
  });

  await t.test('30. Dual-control incident closure seals PSIN1 & restores terminal gate to PASS', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/incidents/${ctx.savIncidentId}/close`, {
      apiKey: CYSO_KEY,
      body: {
        esigPin: CYSO_PIN,
        signatureMeaning: 'NRC_CISA_PORT_INCIDENT_CLOSED',
        resolutionNotes: 'Isolated rogue OCR reader; berth safe',
      },
    });
    assert.equal(res.status, 200);
    ctx.psinCert = res.json.certificateToken;
    assert.equal(verifyIncidentClosureCertificate(ctx.psinCert, ctx.initialJwks).valid, true);

    const g = await reqJson(baseUrl, 'GET', `/api/terminals/${ctx.savTerminalId}/gate`, { apiKey: CYSO_KEY });
    assert.equal(g.json.decision, 'PASS');
  });

  await t.test('31. Restricted Crane OEM vendor approval blocked (409) without MARSEC 105-4 mitigation', async () => {
    const v = await reqJson(baseUrl, 'POST', '/api/crane-vendors', {
      apiKey: ENG_KEY,
      body: {
        terminalId: ctx.savTerminalId,
        vendorName: 'Restricted QuayCrane Co.',
        equipmentScope: 'STS Crane Drives',
        restrictedOemFlag: true,
        marsec1054Mitigated: false,
        sbomSha256: sha256Hex('vendor-sbom-01'),
      },
    });
    assert.equal(v.status, 201);
    ctx.savVendorId = v.json.craneVendor.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/crane-vendors/${ctx.savVendorId}/approve`, {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'CRANE_TOS_VENDOR_SBOM_APPROVED' },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'MARSEC_105_4_MITIGATION_REQUIRED');
  });

  await t.test('32. Dual-control Crane OEM approval with MARSEC 105-4 mitigation seals PSVN1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/crane-vendors/${ctx.savVendorId}/approve`, {
      apiKey: CYSO_KEY,
      body: {
        esigPin: CYSO_PIN,
        signatureMeaning: 'CRANE_TOS_VENDOR_SBOM_APPROVED',
        marsec1054Mitigated: true,
      },
    });
    assert.equal(ok.status, 200);
    ctx.psvnCert = ok.json.certificateToken;
    assert.equal(verifyCraneVendorCertificate(ctx.psvnCert, ctx.initialJwks).valid, true);
  });

  await t.test('33. Terminal certification rejected (409) when terminal is BLOCKED', async () => {
    const rej = await reqJson(baseUrl, 'POST', '/api/terminals/term_nlrtm_maasvlakte/certify', {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'MTSA_NIS2_TERMINAL_CERTIFIED' },
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.code, 'TERMINAL_GATE_NOT_PASSED');
  });

  await t.test('34. Terminal certification succeeds on PASS terminal & seals PSTM1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/terminals/${ctx.savTerminalId}/certify`, {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'MTSA_NIS2_TERMINAL_CERTIFIED' },
    });
    assert.equal(ok.status, 200);
    ctx.pstmCert = ok.json.certificateToken;
    assert.equal(verifyTerminalReadinessCertificate(ctx.pstmCert, ctx.initialJwks).valid, true);
  });

  await t.test('35. Dual-key Ed25519 JWKS rotation preserves verification of prior & new certificates', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: CYSO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    ctx.rotatedJwks = rot.json.jwks;

    // Prior cert still verifies with rotated dual-key JWKS
    assert.equal(verifyTerminalReadinessCertificate(ctx.pstmCert, ctx.rotatedJwks).valid, true);

    // Newly minted cert signs with new active kid
    const recert = await reqJson(baseUrl, 'POST', `/api/terminals/${ctx.savTerminalId}/certify`, {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'MTSA_NIS2_TERMINAL_CERTIFIED' },
    });
    assert.equal(recert.status, 200);
    assert.equal(recert.json.kid, rot.json.activeKid);
    assert.equal(verifyTerminalReadinessCertificate(recert.json.certificateToken, ctx.rotatedJwks).valid, true);
  });

  await t.test('36. Regional COTP Freeze transitions gate to FROZEN and lift restores PASS', async () => {
    const f1 = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CYSO_KEY,
      body: { scope: 'USCG_MTSA_GULF_ATLANTIC', active: true, reason: 'MARSEC Level 3 Hold' },
    });
    assert.equal(f1.status, 200);

    const gFrozen = await reqJson(baseUrl, 'GET', `/api/terminals/${ctx.savTerminalId}/gate`, { apiKey: CYSO_KEY });
    assert.equal(gFrozen.json.decision, 'FROZEN');

    const f2 = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CYSO_KEY,
      body: { scope: 'USCG_MTSA_GULF_ATLANTIC', active: false, reason: 'MARSEC Level 1 Restored' },
    });
    assert.equal(f2.status, 200);

    const gPass = await reqJson(baseUrl, 'GET', `/api/terminals/${ctx.savTerminalId}/gate`, { apiKey: CYSO_KEY });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('37. Signed Port Posture Radar seals PSPR1 & enforces 24-hour cooldown (429)', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CYSO_KEY, body: {} });
    assert.equal(r1.status, 200);
    ctx.psprCert = r1.json.radar.certificateToken;
    assert.equal(verifyPortRadarCertificate(ctx.psprCert, ctx.rotatedJwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CYSO_KEY, body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('38. 10-Year AES-256-GCM AAD SSI Vault store & decrypt round-trip', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: CYSO_KEY,
      body: {
        terminalId: ctx.savTerminalId,
        artifactType: 'MARSEC_105_4_INSPECTION',
        title: 'Savannah Crane PLC Air-Gap Inspection Photos & Hash Manifest',
        content: 'SSI-CONFIDENTIAL-MODEM-REMOVED-VERIFIED',
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.record.retentionMonths, 120);
    ctx.vaultDocId = stored.json.record.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CYSO_KEY, body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.content, 'SSI-CONFIDENTIAL-MODEM-REMOVED-VERIFIED');
  });

  await t.test('39. Vault KEK rotation rewraps DEKs while preserving decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: CYSO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CYSO_KEY, body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.kekId, rot.json.newKekId);
    assert.equal(dec.json.document.content, 'SSI-CONFIDENTIAL-MODEM-REMOVED-VERIFIED');
  });

  await t.test('40. Vault tamper detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const rec = app.store.getState().vault.records.find((r) => r.id === ctx.vaultDocId);
    const origCipher = rec.ciphertextHex;
    rec.ciphertextHex = (origCipher.startsWith('00') ? 'ff' : '00') + origCipher.slice(2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CYSO_KEY, body: {} });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');

    // Restore valid ciphertext
    rec.ciphertextHex = origCipher;
  });

  await t.test('41. Vault legal hold (409) & 10-year retention floor (409) block shredding', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, {
      apiKey: CYSO_KEY,
      body: { legalHold: true, reason: 'USCG COTP Inquiry' },
    });
    assert.equal(hold.status, 200);

    const s1 = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CYSO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(s1.status, 409);
    assert.equal(s1.json.code, 'VAULT_LEGAL_HOLD');

    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, {
      apiKey: CYSO_KEY,
      body: { legalHold: false },
    });

    const s2 = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CYSO_KEY,
      body: { overrideRetention: false },
    });
    assert.equal(s2.status, 409);
    assert.equal(s2.json.code, 'VAULT_RETENTION_ACTIVE');
  });

  await t.test('42. Vault cryptographic shred succeeds with override & subsequent decrypt returns 410', async () => {
    const s = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: CYSO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(s.status, 200);
    assert.equal(s.json.record.shredded, true);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: CYSO_KEY, body: {} });
    assert.equal(dec.status, 410);
    assert.equal(dec.json.code, 'VAULT_SHREDDED');
  });

  await t.test('43. External COTP Inspector Portal login (PSXP1), zero-leakage dossier & bad PIN rejection', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'COTP-USLAX-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'COTP-USLAX-2026', pin: '331909' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('PSXP1.'));
    ctx.cotpToken = ok.json.token;
    ctx.cotpJti = ok.json.jti;

    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.cotpToken });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.terminal.id, 'term_uslax_pier400');
    assert.equal(dos.json.gate.decision, 'PASS');
  });

  await t.test('44. External Crane-OEM Portal submission blocks USLAX gate until CySO approves (PSVN1)', async () => {
    const oemLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'OEM-CRANE-2026', pin: '441908' },
    });
    assert.equal(oemLogin.status, 200);

    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      portalToken: oemLogin.json.token,
      body: {
        vendorName: 'Pacific Crane Retrofits',
        equipmentScope: 'Crane PLC Firmware Patch v4.13',
        sbomSha256: sha256Hex('pacific-crane-sbom-4.13'),
        restrictedOemFlag: false,
        marsec1054Mitigated: true,
      },
    });
    assert.equal(sub.status, 201);
    const vendorId = sub.json.vendor.id;

    const blockedGate = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400/gate', { apiKey: CYSO_KEY });
    assert.equal(blockedGate.json.decision, 'BLOCKED');
    assert.ok(blockedGate.json.blockers.some((b) => b.code === 'CRANE_VENDOR_UNAPPROVED'));

    const approved = await reqJson(baseUrl, 'POST', `/api/crane-vendors/${vendorId}/approve`, {
      apiKey: CYSO_KEY,
      body: { esigPin: CYSO_PIN, signatureMeaning: 'CRANE_TOS_VENDOR_SBOM_APPROVED' },
    });
    assert.equal(approved.status, 200);

    const restoredGate = await reqJson(baseUrl, 'GET', '/api/terminals/term_uslax_pier400/gate', { apiKey: CYSO_KEY });
    assert.equal(restoredGate.json.decision, 'PASS');
  });

  await t.test('45. Portal role isolation blocks USCG_COTP_INSPECTOR from OEM SBOM submission (403)', async () => {
    const denied = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      portalToken: ctx.cotpToken,
      body: { vendorName: 'Unauthorized', equipmentScope: 'None' },
    });
    assert.equal(denied.status, 403);
  });

  await t.test('46. Instant Portal invite & JTI revocation immediately invalidates session (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal-invites/inv_cotp_uslax/revoke', {
      apiKey: CYSO_KEY,
      body: { jti: ctx.cotpJti },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.invite.status, 'REVOKED');

    const denied = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { portalToken: ctx.cotpToken });
    assert.equal(denied.status, 401);
  });

  await t.test('47. Hardened SSRF webhook defense blocks private, metadata & obfuscated IPs', async () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'http://169.254.169.254/latest/meta-data',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://user:pass@example.com/hook',
      'http://metadata.google.internal/computeMetadata',
    ];
    for (const url of blockedUrls) {
      const res = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: CYSO_KEY,
        body: { name: 'SSRF Attempt', url },
      });
      assert.equal(res.status, 400, `Expected 400 SSRF_BLOCKED for ${url}`);
      assert.equal(res.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('48. Live dual-secret HMAC-SHA256 webhook delivery, rotation, middleware & replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/webhook`;

    try {
      const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: CYSO_KEY,
        body: { name: 'COTP SIEM Receiver', url: hookUrl, events: ['*'] },
      });
      assert.equal(created.status, 201);
      const hookId = created.json.webhook.id;
      const oldSecret = created.json.webhook.secret;

      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${hookId}/rotate`, { apiKey: CYSO_KEY, body: {} });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.webhook.secret;

      // Trigger webhook via terminal certification
      await reqJson(baseUrl, 'POST', '/api/terminals/term_uslax_pier400/certify', {
        apiKey: CYSO_KEY,
        body: { esigPin: CYSO_PIN, signatureMeaning: 'MTSA_NIS2_TERMINAL_CERTIFIED' },
      });

      assert.ok(received.length >= 1);
      const latest = received[received.length - 1];
      assert.ok(latest.headers['x-portsecforge-signature'].includes(','));

      // Verify middleware accepts both old & new secret and rejects wrong secret
      const mwOk = portSecForgeWebhookMiddleware({ secrets: [oldSecret] });
      let nextCalled = false;
      mwOk({ rawBody: latest.rawBody, headers: latest.headers }, { status: () => ({ json: () => {} }) }, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, true);

      const mwNew = portSecForgeWebhookMiddleware({ secrets: [newSecret] });
      let newCalled = false;
      mwNew({ rawBody: latest.rawBody, headers: latest.headers }, { status: () => ({ json: () => {} }) }, () => {
        newCalled = true;
      });
      assert.equal(newCalled, true);

      let rejectedStatus = 0;
      const mwBad = portSecForgeWebhookMiddleware({ secret: 'whsec_wrong' });
      mwBad(
        { rawBody: latest.rawBody, headers: latest.headers },
        {
          status: (s) => ({
            json: () => {
              rejectedStatus = s;
            },
          }),
        },
        () => {}
      );
      assert.equal(rejectedStatus, 401);

      // Replay delivery
      const listWh = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: CYSO_KEY });
      const deliveryId = listWh.json.deliveries[0].id;
      const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, {
        apiKey: CYSO_KEY,
        body: {},
      });
      assert.equal(rep.status, 200);
      assert.equal(rep.json.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('49. Real-time Server-Sent Events (/api/events) streams connected & live events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': CYSO_KEY },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    const chunk = Buffer.from(first.value).toString('utf8');
    assert.match(chunk, /event: connected/);
    controller.abort();
  });

  await t.test('50. Raw UTF-8 BOM & OWASP formula-injection neutralization in CSV exports', async () => {
    const assetsCsv = await reqJson(baseUrl, 'GET', '/api/exports/ot-assets.csv', { apiKey: CYSO_KEY });
    assert.equal(assetsCsv.status, 200);
    assert.equal(assetsCsv.buf[0], 0xef);
    assert.equal(assetsCsv.buf[1], 0xbb);
    assert.equal(assetsCsv.buf[2], 0xbf);
    assert.match(assetsCsv.text, /'=HYPERLINK/);

    const incCsv = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: CYSO_KEY });
    assert.equal(incCsv.status, 200);
    assert.equal(incCsv.buf[0], 0xef);
    assert.equal(incCsv.buf[1], 0xbb);
    assert.equal(incCsv.buf[2], 0xbf);
    assert.match(incCsv.text, /'\+CMD/);
  });

  await t.test('51. Regulatory JSON dossier & XSS-escaped printable A4 HTML dossier', async () => {
    const dos = await reqJson(baseUrl, 'GET', `/api/terminals/${ctx.savTerminalId}/dossier`, { apiKey: CYSO_KEY });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.schema, 'portsecforge.mtsa-marsec-nis2-dossier/v1');
    assert.equal(dos.json.auditChainVerification.valid, true);

    const html = await reqJson(baseUrl, 'GET', `/api/terminals/${ctx.savTerminalId}/dossier.html`, {
      apiKey: CYSO_KEY,
    });
    assert.equal(html.status, 200);
    assert.match(html.text, /PortSecForge — USCG MTSA/);
    assert.ok(!html.text.includes('<script>'));
  });

  await t.test('52. Official SDK client & all 8 offline Ed25519 certificate verifiers', async () => {
    const client = new PortSecForgeClient({ baseUrl, apiKey: CYSO_KEY });
    const h = await client.health();
    assert.equal(h.ok, true);
    const jwks = await client.getJwks();
    assert.equal(verifyTerminalReadinessCertificate(ctx.pstmCert, jwks).valid, true);
    assert.equal(verifyOtAssetCertificate(ctx.psasCert, jwks).valid, true);
    assert.equal(verifyComplianceAuditCertificate(ctx.psauCert, jwks).valid, true);
    assert.equal(verifyChangePatchCertificate(ctx.pschCert, jwks).valid, true);
    assert.equal(verifyIncidentClosureCertificate(ctx.psinCert, jwks).valid, true);
    assert.equal(verifyCraneVendorCertificate(ctx.psvnCert, jwks).valid, true);
    assert.equal(verifyComplianceWaiverCertificate(ctx.pswaCert, jwks).valid, true);
    assert.equal(verifyPortRadarCertificate(ctx.psprCert, jwks).valid, true);
    assert.equal(verifyTerminalReadinessCertificate(ctx.psasCert, jwks).valid, false); // prefix mismatch
  });

  await t.test('53. Express requirePortTerminalCleared middleware returns 200 PASS, 451 BLOCKED, 423 FROZEN', async () => {
    const mw = requirePortTerminalCleared({ baseUrl, apiKey: CYSO_KEY });

    let passCalled = false;
    await mw(
      { params: { terminalId: 'term_uslax_pier400' } },
      { status: () => ({ json: () => {} }) },
      () => {
        passCalled = true;
      }
    );
    assert.equal(passCalled, true);

    let blockedStatus = 0;
    await mw(
      { params: { terminalId: 'term_nlrtm_maasvlakte' } },
      {
        status: (s) => ({
          json: () => {
            blockedStatus = s;
          },
        }),
      },
      () => {}
    );
    assert.equal(blockedStatus, 451);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CYSO_KEY,
      body: { scope: 'USCG_MTSA_PACIFIC', active: true, reason: 'COTP Test Freeze' },
    });
    let frozenStatus = 0;
    await mw(
      { params: { terminalId: 'term_uslax_pier400' } },
      {
        status: (s) => ({
          json: () => {
            frozenStatus = s;
          },
        }),
      },
      () => {}
    );
    assert.equal(frozenStatus, 423);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CYSO_KEY,
      body: { scope: 'USCG_MTSA_PACIFIC', active: false },
    });
  });

  await t.test('54. Official Async CLI offline validators exit 0 on valid & 1 on invalid', async () => {
    const lOk = await runCli(['validate-locode', 'USLAX']);
    assert.equal(lOk.code, 0);
    const lBad = await runCli(['validate-locode', 'XX999']);
    assert.equal(lBad.code, 1);

    const fOk = await runCli(['validate-facility', 'USCG-FSP-048219']);
    assert.equal(fOk.code, 0);
    const fBad = await runCli(['validate-facility', 'BAD-ID']);
    assert.equal(fBad.code, 1);

    const cOk = await runCli(['validate-container', 'CSQU3054383']);
    assert.equal(cOk.code, 0);
    const cBad = await runCli(['validate-container', 'CSQU3054389']);
    assert.equal(cBad.code, 1);
  });

  await t.test('55. Official Async CLI gate command exits 0 on PASS & 2 on BLOCKED', async () => {
    const passRes = await runCli(['gate', 'term_uslax_pier400', '--url', baseUrl, '--api-key', CYSO_KEY]);
    assert.equal(passRes.code, 0);

    const blockRes = await runCli(['gate', 'term_nlrtm_maasvlakte', '--url', baseUrl, '--api-key', CYSO_KEY]);
    assert.equal(blockRes.code, 2);
  });

  await t.test('56. Official Async CLI dossier --out & verify-cert round-trip', async () => {
    const outFile = path.join(tmpDir, 'dossier.json');
    const dosRes = await runCli([
      'dossier',
      'term_uslax_pier400',
      '--url',
      baseUrl,
      '--api-key',
      CYSO_KEY,
      '--out',
      outFile,
    ]);
    assert.equal(dosRes.code, 0);
    assert.ok(fs.existsSync(outFile));

    const verRes = await runCli([
      'verify-cert',
      '--token',
      ctx.pstmCert,
      '--prefix',
      'PSTM1',
      '--url',
      baseUrl,
    ]);
    assert.equal(verRes.code, 0);
    assert.equal(JSON.parse(verRes.stdout).valid, true);
  });

  await t.test('57. Strict CSP & DOM hygiene static audit across public/', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const f of ['app.js', 'portal.js', 'widget.js']) {
      const code = fs.readFileSync(path.join(pubDir, f), 'utf8');
      assert.ok(!code.includes('.innerHTML'), `${f} must not use .innerHTML`);
      assert.ok(!code.includes('eval('), `${f} must not use eval()`);
    }
    for (const h of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(pubDir, h), 'utf8');
      assert.ok(!/\bonclick\s*=/i.test(html), `${h} must not contain inline onclick`);
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), `${h} must not contain inline <script> blocks`);
    }
  });

  await t.test('58. 100% UI-to-API route parity check between public/*.js and src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiSrc =
      fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(__dirname, '..', 'public', 'widget.js'), 'utf8');

    const matches = [...uiSrc.matchAll(/['"`](\/api\/[a-z0-9/_${}-]+(?:\.html|\.csv)?)['"`]/gi)].map((m) => m[1]);
    assert.ok(matches.length >= 10, 'Expected UI API route calls');
    for (const route of matches) {
      const staticPrefix = route.split('${')[0].replace(/\/$/, '');
      assert.ok(
        serverSrc.includes(staticPrefix) || serverSrc.includes(staticPrefix.replace(/\//g, '\\/')),
        `Server missing UI route prefix: ${staticPrefix}`
      );
    }
  });

  await t.test('59. Tamper-evident SHA-256 audit ledger verifies intact & detects tampering', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/audit-log', { apiKey: ADMIN_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.verification.valid, true);
    assert.ok(res.json.verification.count >= 15);

    const cloned = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    cloned[0].summary = 'TAMPERED_ENTRY';
    assert.equal(verifyAuditChain(cloned).valid, false);
  });

  await t.test('60. AtomicStore cold-restart persistence preserves terminals, certs & audit chain', async () => {
    await app.close();
    const app2 = createPortSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
    const { url: url2 } = await app2.listen(0);
    try {
      const ov = await reqJson(url2, 'GET', '/api/overview', { apiKey: CYSO_KEY });
      assert.equal(ov.status, 200);
      assert.equal(ov.json.totalTerminals, 3); // USLAX, NLRTM, USSAV
      const savGate = await reqJson(url2, 'GET', `/api/terminals/${ctx.savTerminalId}/gate`, { apiKey: CYSO_KEY });
      assert.equal(savGate.status, 200);
      assert.equal(savGate.json.decision, 'PASS');
      const audit = await reqJson(url2, 'GET', '/api/audit-log', { apiKey: CYSO_KEY });
      assert.equal(audit.json.verification.valid, true);
    } finally {
      await app2.close();
    }
  });
});
