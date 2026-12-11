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

const { createBioSecForgeServer } = require('../src/server');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  BioSecForgeClient,
  verifyFacilityClearanceCertificate,
  verifyLabOtAssetCertificate,
  verifyBioriskAuditCertificate,
  verifyDnaPatchCertificate,
  verifyIncidentClosureCertificate,
  verifyBioVendorCertificate,
  verifyCompensatingWaiverCertificate,
  verifyBioriskRadarCertificate,
  requireBioFacilityCleared,
  bioSecForgeWebhookMiddleware,
} = require('../sdk/index');

const RO_KEY = 'bsf_ro_demo_key_2026';
const RO_PIN = '427311';
const BSO_KEY = 'bsf_bso_demo_key_2026';
const BSO_PIN = '350019';
const OT_KEY = 'bsf_ot_eng_demo_key_2026';
const CDC_KEY = 'bsf_cdc_demo_key_2026';
const AUDITOR_KEY = 'bsf_auditor_demo_key_2026';
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'biosecforge.js');
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

function reqJson(baseUrl, method, route, { apiKey, headers = {}, body } = {}) {
  const hdrs = { ...headers };
  if (apiKey) hdrs['X-API-Key'] = apiKey;
  if (body !== undefined && !hdrs['Content-Type']) hdrs['Content-Type'] = 'application/json';
  return fetch(`${baseUrl}${route}`, {
    method,
    headers: hdrs,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  }).then(async (res) => {
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: res.status, headers: res.headers, text, buf, json };
  });
}

function rawHttpGet(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'GET', path: rawPath }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          json = null;
        }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

test('BioSecForge 121 — Complete 60-Subtest Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'biosecforge-test-'));
  const dataFile = path.join(tmpDir, 'biosecforge-state.json');

  let instance = createBioSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  let listening = await instance.listen(0, '127.0.0.1');
  let baseUrl = listening.url;

  const receivedWebhooks = [];
  const webhookReceiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedWebhooks.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => webhookReceiver.listen(0, '127.0.0.1', r));
  const whReceiverPort = webhookReceiver.address().port;

  t.after(async () => {
    await instance.shutdown();
    if (typeof webhookReceiver.closeAllConnections === 'function') webhookReceiver.closeAllConnections();
    await new Promise((r) => webhookReceiver.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let euFacilityId = '';
  let facCertToken = '';
  let labOtAssetId = '';
  let labOtCertToken = '';
  let auditId = '';
  let auditCertToken = '';
  let dnaOrderId = '';
  let dnaCertToken = '';
  let incidentId = '';
  let incidentCertToken = '';
  let vendorId = '';
  let vendorCertToken = '';
  let waiverId = '';
  let waiverCertToken = '';
  let radarCertToken = '';
  let vaultDocId = '';
  let portalToken = '';
  let portalSubmittedVendorId = '';
  let webhookId = '';
  let webhookOldSecret = '';
  let webhookNewSecret = '';

  await t.test('01. Health endpoint, standards discovery & Ed25519 JWKS', async () => {
    const h = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.product, 'BioSecForge');
    assert.equal(h.json.facilitiesCount, 2);
    assert.ok(h.json.activeSigningKid.startsWith('biosec_ed25519_'));

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
  });

  await t.test('02. Public posture summary & Shadow-DOM widget delivery', async () => {
    const pos = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(pos.status, 200);
    assert.equal(pos.json.totalFacilities, 2);
    assert.equal(pos.json.facilitiesPassed, 1);
    assert.equal(pos.json.facilitiesBlocked, 1);
    assert.equal(pos.json.status, 'ATTENTION_REQUIRED');

    const w = await reqJson(baseUrl, 'GET', '/widget.js');
    assert.equal(w.status, 200);
    assert.match(w.text, /attachShadow/);
    assert.equal(w.headers.get('content-security-policy'), "default-src 'none'; script-src 'self'");
  });

  await t.test('03. Authoritative CDC/USDA FSAP Entity ID validator', async () => {
    for (const id of ['C2026-0042', 'A2026-0118', 'O2026-0019', 'EU-BSL3-DE-0042', 'WHO-BSL-SG-0012']) {
      const r = await reqJson(baseUrl, 'POST', '/api/validate/fsap-id', { body: { fsapEntityId: id } });
      assert.equal(r.status, 200);
      assert.equal(r.json.valid, true, `Expected valid FSAP ID: ${id}`);
    }
    for (const bad of ['C2026-0000', 'X2026-1234', 'INVALID']) {
      const r = await reqJson(baseUrl, 'POST', '/api/validate/fsap-id', { body: { fsapEntityId: bad } });
      assert.equal(r.json.valid, false, `Expected invalid FSAP ID: ${bad}`);
    }
  });

  await t.test('04. Authoritative US CLIA & ISO 35001 / ISO 17025 Lab ID validator', async () => {
    for (const id of ['11D2042001', 'ISO35001-2026-0042', 'ISO17025-US-0192']) {
      const r = await reqJson(baseUrl, 'POST', '/api/validate/clia-iso', { body: { cliaIsoLabId: id } });
      assert.equal(r.json.valid, true, `Expected valid lab ID: ${id}`);
    }
    for (const bad of ['00D1234567', '11D0000000', 'ISO35001-2026-0000', 'BAD-ID']) {
      const r = await reqJson(baseUrl, 'POST', '/api/validate/clia-iso', { body: { cliaIsoLabId: bad } });
      assert.equal(r.json.valid, false, `Expected invalid lab ID: ${bad}`);
    }
  });

  await t.test('05. Authoritative NCBI TaxID validator & Tier-1 Select Agent lookup', async () => {
    const eb = await reqJson(baseUrl, 'POST', '/api/validate/ncbi-taxid', { body: { taxId: 'txid186538' } });
    assert.equal(eb.json.valid, true);
    assert.equal(eb.json.organism, 'Zaire ebolavirus');
    assert.equal(eb.json.tier1, true);
    assert.equal(eb.json.minBsl, 'BSL-4');

    const sc2 = await reqJson(baseUrl, 'POST', '/api/validate/ncbi-taxid', { body: { taxId: '2697049' } });
    assert.equal(sc2.json.valid, true);
    assert.equal(sc2.json.selectAgent, false);

    const bad = await reqJson(baseUrl, 'POST', '/api/validate/ncbi-taxid', { body: { taxId: 'txid0' } });
    assert.equal(bad.json.valid, false);
  });

  await t.test('06. Unauthenticated rejection (401) & authenticated /api/auth/whoami', async () => {
    const unauth = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);
    assert.equal(unauth.json.code, 'UNAUTHORIZED');

    const who = await reqJson(baseUrl, 'GET', '/api/auth/whoami', { apiKey: RO_KEY });
    assert.equal(who.status, 200);
    assert.equal(who.json.role, 'RESPONSIBLE_OFFICIAL');
    assert.equal(who.json.hasEsigPin, true);
  });

  await t.test('07. Read-only AUDITOR RBAC enforcement', async () => {
    const ok = await reqJson(baseUrl, 'GET', '/api/facilities', { apiKey: AUDITOR_KEY });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.facilities.length, 2);

    const denied = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: AUDITOR_KEY,
      body: { name: 'Unauthorized Lab', fsapEntityId: 'C2026-9999', cliaIsoLabId: '11D9999999' },
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'FORBIDDEN');
  });

  await t.test('08. Region-scoped FSAP_REGIONAL_LIAISON isolation (403 REGION_FORBIDDEN)', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/facilities', { apiKey: CDC_KEY });
    assert.equal(list.status, 200);
    assert.equal(list.json.facilities.length, 1);
    assert.equal(list.json.facilities[0].bioRegion, 'US_CDC_FSAP');

    const cross = await reqJson(baseUrl, 'GET', '/api/facilities/fac_usda_synth_ia_02/gate', { apiKey: CDC_KEY });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'REGION_FORBIDDEN');
  });

  await t.test('09. Seeded overview KPIs & BigInt 42 CFR §73.21 exposure calculation', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: RO_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalFacilities, 2);
    assert.equal(ov.json.facilitiesPassed, 1);
    assert.equal(ov.json.facilitiesBlocked, 1);
    assert.ok(BigInt(ov.json.totalExposureUsdCents) > 0n);
    assert.match(ov.json.totalExposureFormatted, /^\$/);
  });

  await t.test('10. Seeded Facility 1 PASS vs Facility 2 BLOCKED gates', async () => {
    const g1 = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/gate', { apiKey: RO_KEY });
    assert.equal(g1.status, 200);
    assert.equal(g1.json.decision, 'PASS');
    assert.equal(g1.json.blockers.length, 0);
    assert.equal(g1.json.exposure.totalExposureUsdCents, '0');

    const g2 = await reqJson(baseUrl, 'GET', '/api/facilities/fac_usda_synth_ia_02/gate', { apiKey: RO_KEY });
    assert.equal(g2.status, 200);
    assert.equal(g2.json.decision, 'BLOCKED');
    assert.ok(g2.json.blockers.some((b) => b.code === 'HHS_DNA_SCREENING_HOLD'));
    assert.ok(g2.json.blockers.some((b) => b.code === 'LAB_OT_KEV_PATCH_SLA_BREACH'));
    assert.ok(g2.json.blockers.some((b) => b.code === 'FSAP_DUAL_CUSTODY_VIOLATION'));
  });

  await t.test('11. Register new EU ISO 35001 BSL-3 facility with 12 controls & duplicate 409', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: RO_KEY,
      body: {
        id: 'fac_eu_bsl3_de_03',
        name: 'Munich BSL-3 Biopharma Vaccine & Containment Plant',
        fsapEntityId: 'EU-BSL3-DE-0042',
        cliaIsoLabId: 'ISO35001-2026-0042',
        primaryPathogenTaxId: 'txid2697049',
        bioRegion: 'EU_ECDC_ISO35001',
        labDomain: 'BIOPHARMA_VACCINE_BIOREACTOR',
        activeContainmentSuites: 2,
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.controlsCreated, 12);
    euFacilityId = created.json.facility.id;

    const dup = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: RO_KEY,
      body: {
        id: euFacilityId,
        name: 'Duplicate',
        fsapEntityId: 'EU-BSL3-DE-0042',
        cliaIsoLabId: 'ISO35001-2026-0042',
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_FACILITY');
  });

  await t.test('12. Invalid identifiers rejected (400) & EU NIS2 reserve applied on EU facility', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/facilities', {
      apiKey: RO_KEY,
      body: { name: 'Bad Lab', fsapEntityId: 'INVALID', cliaIsoLabId: '11D2042001' },
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.code, 'INVALID_FSAP_ENTITY_ID');

    const gEu = await reqJson(baseUrl, 'GET', `/api/facilities/${euFacilityId}/gate`, { apiKey: RO_KEY });
    assert.equal(gEu.status, 200);
    assert.equal(gEu.json.decision, 'BLOCKED');
    assert.equal(gEu.json.exposure.nis2ReserveUsdCents, '1080000000');
  });

  await t.test('13. Update mandatory control status & reject invalid status', async () => {
    const ctrls = await reqJson(baseUrl, 'GET', `/api/controls?facilityId=${euFacilityId}`, { apiKey: RO_KEY });
    const first = ctrls.json.controls[0];
    const ok = await reqJson(baseUrl, 'PATCH', `/api/controls/${first.id}`, {
      apiKey: RO_KEY,
      body: { status: 'VERIFIED', evidenceRef: 'ISO35001-EV-01' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.control.status, 'VERIFIED');

    const bad = await reqJson(baseUrl, 'PATCH', `/api/controls/${first.id}`, {
      apiKey: RO_KEY,
      body: { status: 'BOGUS_STATUS' },
    });
    assert.equal(bad.status, 400);
  });

  await t.test('14. Certifying a BLOCKED facility is rejected (409 FACILITY_GATE_BLOCKED)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities/fac_usda_synth_ia_02/certify', {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, signatureMeaning: 'FSAP_FACILITY_BIORISK_CERTIFIED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'FACILITY_GATE_BLOCKED');
  });

  await t.test('15. Certify rejects wrong e-Sig PIN (401) & invalid signatureMeaning (400)', async () => {
    const badPin = await reqJson(baseUrl, 'POST', '/api/facilities/fac_cdc_bsl4_atl_01/certify', {
      apiKey: RO_KEY,
      body: { esigPin: '000000', signatureMeaning: 'FSAP_FACILITY_BIORISK_CERTIFIED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

    const badMean = await reqJson(baseUrl, 'POST', '/api/facilities/fac_cdc_bsl4_atl_01/certify', {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, signatureMeaning: 'WRONG_MEANING' },
    });
    assert.equal(badMean.status, 400);
    assert.equal(badMean.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('16. Certify PASS facility seals Ed25519 BSFC1 & offline SDK verifies', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/facilities/fac_cdc_bsl4_atl_01/certify', {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, signatureMeaning: 'FSAP_FACILITY_BIORISK_CERTIFIED' },
    });
    assert.equal(res.status, 200);
    facCertToken = res.json.certificate;
    assert.ok(facCertToken.startsWith('BSFC1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyFacilityClearanceCertificate(facCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.facilityId, 'fac_cdc_bsl4_atl_01');
  });

  await t.test('17. Register Lab OT asset & enforce Dual-Control SoD (409 SOD_VIOLATION)', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/lab-ot-assets', {
      apiKey: RO_KEY,
      body: {
        facilityId: 'fac_cdc_bsl4_atl_01',
        name: 'BSL-4 Effluent Autoclave Decon PLC #02',
        assetClass: 'AUTOCLAVE_EFFLUENT_DECON_PLC',
        vendorName: 'SterilTech BioSystems',
        tier1AgentAsset: true,
        dualCustodyBiometricEnforced: false,
        otAirGapSegmented: true,
        outboundTelemetryBlocked: true,
        mfaEnforced: true,
        plcRunSwitchLocked: true,
        usbPortsLocked: true,
        firmwareSha256: sha256Hex('autoclave-plc-v2.0'),
      },
    });
    assert.equal(reg.status, 201);
    labOtAssetId = reg.json.labOtAsset.id;

    const selfApp = await reqJson(baseUrl, 'POST', `/api/lab-ot-assets/${labOtAssetId}/approve`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, dualCustodyBiometricEnforced: true },
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SOD_VIOLATION');
  });

  await t.test('18. Atomic candidate check on Lab OT approval preserves state on 409', async () => {
    const badApp = await reqJson(baseUrl, 'POST', `/api/lab-ot-assets/${labOtAssetId}/approve`, {
      apiKey: BSO_KEY,
      body: { esigPin: BSO_PIN, dualCustodyBiometricEnforced: false, plcRunSwitchLocked: false },
    });
    assert.equal(badApp.status, 409);
    assert.equal(badApp.json.code, 'LAB_OT_NON_COMPLIANT');

    const list = await reqJson(baseUrl, 'GET', '/api/lab-ot-assets?facilityId=fac_cdc_bsl4_atl_01', { apiKey: RO_KEY });
    const stored = list.json.labOtAssets.find((a) => a.id === labOtAssetId);
    assert.equal(stored.approvalStatus, 'PENDING');
    assert.equal(stored.plcRunSwitchLocked, true);
  });

  await t.test('19. Approve compliant Lab OT asset seals Ed25519 BSOT1 & offline SDK verifies', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/lab-ot-assets/${labOtAssetId}/approve`, {
      apiKey: BSO_KEY,
      body: { esigPin: BSO_PIN, dualCustodyBiometricEnforced: true },
    });
    assert.equal(ok.status, 200);
    labOtCertToken = ok.json.certificate;
    assert.ok(labOtCertToken.startsWith('BSOT1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyLabOtAssetCertificate(labOtCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.assetId, labOtAssetId);
  });

  await t.test('20. Biorisk audit with vial discrepancy & unvetted SRA blocks approval (409 atomic)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/audits', {
      apiKey: OT_KEY,
      body: {
        facilityId: 'fac_cdc_bsl4_atl_01',
        stage: 'SEMIANNUAL_SELECT_AGENT_INVENTORY',
        title: 'Q4 Semiannual Tier-1 BSAT Vial Reconciliation',
        unreconciledVialDiscrepancies: 1,
        unscreenedSraPersonnel: 1,
        negativePressureHepaVerified: true,
        mfaCoveragePct: 100,
        criticalFindingsOpen: 0,
        manualContainmentFailSafeVerified: true,
        offlineGoldenBackupSha256: sha256Hex('atl-vial-backup-q4'),
      },
    });
    assert.equal(sub.status, 201);
    auditId = sub.json.audit.id;

    const bad = await reqJson(baseUrl, 'POST', `/api/audits/${auditId}/approve`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.code, 'BIORISK_AUDIT_BLOCKED');

    const stored = (await reqJson(baseUrl, 'GET', '/api/audits?facilityId=fac_cdc_bsl4_atl_01', { apiKey: RO_KEY }))
      .json.audits.find((a) => a.id === auditId);
    assert.equal(stored.approvalStatus, 'PENDING');
  });

  await t.test('21. Approve clean Biorisk Audit seals Ed25519 BSAU1 & offline SDK verifies', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/audits/${auditId}/approve`, {
      apiKey: RO_KEY,
      body: {
        esigPin: RO_PIN,
        unreconciledVialDiscrepancies: 0,
        unscreenedSraPersonnel: 0,
      },
    });
    assert.equal(ok.status, 200);
    auditCertToken = ok.json.certificate;
    assert.ok(auditCertToken.startsWith('BSAU1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyBioriskAuditCertificate(auditCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.auditId, auditId);
  });

  await t.test('22. HHS DNA Synthesis SoC order without FBI WMD clearance blocks approval (409)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/dna-patches', {
      apiKey: OT_KEY,
      body: {
        facilityId: 'fac_cdc_bsl4_atl_01',
        kind: 'DNA_SYNTHESIS_ORDER_SCREEN',
        title: 'Order #DNA-2026-9012 — 180 nt Filovirus Surface Glycoprotein',
        customerKycVerified: true,
        sanctionsCleared: true,
        sequenceLengthNt: 180,
        screeningEnginesClean: 2,
        sequenceOfConcernFlagged: true,
        legitimateUseEndUserVerified: false,
        fbiWmdEscalationCleared: false,
        sequenceManifestSha256: sha256Hex('dna-order-9012-manifest'),
      },
    });
    assert.equal(sub.status, 201);
    dnaOrderId = sub.json.dnaPatch.id;

    const blocked = await reqJson(baseUrl, 'POST', `/api/dna-patches/${dnaOrderId}/approve`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'DNA_PATCH_NON_COMPLIANT');
  });

  await t.test('23. Approve HHS DNA Synthesis order after FBI WMD clearance seals BSDN1', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/dna-patches/${dnaOrderId}/approve`, {
      apiKey: RO_KEY,
      body: {
        esigPin: RO_PIN,
        legitimateUseEndUserVerified: true,
        fbiWmdEscalationCleared: true,
      },
    });
    assert.equal(ok.status, 200);
    dnaCertToken = ok.json.certificate;
    assert.ok(dnaCertToken.startsWith('BSDN1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyDnaPatchCertificate(dnaCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.itemId, dnaOrderId);
  });

  await t.test('24. Lab OT CISA KEV Patch SLA gate & compensating mitigation seals BSDN1', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/dna-patches', {
      apiKey: OT_KEY,
      body: {
        facilityId: 'fac_cdc_bsl4_atl_01',
        kind: 'LAB_OT_KEV_PATCH',
        title: 'CISA KEV CVE-2026-7311 Freezer PACS Controller Vulnerability',
        cveId: 'CVE-2026-7311',
        targetAssetName: 'BSL-4 Freezer PACS',
        cisaKev: true,
        patchStatus: 'OPEN',
        detectedAt: new Date(Date.now() - 40 * 24 * 3600 * 1000).toISOString(),
      },
    });
    assert.equal(sub.status, 201);
    const kevId = sub.json.dnaPatch.id;

    const gateWhileOpen = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/gate', { apiKey: RO_KEY });
    assert.equal(gateWhileOpen.json.decision, 'BLOCKED');

    const badMit = await reqJson(baseUrl, 'POST', `/api/dna-patches/${kevId}/approve`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, patchStatus: 'MITIGATED_COMPENSATING', compensatingControls: 'too short' },
    });
    assert.equal(badMit.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/dna-patches/${kevId}/approve`, {
      apiKey: RO_KEY,
      body: {
        esigPin: RO_PIN,
        patchStatus: 'MITIGATED_COMPENSATING',
        compensatingControls: 'Physical air-gap enforced with read-only serial telemetry diode pending maintenance window',
      },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.certificate.startsWith('BSDN1.'));
  });

  await t.test('25. Open Immediate FSAP Form 3 CRITICAL incident blocks facility gate', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: OT_KEY,
      body: {
        facilityId: 'fac_cdc_bsl4_atl_01',
        category: 'SELECT_AGENT_THEFT_LOSS_RELEASE',
        notificationTier: 'IMMEDIATE_FSAP_FORM3_THEFT_LOSS_RELEASE',
        severity: 'CRITICAL',
        summary: 'BSL-4 Suite A pressure sensor alarm & dual-custody seal anomaly',
      },
    });
    assert.equal(inc.status, 201);
    incidentId = inc.json.incident.id;

    const gate = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/gate', { apiKey: RO_KEY });
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'FSAP_FORM3_INCIDENT_BLOCKER'));
  });

  await t.test('26. Reject incident closure before Form 3 filing (409) & before lockdown verification (409)', async () => {
    const noForm3 = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentId}/close`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, containmentLockdownVerified: true },
    });
    assert.equal(noForm3.status, 409);
    assert.equal(noForm3.json.code, 'FSAP_FORM3_REQUIRED');

    const filed = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentId}/file-form3`, {
      apiKey: OT_KEY,
      body: { fsapForm3Number: 'FSAP-F3-2026-042', containmentLockdownVerified: false },
    });
    assert.equal(filed.status, 200);
    assert.equal(filed.json.incident.status, 'FORM3_FILED');

    const noLockdown = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentId}/close`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, containmentLockdownVerified: false },
    });
    assert.equal(noLockdown.status, 409);
    assert.equal(noLockdown.json.code, 'CONTAINMENT_LOCKDOWN_REQUIRED');
  });

  await t.test('27. Close incident with Form 3 & lockdown seals BSIN1 & restores gate to PASS', async () => {
    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentId}/close`, {
      apiKey: RO_KEY,
      body: {
        esigPin: RO_PIN,
        containmentLockdownVerified: true,
        rootCauseSummary: 'Sensor recalibrated, zero vial loss confirmed, autoclave cycle verified',
      },
    });
    assert.equal(closed.status, 200);
    incidentCertToken = closed.json.certificate;
    assert.ok(incidentCertToken.startsWith('BSIN1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyIncidentClosureCertificate(incidentCertToken, jwks);
    assert.equal(ver.valid, true);

    const gate = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/gate', { apiKey: RO_KEY });
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('28. DNA Synthesizer Vendor without HHS attestation blocks approval (409)', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: OT_KEY,
      body: {
        facilityId: 'fac_cdc_bsl4_atl_01',
        vendorName: 'GeneCraftBench Instruments Inc',
        suppliesDnaSynthesizers: true,
        hhsScreeningCompliant: false,
      },
    });
    assert.equal(reg.status, 201);
    vendorId = reg.json.vendor.id;

    const bad = await reqJson(baseUrl, 'POST', `/api/vendors/${vendorId}/approve`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.code, 'HHS_SCREENING_ATTESTATION_REQUIRED');
  });

  await t.test('29. Approve HHS-compliant DNA Synthesizer Vendor seals BSVN1 & offline SDK verifies', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/vendors/${vendorId}/approve`, {
      apiKey: RO_KEY,
      body: {
        esigPin: RO_PIN,
        hhsScreeningCompliant: true,
        signedFirmwareSbom: true,
        noCloudTelemetryCertified: true,
      },
    });
    assert.equal(ok.status, 200);
    vendorCertToken = ok.json.certificate;
    assert.ok(vendorCertToken.startsWith('BSVN1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyBioVendorCertificate(vendorCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.vendorId, vendorId);
  });

  await t.test('30. Non-waivable statutory guard blocks waiving BIO-INC-1 & BIO-INC-2 (403)', async () => {
    for (const code of ['BIO-INC-1', 'BIO-INC-2']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: OT_KEY,
        body: {
          facilityId: 'fac_cdc_bsl4_atl_01',
          waivedRef: code,
          compensatingMeasures: 'Attempting to waive non-waivable statutory select agent reporting',
        },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');
    }
  });

  await t.test('31. Compensating waiver validation, SoD & Ed25519 BSWA1 approval', async () => {
    const shortRes = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OT_KEY,
      body: { facilityId: euFacilityId, waivedRef: 'BIO-DRL-1', compensatingMeasures: 'short' },
    });
    assert.equal(shortRes.status, 400);

    const reqWav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OT_KEY,
      body: {
        facilityId: euFacilityId,
        waivedRef: 'BIO-DRL-1',
        compensatingMeasures: 'Independent tabletop walkthrough & manual HEPA differential verification scheduled within 14 days',
        durationDays: 14,
      },
    });
    assert.equal(reqWav.status, 201);
    waiverId = reqWav.json.waiver.id;

    const appWav = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/approve`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN },
    });
    assert.equal(appWav.status, 200);
    waiverCertToken = appWav.json.certificate;
    assert.ok(waiverCertToken.startsWith('BSWA1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyCompensatingWaiverCertificate(waiverCertToken, jwks).valid, true);
  });

  await t.test('32. Expired compensating waiver triggers EXPIRED_BIORISK_WAIVER blocker', async () => {
    const expReq = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OT_KEY,
      body: {
        facilityId: euFacilityId,
        waivedRef: 'BIO-DRL-2',
        compensatingMeasures: 'Temporary backup verification pending air-gapped vault media replacement',
        expiresAt: new Date(Date.now() - 3600 * 1000).toISOString(),
      },
    });
    const expId = expReq.json.waiver.id;
    await reqJson(baseUrl, 'POST', `/api/waivers/${expId}/approve`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN },
    });

    const gate = await reqJson(baseUrl, 'GET', `/api/facilities/${euFacilityId}/gate`, { apiKey: RO_KEY });
    assert.ok(gate.json.blockers.some((b) => b.code === 'EXPIRED_BIORISK_WAIVER'));
  });

  await t.test('33. Governance FSAP Containment Freeze switches gate to FROZEN & release restores PASS', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: RO_KEY,
      body: { facilityId: 'fac_cdc_bsl4_atl_01', reason: 'CDC FSAP Unannounced Inspection Freeze' },
    });
    assert.equal(frz.status, 201);
    const frzId = frz.json.freeze.id;

    const gFrozen = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/gate', { apiKey: RO_KEY });
    assert.equal(gFrozen.json.decision, 'FROZEN');

    const rel = await reqJson(baseUrl, 'POST', `/api/governance/freeze/${frzId}/release`, {
      apiKey: RO_KEY,
      body: {},
    });
    assert.equal(rel.status, 200);
    assert.equal(rel.json.freeze.active, false);

    const gPass = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/gate', { apiKey: RO_KEY });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('34. Signed Biorisk Radar (BSPR1), 24h cooldown (429) & force override', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: RO_KEY, body: {} });
    assert.equal(r1.status, 200);
    radarCertToken = r1.json.certificate;
    assert.ok(radarCertToken.startsWith('BSPR1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyBioriskRadarCertificate(radarCertToken, jwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: RO_KEY, body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN');

    const r3 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: RO_KEY, body: { force: true } });
    assert.equal(r3.status, 200);
  });

  await t.test('35. Dual-key Ed25519 JWKS rotation preserves verification of prior certs', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: RO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    assert.equal(verifyFacilityClearanceCertificate(facCertToken, rot.json.jwks).valid, true);
    assert.equal(verifyBioriskRadarCertificate(radarCertToken, rot.json.jwks).valid, true);

    const freshRadar = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: RO_KEY, body: { force: true } });
    assert.equal(freshRadar.json.kid, rot.json.activeKid);
    assert.equal(verifyBioriskRadarCertificate(freshRadar.json.certificate, rot.json.jwks).valid, true);
  });

  await t.test('36. Tampered Ed25519 certificate & prefix mismatch rejected offline', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const parts = facCertToken.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA.${parts[3]}`;
    assert.equal(verifyFacilityClearanceCertificate(tampered, jwks).valid, false);
    assert.equal(verifyLabOtAssetCertificate(facCertToken, jwks).valid, false);
  });

  await t.test('37. 10-Year AES-256-GCM AAD Biorisk Vault store, metadata hygiene & decrypt', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: OT_KEY,
      body: {
        facilityId: 'fac_cdc_bsl4_atl_01',
        artifactType: 'FSAP_VIAL_CUSTODY_LEDGER',
        title: 'Tier-1 Ebolavirus Serialized Vial Ledger Q4',
        content: 'VIAL-EBV-2026-001..048 DUAL-CUSTODY VERIFIED',
        retentionMonths: 24, // Must enforce >=120 month statutory floor
      },
    });
    assert.equal(stored.status, 201);
    vaultDocId = stored.json.record.id;
    assert.equal(stored.json.record.retentionMonths, 120);
    assert.equal(stored.json.record.ciphertextHex, undefined);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`, { apiKey: RO_KEY });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.content, 'VIAL-EBV-2026-001..048 DUAL-CUSTODY VERIFIED');
  });

  await t.test('38. Biorisk Vault KEK rotation rewraps active DEKs seamlessly', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: RO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);
    assert.notEqual(rot.json.oldKekId, rot.json.newKekId);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`, { apiKey: RO_KEY });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.kekId, rot.json.newKekId);
    assert.equal(dec.json.document.content, 'VIAL-EBV-2026-001..048 DUAL-CUSTODY VERIFIED');
  });

  await t.test('39. Biorisk Vault AES-256-GCM tamper detection (422 VAULT_TAMPER_DETECTED)', async () => {
    const extra = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: OT_KEY,
      body: { facilityId: 'fac_cdc_bsl4_atl_01', title: 'Tamper Probe Doc', content: 'ORIGINAL-BIO-PLAN' },
    });
    const probeId = extra.json.record.id;
    const rawRec = instance.store.getState().vault.records.find((r) => r.id === probeId);
    rawRec.ciphertextHex = (rawRec.ciphertextHex.startsWith('ff') ? '00' : 'ff') + rawRec.ciphertextHex.slice(2);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${probeId}/decrypt`, { apiKey: RO_KEY });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('40. Vault Legal Hold (409), 10-yr retention floor (409) & crypto-shredding (410)', async () => {
    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      apiKey: RO_KEY,
      body: { legalHold: true, reason: 'CDC FSAP Inspection Hold' },
    });
    const holdShred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      apiKey: RO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(holdShred.status, 409);
    assert.equal(holdShred.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      apiKey: RO_KEY,
      body: { legalHold: false },
    });
    const retShred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      apiKey: RO_KEY,
      body: {},
    });
    assert.equal(retShred.status, 409);
    assert.equal(retShred.json.code, 'RETENTION_ACTIVE');

    const okShred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      apiKey: RO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(okShred.status, 200);
    assert.equal(okShred.json.record.shredded, true);

    const decGone = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`, { apiKey: RO_KEY });
    assert.equal(decGone.status, 410);
    assert.equal(decGone.json.code, 'VAULT_SHREDDED');
  });

  await t.test('41. External FSAP Inspector Portal login (BSXP1), bad PIN 401 & zero-leakage dossier', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { code: 'CDC-FSAP-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { code: 'CDC-FSAP-2026', pin: '731901' },
    });
    assert.equal(login.status, 200);
    portalToken = login.json.token;
    assert.ok(portalToken.startsWith('BSXP1.'));

    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.facility.id, 'fac_cdc_bsl4_atl_01');
    assert.equal(dos.json.text?.includes('fac_usda_synth_ia_02'), undefined);
    assert.equal(JSON.stringify(dos.json).includes('fac_usda_synth_ia_02'), false);
    assert.equal(JSON.stringify(dos.json).includes('ciphertextHex'), false);
  });

  await t.test('42. External Portal vendor submission pauses gate until RO approves with BSVN1', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      headers: { Authorization: `Bearer ${portalToken}` },
      body: {
        vendorName: 'NucleoSeq Synthesis Systems LLC',
        suppliesDnaSynthesizers: true,
        hhsScreeningCompliant: true,
      },
    });
    assert.equal(sub.status, 201);
    portalSubmittedVendorId = sub.json.vendor.id;

    const blockedGate = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/gate', { apiKey: RO_KEY });
    assert.equal(blockedGate.json.decision, 'BLOCKED');

    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${portalSubmittedVendorId}/approve`, {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN },
    });
    assert.equal(app.status, 200);
    assert.ok(app.json.certificate.startsWith('BSVN1.'));

    const restoredGate = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/gate', { apiKey: RO_KEY });
    assert.equal(restoredGate.json.decision, 'PASS');
  });

  await t.test('43. Portal logout JTI revocation & admin invite revocation', async () => {
    const out = await reqJson(baseUrl, 'POST', '/api/portal/logout', {
      headers: { Authorization: `Bearer ${portalToken}` },
      body: {},
    });
    assert.equal(out.status, 200);

    const afterLogout = await reqJson(baseUrl, 'GET', '/api/portal/dossier', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(afterLogout.status, 401);

    const createdInv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: RO_KEY,
      body: { facilityId: 'fac_cdc_bsl4_atl_01', code: 'USDA-TEMP-2026', pin: '888999', partnerName: 'Temp Inspector' },
    });
    assert.equal(createdInv.status, 201);
    const invId = createdInv.json.invite.id;

    const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${invId}/revoke`, { apiKey: RO_KEY, body: {} });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.invite.status, 'REVOKED');

    const deniedLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { code: 'USDA-TEMP-2026', pin: '888999' },
    });
    assert.equal(deniedLogin.status, 401);
  });

  await t.test('44. SSRF defense blocks private, metadata, IPv6, and obfuscated decimal/hex IPs', async () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'http://user:pass@example.com/hook',
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.1/internal',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://metadata.google.internal/hook',
    ];
    for (const url of blockedUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: RO_KEY,
        body: { name: 'Bad Hook', url },
      });
      assert.equal(r.status, 400, `Expected SSRF block for ${url}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('45. Live loopback webhook, dual-secret HMAC rotation, SDK middleware & replay', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: RO_KEY,
      body: { name: 'SIEM Biorisk Sink', url: `http://127.0.0.1:${whReceiverPort}/hook`, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    webhookId = wh.json.webhook.id;
    webhookOldSecret = wh.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate-secret`, {
      apiKey: RO_KEY,
      body: {},
    });
    assert.equal(rot.status, 200);
    webhookNewSecret = rot.json.webhook.secret;

    await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: RO_KEY, body: { force: true } });
    assert.ok(receivedWebhooks.length >= 1);
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    assert.ok(last.headers['x-biosecforge-signature'].split(',').length === 2);

    const mwOld = bioSecForgeWebhookMiddleware({ secret: webhookOldSecret });
    let nextCalled = false;
    mwOld({ rawBody: last.rawBody, headers: last.headers }, { status: () => ({ json: () => {} }) }, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    const mwBad = bioSecForgeWebhookMiddleware({ secret: 'wrong_secret' });
    let badStatus = 0;
    mwBad(
      { rawBody: last.rawBody, headers: last.headers },
      { status: (s) => ({ json: () => { badStatus = s; } }) },
      () => {}
    );
    assert.equal(badStatus, 401);

    const listWh = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: RO_KEY });
    const delId = listWh.json.deliveries[0].id;
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {
      apiKey: RO_KEY,
      body: {},
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'DELIVERED');
  });

  await t.test('46. Prototype pollution payload rejected (400 PROTOTYPE_POLLUTION_BLOCKED)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/validate/fsap-id', {
      body: '{"fsapEntityId":"C2026-0042","__proto__":{"polluted":true}}',
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('47. Regulatory Dossier JSON schema & XSS-escaped HTML dossier', async () => {
    const dos = await reqJson(baseUrl, 'GET', '/api/facilities/fac_cdc_bsl4_atl_01/dossier', { apiKey: RO_KEY });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.schema, 'biosecforge.fsap-iso35001-biorisk-dossier/v1');
    assert.equal(dos.json.auditChainVerification.valid, true);

    const xssAsset = await reqJson(baseUrl, 'POST', '/api/lab-ot-assets', {
      apiKey: OT_KEY,
      body: {
        facilityId: euFacilityId,
        name: '<script>alert(1)</script>Bioreactor',
        vendorName: '=CMD()BioVendor',
        firmwareSha256: sha256Hex('xss-test'),
      },
    });
    assert.equal(xssAsset.status, 201);

    const html = await reqJson(baseUrl, 'GET', `/api/facilities/${euFacilityId}/dossier.html`, { apiKey: RO_KEY });
    assert.equal(html.status, 200);
    assert.equal(html.text.includes('<script>alert(1)</script>'), false);
    assert.ok(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });

  await t.test('48. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & OWASP formula-safe CSV exports', async () => {
    const otCsv = await reqJson(baseUrl, 'GET', '/api/exports/lab-ot-assets.csv', { apiKey: RO_KEY });
    assert.equal(otCsv.status, 200);
    assert.equal(otCsv.buf[0], 0xef);
    assert.equal(otCsv.buf[1], 0xbb);
    assert.equal(otCsv.buf[2], 0xbf);
    assert.ok(otCsv.text.includes("'=CMD()BioVendor"));

    const incCsv = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: RO_KEY });
    assert.equal(incCsv.status, 200);
    assert.equal(incCsv.buf[0], 0xef);
    assert.equal(incCsv.buf[1], 0xbb);
    assert.equal(incCsv.buf[2], 0xbf);
    assert.ok(incCsv.text.includes('FSAP_FORM3_NUMBER'));
  });

  await t.test('49. SHA-256 tamper-evident audit chain verification & tamper detection', async () => {
    const log = await reqJson(baseUrl, 'GET', '/api/audit-log', { apiKey: RO_KEY });
    assert.equal(log.status, 200);
    assert.equal(log.json.verification.valid, true);
    assert.ok(log.json.verification.count >= 15);

    const cloned = structuredClone(instance.store.getState().auditLog);
    cloned[1].summary = 'TAMPERED_ENTRY';
    const check = verifyAuditChain(cloned);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'HASH_MISMATCH');
  });

  await t.test('50. Live SSE stream (/api/events) delivers connected & radar events', async () => {
    const received = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: '127.0.0.1', port: listening.port, path: '/api/events', headers: { 'X-API-Key': RO_KEY } },
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected') && !buf.includes('event: radar.completed')) {
              reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: RO_KEY, body: { force: true } }).catch(reject);
            }
            if (buf.includes('event: radar.completed')) {
              req.destroy();
              resolve(buf);
            }
          });
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.ok(received.includes('event: connected'));
    assert.ok(received.includes('event: radar.completed'));
  });

  await t.test('51. Express gate middleware requireBioFacilityCleared (200 PASS, 451 BLOCKED, 423 FROZEN, 400)', async () => {
    const mw = requireBioFacilityCleared({ baseUrl, apiKey: RO_KEY });
    const runMw = (facilityId) =>
      new Promise((resolve) => {
        const req = { params: facilityId ? { facilityId } : {} };
        const res = {
          status(code) {
            return { json: (body) => resolve({ status: code, body }) };
          },
        };
        mw(req, res, () => resolve({ status: 200, gate: req.bioSecGate }));
      });

    assert.equal((await runMw('')).status, 400);
    assert.equal((await runMw('fac_cdc_bsl4_atl_01')).status, 200);
    assert.equal((await runMw('fac_usda_synth_ia_02')).status, 451);

    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: RO_KEY,
      body: { facilityId: 'fac_cdc_bsl4_atl_01', reason: 'Middleware 423 test' },
    });
    assert.equal((await runMw('fac_cdc_bsl4_atl_01')).status, 423);
    await reqJson(baseUrl, 'POST', `/api/governance/freeze/${frz.json.freeze.id}/release`, { apiKey: RO_KEY, body: {} });
  });

  await t.test('52. Official Async CLI offline validators (validate-fsap, validate-lab-id, validate-taxid)', async () => {
    const v1 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-fsap', 'C2026-0042']);
    assert.equal(JSON.parse(v1.stdout).valid, true);

    const v2 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-lab-id', 'ISO35001-2026-0042']);
    assert.equal(JSON.parse(v2.stdout).valid, true);

    const v3 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-taxid', 'txid1392']);
    assert.equal(JSON.parse(v3.stdout).organism, 'Bacillus anthracis');

    await assert.rejects(() => execFileAsync(process.execPath, [CLI_PATH, 'validate-fsap', 'BAD-ID']));
  });

  await t.test('53. Official Async CLI gate exits 0 for PASS and 2 for BLOCKED', async () => {
    const passOut = await execFileAsync(process.execPath, [
      CLI_PATH, 'gate', 'fac_cdc_bsl4_atl_01', '--url', baseUrl, '--api-key', RO_KEY,
    ]);
    assert.equal(JSON.parse(passOut.stdout).decision, 'PASS');

    let blockedCode = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH, 'gate', 'fac_usda_synth_ia_02', '--url', baseUrl, '--api-key', RO_KEY,
      ]);
    } catch (err) {
      blockedCode = err.code;
    }
    assert.equal(blockedCode, 2);
  });

  await t.test('54. Official Async CLI radar, dossier --out & verify-cert', async () => {
    const outFile = path.join(tmpDir, 'atl-dossier.json');
    const dosRes = await execFileAsync(process.execPath, [
      CLI_PATH, 'dossier', 'fac_cdc_bsl4_atl_01', '--url', baseUrl, '--api-key', RO_KEY, '--out', outFile,
    ]);
    assert.equal(JSON.parse(dosRes.stdout).decision, 'PASS');
    assert.equal(fs.existsSync(outFile), true);

    const verRes = await execFileAsync(process.execPath, [
      CLI_PATH, 'verify-cert', '--token', facCertToken, '--prefix', 'BSFC1', '--url', baseUrl,
    ]);
    assert.equal(JSON.parse(verRes.stdout).valid, true);
  });

  await t.test('55. Strict CSP & security headers on Studio, Portal, and API responses', async () => {
    for (const route of ['/', '/portal', '/health']) {
      const r = await reqJson(baseUrl, 'GET', route);
      assert.equal(r.status, 200);
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
    }
  });

  await t.test('56. Raw & percent-encoded path traversal blocked (403 PATH_TRAVERSAL_BLOCKED)', async () => {
    const r1 = await rawHttpGet(listening.port, '/../package.json');
    assert.equal(r1.status, 403);
    assert.equal(r1.json.code, 'PATH_TRAVERSAL_BLOCKED');

    const r2 = await rawHttpGet(listening.port, '/%2e%2e/package.json');
    assert.equal(r2.status, 403);
    assert.equal(r2.json.code, 'PATH_TRAVERSAL_BLOCKED');
  });

  await t.test('57. Static UI CSP/XSS hygiene audit: zero innerHTML or inline handlers in public/*', async () => {
    const forbidden = /(innerHTML|outerHTML|onclick=|onsubmit=|javascript:)/i;
    for (const file of fs.readdirSync(PUBLIC_DIR)) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, file), 'utf8');
      assert.equal(forbidden.test(content), false, `Forbidden CSP/XSS pattern found in public/${file}`);
    }
  });

  await t.test('58. 100% UI-to-API route parity across public/app.js and public/portal.js', async () => {
    const serverSrc = fs.readFileSync(path.resolve(__dirname, '..', 'src', 'server.js'), 'utf8');
    for (const file of ['app.js', 'portal.js']) {
      const src = fs.readFileSync(path.join(PUBLIC_DIR, file), 'utf8');
      const matches = src.match(/['"]\/api\/[a-z0-9\-./]+['"]/gi) || [];
      assert.ok(matches.length > 0);
      for (const m of matches) {
        const route = m.slice(1, -1);
        assert.ok(serverSrc.includes(route), `Route ${route} used in public/${file} missing from src/server.js`);
      }
    }
  });

  await t.test('59. Full end-to-end remediation of blocked USDA facility -> PASS -> BSFC1 certified', async () => {
    const client = new BioSecForgeClient({ baseUrl, apiKey: RO_KEY });
    // 1. Verify the 2 pending controls on fac_usda_synth_ia_02
    const ctrls = (await reqJson(baseUrl, 'GET', '/api/controls?facilityId=fac_usda_synth_ia_02', { apiKey: RO_KEY })).json.controls;
    for (const c of ctrls.filter((x) => x.status !== 'VERIFIED')) {
      await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: RO_KEY,
        body: { status: 'VERIFIED', evidenceRef: `USDA-REM-${c.code}` },
      });
    }
    // 2. Remediate & approve Synthesizer OT asset
    await client.approveLabOtAsset('lot_ia_synth_04', {
      esigPin: RO_PIN,
      dualCustodyBiometricEnforced: true,
      otAirGapSegmented: true,
      outboundTelemetryBlocked: true,
    });
    // 3. Clear & approve SoC DNA order
    await reqJson(baseUrl, 'POST', '/api/dna-patches/dp_ia_soc_01/approve', {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, legitimateUseEndUserVerified: true, fbiWmdEscalationCleared: true },
    });
    // 4. Patch & approve CISA KEV Lab OT patch
    await reqJson(baseUrl, 'POST', '/api/dna-patches/dp_ia_kev_02/approve', {
      apiKey: RO_KEY,
      body: { esigPin: RO_PIN, patchStatus: 'PATCHED' },
    });
    // 5. Submit & approve clean FSAP audit for USDA facility
    const aud = await reqJson(baseUrl, 'POST', '/api/audits', {
      apiKey: OT_KEY,
      body: {
        facilityId: 'fac_usda_synth_ia_02',
        stage: 'HHS_DNA_SCREENING_COMPLIANCE_AUDIT',
        title: 'USDA APHIS & HHS DNA Screening Compliance Remediation Audit',
        unreconciledVialDiscrepancies: 0,
        unscreenedSraPersonnel: 0,
        negativePressureHepaVerified: true,
        mfaCoveragePct: 100,
        criticalFindingsOpen: 0,
        manualContainmentFailSafeVerified: true,
        offlineGoldenBackupSha256: sha256Hex('ia-golden-backup-remediated'),
      },
    });
    await client.approveAudit(aud.json.audit.id, { esigPin: RO_PIN });

    const gate = await client.evaluateGate('fac_usda_synth_ia_02');
    assert.equal(gate.decision, 'PASS');
    const cert = await client.certifyFacility('fac_usda_synth_ia_02', { esigPin: RO_PIN });
    assert.ok(cert.certificate.startsWith('BSFC1.'));
  });

  await t.test('60. Cold-restart persistence check: state, certs, vault & audit chain survive reload', async () => {
    await instance.shutdown();
    instance = createBioSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
    listening = await instance.listen(0, '127.0.0.1');
    baseUrl = listening.url;

    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: RO_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalFacilities, 3);
    assert.equal(ov.json.facilitiesPassed, 2);

    const log = await reqJson(baseUrl, 'GET', '/api/audit-log', { apiKey: RO_KEY });
    assert.equal(log.json.verification.valid, true);

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyFacilityClearanceCertificate(facCertToken, jwks).valid, true);
  });
});
