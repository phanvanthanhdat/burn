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

const { createTelcoSecForgeServer } = require('../src/server');
const { sha256Hex } = require('../src/security');
const { classifyTelcoNetworkScope } = require('../src/telcosec-engine');
const {
  TelcoSecForgeClient,
  validateAsn,
  validatePlmnId,
  validateFccFrn,
  verifyNetworkReadinessCertificate,
  verifyNetworkNodeCertificate,
  verifyComplianceAuditCertificate,
  verifyChangePatchCertificate,
  verifyIncidentClosureCertificate,
  verifyRanCoreVendorCertificate,
  verifyComplianceWaiverCertificate,
  verifyCarrierRadarCertificate,
  requireTelcoNetworkCleared,
  telcoSecForgeWebhookMiddleware,
} = require('../sdk/index');

const CISO_KEY = 'tsf_ciso_demo_key_2026';
const CISO_PIN = '335011';
const ADMIN_KEY = 'tsf_admin_demo_key_2026';
const NETSEC_KEY = 'tsf_netsec_demo_key_2026';
const NETSEC_PIN = '681103';
const BGP_ENG_KEY = 'tsf_bgp_eng_demo_key_2026';
const UK_LIAISON_KEY = 'tsf_uk_demo_key_2026';
const AUDITOR_KEY = 'tsf_auditor_demo_key_2026';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'telcosecforge.js');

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

test('TelcoSecForge — Full Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'telcosecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createTelcoSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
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
    assert.equal(res.json.product, 'TelcoSecForge');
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
    assert.equal(posture.json.totalNetworks, 2);
    assert.equal(posture.json.networksPassed, 1);
    assert.equal(posture.json.networksBlocked, 1);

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

  await t.test('05. Official IANA 32-bit ASN & RFC 5396 ASDOT validator accepts valid & rejects reserved ASNs', () => {
    assert.equal(validateAsn('AS2856').valid, true);
    assert.equal(validateAsn('AS2856').allocation, 'PUBLIC_16BIT');
    assert.equal(validateAsn('1.100').normalized, 'AS65636');
    assert.equal(validateAsn('AS4200000100').allocation, 'PRIVATE_RFC6996');
    assert.equal(validateAsn('AS0').valid, false);
    assert.equal(validateAsn('AS23456').valid, false); // AS_TRANS reserved
    assert.equal(validateAsn('AS65535').valid, false);
    assert.equal(validateAsn('AS4294967296').valid, false);
  });

  await t.test('06. Official 3GPP E.212 PLMN (MCC-MNC) & US FCC FRN / Ofcom UK / EU NRA ID validators', () => {
    assert.equal(validatePlmnId('234-15').valid, true);
    assert.equal(validatePlmnId('234-15').country, 'United Kingdom');
    assert.equal(validatePlmnId('310410').normalized, '310-410');
    assert.equal(validatePlmnId('199-10').valid, false); // MCC out of range
    assert.equal(validatePlmnId('262-000').valid, false); // all-zero 3-digit non-US MNC

    assert.equal(validateFccFrn('0004963088').valid, true);
    assert.equal(validateFccFrn('0004963088').formatted, '0004-963-088');
    assert.equal(validateFccFrn('OFCOM-UK-4821').regime, 'UK_OFCOM_TSA');
    assert.equal(validateFccFrn('EU-NRA-DE-3320').regime, 'EU_NIS2_5G_TELECOM');
    assert.equal(validateFccFrn('0000000000').valid, false);
    assert.equal(validateFccFrn('9999999999').valid, false);
    assert.equal(validateFccFrn('EU-NRA-FR-0000').valid, false);
  });

  await t.test('07. UK TSA Tier 1-3, EU NIS2 Essential 5G & US FCC Covered Carrier scope classifier derives regimes', () => {
    const ukT1 = classifyTelcoNetworkScope({
      telcoRegion: 'UK_OFCOM_TSA',
      relevantTurnoverMillionsUsd: 1600,
      subscriberCount: 4500000,
    });
    assert.equal(ukT1.tsaTier, 'UK_TSA_TIER_1_NATIONAL');
    assert.equal(ukT1.isTier1Essential, true);
    assert.ok(ukT1.requiredRegimes.includes('UK_OFCOM_HRV_35PCT_RAN_0PCT_CORE'));

    const ukT3 = classifyTelcoNetworkScope({
      telcoRegion: 'UK_OFCOM_TSA',
      relevantTurnoverMillionsUsd: 20,
      subscriberCount: 15000,
    });
    assert.equal(ukT3.tsaTier, 'UK_TSA_TIER_3_SMALL');
    assert.equal(ukT3.regulatoryMandatory, false);

    const usFcc = classifyTelcoNetworkScope({
      telcoRegion: 'US_FCC_CPNI_BGP',
      relevantTurnoverMillionsUsd: 500,
      subscriberCount: 900000,
    });
    assert.equal(usFcc.tsaTier, 'US_FCC_TIER_1_COVERED_CARRIER');
    assert.ok(usFcc.requiredRegimes.includes('US_FCC_COVERED_LIST_RIP_REPLACE'));

    const euNis2 = classifyTelcoNetworkScope({
      telcoRegion: 'EU_NIS2_5G_TELECOM',
      relevantTurnoverMillionsUsd: 120,
      subscriberCount: 400000,
    });
    assert.equal(euNis2.tsaTier, 'EU_NIS2_ESSENTIAL_5G_CARRIER');
    assert.ok(euNis2.requiredRegimes.includes('EU_5G_CYBERSECURITY_TOOLBOX_HRV_35PCT'));
  });

  await t.test('08. Seeded carrier overview reports ThamesCore UK PASS, RhineLink EU BLOCKED & exact BigInt USD exposure', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: CISO_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.networksPassed, 1);
    assert.equal(res.json.networksBlocked, 1);
    assert.ok(BigInt(res.json.totalExposureUsdCents) > 0n);
    assert.match(res.json.totalExposureFormatted, /^\$[\d,]+\.\d{2}$/);
  });

  await t.test('09. Regional RBAC scoping: UK Liaison sees ThamesCore UK only & gets 403 on RhineLink EU network', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: UK_LIAISON_KEY });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalNetworks, 1);
    assert.equal(ov.json.networkGates[0].networkId, 'net_uk_thames_5g_01');

    const denied = await reqJson(baseUrl, 'GET', '/api/networks/net_eu_rhine_transit_02/gate', {
      apiKey: UK_LIAISON_KEY,
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('10. Read-only AUDITOR role rejected with 403 on write routes', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/networks', {
      apiKey: AUDITOR_KEY,
      body: {
        name: 'Blocked Write Carrier',
        asn: 'AS60991',
        plmnId: '310-410',
        regulatorId: '0004963088',
        telcoRegion: 'US_FCC_CPNI_BGP',
      },
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.code, 'FORBIDDEN');
  });

  await t.test('11. Register new US FCC Tier-1 5G & BGP Carrier (PacificFiber US) seeds 12 mandatory controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/networks', {
      apiKey: BGP_ENG_KEY,
      body: {
        name: 'PacificFiber US 5G Standalone & Trans-Pacific BGP Core',
        operatorName: 'PacificFiber Communications Corp.',
        asn: 'AS50991',
        plmnId: '310-410',
        regulatorId: '0004963088',
        networkDomain: 'TIER1_NATIONAL_5G_MNO',
        telcoRegion: 'US_FCC_CPNI_BGP',
        leadRegulator: 'US_FCC_PSHSB_EB',
        relevantTurnoverMillionsUsd: 920,
        subscriberCount: 3100000,
        hrvCoreSharePct: 0,
        hrvRanSharePct: 12.0,
        rpkiRoaCoveragePct: 99.1,
        dailyOutageLossUsd: 510000,
        peakTrafficGbps: 3200.0,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.controlsSeeded, 12);
    assert.equal(res.json.network.tsaTier, 'US_FCC_TIER_1_COVERED_CARRIER');
    assert.equal(res.json.network.regulatorIdFormatted, '0004-963-088');
    ctx.newNetworkId = res.json.network.id;

    const ctrls = await reqJson(baseUrl, 'GET', `/api/controls?networkId=${ctx.newNetworkId}`, {
      apiKey: BGP_ENG_KEY,
    });
    assert.equal(ctrls.status, 200);
    assert.equal(ctrls.json.controls.length, 12);
    ctx.newNetworkControls = ctrls.json.controls;
  });

  await t.test('12. Invalid ASN (400), invalid PLMN (400), invalid FCC FRN (400), and duplicate ASN (409) rejected', async () => {
    const badAsn = await reqJson(baseUrl, 'POST', '/api/networks', {
      apiKey: BGP_ENG_KEY,
      body: { name: 'Bad ASN', asn: 'AS23456', plmnId: '310-410', regulatorId: '0004963088' },
    });
    assert.equal(badAsn.status, 400);
    assert.equal(badAsn.json.code, 'INVALID_ASN');

    const badPlmn = await reqJson(baseUrl, 'POST', '/api/networks', {
      apiKey: BGP_ENG_KEY,
      body: { name: 'Bad PLMN', asn: 'AS50992', plmnId: '999-99', regulatorId: '0004963088' },
    });
    assert.equal(badPlmn.status, 400);
    assert.equal(badPlmn.json.code, 'INVALID_PLMN_ID');

    const badFrn = await reqJson(baseUrl, 'POST', '/api/networks', {
      apiKey: BGP_ENG_KEY,
      body: { name: 'Bad FRN', asn: 'AS50993', plmnId: '310-410', regulatorId: '9999999999' },
    });
    assert.equal(badFrn.status, 400);
    assert.equal(badFrn.json.code, 'INVALID_REGULATOR_ID');

    const dupAsn = await reqJson(baseUrl, 'POST', '/api/networks', {
      apiKey: BGP_ENG_KEY,
      body: { name: 'Dup ASN', asn: '50991', plmnId: '310-410', regulatorId: '0004963088' },
    });
    assert.equal(dupAsn.status, 409);
    assert.equal(dupAsn.json.code, 'DUPLICATE_ASN');
  });

  await t.test('13. Prototype pollution payload (__proto__) rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/networks', {
      apiKey: BGP_ENG_KEY,
      rawBody: '{"name":"Evil","asn":"AS50999","plmnId":"310-410","regulatorId":"0004963088","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('14. Update all 12 UK TSA / EU 5G / FCC CPNI & BGP controls on new network to VERIFIED', async () => {
    for (const ctrl of ctx.newNetworkControls) {
      const res = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrl.id}`, {
        apiKey: BGP_ENG_KEY,
        body: { status: 'VERIFIED', evidenceSummary: `Verified for PacificFiber US (${ctrl.code})` },
      });
      assert.equal(res.status, 200);
      assert.equal(res.json.control.status, 'VERIFIED');
    }
  });

  await t.test('15. Registering HRV 5GC/Border node without RPKI ROV or SS7 Firewall fails approval (409 NODE_NOT_COMPLIANT)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/network-nodes', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: ctx.newNetworkId,
        name: 'Los Angeles Equinix 5GC SEPP & Trans-Pacific eBGP Border #1',
        networkPlane: 'SIGNALING_STP_SEPP',
        vendorName: 'Nokia Core + Arista BGP Border',
        handlesBgpPeering: true,
        handlesSs7Diameter5gSba: true,
        hrvVendorFlag: true,
        managementPlaneIsolated: true,
        phishingResistantMfa: true,
        rpkiRovDropInvalid: false,
        signalingFirewallActive: false,
        tls13MtlsEnabled: true,
        firmwareSha256: sha256Hex('nokia-5gc-sepp-arista-la-v1'),
      },
    });
    assert.equal(created.status, 201);
    ctx.newNodeId = created.json.networkNode.id;

    const blockedApprove = await reqJson(baseUrl, 'POST', `/api/network-nodes/${ctx.newNodeId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'BGP_RPKI_SIGNALING_NODE_APPROVED' },
    });
    assert.equal(blockedApprove.status, 409);
    assert.equal(blockedApprove.json.code, 'NODE_NOT_COMPLIANT');
  });

  await t.test('16. Bad e-Sig PIN rejected (401 ESIG_REAUTH_FAILED) & partial failed approval does not mutate node state', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/network-nodes/${ctx.newNodeId}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: '000000',
        signatureMeaning: 'BGP_RPKI_SIGNALING_NODE_APPROVED',
        hrvVendorFlag: false,
      },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

    // Partial remediation still missing signalingFirewallActive -> 409 and must NOT mutate hrvVendorFlag
    const partial = await reqJson(baseUrl, 'POST', `/api/network-nodes/${ctx.newNodeId}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'BGP_RPKI_SIGNALING_NODE_APPROVED',
        hrvVendorFlag: false,
        rpkiRovDropInvalid: true,
      },
    });
    assert.equal(partial.status, 409);
    const list = await reqJson(baseUrl, 'GET', `/api/network-nodes?networkId=${ctx.newNetworkId}`, {
      apiKey: CISO_KEY,
    });
    const unchanged = list.json.networkNodes.find((n) => n.id === ctx.newNodeId);
    assert.equal(unchanged.hrvVendorFlag, true);
  });

  await t.test('17. Dual-control approve hardened 5GC/BGP/Signaling node seals TSND1 Ed25519 certificate verified offline', async () => {
    const approved = await reqJson(baseUrl, 'POST', `/api/network-nodes/${ctx.newNodeId}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'BGP_RPKI_SIGNALING_NODE_APPROVED',
        hrvVendorFlag: false,
        rpkiRovDropInvalid: true,
        signalingFirewallActive: true,
      },
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('TSND1.'));
    const ver = verifyNetworkNodeCertificate(approved.json.certificate, ctx.initialJwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.nodeId, ctx.newNodeId);
    ctx.tsndCert = approved.json.certificate;
  });

  await t.test('18. Separation of Duties (SoD): Telco CISO cannot self-approve a network node they created (409 SOD_VIOLATION)', async () => {
    const selfCreated = await reqJson(baseUrl, 'POST', '/api/network-nodes', {
      apiKey: CISO_KEY,
      body: {
        networkId: 'net_uk_thames_5g_01',
        name: 'Manchester LINX Secondary eBGP Peering Router #2',
        networkPlane: 'BGP_BORDER_PEERING',
        vendorName: 'Juniper Networks PTX10008',
        handlesBgpPeering: true,
        handlesSs7Diameter5gSba: false,
        hrvVendorFlag: false,
        managementPlaneIsolated: true,
        phishingResistantMfa: true,
        rpkiRovDropInvalid: true,
        signalingFirewallActive: true,
        tls13MtlsEnabled: true,
        firmwareSha256: sha256Hex('juniper-ptx-manchester-golden'),
      },
    });
    assert.equal(selfCreated.status, 201);

    const selfApprove = await reqJson(baseUrl, 'POST', `/api/network-nodes/${selfCreated.json.networkNode.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'BGP_RPKI_SIGNALING_NODE_APPROVED' },
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SOD_VIOLATION');

    // Network Security Director (distinct actor) cleanly approves it so ThamesCore UK stays PASS
    const dirApprove = await reqJson(baseUrl, 'POST', `/api/network-nodes/${selfCreated.json.networkNode.id}/approve`, {
      apiKey: NETSEC_KEY,
      body: { esigPin: NETSEC_PIN, signatureMeaning: 'BGP_RPKI_SIGNALING_NODE_APPROVED' },
    });
    assert.equal(dirApprove.status, 200);
  });

  await t.test('19. Audit breaching HRV 35% RAN Cap, 0% Core Ban, <95% RPKI ROA, or <13mo logs blocked from approval (409)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/audits', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: ctx.newNetworkId,
        stage: 'BGP_RPKI_MANRS_ATTESTATION',
        title: 'PacificFiber US 2026 HRV Cap, BGP RPKI MANRS & SS7 Pen-Test Audit',
        hrvCoreSharePct: 5,
        hrvRanSharePct: 41,
        rpkiRoaCoveragePct: 82,
        ss7DiameterLeakRatePct: 2.5,
        logRetentionMonths: 9,
        unresolvedCriticalFindings: 1,
        emergencyCallingResilienceVerified: false,
        goldenConfigSha256: sha256Hex('pacificfiber-golden-recovery-2026'),
      },
    });
    assert.equal(created.status, 201);
    ctx.newAuditId = created.json.complianceAudit.id;

    const failApprove = await reqJson(baseUrl, 'POST', `/api/audits/${ctx.newAuditId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'HRV_CAP_MANRS_AUDIT_APPROVED' },
    });
    assert.equal(failApprove.status, 409);
    assert.equal(failApprove.json.code, 'AUDIT_NOT_READY');
  });

  await t.test('20. Remediating HRV (0% Core / <=35% RAN), >=95% RPKI ROA, 0% SS7 leak & >=13mo logs seals TSAU1', async () => {
    const approved = await reqJson(baseUrl, 'POST', `/api/audits/${ctx.newAuditId}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'HRV_CAP_MANRS_AUDIT_APPROVED',
        hrvCoreSharePct: 0,
        hrvRanSharePct: 12.0,
        rpkiRoaCoveragePct: 99.1,
        ss7DiameterLeakRatePct: 0,
        logRetentionMonths: 18,
        unresolvedCriticalFindings: 0,
        emergencyCallingResilienceVerified: true,
      },
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('TSAU1.'));
    assert.equal(verifyComplianceAuditCertificate(approved.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('21. New PacificFiber US network gate transitions to PASS & issues TSNW1 readiness certificate', async () => {
    const gate = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.exposure.totalExposureUsdCents, '0');

    const cert = await reqJson(baseUrl, 'POST', `/api/networks/${ctx.newNetworkId}/certify`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'TSA_NIS2_NETWORK_CERTIFIED' },
    });
    assert.equal(cert.status, 200);
    assert.ok(cert.json.certificate.startsWith('TSNW1.'));
    assert.equal(verifyNetworkReadinessCertificate(cert.json.certificate, ctx.initialJwks).valid, true);
    ctx.tsnwCert = cert.json.certificate;
  });

  await t.test('22. Blocked network (RhineLink EU) cannot be certified (409 GATE_NOT_PASSED)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/networks/net_eu_rhine_transit_02/certify', {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'TSA_NIS2_NETWORK_CERTIFIED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'GATE_NOT_PASSED');
  });

  await t.test('23. Core/BGP change window allowing unauthorized offshore admin rejected on approval (409 UK TSA CoP guard)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/change-patches', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: ctx.newNetworkId,
        kind: 'BGP_CORE_CHANGE_WINDOW',
        title: 'Unauthorized Offshore 5GC/LI Administration Session Attempt',
        vendorName: 'External Managed Services Subcontractor',
        nocDirectorAuthorized: true,
        changeTicketApproved: true,
        pawMfaRecorded: true,
        noOffshoreUnauthorizedAdmin: false,
      },
    });
    assert.equal(created.status, 201);
    ctx.unsafeChangeId = created.json.changePatchItem.id;

    const deny = await reqJson(baseUrl, 'POST', `/api/change-patches/${ctx.unsafeChangeId}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'CORE_BGP_CHANGE_PATCH_APPROVED' },
    });
    assert.equal(deny.status, 409);
    assert.equal(deny.json.code, 'CHANGE_NOT_COMPLIANT');
  });

  await t.test('24. Compliant legacy unpatchable Telecom NE CVE mitigation seals TSCH1 certificate', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/change-patches', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: 'net_eu_rhine_transit_02',
        kind: 'TELCO_CVE_PATCH',
        title: 'Legacy SS7 STP Firmware Buffer Overflow KEV',
        cveId: 'CVE-2025-44102',
        severity: 'CRITICAL',
      },
    });
    assert.equal(created.status, 201);

    // Without compensating controls -> 409
    const noComp = await reqJson(baseUrl, 'POST', `/api/change-patches/${created.json.changePatchItem.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, status: 'MITIGATED_LEGACY_NE', signatureMeaning: 'CORE_BGP_CHANGE_PATCH_APPROVED' },
    });
    assert.equal(noComp.status, 409);

    // With compensating controls -> 200 + TSCH1
    const ok = await reqJson(baseUrl, 'POST', `/api/change-patches/${created.json.changePatchItem.id}/approve`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        status: 'MITIGATED_LEGACY_NE',
        compensatingControls: 'Strict GSMA FS.11 STP edge ACL + PAW-only management isolation + 24/7 SOC packet tap',
        signatureMeaning: 'CORE_BGP_CHANGE_PATCH_APPROVED',
      },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.certificate.startsWith('TSCH1.'));
    assert.equal(verifyChangePatchCertificate(ok.json.certificate, ctx.initialJwks).valid, true);
  });

  await t.test('25. Statutory Non-Waivable Control Guard rejects waivers on TELCO-INC-1 & TELCO-INC-2 (403)', async () => {
    for (const code of ['TELCO-INC-1', 'TELCO-INC-2']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: BGP_ENG_KEY,
        body: { networkId: ctx.newNetworkId, waivedRef: code, justification: 'Attempt to waive statutory mandate' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_CONTROL');
    }
  });

  await t.test('26. Request & dual-control approve remediation waiver for unsafe change item seals TSWA1 & restores PASS', async () => {
    const wav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: ctx.newNetworkId,
        waivedRef: ctx.unsafeChangeId,
        justification: 'Cancelled offshore subcontractor ticket; replaced with cleared domestic PAW crew',
      },
    });
    assert.equal(wav.status, 201);

    const approved = await reqJson(baseUrl, 'POST', `/api/waivers/${wav.json.waiver.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'TELCO_REMEDIATION_WAIVER_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('TSWA1.'));
    assert.equal(verifyComplianceWaiverCertificate(approved.json.certificate, ctx.initialJwks).valid, true);

    const gate = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('27. 24-Hour Ofcom/NIS2 & 7-Day FCC CPNI breach reporting, notification & TSIN1 dual-control closure', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: ctx.newNetworkId,
        category: 'CPNI_SUBSCRIBER_DATA_BREACH',
        severity: 'CRITICAL',
        involvesCpniOrLawfulIntercept: true,
        detectedAt: new Date(Date.now() - 26 * 3600 * 1000).toISOString(), // 26h ago -> 24h Ofcom/NIS2 overdue
        emergencyCallingVerified: false,
        summary: 'Unauthorized SIM-swap API token queried subscriber CPNI call-detail metadata',
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.incident.evaluation.ofcomNis224hOverdue, true);
    const incId = created.json.incident.id;

    // Gate is now BLOCKED
    const blockedGate = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/gate`, { apiKey: CISO_KEY });
    assert.equal(blockedGate.json.decision, 'BLOCKED');

    // Notify Ofcom/NIS2 & FCC CPNI + verify 911/999 resilience
    const notified = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/notify`, {
      apiKey: BGP_ENG_KEY,
      body: { markOfcomNis2Notified: true, markFccCpniNotified: true, emergencyCallingVerified: true },
    });
    assert.equal(notified.status, 200);
    assert.ok(notified.json.incident.ofcomNis2NotifiedAt);
    assert.ok(notified.json.incident.fccCpniNotifiedAt);

    // Dual-control close seals TSIN1
    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: CISO_KEY,
      body: {
        esigPin: CISO_PIN,
        signatureMeaning: 'OFCOM_FCC_BREACH_INCIDENT_CLOSED',
        resolutionNotes: 'Revoked compromised SIM-swap API token, filed 47 CFR 64.2011 FCC CPNI report, verified 911 routing',
      },
    });
    assert.equal(closed.status, 200);
    assert.ok(closed.json.certificate.startsWith('TSIN1.'));
    assert.equal(verifyIncidentClosureCertificate(closed.json.certificate, ctx.initialJwks).valid, true);

    const restoredGate = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/gate`, { apiKey: CISO_KEY });
    assert.equal(restoredGate.json.decision, 'PASS');
  });

  await t.test('28. RAN/Core Equipment Vendor HRV 0% Core Ban (409) & trusted vendor TSVN1 approval', async () => {
    // Designated HRV in Core must be rejected at approval (409 HRV_CORE_BAN_VIOLATION)
    const hrvVnd = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: 'net_eu_rhine_transit_02',
        vendorName: 'Designated High-Risk Core Vendor Ltd.',
        productLine: '5G Core AMF/UDM Suite',
        isHighRiskVendor: true,
        deployedInCore: true,
        fccCoveredListCleared: false,
        signedFirmwareSbom: false,
      },
    });
    assert.equal(hrvVnd.status, 201);

    const hrvBlocked = await reqJson(baseUrl, 'POST', `/api/vendors/${hrvVnd.json.vendor.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'RAN_CORE_VENDOR_HRV_APPROVED' },
    });
    assert.equal(hrvBlocked.status, 409);
    assert.equal(hrvBlocked.json.code, 'HRV_CORE_BAN_VIOLATION');

    // Trusted vendor for PacificFiber US blocks gate until dual-control TSVN1 approval
    const v = await reqJson(baseUrl, 'POST', '/api/vendors', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: ctx.newNetworkId,
        vendorName: 'Nokia Networks 5G Standalone Core & Open RAN',
        productLine: 'Nokia AirScale Open RAN + NetGuard Signaling Firewall',
        isHighRiskVendor: false,
        deployedInCore: true,
        fccCoveredListCleared: true,
        signedFirmwareSbom: true,
        tsa24hVulnerabilitySla: true,
      },
    });
    assert.equal(v.status, 201);

    const gBlocked = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gBlocked.json.decision, 'BLOCKED');

    const approved = await reqJson(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'RAN_CORE_VENDOR_HRV_APPROVED' },
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.json.certificate.startsWith('TSVN1.'));
    assert.equal(verifyRanCoreVendorCertificate(approved.json.certificate, ctx.initialJwks).valid, true);

    const gPass = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/gate`, { apiKey: CISO_KEY });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('29. Signed Carrier Posture Radar seals TSPR1 Ed25519 certificate', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
    assert.equal(res.status, 200);
    assert.ok(res.json.certificate.startsWith('TSPR1.'));
    assert.equal(verifyCarrierRadarCertificate(res.json.certificate, ctx.initialJwks).valid, true);
    ctx.tsprCert = res.json.certificate;
  });

  await t.test('30. Governance BGP / Core Network Change Freeze sets gate to FROZEN and lifts cleanly', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CISO_KEY,
      body: { networkId: ctx.newNetworkId, reason: 'Emergency RPKI Route-Leak Mitigation Carrier Change Freeze' },
    });
    assert.equal(frz.status, 201);

    const frozenGate = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/gate`, { apiKey: CISO_KEY });
    assert.equal(frozenGate.json.decision, 'FROZEN');
    ctx.freezeId = frz.json.freeze.id;

    const lifted = await reqJson(baseUrl, 'POST', `/api/governance/freeze/${ctx.freezeId}/lift`, {
      apiKey: CISO_KEY,
      body: {},
    });
    assert.equal(lifted.status, 200);
    const passGate = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/gate`, { apiKey: CISO_KEY });
    assert.equal(passGate.json.decision, 'PASS');
  });

  await t.test('31. 10-Year AES-256-GCM AAD Telecom Regulatory Vault encrypts, enforces 120-mo retention floor & decrypts', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: ctx.newNetworkId,
        artifactType: 'FCC_CPNI_BGP_RPKI_DOSSIER',
        title: 'PacificFiber US RPKI ROA & FCC Covered List Rip-and-Replace Attestation',
        content: 'CONFIDENTIAL TELECOM EVIDENCE: ARIN RPKI ROA bundle AS50991 #ROA-2026-991',
        retentionMonths: 12, // Should be floored to 120 months (10 years)
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.record.retentionMonths, 120);
    assert.equal(stored.json.record.regulatoryProtected, true);
    ctx.vaultId = stored.json.record.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CISO_KEY, body: {} });
    assert.equal(dec.status, 200);
    assert.match(dec.json.document.content, /ROA-2026-991/);
  });

  await t.test('32. Telecom Regulatory Vault KEK rotation re-wraps all DEKs and preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: CISO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.oldKekId, rot.json.newKekId);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CISO_KEY, body: {} });
    assert.equal(dec.status, 200);
    assert.match(dec.json.document.content, /ROA-2026-991/);
  });

  await t.test('33. Regulatory Vault Legal Hold & 10-Year Retention block shredding (409); override shreds (410)', async () => {
    // 10-year retention blocks shred without override
    const retBlocked = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, { apiKey: CISO_KEY, body: {} });
    assert.equal(retBlocked.status, 409);
    assert.equal(retBlocked.json.code, 'RETENTION_ACTIVE');

    // Legal hold blocks shred even with override
    const holdOn = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/hold`, {
      apiKey: CISO_KEY,
      body: { legalHold: true, reason: 'Ofcom / FCC Enforcement Audit Hold' },
    });
    assert.equal(holdOn.status, 200);

    const holdBlocked = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(holdBlocked.status, 409);
    assert.equal(holdBlocked.json.code, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold & shred
    await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/hold`, { apiKey: CISO_KEY, body: { legalHold: false } });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/shred`, {
      apiKey: CISO_KEY,
      body: { overrideRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.record.shredded, true);

    const gone = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultId}/decrypt`, { apiKey: CISO_KEY, body: {} });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_SHREDDED');
  });

  await t.test('34. Regulatory Vault AES-256-GCM ciphertext tamper detected with 422 VAULT_TAMPER_DETECTED', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: BGP_ENG_KEY,
      body: { networkId: ctx.newNetworkId, title: 'Tamper Target', content: 'Original 5GC golden config' },
    });
    const recId = stored.json.record.id;
    const rawRec = app.store.getState().vault.records.find((r) => r.id === recId);
    rawRec.ciphertextHex = (rawRec.ciphertextHex[0] === 'a' ? 'b' : 'a') + rawRec.ciphertextHex.slice(1);

    const tamperRes = await reqJson(baseUrl, 'POST', `/api/vault/${recId}/decrypt`, { apiKey: CISO_KEY, body: {} });
    assert.equal(tamperRes.status, 422);
    assert.equal(tamperRes.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('35. External Ofcom/NRA Portal auth (Salted-Scrypt PIN -> TSXP1) rejects bad PIN (401) & returns scoped dossier', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteCode: 'OFCOM-UK-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteCode: 'OFCOM-UK-2026', pin: '335019' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('TSXP1.'));
    ctx.portalToken = ok.json.token;
    ctx.portalJti = ok.json.jti;

    const view = await reqJson(baseUrl, 'GET', '/api/portal/view', { portalToken: ctx.portalToken });
    assert.equal(view.status, 200);
    assert.equal(view.json.network.id, 'net_uk_thames_5g_01');
    assert.equal(view.json.gate.decision, 'PASS');
  });

  await t.test('36. External Portal vendor submission flips ThamesCore UK gate to BLOCKED until Telco CISO approves (TSVN1)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/vendor-submission', {
      portalToken: ctx.portalToken,
      body: {
        vendorName: 'Samsung Networks Open RAN UK',
        productLine: 'vRAN 3.0 Massive MIMO RU/DU',
        isHighRiskVendor: false,
        deployedInCore: false,
        fccCoveredListCleared: true,
        signedFirmwareSbom: true,
        tsa24hVulnerabilitySla: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.vendor.status, 'PENDING_APPROVAL');

    const blocked = await reqJson(baseUrl, 'GET', '/api/networks/net_uk_thames_5g_01/gate', { apiKey: CISO_KEY });
    assert.equal(blocked.json.decision, 'BLOCKED');

    const approved = await reqJson(baseUrl, 'POST', `/api/vendors/${sub.json.vendor.id}/approve`, {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'RAN_CORE_VENDOR_HRV_APPROVED' },
    });
    assert.equal(approved.status, 200);

    const restored = await reqJson(baseUrl, 'GET', '/api/networks/net_uk_thames_5g_01/gate', { apiKey: CISO_KEY });
    assert.equal(restored.json.decision, 'PASS');
  });

  await t.test('37. Portal invite & JTI revocation immediately invalidates active TSXP1 token (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/invites/inv_ofcom_uk_2026/revoke', {
      apiKey: CISO_KEY,
      body: { jti: ctx.portalJti },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.invite.status, 'REVOKED');

    const denied = await reqJson(baseUrl, 'GET', '/api/portal/view', { portalToken: ctx.portalToken });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_UNAUTHORIZED');
  });

  await t.test('38. Admin can mint new scoped external FCC portal invite & authenticate cleanly', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: ADMIN_KEY,
      body: {
        networkId: ctx.newNetworkId,
        inviteCode: 'FCC-US-2026',
        pin: '642011',
        portalRole: 'FCC_PSHSB_EXAMINER',
        organization: 'US FCC Public Safety and Homeland Security Bureau',
      },
    });
    assert.equal(inv.status, 201);

    const login = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteCode: 'FCC-US-2026', pin: '642011' },
    });
    assert.equal(login.status, 200);
    assert.equal(login.json.networkId, ctx.newNetworkId);
  });

  await t.test('39. SSRF defense blocks private IPs, metadata, file://, IPv6 fc00 & obfuscated decimal/hex loopback', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.5/hook',
      'http://192.168.1.10/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://[fc00::1]/hook',
      'file:///etc/passwd',
      'http://user:pass@example.com/hook',
    ];
    for (const url of badUrls) {
      const res = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: CISO_KEY,
        body: { name: 'SSRF Test', url },
      });
      assert.equal(res.status, 400, `Expected SSRF 400 for ${url}`);
      assert.equal(res.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('40. Dual-secret HMAC webhook delivery, secret rotation, replay & Express webhook middleware verification', async () => {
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
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const recPort = receiver.address().port;

    try {
      const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: CISO_KEY,
        body: { name: 'Telecom SOC SIEM Hook', url: `http://127.0.0.1:${recPort}/hook`, events: ['*'] },
      });
      assert.equal(created.status, 201);
      const hook = created.json.webhook;
      const oldSecret = hook.secret;

      const rotated = await reqJson(baseUrl, 'POST', `/api/webhooks/${hook.id}/rotate`, {
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(rotated.status, 200);
      const newSecret = rotated.json.webhook.secret;
      assert.notEqual(oldSecret, newSecret);

      await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
      assert.ok(received.length >= 1);
      const evt = received[received.length - 1];
      assert.ok(evt.headers['x-telcosecforge-signature'].includes(','));

      for (const secret of [oldSecret, newSecret]) {
        let calledNext = false;
        const mw = telcoSecForgeWebhookMiddleware({ secret });
        mw({ headers: evt.headers, rawBody: evt.rawBody }, { status: () => ({ json: () => {} }) }, () => {
          calledNext = true;
        });
        assert.equal(calledNext, true);
      }

      let badStatus = 0;
      const badMw = telcoSecForgeWebhookMiddleware({ secret: 'wrong_secret' });
      badMw(
        { headers: evt.headers, rawBody: evt.rawBody },
        {
          status(s) {
            badStatus = s;
            return { json: () => {} };
          },
        },
        () => {}
      );
      assert.equal(badStatus, 401);

      const list = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: CISO_KEY });
      const delId = list.json.deliveries[0].id;
      const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {
        apiKey: CISO_KEY,
        body: {},
      });
      assert.equal(replayed.status, 200);
      assert.equal(replayed.json.delivery.status, 'DELIVERED');
    } finally {
      receiver.close();
    }
  });

  await t.test('41. Real-time SSE stream (/api/events) delivers initial connected event', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': CISO_KEY },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    const text = Buffer.from(first.value).toString('utf8');
    assert.match(text, /event: connected/);
    controller.abort();
  });

  await t.test('42. UK TSA / EU 5G / FCC Dossier JSON & XSS-escaped Printable HTML export', async () => {
    const jsonRes = await reqJson(baseUrl, 'GET', `/api/networks/${ctx.newNetworkId}/dossier`, {
      apiKey: CISO_KEY,
    });
    assert.equal(jsonRes.status, 200);
    assert.equal(jsonRes.json.schema, 'telcosecforge.tsa-5g-fcc-dossier/v1');
    assert.equal(jsonRes.json.auditChainVerification.valid, true);

    await reqJson(baseUrl, 'POST', '/api/network-nodes', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: 'net_eu_rhine_transit_02',
        name: '<script>alert("xss")</script> =HYPERLINK("evil")',
        firmwareSha256: sha256Hex('xss-test-node'),
      },
    });
    const htmlRes = await reqJson(baseUrl, 'GET', '/api/networks/net_eu_rhine_transit_02/dossier.html', {
      apiKey: CISO_KEY,
    });
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert("xss")</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;'));
  });

  await t.test('43. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & OWASP CSV formula-injection neutralization on Nodes CSV', async () => {
    const csvRes = await reqJson(baseUrl, 'GET', '/api/exports/nodes.csv', { apiKey: CISO_KEY });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.match(csvRes.text, /RPKI_ROV_DROP_INVALID/);
    assert.match(csvRes.text, /SIGNALING_FIREWALL_ACTIVE/);
    assert.match(csvRes.text, /VENDOR_NAME/);
  });

  await t.test('44. Raw UTF-8 BOM & OWASP formula-safe Incidents CSV export', async () => {
    const incFormula = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: BGP_ENG_KEY,
      body: {
        networkId: 'net_eu_rhine_transit_02',
        category: 'BGP_HIJACK_OR_ROUTE_LEAK',
        severity: 'HIGH',
        summary: "=CMD|' /C calc'!A0",
      },
    });
    assert.equal(incFormula.status, 201);

    const csvRes = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: CISO_KEY });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.ok(csvRes.text.includes("'=CMD|"));
  });

  await t.test('45. Ed25519 JWKS Key Rotation preserves offline verification of pre-rotation & post-rotation certificates', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: CISO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    assert.equal(verifyNetworkReadinessCertificate(ctx.tsnwCert, rot.json.jwks).valid, true);

    const radar = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: CISO_KEY, body: {} });
    assert.equal(radar.json.kid, rot.json.newKid);
    assert.equal(verifyCarrierRadarCertificate(radar.json.certificate, rot.json.jwks).valid, true);
  });

  await t.test('46. Tampered Ed25519 certificate & prefix mismatch rejected offline', () => {
    const tampered = `${ctx.tsnwCert.slice(0, -4)}AAAA`;
    assert.equal(verifyNetworkReadinessCertificate(tampered, ctx.initialJwks).valid, false);
    assert.equal(verifyNetworkNodeCertificate(ctx.tsnwCert, ctx.initialJwks).valid, false);
  });

  await t.test('47. Official SDK TelcoSecForgeClient executes health, overview, networks, gate & dossier calls cleanly', async () => {
    const client = new TelcoSecForgeClient({ baseUrl, apiKey: CISO_KEY });
    const h = await client.health();
    assert.equal(h.ok, true);
    const ov = await client.getOverview();
    assert.ok(ov.totalNetworks >= 3);
    const gate = await client.evaluateGate('net_uk_thames_5g_01');
    assert.equal(gate.decision, 'PASS');
    const dossier = await client.getDossier('net_uk_thames_5g_01');
    assert.equal(dossier.schema, 'telcosecforge.tsa-5g-fcc-dossier/v1');
  });

  await t.test('48. Express requireTelcoNetworkCleared middleware enforces 200 PASS, 451 BLOCKED & 423 FROZEN', async () => {
    const mw = requireTelcoNetworkCleared({ baseUrl, apiKey: CISO_KEY });

    let passed = false;
    await mw({ params: { networkId: 'net_uk_thames_5g_01' } }, { status: () => ({ json: () => {} }) }, () => {
      passed = true;
    });
    assert.equal(passed, true);

    let blockedStatus = 0;
    await mw(
      { params: { networkId: 'net_eu_rhine_transit_02' } },
      {
        status(s) {
          blockedStatus = s;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(blockedStatus, 451);

    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: CISO_KEY,
      body: { networkId: 'net_uk_thames_5g_01', reason: 'Middleware 423 Freeze Test' },
    });
    let frozenStatus = 0;
    await mw(
      { params: { networkId: 'net_uk_thames_5g_01' } },
      {
        status(s) {
          frozenStatus = s;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(frozenStatus, 423);
    await reqJson(baseUrl, 'POST', `/api/governance/freeze/${frz.json.freeze.id}/lift`, { apiKey: CISO_KEY, body: {} });
  });

  await t.test('49. Official CLI validate-asn, validate-plmn & validate-frn offline commands return exit 0/1', async () => {
    const asnOk = await runCli(['validate-asn', 'AS2856']);
    assert.equal(asnOk.code, 0);
    assert.equal(JSON.parse(asnOk.stdout).valid, true);

    const asnBad = await runCli(['validate-asn', 'AS0']);
    assert.equal(asnBad.code, 1);

    const plmnOk = await runCli(['validate-plmn', '234-55']);
    assert.equal(plmnOk.code, 0);
    assert.equal(JSON.parse(plmnOk.stdout).country, 'United Kingdom');

    const plmnBad = await runCli(['validate-plmn', '999-99']);
    assert.equal(plmnBad.code, 1);

    const frnOk = await runCli(['validate-frn', '0004963088']);
    assert.equal(frnOk.code, 0);
    assert.equal(JSON.parse(frnOk.stdout).formatted, '0004-963-088');

    const frnBad = await runCli(['validate-frn', '0000000000']);
    assert.equal(frnBad.code, 1);
  });

  await t.test('50. Official CLI gate exits 0 for PASS (ThamesCore UK) and exits 2 for BLOCKED (RhineLink EU)', async () => {
    const pass = await runCli(['gate', 'net_uk_thames_5g_01', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(pass.code, 0);
    assert.equal(JSON.parse(pass.stdout).decision, 'PASS');

    const blocked = await runCli(['gate', 'net_eu_rhine_transit_02', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(blocked.code, 2);
    assert.equal(JSON.parse(blocked.stdout).decision, 'BLOCKED');
  });

  await t.test('51. Official CLI radar, dossier --out & verify-cert execute cleanly', async () => {
    const radarOut = await runCli(['radar', '--url', baseUrl, '--api-key', CISO_KEY]);
    assert.equal(radarOut.code, 0);
    const radarJson = JSON.parse(radarOut.stdout);
    assert.ok(radarJson.certificate.startsWith('TSPR1.'));

    const verOut = await runCli(['verify-cert', '--token', radarJson.certificate, '--prefix', 'TSPR1', '--url', baseUrl]);
    assert.equal(verOut.code, 0);
    assert.equal(JSON.parse(verOut.stdout).valid, true);

    const outPath = path.join(tmpDir, 'thames-dossier.json');
    const dossierOut = await runCli([
      'dossier',
      'net_uk_thames_5g_01',
      '--out',
      outPath,
      '--url',
      baseUrl,
      '--api-key',
      CISO_KEY,
    ]);
    assert.equal(dossierOut.code, 0);
    assert.equal(fs.existsSync(outPath), true);
  });

  await t.test('52. Invalid JSON body (400) & unknown route (404) return structured JSON errors', async () => {
    const badJson = await reqJson(baseUrl, 'POST', '/api/networks', {
      apiKey: CISO_KEY,
      rawBody: '{not-valid-json',
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.code, 'INVALID_JSON');

    const notFound = await reqJson(baseUrl, 'GET', '/api/does-not-exist', { apiKey: CISO_KEY });
    assert.equal(notFound.status, 404);
    assert.equal(notFound.json.code, 'NOT_FOUND');
  });

  await t.test('53. Path traversal attempts on static routes blocked (403/404)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/../../package.json');
    assert.ok(res.status === 403 || res.status === 404);
  });

  await t.test('54. Invalid electronic signatureMeaning rejected with 400 INVALID_SIGNATURE_MEANING', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/networks/net_uk_thames_5g_01/certify', {
      apiKey: CISO_KEY,
      body: { esigPin: CISO_PIN, signatureMeaning: 'WRONG_MEANING' },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('55. Actors without certify permission cannot perform 2FA certifications (403)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/networks/net_uk_thames_5g_01/certify', {
      apiKey: BGP_ENG_KEY,
      body: { esigPin: '335011', signatureMeaning: 'TSA_NIS2_NETWORK_CERTIFIED' },
    });
    assert.equal(res.status, 403);
  });

  await t.test('56. Static UI security audit: zero .innerHTML and zero inline onclick in public/ assets', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const file of ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.ok(!content.includes('.innerHTML'), `${file} must not use .innerHTML`);
      assert.ok(!/\bonclick\s*=/i.test(content), `${file} must not use inline onclick`);
    }
  });

  await t.test('57. Tamper-evident SHA-256 audit log verifies 100% intact across all operations', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: AUDITOR_KEY });
    assert.equal(res.status, 200);
    assert.equal(res.json.valid, true);
    assert.ok(res.json.count >= 25);
  });

  await t.test('58. Audit chain tamper detection flags modified audit entry immediately', async () => {
    const log = app.store.getState().auditLog;
    const origSummary = log[1].summary;
    log[1].summary = 'TAMPERED AUDIT ENTRY';
    const broken = await reqJson(baseUrl, 'GET', '/api/audit/verify', { apiKey: AUDITOR_KEY });
    assert.equal(broken.status, 200);
    assert.equal(broken.json.valid, false);
    assert.equal(broken.json.reason, 'HASH_MISMATCH');
    log[1].summary = origSummary;
  });

  await t.test('59. All primary collection list endpoints return 200 OK', async () => {
    const routes = [
      '/api/networks',
      '/api/controls',
      '/api/network-nodes',
      '/api/audits',
      '/api/change-patches',
      '/api/incidents',
      '/api/vendors',
      '/api/waivers',
      '/api/vault',
      '/api/portal/invites',
      '/api/webhooks',
      '/api/audit',
    ];
    for (const r of routes) {
      const res = await reqJson(baseUrl, 'GET', r, { apiKey: CISO_KEY });
      assert.equal(res.status, 200, `Expected 200 for ${r}`);
    }
  });

  await t.test('60. Atomic JSON persistence survives full server cold restart with intact audit chain & networks', async () => {
    await app.close();
    const restarted = createTelcoSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
    const { url: restartedUrl } = await restarted.listen(0);
    try {
      const ov = await reqJson(restartedUrl, 'GET', '/api/overview', { apiKey: CISO_KEY });
      assert.equal(ov.status, 200);
      assert.equal(ov.json.totalNetworks, 3);
      assert.equal(ov.json.networksPassed, 2);

      const auditVer = await reqJson(restartedUrl, 'GET', '/api/audit/verify', { apiKey: AUDITOR_KEY });
      assert.equal(auditVer.status, 200);
      assert.equal(auditVer.json.valid, true);
    } finally {
      await restarted.close();
    }
  });
});
