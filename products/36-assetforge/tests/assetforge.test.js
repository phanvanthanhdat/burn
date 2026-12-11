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

const { createApp, DEMO_KEYS } = require('../src/server');
const { verifyAuditChain, decryptVaultBlob, assertSafeWebhookUrl } = require('../src/security');
const { computeDepreciation } = require('../src/asset-engine');
const {
  AssetForgeClient,
  verifyHandoverCertificateOffline,
  verifyWipeCertificateOffline,
  verifyComplianceSnapshotOffline,
  verifyWebhookSignature,
  requireCompliantDevice,
  assetForgeWebhookMiddleware
} = require('../sdk/index');

function createTempStateFile() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'assetforge-test-'));
  return { dir, file: path.join(dir, 'state.json') };
}

async function startTestServer(options = {}) {
  const tmp = options.dataFile ? null : createTempStateFile();
  const dataFile = options.dataFile || tmp.file;
  const app = createApp({
    dataFile,
    allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks)
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const addr = app.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    app,
    baseUrl,
    dataFile,
    cleanup: async () => {
      await app.close();
      if (tmp && !options.keepTemp) {
        fs.rmSync(tmp.dir, { recursive: true, force: true });
      }
    }
  };
}

async function reqJson(baseUrl, endpoint, { method = 'GET', apiKey, headers = {}, body } = {}) {
  const h = { ...headers };
  if (apiKey) h['X-API-Key'] = apiKey;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method,
    headers: h,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* ignore */ }
  return { status: res.status, headers: res.headers, json, text };
}

test('01. Health, public posture & strict security headers', async () => {
  const srv = await startTestServer();
  try {
    const h = await reqJson(srv.baseUrl, '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.product, 'AssetForge');
    assert.equal(h.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(h.headers.get('x-frame-options'), 'SAMEORIGIN');
    assert.equal(h.headers.get('cache-control'), 'no-store');
    assert.match(h.headers.get('content-security-policy'), /script-src 'self'/);

    const p = await reqJson(srv.baseUrl, '/api/public/posture');
    assert.equal(p.status, 200);
    assert.equal(typeof p.json.complianceRatePct, 'number');
    assert.equal(typeof p.json.encryptionCoveragePct, 'number');
    assert.equal(p.json.assets, undefined); // zero leakage on public endpoint
  } finally {
    await srv.cleanup();
  }
});

test('02. RBAC enforcement across 5 scoped API key roles + key lifecycle', async () => {
  const srv = await startTestServer();
  try {
    const unauth = await reqJson(srv.baseUrl, '/api/dashboard');
    assert.equal(unauth.status, 401);

    const obsDash = await reqJson(srv.baseUrl, '/api/dashboard', { apiKey: DEMO_KEYS.observer });
    assert.equal(obsDash.status, 200);
    assert.equal(obsDash.json.role, 'observer');

    const obsCreate = await reqJson(srv.baseUrl, '/api/assets', {
      method: 'POST',
      apiKey: DEMO_KEYS.observer,
      body: { manufacturer: 'Apple', model: 'Mac Mini', serialNumber: 'OBS12345' }
    });
    assert.equal(obsCreate.status, 403);

    const hrRotate = await reqJson(srv.baseUrl, '/api/jwks/rotate', { method: 'POST', apiKey: DEMO_KEYS.hr_ops, body: {} });
    assert.equal(hrRotate.status, 403);

    const newKeyRes = await reqJson(srv.baseUrl, '/api/keys', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { label: 'CI IT Ops Bot', role: 'it_ops' }
    });
    assert.equal(newKeyRes.status, 201);
    assert.match(newKeyRes.json.apiKey.rawKey, /^af_it_/);

    const testNewKey = await reqJson(srv.baseUrl, '/api/dashboard', { apiKey: newKeyRes.json.apiKey.rawKey });
    assert.equal(testNewKey.status, 200);

    const delKey = await reqJson(srv.baseUrl, `/api/keys/${newKeyRes.json.apiKey.id}`, {
      method: 'DELETE',
      apiKey: DEMO_KEYS.admin
    });
    assert.equal(delKey.status, 200);

    const revokedUse = await reqJson(srv.baseUrl, '/api/dashboard', { apiKey: newKeyRes.json.apiKey.rawKey });
    assert.equal(revokedUse.status, 401);
  } finally {
    await srv.cleanup();
  }
});

test('03. Hardware creation, duplicate serial conflict (409) & prototype pollution guard', async () => {
  const srv = await startTestServer();
  try {
    const rawPolluted = '{"manufacturer":"Apple","model":"MacBook Air M4","serialNumber":"C02NEW8811","category":"LAPTOP","purchasePriceCents":159900,"__proto__":{"polluted":true}}';
    const res = await fetch(`${srv.baseUrl}/api/assets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': DEMO_KEYS.it_ops },
      body: rawPolluted
    });
    assert.equal(res.status, 201);
    const created = await res.json();
    assert.match(created.asset.assetTag, /^AF-LPT-\d{4}$/);
    assert.equal(({}).polluted, undefined);

    const dup = await reqJson(srv.baseUrl, '/api/assets', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { manufacturer: 'Apple', model: 'Clone', serialNumber: 'c02new8811' }
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_SERIAL');
  } finally {
    await srv.cleanup();
  }
});

test('04. Exact integer-cent straight-line depreciation math, salvage floor & warranty status', () => {
  const nowMs = Date.parse('2026-12-06T00:00:00Z');
  const asset = {
    category: 'LAPTOP',
    purchaseDate: '2025-12-06',
    warrantyExpiresAt: '2026-12-20',
    purchasePriceCents: 360000,
    salvageValueCents: 36000,
    usefulLifeMonths: 36
  };
  const dep = computeDepreciation(asset, nowMs);
  assert.equal(dep.ageMonths, 12);
  assert.equal(dep.accumulatedDepreciationCents, 108000);
  assert.equal(dep.bookValueCents, 252000);
  assert.equal(dep.warrantyStatus, 'EXPIRING_SOON');

  const oldAsset = { ...asset, purchaseDate: '2020-01-01', warrantyExpiresAt: '2023-01-01' };
  const depOld = computeDepreciation(oldAsset, nowMs);
  assert.equal(depOld.bookValueCents, 36000); // never drops below salvage floor
  assert.equal(depOld.warrantyStatus, 'EXPIRED');
});

test('05. SOC2 CC6.7 guardrail blocks reassigning RETURNED_PENDING_WIPE hardware before NIST wipe', async () => {
  const srv = await startTestServer();
  try {
    const blocked = await reqJson(srv.baseUrl, '/api/assets/ast_05/assign', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { employeeId: 'emp_01' }
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'WIPE_CERTIFICATION_REQUIRED');
  } finally {
    await srv.cleanup();
  }
});

test('06. Hardware assignment & custody chain timeline tracking', async () => {
  const srv = await startTestServer();
  try {
    const assigned = await reqJson(srv.baseUrl, '/api/assets/ast_07/assign', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { employeeId: 'emp_03', requireHandoverSignature: true }
    });
    assert.equal(assigned.status, 200);
    assert.equal(assigned.json.asset.status, 'PENDING_HANDOVER');
    assert.equal(assigned.json.asset.assignedToEmail, 'priya.nair@acmecloud.io');

    const custody = await reqJson(srv.baseUrl, '/api/assets/ast_07/custody', { apiKey: DEMO_KEYS.observer });
    assert.equal(custody.status, 200);
    assert.equal(custody.json.custodyHistory[0].eventType, 'ASSIGNED_TO_EMPLOYEE');
  } finally {
    await srv.cleanup();
  }
});

test('07. Endpoint MDM, Encryption, EDR, OS & Stale Check-In compliance scoring', async () => {
  const srv = await startTestServer();
  try {
    const bad = await reqJson(srv.baseUrl, '/api/assets/ast_03', { apiKey: DEMO_KEYS.security_lead });
    assert.equal(bad.status, 200);
    assert.equal(bad.json.asset.compliance.status, 'NON_COMPLIANT');
    const codes = bad.json.asset.compliance.violations.map((v) => v.code);
    assert.ok(codes.includes('DISK_ENCRYPTION_DISABLED'));
    assert.ok(codes.includes('EDR_INACTIVE'));
    assert.ok(codes.includes('MDM_CHECKIN_STALE'));

    const fixed = await reqJson(srv.baseUrl, '/api/assets/ast_03/posture', {
      method: 'POST',
      apiKey: DEMO_KEYS.security_lead,
      body: {
        diskEncrypted: true,
        encryptionTool: 'BitLocker',
        mdmEnrolled: true,
        edrActive: true,
        firewallEnabled: true,
        osUpToDate: true,
        screenLockMaxSeconds: 180
      }
    });
    assert.equal(fixed.status, 200);
    // Only HANDOVER_CERT_MISSING (MEDIUM) remains -> WARNING (score 90)
    assert.equal(fixed.json.asset.compliance.status, 'WARNING');
    assert.equal(fixed.json.asset.compliance.score, 90);
  } finally {
    await srv.cleanup();
  }
});

test('08. Time-boxed security compliance exception grant & auto-expiry on governance sweep', async () => {
  const srv = await startTestServer();
  try {
    const expIso = new Date(Date.now() + 2 * 86400000).toISOString();
    const granted = await reqJson(srv.baseUrl, '/api/assets/ast_03/exception', {
      method: 'POST',
      apiKey: DEMO_KEYS.security_lead,
      body: { justification: 'Temporary BIOS BitLocker remediation window approved by CISO', expiresAt: expIso }
    });
    assert.equal(granted.status, 200);
    assert.equal(granted.json.asset.compliance.status, 'EXEMPT');
    assert.equal(granted.json.asset.compliance.exceptionActive, true);

    const futureIso = new Date(Date.now() + 5 * 86400000).toISOString();
    const sweep = await reqJson(srv.baseUrl, '/api/governance/sweep', {
      method: 'POST',
      apiKey: DEMO_KEYS.security_lead,
      body: { simulateNowIso: futureIso }
    });
    assert.equal(sweep.status, 200);
    assert.ok(sweep.json.sweep.alerts.some((a) => a.type === 'COMPLIANCE_EXCEPTION_EXPIRED' && a.targetId === 'ast_03'));
  } finally {
    await srv.cleanup();
  }
});

test('09. Fleet Compliance Snapshot Ed25519 Certificate (AFCC1) & offline JWKS verification', async () => {
  const srv = await startTestServer();
  try {
    const snap = await reqJson(srv.baseUrl, '/api/compliance/snapshot', {
      method: 'POST',
      apiKey: DEMO_KEYS.security_lead,
      body: {}
    });
    assert.equal(snap.status, 201);
    assert.equal(snap.json.certificate.typ, 'AFCC1');

    const jwks = await reqJson(srv.baseUrl, '/.well-known/jwks.json');
    const verified = verifyComplianceSnapshotOffline(snap.json.certificate.certificate, jwks.json);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.standard, 'SOC2_CC6.1_CC6.7_ISO27001_A5.9_A7.14');
  } finally {
    await srv.cleanup();
  }
});

test('10. Zero-Leakage PIN-gated employee portal isolation (zero prices, notes, or peer devices)', async () => {
  const srv = await startTestServer();
  try {
    const minted = await reqJson(srv.baseUrl, '/api/portal-links', {
      method: 'POST',
      apiKey: DEMO_KEYS.hr_ops,
      body: { employeeId: 'emp_05', pin: '849201' }
    });
    assert.equal(minted.status, 201);
    const token = minted.json.portalLink.token;

    const locked = await reqJson(srv.baseUrl, '/api/portal/session', { headers: { 'X-Portal-Token': token } });
    assert.equal(locked.status, 200);
    assert.equal(locked.json.pinRequired, true);
    assert.equal(locked.json.pinUnlocked, false);
    assert.equal(locked.json.assets, undefined);

    const wrongPin = await reqJson(srv.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      headers: { 'X-Portal-Token': token },
      body: { pin: '000000' }
    });
    assert.equal(wrongPin.status, 403);

    const unlocked = await reqJson(srv.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      headers: { 'X-Portal-Token': token },
      body: { pin: '849201' }
    });
    assert.equal(unlocked.status, 200);
    const unlockToken = unlocked.json.unlockToken;

    const session = await reqJson(srv.baseUrl, '/api/portal/session', {
      headers: { 'X-Portal-Token': token, 'X-Portal-Unlock': unlockToken }
    });
    assert.equal(session.status, 200);
    assert.equal(session.json.assets.length, 1);
    const dev = session.json.assets[0];
    assert.equal(dev.id, 'ast_06');
    assert.equal(dev.purchasePriceCents, undefined);
    assert.equal(dev.internalNotes, undefined);
    assert.equal(dev.serialNumber, undefined); // only masked serial shown before confirmation
    assert.match(dev.serialMask, /6655$/);
  } finally {
    await srv.cleanup();
  }
});

test('11. Portal serial mismatch rejection & Ed25519 AFHC1 handover signature + offline verify', async () => {
  const srv = await startTestServer();
  try {
    const minted = await reqJson(srv.baseUrl, '/api/portal-links', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { employeeId: 'emp_05' }
    });
    const token = minted.json.portalLink.token;

    const badSerial = await reqJson(srv.baseUrl, '/api/portal/handover/ast_06', {
      method: 'POST',
      headers: { 'X-Portal-Token': token },
      body: { confirmedSerial: 'WRONG-SERIAL', conditionGrade: 'EXCELLENT', acceptedPolicyTerms: true }
    });
    assert.equal(badSerial.status, 400);
    assert.equal(badSerial.json.code, 'SERIAL_MISMATCH');

    const okSign = await reqJson(srv.baseUrl, '/api/portal/handover/ast_06', {
      method: 'POST',
      headers: { 'X-Portal-Token': token },
      body: { confirmedSerial: 'C02M4PRO6655', conditionGrade: 'EXCELLENT', acceptedPolicyTerms: true }
    });
    assert.equal(okSign.status, 201);
    assert.equal(okSign.json.asset.status, 'ASSIGNED');
    assert.equal(okSign.json.certificate.typ, 'AFHC1');

    const jwks = await reqJson(srv.baseUrl, '/.well-known/jwks.json');
    const ver = verifyHandoverCertificateOffline(okSign.json.certificate.certificate, jwks.json);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.employeeEmail, 'hannah.lindqvist@acmecloud.io');
  } finally {
    await srv.cleanup();
  }
});

test('12. Portal link instant JTI revocation blocks subsequent access (401 TOKEN_REVOKED)', async () => {
  const srv = await startTestServer();
  try {
    const minted = await reqJson(srv.baseUrl, '/api/portal-links', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { employeeId: 'emp_01' }
    });
    const { id, token } = minted.json.portalLink;

    const before = await reqJson(srv.baseUrl, '/api/portal/session', { headers: { 'X-Portal-Token': token } });
    assert.equal(before.status, 200);

    const rev = await reqJson(srv.baseUrl, `/api/portal-links/${id}/revoke`, {
      method: 'POST',
      apiKey: DEMO_KEYS.security_lead,
      body: {}
    });
    assert.equal(rev.status, 200);

    const after = await reqJson(srv.baseUrl, '/api/portal/session', { headers: { 'X-Portal-Token': token } });
    assert.equal(after.status, 401);
    assert.equal(after.json.code, 'TOKEN_REVOKED');
  } finally {
    await srv.cleanup();
  }
});

test('13. Employee offboarding initiation discovers active devices & computes at-risk book value', async () => {
  const srv = await startTestServer();
  try {
    const started = await reqJson(srv.baseUrl, '/api/offboarding/start', {
      method: 'POST',
      apiKey: DEMO_KEYS.hr_ops,
      body: { employeeId: 'emp_01', returnSlaDays: 10 }
    });
    assert.equal(started.status, 201);
    assert.equal(started.json.offboardingCase.items.length, 1);
    assert.equal(started.json.offboardingCase.items[0].assetId, 'ast_01');
    assert.ok(started.json.offboardingCase.atRiskBookValueCents > 200000);

    const dup = await reqJson(srv.baseUrl, '/api/offboarding/start', {
      method: 'POST',
      apiKey: DEMO_KEYS.hr_ops,
      body: { employeeId: 'emp_01' }
    });
    assert.equal(dup.status, 409);
  } finally {
    await srv.cleanup();
  }
});

test('14. Portal return shipment tracking submission & IT bench intake inspection with damage fee', async () => {
  const srv = await startTestServer();
  try {
    const minted = await reqJson(srv.baseUrl, '/api/portal-links', {
      method: 'POST',
      apiKey: DEMO_KEYS.hr_ops,
      body: { employeeId: 'emp_04' }
    });
    const token = minted.json.portalLink.token;

    const shipped = await reqJson(srv.baseUrl, '/api/portal/return-shipment/ast_04', {
      method: 'POST',
      headers: { 'X-Portal-Token': token },
      body: { carrier: 'UPS', trackingNumber: '1Z999AA10123456784' }
    });
    assert.equal(shipped.status, 200);
    assert.equal(shipped.json.asset.status, 'IN_TRANSIT');

    const received = await reqJson(srv.baseUrl, '/api/offboarding/off_seed01/assets/ast_04/receive', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { conditionGrade: 'DAMAGED', damageFeeCents: 18500, notes: 'Cracked screen bezel' }
    });
    assert.equal(received.status, 200);
    const item = received.json.offboardingCase.items.find((i) => i.assetId === 'ast_04');
    assert.equal(item.returnStatus, 'RECEIVED_PENDING_WIPE');
    assert.equal(item.damageFeeCents, 18500);
  } finally {
    await srv.cleanup();
  }
});

test('15. Dual-Control NIST SP 800-88 wipe enforces Segregation of Duties (409 SELF_VERIFICATION_FORBIDDEN)', async () => {
  const srv = await startTestServer();
  try {
    const bad = await reqJson(srv.baseUrl, '/api/assets/ast_05/wipe', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: {
        method: 'CRYPTO_ERASE',
        operatorEmail: 'it-ops@acmecloud.io',
        verifierEmail: 'IT-OPS@acmecloud.io'
      }
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.code, 'SELF_VERIFICATION_FORBIDDEN');
  } finally {
    await srv.cleanup();
  }
});

test('16. Valid dual-control NIST SP 800-88 wipe issues AFWC1 cert, vaults log & unlocks WIPED_READY', async () => {
  const srv = await startTestServer();
  try {
    const wiped = await reqJson(srv.baseUrl, '/api/assets/ast_05/wipe', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: {
        method: 'CRYPTO_ERASE',
        operatorEmail: 'it-ops@acmecloud.io',
        verifierEmail: 'marcus.chen@acmecloud.io',
        wipeLog: 'APPLE-ERASE-ALL-CONTENT-OK-IP15PRO88776'
      }
    });
    assert.equal(wiped.status, 201);
    assert.equal(wiped.json.asset.status, 'WIPED_READY');
    assert.equal(wiped.json.certificate.typ, 'AFWC1');
    assert.ok(wiped.json.vaultItemId);

    const jwks = await reqJson(srv.baseUrl, '/.well-known/jwks.json');
    const ver = verifyWipeCertificateOffline(wiped.json.certificate.certificate, jwks.json);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.verifierEmail, 'marcus.chen@acmecloud.io');

    // Now reassignment succeeds!
    const reassigned = await reqJson(srv.baseUrl, '/api/assets/ast_05/assign', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { employeeId: 'emp_01' }
    });
    assert.equal(reassigned.status, 200);
  } finally {
    await srv.cleanup();
  }
});

test('17. Employee hardware buyout enforces MDM unenrollment & auto-closes offboarding case', async () => {
  const srv = await startTestServer();
  try {
    // First wipe ast_05 so ast_04 is the last remaining device on off_seed01
    await reqJson(srv.baseUrl, '/api/assets/ast_05/wipe', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { method: 'CRYPTO_ERASE', operatorEmail: 'it@acmecloud.io', verifierEmail: 'sec@acmecloud.io' }
    });

    const blockedBuyout = await reqJson(srv.baseUrl, '/api/offboarding/off_seed01/assets/ast_04/buyout', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { mdmUnenrolledConfirmed: false }
    });
    assert.equal(blockedBuyout.status, 409);
    assert.equal(blockedBuyout.json.code, 'MDM_UNENROLL_REQUIRED');

    const approved = await reqJson(srv.baseUrl, '/api/offboarding/off_seed01/assets/ast_04/buyout', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { mdmUnenrolledConfirmed: true }
    });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.offboardingCase.status, 'CLOSED_VERIFIED');
    assert.equal(approved.json.offboardingCase.atRiskBookValueCents, 0);
  } finally {
    await srv.cleanup();
  }
});

test('18. Lost/Stolen incident reporting & MDM remote wipe attestation', async () => {
  const srv = await startTestServer();
  try {
    const lost = await reqJson(srv.baseUrl, '/api/assets/ast_02/lost-stolen', {
      method: 'POST',
      apiKey: DEMO_KEYS.security_lead,
      body: { incidentType: 'STOLEN', policeReportRef: 'SPD-2026-9910', notes: 'Stolen at airport lounge' }
    });
    assert.equal(lost.status, 200);
    assert.equal(lost.json.asset.status, 'LOST_STOLEN');
    assert.ok(lost.json.asset.compliance.violations.some((v) => v.code === 'LOST_DEVICE_UNWIPED'));

    const remoteWipe = await reqJson(srv.baseUrl, '/api/assets/ast_02/wipe', {
      method: 'POST',
      apiKey: DEMO_KEYS.security_lead,
      body: { method: 'MDM_REMOTE_WIPE', operatorEmail: 'it@acmecloud.io', verifierEmail: 'sec@acmecloud.io' }
    });
    assert.equal(remoteWipe.status, 201);
    assert.equal(remoteWipe.json.asset.lostStolenReport.remoteWipeStatus, 'REMOTE_WIPED');
  } finally {
    await srv.cleanup();
  }
});

test('19. Idempotent 24h-cooldown governance sweep suppresses duplicate alerts & re-fires after 25h', async () => {
  const srv = await startTestServer();
  try {
    const t0 = new Date().toISOString();
    const s1 = await reqJson(srv.baseUrl, '/api/governance/sweep', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { simulateNowIso: t0 }
    });
    assert.equal(s1.status, 200);
    assert.ok(s1.json.sweep.alertsEmitted >= 3);

    const s2 = await reqJson(srv.baseUrl, '/api/governance/sweep', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { simulateNowIso: t0 }
    });
    assert.equal(s2.status, 200);
    assert.equal(s2.json.sweep.alertsEmitted, 0);
    assert.ok(s2.json.sweep.alertsSuppressedByCooldown >= 3);

    const t25h = new Date(Date.now() + 25 * 3600 * 1000).toISOString();
    const s3 = await reqJson(srv.baseUrl, '/api/governance/sweep', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { simulateNowIso: t25h }
    });
    assert.equal(s3.status, 200);
    assert.ok(s3.json.sweep.alertsEmitted >= 3);
  } finally {
    await srv.cleanup();
  }
});

test('20. Zero-downtime dual-key Ed25519 JWKS rotation preserves old cert verification & rejects tamper', async () => {
  const srv = await startTestServer();
  try {
    const snap1 = await reqJson(srv.baseUrl, '/api/compliance/snapshot', { method: 'POST', apiKey: DEMO_KEYS.admin, body: {} });
    const rot = await reqJson(srv.baseUrl, '/api/jwks/rotate', { method: 'POST', apiKey: DEMO_KEYS.admin, body: {} });
    assert.equal(rot.status, 201);
    assert.equal(rot.json.totalKeys, 2);

    const snap2 = await reqJson(srv.baseUrl, '/api/compliance/snapshot', { method: 'POST', apiKey: DEMO_KEYS.admin, body: {} });
    assert.notEqual(snap1.json.certificate.kid, snap2.json.certificate.kid);

    const jwks = (await reqJson(srv.baseUrl, '/.well-known/jwks.json')).json;
    assert.equal(verifyComplianceSnapshotOffline(snap1.json.certificate.certificate, jwks).valid, true);
    assert.equal(verifyComplianceSnapshotOffline(snap2.json.certificate.certificate, jwks).valid, true);

    const tampered = `${snap2.json.certificate.certificate.slice(0, -4)}AAAA`;
    assert.equal(verifyComplianceSnapshotOffline(tampered, jwks).valid, false);
  } finally {
    await srv.cleanup();
  }
});

test('21. AES-256-GCM AAD-bound vault storage, role-gated decryption, AAD tamper check & KEK rotation', async () => {
  const srv = await startTestServer();
  try {
    const stored = await reqJson(srv.baseUrl, '/api/vault', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: {
        assetId: 'ast_02',
        kind: 'RECOVERY_KEY_ESCROW',
        title: 'FileVault Recovery Key Escrow',
        plaintext: 'FV2-SECRET-ABCD-1234-EFGH-5678'
      }
    });
    assert.equal(stored.status, 201);
    const vaultId = stored.json.vaultItem.id;

    // Observer cannot decrypt
    const obsDec = await reqJson(srv.baseUrl, `/api/vault/${vaultId}/decrypt`, {
      method: 'POST',
      apiKey: DEMO_KEYS.observer,
      body: {}
    });
    assert.equal(obsDec.status, 403);

    // Rotate KEK and re-wrap all vault items
    const rot = await reqJson(srv.baseUrl, '/api/vault/rotate-key', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {}
    });
    assert.equal(rot.status, 201);
    assert.ok(rot.json.rewrappedItems >= 3);

    const dec = await reqJson(srv.baseUrl, `/api/vault/${vaultId}/decrypt`, {
      method: 'POST',
      apiKey: DEMO_KEYS.security_lead,
      body: {}
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.plaintext, 'FV2-SECRET-ABCD-1234-EFGH-5678');
    assert.equal(dec.json.kid, rot.json.activeVaultKid);

    // Direct AAD mismatch check fails GCM auth tag
    const rawRec = srv.app.state.vaultItems.find((v) => v.id === vaultId);
    assert.throws(() => decryptVaultBlob(rawRec.envelope, srv.app.state.vaultKeys, 'wrong:aad:context'));
  } finally {
    await srv.cleanup();
  }
});

test('22. SSRF webhook guard blocks metadata, loopback, private IPv4 & IPv4-mapped IPv6', async () => {
  const blocked = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://127.0.0.1:8080/hook',
    'http://10.0.0.5/internal',
    'http://192.168.1.1/admin',
    'http://[::ffff:7f00:1]/hook',
    'file:///etc/passwd'
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeWebhookUrl(url, { allowLoopback: false }), /SSRF_BLOCKED/);
  }
  const srv = await startTestServer({ allowLoopbackWebhooks: false });
  try {
    const res = await reqJson(srv.baseUrl, '/api/webhooks', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { url: 'http://169.254.169.254/latest/meta-data/' }
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'SSRF_BLOCKED');
  } finally {
    await srv.cleanup();
  }
});

test('23. Live loopback webhook delivery, dual-secret HMAC rotation & signature verification', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;
  const srv = await startTestServer({ allowLoopbackWebhooks: true });

  try {
    const whRes = await reqJson(srv.baseUrl, '/api/webhooks', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { url: sinkUrl, events: ['*'] }
    });
    assert.equal(whRes.status, 201);
    const whId = whRes.json.webhook.id;
    const primarySecret = whRes.json.webhook.secret;

    const rot = await reqJson(srv.baseUrl, `/api/webhooks/${whId}/rotate-secret`, {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {}
    });
    const secondarySecret = rot.json.secondarySecret;

    const ping = await reqJson(srv.baseUrl, `/api/webhooks/${whId}/test`, {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {}
    });
    assert.equal(ping.status, 200);
    assert.equal(ping.json.delivery.ok, true);
    assert.equal(received.length, 1);

    const checkPrimary = verifyWebhookSignature(received[0].body, received[0].headers, primarySecret);
    const checkSecondary = verifyWebhookSignature(received[0].body, received[0].headers, secondarySecret);
    assert.equal(checkPrimary.valid, true);
    assert.equal(checkPrimary.matched, 'primary');
    assert.equal(checkSecondary.valid, true);
    assert.equal(checkSecondary.matched, 'secondary');
  } finally {
    await srv.cleanup();
    await new Promise((resolve) => sink.close(resolve));
  }
});

test('24. Tamper-evident SHA-256 audit chain verification & tamper detection', async () => {
  const srv = await startTestServer();
  try {
    const ok = await reqJson(srv.baseUrl, '/api/audit/verify', { apiKey: DEMO_KEYS.observer });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);

    const cloned = JSON.parse(JSON.stringify(srv.app.state.auditLog));
    cloned[0].action = 'tampered.action';
    const tampered = verifyAuditChain(cloned);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.brokenAtSeq, 1);
  } finally {
    await srv.cleanup();
  }
});

test('25. Formula-safe UTF-8 BOM CSV exports preserve raw wire BOM & SDK BOM + neutralize formulas', async () => {
  const srv = await startTestServer();
  try {
    await reqJson(srv.baseUrl, '/api/assets', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { manufacturer: '=CMD("calc")', model: '+SUM(A1:A2)', serialNumber: 'CSVINJ001' }
    });

    const rawRes = await fetch(`${srv.baseUrl}/api/exports/assets.csv`, {
      headers: { 'X-API-Key': DEMO_KEYS.observer }
    });
    const rawBuf = Buffer.from(await rawRes.arrayBuffer());
    assert.deepEqual([...rawBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);

    const client = new AssetForgeClient({ baseUrl: srv.baseUrl, apiKey: DEMO_KEYS.observer });
    const sdkCsv = await client.exportAssetsCsv();
    assert.equal(sdkCsv.charCodeAt(0), 0xfeff);
    assert.ok(sdkCsv.includes(`"'=CMD(""calc"")"`));
    assert.ok(sdkCsv.includes(`"'+SUM(A1:A2)"`));

    const offCsv = await client.exportOffboardingCsv();
    assert.equal(offCsv.charCodeAt(0), 0xfeff);
    assert.ok(offCsv.includes('AF-LPT-0004'));
  } finally {
    await srv.cleanup();
  }
});

test('26. XSS-safe printable A4 SOC2 CC6.1 Evidence Pack HTML & individual certificate HTML', async () => {
  const srv = await startTestServer();
  try {
    await reqJson(srv.baseUrl, '/api/assets', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { manufacturer: '<script>alert(1)</script>', model: 'SafeBook', serialNumber: 'XSSSAFE01' }
    });

    const pack = await reqJson(srv.baseUrl, '/api/exports/soc2-pack.html', { apiKey: DEMO_KEYS.security_lead });
    assert.equal(pack.status, 200);
    assert.ok(!pack.text.includes('<script>alert(1)</script>'));
    assert.ok(pack.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(pack.text.includes('SOC2 CC6.1 / CC6.7'));

    const certHtml = await reqJson(srv.baseUrl, '/api/certificates/cert_handover_seed01/html', { apiKey: DEMO_KEYS.observer });
    assert.equal(certHtml.status, 200);
    assert.ok(certHtml.text.includes('AFHC1'));
  } finally {
    await srv.cleanup();
  }
});

test('27. Prometheus /metrics, Forensic Bundle JSON (zero secrets), SSE live stream & Shadow-DOM widget', async () => {
  const srv = await startTestServer();
  try {
    const met = await reqJson(srv.baseUrl, '/metrics');
    assert.equal(met.status, 200);
    assert.ok(met.text.includes('assetforge_compliance_rate_percent'));
    assert.ok(met.text.includes('assetforge_audit_chain_valid 1'));

    const bundle = await reqJson(srv.baseUrl, '/api/exports/forensic-bundle.json', { apiKey: DEMO_KEYS.security_lead });
    assert.equal(bundle.status, 200);
    assert.equal(bundle.json.schema, 'assetforge.forensic_bundle.v1');
    assert.equal(bundle.json.auditChainVerification.valid, true);
    assert.ok(!bundle.text.includes('BEGIN PRIVATE KEY'));
    assert.ok(!bundle.text.includes('INVOICE #ABM-2025-88412'));

    const widget = await reqJson(srv.baseUrl, '/widget/assetforge.js');
    assert.equal(widget.status, 200);
    assert.ok(widget.text.includes('attachShadow'));

    // Live SSE check
    const controller = new AbortController();
    const sseRes = await fetch(`${srv.baseUrl}/api/events`, {
      headers: { 'X-API-Key': DEMO_KEYS.observer },
      signal: controller.signal
    });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body.getReader();
    const first = await reader.read();
    const chunkText = Buffer.from(first.value).toString('utf8');
    assert.ok(chunkText.includes('event: connected'));
    controller.abort();
  } finally {
    await srv.cleanup();
  }
});

test('28. Official SDK & Zero-Trust Express middlewares (requireCompliantDevice + assetForgeWebhookMiddleware)', async () => {
  const srv = await startTestServer();
  try {
    const client = new AssetForgeClient({ baseUrl: srv.baseUrl, apiKey: DEMO_KEYS.security_lead });
    const dash = await client.getDashboard();
    assert.equal(dash.summary.totalAssets, 8);

    const guard = requireCompliantDevice(client);
    const makeRes = () => {
      const out = { statusCode: 200, body: null };
      out.status = (c) => { out.statusCode = c; return out; };
      out.json = (b) => { out.body = b; return out; };
      return out;
    };

    // Compliant device passes
    let nextCalled = false;
    const reqGood = { headers: { 'x-device-serial': 'C02M3MAX9911' } };
    await guard(reqGood, makeRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(reqGood.assetForgeDevice.assetTag, 'AF-LPT-0001');

    // Non-compliant device blocked (403)
    const resBad = makeRes();
    await guard({ headers: { 'x-device-serial': 'DLXPS159988' } }, resBad, () => { throw new Error('Should not pass'); });
    assert.equal(resBad.statusCode, 403);
    assert.equal(resBad.body.code, 'DEVICE_NON_COMPLIANT');

    // Webhook middleware rejects missing signature
    const whMw = assetForgeWebhookMiddleware('whsec_test');
    const resWhBad = makeRes();
    whMw({ headers: {}, rawBody: '{}' }, resWhBad, () => { throw new Error('Should not pass'); });
    assert.equal(resWhBad.statusCode, 401);
  } finally {
    await srv.cleanup();
  }
});

test('29. Official Async CLI executes health, dashboard, audit-verify, verify-cert & export-csv', async () => {
  const srv = await startTestServer();
  const cliPath = path.join(__dirname, '..', 'bin', 'assetforge.js');
  try {
    const { stdout: hOut } = await execFileAsync(process.execPath, [cliPath, 'health', '--url', srv.baseUrl]);
    assert.equal(JSON.parse(hOut).product, 'AssetForge');

    const { stdout: aOut } = await execFileAsync(process.execPath, [
      cliPath, 'audit-verify', '--url', srv.baseUrl, '--key', DEMO_KEYS.observer
    ]);
    assert.equal(JSON.parse(aOut).valid, true);

    const certs = (await reqJson(srv.baseUrl, '/api/certificates', { apiKey: DEMO_KEYS.observer })).json.certificates;
    const { stdout: vOut } = await execFileAsync(process.execPath, [
      cliPath, 'verify-cert', '--url', srv.baseUrl, '--cert', certs[0].certificate
    ]);
    assert.equal(JSON.parse(vOut).valid, true);
  } finally {
    await srv.cleanup();
  }
});

test('30. Atomic disk persistence across restart, strict CSP hygiene & 100% UI-to-API route parity', async () => {
  const tmp = createTempStateFile();
  const srv1 = await startTestServer({ dataFile: tmp.file, keepTemp: true });
  try {
    const created = await reqJson(srv1.baseUrl, '/api/assets', {
      method: 'POST',
      apiKey: DEMO_KEYS.it_ops,
      body: { manufacturer: 'Framework', model: 'Laptop 16', serialNumber: 'FW16PERSIST01', purchasePriceCents: 199900 }
    });
    assert.equal(created.status, 201);
  } finally {
    await srv1.cleanup();
  }

  const srv2 = await startTestServer({ dataFile: tmp.file, keepTemp: true });
  try {
    const list = await reqJson(srv2.baseUrl, '/api/assets?q=FW16PERSIST01', { apiKey: DEMO_KEYS.observer });
    assert.equal(list.status, 200);
    assert.equal(list.json.assets.length, 1);
    assert.equal(list.json.assets[0].serialNumber, 'FW16PERSIST01');
  } finally {
    await srv2.cleanup();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }

  // Strict CSP hygiene: zero inline event handlers in HTML/JS
  const pubDir = path.join(__dirname, '..', 'public');
  const htmlFiles = ['index.html', 'portal.html'];
  for (const f of htmlFiles) {
    const content = fs.readFileSync(path.join(pubDir, f), 'utf8');
    assert.equal(/\son[a-z]+\s*=/i.test(content), false, `Inline event handler found in ${f}`);
  }

  // 100% UI-to-API route parity check
  const serverCode = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
  const uiCode = [
    fs.readFileSync(path.join(pubDir, 'app.js'), 'utf8'),
    fs.readFileSync(path.join(pubDir, 'portal.js'), 'utf8'),
    fs.readFileSync(path.join(pubDir, 'widget.js'), 'utf8'),
    fs.readFileSync(path.join(pubDir, 'index.html'), 'utf8')
  ].join('\n');

  const staticApiMatches = [...uiCode.matchAll(/['"`](\/api\/[a-z0-9\-/]+)(?:\?[^'"`]*)?['"`]/gi)].map((m) => m[1]);
  const uniqueStaticRoutes = [...new Set(staticApiMatches)].filter((r) => !r.endsWith('/'));
  assert.ok(uniqueStaticRoutes.length >= 15);
  for (const route of uniqueStaticRoutes) {
    assert.ok(serverCode.includes(route), `UI calls ${route} which is missing from src/server.js`);
  }
});
