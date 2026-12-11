import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  generateEd25519KeyPair,
  generateLicenseKey,
  normalizeMachineFingerprint,
  signOfflineCertificate,
  validateLicenseKeyFormat,
  verifyOfflineCertificate
} from '../src/crypto-engine.js';
import { verifyAuditChain } from '../src/audit-chain.js';
import { signGenericBillingWebhook, signStripeWebhook } from '../src/billing-webhooks.js';
import { verifyOutboundWebhook } from '../src/webhook-dispatcher.js';
import { LicenseVaultStore } from '../src/store.js';
import { createLicenseVaultServer } from '../src/server.js';
import {
  LicenseVaultClient,
  expressLicenseGuard,
  generateMachineFingerprint
} from '../sdk/index.js';

function tmpDataPath(tag) {
  return path.join(os.tmpdir(), `licensevault-test-${tag}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
}

function cleanupFile(p) {
  try {
    if (p && fs.existsSync(p)) fs.unlinkSync(p);
  } catch {
    // Ignore cleanup race
  }
}

async function startTestServer(opts = {}) {
  const dataFile = opts.dataFile || tmpDataPath('srv');
  const adminKey = opts.adminApiKey || 'lv_test_admin_secret_999';
  const { server, store } = createLicenseVaultServer({
    dataFile,
    adminApiKey: adminKey,
    seedDemo: opts.seedDemo ?? true,
    allowPrivateWebhooks: opts.allowPrivateWebhooks ?? false
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    server,
    store,
    baseUrl,
    adminKey,
    dataFile,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
      if (!opts.keepFile) cleanupFile(dataFile);
    }
  };
}

test('1. Ed25519 offline certificate signing, verification, and tamper rejection', () => {
  const kp1 = generateEd25519KeyPair('Product A');
  const kp2 = generateEd25519KeyPair('Other Product');
  const fp = normalizeMachineFingerprint('prod-server-alpha');
  const nowMs = Date.now();

  const cert = signOfflineCertificate(
    {
      licenseId: 'lic_crypto_1',
      status: 'active',
      machineFingerprint: fp,
      entitlements: { sso: true, maxSeats: 10 },
      issuedAt: new Date(nowMs - 1000).toISOString(),
      certExpiresAt: new Date(nowMs + 3600_000).toISOString(),
      licenseExpiresAt: new Date(nowMs + 86400_000).toISOString()
    },
    kp1
  );

  // Valid offline verification
  const ok = verifyOfflineCertificate(cert.token, kp1.publicKeyPem, {
    nowMs,
    machineFingerprint: 'prod-server-alpha',
    requiredFeature: 'sso'
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.code, 'VALID');
  assert.equal(ok.payload.entitlements.maxSeats, 10);

  // Tamper payload (escalate maxSeats to 9999)
  const [prefix, payloadB64, sigB64] = cert.token.split('.');
  const tamperedObj = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  tamperedObj.entitlements.maxSeats = 9999;
  const tamperedToken = `${prefix}.${Buffer.from(JSON.stringify(tamperedObj)).toString('base64url')}.${sigB64}`;
  const tamperedRes = verifyOfflineCertificate(tamperedToken, kp1.publicKeyPem, { nowMs });
  assert.equal(tamperedRes.valid, false);
  assert.equal(tamperedRes.code, 'INVALID_SIGNATURE');

  // Wrong public key
  const wrongKeyRes = verifyOfflineCertificate(cert.token, kp2.publicKeyPem, { nowMs });
  assert.equal(wrongKeyRes.valid, false);
  assert.equal(wrongKeyRes.code, 'INVALID_SIGNATURE');

  // Missing entitlement
  const missingEnt = verifyOfflineCertificate(cert.token, kp1.publicKeyPem, { nowMs, requiredFeature: 'whiteLabel' });
  assert.equal(missingEnt.valid, false);
  assert.equal(missingEnt.code, 'ENTITLEMENT_MISSING');
});

test('2. License key CRC-16 checksum validation catches typos instantly', () => {
  const key = generateLicenseKey('AGPRO');
  assert.equal(validateLicenseKeyFormat(key).valid, true);
  assert.equal(validateLicenseKeyFormat(key.toLowerCase()).valid, true);

  // Mutate a single character in body segment -> checksum MUST fail
  const parts = key.split('-');
  const firstChar = parts[1][0];
  const swapped = firstChar === '2' ? '3' : '2';
  const typoKey = `${parts[0]}-${swapped}${parts[1].slice(1)}-${parts[2]}-${parts[3]}-${parts[4]}`;
  const res = validateLicenseKeyFormat(typoKey);
  assert.equal(res.valid, false);
  assert.match(res.reason, /checksum mismatch/i);

  // Ambiguous characters (0/O/1/I/L) rejected
  assert.equal(validateLicenseKeyFormat('AGPRO-0000-1111-OOOO-LLLL').valid, false);
});

test('3. Ed25519 zero-downtime key rotation with dual-key ring verification', async () => {
  const ctx = await startTestServer();
  try {
    const prod = ctx.store.listProducts()[0];
    const oldKid = prod.signingKey.kid;
    const demoLic = ctx.store.listLicenses({ productId: prod.id })[0];

    // Issue offline cert under old key
    const { certificate: oldCert } = ctx.store.issueOfflineCertificateByAdmin(demoLic.id);
    assert.equal(oldCert.kid, oldKid);

    // Rotate key via Admin API
    const rotRes = await fetch(`${ctx.baseUrl}/api/admin/products/${prod.id}/rotate-key`, {
      method: 'POST',
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(rotRes.status, 200);
    const { product: rotated } = await rotRes.json();
    assert.notEqual(rotated.signingKey.kid, oldKid);
    assert.equal(rotated.previousKeys.length, 1);
    assert.equal(rotated.previousKeys[0].kid, oldKid);

    // Fetch public key ring (no admin key needed)
    const ringRes = await fetch(`${ctx.baseUrl}/api/v1/products/${prod.slug}/public-key`);
    assert.equal(ringRes.status, 200);
    const ring = await ringRes.json();
    assert.equal(ring.publicKeysPem.length, 2);

    // Old cert STILL verifies against public key ring (with verifiedWithBackupKey = true)
    const oldVerify = verifyOfflineCertificate(oldCert.token, ring.publicKeysPem);
    assert.equal(oldVerify.valid, true);
    assert.equal(oldVerify.verifiedWithBackupKey, true);

    // New cert signed with new kid verifies with primary key
    const { certificate: newCert } = ctx.store.issueOfflineCertificateByAdmin(demoLic.id);
    assert.equal(newCert.kid, rotated.signingKey.kid);
    const newVerify = verifyOfflineCertificate(newCert.token, ring.publicKeysPem);
    assert.equal(newVerify.valid, true);
    assert.equal(newVerify.verifiedWithBackupKey, false);
  } finally {
    await ctx.close();
  }
});

test('4. Node-Locked seat limit enforcement, idempotent re-activation, and deactivation release', async () => {
  const ctx = await startTestServer();
  try {
    // Create a 2-seat node-locked license
    const createRes = await fetch(`${ctx.baseUrl}/api/admin/licenses`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.adminKey },
      body: JSON.stringify({
        productSlug: 'slapulse-agency',
        policySlug: 'agency-retainer-pro',
        customerName: 'SeatTest Agency',
        customerEmail: 'ops@seattest.io',
        maxMachines: 2
      })
    });
    assert.equal(createRes.status, 201);
    const { license } = await createRes.json();
    const rawKey = license.licenseKey;

    const activate = (fp, name) =>
      fetch(`${ctx.baseUrl}/api/v1/activate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ licenseKey: rawKey, fingerprint: fp, machineName: name, platform: 'win32-x64' })
      });

    // Seat 1 & Seat 2 succeed
    const r1 = await activate('host-01', 'Laptop 1');
    assert.equal(r1.status, 200);
    const r2 = await activate('host-02', 'Laptop 2');
    assert.equal(r2.status, 200);

    // Re-activating host-01 is idempotent (still 2/2)
    const r1Again = await activate('host-01', 'Laptop 1 Renamed');
    assert.equal(r1Again.status, 200);
    const r1Body = await r1Again.json();
    assert.equal(r1Body.alreadyActivated, true);
    assert.equal(r1Body.license.activeSeatCount, 2);

    // Seat 3 blocked with 409 SEAT_LIMIT_REACHED
    const r3 = await activate('host-03', 'Laptop 3');
    assert.equal(r3.status, 409);
    const r3Body = await r3.json();
    assert.equal(r3Body.error, 'SEAT_LIMIT_REACHED');

    // Deactivate host-02 frees a seat
    const deact = await fetch(`${ctx.baseUrl}/api/v1/deactivate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: rawKey, fingerprint: 'host-02' })
    });
    assert.equal(deact.status, 200);
    const deactBody = await deact.json();
    assert.equal(deactBody.activeSeats, 1);

    // Now host-03 succeeds!
    const r3Retry = await activate('host-03', 'Laptop 3');
    assert.equal(r3Retry.status, 200);
    assert.equal((await r3Retry.json()).license.activeSeatCount, 2);
  } finally {
    await ctx.close();
  }
});

test('5. Floating license concurrency, heartbeat renewal, and automatic stale lease reaping', async () => {
  const store = new LicenseVaultStore({ seedDemo: false });
  const prod = store.createProduct({ name: 'FloatTool', keyPrefix: 'FLTT' });
  const pol = store.createPolicy({
    productId: prod.id,
    name: 'Float 1-Seat',
    model: 'FLOATING',
    maxMachines: 1,
    leaseTtlSec: 60,
    heartbeatIntervalSec: 20
  });
  const lic = await store.createLicense({
    productId: prod.id,
    policyId: pol.id,
    customerName: 'CI Runner Farm',
    customerEmail: 'ci@runner.dev'
  });

  const t0 = Date.now();
  await store.activateMachine({ licenseKey: lic.licenseKey, fingerprint: 'runner-a', machineName: 'Runner A', nowMs: t0 });

  // At t0 + 30s, runner-a heartbeats -> lease stays alive until t0 + 90s
  const hb = await store.heartbeatMachine({ licenseKey: lic.licenseKey, fingerprint: 'runner-a', nowMs: t0 + 30_000 });
  assert.equal(hb.ok, true);

  // At t0 + 50s, runner-b is STILL blocked because runner-a's lease is fresh
  await assert.rejects(
    () => store.activateMachine({ licenseKey: lic.licenseKey, fingerprint: 'runner-b', nowMs: t0 + 50_000 }),
    (err) => err.code === 'SEAT_LIMIT_REACHED'
  );

  // At t0 + 95s (> 60s after last heartbeat at t0 + 30s), runner-a is auto-reaped and runner-b acquires the seat!
  const actB = await store.activateMachine({ licenseKey: lic.licenseKey, fingerprint: 'runner-b', nowMs: t0 + 95_000 });
  assert.equal(actB.valid, true);
  assert.equal(actB.license.activeSeatCount, 1);
  assert.equal(store.state.counters.leasesReaped, 1);
});

test('6. Perpetual + Updates semver/maintenance window gating & subscription grace period', async () => {
  const store = new LicenseVaultStore({ seedDemo: false });
  const prod = store.createProduct({ name: 'PerpApp', keyPrefix: 'PERP' });

  // Perpetual + Updates policy
  const perpPol = store.createPolicy({
    productId: prod.id,
    name: 'Perpetual Pro',
    model: 'PERPETUAL_WITH_UPDATES',
    maxMachines: 2,
    durationDays: 365
  });
  const perpLic = await store.createLicense({
    productId: prod.id,
    policyId: perpPol.id,
    customerName: 'Perp Buyer',
    customerEmail: 'perp@buyer.io',
    updatesUntil: '2026-06-01T00:00:00.000Z',
    maxAllowedVersion: '2.5.0'
  });

  // Even far in 2028, running v2.5.0 released before updatesUntil is VALID forever!
  const vOk = await store.validateLicense({
    licenseKey: perpLic.licenseKey,
    appVersion: '2.5.0',
    appReleaseDate: '2026-05-15T00:00:00.000Z',
    nowMs: Date.parse('2028-01-01T00:00:00.000Z')
  });
  assert.equal(vOk.valid, true);

  // Attempting to run v2.6.0 exceeds maxAllowedVersion
  const vVerFail = await store.validateLicense({
    licenseKey: perpLic.licenseKey,
    appVersion: '2.6.0',
    nowMs: Date.parse('2028-01-01T00:00:00.000Z')
  });
  assert.equal(vVerFail.valid, false);
  assert.equal(vVerFail.code, 'UPDATE_WINDOW_EXPIRED');

  // Attempting to run a build released after updatesUntil fails
  const vDateFail = await store.validateLicense({
    licenseKey: perpLic.licenseKey,
    appReleaseDate: '2026-09-01T00:00:00.000Z',
    nowMs: Date.parse('2028-01-01T00:00:00.000Z')
  });
  assert.equal(vDateFail.valid, false);
  assert.equal(vDateFail.code, 'UPDATE_WINDOW_EXPIRED');

  // Subscription with 5-day grace period
  const subPol = store.createPolicy({
    productId: prod.id,
    name: 'Monthly Sub',
    model: 'SUBSCRIPTION',
    maxMachines: 2,
    durationDays: 30,
    gracePeriodDays: 5
  });
  const expIso = '2026-10-01T00:00:00.000Z';
  const subLic = await store.createLicense({
    productId: prod.id,
    policyId: subPol.id,
    customerName: 'Sub Buyer',
    customerEmail: 'sub@buyer.io',
    expiresAt: expIso
  });

  // 2 days past expiry -> VALID_IN_GRACE
  const inGrace = await store.validateLicense({
    licenseKey: subLic.licenseKey,
    nowMs: Date.parse('2026-10-03T00:00:00.000Z')
  });
  assert.equal(inGrace.valid, true);
  assert.equal(inGrace.code, 'VALID_IN_GRACE');
  assert.equal(inGrace.inGracePeriod, true);

  // 6 days past expiry -> LICENSE_EXPIRED
  const afterGrace = await store.validateLicense({
    licenseKey: subLic.licenseKey,
    nowMs: Date.parse('2026-10-07T00:00:00.000Z')
  });
  assert.equal(afterGrace.valid, false);
  assert.equal(afterGrace.code, 'LICENSE_EXPIRED');
});

test('7. Official SDK offline-first fallback, clock-rollback detection, and machine mismatch rejection', async () => {
  const ctx = await startTestServer();
  const demoLic = ctx.store.listLicenses()[0];
  const client = new LicenseVaultClient({
    baseUrl: ctx.baseUrl,
    productSlug: demoLic.productSlug,
    machineFingerprint: 'sdk-offline-host-01',
    machineName: 'Airgap Node'
  });

  // Activate online -> caches Ed25519 certificate & public key
  const act = await client.activate(demoLic.demoKey);
  assert.equal(act.valid, true);
  assert.ok(client.cachedCertificate?.token?.startsWith('LV1.'));
  assert.equal(client.hasFeature(act, 'sso'), true);
  assert.equal(client.getEntitlement(act, 'maxAgents'), 100);

  // Shut down server completely to simulate air-gapped network outage!
  await ctx.close();

  // Offline fallback MUST succeed using cached Ed25519 certificate
  const nowMs = Date.now();
  const offlineOk = await client.validateWithOfflineFallback(demoLic.demoKey, { nowMs, requiredFeature: 'sso' });
  assert.equal(offlineOk.valid, true);
  assert.equal(offlineOk.mode, 'offline');

  // Clock rollback attack (turn system clock back 2 hours) -> MUST reject!
  const rollback = await client.validateWithOfflineFallback(demoLic.demoKey, {
    nowMs: nowMs - 2 * 3600_000,
    offlineOnly: true
  });
  assert.equal(rollback.valid, false);
  assert.equal(rollback.code, 'CLOCK_ROLLBACK_DETECTED');

  // Copy certificate to a different machine fingerprint -> MUST reject!
  const wrongMachine = verifyOfflineCertificate(client.cachedCertificate, client.publicKeysPem, {
    nowMs,
    machineFingerprint: 'stolen-laptop-fingerprint'
  });
  assert.equal(wrongMachine.valid, false);
  assert.equal(wrongMachine.code, 'MACHINE_MISMATCH');

  // Offline lease expiry (jump 30 days ahead) -> MUST reject!
  const leaseExpired = verifyOfflineCertificate(client.cachedCertificate, client.publicKeysPem, {
    nowMs: nowMs + 30 * 86400_000,
    machineFingerprint: 'sdk-offline-host-01'
  });
  assert.equal(leaseExpired.valid, false);
  assert.equal(leaseExpired.code, 'OFFLINE_LEASE_EXPIRED');

  // Deterministic host fingerprint helper
  const fp1 = generateMachineFingerprint({ installId: 'inst-123' });
  const fp2 = generateMachineFingerprint({ installId: 'inst-123' });
  assert.equal(fp1, fp2);
  assert.match(fp1, /^fp_[a-f0-9]{40}$/);
});

test('8. Stripe & Paddle billing webhook HMAC verification, replay protection, idempotency, and lifecycle sync', async () => {
  const ctx = await startTestServer();
  try {
    const stripeSecret = ctx.store.state.billingConfig.stripeSecret;
    const paddleSecret = ctx.store.state.billingConfig.paddleSecret;

    // 1. Bad signature rejected with 401
    const badRes = await fetch(`${ctx.baseUrl}/api/webhooks/billing/stripe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': 't=1700000000,v1=deadbeef' },
      body: JSON.stringify({ id: 'evt_bad', type: 'checkout.session.completed' })
    });
    assert.equal(badRes.status, 401);

    // 2. Stale replay timestamp (> 5 min old) rejected with 401
    const checkoutPayload = JSON.stringify({
      id: 'evt_stripe_checkout_001',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_live_101',
          subscription: 'sub_stripe_live_101',
          customer_email: 'buyer@fintech.dev',
          customer_details: { name: 'FinTech Buyer', email: 'buyer@fintech.dev' },
          amount_total: 19900,
          currency: 'usd',
          metadata: { productSlug: 'agentgate-enterprise', policySlug: 'enterprise-floating' }
        }
      }
    });
    const staleSig = signStripeWebhook(checkoutPayload, stripeSecret, Math.floor(Date.now() / 1000) - 900);
    const staleRes = await fetch(`${ctx.baseUrl}/api/webhooks/billing/stripe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': staleSig },
      body: checkoutPayload
    });
    assert.equal(staleRes.status, 401);

    // 3. Valid signed checkout auto-provisions license
    const goodSig = signStripeWebhook(checkoutPayload, stripeSecret);
    const okRes = await fetch(`${ctx.baseUrl}/api/webhooks/billing/stripe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': goodSig },
      body: checkoutPayload
    });
    assert.equal(okRes.status, 200);
    const okBody = await okRes.json();
    assert.equal(okBody.processed, true);
    assert.equal(okBody.duplicate, false);
    assert.ok(okBody.license.licenseKey.startsWith('AGPRO-'));
    const provisionedId = okBody.license.id;

    // 4. Duplicate retry of same eventId is idempotent (no second license!)
    const dupRes = await fetch(`${ctx.baseUrl}/api/webhooks/billing/stripe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': goodSig },
      body: checkoutPayload
    });
    assert.equal(dupRes.status, 200);
    assert.equal((await dupRes.json()).duplicate, true);

    // 5. Stripe invoice.paid extends expiry
    const beforeExp = Date.parse(ctx.store.getLicenseRawById(provisionedId).expiresAt);
    const renewPayload = JSON.stringify({
      id: 'evt_stripe_renew_002',
      type: 'invoice.paid',
      data: { object: { subscription: 'sub_stripe_live_101', metadata: { extendDays: 45 } } }
    });
    const renewRes = await fetch(`${ctx.baseUrl}/api/webhooks/billing/stripe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': signStripeWebhook(renewPayload, stripeSecret) },
      body: renewPayload
    });
    assert.equal(renewRes.status, 200);
    const afterExp = Date.parse(ctx.store.getLicenseRawById(provisionedId).expiresAt);
    assert.ok(afterExp > beforeExp + 40 * 86400_000);

    // 6. Stripe charge.refunded revokes license immediately
    const refundPayload = JSON.stringify({
      id: 'evt_stripe_refund_003',
      type: 'charge.refunded',
      data: { object: { subscription: 'sub_stripe_live_101' } }
    });
    const refundRes = await fetch(`${ctx.baseUrl}/api/webhooks/billing/stripe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': signStripeWebhook(refundPayload, stripeSecret) },
      body: refundPayload
    });
    assert.equal(refundRes.status, 200);
    assert.equal(ctx.store.getLicenseRawById(provisionedId).status, 'revoked');

    // 7. Paddle signed transaction.completed also provisions cleanly
    const paddleBody = JSON.stringify({
      event_id: 'evt_paddle_001',
      event_type: 'transaction.completed',
      data: {
        id: 'txn_pdl_55',
        customer_email: 'paddle@studio.io',
        customer_name: 'Paddle Studio',
        custom_data: { productSlug: 'slapulse-agency', policySlug: 'agency-retainer-pro' }
      }
    });
    const paddleSig = signGenericBillingWebhook(paddleBody, paddleSecret);
    const pdlRes = await fetch(`${ctx.baseUrl}/api/webhooks/billing/paddle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Signature': paddleSig },
      body: paddleBody
    });
    assert.equal(pdlRes.status, 200);
    assert.equal((await pdlRes.json()).processed, true);
  } finally {
    await ctx.close();
  }
});

test('9. SSRF guard blocks cloud metadata/private IPs & live signed outbound webhook delivery verifies cleanly', async () => {
  // First verify default SSRF guard blocks internal targets
  const strictCtx = await startTestServer({ allowPrivateWebhooks: false });
  try {
    const ssrfTargets = [
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1:8080/hook',
      'http://localhost:3000/hook',
      'http://[::1]:8080/hook',
      'file:///etc/passwd',
      'https://user:pass@hooks.example.com/x'
    ];
    for (const badUrl of ssrfTargets) {
      const res = await fetch(`${strictCtx.baseUrl}/api/admin/webhooks`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': strictCtx.adminKey },
        body: JSON.stringify({ name: 'Bad Hook', url: badUrl })
      });
      assert.equal(res.status, 400, `Expected SSRF block for ${badUrl}`);
    }
  } finally {
    await strictCtx.close();
  }

  // Live signed delivery test to local sink with explicit allowPrivateWebhooks: true
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
  const sinkPort = sink.address().port;

  const ctx = await startTestServer({ allowPrivateWebhooks: true });
  try {
    const whRes = await fetch(`${ctx.baseUrl}/api/admin/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.adminKey },
      body: JSON.stringify({
        name: 'Local Test Sink',
        url: `http://127.0.0.1:${sinkPort}/events`,
        events: ['license.created', 'license.revoked']
      })
    });
    assert.equal(whRes.status, 201);
    const { webhook } = await whRes.json();

    // Creating a license emits signed `license.created` webhook
    const licRes = await fetch(`${ctx.baseUrl}/api/admin/licenses`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.adminKey },
      body: JSON.stringify({
        productSlug: 'agentgate-enterprise',
        customerName: 'Webhook Receiver Co',
        customerEmail: 'wh@receiver.io'
      })
    });
    assert.equal(licRes.status, 201);
    assert.equal(received.length, 1);

    const msg = received[0];
    assert.equal(msg.headers['x-licensevault-event'], 'license.created');
    const ver = verifyOutboundWebhook(
      msg.rawBody,
      msg.headers['x-licensevault-signature'],
      msg.headers['x-licensevault-timestamp'],
      webhook.secret
    );
    assert.equal(ver.valid, true);
  } finally {
    await ctx.close();
    await new Promise((resolve) => sink.close(resolve));
  }
});

test('10. Dual Auth isolation & Zero Leakage in Public Runtime and Customer Portal APIs', async () => {
  const ctx = await startTestServer();
  try {
    // Admin routes reject missing or wrong API key with 401
    const noKey = await fetch(`${ctx.baseUrl}/api/admin/dashboard`);
    assert.equal(noKey.status, 401);
    const badKey = await fetch(`${ctx.baseUrl}/api/admin/licenses`, { headers: { 'X-API-Key': 'wrong-key' } });
    assert.equal(badKey.status, 401);
    const metricsNoKey = await fetch(`${ctx.baseUrl}/metrics`);
    assert.equal(metricsNoKey.status, 401);

    // Public portal lookup requires NO admin key and MUST NOT leak privateKeyPem, keyHash, or adminNotes
    const demoLic = ctx.store.listLicenses()[0];
    const lookupRes = await fetch(`${ctx.baseUrl}/api/portal/lookup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: demoLic.demoKey })
    });
    assert.equal(lookupRes.status, 200);
    const rawText = await lookupRes.text();
    assert.equal(rawText.includes('PRIVATE KEY'), false);
    assert.equal(rawText.includes('adminNotes'), false);
    assert.equal(rawText.includes('priority SLA'), false);
    assert.equal(rawText.includes('keyHash'), false);

    // Public key endpoint never leaks private key
    const pkText = await (await fetch(`${ctx.baseUrl}/api/v1/products/${demoLic.productSlug}/public-key`)).text();
    assert.equal(pkText.includes('BEGIN PUBLIC KEY'), true);
    assert.equal(pkText.includes('PRIVATE KEY'), false);
  } finally {
    await ctx.close();
  }
});

test('11. Customer self-service portal seat release and offline .lic file download', async () => {
  const ctx = await startTestServer();
  try {
    const demoLic = ctx.store.listLicenses()[0];
    const activeBefore = demoLic.machines.filter((m) => m.status === 'active');
    assert.ok(activeBefore.length >= 1);

    // Customer releases one machine seat via portal
    const deactRes = await fetch(`${ctx.baseUrl}/api/portal/deactivate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: demoLic.demoKey, machineId: activeBefore[0].id })
    });
    assert.equal(deactRes.status, 200);
    assert.equal((await deactRes.json()).deactivated, true);

    // Customer downloads portable .lic file and verifies it offline!
    const licRes = await fetch(`${ctx.baseUrl}/api/portal/download-lic`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: demoLic.demoKey })
    });
    assert.equal(licRes.status, 200);
    const licJson = await licRes.json();
    assert.ok(licJson.token.startsWith('LV1.'));

    const ring = ctx.store.getProductPublicKeyRing(demoLic.productSlug);
    const verified = verifyOfflineCertificate(licJson.token, ring.publicKeysPem);
    assert.equal(verified.valid, true);
  } finally {
    await ctx.close();
  }
});

test('12. Exporters: Formula-Safe UTF-8 BOM CSV, XSS-safe A4 HTML Certificate, Prometheus /metrics, Forensic Bundle', async () => {
  const ctx = await startTestServer();
  try {
    // Issue license with Excel formula injection payload AND XSS payload in customerName
    const created = await ctx.store.createLicense({
      productSlug: 'agentgate-enterprise',
      customerName: '=CMD("calc")<script>alert(1)</script>',
      customerEmail: 'sec@test.io'
    });

    // 1. UTF-8 BOM CSV (raw EF BB BF bytes + formula neutralized with leading ')
    const csvRes = await fetch(`${ctx.baseUrl}/api/admin/export/licenses.csv`, {
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(csvRes.status, 200);
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    const csvText = csvBuf.toString('utf8');
    assert.equal(csvText.includes("'=CMD("), true);

    // 2. Printable A4 HTML Certificate escapes <script>
    const htmlRes = await fetch(`${ctx.baseUrl}/api/admin/licenses/${created.id}/certificate.html`, {
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.equal(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), true);
    assert.equal(html.includes('Ed25519 Cryptographic Proof'), true);

    // 3. Prometheus /metrics
    const metricsRes = await fetch(`${ctx.baseUrl}/metrics`, { headers: { 'X-API-Key': ctx.adminKey } });
    assert.equal(metricsRes.status, 200);
    const metrics = await metricsRes.text();
    assert.match(metrics, /licensevault_licenses_total\{status="active"\}/);
    assert.match(metrics, /licensevault_mrr_cents \d+/);
    assert.match(metrics, /licensevault_audit_chain_valid 1/);

    // 4. Forensic Bundle JSON (valid audit chain, zero private keys)
    const forensicRes = await fetch(`${ctx.baseUrl}/api/admin/export/forensic-bundle.json`, {
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(forensicRes.status, 200);
    const forensicRaw = await forensicRes.text();
    assert.equal(forensicRaw.includes('PRIVATE KEY'), false);
    const forensic = JSON.parse(forensicRaw);
    assert.equal(forensic.auditVerification.valid, true);
  } finally {
    await ctx.close();
  }
});

test('13. SHA-256 tamper-evident audit chain detects retrospective tampering', () => {
  const store = new LicenseVaultStore({ seedDemo: true });
  const initial = verifyAuditChain(store.state.auditChain);
  assert.equal(initial.valid, true);
  assert.ok(initial.total >= 1);

  // Add another action and verify intact
  store.createProduct({ name: 'AuditCheckApp', keyPrefix: 'AUDT' });
  assert.equal(verifyAuditChain(store.state.auditChain).valid, true);

  // Tamper with seq 1 details -> chain verification MUST fail at index 0
  store.state.auditChain[0].details.tampered = true;
  const tampered = verifyAuditChain(store.state.auditChain);
  assert.equal(tampered.valid, false);
  assert.equal(tampered.brokenAt, 0);
  assert.match(tampered.reason, /tamper detected/i);
});

test('14. Atomic disk persistence reload, expressLicenseGuard middleware, and UI-to-API route parity', async () => {
  const dataFile = tmpDataPath('persist');
  const ctx1 = await startTestServer({ dataFile, keepFile: true });
  let issuedKey;
  let originalKid;
  try {
    const prod = ctx1.store.createProduct({ name: 'ReloadApp', keyPrefix: 'RLOD' });
    originalKid = prod.signingKey.kid;
    const pol = ctx1.store.createPolicy({
      productId: prod.id,
      name: 'Reload Pro',
      model: 'NODE_LOCKED',
      maxMachines: 3,
      entitlements: { apiAccess: true }
    });
    const lic = await ctx1.store.createLicense({
      productId: prod.id,
      policyId: pol.id,
      customerName: 'Persist Corp',
      customerEmail: 'persist@corp.io'
    });
    issuedKey = lic.licenseKey;
  } finally {
    await ctx1.close();
  }

  // Reload brand-new server instance from same atomic JSON file
  const ctx2 = await startTestServer({ dataFile, keepFile: false });
  try {
    const reloadedProd = ctx2.store.getProductRaw('reloadapp');
    assert.ok(reloadedProd);
    assert.equal(reloadedProd.signingKey.kid, originalKid);
    assert.equal(verifyAuditChain(ctx2.store.state.auditChain).valid, true);

    // Test expressLicenseGuard middleware with SDK client
    const client = new LicenseVaultClient({
      baseUrl: ctx2.baseUrl,
      productSlug: 'reloadapp',
      machineFingerprint: 'middleware-host-01'
    });
    await client.activate(issuedKey);

    const guardPass = expressLicenseGuard({ client, licenseKey: issuedKey, requiredFeature: 'apiAccess' });
    let nextCalled = false;
    const mockReq = {};
    const mockRes = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; } };
    await guardPass(mockReq, mockRes, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(mockReq.licenseContext.valid, true);

    const guardFail = expressLicenseGuard({ client, licenseKey: issuedKey, requiredFeature: 'missingEnterpriseAddon' });
    let failNext = false;
    const failRes = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; } };
    await guardFail({}, failRes, () => { failNext = true; });
    assert.equal(failNext, false);
    assert.equal(failRes.statusCode, 403);
    assert.equal(failRes.body.error, 'ENTITLEMENT_MISSING');

    // UI static asset serving + UI-to-API route parity verification
    const indexRes = await fetch(`${ctx2.baseUrl}/`);
    assert.equal(indexRes.status, 200);
    assert.match(await indexRes.text(), /LicenseVault/);

    const portalRes = await fetch(`${ctx2.baseUrl}/portal`);
    assert.equal(portalRes.status, 200);
    assert.match(await portalRes.text(), /SELF-SERVICE PORTAL/);

    // Verify key admin UI API endpoints respond 200
    for (const ep of ['/api/admin/dashboard', '/api/admin/products', '/api/admin/policies', '/api/admin/licenses', '/api/admin/billing', '/api/admin/webhooks', '/api/admin/audit']) {
      const r = await fetch(`${ctx2.baseUrl}${ep}`, { headers: { 'X-API-Key': ctx2.adminKey } });
      assert.equal(r.status, 200, `Expected 200 for UI endpoint ${ep}`);
    }
  } finally {
    await ctx2.close();
  }
});
