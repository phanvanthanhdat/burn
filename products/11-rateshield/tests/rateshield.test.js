import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { RateLimiterEngine, normalizePolicy } from '../src/limiter-engine.js';
import { WalletLedgerEngine } from '../src/wallet-ledger.js';
import { MeteringEngine, rateUsageQuantity } from '../src/metering-engine.js';
import { validateWebhookUrl, verifyWebhookSignature } from '../src/security.js';
import { createRateShieldServer } from '../src/server.js';
import { RateShieldClient, rateShieldMiddleware } from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

function makeTempFile(name = 'rateshield-test.json') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rateshield-'));
  return { dir, file: path.join(dir, name) };
}

test('1. Token Bucket, Sliding Window, Fixed Window & Concurrency Semaphore algorithms + Atomic Rollback', () => {
  const engine = new RateLimiterEngine();
  const baseMs = 1_700_000_000_000;

  // Token bucket burst=3, limit=2/10s (0.2 tok/sec)
  const tb = normalizePolicy({ id: 'tb1', name: 'TB', algorithm: 'token_bucket', limit: 2, burst: 3, windowSec: 10 });
  assert.equal(engine.evaluate({ policies: [tb], tenantId: 't1', cost: 2, nowMs: baseMs }).allowed, true);
  assert.equal(engine.evaluate({ policies: [tb], tenantId: 't1', cost: 1, nowMs: baseMs }).allowed, true);
  const blockedTb = engine.evaluate({ policies: [tb], tenantId: 't1', cost: 1, nowMs: baseMs });
  assert.equal(blockedTb.allowed, false);
  assert.ok(Number(blockedTb.headers['Retry-After']) >= 1);
  // After 5 seconds, 1 token refilled
  assert.equal(engine.evaluate({ policies: [tb], tenantId: 't1', cost: 1, nowMs: baseMs + 5000 }).allowed, true);

  // Sliding window weighted boundary protection
  const sw = normalizePolicy({ id: 'sw1', name: 'SW', algorithm: 'sliding_window', limit: 4, windowSec: 10 });
  const wStart = Math.floor(baseMs / 10000) * 10000;
  assert.equal(engine.evaluate({ policies: [sw], tenantId: 't2', cost: 4, nowMs: wStart + 9000 }).allowed, true);
  // 2s into next window -> prevWeight=0.8 -> effective=3.2 -> adding 1 would be 4.2 > 4 -> BLOCKED!
  assert.equal(engine.evaluate({ policies: [sw], tenantId: 't2', cost: 1, nowMs: wStart + 12000 }).allowed, false);
  // 3s into next window -> prevWeight=0.7 -> effective=2.8 -> adding 1 is 3.8 <= 4 -> ALLOWED!
  assert.equal(engine.evaluate({ policies: [sw], tenantId: 't2', cost: 1, nowMs: wStart + 13000 }).allowed, true);

  // Atomic rollback: wide policy + tight policy together -> tight rejects -> wide must NOT lose quota!
  const wide = normalizePolicy({ id: 'wide', name: 'Wide', algorithm: 'fixed_window', limit: 10, windowSec: 60, priority: 1 });
  const tight = normalizePolicy({ id: 'tight', name: 'Tight', algorithm: 'fixed_window', limit: 1, windowSec: 60, priority: 2 });
  assert.equal(engine.evaluate({ policies: [wide, tight], tenantId: 't3', cost: 1, nowMs: baseMs }).allowed, true);
  const rejected = engine.evaluate({ policies: [wide, tight], tenantId: 't3', cost: 1, nowMs: baseMs });
  assert.equal(rejected.allowed, false);
  // Wide policy must still have 9 remaining (not 8) because rollback restored it
  const dryWide = engine.evaluate({ policies: [wide], tenantId: 't3', cost: 1, nowMs: baseMs, dryRun: true });
  assert.equal(dryWide.limitingPolicy.remaining, 8); // 10 - 1 (prior) - 1 (dry check) = 8

  // Concurrency semaphore acquire + reject + release
  const conc = normalizePolicy({ id: 'c1', name: 'Conc', algorithm: 'concurrency', limit: 2, leaseTtlSec: 30 });
  const l1 = engine.evaluate({ policies: [conc], tenantId: 't4', cost: 1, nowMs: baseMs });
  const l2 = engine.evaluate({ policies: [conc], tenantId: 't4', cost: 1, nowMs: baseMs });
  const l3 = engine.evaluate({ policies: [conc], tenantId: 't4', cost: 1, nowMs: baseMs });
  assert.equal(l1.allowed, true);
  assert.equal(l2.allowed, true);
  assert.equal(l3.allowed, false);
  assert.equal(engine.releaseConcurrencyLease(l1.leaseIds[0]).released, true);
  assert.equal(engine.evaluate({ policies: [conc], tenantId: 't4', cost: 1, nowMs: baseMs }).allowed, true);
});

test('2. Double-Entry Credit Wallet FEFO Lot Order, Idempotency, Hard-Block vs Soft-Overage & Tamper Detection', () => {
  const w = new WalletLedgerEngine();
  const now = Date.now();
  const soon = new Date(now + 3600_000).toISOString();

  // Paid non-expiring lot first, expiring promo lot second
  w.grantCredits({ tenantId: 't1', credits: 100, source: 'paid', idempotencyKey: 'g-paid' });
  w.grantCredits({ tenantId: 't1', credits: 30, source: 'promo', expiresAt: soon, idempotencyKey: 'g-promo' });
  // Idempotent replay MUST NOT double-credit
  const replay = w.grantCredits({ tenantId: 't1', credits: 30, source: 'promo', expiresAt: soon, idempotencyKey: 'g-promo' });
  assert.equal(replay.idempotentReplay, true);
  assert.equal(w.getWalletSummary('t1').availableCredits, 130);

  // Debit 40 -> FEFO must consume ALL 30 expiring promo first, then 10 from paid!
  const deb = w.debitCredits({ tenantId: 't1', credits: 40, idempotencyKey: 'd-1' });
  assert.equal(deb.allowed, true);
  assert.equal(w.getWalletSummary('t1').availableCredits, 90);
  assert.equal(w.getWalletSummary('t1').activeLots.length, 1);
  assert.equal(w.getWalletSummary('t1').activeLots[0].source, 'paid');
  assert.equal(w.getWalletSummary('t1').activeLots[0].remainingCredits, 90);

  // Hard block when debit exceeds available
  const hardFail = w.debitCredits({ tenantId: 't1', credits: 95 });
  assert.equal(hardFail.allowed, false);
  assert.equal(hardFail.code, 'INSUFFICIENT_CREDITS');

  // Soft overage tenant allows negative up to overageCap
  w.ensureWallet('t-soft', { updateConfig: true, overagePolicy: 'soft_overage', overageCapCredits: 50 });
  w.grantCredits({ tenantId: 't-soft', credits: 20, source: 'paid' });
  const softOk = w.debitCredits({ tenantId: 't-soft', credits: 60 });
  assert.equal(softOk.allowed, true);
  assert.equal(w.getWalletSummary('t-soft').availableCredits, -40);
  assert.ok(softOk.alerts.some((a) => a.event === 'wallet.overage_started'));
  const softExceed = w.debitCredits({ tenantId: 't-soft', credits: 15 });
  assert.equal(softExceed.allowed, false);

  // Verify double-entry SHA-256 ledger + zero global trial balance drift
  const integrityOk = w.verifyIntegrity();
  assert.equal(integrityOk.valid, true);
  assert.equal(integrityOk.trialBalanceNetMicro, 0);

  // Tamper detection: mutate one ledger entry description/amount
  w.entries[0].amountMicro += 1;
  const tampered = w.verifyIntegrity();
  assert.equal(tampered.valid, false);
  assert.ok(tampered.errors.some((e) => e.includes('Tampered entry')));
});

test('3. Two-Phase AI Credit Reservations (Reserve -> Settle w/ Refund, Release, and Expiration Sweep)', () => {
  const w = new WalletLedgerEngine();
  const now = Date.now();
  w.grantCredits({ tenantId: 'ai-1', credits: 100, source: 'paid' });

  // Reserve 40, settle actual 15.25 -> 24.75 automatically refunded
  const hold1 = w.reserveCredits({ tenantId: 'ai-1', estimatedCredits: 40, ttlSec: 120, nowMs: now });
  assert.equal(hold1.allowed, true);
  assert.equal(w.getWalletSummary('ai-1').availableCredits, 60);
  assert.equal(w.getWalletSummary('ai-1').reservedCredits, 40);

  const settle1 = w.settleReservation({ reservationId: hold1.reservation.id, actualCredits: 15.25, nowMs: now + 1000 });
  assert.equal(settle1.reservation.status, 'settled');
  assert.equal(settle1.reservation.refundedCredits, 24.75);
  assert.equal(w.getWalletSummary('ai-1').availableCredits, 84.75);
  assert.equal(w.getWalletSummary('ai-1').reservedCredits, 0);

  // Reserve 20 with short TTL, then sweep after expiry -> auto-released to available
  const hold2 = w.reserveCredits({ tenantId: 'ai-1', estimatedCredits: 20, ttlSec: 10, nowMs: now });
  assert.equal(w.getWalletSummary('ai-1').availableCredits, 64.75);
  const sweep = w.sweepExpiredLots(now + 20_000);
  assert.equal(sweep.expiredReservations.length, 1);
  assert.equal(w.getWalletSummary('ai-1').availableCredits, 84.75);
  assert.equal(w.getWalletSummary('ai-1').reservedCredits, 0);

  // Expiring promo lot sweep
  w.grantCredits({ tenantId: 'ai-1', credits: 10, source: 'promo', expiresAt: new Date(now + 5000).toISOString() });
  assert.equal(w.getWalletSummary('ai-1', now).availableCredits, 94.75);
  const lotSweep = w.sweepExpiredLots(now + 10_000);
  assert.equal(lotSweep.expiredLots.length, 1);
  assert.equal(w.getWalletSummary('ai-1', now + 10_000).availableCredits, 84.75);

  // Entire ledger reconciles with zero drift
  const check = w.verifyIntegrity();
  assert.equal(check.valid, true);
  assert.equal(check.trialBalanceNetMicro, 0);
});

test('4. Graduated Tiered Pricing & Monthly Quota Watermark Threshold Alerts (50/80/95/100%)', () => {
  const rule = {
    metric: 'llm_input_tokens',
    pricingModel: 'graduated',
    tiers: [
      { upTo: 100_000, creditsPerUnit: 0.001 },
      { upTo: 200_000, creditsPerUnit: 0.0005 },
      { upTo: null, creditsPerUnit: 0.0002 }
    ]
  };
  // 150k tokens from 0 => 100k*0.001 (100) + 50k*0.0005 (25) = 125 credits
  const rated = rateUsageQuantity(rule, 150_000, 0);
  assert.equal(rated.credits, 125);

  const metering = new MeteringEngine();
  const wallet = new WalletLedgerEngine();
  wallet.grantCredits({ tenantId: 'm1', credits: 1000, source: 'paid' });

  // Monthly quota = 100 credits; use 60 credits (20k output tokens @ 0.003) -> fires 50%
  const r1 = metering.recordUsage({
    tenantId: 'm1',
    metric: 'llm_output_tokens',
    quantity: 20_000,
    idempotencyKey: 'm-evt-1',
    walletEngine: wallet,
    monthlyQuotaCredits: 100
  });
  assert.equal(r1.allowed, true);
  assert.equal(r1.event.credits, 60);
  assert.deepEqual(r1.alerts.map((a) => a.thresholdPercent), [50]);

  // Duplicate idempotencyKey must NOT double charge or re-fire alert
  const r1Dup = metering.recordUsage({
    tenantId: 'm1',
    metric: 'llm_output_tokens',
    quantity: 20_000,
    idempotencyKey: 'm-evt-1',
    walletEngine: wallet,
    monthlyQuotaCredits: 100
  });
  assert.equal(r1Dup.idempotentReplay, true);
  assert.equal(wallet.getWalletSummary('m1').availableCredits, 940);

  // Use 40 more credits -> total 100 (100%) -> fires 80, 95, 100 once (not 50 again!)
  const r2 = metering.recordUsage({
    tenantId: 'm1',
    metric: 'llm_output_tokens',
    quantity: 13_334,
    walletEngine: wallet,
    monthlyQuotaCredits: 100
  });
  assert.deepEqual(r2.alerts.map((a) => a.thresholdPercent), [80, 95, 100]);
});

test('5. SSRF Guard blocks Cloud Metadata, Localhost, RFC1918 Private IPv4 & IPv6', () => {
  assert.equal(validateWebhookUrl('http://169.254.169.254/latest/meta-data/').valid, false);
  assert.equal(validateWebhookUrl('http://127.0.0.1:4110/api/health').valid, false);
  assert.equal(validateWebhookUrl('http://localhost:8080/hook').valid, false);
  assert.equal(validateWebhookUrl('http://10.0.0.5/internal').valid, false);
  assert.equal(validateWebhookUrl('http://192.168.1.10/hook').valid, false);
  assert.equal(validateWebhookUrl('http://[::1]:3000/hook').valid, false);
  assert.equal(validateWebhookUrl('http://metadata.google.internal/computeMetadata/v1/').valid, false);
  assert.equal(validateWebhookUrl('ftp://example.com/hook').valid, false);
  assert.equal(validateWebhookUrl('https://user:pass@example.com/hook').valid, false);
  assert.equal(validateWebhookUrl('https://hooks.example.com/rateshield').valid, true);
});

test('6. Live HTTP Server: Auth, Scoped Tenant-Pinned RBAC, Plans/Tenants/Policies CRUD & Hot Check', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url } = await srv.start();
  try {
    // Public health works without key
    const health = await fetch(`${url}/api/health`).then((r) => r.json());
    assert.equal(health.status, 'ok');
    assert.equal(health.ledgerValid, true);

    // Unauthenticated API blocked with 401
    const unauth = await fetch(`${url}/api/overview`);
    assert.equal(unauth.status, 401);

    const client = new RateShieldClient({ baseUrl: url, apiKey: 'rs_test_admin' });
    // Create scoped token pinned strictly to indie-dev with check+read scopes
    const tokRes = await fetch(`${url}/api/tokens`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({ name: 'indie-scoped', tenantId: 'indie-dev', scopes: ['check', 'read'] })
    }).then((r) => r.json());
    assert.ok(tokRes.token.startsWith('rs_tok_'));

    // Scoped token CAN check indie-dev
    const okCheck = await fetch(`${url}/api/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': tokRes.token },
      body: JSON.stringify({ tenantId: 'indie-dev', resource: '/v1/ping' })
    });
    assert.equal(okCheck.status, 200);
    assert.ok(okCheck.headers.get('ratelimit-limit'));

    // Scoped token CANNOT check acme-ai (cross-tenant 403!)
    const crossTenant = await fetch(`${url}/api/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': tokRes.token },
      body: JSON.stringify({ tenantId: 'acme-ai', resource: '/v1/ping' })
    });
    assert.equal(crossTenant.status, 403);

    // Scoped token CANNOT grant credits (missing wallet scope -> 403!)
    const noWalletScope = await fetch(`${url}/api/wallets/indie-dev/grant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': tokRes.token },
      body: JSON.stringify({ credits: 100 })
    });
    assert.equal(noWalletScope.status, 403);

    // Revoke token -> 401 immediately
    await fetch(`${url}/api/tokens/${tokRes.record.id}/revoke`, {
      method: 'POST',
      headers: { 'x-api-key': 'rs_test_admin' }
    });
    const afterRevoke = await fetch(`${url}/api/wallets/indie-dev`, {
      headers: { 'x-api-key': tokRes.token }
    });
    assert.equal(afterRevoke.status, 401);

    // Ledger verify via SDK
    const ledger = await client.verifyLedger();
    assert.equal(ledger.valid, true);
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('7. Live Credit Gate (402 Payment Required) & SDK withCreditReservation Auto-Settle + Auto-Release', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url } = await srv.start();
  try {
    const client = new RateShieldClient({ baseUrl: url, apiKey: 'rs_test_admin' });

    // Create low-balance tenant on hard_block plan
    await fetch(`${url}/api/tenants`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({ id: 'tiny-bot', name: 'Tiny Bot', planId: 'starter', initialCredits: 50 })
    });

    // Check requiring 60 credits -> 402 recommended & allowed=false
    const blocked = await client.check({ tenantId: 'tiny-bot', resource: '/v1/chat', requireCredits: 60 });
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.code, 'INSUFFICIENT_CREDITS');
    assert.equal(blocked.httpStatusRecommended, 402);

    // Two-phase SDK wrapper success: reserves 30, settles 12.5 -> balance 37.5
    const wrappedOk = await client.withCreditReservation(
      { tenantId: 'tiny-bot', estimatedCredits: 30, reference: 'llm-call-1' },
      async () => ({ result: 'hello world', actualCredits: 12.5 })
    );
    assert.equal(wrappedOk.result, 'hello world');
    assert.equal(wrappedOk.wallet.availableCredits, 37.5);
    assert.equal(wrappedOk.wallet.reservedCredits, 0);

    // Two-phase SDK wrapper error: reserves 20, throws -> auto-releases full 20 back to 37.5!
    await assert.rejects(
      () =>
        client.withCreditReservation({ tenantId: 'tiny-bot', estimatedCredits: 20 }, async () => {
          throw new Error('Upstream LLM timeout');
        }),
      /Upstream LLM timeout/
    );
    const walletAfterErr = await client.getWallet('tiny-bot');
    assert.equal(walletAfterErr.availableCredits, 37.5);
    assert.equal(walletAfterErr.reservedCredits, 0);

    const verified = await client.verifyLedger();
    assert.equal(verified.valid, true);
    assert.equal(verified.trialBalanceNetMicro, 0);
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('8. Live Signed Outbound Webhooks (HMAC-SHA256 + Dual-Secret Rotation + Replay Protection)', async () => {
  const { dir, file } = makeTempFile();
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkPort = sink.address().port;

  const srv = createRateShieldServer({
    port: 0,
    dataFile: file,
    adminApiKey: 'rs_test_admin',
    allowPrivateWebhooks: true
  });
  const { url } = await srv.start();

  try {
    // Register webhook
    const whCreate = await fetch(`${url}/api/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({
        name: 'Local Sink',
        url: `http://127.0.0.1:${sinkPort}/hook`,
        events: ['*']
      })
    }).then((r) => r.json());
    const oldSecret = whCreate.webhook.secret;

    // Rotate secret -> dual-secret signatures active
    const rotated = await fetch(`${url}/api/webhooks/${whCreate.webhook.id}/rotate`, {
      method: 'POST',
      headers: { 'x-api-key': 'rs_test_admin' }
    }).then((r) => r.json());
    const newSecret = rotated.webhook.secret;
    assert.notEqual(newSecret, oldSecret);

    // Fire test webhook
    const testFire = await fetch(`${url}/api/webhooks/${whCreate.webhook.id}/test`, {
      method: 'POST',
      headers: { 'x-api-key': 'rs_test_admin' }
    }).then((r) => r.json());
    assert.equal(testFire.delivery.status, 'delivered');
    assert.equal(received.length, 1);

    const pkt = received[0];
    const sigHdr = pkt.headers['x-rateshield-signature'];
    const tsHdr = pkt.headers['x-rateshield-timestamp'];

    // Both oldSecret AND newSecret verify cleanly during dual-secret rotation!
    assert.equal(verifyWebhookSignature(pkt.body, sigHdr, tsHdr, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(pkt.body, sigHdr, tsHdr, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(pkt.body, sigHdr, tsHdr, 'wrong_secret').valid, false);
    // Replay protection rejects stale timestamp
    assert.equal(
      verifyWebhookSignature(pkt.body, sigHdr, tsHdr, newSecret, { toleranceSec: 60, nowSec: Number(tsHdr) + 600 }).valid,
      false
    );
  } finally {
    await srv.close();
    await new Promise((r) => sink.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('9. Zero-Leakage HMAC Embeddable Customer Usage Portal & Strict Tenant Isolation', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url } = await srv.start();
  try {
    const client = new RateShieldClient({ baseUrl: url, apiKey: 'rs_test_admin' });
    const minted = await client.mintPortalToken({
      tenantId: 'novachat-labs',
      ttlSec: 1800,
      allowExport: true,
      brandingName: 'NovaChat Billing Portal'
    });
    assert.ok(minted.token.startsWith('rs_portal_'));

    // Summary strictly contains novachat-labs and zero admin keys/other tenants
    const sumRes = await fetch(`${url}/api/portal/summary?token=${encodeURIComponent(minted.token)}`);
    assert.equal(sumRes.status, 200);
    const sum = await sumRes.json();
    assert.equal(sum.tenant.id, 'novachat-labs');
    assert.equal(sum.branding.name, 'NovaChat Billing Portal');
    assert.equal(sum.ledgerProof.valid, true);
    assert.equal(JSON.stringify(sum).includes('acme-ai'), false);
    assert.equal(JSON.stringify(sum).includes('rs_test_admin'), false);

    // Portal ledger strictly contains only novachat-labs entries
    const led = await fetch(`${url}/api/portal/ledger?token=${encodeURIComponent(minted.token)}`).then((r) => r.json());
    assert.ok(led.entries.length > 0);
    assert.ok(led.entries.every((e) => e.tenantId === 'novachat-labs'));

    // Tampered token rejected with 401
    const badRes = await fetch(`${url}/api/portal/summary?token=${encodeURIComponent(minted.token + 'x')}`);
    assert.equal(badRes.status, 401);

    // Portal export disabled enforces 403
    const noExp = await client.mintPortalToken({ tenantId: 'novachat-labs', allowExport: false });
    const blockedCsv = await fetch(`${url}/api/portal/export/csv?token=${encodeURIComponent(noExp.token)}`);
    assert.equal(blockedCsv.status, 403);
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('10. Express/HTTP rateShieldMiddleware: 200+Headers, 429 Block, Auto-Release Lease & Fail-Open', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url } = await srv.start();

  // Create tight policy limit=2 for tenant 'mw-tenant'
  await fetch(`${url}/api/tenants`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
    body: JSON.stringify({ id: 'mw-tenant', name: 'MW Tenant', planId: 'starter', initialCredits: 100 })
  });
  await fetch(`${url}/api/policies`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
    body: JSON.stringify({
      name: 'MW Tight Limit',
      scope: 'tenant',
      tenantId: 'mw-tenant',
      resourcePattern: '/v1/mw/*',
      algorithm: 'fixed_window',
      limit: 2,
      windowSec: 60,
      priority: 1
    })
  });

  const mw = rateShieldMiddleware({
    baseUrl: url,
    apiKey: 'rs_test_admin',
    getTenantId: (req) => req.headers['x-tenant-id'] || 'mw-tenant'
  });

  const appServer = http.createServer((req, res) => {
    mw(req, res, () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, allowed: req.rateShield?.allowed }));
    });
  });
  await new Promise((r) => appServer.listen(0, '127.0.0.1', r));
  const appUrl = `http://127.0.0.1:${appServer.address().port}`;

  try {
    const r1 = await fetch(`${appUrl}/v1/mw/test`, { headers: { 'x-tenant-id': 'mw-tenant' } });
    const r2 = await fetch(`${appUrl}/v1/mw/test`, { headers: { 'x-tenant-id': 'mw-tenant' } });
    const r3 = await fetch(`${appUrl}/v1/mw/test`, { headers: { 'x-tenant-id': 'mw-tenant' } });
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r3.status, 429);
    assert.ok(r3.headers.get('retry-after'));
    assert.ok(r1.headers.get('ratelimit-limit'));

    // Fail-open middleware when RateShield is unreachable
    const failOpenMw = rateShieldMiddleware({
      baseUrl: 'http://127.0.0.1:1',
      apiKey: 'bad',
      timeoutMs: 300,
      failOpen: true
    });
    let nextCalled = false;
    await failOpenMw(
      { headers: {}, url: '/x', socket: {} },
      { setHeader() {}, end() {}, once() {} },
      () => { nextCalled = true; }
    );
    assert.equal(nextCalled, true);
  } finally {
    await new Promise((r) => appServer.close(r));
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('11. Exports: Formula-Safe UTF-8 BOM CSV, XSS-Safe A4 Statement HTML, Prometheus /metrics & Forensic Bundle', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url } = await srv.start();
  try {
    // Inject formula-attack & XSS payload into tenant name and grant description
    await fetch(`${url}/api/tenants`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({ id: 'xss-co', name: '<script>alert(1)</script> Corp', planId: 'starter' })
    });
    await fetch(`${url}/api/wallets/xss-co/grant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({ credits: 50, description: '=CMD("calc") Formula Injection' })
    });

    // CSV must start with UTF-8 BOM (EF BB BF) and neutralize leading '=' with "'"
    const csvBuf = Buffer.from(
      await fetch(`${url}/api/export/ledger.csv?tenantId=xss-co`, { headers: { 'x-api-key': 'rs_test_admin' } }).then((r) => r.arrayBuffer())
    );
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    const csvText = csvBuf.toString('utf8');
    assert.ok(csvText.includes("'=CMD"));

    // A4 Statement HTML must escape <script>
    const html = await fetch(`${url}/api/export/statement/xss-co.html`, {
      headers: { 'x-api-key': 'rs_test_admin' }
    }).then((r) => r.text());
    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.includes('DOUBLE-ENTRY LEDGER VERIFIED'));

    // Prometheus /metrics
    const metrics = await fetch(`${url}/metrics`).then((r) => r.text());
    assert.ok(metrics.includes('rateshield_checks_total'));
    assert.ok(metrics.includes('rateshield_credits_available_total'));

    // Forensic Bundle JSON
    const forensic = await fetch(`${url}/api/export/forensic.json`, {
      headers: { 'x-api-key': 'rs_test_admin' }
    }).then((r) => r.json());
    assert.equal(forensic.integrity.ledger.valid, true);
    assert.equal(forensic.integrity.auditTrail.valid, true);
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('12. Real-Time SSE Stream pushes live rate-limit decision events', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url } = await srv.start();
  try {
    const controller = new AbortController();
    const ssePromise = (async () => {
      const res = await fetch(`${url}/api/stream?apiKey=rs_test_admin`, { signal: controller.signal });
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        if (buf.includes('event: decision')) {
          controller.abort();
          return buf;
        }
      }
      return buf;
    })();

    // Give SSE connection a moment to register, then trigger a decision
    await new Promise((r) => setTimeout(r, 120));
    await fetch(`${url}/api/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({ tenantId: 'acme-ai', resource: '/v1/sse-probe' })
    });

    const streamData = await ssePromise;
    assert.ok(streamData.includes('event: connected'));
    assert.ok(streamData.includes('event: decision'));
    assert.ok(streamData.includes('/v1/sse-probe'));
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('13. Atomic Disk Persistence Reload & Tamper-Evident Audit Chain Survival', async () => {
  const { dir, file } = makeTempFile();
  const srv1 = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url: url1 } = await srv1.start();

  await fetch(`${url1}/api/tenants`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
    body: JSON.stringify({ id: 'persist-co', name: 'Persist Co', planId: 'growth-ai', initialCredits: 777 })
  });
  await srv1.close();

  // Restart fresh server pointing at same data file
  const srv2 = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin', seedDemo: false });
  const { url: url2 } = await srv2.start();
  try {
    const t = await fetch(`${url2}/api/tenants/persist-co`, { headers: { 'x-api-key': 'rs_test_admin' } }).then((r) => r.json());
    assert.equal(t.tenant.name, 'Persist Co');
    assert.equal(t.wallet.availableCredits, 777);

    const ledger = await fetch(`${url2}/api/ledger/verify`, { headers: { 'x-api-key': 'rs_test_admin' } }).then((r) => r.json());
    assert.equal(ledger.valid, true);
    assert.equal(ledger.trialBalanceNetMicro, 0);

    const audit = await fetch(`${url2}/api/audit/verify`, { headers: { 'x-api-key': 'rs_test_admin' } }).then((r) => r.json());
    assert.equal(audit.valid, true);
  } finally {
    await srv2.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('14. Official CLI (bin/rateshield.js): status, check, meter, wallet, verify-ledger & portal-link', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_cli_key' });
  const { url } = await srv.start();
  const cliPath = path.join(ROOT_DIR, 'bin/rateshield.js');
  try {
    const { stdout: statusOut } = await execFileAsync(process.execPath, [cliPath, 'status', '--url', url, '--key', 'rs_cli_key']);
    assert.equal(JSON.parse(statusOut).status, 'ok');

    const { stdout: meterOut } = await execFileAsync(process.execPath, [
      cliPath, 'meter', '--url', url, '--key', 'rs_cli_key',
      '--tenant', 'acme-ai', '--metric', 'api_requests', '--qty', '10'
    ]);
    assert.equal(JSON.parse(meterOut).allowed, true);

    const { stdout: verifyOut } = await execFileAsync(process.execPath, [cliPath, 'verify-ledger', '--url', url, '--key', 'rs_cli_key']);
    assert.equal(JSON.parse(verifyOut).valid, true);

    const { stdout: portalOut } = await execFileAsync(process.execPath, [
      cliPath, 'portal-link', '--url', url, '--key', 'rs_cli_key', '--tenant', 'acme-ai', '--brand', 'Acme CLI'
    ]);
    assert.ok(JSON.parse(portalOut).fullUrl.includes('/portal?token=rs_portal_'));
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('15. Batch Metering, Batch Check, Suspended Tenant Block & Static UI + Route Parity Verification', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url } = await srv.start();
  try {
    const client = new RateShieldClient({ baseUrl: url, apiKey: 'rs_test_admin' });

    // Batch check
    const bc = await client.checkBatch([
      { tenantId: 'acme-ai', resource: '/v1/a', cost: 1 },
      { tenantId: 'novachat-labs', resource: '/v1/b', cost: 1 }
    ]);
    assert.equal(bc.results.length, 2);
    assert.equal(bc.results[0].allowed, true);

    // Batch meter
    const bm = await client.meterBatch([
      { tenantId: 'acme-ai', metric: 'api_requests', quantity: 5, idempotencyKey: 'bm-1' },
      { tenantId: 'novachat-labs', metric: 'image_generations', quantity: 2, idempotencyKey: 'bm-2' }
    ]);
    assert.equal(bm.count, 2);
    assert.equal(bm.results.every((r) => r.allowed), true);

    // Suspend tenant -> /api/check returns 403 TENANT_SUSPENDED
    await fetch(`${url}/api/tenants/indie-dev`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({ status: 'suspended' })
    });
    const susp = await fetch(`${url}/api/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({ tenantId: 'indie-dev', resource: '/v1/test' })
    });
    assert.equal(susp.status, 403);

    // Static assets served with 200
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js']) {
      const res = await fetch(`${url}${asset}`);
      assert.equal(res.status, 200, `Expected 200 for ${asset}`);
    }

    // Verify UI-to-API route parity: every /api/... path referenced in app.js & portal.js exists in server.js
    const serverSrc = fs.readFileSync(path.join(ROOT_DIR, 'src/server.js'), 'utf8');
    const uiSrc =
      fs.readFileSync(path.join(ROOT_DIR, 'public/app.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(ROOT_DIR, 'public/portal.js'), 'utf8');
    const staticApiRefs = [...uiSrc.matchAll(/['"`](\/api\/[a-z0-9/_-]+)(?:\?|\b)/gi)]
      .map((m) => m[1])
      .filter((r) => !r.endsWith('/'));
    for (const ref of new Set(staticApiRefs)) {
      const baseSeg = ref.split('/').slice(0, 3).join('/');
      assert.ok(serverSrc.includes(baseSeg), `UI route "${ref}" missing base handler "${baseSeg}" in server.js`);
    }
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('16. Live Event-Driven Webhooks fired automatically on rate_limit.exceeded & quota.threshold_crossed', async () => {
  const { dir, file } = makeTempFile();
  const eventsReceived = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      eventsReceived.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkPort = sink.address().port;

  const srv = createRateShieldServer({
    port: 0,
    dataFile: file,
    adminApiKey: 'rs_test_admin',
    allowPrivateWebhooks: true
  });
  const { url } = await srv.start();
  try {
    await fetch(`${url}/api/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({
        name: 'Auto Alert Sink',
        url: `http://127.0.0.1:${sinkPort}/events`,
        events: ['rate_limit.exceeded', 'quota.threshold_crossed']
      })
    });

    await fetch(`${url}/api/tenants`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({ id: 'alert-co', name: 'Alert Co', planId: 'starter', initialCredits: 600 })
    });

    await fetch(`${url}/api/policies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
      body: JSON.stringify({
        name: 'Tight Alert Policy',
        scope: 'tenant',
        tenantId: 'alert-co',
        resourcePattern: '/v1/alert/*',
        algorithm: 'fixed_window',
        limit: 1,
        windowSec: 60,
        priority: 1
      })
    });

    const client = new RateShieldClient({ baseUrl: url, apiKey: 'rs_test_admin' });
    await client.check({ tenantId: 'alert-co', resource: '/v1/alert/run' });
    const blocked = await client.check({ tenantId: 'alert-co', resource: '/v1/alert/run' });
    assert.equal(blocked.allowed, false);

    // Starter monthlyQuotaCredits=500; meter 300 credits (100k output tokens @ 0.003) -> crosses 50%
    const metered = await client.meter({ tenantId: 'alert-co', metric: 'llm_output_tokens', quantity: 100_000 });
    assert.equal(metered.allowed, true);

    const names = eventsReceived.map((e) => e.event);
    assert.ok(names.includes('rate_limit.exceeded'), `Expected rate_limit.exceeded in ${JSON.stringify(names)}`);
    assert.ok(names.includes('quota.threshold_crossed'), `Expected quota.threshold_crossed in ${JSON.stringify(names)}`);
  } finally {
    await srv.close();
    await new Promise((r) => sink.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('17. Concurrency Middleware Auto-Releases In-Flight Lease on Response Finish', async () => {
  const { dir, file } = makeTempFile();
  const srv = createRateShieldServer({ port: 0, dataFile: file, adminApiKey: 'rs_test_admin' });
  const { url } = await srv.start();

  await fetch(`${url}/api/tenants`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
    body: JSON.stringify({ id: 'conc-co', name: 'Conc Co', planId: 'starter', initialCredits: 100 })
  });
  await fetch(`${url}/api/policies`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': 'rs_test_admin' },
    body: JSON.stringify({
      name: 'Single Stream Slot',
      scope: 'tenant',
      tenantId: 'conc-co',
      resourcePattern: '/v1/stream/*',
      algorithm: 'concurrency',
      limit: 1,
      leaseTtlSec: 60,
      priority: 1
    })
  });

  const mw = rateShieldMiddleware({
    baseUrl: url,
    apiKey: 'rs_test_admin',
    getTenantId: () => 'conc-co'
  });

  const appServer = http.createServer((req, res) => {
    mw(req, res, () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => appServer.listen(0, '127.0.0.1', r));
  const appUrl = `http://127.0.0.1:${appServer.address().port}`;

  try {
    // Call 1 acquires the single slot and finishes -> middleware auto-releases the lease
    const r1 = await fetch(`${appUrl}/v1/stream/go`);
    assert.equal(r1.status, 200);
    await new Promise((r) => setTimeout(r, 80));

    // Call 2 MUST succeed immediately (proving lease was released rather than stuck for 60s!)
    const r2 = await fetch(`${appUrl}/v1/stream/go`);
    assert.equal(r2.status, 200);
  } finally {
    await new Promise((r) => {
      appServer.close(r);
      appServer.closeAllConnections?.();
    });
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
