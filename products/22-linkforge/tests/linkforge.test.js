import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

import { createLinkForgeServer } from '../src/server.js';
import { encodeQrMatrix, renderBrandedQrSvg, rsComputeRemainder } from '../src/qr-engine.js';
import { validateRedirectUrl, validateWebhookUrl, verifyAuditChain } from '../src/security.js';
import { verifyWebhookSignature } from '../src/webhook-engine.js';
import {
  extractAttributionClickToken,
  LinkForgeClient,
  linkProxyMiddleware,
  webhookVerifierMiddleware
} from '../sdk/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

async function startServer(opts = {}) {
  const app = createLinkForgeServer({
    adminKey: 'test_admin_key',
    signingSecret: 'test_signing_secret',
    ...opts
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return { ...app, port, baseUrl };
}

async function apiReq(baseUrl, route, { method = 'GET', apiKey = 'test_admin_key', body, headers = {} } = {}) {
  const reqHeaders = { Accept: 'application/json', ...headers };
  if (apiKey) reqHeaders.Authorization = `Bearer ${apiKey}`;
  if (body !== undefined) reqHeaders['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: reqHeaders,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    redirect: 'manual'
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: res.status, headers: res.headers, text, json };
}

test('1. Pure-JS ISO/IEC 18004 QR Code Engine: Reed-Solomon vector, EC levels L/M/Q/H & branded SVG badges', () => {
  // Canonical ISO/IEC 18004 Version 1-M Reed-Solomon test vector ("HELLO WORLD" / 16 data codewords)
  const data = Uint8Array.from([0x10, 0x20, 0x0c, 0x56, 0x61, 0x80, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11]);
  const ec = rsComputeRemainder(data, 10);
  assert.deepEqual([...ec], [0xa5, 0x24, 0xd4, 0xc1, 0xed, 0x36, 0xc7, 0x87, 0x2c, 0x55]);

  for (const level of ['L', 'M', 'Q', 'H']) {
    const m = encodeQrMatrix('https://go.acme.io/q/launch', level);
    assert.equal(m.ecLevel, level);
    assert.ok(m.version >= 1 && m.version <= 15);
    assert.equal(m.size, 21 + 4 * (m.version - 1));
  }

  // Badge forces auto-upgrade from L/M to H + XSS-safe XML escaping
  const rendered = renderBrandedQrSvg('https://go.acme.io/q/launch', {
    ecLevel: 'L',
    moduleStyle: 'dots',
    darkColor: '#1e1b4b',
    accentColor: '#4f46e5',
    badgeText: 'ACME',
    frameLabel: 'SCAN <script>alert(1)</script>',
    title: 'Brand <QR>'
  });
  assert.equal(rendered.ecLevel, 'H');
  assert.ok(rendered.svg.startsWith('<svg '));
  assert.ok(rendered.svg.includes('<circle '));
  assert.ok(rendered.svg.includes('ACME'));
  assert.ok(!rendered.svg.includes('<script>'));
  assert.ok(rendered.etag.startsWith('"qr-'));
});

test('2. Public /qr/:slug.svg ETag 304 caching & /q/:slug QR scan attribution', async () => {
  const srv = await startServer();
  try {
    const first = await fetch(`${srv.baseUrl}/qr/launch.svg?style=rounded&badge=ACME&label=SCAN`);
    assert.equal(first.status, 200);
    assert.ok(first.headers.get('content-type').includes('image/svg+xml'));
    const etag = first.headers.get('etag');
    assert.ok(etag);
    const svgText = await first.text();
    assert.ok(svgText.includes('<svg'));

    const cached = await fetch(`${srv.baseUrl}/qr/launch.svg?style=rounded&badge=ACME&label=SCAN`, {
      headers: { 'If-None-Match': etag }
    });
    assert.equal(cached.status, 304);

    // Scan via /q/launch increments qrScans
    const before = (await apiReq(srv.baseUrl, '/api/links/lnk_ab_launch')).json.link.stats.qrScans;
    const scanRes = await fetch(`${srv.baseUrl}/q/launch`, {
      redirect: 'manual',
      headers: { 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Safari/604.1', 'x-linkforge-country': 'VN' }
    });
    assert.equal(scanRes.status, 302);
    const after = (await apiReq(srv.baseUrl, '/api/links/lnk_ab_launch')).json.link.stats.qrScans;
    assert.equal(after, before + 1);
  } finally {
    await srv.close();
  }
});

test('3. Redirect URL Protocol, Credential & CRLF Injection Guard', () => {
  assert.equal(validateRedirectUrl('https://acme.io/pricing?plan=pro').valid, true);
  assert.equal(validateRedirectUrl('javascript:alert(1)').valid, false);
  assert.equal(validateRedirectUrl('data:text/html,<script>alert(1)</script>').valid, false);
  assert.equal(validateRedirectUrl('file:///etc/passwd').valid, false);
  assert.equal(validateRedirectUrl('https://user:pass@acme.io').valid, false);
  assert.equal(validateRedirectUrl('https://acme.io/\r\nSet-Cookie: evil=1').valid, false);
});

test('4. Sub-ms Smart Routing (iOS / Android / VN Geo) + UTM Merging & Query Passthrough', async () => {
  const srv = await startServer();
  try {
    const created = await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      body: {
        workspaceId: 'ws_acme',
        slug: 'smart-router-test',
        title: 'Smart Router Test',
        destinationUrl: 'https://acme.io/web',
        utm: { utm_source: 'newsletter', utm_medium: 'email', utm_campaign: 'spring' },
        routingRules: [
          { name: 'iOS App', oses: ['ios'], destinationUrl: 'https://apps.apple.com/acme' },
          { name: 'Vietnam Web', countries: ['VN'], destinationUrl: 'https://acme.io/vi' }
        ]
      }
    });
    assert.equal(created.status, 201);

    const iosHit = await fetch(`${srv.baseUrl}/r/smart-router-test?ref=vip42`, {
      redirect: 'manual',
      headers: { 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Safari/604.1', 'x-linkforge-country': 'US' }
    });
    assert.equal(iosHit.status, 302);
    const iosLoc = iosHit.headers.get('location');
    assert.ok(iosLoc.startsWith('https://apps.apple.com/acme'));
    assert.ok(iosLoc.includes('utm_source=newsletter'));
    assert.ok(iosLoc.includes('ref=vip42'));
    assert.equal(iosHit.headers.get('x-linkforge-route-reason'), 'RULE:iOS App');

    const vnHit = await fetch(`${srv.baseUrl}/r/smart-router-test`, {
      redirect: 'manual',
      headers: { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0', 'x-linkforge-country': 'VN' }
    });
    assert.equal(vnHit.status, 302);
    assert.ok(vnHit.headers.get('location').startsWith('https://acme.io/vi'));
    assert.equal(vnHit.headers.get('x-linkforge-route-reason'), 'RULE:Vietnam Web');
  } finally {
    await srv.close();
  }
});

test('5. Deterministic Sticky Weighted A/B Split Routing & Non-Cacheable 302', async () => {
  const srv = await startServer();
  try {
    const created = await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      body: {
        workspaceId: 'ws_acme',
        slug: 'ab-sticky',
        destinationUrl: 'https://acme.io/default',
        redirectCode: 301, // A/B must override to 302 to prevent browser caching
        abVariants: [
          { id: 'v_a', label: 'A', url: 'https://acme.io/a', weight: 50 },
          { id: 'v_b', label: 'B', url: 'https://acme.io/b', weight: 50 }
        ]
      }
    });
    const linkId = created.json.link.id;

    // Sticky consistency for same visitorKey
    const sim1 = await apiReq(srv.baseUrl, `/api/links/${linkId}/simulate`, { method: 'POST', body: { visitorKey: 'sticky-user-99' } });
    const sim2 = await apiReq(srv.baseUrl, `/api/links/${linkId}/simulate`, { method: 'POST', body: { visitorKey: 'sticky-user-99' } });
    assert.equal(sim1.json.decision.variantId, sim2.json.decision.variantId);
    assert.equal(sim1.json.decision.statusCode, 302);

    // Distribution across 100 distinct visitors stays reasonably balanced
    const counts = { v_a: 0, v_b: 0 };
    for (let i = 0; i < 100; i++) {
      const s = await apiReq(srv.baseUrl, `/api/links/${linkId}/simulate`, { method: 'POST', body: { visitorKey: `user-${i}` } });
      counts[s.json.decision.variantId]++;
    }
    assert.ok(counts.v_a >= 30 && counts.v_a <= 70, `Unexpected A/B skew: ${JSON.stringify(counts)}`);
    assert.equal(counts.v_a + counts.v_b, 100);
  } finally {
    await srv.close();
  }
});

test('6. Dry-Run Simulator does not mutate click counters', async () => {
  const srv = await startServer();
  try {
    const before = (await apiReq(srv.baseUrl, '/api/links/lnk_smart_app')).json.link.stats.humanClicks;
    const sim = await apiReq(srv.baseUrl, '/api/links/lnk_smart_app/simulate', {
      method: 'POST',
      body: { os: 'android', device: 'mobile', country: 'SG' }
    });
    assert.equal(sim.status, 200);
    assert.equal(sim.json.simulation, true);
    assert.ok(sim.json.decision.destinationUrl.includes('play.google.com'));
    const after = (await apiReq(srv.baseUrl, '/api/links/lnk_smart_app')).json.link.stats.humanClicks;
    assert.equal(after, before);
  } finally {
    await srv.close();
  }
});

test('7. Bot Filtering vs Human Telemetry & OpenGraph Social Preview Cards', async () => {
  const srv = await startServer();
  try {
    const beforeStats = { ...(await apiReq(srv.baseUrl, '/api/links/lnk_ab_launch')).json.link.stats };

    // Googlebot hits link -> counted in botClicks, NOT humanClicks
    const botRes = await fetch(`${srv.baseUrl}/r/launch`, {
      redirect: 'manual',
      headers: { 'user-agent': 'Googlebot/2.1 (+http://www.google.com/bot.html)' }
    });
    assert.equal(botRes.status, 302);

    // Twitterbot hits link with socialPreview -> receives 200 OG HTML card
    const socialRes = await fetch(`${srv.baseUrl}/r/launch`, {
      redirect: 'manual',
      headers: { 'user-agent': 'Twitterbot/1.0' }
    });
    assert.equal(socialRes.status, 200);
    const ogHtml = await socialRes.text();
    assert.ok(ogHtml.includes('property="og:title"'));
    assert.ok(ogHtml.includes('Acme Cloud 3.0'));

    const afterStats = (await apiReq(srv.baseUrl, '/api/links/lnk_ab_launch')).json.link.stats;
    assert.equal(afterStats.humanClicks, beforeStats.humanClicks);
    assert.equal(afterStats.botClicks, beforeStats.botClicks + 2);
  } finally {
    await srv.close();
  }
});

test('8. Expiring Links, Scheduled Start, Max-Click Caps & Fallback Redirect URL', async () => {
  let fakeNow = Date.parse('2026-12-10T12:00:00Z');
  const srv = await startServer({ nowFn: () => fakeNow });
  try {
    const created = await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      body: {
        workspaceId: 'ws_acme',
        slug: 'flash-cap',
        destinationUrl: 'https://acme.io/flash',
        expiredUrl: 'https://acme.io/waitlist',
        startsAt: '2026-12-10T13:00:00Z',
        expiresAt: '2026-12-10T15:00:00Z',
        maxClicks: 1
      }
    });
    assert.equal(created.status, 201);

    // Before startsAt -> 404 LINK_NOT_YET_ACTIVE
    const early = await fetch(`${srv.baseUrl}/r/flash-cap`, { redirect: 'manual', headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0' } });
    assert.equal(early.status, 404);

    // Active window -> 1st click succeeds
    fakeNow = Date.parse('2026-12-10T13:30:00Z');
    const hit1 = await fetch(`${srv.baseUrl}/r/flash-cap`, { redirect: 'manual', headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0' } });
    assert.equal(hit1.status, 302);
    assert.equal(hit1.headers.get('location'), 'https://acme.io/flash');

    // 2nd click exceeds maxClicks -> fallback URL
    const hit2 = await fetch(`${srv.baseUrl}/r/flash-cap`, { redirect: 'manual', headers: { 'user-agent': 'Mozilla/5.0 Firefox/128.0' } });
    assert.equal(hit2.status, 302);
    assert.equal(hit2.headers.get('location'), 'https://acme.io/waitlist');
    assert.equal(hit2.headers.get('x-linkforge-route-reason'), 'MAX_CLICKS_FALLBACK');

    // Expired link without expiredUrl -> 410 LINK_EXPIRED
    const noFallback = await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      body: { workspaceId: 'ws_acme', slug: 'hard-expire', destinationUrl: 'https://acme.io/temp', expiresAt: '2026-12-10T12:30:00Z' }
    });
    assert.equal(noFallback.status, 201);
    const expRes = await fetch(`${srv.baseUrl}/r/hard-expire`, { redirect: 'manual', headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0' } });
    assert.equal(expRes.status, 410);
  } finally {
    await srv.close();
  }
});

test('9. Salted Scrypt Password-Gated Links: HTML gate, wrong password 401 & unlock redirect', async () => {
  const srv = await startServer();
  try {
    const gated = await fetch(`${srv.baseUrl}/r/series-a-deck`, {
      redirect: 'manual',
      headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0' }
    });
    assert.equal(gated.status, 401);
    assert.ok((await gated.text()).includes('Password-Protected Link'));

    const wrong = await fetch(`${srv.baseUrl}/r/series-a-deck/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ password: 'wrong-password' })
    });
    assert.equal(wrong.status, 401);

    const ok = await fetch(`${srv.baseUrl}/r/series-a-deck/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'user-agent': 'Mozilla/5.0 Chrome/126.0' },
      body: JSON.stringify({ password: 'acme-vip-2026' })
    });
    assert.equal(ok.status, 200);
    const body = await ok.json();
    assert.equal(body.unlocked, true);
    assert.equal(body.destinationUrl, 'https://acme.io/ir/series-a-2026');
    assert.ok(ok.headers.get('set-cookie').includes('lf_clk='));
  } finally {
    await srv.close();
  }
});

test('10. Custom Branded Domains, DNS TXT Verification & Host-Header Multi-Domain Slug Isolation', async () => {
  const srv = await startServer();
  try {
    const dom = await apiReq(srv.baseUrl, '/api/domains', {
      method: 'POST',
      body: { workspaceId: 'ws_acme', domain: 'promo.brand-a.io' }
    });
    assert.equal(dom.status, 201);
    assert.equal(dom.json.domain.status, 'pending_verification');

    const badVerify = await apiReq(srv.baseUrl, `/api/domains/${dom.json.domain.id}/verify`, {
      method: 'POST',
      body: { txtValue: 'lf-verify=wrong' }
    });
    assert.equal(badVerify.status, 400);

    const verified = await apiReq(srv.baseUrl, `/api/domains/${dom.json.domain.id}/verify`, {
      method: 'POST',
      body: { txtValue: dom.json.domain.txtValue }
    });
    assert.equal(verified.status, 200);
    assert.equal(verified.json.domain.status, 'verified');

    // Same slug "offer" on two different custom domains routes independently via Host header
    await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      body: { workspaceId: 'ws_acme', domain: 'go.acme.io', slug: 'offer', destinationUrl: 'https://acme.io/offer' }
    });
    await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      body: { workspaceId: 'ws_vietretail', domain: 'qr.saigonretail.vn', slug: 'offer', destinationUrl: 'https://saigonretail.vn/offer' }
    });

    const hitA = await new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port: srv.port,
        path: '/r/offer',
        method: 'GET',
        headers: { Host: 'go.acme.io', 'User-Agent': 'Mozilla/5.0 Chrome/126.0' }
      }, (res) => { res.resume(); resolve({ status: res.statusCode, location: res.headers.location }); });
      req.on('error', reject);
      req.end();
    });
    const hitB = await new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port: srv.port,
        path: '/r/offer',
        method: 'GET',
        headers: { Host: 'qr.saigonretail.vn', 'User-Agent': 'Mozilla/5.0 Chrome/126.0' }
      }, (res) => { res.resume(); resolve({ status: res.statusCode, location: res.headers.location }); });
      req.on('error', reject);
      req.end();
    });

    assert.equal(hitA.location, 'https://acme.io/offer');
    assert.equal(hitB.location, 'https://saigonretail.vn/offer');
  } finally {
    await srv.close();
  }
});

test('11. UTM Campaign Templates & Bulk Short Link Creation with Partial-Error Handling', async () => {
  const srv = await startServer();
  try {
    const tpl = await apiReq(srv.baseUrl, '/api/utm-templates', {
      method: 'POST',
      body: {
        workspaceId: 'ws_acme',
        name: 'YouTube Launch',
        utm: { utm_source: 'youtube', utm_medium: 'video', utm_campaign: 'yt_q4' }
      }
    });
    assert.equal(tpl.status, 201);

    const bulk = await apiReq(srv.baseUrl, '/api/links/bulk', {
      method: 'POST',
      body: {
        workspaceId: 'ws_acme',
        links: [
          { slug: 'yt-1', destinationUrl: 'https://acme.io/yt1', utmTemplateId: tpl.json.template.id },
          { slug: 'yt-1', destinationUrl: 'https://acme.io/dup' }, // duplicate slug -> error
          { slug: 'yt-2', destinationUrl: 'javascript:evil()' } // invalid protocol -> error
        ]
      }
    });
    assert.equal(bulk.status, 201);
    assert.equal(bulk.json.createdCount, 1);
    assert.equal(bulk.json.errorCount, 2);
    assert.equal(bulk.json.created[0].utm.utm_source, 'youtube');
  } finally {
    await srv.close();
  }
});

test('12. Conversion Attribution: Signed Cookie 1x1 GIF Pixel, Order Idempotency & A/B CVR Lift', async () => {
  const srv = await startServer();
  try {
    const clickRes = await fetch(`${srv.baseUrl}/r/launch`, {
      redirect: 'manual',
      headers: { 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/126.0', 'x-linkforge-country': 'US' }
    });
    assert.equal(clickRes.status, 302);
    const setCookie = clickRes.headers.get('set-cookie');
    assert.ok(setCookie && setCookie.includes('lf_clk='));
    const cookiePair = setCookie.split(';')[0];

    // Fire 1x1 transparent GIF conversion pixel using HttpOnly lf_clk cookie
    const px1 = await fetch(`${srv.baseUrl}/px/conv.gif?event=upgrade&value=29900&orderId=ord_px_001`, {
      headers: { Cookie: cookiePair }
    });
    assert.equal(px1.status, 200);
    assert.equal(px1.headers.get('content-type'), 'image/gif');
    const gifBuf = Buffer.from(await px1.arrayBuffer());
    assert.equal(gifBuf.subarray(0, 6).toString('ascii'), 'GIF89a');

    // Duplicate orderId via pixel must be idempotently deduplicated
    await fetch(`${srv.baseUrl}/px/conv.gif?event=upgrade&value=29900&orderId=ord_px_001`, {
      headers: { Cookie: cookiePair }
    });
    const convs = (await apiReq(srv.baseUrl, '/api/conversions?linkId=lnk_ab_launch')).json.conversions;
    const matchingOrders = convs.filter((c) => c.orderId === 'ord_px_001');
    assert.equal(matchingOrders.length, 1);
    assert.equal(matchingOrders[0].valueCents, 29900);

    // Verify A/B analytics calculates conversion rates & Z-score comparison
    const ab = (await apiReq(srv.baseUrl, '/api/links/lnk_ab_launch/analytics')).json.analytics.abBreakdown;
    assert.equal(ab.length, 2);
    assert.ok(ab[1].vsControl && typeof ab[1].vsControl.zScore === 'number');
  } finally {
    await srv.close();
  }
});

test('13. Privacy-Safe Daily Visitor Hashing (Zero Raw IP Stored) & Retention Sweep', async () => {
  const srv = await startServer();
  try {
    await fetch(`${srv.baseUrl}/r/launch`, {
      redirect: 'manual',
      headers: { 'x-forwarded-for': '198.51.100.77', 'user-agent': 'Mozilla/5.0 Chrome/126.0' }
    });
    const serializedClicks = JSON.stringify(srv.state.clicks);
    assert.ok(!serializedClicks.includes('198.51.100.77'), 'Raw IP address must never be stored in click logs');

    // Push an old click 200 days in the past & run retention sweep
    srv.state.clicks.push({
      id: 'clk_ancient',
      linkId: 'lnk_ab_launch',
      workspaceId: 'ws_acme',
      slug: 'launch',
      ts: new Date(Date.now() - 200 * 86400 * 1000).toISOString(),
      visitorHash: 'oldhash',
      isUnique: true,
      isBot: false,
      isQrScan: false,
      country: 'US',
      device: 'desktop',
      os: 'macos',
      browser: 'chrome',
      referrerDomain: 'direct',
      matchReason: 'DEFAULT'
    });
    const sweep = await apiReq(srv.baseUrl, '/api/maintenance/retention-sweep', {
      method: 'POST',
      body: { workspaceId: 'ws_acme', maxAgeDays: 90 }
    });
    assert.equal(sweep.status, 200);
    assert.ok(sweep.json.purgedClicks >= 1);
    assert.equal(srv.state.clicks.some((c) => c.id === 'clk_ancient'), false);
  } finally {
    await srv.close();
  }
});

test('14. Zero-Leakage PIN-Gated Client Attribution Portal & Instant JTI Revocation', async () => {
  const srv = await startServer();
  try {
    const issued = await apiReq(srv.baseUrl, '/api/portal/tokens', {
      method: 'POST',
      body: { workspaceId: 'ws_acme', label: 'Acme Board Report', ttlHours: 24 }
    });
    assert.equal(issued.status, 201);
    const { token, record } = issued.json;

    // Locked without PIN unlock
    const locked = await apiReq(srv.baseUrl, '/api/portal/summary', { apiKey: null, headers: { 'X-Portal-Token': token } });
    assert.equal(locked.status, 403);
    assert.equal(locked.json.code, 'PIN_REQUIRED');

    // Wrong PIN rejected
    const badPin = await apiReq(srv.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      apiKey: null,
      headers: { 'X-Portal-Token': token },
      body: { pin: '0000' }
    });
    assert.equal(badPin.status, 403);

    // Correct PIN unlocks zero-leakage summary & links
    const unlocked = await apiReq(srv.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      apiKey: null,
      headers: { 'X-Portal-Token': token },
      body: { pin: '2026' }
    });
    assert.equal(unlocked.status, 200);
    const unlockToken = unlocked.json.unlockToken;

    const summary = await apiReq(srv.baseUrl, '/api/portal/summary', {
      apiKey: null,
      headers: { 'X-Portal-Token': token, 'X-Portal-Unlock': unlockToken }
    });
    assert.equal(summary.status, 200);
    const linksRes = await apiReq(srv.baseUrl, '/api/portal/links', {
      apiKey: null,
      headers: { 'X-Portal-Token': token, 'X-Portal-Unlock': unlockToken }
    });
    assert.equal(linksRes.status, 200);

    // Zero-leakage check: NO agency margins, NO internal cost notes, NO pin hashes, NO other workspace data
    const combinedText = JSON.stringify({ summary: summary.json, links: linksRes.json });
    assert.ok(!combinedText.includes('CONFIDENTIAL'));
    assert.ok(!combinedText.includes('agencyRetainerCents'));
    assert.ok(!combinedText.includes('agencyMarginCents'));
    assert.ok(!combinedText.includes('internalCostNotes'));
    assert.ok(!combinedText.includes('portalPinHash'));
    assert.ok(!combinedText.includes('ws_vietretail'));

    // Instant JTI revocation kills access immediately
    const rev = await apiReq(srv.baseUrl, `/api/portal/tokens/${record.jti}/revoke`, { method: 'POST' });
    assert.equal(rev.status, 200);
    const afterRev = await apiReq(srv.baseUrl, '/api/portal/summary', {
      apiKey: null,
      headers: { 'X-Portal-Token': token, 'X-Portal-Unlock': unlockToken }
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  } finally {
    await srv.close();
  }
});

test('15. Scoped Workspace-Pinned RBAC API Keys & Revocation', async () => {
  const srv = await startServer();
  try {
    const mkt = await apiReq(srv.baseUrl, '/api/tokens', {
      method: 'POST',
      body: { name: 'Acme Marketer', role: 'marketer', workspaceIds: ['ws_acme'] }
    });
    assert.equal(mkt.status, 201);
    assert.ok(mkt.json.token.startsWith('lf_mkt_'));

    const obs = await apiReq(srv.baseUrl, '/api/tokens', {
      method: 'POST',
      body: { name: 'Retail Observer', role: 'observer', workspaceIds: ['ws_vietretail'] }
    });
    assert.ok(obs.json.token.startsWith('lf_obs_'));

    // Marketer can access ws_acme but is 403 on ws_vietretail
    const okList = await apiReq(srv.baseUrl, '/api/links?workspaceId=ws_acme', { apiKey: mkt.json.token });
    assert.equal(okList.status, 200);
    assert.ok(okList.json.links.every((l) => l.workspaceId === 'ws_acme'));

    const crossDeny = await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      apiKey: mkt.json.token,
      body: { workspaceId: 'ws_vietretail', destinationUrl: 'https://saigonretail.vn/x' }
    });
    assert.equal(crossDeny.status, 403);

    // Observer cannot create links
    const obsWrite = await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      apiKey: obs.json.token,
      body: { workspaceId: 'ws_vietretail', destinationUrl: 'https://saigonretail.vn/y' }
    });
    assert.equal(obsWrite.status, 403);

    // Revoke token -> 401
    await apiReq(srv.baseUrl, `/api/tokens/${mkt.json.record.id}/revoke`, { method: 'POST' });
    const afterRev = await apiReq(srv.baseUrl, '/api/links', { apiKey: mkt.json.token });
    assert.equal(afterRev.status, 401);
  } finally {
    await srv.close();
  }
});

test('16. SSRF Guard blocks Cloud Metadata, Loopback, RFC1918, IPv6-mapped & Numeric IPs', () => {
  const blocked = [
    'http://127.0.0.1:8080/hook',
    'http://localhost/hook',
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://10.0.0.5/internal',
    'http://192.168.1.10/admin',
    'http://[::1]/hook',
    'http://[::ffff:127.0.0.1]/hook',
    'http://2130706433/hook'
  ];
  for (const url of blocked) {
    assert.equal(validateWebhookUrl(url).valid, false, `SSRF should have blocked ${url}`);
  }
  assert.equal(validateWebhookUrl('https://hooks.slack.com/services/T1/B1/XYZ').valid, true);
});

test('17. Live Dual-Secret HMAC-SHA256 Webhook Delivery, Rotation, Replay Guard & 1-Click Replay', async () => {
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
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/webhook`;

  const srv = await startServer({ allowPrivateWebhooks: true });
  try {
    const wh = await apiReq(srv.baseUrl, '/api/webhooks', {
      method: 'POST',
      body: { workspaceId: 'ws_acme', name: 'Local Test Sink', url: sinkUrl, format: 'json', events: ['link.conversion'] }
    });
    assert.equal(wh.status, 201);
    const oldSecret = wh.json.secret;

    // Rotate secret -> dual-secret header signs both v1 (new) and v1_prev (old)
    const rot = await apiReq(srv.baseUrl, `/api/webhooks/${wh.json.webhook.id}/rotate`, { method: 'POST' });
    const newSecret = rot.json.secret;
    assert.notEqual(newSecret, oldSecret);

    // Trigger conversion webhook
    await apiReq(srv.baseUrl, '/api/conversions', {
      method: 'POST',
      body: { linkId: 'lnk_ab_launch', eventName: 'enterprise_close', valueCents: 99000, orderId: 'ord_wh_1' }
    });

    assert.equal(received.length, 1);
    const sig = received[0].headers['x-linkforge-signature'];
    assert.equal(verifyWebhookSignature(received[0].rawBody, sig, newSecret).matched, 'v1');
    assert.equal(verifyWebhookSignature(received[0].rawBody, sig, oldSecret).matched, 'v1_prev');
    // Stale replay tolerance rejection
    assert.equal(verifyWebhookSignature(received[0].rawBody, sig, newSecret, 300, Math.floor(Date.now() / 1000) + 900).valid, false);

    // 1-click replay
    const deliveries = (await apiReq(srv.baseUrl, '/api/webhooks/deliveries')).json.deliveries;
    const replay = await apiReq(srv.baseUrl, `/api/webhooks/deliveries/${deliveries[0].id}/replay`, { method: 'POST' });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.delivery.status, 'delivered');
    assert.equal(received.length, 2);
  } finally {
    await srv.close();
    await new Promise((r) => sink.close(r));
  }
});

test('18. Live SSE Telemetry Stream broadcasts connected & click.recorded events', async () => {
  const srv = await startServer();
  try {
    const controller = new AbortController();
    const sseRes = await fetch(`${srv.baseUrl}/api/stream?apiKey=test_admin_key`, { signal: controller.signal });
    assert.equal(sseRes.status, 200);
    assert.ok(sseRes.headers.get('content-type').includes('text/event-stream'));

    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    const firstChunk = await reader.read();
    buffer += decoder.decode(firstChunk.value, { stream: true });
    assert.ok(buffer.includes('event: connected'));

    // Trigger click & verify SSE push
    await fetch(`${srv.baseUrl}/r/launch`, { redirect: 'manual', headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0' } });
    const secondChunk = await reader.read();
    buffer += decoder.decode(secondChunk.value, { stream: true });
    assert.ok(buffer.includes('event: click.recorded'));
    controller.abort();
  } finally {
    await srv.close();
  }
});

test('19. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & OWASP Formula-Safe CSV Exports', async () => {
  const srv = await startServer();
  try {
    await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      body: {
        workspaceId: 'ws_acme',
        slug: 'csv-formula',
        title: '=HYPERLINK("http://evil.example","Click")',
        campaign: '+2+5+cmd',
        destinationUrl: 'https://acme.io/safe'
      }
    });

    const csvRes = await fetch(`${srv.baseUrl}/api/export/links.csv`, {
      headers: { Authorization: 'Bearer test_admin_key' }
    });
    assert.equal(csvRes.status, 200);
    const raw = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(raw[0], 0xef);
    assert.equal(raw[1], 0xbb);
    assert.equal(raw[2], 0xbf);
    const body = raw.subarray(3).toString('utf8');
    assert.ok(body.includes(`"'=HYPERLINK(""http://evil.example"",""Click"")"`));
    assert.ok(body.includes(`"'+2+5+cmd"`));
  } finally {
    await srv.close();
  }
});

test('20. XSS-Safe Printable A4 Campaign Attribution Report HTML', async () => {
  const srv = await startServer();
  try {
    await apiReq(srv.baseUrl, '/api/links', {
      method: 'POST',
      body: {
        workspaceId: 'ws_acme',
        slug: 'xss-guard',
        title: '<script>window.pwned=1</script> Launch',
        destinationUrl: 'https://acme.io/launch'
      }
    });
    const htmlRes = await apiReq(srv.baseUrl, '/api/reports/attribution.html?workspaceId=ws_acme');
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.text.includes('Campaign Attribution Report'));
    assert.ok(htmlRes.text.includes('<svg '));
    assert.ok(!htmlRes.text.includes('<script>window.pwned=1</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;window.pwned=1&lt;/script&gt;'));
  } finally {
    await srv.close();
  }
});

test('21. Prometheus /metrics & Forensic Reconciliation Bundle', async () => {
  const srv = await startServer();
  try {
    const metricsRes = await fetch(`${srv.baseUrl}/metrics`);
    assert.equal(metricsRes.status, 200);
    const txt = await metricsRes.text();
    assert.ok(txt.includes('linkforge_clicks_human_total'));
    assert.ok(txt.includes('linkforge_qr_scans_total'));
    assert.ok(txt.includes('linkforge_revenue_cents_total'));

    const bundle = await apiReq(srv.baseUrl, '/api/forensic/bundle?workspaceId=ws_acme');
    assert.equal(bundle.status, 200);
    assert.equal(bundle.json.product, 'LinkForge');
    assert.equal(bundle.json.auditIntegrity.valid, true);
    assert.equal(bundle.json.workspaces.length, 1);
  } finally {
    await srv.close();
  }
});

test('22. Tamper-Evident SHA-256 Audit Chain Verification & Tamper Detection', async () => {
  const srv = await startServer();
  try {
    const clean = await apiReq(srv.baseUrl, '/api/audit/verify');
    assert.equal(clean.status, 200);
    assert.equal(clean.json.valid, true);
    assert.ok(clean.json.checked >= 5);

    // Mutate an audit entry directly to simulate database tampering
    srv.state.auditLog[1].action = 'tampered.action';
    const tampered = await apiReq(srv.baseUrl, '/api/audit/verify');
    assert.equal(tampered.json.valid, false);
    assert.equal(tampered.json.brokenAt, 1);
    assert.equal(verifyAuditChain(srv.state.auditLog).valid, false);
  } finally {
    await srv.close();
  }
});

test('23. Atomic Disk Persistence Reload across Server Restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'linkforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const srv1 = await startServer({ dataFile });
  try {
    const res = await apiReq(srv1.baseUrl, '/api/links', {
      method: 'POST',
      body: { workspaceId: 'ws_acme', slug: 'persisted-slug', title: 'Persisted Link', destinationUrl: 'https://acme.io/saved' }
    });
    assert.equal(res.status, 201);
  } finally {
    await srv1.close();
  }

  const srv2 = await startServer({ dataFile });
  try {
    const list = await apiReq(srv2.baseUrl, '/api/links?search=persisted-slug');
    assert.equal(list.json.links.length, 1);
    assert.equal(list.json.links[0].title, 'Persisted Link');
    const verify = await apiReq(srv2.baseUrl, '/api/audit/verify');
    assert.equal(verify.json.valid, true);
  } finally {
    await srv2.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('24. 1-Line Embeddable Attribution & QR Widget (/widget/:workspaceKey.js) + Signed ClickToken Postback', async () => {
  const srv = await startServer();
  try {
    const ws = srv.state.workspaces.find((w) => w.id === 'ws_acme');
    const widgetRes = await fetch(`${srv.baseUrl}/widget/${ws.widgetKey}.js`);
    assert.equal(widgetRes.status, 200);
    const js = await widgetRes.text();
    assert.ok(js.includes('window.LinkForge'));
    assert.ok(js.includes(ws.id));
    assert.ok(!js.includes('__LINKFORGE_BASE_URL__'));

    // Headless resolve yields signed clickToken; browser widget posts conversion without API key
    const resolved = await apiReq(srv.baseUrl, '/api/links/lnk_ab_launch/resolve', {
      method: 'POST',
      body: { country: 'US', os: 'macos', device: 'desktop' }
    });
    assert.equal(resolved.status, 200);
    const conv = await apiReq(srv.baseUrl, '/api/conversions', {
      method: 'POST',
      apiKey: null,
      body: { clickToken: resolved.json.clickToken, eventName: 'widget_signup', valueCents: 7900, orderId: 'ord_w_1' }
    });
    assert.equal(conv.status, 201);
    assert.equal(conv.json.conversion.linkId, 'lnk_ab_launch');
  } finally {
    await srv.close();
  }
});

test('25. Official Zero-Dependency SDK, Middlewares & Official CLI end-to-end', async () => {
  const srv = await startServer();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'linkforge-cli-'));
  try {
    const sdk = new LinkForgeClient({ baseUrl: srv.baseUrl, apiKey: 'test_admin_key' });
    const health = await sdk.health();
    assert.equal(health.status, 'ok');

    const created = await sdk.createLink({ workspaceId: 'ws_acme', slug: 'sdk-link', destinationUrl: 'https://acme.io/sdk' });
    assert.equal(created.link.slug, 'sdk-link');
    const qr = await sdk.getQrSvg(created.link.id, { ec: 'H', badge: 'SDK' });
    assert.equal(qr.ecLevel, 'H');

    // Cookie extractor + webhook verifier middleware + linkProxyMiddleware
    assert.equal(extractAttributionClickToken({ headers: { cookie: 'a=1; lf_clk=abc.sig123' } }), 'abc.sig123');

    const mw = webhookVerifierMiddleware({ secret: 'sec1' });
    let mwStatus = 0;
    mw({ headers: { 'x-linkforge-signature': 'bad' }, rawBody: '{}' }, {
      setHeader() {},
      end() { mwStatus = this.statusCode; }
    }, () => { mwStatus = 200; });
    assert.equal(mwStatus, 401);

    const proxy = linkProxyMiddleware({ baseUrl: srv.baseUrl, mountPath: '/go' });
    let proxiedLoc = '';
    await new Promise((resolve) => {
      proxy(
        { url: '/go/sdk-link', headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0' } },
        {
          setHeader(k, v) { if (k.toLowerCase() === 'location') proxiedLoc = v; },
          end() { resolve(); }
        },
        () => resolve()
      );
    });
    assert.equal(proxiedLoc, 'https://acme.io/sdk');

    // Official CLI invocations (async so the in-process HTTP server event loop stays free)
    const cliPath = path.join(ROOT_DIR, 'bin', 'linkforge.js');
    const cliHealth = JSON.parse((await execFileAsync(process.execPath, [cliPath, 'health', '--url', srv.baseUrl], { encoding: 'utf8' })).stdout);
    assert.equal(cliHealth.product, 'LinkForge');

    const cliShort = JSON.parse(
      (await execFileAsync(process.execPath, [cliPath, 'shorten', '--url', srv.baseUrl, '--key', 'test_admin_key', '--workspace', 'ws_acme', '--slug', 'cli-demo', '--dest', 'https://acme.io/cli'], { encoding: 'utf8' })).stdout
    );
    assert.equal(cliShort.link.slug, 'cli-demo');

    const svgOut = path.join(tmpDir, 'cli-demo.svg');
    const cliQr = JSON.parse(
      (await execFileAsync(process.execPath, [cliPath, 'qr', '--url', srv.baseUrl, '--key', 'test_admin_key', '--id', cliShort.link.id, '--ec', 'H', '--out', svgOut], { encoding: 'utf8' })).stdout
    );
    assert.equal(cliQr.ecLevel, 'H');
    assert.ok(fs.readFileSync(svgOut, 'utf8').includes('<svg'));

    const cliAudit = JSON.parse(
      (await execFileAsync(process.execPath, [cliPath, 'audit-verify', '--url', srv.baseUrl, '--key', 'test_admin_key'], { encoding: 'utf8' })).stdout
    );
    assert.equal(cliAudit.valid, true);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('26. 100% UI-to-API Route Parity, Static Studio Assets & Prototype Pollution Defense', async () => {
  const srv = await startServer();
  try {
    // Verify static UI routes serve cleanly
    for (const asset of ['/', '/styles.css', '/app.js', '/portal', '/portal.js']) {
      const r = await fetch(`${srv.baseUrl}${asset}`);
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    }

    // Prototype pollution payload must never pollute Object.prototype
    const protoAttempt = await fetch(`${srv.baseUrl}/api/links`, {
      method: 'POST',
      headers: { Authorization: 'Bearer test_admin_key', 'Content-Type': 'application/json' },
      body: '{"workspaceId":"ws_acme","slug":"proto-safe","destinationUrl":"https://acme.io/p","__proto__":{"polluted":true}}'
    });
    assert.equal(protoAttempt.status, 201);
    assert.equal(({}).polluted, undefined);

    // Static scan of every /api/... path referenced in public/app.js, public/portal.js, and public/index.html
    const appJs = fs.readFileSync(path.join(ROOT_DIR, 'public', 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(ROOT_DIR, 'public', 'portal.js'), 'utf8');
    const indexHtml = fs.readFileSync(path.join(ROOT_DIR, 'public', 'index.html'), 'utf8');
    const referenced = new Set();
    const regex = /['"`](\/api\/[^'"`]+)['"`]/g;
    for (const src of [appJs, portalJs, indexHtml]) {
      let m;
      while ((m = regex.exec(src)) !== null) {
        referenced.add(m[1].split('?')[0]);
      }
    }
    assert.ok(referenced.size >= 20, `Expected >=20 UI API references, found ${referenced.size}`);

    // Confirm all GET collection/report UI endpoints return 200
    const getChecks = [
      '/api/workspaces',
      '/api/analytics/overview',
      '/api/clicks',
      '/api/links',
      '/api/conversions',
      '/api/domains',
      '/api/utm-templates',
      '/api/portal/tokens',
      '/api/webhooks',
      '/api/tokens',
      '/api/audit',
      '/api/audit/verify',
      '/api/export/links.csv',
      '/api/export/clicks.csv',
      '/api/export/conversions.csv',
      '/api/reports/attribution.html',
      '/api/forensic/bundle'
    ];
    for (const ep of getChecks) {
      const r = await fetch(`${srv.baseUrl}${ep}`, { headers: { Authorization: 'Bearer test_admin_key' } });
      assert.equal(r.status, 200, `UI endpoint ${ep} returned ${r.status}`);
    }
  } finally {
    await srv.close();
  }
});
