import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { createConsentVaultServer } from '../src/server.js';
import {
  decryptSecret,
  encryptSecret,
  signWebhookPayload,
  validateOutboundUrl,
  verifyAuditChain,
  verifyWebhookSignature
} from '../src/security.js';
import {
  normalizeCategoryDecisions,
  resolveJurisdiction,
  toGoogleConsentModeV2
} from '../src/policy-engine.js';
import { verifyConsentReceipt, verifyReceiptChain } from '../src/consent-engine.js';
import {
  consentGuardMiddleware,
  ConsentVaultClient,
  webhookVerifierMiddleware
} from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const ADMIN_KEY = 'cv_adm_demo_master_key_2026';

function tempDataPath(name) {
  return path.join(os.tmpdir(), `consentvault-test-${name}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}.json`);
}

async function apiJson(baseUrl, method, endpoint, { token = ADMIN_KEY, body = null, headers = {} } = {}) {
  const reqHeaders = { Accept: 'application/json', ...headers };
  if (token) reqHeaders.Authorization = `Bearer ${token}`;
  const init = { method, headers: reqHeaders };
  if (body !== null && method !== 'GET') {
    reqHeaders['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${endpoint}`, init);
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  return { status: res.status, headers: res.headers, data, raw: text };
}

test('1. Jurisdiction resolver (GDPR, CCPA/CPRA, VN Decree 13 PDPD 72h, PDPA SG) & strict no-pretick opt-in', () => {
  const eu = resolveJurisdiction({ country: 'DE' });
  const vn = resolveJurisdiction({ country: 'VN' });
  const us = resolveJurisdiction({ country: 'US', region: 'CA' });
  const sg = resolveJurisdiction({ country: 'SG' });

  assert.equal(eu.code, 'GDPR');
  assert.equal(eu.model, 'opt_in');
  assert.equal(eu.dsarSlaHours, 720);

  assert.equal(vn.code, 'VN_PDPD');
  assert.equal(vn.model, 'opt_in');
  assert.equal(vn.dsarSlaHours, 72);
  assert.equal(vn.dsarExtensionMaxHours, 0);

  assert.equal(us.code, 'CCPA_CPRA');
  assert.equal(us.model, 'opt_out');
  assert.equal(us.dsarSlaHours, 1080);

  assert.equal(sg.code, 'PDPA_SG');

  const fakeSite = { policies: [{ status: 'published', version: 1 }] };
  const vnCats = normalizeCategoryDecisions(fakeSite, {}, { jurisdictionCode: 'VN_PDPD', gpcActive: false });
  assert.equal(vnCats.necessary, true);
  assert.equal(vnCats.analytics, false);
  assert.equal(vnCats.marketing, false);
  assert.equal(vnCats.ai_training, false);
});

test('2. Google Consent Mode v2 mapping & Sec-GPC auto-opt-out enforcement', () => {
  const fakeSite = { policies: [{ status: 'published', version: 1 }] };
  const cats = normalizeCategoryDecisions(
    fakeSite,
    { functional: true, analytics: true, marketing: true, ai_training: true },
    { jurisdictionCode: 'CCPA_CPRA', gpcActive: true }
  );
  assert.equal(cats.necessary, true);
  assert.equal(cats.analytics, true);
  assert.equal(cats.marketing, false, 'GPC must override marketing to false');
  assert.equal(cats.ai_training, false, 'GPC must override ai_training to false');

  const gcm = toGoogleConsentModeV2(cats);
  assert.equal(gcm.ad_storage, 'denied');
  assert.equal(gcm.ad_user_data, 'denied');
  assert.equal(gcm.ad_personalization, 'denied');
  assert.equal(gcm.analytics_storage, 'granted');
  assert.equal(gcm.security_storage, 'granted');
});

test('3. AES-256-GCM secret envelope encryption & AAD tamper rejection', () => {
  const secret = 'whsec_super_secret_key_999';
  const env = encryptSecret(secret, 'master-kek-1', 'webhook:wh_1:primary');
  assert.equal(decryptSecret(env, 'master-kek-1', 'webhook:wh_1:primary'), secret);
  assert.throws(() => decryptSecret(env, 'master-kek-1', 'webhook:wh_2:primary'), /unable to authenticate|Unsupported state/i);
  assert.throws(() => decryptSecret(env, 'wrong-kek', 'webhook:wh_1:primary'));
});

test('4. SSRF guard blocks cloud metadata, RFC1918 private IPs, loopback, encoded IPs & bad schemes', () => {
  const blocked = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://127.0.0.1:4017/health',
    'http://localhost:8080/hook',
    'http://10.0.0.5/internal',
    'http://192.168.1.10/admin',
    'http://172.16.0.9/hook',
    'http://[::1]:4017/',
    'http://2130706433/hook',
    'file:///etc/passwd',
    'https://user:pass@hooks.example.com/test'
  ];
  for (const url of blocked) {
    const res = validateOutboundUrl(url, { allowPrivate: false });
    assert.equal(res.ok, false, `Expected SSRF guard to block ${url}`);
  }
  assert.equal(validateOutboundUrl('https://hooks.acme.io/consent', { allowPrivate: false }).ok, true);
  assert.equal(validateOutboundUrl('http://127.0.0.1:9999/hook', { allowPrivate: true }).ok, true);
});

test('5. Dual-secret HMAC-SHA256 webhook signing, rotation & replay tolerance', () => {
  const raw = JSON.stringify({ event: 'consent.recorded', id: 'evt_1' });
  const nowSec = 1765000000;
  const signed = signWebhookPayload(raw, ['sec_new', 'sec_old'], nowSec);

  assert.equal(verifyWebhookSignature(raw, signed.signatureHeader, signed.timestamp, ['sec_old'], 300, nowSec + 20).valid, true);
  assert.equal(verifyWebhookSignature(raw, signed.signatureHeader, signed.timestamp, ['sec_new'], 300, nowSec + 20).valid, true);
  assert.equal(verifyWebhookSignature(raw, signed.signatureHeader, signed.timestamp, ['sec_wrong'], 300, nowSec + 20).valid, false);
  // Replay outside tolerance
  const expired = verifyWebhookSignature(raw, signed.signatureHeader, signed.timestamp, ['sec_new'], 300, nowSec + 999);
  assert.equal(expired.valid, false);
  assert.match(expired.reason, /replay tolerance/i);
});

test('6. Native Ed25519 receipt signing, hash-chain verification & tamper detection', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const res = await apiJson(baseUrl, 'POST', '/api/consents', {
      body: {
        siteId: 'site_acme_saas',
        subjectId: 'usr_crypto_check',
        country: 'DE',
        action: 'custom',
        categories: { functional: true, analytics: true, marketing: false }
      }
    });
    assert.equal(res.status, 201);
    const receipt = res.data.receipt;
    assert.equal(receipt.signatureAlg, 'Ed25519');
    assert.ok(receipt.signature.length > 40);

    const onlineCheck = await apiJson(baseUrl, 'POST', '/api/receipts/verify', {
      body: { receiptId: receipt.receiptId }
    });
    assert.equal(onlineCheck.status, 200);
    assert.equal(onlineCheck.data.verification.valid, true);

    // Tamper with a copy of the receipt: signature & hash must fail
    const tampered = { ...receipt, categories: { ...receipt.categories, marketing: true } };
    const tamperedCheck = verifyConsentReceipt(tampered, srv.state.signingKeys);
    assert.equal(tamperedCheck.valid, false);

    // Full chain valid before tampering, invalid after tampering
    assert.equal(verifyReceiptChain(srv.state.receipts, srv.state.signingKeys).valid, true);
    const orig = srv.state.receipts[0].action;
    srv.state.receipts[0].action = 'tampered_action';
    assert.equal(verifyReceiptChain(srv.state.receipts, srv.state.signingKeys).valid, false);
    srv.state.receipts[0].action = orig;
  } finally {
    await srv.stop();
  }
});

test('7. Zero-downtime Ed25519 key rotation preserves old receipt verification & updates well-known JWKS', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const before = await apiJson(baseUrl, 'POST', '/api/consents', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_k1', action: 'accept_all' }
    });
    const oldKeyId = before.data.receipt.signingKeyId;

    const rot = await apiJson(baseUrl, 'POST', '/api/keys/rotate', { body: {} });
    assert.equal(rot.status, 201);
    const newKeyId = rot.data.key.keyId;
    assert.notEqual(newKeyId, oldKeyId);

    const after = await apiJson(baseUrl, 'POST', '/api/consents', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_k2', action: 'reject_all' }
    });
    assert.equal(after.data.receipt.signingKeyId, newKeyId);

    const chainRes = await apiJson(baseUrl, 'GET', '/api/receipts/verify-chain');
    assert.equal(chainRes.data.valid, true);

    const jwksRes = await fetch(`${baseUrl}/.well-known/consentvault-keys.json`).then((r) => r.json());
    assert.equal(jwksRes.keys.length, 2);
    assert.ok(jwksRes.keys.some((k) => k.keyId === oldKeyId && k.status === 'retired'));
    assert.ok(jwksRes.keys.some((k) => k.keyId === newKeyId && k.status === 'active'));
  } finally {
    await srv.stop();
  }
});

test('8. Policy versioning & re-prompt evaluation triggers POLICY_RECONSENT_REQUIRED', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    await apiJson(baseUrl, 'POST', '/api/consents', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_reprompt', country: 'DE', action: 'accept_all' }
    });

    const evalV1 = await apiJson(baseUrl, 'POST', '/api/consents/evaluate', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_reprompt', country: 'DE' }
    });
    assert.equal(evalV1.data.evaluation.shouldPrompt, false);
    assert.equal(evalV1.data.evaluation.reason, 'VALID_CONSENT_ON_FILE');

    // Publish v2 with requireReconsent = true
    const pub = await apiJson(baseUrl, 'POST', '/api/sites/site_acme_saas/policies', {
      body: {
        title: 'Acme Policy v2 (AI Telemetry)',
        requireReconsent: true,
        changeNotes: 'Added AI telemetry processing clause'
      }
    });
    assert.equal(pub.status, 201);
    assert.equal(pub.data.policy.version, 2);

    const evalV2 = await apiJson(baseUrl, 'POST', '/api/consents/evaluate', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_reprompt', country: 'DE' }
    });
    assert.equal(evalV2.data.evaluation.shouldPrompt, true);
    assert.equal(evalV2.data.evaluation.reason, 'POLICY_RECONSENT_REQUIRED');
  } finally {
    await srv.stop();
  }
});

test('9. Embeddable zero-dependency script-blocking widget & live Sec-GPC: 1 enforcement', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const jsRes = await fetch(`${baseUrl}/widget/site_pacific_shop.js`);
    assert.equal(jsRes.status, 200);
    const jsBody = await jsRes.text();
    assert.match(jsBody, /__CONSENTVAULT_BOOT__/);
    assert.match(jsBody, /data-cv-category/);
    assert.match(jsBody, /globalPrivacyControl/);

    const cfgRes = await fetch(`${baseUrl}/api/widget/site_pacific_shop/config?subjectId=anon_gpc_1&country=US&region=CA`, {
      headers: { 'Sec-GPC': '1' }
    });
    assert.equal(cfgRes.status, 200);
    const cfg = await cfgRes.json();
    assert.equal(cfg.evaluation.gpcDetected, true);
    assert.equal(cfg.evaluation.effectiveCategories.marketing, false);
    assert.equal(cfg.evaluation.googleConsentModeV2.ad_storage, 'denied');

    const postRes = await fetch(`${baseUrl}/api/widget/site_pacific_shop/consent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Sec-GPC': '1' },
      body: JSON.stringify({
        subjectId: 'anon_gpc_1',
        country: 'US',
        region: 'CA',
        action: 'accept_all'
      })
    });
    assert.equal(postRes.status, 201);
    const posted = await postRes.json();
    assert.equal(posted.receipt.gpcActive, true);
    assert.equal(posted.receipt.categories.marketing, false, 'Sec-GPC header must block marketing even on accept_all');
  } finally {
    await srv.stop();
  }
});

test('10. DSAR lifecycle (GDPR Art. 17 Erasure): verify code -> fulfill -> auto-withdrawal receipt & Ed25519 certificate', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    // First grant full consent
    await apiJson(baseUrl, 'POST', '/api/consents', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_erase_me', country: 'DE', action: 'accept_all' }
    });

    const created = await apiJson(baseUrl, 'POST', '/api/dsars', {
      body: {
        siteId: 'site_acme_saas',
        subjectId: 'usr_erase_me',
        subjectEmail: 'erase@example.de',
        type: 'erasure',
        country: 'DE'
      }
    });
    assert.equal(created.status, 201);
    const dsar = created.data.dsar;
    assert.equal(dsar.status, 'submitted');
    assert.equal(dsar.slaHours, 720);

    // Wrong verification code fails
    const badVerify = await apiJson(baseUrl, 'POST', `/api/dsars/${dsar.id}/verify`, { body: { code: '000000' } });
    assert.equal(badVerify.status, 400);

    // Correct verification code succeeds
    const goodVerify = await apiJson(baseUrl, 'POST', `/api/dsars/${dsar.id}/verify`, {
      body: { code: dsar.verificationCode }
    });
    assert.equal(goodVerify.status, 200);
    assert.equal(goodVerify.data.dsar.status, 'verified');

    // Fulfill erasure -> auto-appends withdrawal receipt + Ed25519 certificate
    const fulfilled = await apiJson(baseUrl, 'PATCH', `/api/dsars/${dsar.id}`, {
      body: { status: 'fulfilled', internalNotes: 'Erased from Postgres & S3' }
    });
    assert.equal(fulfilled.status, 200);
    assert.equal(fulfilled.data.dsar.status, 'fulfilled');
    assert.ok(fulfilled.data.dsar.autoWithdrawalReceiptId);
    assert.ok(fulfilled.data.dsar.fulfillmentCertificate.signature);
    assert.equal(fulfilled.data.autoWithdrawalReceipt.categories.marketing, false);
    assert.equal(fulfilled.data.autoWithdrawalReceipt.categories.analytics, false);
  } finally {
    await srv.stop();
  }
});

test('11. Vietnam Decree 13/2023/ND-CP (VN_PDPD) 72h SLA & strict prohibition of SLA extensions', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const created = await apiJson(baseUrl, 'POST', '/api/dsars', {
      body: {
        siteId: 'site_saigon_pay',
        subjectId: 'usr_vn_72h',
        type: 'withdraw_consent',
        country: 'VN',
        preVerified: true
      }
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.dsar.jurisdiction, 'VN_PDPD');
    assert.equal(created.data.dsar.slaHours, 72);

    const ext = await apiJson(baseUrl, 'PATCH', `/api/dsars/${created.data.dsar.id}`, {
      body: { extendSlaHours: 24, extensionReason: 'Attempt extension' }
    });
    assert.equal(ext.status, 400);
    assert.match(ext.data.error, /does not permit statutory SLA extensions/i);
  } finally {
    await srv.stop();
  }
});

test('12. GDPR 30-day DSAR permits 1-time complexity extension and blocks second extension (409)', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const created = await apiJson(baseUrl, 'POST', '/api/dsars', {
      body: {
        siteId: 'site_acme_saas',
        subjectId: 'usr_gdpr_ext',
        type: 'access',
        country: 'FR',
        preVerified: true
      }
    });
    const first = await apiJson(baseUrl, 'PATCH', `/api/dsars/${created.data.dsar.id}`, {
      body: { extendSlaHours: 720, extensionReason: 'Large archival export' }
    });
    assert.equal(first.status, 200);
    assert.equal(first.data.dsar.slaHours, 1440);
    assert.equal(first.data.dsar.extensionApplied, true);

    const second = await apiJson(baseUrl, 'PATCH', `/api/dsars/${created.data.dsar.id}`, {
      body: { extendSlaHours: 240 }
    });
    assert.equal(second.status, 409);
  } finally {
    await srv.stop();
  }
});

test('13. Live HTTP compliance webhook delivery with dual-secret HMAC-SHA256 rotation verification', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
  const sinkPort = sink.address().port;

  const srv = createConsentVaultServer({ port: 0, dataFile: null, allowPrivateUrls: true });
  const { baseUrl } = await srv.start();
  try {
    const wh = await apiJson(baseUrl, 'POST', '/api/webhooks', {
      body: {
        name: 'Test Compliance Sink',
        url: `http://127.0.0.1:${sinkPort}/hook`,
        events: ['consent.recorded']
      }
    });
    assert.equal(wh.status, 201);
    const oldSecret = wh.data.signingSecret;

    const rot = await apiJson(baseUrl, 'POST', `/api/webhooks/${wh.data.webhook.id}/rotate-secret`, { body: {} });
    assert.equal(rot.status, 200);
    const newSecret = rot.data.newSigningSecret;

    await apiJson(baseUrl, 'POST', '/api/consents', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_wh_1', action: 'accept_all' }
    });

    assert.ok(received.length >= 1, 'Expected live HTTP webhook delivery');
    const last = received[received.length - 1];
    assert.equal(last.headers['x-consentvault-event'], 'consent.recorded');
    // Both oldSecret (secondary) and newSecret (primary) must verify during rotation overlap!
    assert.equal(
      verifyWebhookSignature(last.rawBody, last.headers['x-consentvault-signature'], last.headers['x-consentvault-timestamp'], [oldSecret]).valid,
      true
    );
    assert.equal(
      verifyWebhookSignature(last.rawBody, last.headers['x-consentvault-signature'], last.headers['x-consentvault-timestamp'], [newSecret]).valid,
      true
    );
  } finally {
    await srv.stop();
    await new Promise((resolve) => sink.close(resolve));
  }
});

test('14. Zero-leakage signed Data Subject Privacy Portal & instant JTI revocation', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const link = await apiJson(baseUrl, 'POST', '/api/portal-links', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_anna_berlin', ttlSec: 3600 }
    });
    assert.equal(link.status, 201);
    const { token, jti } = link.data;

    const sessionRes = await fetch(`${baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': token }
    });
    assert.equal(sessionRes.status, 200);
    const session = await sessionRes.json();
    assert.equal(session.subjectId, 'usr_anna_berlin');
    assert.ok(session.receipts.every((r) => r.subjectId === 'usr_anna_berlin' && r.siteId === 'site_acme_saas'));
    // Zero leakage: no internal admin secrets, tokens, or other users' receipts
    const rawSession = JSON.stringify(session);
    assert.equal(rawSession.includes('usr_lucas_paris'), false);
    assert.equal(rawSession.includes('privateKeyEnc'), false);
    assert.equal(rawSession.includes('secretPrimaryEnc'), false);

    // Update preferences & submit DSAR from portal
    const upd = await fetch(`${baseUrl}/api/portal/consent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Portal-Token': token },
      body: JSON.stringify({ action: 'withdraw_all' })
    });
    assert.equal(upd.status, 201);

    const dsarRes = await fetch(`${baseUrl}/api/portal/dsar`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Portal-Token': token },
      body: JSON.stringify({ type: 'portability', reason: 'Portal download' })
    });
    assert.equal(dsarRes.status, 201);

    const expRes = await fetch(`${baseUrl}/api/portal/export`, {
      headers: { 'X-Portal-Token': token }
    });
    assert.equal(expRes.status, 200);
    const expData = await expRes.json();
    assert.equal(expData.subjectId, 'usr_anna_berlin');

    // Revoke link -> immediate 401
    await apiJson(baseUrl, 'POST', '/api/portal-links/revoke', { body: { jti } });
    const afterRevoke = await fetch(`${baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': token }
    });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await srv.stop();
  }
});

test('15. Scoped RBAC token isolation & revocation enforcement', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    // Public site token scoped to site_acme_saas
    const pub = await apiJson(baseUrl, 'POST', '/api/tokens', {
      body: { name: 'Acme Only Pub', role: 'public_site', siteAllowlist: ['site_acme_saas'] }
    });
    const pubRaw = pub.data.rawToken;

    // Allowed on site_acme_saas
    const okRec = await apiJson(baseUrl, 'POST', '/api/consents', {
      token: pubRaw,
      body: { siteId: 'site_acme_saas', subjectId: 'usr_pub_ok', action: 'accept_all' }
    });
    assert.equal(okRec.status, 201);

    // Blocked on site_saigon_pay (cross-site isolation)
    const crossSite = await apiJson(baseUrl, 'POST', '/api/consents', {
      token: pubRaw,
      body: { siteId: 'site_saigon_pay', subjectId: 'usr_pub_bad', action: 'accept_all' }
    });
    assert.equal(crossSite.status, 403);

    // Public site token cannot access DSARs or rotate keys
    const noDsar = await apiJson(baseUrl, 'GET', '/api/dsars', { token: pubRaw });
    assert.equal(noDsar.status, 403);

    // DPO token can list DSARs, cannot rotate signing keys
    const dpoDsars = await apiJson(baseUrl, 'GET', '/api/dsars', { token: 'cv_dpo_privacy_officer_2026' });
    assert.equal(dpoDsars.status, 200);
    const dpoRotate = await apiJson(baseUrl, 'POST', '/api/keys/rotate', { token: 'cv_dpo_privacy_officer_2026', body: {} });
    assert.equal(dpoRotate.status, 403);

    // Revoke token -> 401
    await apiJson(baseUrl, 'POST', `/api/tokens/${pub.data.token.id}/revoke`, { body: {} });
    const afterRev = await apiJson(baseUrl, 'POST', '/api/consents', {
      token: pubRaw,
      body: { siteId: 'site_acme_saas', subjectId: 'usr_rev', action: 'accept_all' }
    });
    assert.equal(afterRev.status, 401);
  } finally {
    await srv.stop();
  }
});

test('16. Real-time SSE live compliance event streaming push (/api/stream)', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(ADMIN_KEY)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read initial connected event
    const firstChunk = await reader.read();
    buffer += decoder.decode(firstChunk.value, { stream: true });
    assert.match(buffer, /event: connected/);

    // Trigger consent event and verify real-time push
    await apiJson(baseUrl, 'POST', '/api/consents', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_sse_live', action: 'accept_all' }
    });

    const nextChunk = await reader.read();
    buffer += decoder.decode(nextChunk.value, { stream: true });
    assert.match(buffer, /event: consent\.recorded/);

    controller.abort();
  } finally {
    await srv.stop();
  }
});

test('17. Tamper-evident SHA-256 admin audit chain verification & tamper detection', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const ok = await apiJson(baseUrl, 'GET', '/api/audit/verify');
    assert.equal(ok.status, 200);
    assert.equal(ok.data.auditChain.valid, true);
    assert.equal(ok.data.receiptChain.valid, true);

    const origAction = srv.state.auditLog[0].action;
    srv.state.auditLog[0].action = 'forged.action';
    assert.equal(verifyAuditChain(srv.state.auditLog).valid, false);
    srv.state.auditLog[0].action = origAction;
    assert.equal(verifyAuditChain(srv.state.auditLog).valid, true);
  } finally {
    await srv.stop();
  }
});

test('18. Commercial exports: raw UTF-8 BOM formula-safe CSV, XSS-safe A4 HTML, Prometheus & Forensic JSON', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    // Inject formula-injection & XSS test vectors into subjectId & site name
    await apiJson(baseUrl, 'POST', '/api/sites', {
      body: { name: '<b>XSS</b><script>alert(1)</script> Corp', domain: 'xss.example.com' }
    });
    await apiJson(baseUrl, 'POST', '/api/consents', {
      body: { siteId: 'site_acme_saas', subjectId: '=HYPERLINK("http://evil.tld","click")', action: 'reject_all' }
    });

    // Check raw UTF-8 BOM bytes (0xEF 0xBB 0xBF) & formula neutralization
    const csvRes = await fetch(`${baseUrl}/api/export/receipts.csv`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.equal(csvRes.status, 200);
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    const csvText = csvBuf.slice(3).toString('utf8');
    assert.match(csvText, /"'=HYPERLINK\(""http:\/\/evil\.tld"",""click""\)"/);

    // XSS-safe A4 HTML
    const htmlRes = await fetch(`${baseUrl}/api/export/compliance.html`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);

    // Prometheus /metrics
    const prom = await fetch(`${baseUrl}/metrics`).then((r) => r.text());
    assert.match(prom, /consentvault_receipts_total \d+/);
    assert.match(prom, /consentvault_receipt_chain_valid 1/);

    // Forensic JSON
    const forensic = await apiJson(baseUrl, 'GET', '/api/export/forensic.json');
    assert.equal(forensic.status, 200);
    assert.equal(forensic.data.integrity.receiptChain.valid, true);
    assert.equal(forensic.data.integrity.auditChain.valid, true);
  } finally {
    await srv.stop();
  }
});

test('19. Atomic disk persistence survives full server restart', async () => {
  const filePath = tempDataPath('persist');
  const srv1 = createConsentVaultServer({ port: 0, dataFile: filePath });
  const { baseUrl: url1 } = await srv1.start();
  let createdReceiptId;
  try {
    const rec = await apiJson(url1, 'POST', '/api/consents', {
      body: { siteId: 'site_acme_saas', subjectId: 'usr_persist_99', action: 'accept_all' }
    });
    createdReceiptId = rec.data.receipt.receiptId;
  } finally {
    await srv1.stop();
  }

  const srv2 = createConsentVaultServer({ port: 0, dataFile: filePath });
  const { baseUrl: url2 } = await srv2.start();
  try {
    const check = await apiJson(url2, 'POST', '/api/receipts/verify', {
      body: { receiptId: createdReceiptId }
    });
    assert.equal(check.status, 200);
    assert.equal(check.data.verification.valid, true);
  } finally {
    await srv2.stop();
    try { fs.unlinkSync(filePath); } catch {}
  }
});

test('20. Official SDK (ConsentVaultClient, offline Ed25519 verify, consentGuardMiddleware & webhookVerifierMiddleware)', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  try {
    const client = new ConsentVaultClient({ baseUrl, apiKey: ADMIN_KEY });
    const rec = await client.recordConsent({
      siteId: 'site_acme_saas',
      subjectId: 'usr_sdk_1',
      country: 'DE',
      action: 'custom',
      categories: { functional: true, analytics: true, marketing: false }
    });

    // Offline Ed25519 verification using /.well-known/consentvault-keys.json
    const offline = await client.verifyReceiptOffline(rec.receipt);
    assert.equal(offline.valid, true);

    // Express middleware: allow analytics, block marketing
    const allowMw = consentGuardMiddleware(client, { siteId: 'site_acme_saas', requiredCategory: 'analytics' });
    let nextCalled = false;
    const req1 = { headers: { 'x-subject-id': 'usr_sdk_1', 'x-country-code': 'DE' } };
    await allowMw(req1, {}, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(req1.consentPermitted, true);

    const blockMw = consentGuardMiddleware(client, { siteId: 'site_acme_saas', requiredCategory: 'marketing' });
    let blockedStatus = 0;
    let blockedBody = '';
    const fakeRes = {
      statusCode: 200,
      setHeader() {},
      end(chunk) { blockedStatus = this.statusCode; blockedBody = String(chunk); }
    };
    await blockMw({ headers: { 'x-subject-id': 'usr_sdk_1', 'x-country-code': 'DE' } }, fakeRes, () => {
      assert.fail('Should have blocked non-consented marketing request');
    });
    assert.equal(blockedStatus, 403);
    assert.match(blockedBody, /CONSENT_REQUIRED/);

    // Webhook verifier middleware
    const raw = '{"event":"dsar.fulfilled"}';
    const signed = signWebhookPayload(raw, ['sec_mw_1']);
    const whMw = webhookVerifierMiddleware({ secrets: ['sec_mw_1'] });
    let whPassed = false;
    whMw(
      {
        rawBody: raw,
        headers: {
          'x-consentvault-signature': signed.signatureHeader,
          'x-consentvault-timestamp': signed.timestamp
        }
      },
      {},
      () => { whPassed = true; }
    );
    assert.equal(whPassed, true);
  } finally {
    await srv.stop();
  }
});

test('21. Official CLI execution (health, sites, record, audit-verify)', async () => {
  const srv = createConsentVaultServer({ port: 0, dataFile: null });
  const { baseUrl } = await srv.start();
  const cliPath = path.join(ROOT_DIR, 'bin', 'consentvault.js');
  try {
    const h = await execFileAsync(process.execPath, [cliPath, 'health', '--url', baseUrl]);
    assert.equal(JSON.parse(h.stdout).product, 'ConsentVault');

    const s = await execFileAsync(process.execPath, [cliPath, 'sites', '--url', baseUrl, '--key', ADMIN_KEY]);
    assert.ok(JSON.parse(s.stdout).sites.length >= 3);

    const r = await execFileAsync(process.execPath, [
      cliPath, 'record', '--url', baseUrl, '--key', ADMIN_KEY,
      '--site', 'site_saigon_pay', '--subject', 'usr_cli_vn', '--country', 'VN', '--action', 'accept_all', '--gpc'
    ]);
    const rec = JSON.parse(r.stdout).receipt;
    assert.equal(rec.jurisdiction, 'VN_PDPD');
    assert.equal(rec.gpcActive, true);
    assert.equal(rec.categories.marketing, false);

    const a = await execFileAsync(process.execPath, [cliPath, 'audit-verify', '--url', baseUrl, '--key', ADMIN_KEY]);
    const audit = JSON.parse(a.stdout);
    assert.equal(audit.auditChain.valid, true);
    assert.equal(audit.receiptChain.valid, true);
  } finally {
    await srv.stop();
  }
});

test('22. 100% UI-to-API route parity audit across public/app.js, public/portal.js & public/banner.js', () => {
  const serverSrc = fs.readFileSync(path.join(ROOT_DIR, 'src', 'server.js'), 'utf8');
  const uiFiles = ['app.js', 'portal.js', 'banner.js'];
  const routePattern = /['"`](\/api\/[a-zA-Z0-9_\-/${}.]+?)['"`]/g;
  const discovered = new Set();

  for (const file of uiFiles) {
    const content = fs.readFileSync(path.join(ROOT_DIR, 'public', file), 'utf8');
    let m;
    while ((m = routePattern.exec(content)) !== null) {
      let cleaned = m[1].split('?')[0];
      // Normalize template expressions like ${encodeURIComponent(...)}
      cleaned = cleaned.replace(/\$\{[^}]+\}/g, ':param');
      discovered.add(cleaned);
    }
  }

  assert.ok(discovered.size >= 15, `Expected at least 15 UI API routes, found ${discovered.size}`);
  for (const route of discovered) {
    if (route.includes(':param')) {
      const staticPrefix = route.split(':param')[0].replace(/\/$/, '');
      assert.ok(
        serverSrc.includes(staticPrefix),
        `UI parameterized route ${route} missing matching prefix ${staticPrefix} in src/server.js`
      );
    } else {
      assert.ok(
        serverSrc.includes(`'${route}'`) || serverSrc.includes(`"${route}"`) || serverSrc.includes(route),
        `UI route ${route} not found in src/server.js`
      );
    }
  }
});
