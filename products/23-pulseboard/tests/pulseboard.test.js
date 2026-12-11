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

import {
  sanitizePlainObject,
  validateWebhookUrl,
  signCustomerSsoToken,
  verifyCustomerSsoToken,
  verifyAuditChain
} from '../src/security.js';
import {
  computeRiceScore,
  computePostMetrics,
  rankPosts,
  findSimilarPosts
} from '../src/prioritization-engine.js';
import { renderSafeMarkdown } from '../src/changelog-engine.js';
import { verifyWebhookSignature } from '../src/webhook-engine.js';
import { createPulseBoardServer } from '../src/server.js';
import {
  PulseBoardClient,
  webhookVerifierMiddleware,
  pulseBoardWidgetMiddleware
} from '../sdk/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const ADMIN_KEY = 'pb-test-master-key';

async function startTestServer(extra = {}) {
  const app = createPulseBoardServer({
    adminKey: ADMIN_KEY,
    seed: true,
    enableScheduler: false,
    ...extra
  });
  const info = await app.start(0, '127.0.0.1');
  return { app, ...info };
}

function authHeaders(key = ADMIN_KEY) {
  return { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' };
}

test('01. Security: Prototype-pollution stripping & SSRF cloud metadata/private IP blocking', () => {
  const dirty = JSON.parse('{"title":"Safe","__proto__":{"polluted":true},"nested":{"constructor":"bad","ok":1}}');
  const clean = sanitizePlainObject(dirty);
  assert.equal(clean.title, 'Safe');
  assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(clean.nested, 'constructor'), false);
  assert.equal(clean.nested.ok, 1);

  assert.equal(validateWebhookUrl('http://169.254.169.254/latest/meta-data/').valid, false);
  assert.equal(validateWebhookUrl('http://127.0.0.1:8080/hook').valid, false);
  assert.equal(validateWebhookUrl('http://[::1]/hook').valid, false);
  assert.equal(validateWebhookUrl('http://localhost/hook').valid, false);
  assert.equal(validateWebhookUrl('http://metadata.google.internal/').valid, false);
  assert.equal(validateWebhookUrl('http://2130706433/hook').valid, false);
  assert.equal(validateWebhookUrl('javascript:alert(1)').valid, false);
  assert.equal(validateWebhookUrl('https://hooks.example.com/pulseboard').valid, true);
});

test('02. Prioritization Engine: Per-account ARR deduplication, RICE math & Composite ranking', () => {
  assert.equal(computeRiceScore({ reach: 100, impact: 3, confidence: 80, effort: 4 }), 60);
  assert.equal(computeRiceScore({ reach: 100, impact: 3, confidence: 80, effort: 0 }), null);

  const customers = new Map([
    ['c1', { id: 'c1', accountId: 'acct_big', company: 'BigCo', plan: 'enterprise', mrrCents: 500000 }],
    ['c2', { id: 'c2', accountId: 'acct_big', company: 'BigCo', plan: 'enterprise', mrrCents: 500000 }], // Same company!
    ['c3', { id: 'c3', accountId: 'acct_mid', company: 'MidCo', plan: 'growth', mrrCents: 100000 }]
  ]);
  const post = { id: 'p1', rice: { reach: 80, impact: 3, confidence: 90, effort: 3 } };
  const votes = [
    { postId: 'p1', customerId: 'c1', urgency: 'blocker', opportunityArrCents: 0, createdAt: new Date().toISOString() },
    { postId: 'p1', customerId: 'c2', urgency: 'important', opportunityArrCents: 0, createdAt: new Date().toISOString() },
    { postId: 'p1', customerId: 'c3', urgency: 'important', opportunityArrCents: 1500000, createdAt: new Date().toISOString() }
  ];

  const m = computePostMetrics(post, votes, customers);
  assert.equal(m.voteCount, 3);
  assert.equal(m.uniqueAccountsCount, 2, 'Two employees at BigCo must deduplicate to 1 account');
  // BigCo $60k ARR (counted ONCE) + MidCo $12k ARR = $72k ARR = 7,200,000 cents
  assert.equal(m.totalArrCents, 7200000);
  assert.equal(m.opportunityArrCents, 1500000);
  assert.equal(m.combinedRevenueArrCents, 8700000);
  assert.equal(m.riceScore, 72);
  assert.ok(m.compositeScore > 50);

  const ranked = rankPosts(
    [
      { id: 'low', metrics: { combinedRevenueArrCents: 1000, voteCount: 10, riceScore: 5 } },
      { id: 'high', metrics: { combinedRevenueArrCents: 9000000, voteCount: 2, riceScore: 50 } }
    ],
    'arr'
  );
  assert.equal(ranked[0].id, 'high');
});

test('03. Duplicate Detection Engine: IDF-weighted token similarity ranks matching posts', () => {
  const posts = [
    { id: 'p1', boardId: 'b1', status: 'in_progress', title: 'SAML 2.0 SSO & SCIM Directory Provisioning', description: 'Okta Entra ID group sync' },
    { id: 'p2', boardId: 'b1', status: 'planned', title: 'Snowflake Reverse ETL Export', description: 'Data warehouse sync' },
    { id: 'p3', boardId: 'b1', status: 'merged', title: 'SAML SSO Okta', description: 'Already merged should be excluded' }
  ];
  const matches = findSimilarPosts('Okta SAML SSO provisioning', 'Need directory sync with Okta', posts);
  assert.ok(matches.length >= 1);
  assert.equal(matches[0].postId, 'p1');
  assert.equal(matches.some((m) => m.postId === 'p3'), false, 'Merged posts must be excluded');
});

test('04. Safe Markdown Renderer: Escapes XSS payloads & blocks javascript: URIs', () => {
  const md = '# Release <script>alert(1)</script>\n- **Bold** and `code`\n- [Safe](https://example.com) and [Evil](javascript:alert(2))';
  const html = renderSafeMarkdown(md);
  assert.equal(html.includes('<script>'), false);
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(html.includes('<strong>Bold</strong>'));
  assert.ok(html.includes('<code>code</code>'));
  assert.ok(html.includes('<a href="https://example.com"'));
  assert.equal(html.includes('href="javascript:'), false);
});

test('05. Seeded Server Health, Overview KPIs & Per-Account Deduplicated Seed ARR', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const health = await (await fetch(`${baseUrl}/health`)).json();
    assert.equal(health.status, 'ok');
    assert.equal(health.workspaces, 2);

    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    assert.ok(acme);

    const ov = await (await fetch(`${baseUrl}/api/overview?workspaceId=${acme.id}`, { headers: authHeaders() })).json();
    assert.equal(ov.auditCheck.valid, true);
    // SAML SSO post has FinCore (2 employees -> $54k once) + HyperScale ($36k) + $24k opp = $114k ARR!
    const ssoPost = ov.topByArr.find((p) => p.title.includes('SAML 2.0'));
    assert.ok(ssoPost);
    assert.equal(ssoPost.metrics.voteCount, 3);
    assert.equal(ssoPost.metrics.uniqueAccountsCount, 2);
    assert.equal(ssoPost.metrics.totalArrCents, 9000000); // $54k + $36k = $90k
    assert.equal(ssoPost.metrics.combinedRevenueArrCents, 11400000); // +$24k opp = $114k
  } finally {
    await app.close();
  }
});

test('06. Feature Posts CRUD, Vote-on-Behalf, Unvote & Status Transition Notification Loop', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const { boards } = await (await fetch(`${baseUrl}/api/boards?workspaceId=${acme.id}`, { headers: authHeaders() })).json();
    const { customers } = await (await fetch(`${baseUrl}/api/customers?workspaceId=${acme.id}`, { headers: authHeaders() })).json();

    const created = await (
      await fetch(`${baseUrl}/api/posts`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({
          boardId: boards[0].id,
          title: 'Multi-Region EU Data Residency',
          description: 'Pin EU customer data in Frankfurt.',
          customerId: customers[0].id,
          urgency: 'blocker',
          opportunityArrCents: 1800000
        })
      })
    ).json();
    assert.ok(created.post.id);
    assert.equal(created.post.metrics.voteCount, 1);

    // Vote on behalf of another customer
    const v2 = await (
      await fetch(`${baseUrl}/api/posts/${created.post.id}/vote`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ customerId: customers[2].id, urgency: 'important', onBehalfBy: 'CS Lead' })
      })
    ).json();
    assert.equal(v2.created, true);
    assert.equal(v2.post.metrics.voteCount, 2);

    // Transition status & verify subscriber notification count
    const patched = await (
      await fetch(`${baseUrl}/api/posts/${created.post.id}`, {
        method: 'PATCH',
        headers: authHeaders(),
        body: JSON.stringify({ status: 'planned', eta: 'Q3 2026', rice: { reach: 60, impact: 3, confidence: 85, effort: 3 } })
      })
    ).json();
    assert.equal(patched.post.status, 'planned');
    assert.equal(patched.statusTransition.fromStatus, 'under_review');
    assert.equal(patched.statusTransition.toStatus, 'planned');
    assert.equal(patched.statusTransition.notifiedSubscribers, 2);

    // Unvote
    const del = await (
      await fetch(`${baseUrl}/api/posts/${created.post.id}/vote`, {
        method: 'DELETE',
        headers: authHeaders(),
        body: JSON.stringify({ customerId: customers[2].id })
      })
    ).json();
    assert.equal(del.removed, true);
    assert.equal(del.post.metrics.voteCount, 1);
  } finally {
    await app.close();
  }
});

test('07. Atomic Duplicate Merge: Transfers unique votes, deduplicates overlapping voters & comments without double-counting ARR', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const { boards } = await (await fetch(`${baseUrl}/api/boards?workspaceId=${acme.id}`, { headers: authHeaders() })).json();
    const { customers } = await (await fetch(`${baseUrl}/api/customers?workspaceId=${acme.id}`, { headers: authHeaders() })).json();
    const finCore = customers.find((c) => c.email === 'vp.eng@fincore.example');
    const indie = customers.find((c) => c.email === 'founder@indietools.example');

    const { post: target } = await (
      await fetch(`${baseUrl}/api/posts`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ boardId: boards[0].id, title: 'Canonical Audit Stream', customerId: finCore.id })
      })
    ).json();

    const { post: dup } = await (
      await fetch(`${baseUrl}/api/posts`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ boardId: boards[0].id, title: 'Duplicate Audit Stream Request', customerId: finCore.id })
      })
    ).json();
    // Indie votes only on duplicate
    await fetch(`${baseUrl}/api/posts/${dup.id}/vote`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ customerId: indie.id })
    });
    await fetch(`${baseUrl}/api/posts/${dup.id}/comments`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ body: 'Moved comment from duplicate', authorName: 'Sora' })
    });

    const mergeRes = await (
      await fetch(`${baseUrl}/api/posts/${dup.id}/merge`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ targetPostId: target.id })
      })
    ).json();

    assert.equal(mergeRes.source.status, 'merged');
    assert.equal(mergeRes.source.mergedIntoId, target.id);
    assert.equal(mergeRes.transferredVotes, 1, 'Only Indie vote should transfer');
    assert.equal(mergeRes.deduplicatedVotes, 1, 'FinCore vote on both must deduplicate');
    assert.equal(mergeRes.transferredComments, 1);
    assert.equal(mergeRes.target.metrics.voteCount, 2);
    // FinCore ($54k) + Indie ($1,188) = $55,188 = 5,518,800 cents (FinCore NOT doubled!)
    assert.equal(mergeRes.target.metrics.totalArrCents, finCore.arrCents + indie.arrCents);
  } finally {
    await app.close();
  }
});

test('08. Zero-Leakage Customer Portal: Internal PM notes, ARR numbers & customer emails NEVER leak', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const resp = await fetch(`${baseUrl}/api/portal/bootstrap?workspace=acme-cloud`);
    assert.equal(resp.status, 200);
    const rawText = await resp.text();
    const data = JSON.parse(rawText);

    assert.equal(data.workspace.slug, 'acme-cloud');
    assert.ok(data.posts.length >= 4);
    // Verify ZERO leakage of internal Sales/PM notes, emails, or revenue metrics
    assert.equal(rawText.includes('INTERNAL: FinCore renewal'), false, 'Internal PM/Sales note must NEVER leak to portal');
    assert.equal(rawText.includes('vp.eng@fincore.example'), false, 'Customer email must NEVER leak to portal');
    assert.equal(rawText.includes('totalArrCents'), false, 'ARR metrics must NEVER leak to portal');
    assert.equal(rawText.includes('opportunityArrCents'), false, 'Deal opportunity ARR must NEVER leak to portal');
    assert.equal(rawText.includes('ssoSecret'), false, 'Workspace SSO secret must NEVER leak to portal');

    // Official public comment IS visible
    const sso = data.posts.find((p) => p.title.includes('SAML 2.0'));
    assert.ok(sso.comments.some((c) => c.isOfficial && c.body.includes('SCIM 2.0 group mapping')));
  } finally {
    await app.close();
  }
});

test('09. Customer SSO Verification: Signed HMAC SSO token authenticates customer & binds trusted ARR weight', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const { ssoSecret } = await (await fetch(`${baseUrl}/api/workspaces/${acme.id}/sso-secret`, { headers: authHeaders() })).json();
    assert.ok(ssoSecret.startsWith('pb_sso_'));

    const ssoToken = signCustomerSsoToken(
      {
        externalId: 'sso_vip_99',
        email: 'ceo@megacorp.example',
        name: 'Avery Sterling',
        accountId: 'acct_megacorp',
        accountName: 'MegaCorp Global',
        plan: 'enterprise',
        mrrCents: 1000000 // $10k MRR = $120k ARR
      },
      ssoSecret
    );
    assert.equal(verifyCustomerSsoToken(ssoToken, ssoSecret).valid, true);
    assert.equal(verifyCustomerSsoToken(ssoToken, 'wrong-secret').valid, false);

    // Bootstrap & vote using SSO token
    const boot = await (
      await fetch(`${baseUrl}/api/portal/bootstrap?workspace=acme-cloud`, {
        headers: { 'X-Customer-SSO': ssoToken }
      })
    ).json();
    assert.equal(boot.authenticatedCustomer.name, 'Avery Sterling');
    const targetPost = boot.posts.find((p) => p.title.includes('Snowflake'));

    const voteRes = await (
      await fetch(`${baseUrl}/api/portal/posts/${targetPost.id}/vote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Customer-SSO': ssoToken },
        body: JSON.stringify({ workspace: 'acme-cloud' })
      })
    ).json();
    assert.equal(voteRes.voted, true);

    // Verify Admin sees the newly synced MegaCorp $120k ARR attributed to that post!
    const adminPost = await (await fetch(`${baseUrl}/api/posts/${targetPost.id}`, { headers: authHeaders() })).json();
    // HyperScale ($36k) + BrightShop ($9k) + MegaCorp ($120k) = $165k ARR = 16,500,000 cents
    assert.equal(adminPost.post.metrics.totalArrCents, 16500000);
  } finally {
    await app.close();
  }
});

test('10. Moderation Mode: Public submissions on require_approval workspace wait in pending_moderation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // NovaDev is seeded with moderationMode: 'require_approval'
    const subRes = await (
      await fetch(`${baseUrl}/api/portal/posts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workspace: 'novadev-api',
          title: 'WebSocket Binary Frame Support',
          description: 'Need binary frames over WS',
          voterKey: 'pub_user_1'
        })
      })
    ).json();
    assert.equal(subRes.pendingModeration, true);
    assert.equal(subRes.post.status, 'pending_moderation');

    // Must NOT appear publicly until approved
    const bootBefore = await (await fetch(`${baseUrl}/api/portal/bootstrap?workspace=novadev-api`)).json();
    assert.equal(bootBefore.posts.some((p) => p.id === subRes.post.id), false);

    // PM approves it
    await fetch(`${baseUrl}/api/posts/${subRes.post.id}`, {
      method: 'PATCH',
      headers: authHeaders(),
      body: JSON.stringify({ status: 'under_review' })
    });
    const bootAfter = await (await fetch(`${baseUrl}/api/portal/bootstrap?workspace=novadev-api`)).json();
    assert.equal(bootAfter.posts.some((p) => p.id === subRes.post.id), true);
  } finally {
    await app.close();
  }
});

test('11. PIN-Gated Portal, Signed Portal Links & Instant JTI Revocation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');

    // Enable PIN protection
    await fetch(`${baseUrl}/api/workspaces/${acme.id}`, {
      method: 'PATCH',
      headers: authHeaders(),
      body: JSON.stringify({ portalPin: '7744' })
    });

    const blocked = await fetch(`${baseUrl}/api/portal/bootstrap?workspace=acme-cloud`);
    assert.equal(blocked.status, 403);
    assert.equal((await blocked.json()).code, 'PIN_REQUIRED');

    // Wrong PIN fails
    const badUnlock = await fetch(`${baseUrl}/api/portal/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'acme-cloud', pin: '0000' })
    });
    assert.equal(badUnlock.status, 403);

    // Correct PIN unlocks
    const okUnlock = await (
      await fetch(`${baseUrl}/api/portal/unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workspace: 'acme-cloud', pin: '7744' })
      })
    ).json();
    assert.ok(okUnlock.token);

    const unlockedBoot = await fetch(`${baseUrl}/api/portal/bootstrap?token=${encodeURIComponent(okUnlock.token)}`);
    assert.equal(unlockedBoot.status, 200);

    // Mint admin portal link and then immediately revoke its JTI
    const minted = await (
      await fetch(`${baseUrl}/api/workspaces/${acme.id}/portal-link`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ ttlHours: 24 })
      })
    ).json();
    assert.equal((await fetch(`${baseUrl}/api/portal/bootstrap?token=${encodeURIComponent(minted.token)}`)).status, 200);

    await fetch(`${baseUrl}/api/portal-sessions/revoke`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ jti: minted.jti })
    });
    const afterRevoke = await fetch(`${baseUrl}/api/portal/bootstrap?token=${encodeURIComponent(minted.token)}`);
    assert.equal(afterRevoke.status, 401);
    assert.equal((await afterRevoke.json()).code, 'TOKEN_REVOKED');
  } finally {
    await app.close();
  }
});

test('12. Changelog Studio: 1-Click Publish Auto-Ships Linked Posts & Scheduled Publish Tick', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const { changelogs } = await (await fetch(`${baseUrl}/api/changelogs?workspaceId=${acme.id}`, { headers: authHeaders() })).json();
    const draft = changelogs.find((c) => c.status === 'draft');
    assert.ok(draft);
    assert.ok(draft.linkedPostIds.length === 1);

    // Publish draft -> linked SAML SSO post should auto-ship!
    const pub = await (
      await fetch(`${baseUrl}/api/changelogs/${draft.id}/publish`, { method: 'POST', headers: authHeaders(), body: '{}' })
    ).json();
    assert.equal(pub.changelog.status, 'published');
    assert.equal(pub.shippedTransitions.length, 1);
    assert.equal(pub.shippedTransitions[0].toStatus, 'shipped');

    // Create scheduled changelog in the future, then simulate clock tick
    const futureMs = Date.now() + 3600 * 1000;
    const sched = await (
      await fetch(`${baseUrl}/api/changelogs`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({
          workspaceId: acme.id,
          version: 'v2.6.0',
          title: 'Scheduled Dark Mode Polish',
          status: 'scheduled',
          scheduledFor: new Date(futureMs).toISOString()
        })
      })
    ).json();
    assert.equal(sched.changelog.status, 'scheduled');

    const tickRes = await (
      await fetch(`${baseUrl}/api/changelogs/tick`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ nowMs: futureMs + 1000 })
      })
    ).json();
    assert.equal(tickRes.publishedCount, 1);
    assert.equal(tickRes.published[0].id, sched.changelog.id);
  } finally {
    await app.close();
  }
});

test('13. Changelog Emoji Reactions Toggle, Release Sentiment Feedback & Unread Count', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const boot = await (await fetch(`${baseUrl}/api/portal/bootstrap?workspace=acme-cloud&since=2020-01-01T00:00:00.000Z`)).json();
    assert.ok(boot.unreadChangelogs >= 1);
    const chg = boot.changelogs[0];
    const initialRockets = chg.reactions.rocket;

    // React on
    const r1 = await (
      await fetch(`${baseUrl}/api/portal/changelogs/${chg.id}/react`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workspace: 'acme-cloud', emoji: 'rocket', voterKey: 'react_user_1' })
      })
    ).json();
    assert.equal(r1.active, true);
    assert.equal(r1.reactions.rocket, initialRockets + 1);

    // Toggle off
    const r2 = await (
      await fetch(`${baseUrl}/api/portal/changelogs/${chg.id}/react`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workspace: 'acme-cloud', emoji: 'rocket', voterKey: 'react_user_1' })
      })
    ).json();
    assert.equal(r2.active, false);
    assert.equal(r2.reactions.rocket, initialRockets);

    // Submit qualitative release feedback
    const fb = await (
      await fetch(`${baseUrl}/api/portal/changelogs/${chg.id}/feedback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workspace: 'acme-cloud', sentiment: 'positive', message: 'Super smooth rollout!', authorName: 'Sam' })
      })
    ).json();
    assert.equal(fb.feedback.sentiment, 'positive');
  } finally {
    await app.close();
  }
});

test('14. Public RSS 2.0 XML Feed & 1-Line Embeddable Widget Script (/widget/:workspaceKey.js)', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const rssResp = await fetch(`${baseUrl}/feeds/acme-cloud/changelog.xml`);
    assert.equal(rssResp.status, 200);
    assert.ok(rssResp.headers.get('content-type').includes('application/rss+xml'));
    const xml = await rssResp.text();
    assert.ok(xml.includes('<rss version="2.0">'));
    assert.ok(xml.includes('v2.4.0'));
    assert.equal(xml.includes('v2.5.0-beta'), false, 'Draft releases must not appear in RSS feed');

    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const widgetResp = await fetch(`${baseUrl}/widget/${acme.workspaceKey}.js`);
    assert.equal(widgetResp.status, 200);
    const js = await widgetResp.text();
    assert.ok(js.includes('__PULSEBOARD_WIDGET_DEFAULTS__'));
    assert.ok(js.includes(acme.workspaceKey));
    assert.ok(js.includes('pulseboard-widget-root'));
  } finally {
    await app.close();
  }
});

test('15. Live SSRF-Guarded Dual-Secret HMAC-SHA256 Webhooks & 1-Click Delivery Replay', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  // First test SSRF guard blocks private webhook by default
  const strictSrv = await startTestServer({ allowPrivateWebhooks: false });
  try {
    const { workspaces } = await (await fetch(`${strictSrv.baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const blockedResp = await fetch(`${strictSrv.baseUrl}/api/webhooks`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ workspaceId: workspaces[0].id, name: 'SSRF Test', url: sinkUrl })
    });
    assert.equal(blockedResp.status, 400);
  } finally {
    await strictSrv.app.close();
  }

  // Now test live delivery + dual-secret rotation + replay
  const { app, baseUrl } = await startTestServer({ allowPrivateWebhooks: true });
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const { boards } = await (await fetch(`${baseUrl}/api/boards?workspaceId=${acme.id}`, { headers: authHeaders() })).json();

    const createdHook = await (
      await fetch(`${baseUrl}/api/webhooks`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ workspaceId: acme.id, name: 'Live Sink', url: sinkUrl, events: ['post.created'] })
      })
    ).json();
    const secret1 = createdHook.secret;

    // Rotate secret so BOTH secret1 and secret2 are signed simultaneously
    const rotated = await (
      await fetch(`${baseUrl}/api/webhooks/${createdHook.webhook.id}/rotate-secret`, {
        method: 'POST',
        headers: authHeaders(),
        body: '{}'
      })
    ).json();
    const secret2 = rotated.secret;
    assert.notEqual(secret1, secret2);

    // Trigger post.created
    await fetch(`${baseUrl}/api/posts`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ boardId: boards[0].id, title: 'Webhook Verification Test Post' })
    });

    assert.equal(received.length, 1);
    const sigHeader = received[0].headers['x-pulseboard-signature'];
    assert.equal(verifyWebhookSignature(received[0].body, sigHeader, secret2).valid, true);
    assert.equal(verifyWebhookSignature(received[0].body, sigHeader, secret1).valid, true, 'Old secret must still verify during dual-secret rotation');
    assert.equal(verifyWebhookSignature(received[0].body, sigHeader, 'wrong').valid, false);

    // 1-Click Replay
    const { deliveries } = await (await fetch(`${baseUrl}/api/webhooks/deliveries?workspaceId=${acme.id}`, { headers: authHeaders() })).json();
    assert.ok(deliveries.length >= 1);
    const replay = await (
      await fetch(`${baseUrl}/api/webhooks/deliveries/${deliveries[0].id}/replay`, {
        method: 'POST',
        headers: authHeaders(),
        body: '{}'
      })
    ).json();
    assert.equal(replay.delivery.status, 'delivered');
    assert.equal(received.length, 2);
  } finally {
    await app.close();
    await new Promise((r) => sink.close(r));
  }
});

test('16. Scoped Workspace-Pinned RBAC API Tokens & Revocation Enforcement', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const nova = workspaces.find((w) => w.slug === 'novadev-api');

    // Issue Observer token pinned ONLY to Acme
    const obs = await (
      await fetch(`${baseUrl}/api/tokens`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ name: 'Acme Readonly', role: 'observer', workspaceIds: [acme.id] })
      })
    ).json();
    assert.ok(obs.token.startsWith('pb_obs_'));

    // Can read Acme posts
    assert.equal((await fetch(`${baseUrl}/api/posts?workspaceId=${acme.id}`, { headers: authHeaders(obs.token) })).status, 200);
    // Cannot read NovaDev posts (cross-workspace isolation)
    assert.equal((await fetch(`${baseUrl}/api/posts?workspaceId=${nova.id}`, { headers: authHeaders(obs.token) })).status, 403);
    // Cannot write (observer role)
    assert.equal(
      (await fetch(`${baseUrl}/api/workspaces`, { method: 'POST', headers: authHeaders(obs.token), body: JSON.stringify({ name: 'Hack' }) })).status,
      403
    );

    // Revoke token -> 401
    await fetch(`${baseUrl}/api/tokens/${obs.record.id}/revoke`, { method: 'POST', headers: authHeaders(), body: '{}' });
    assert.equal((await fetch(`${baseUrl}/api/posts?workspaceId=${acme.id}`, { headers: authHeaders(obs.token) })).status, 401);
  } finally {
    await app.close();
  }
});

test('17. Live SSE Telemetry Stream (/api/stream) Delivers Real-Time Vote Events', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const controller = new AbortController();
    const sseResp = await fetch(`${baseUrl}/api/stream`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      signal: controller.signal
    });
    assert.equal(sseResp.status, 200);

    const reader = sseResp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read initial connected event
    const first = await reader.read();
    buffer += decoder.decode(first.value, { stream: true });
    assert.ok(buffer.includes('event: connected'));

    // Trigger a portal vote to broadcast SSE event
    const boot = await (await fetch(`${baseUrl}/api/portal/bootstrap?workspace=acme-cloud`)).json();
    await fetch(`${baseUrl}/api/portal/posts/${boot.posts[0].id}/vote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'acme-cloud', voterKey: 'sse_tester_1' })
    });

    const second = await reader.read();
    buffer += decoder.decode(second.value, { stream: true });
    assert.ok(buffer.includes('event: post.voted'));

    controller.abort();
  } finally {
    await app.close();
  }
});

test('18. Raw UTF-8 BOM Formula-Safe CSVs Neutralize Excel Injection (=HYPERLINK, +cmd)', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const { boards } = await (await fetch(`${baseUrl}/api/boards?workspaceId=${acme.id}`, { headers: authHeaders() })).json();

    await fetch(`${baseUrl}/api/posts`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ boardId: boards[0].id, title: '=HYPERLINK("http://evil.example","Click")' })
    });
    await fetch(`${baseUrl}/api/customers`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ workspaceId: acme.id, name: '+2+5+cmd|\' /C calc\'!A0', email: 'inject@test.example', mrrCents: 10000 })
    });

    for (const ep of ['/api/exports/posts.csv', '/api/exports/customers.csv', '/api/exports/changelog.csv']) {
      const resp = await fetch(`${baseUrl}${ep}?workspaceId=${acme.id}`, { headers: authHeaders() });
      assert.equal(resp.status, 200);
      const raw = Buffer.from(await resp.arrayBuffer());
      assert.equal(raw[0], 0xef, `${ep} must start with UTF-8 BOM 0xEF`);
      assert.equal(raw[1], 0xbb, `${ep} must start with UTF-8 BOM 0xBB`);
      assert.equal(raw[2], 0xbf, `${ep} must start with UTF-8 BOM 0xBF`);
      const text = raw.subarray(3).toString('utf8');
      if (ep.includes('posts')) {
        assert.ok(text.includes(`"'=HYPERLINK(`), 'Formula cell must be neutralized with leading single quote');
      }
      if (ep.includes('customers')) {
        assert.ok(text.includes(`"'+2+5+cmd`), 'Plus formula cell must be neutralized');
      }
    }
  } finally {
    await app.close();
  }
});

test('19. XSS-Safe Printable A4 Executive Roadmap HTML, Prometheus /metrics & Forensic Export', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const { boards } = await (await fetch(`${baseUrl}/api/boards?workspaceId=${acme.id}`, { headers: authHeaders() })).json();

    await fetch(`${baseUrl}/api/posts`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ boardId: boards[0].id, title: '<img src=x onerror=alert(9)> XSS Probe' })
    });

    const htmlResp = await fetch(`${baseUrl}/api/reports/roadmap.html?workspaceId=${acme.id}`, { headers: authHeaders() });
    assert.equal(htmlResp.status, 200);
    const html = await htmlResp.text();
    assert.equal(html.includes('<img src=x'), false, 'HTML report must escape script/img payloads');
    assert.ok(html.includes('&lt;img src=x'));
    assert.ok(html.includes('Executive Product Roadmap'));

    const metricsResp = await fetch(`${baseUrl}/metrics`, { headers: authHeaders() });
    assert.equal(metricsResp.status, 200);
    const metrics = await metricsResp.text();
    assert.ok(metrics.includes('pulseboard_pipeline_arr_cents'));
    assert.ok(metrics.includes('pulseboard_votes_total'));

    const forensic = await (await fetch(`${baseUrl}/api/forensics/export`, { headers: authHeaders() })).json();
    assert.equal(forensic.auditVerification.valid, true);
    assert.equal(JSON.stringify(forensic).includes('ssoSecret'), false, 'Forensic export must not leak raw SSO secrets');
  } finally {
    await app.close();
  }
});

test('20. Tamper-Evident SHA-256 Audit Chain Detects Mid-Chain Mutation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const okCheck = await (await fetch(`${baseUrl}/api/audit/verify`, { headers: authHeaders() })).json();
    assert.equal(okCheck.valid, true);
    assert.ok(okCheck.checked >= 5);

    // Mutate an audit entry in memory to simulate tampering
    app.state.auditLog[2].details.tampered = true;
    const broken = verifyAuditChain(app.state.auditLog);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAt, 2);
  } finally {
    await app.close();
  }
});

test('21. Atomic Disk Persistence Survives Full Server Restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pulseboard-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const srv1 = await startTestServer({ dataFile });
  let createdPostId;
  try {
    const { boards } = await (await fetch(`${srv1.baseUrl}/api/boards`, { headers: authHeaders() })).json();
    const res = await (
      await fetch(`${srv1.baseUrl}/api/posts`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ boardId: boards[0].id, title: 'Persisted Across Restart Feature' })
      })
    ).json();
    createdPostId = res.post.id;
  } finally {
    await srv1.app.close();
  }

  const srv2 = await startTestServer({ dataFile, seed: false });
  try {
    const detail = await (await fetch(`${srv2.baseUrl}/api/posts/${createdPostId}`, { headers: authHeaders() })).json();
    assert.equal(detail.post.title, 'Persisted Across Restart Feature');
    const verify = await (await fetch(`${srv2.baseUrl}/api/audit/verify`, { headers: authHeaders() })).json();
    assert.equal(verify.valid, true);
  } finally {
    await srv2.app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('22. Official Zero-Dependency SDK (PulseBoardClient) & Express Middlewares', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const client = new PulseBoardClient({ baseUrl, apiKey: ADMIN_KEY });
    const h = await client.health();
    assert.equal(h.status, 'ok');

    const { workspaces } = await client.listWorkspaces();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');
    const roadmap = await client.getRoadmap(acme.id);
    assert.ok(roadmap.lanes.in_progress.length >= 1);

    const dups = await client.suggestDuplicates(acme.id, 'SAML SSO Okta SCIM');
    assert.ok(dups.suggestions.length >= 1);

    const csvRes = await client.exportPostsCsv(acme.id);
    assert.equal(csvRes.buffer[0], 0xef);

    // Verify webhookVerifierMiddleware
    const mw = webhookVerifierMiddleware({ secret: 'sec_123' });
    let nextCalled = false;
    const rawBody = '{"event":"post.created"}';
    const ts = Math.floor(Date.now() / 1000);
    const { buildSignatureHeader } = await import('../src/webhook-engine.js');
    const req = {
      headers: {
        'x-pulseboard-signature': buildSignatureHeader(rawBody, ts, 'sec_123'),
        'x-pulseboard-event': 'post.created'
      },
      rawBody
    };
    mw(req, { setHeader() {}, end() {} }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(req.pulseboardWebhook.verified, true);

    // Verify pulseBoardWidgetMiddleware
    const wmw = pulseBoardWidgetMiddleware({
      ssoSecret: 'ws_secret_xyz',
      getCustomer: () => ({ externalId: 'u1', email: 'u1@co.io', name: 'U1', plan: 'growth', mrrCents: 50000 })
    });
    const resMock = { locals: {} };
    let wNext = false;
    wmw({}, resMock, () => { wNext = true; });
    assert.equal(wNext, true);
    assert.equal(verifyCustomerSsoToken(resMock.locals.pulseboardSsoToken, 'ws_secret_xyz').valid, true);
  } finally {
    await app.close();
  }
});

test('23. Official Zero-Dependency CLI (bin/pulseboard.js) End-to-End Execution', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const cliPath = path.join(ROOT_DIR, 'bin/pulseboard.js');
    const { stdout: healthOut } = await execFileAsync(process.execPath, [cliPath, 'health', '--url', baseUrl, '--key', ADMIN_KEY], { encoding: 'utf8' });
    assert.equal(JSON.parse(healthOut).status, 'ok');

    const { stdout: auditOut } = await execFileAsync(process.execPath, [cliPath, 'audit:verify', '--url', baseUrl, '--key', ADMIN_KEY], { encoding: 'utf8' });
    assert.equal(JSON.parse(auditOut).valid, true);

    const { stdout: postsOut } = await execFileAsync(process.execPath, [cliPath, 'posts:list', '--sort', 'arr', '--url', baseUrl, '--key', ADMIN_KEY], { encoding: 'utf8' });
    assert.ok(JSON.parse(postsOut).posts.length >= 5);
  } finally {
    await app.close();
  }
});

test('24. Static UI Assets Serve Cleanly (Studio /, Customer Portal /portal, CSS & JS)', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    for (const [route, expected] of [
      ['/', 'PulseBoard'],
      ['/portal', 'Customer Feedback Portal'],
      ['/styles.css', '--primary'],
      ['/app.js', 'loadOverview'],
      ['/portal.js', 'loadPortal']
    ]) {
      const resp = await fetch(`${baseUrl}${route}`);
      assert.equal(resp.status, 200, `${route} must return 200`);
      const text = await resp.text();
      assert.ok(text.includes(expected), `${route} missing expected token "${expected}"`);
    }
  } finally {
    await app.close();
  }
});

test('25. Private Board & Private Workspace Access Isolation on Customer Portal', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { workspaces } = await (await fetch(`${baseUrl}/api/workspaces`, { headers: authHeaders() })).json();
    const acme = workspaces.find((w) => w.slug === 'acme-cloud');

    // Create a private internal-only board
    const { board: privBoard } = await (
      await fetch(`${baseUrl}/api/boards`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ workspaceId: acme.id, name: 'Internal Architecture', visibility: 'private' })
      })
    ).json();

    const { post: privPost } = await (
      await fetch(`${baseUrl}/api/posts`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ boardId: privBoard.id, title: 'Secret Internal Refactor' })
      })
    ).json();

    // Must NOT appear in public Customer Portal bootstrap
    const boot = await (await fetch(`${baseUrl}/api/portal/bootstrap?workspace=acme-cloud`)).json();
    assert.equal(boot.boards.some((b) => b.id === privBoard.id), false);
    assert.equal(boot.posts.some((p) => p.id === privPost.id), false);

    // Public submission to private board must be rejected with 403
    const subResp = await fetch(`${baseUrl}/api/portal/posts`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'acme-cloud', boardId: privBoard.id, title: 'Unauthorized Private Post' })
    });
    assert.equal(subResp.status, 403);
  } finally {
    await app.close();
  }
});

test('26. 100% UI-to-API Route Parity Verification across Studio, Portal & Embeddable Widget', () => {
  const serverSrc = fs.readFileSync(path.join(ROOT_DIR, 'src/server.js'), 'utf8');
  const uiFiles = ['public/app.js', 'public/portal.js', 'public/widget.js'];
  const routeRegex = /['"`](\/api\/[a-zA-Z0-9_\-/:${}().?=&]+)['"`]/g;

  const discovered = new Set();
  for (const rel of uiFiles) {
    const src = fs.readFileSync(path.join(ROOT_DIR, rel), 'utf8');
    let m;
    while ((m = routeRegex.exec(src)) !== null) {
      const cleanPath = m[1].split('?')[0].replace(/\$\{[^}]+\}/g, ':param');
      discovered.add(cleanPath);
    }
  }
  assert.ok(discovered.size >= 15, `Expected >= 15 UI API calls, found ${discovered.size}`);

  // Verify every static or parameterized UI route has a matching handler in src/server.js
  for (const uiPath of discovered) {
    const segments = uiPath.split('/').filter(Boolean);
    const hasMatch =
      serverSrc.includes(`'${uiPath}'`) ||
      serverSrc.includes(`"${uiPath}"`) ||
      segments.every((seg) => seg === ':param' || serverSrc.includes(seg));
    assert.equal(hasMatch, true, `UI calls "${uiPath}" which is missing from src/server.js`);
  }
});
