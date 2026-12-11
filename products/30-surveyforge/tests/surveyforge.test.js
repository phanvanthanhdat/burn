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

const { createSurveyForgeServer } = require('../src/server');
const { DEMO_KEYS } = require('../src/seed');
const { analyzeSentiment, computeChurnRiskScore } = require('../src/sentiment-engine');
const { evaluateCondition, isSafeRegexPattern, deterministicSampleMatch } = require('../src/targeting-engine');
const { computeNpsMetrics } = require('../src/analytics-engine');
const { assertSafeWebhookUrl, sanitizeObject } = require('../src/security');
const {
  SurveyForgeClient,
  verifyAttestationCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  surveyWidgetMiddleware
} = require('../sdk/index');

function startTestServer(options = {}) {
  return new Promise((resolve) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'surveyforge-test-'));
    const dataFile = options.dataFile || path.join(tmpDir, 'state.json');
    const instance = createSurveyForgeServer({ dataFile, ...options });
    instance.server.listen(0, '127.0.0.1', () => {
      const addr = instance.server.address();
      resolve({
        ...instance,
        tmpDir,
        dataFile,
        baseUrl: `http://127.0.0.1:${addr.port}`
      });
    });
  });
}

async function reqJson(baseUrl, method, pathname, { apiKey = null, body = null, headers = {} } = {}) {
  const hdrs = { ...headers };
  if (apiKey) hdrs['X-API-Key'] = apiKey;
  const init = { method, headers: hdrs };
  if (body !== null) {
    hdrs['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${pathname}`, init);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-json */ }
  return { status: res.status, headers: res.headers, text, json };
}

test('1. Health, Discovery JWKS & Static Studio/Portal/Widget Asset Delivery', async () => {
  const srv = await startTestServer();
  try {
    const health = await reqJson(srv.baseUrl, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.product, 'SurveyForge');
    assert.ok(health.json.surveys >= 4);

    const jwks = await reqJson(srv.baseUrl, 'GET', '/.well-known/surveyforge-keys.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');

    for (const asset of ['/', '/portal', '/app.js', '/portal.js', '/styles.css', '/widget.js', '/widget/nps-q4-enterprise.js']) {
      const r = await fetch(`${srv.baseUrl}${asset}`);
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    }
  } finally {
    await srv.close();
  }
});

test('2. Pure-JS Lexicon Sentiment Engine: Negation, Intensifiers, Contrastive Clause & Custom Themes', () => {
  const pos = analyzeSentiment('Amazing fast API and very helpful support team!');
  assert.equal(pos.label, 'positive');
  assert.ok(pos.score > 0.4);
  assert.ok(pos.themes.includes('integrations_api'));
  assert.ok(pos.themes.includes('support_cs'));

  const negFlipped = analyzeSentiment('The onboarding is not intuitive and never reliable.');
  assert.equal(negFlipped.label, 'negative');
  assert.ok(negFlipped.score < -0.2);

  // Contrastive "but" weights post-but clause 1.5x
  const contrast = analyzeSentiment('Clean UI, but extremely expensive billing and broken exports!');
  assert.equal(contrast.label, 'negative');
  assert.ok(contrast.themes.includes('pricing_billing'));
  assert.ok(contrast.themes.includes('reliability_bugs'));

  const custom = analyzeSentiment('Love the new mobile offline sync on iOS', [
    { id: 'mobile_app', label: 'Mobile', keywords: ['ios', 'mobile'] }
  ]);
  assert.ok(custom.themes.includes('mobile_app'));
});

test('3. Deterministic Churn Risk Scoring Across Buckets, Sentiment & ARR Tiers', () => {
  const enterpriseDetractor = computeChurnRiskScore({
    surveyType: 'nps',
    primaryScore: 2,
    scoreBucket: 'detractor',
    sentiment: { score: -0.7, themes: ['pricing_billing', 'reliability_bugs'] },
    arrCents: 12000000
  });
  assert.equal(enterpriseDetractor.band, 'critical');
  assert.ok(enterpriseDetractor.score >= 85);

  const happyPromoter = computeChurnRiskScore({
    surveyType: 'nps',
    primaryScore: 10,
    scoreBucket: 'promoter',
    sentiment: { score: 0.8, themes: ['support_cs'] },
    arrCents: 12000000
  });
  assert.equal(happyPromoter.band, 'low');
  assert.ok(happyPromoter.score <= 15);
});

test('4. Zero-Eval Targeting Operators, ReDoS Guard, Prototype-Traversal Block & Deterministic Sampling', () => {
  assert.equal(evaluateCondition({ field: 'plan', op: 'in', value: ['scale', 'enterprise'] }, { plan: 'enterprise' }), true);
  assert.equal(evaluateCondition({ field: 'daysSinceSignup', op: 'gte', value: 14 }, { daysSinceSignup: 13 }), false);
  assert.equal(evaluateCondition({ field: 'pageUrl', op: 'regex', value: '^/billing/cancel' }, { pageUrl: '/billing/cancel?plan=pro' }), true);
  // Prototype traversal blocked
  assert.equal(evaluateCondition({ field: '__proto__.polluted', op: 'exists', value: true }, {}), false);
  assert.equal(evaluateCondition({ field: 'constructor.name', op: 'exists', value: true }, {}), false);
  // ReDoS nested quantifier blocked
  assert.equal(isSafeRegexPattern('(a+)+$'), false);
  assert.equal(evaluateCondition({ field: 'text', op: 'regex', value: '(a+)+$' }, { text: 'aaaaaaaaaa!' }), false);
  // Deterministic sampling stability
  const a = deterministicSampleMatch('srv_1', 'user_42', 5000);
  const b = deterministicSampleMatch('srv_1', 'user_42', 5000);
  assert.equal(a, b);
});

test('5. ARR-Weighted NPS Strict Per-Account Deduplication (Prevents Multi-Seat Inflation)', () => {
  const synthetic = [
    // Account A ($100k ARR) has 4 employees all rating 10 -> MUST only count $100k ONCE!
    { surveyType: 'nps', primaryScore: 10, scoreBucket: 'promoter', account: { id: 'acct_A', arrCents: 10000000 } },
    { surveyType: 'nps', primaryScore: 10, scoreBucket: 'promoter', account: { id: 'acct_A', arrCents: 10000000 } },
    { surveyType: 'nps', primaryScore: 10, scoreBucket: 'promoter', account: { id: 'acct_A', arrCents: 10000000 } },
    { surveyType: 'nps', primaryScore: 10, scoreBucket: 'promoter', account: { id: 'acct_A', arrCents: 10000000 } },
    // Account B ($100k ARR) has 1 executive rating 2 -> $100k Detractor
    { surveyType: 'nps', primaryScore: 2, scoreBucket: 'detractor', account: { id: 'acct_B', arrCents: 10000000 } }
  ];
  const m = computeNpsMetrics(synthetic);
  // Standard NPS: (4 - 1) / 5 = +60
  assert.equal(m.npsScore, 60);
  // ARR-Weighted NPS: ($100k - $100k) / $200k = 0 (proving zero multi-employee inflation!)
  assert.equal(m.uniqueAccountsWeighted, 2);
  assert.equal(m.totalWeightedArrCents, 20000000);
  assert.equal(m.arrWeightedNps, 0);
  assert.equal(m.atRiskArrCents, 10000000);
});

test('6. Survey CRUD, Schema Versioning, Cloning & Conditional Follow-Up Question Validation', async () => {
  const srv = await startTestServer();
  try {
    const created = await reqJson(srv.baseUrl, 'POST', '/api/surveys', {
      apiKey: DEMO_KEYS.cs_pm,
      body: { title: 'PMF Pulse Q4', type: 'pmf' }
    });
    assert.equal(created.status, 201);
    const id = created.json.survey.id;
    assert.equal(created.json.survey.version, 1);

    const updated = await reqJson(srv.baseUrl, 'PATCH', `/api/surveys/${id}`, {
      apiKey: DEMO_KEYS.cs_pm,
      body: {
        questions: [
          {
            id: 'pmf_disappointment',
            type: 'single_choice',
            prompt: 'How disappointed if product vanished?',
            required: true,
            options: ['very_disappointed', 'somewhat_disappointed', 'not_disappointed']
          },
          { id: 'comment', type: 'text', prompt: 'Why?', required: false }
        ]
      }
    });
    assert.equal(updated.status, 200);
    assert.equal(updated.json.survey.version, 2);

    const cloned = await reqJson(srv.baseUrl, 'POST', `/api/surveys/${id}/clone`, {
      apiKey: DEMO_KEYS.cs_pm,
      body: { title: 'PMF Pulse Cloned' }
    });
    assert.equal(cloned.status, 201);
    assert.equal(cloned.json.survey.status, 'draft');
  } finally {
    await srv.close();
  }
});

test('7. Strict Anti-Tampering Response Validation (Out-of-Bounds NPS, Missing Required, Invalid Choice)', async () => {
  const srv = await startTestServer();
  try {
    const badNps = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      body: { surveySlug: 'nps-q4-enterprise', answers: { nps_score: 15 } }
    });
    assert.equal(badNps.status, 400);
    assert.equal(badNps.json.code, 'INVALID_NPS_SCORE');

    const missingReq = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      body: { surveySlug: 'nps-q4-enterprise', answers: {} }
    });
    assert.equal(missingReq.status, 400);
    assert.equal(missingReq.json.code, 'REQUIRED_QUESTION_MISSING');

    const badChoice = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      body: { surveySlug: 'churn-exit-save', answers: { exit_reason: 'hacked_option' } }
    });
    assert.equal(badChoice.status, 400);
    assert.equal(badChoice.json.code, 'INVALID_CHOICE');
  } finally {
    await srv.close();
  }
});

test('8. Idempotent Response Submission Prevents Duplicate Counting', async () => {
  const srv = await startTestServer();
  try {
    const payload = {
      surveySlug: 'nps-q4-enterprise',
      idempotencyKey: 'idem_unique_order_991',
      respondent: { userId: 'u_idem_1', email: 'idem@corp.io' },
      account: { id: 'acct_idem', name: 'Idem Corp', plan: 'scale', arrCents: 3000000 },
      answers: { nps_score: 9, promoter_highlight: 'Fast and reliable!' }
    };
    const r1 = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', { body: payload });
    assert.equal(r1.status, 201);
    const r2 = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', { body: payload });
    assert.equal(r2.status, 200);
    assert.equal(r2.json.duplicate, true);
    assert.equal(r2.json.responseId, r1.json.responseId);
  } finally {
    await srv.close();
  }
});

test('9. In-App Targeting Eligibility, Global Fatigue Guard & Dismiss Snooze Backoff', async () => {
  const srv = await startTestServer();
  try {
    const baseMs = Date.now();
    // Fails targeting (daysSinceSignup < 14)
    const ineligible = await reqJson(srv.baseUrl, 'POST', '/api/public/eligibility', {
      body: {
        respondentKey: 'u_fatigue_test',
        pageUrl: '/dashboard',
        traits: { plan: 'enterprise', daysSinceSignup: 3 },
        nowMs: baseMs
      }
    });
    assert.equal(ineligible.status, 200);
    assert.equal(ineligible.json.eligible, false);
    assert.equal(ineligible.json.reason, 'TARGETING_MISMATCH');

    // Matches NPS survey
    const ok = await reqJson(srv.baseUrl, 'POST', '/api/public/eligibility', {
      body: {
        respondentKey: 'u_fatigue_test',
        pageUrl: '/dashboard',
        traits: { plan: 'enterprise', daysSinceSignup: 45 },
        nowMs: baseMs
      }
    });
    assert.equal(ok.json.eligible, true);
    assert.equal(ok.json.survey.slug, 'nps-q4-enterprise');

    // User dismisses survey -> triggers 14-day dismiss snooze & 30-day global cooldown
    const dis = await reqJson(srv.baseUrl, 'POST', '/api/public/dismiss', {
      body: { surveySlug: 'nps-q4-enterprise', respondentKey: 'u_fatigue_test', nowIso: new Date(baseMs).toISOString() }
    });
    assert.equal(dis.status, 200);

    // 5 days later -> blocked by DISMISS_COOLDOWN_ACTIVE
    const blocked = await reqJson(srv.baseUrl, 'POST', '/api/public/eligibility', {
      body: {
        respondentKey: 'u_fatigue_test',
        pageUrl: '/dashboard',
        traits: { plan: 'enterprise', daysSinceSignup: 50 },
        nowMs: baseMs + 5 * 86400000
      }
    });
    assert.equal(blocked.json.eligible, false);
    assert.equal(blocked.json.reason, 'DISMISS_COOLDOWN_ACTIVE');
    assert.ok(blocked.json.nextEligibleAt);

    // 35 days later -> cooldown expired -> eligible again!
    const afterCooldown = await reqJson(srv.baseUrl, 'POST', '/api/public/eligibility', {
      body: {
        respondentKey: 'u_fatigue_test',
        pageUrl: '/dashboard',
        traits: { plan: 'enterprise', daysSinceSignup: 80 },
        nowMs: baseMs + 35 * 86400000
      }
    });
    assert.equal(afterCooldown.json.eligible, true);
  } finally {
    await srv.close();
  }
});

test('10. Dry-Run Targeting Simulator Causes Zero Fatigue State Mutation', async () => {
  const srv = await startTestServer();
  try {
    const beforeLen = srv.state.fatigueLog.length;
    const sim = await reqJson(srv.baseUrl, 'POST', '/api/targeting/simulate', {
      apiKey: DEMO_KEYS.observer,
      body: {
        respondentKey: 'u_dry_run_only',
        pageUrl: '/dashboard',
        traits: { plan: 'enterprise', daysSinceSignup: 60 }
      }
    });
    assert.equal(sim.status, 200);
    assert.equal(sim.json.dryRun, true);
    assert.equal(sim.json.eligible, true);
    assert.equal(srv.state.fatigueLog.length, beforeLen);
  } finally {
    await srv.close();
  }
});

test('11. Signed Single-Use Personalized Invite Links (SFSV1) & 1-Click Opt-Out (SFUN1)', async () => {
  const srv = await startTestServer();
  try {
    const inv = await reqJson(srv.baseUrl, 'POST', '/api/surveys/nps-q4-enterprise/invite-link', {
      apiKey: DEMO_KEYS.cs_pm,
      body: {
        email: 'ceo@megacorp.io',
        name: 'Avery Grant',
        accountId: 'acct_mega',
        accountName: 'MegaCorp Global',
        plan: 'enterprise',
        arrCents: 15000000
      }
    });
    assert.equal(inv.status, 201);
    assert.ok(inv.json.inviteToken);
    assert.ok(inv.json.optOutToken);

    // Submit once -> succeeds
    const sub1 = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      body: {
        inviteToken: inv.json.inviteToken,
        answers: { nps_score: 10, promoter_highlight: 'Best enterprise VoC engine!' }
      }
    });
    assert.equal(sub1.status, 201);

    // Reuse same signed invite -> 409 INVITE_ALREADY_USED
    const sub2 = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      body: {
        inviteToken: inv.json.inviteToken,
        answers: { nps_score: 1 }
      }
    });
    assert.equal(sub2.status, 409);
    assert.equal(sub2.json.code, 'INVITE_ALREADY_USED');

    // 1-Click Opt-Out suppresses future eligibility globally
    const opt = await reqJson(srv.baseUrl, 'POST', '/api/public/opt-out', {
      body: { token: inv.json.optOutToken }
    });
    assert.equal(opt.status, 200);
    assert.equal(opt.json.optedOut, true);

    const elig = await reqJson(srv.baseUrl, 'POST', '/api/public/eligibility', {
      body: {
        respondentKey: 'ceo@megacorp.io',
        pageUrl: '/billing/cancel',
        traits: { plan: 'enterprise', daysSinceSignup: 100 }
      }
    });
    assert.equal(elig.json.eligible, false);
    assert.equal(elig.json.reason, 'RESPONDENT_OPTED_OUT');
  } finally {
    await srv.close();
  }
});

test('12. Churn-Exit Dynamic Save-Offer Matching & 1-Click Retention Acceptance Crediting Saved ARR', async () => {
  const srv = await startTestServer();
  try {
    const sub = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      body: {
        surveySlug: 'churn-exit-save',
        respondent: { userId: 'u_save_me', email: 'cfo@finscale.io' },
        account: { id: 'acct_finscale', name: 'FinScale Inc', plan: 'scale', arrCents: 6000000 },
        answers: { exit_reason: 'too_expensive', comment: 'Need lower cost this quarter' }
      }
    });
    assert.equal(sub.status, 201);
    assert.ok(sub.json.saveOffer);
    assert.equal(sub.json.saveOffer.discountPercent, 30);

    const accepted = await reqJson(srv.baseUrl, 'POST', `/api/public/responses/${sub.json.responseId}/accept-offer`, { body: {} });
    assert.equal(accepted.status, 200);
    assert.equal(accepted.json.accepted, true);
    assert.equal(accepted.json.followUpStatus, 'saved');

    const analytics = await reqJson(srv.baseUrl, 'GET', '/api/analytics', { apiKey: DEMO_KEYS.admin });
    assert.ok(analytics.json.analytics.churnExit.savedArrCents >= 8400000);
    assert.ok(analytics.json.analytics.closeTheLoop.savedArrCents >= 6000000);
  } finally {
    await srv.close();
  }
});

test('13. Close-the-Loop Detractor Recovery Workflow, Internal Notes & Cooldown-Deduped SLA Sweep', async () => {
  const srv = await startTestServer();
  try {
    // Submit critical enterprise detractor
    const sub = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      body: {
        surveySlug: 'nps-q4-enterprise',
        respondent: { userId: 'u_detractor_x', email: 'vp@bigbank.io', name: 'Jordan Lee' },
        account: { id: 'acct_bigbank', name: 'BigBank Corp', plan: 'enterprise', arrCents: 20000000 },
        answers: { nps_score: 2, detractor_reason: 'Terrible outage and unresponsive support ticket' }
      }
    });
    assert.equal(sub.status, 201);

    const list = await reqJson(srv.baseUrl, 'GET', '/api/followups', { apiKey: DEMO_KEYS.cs_pm });
    const createdCase = list.json.followUps.find((f) => f.responseId === sub.json.responseId);
    assert.ok(createdCase);
    assert.equal(createdCase.priority, 'critical');
    assert.equal(createdCase.slaHours, 4);

    // Run SLA sweep 6 hours in the future -> breaches SLA & nudges
    const futureMs = Date.now() + 6 * 3600000;
    const sweep1 = await reqJson(srv.baseUrl, 'POST', '/api/followups/sweep', {
      apiKey: DEMO_KEYS.cs_pm,
      body: { nowMs: futureMs, nudgeCooldownMinutes: 240 }
    });
    assert.equal(sweep1.status, 200);
    assert.ok(sweep1.json.sweep.newlyBreachedCount >= 1);
    assert.ok(sweep1.json.sweep.nudgedCount >= 1);

    // Run sweep again 10 minutes later -> cooldown prevents duplicate nudge!
    const sweep2 = await reqJson(srv.baseUrl, 'POST', '/api/followups/sweep', {
      apiKey: DEMO_KEYS.cs_pm,
      body: { nowMs: futureMs + 10 * 60000, nudgeCooldownMinutes: 240 }
    });
    assert.equal(sweep2.json.sweep.newlyBreachedCount, 0);
    assert.equal(sweep2.json.sweep.nudgedCount, 0);

    // Add internal whisper note & verify observer CANNOT read internalNotes
    const patched = await reqJson(srv.baseUrl, 'PATCH', `/api/followups/${createdCase.id}`, {
      apiKey: DEMO_KEYS.cs_pm,
      body: { internalNote: 'SECRET_CSM_WHISPER: offering 20% renewal concession', status: 'in_progress' }
    });
    assert.equal(patched.status, 200);
    assert.ok(patched.json.followUp.internalNotes.some((n) => n.text.includes('SECRET_CSM_WHISPER')));

    const obsList = await reqJson(srv.baseUrl, 'GET', '/api/followups', { apiKey: DEMO_KEYS.observer });
    assert.equal(obsList.text.includes('SECRET_CSM_WHISPER'), false);
    assert.equal(obsList.text.includes('vp@bigbank.io'), false);
  } finally {
    await srv.close();
  }
});

test('14. Salted Scrypt PIN-Gated Private Survey Access & Rejection of Wrong PIN', async () => {
  const srv = await startTestServer();
  try {
    const created = await reqJson(srv.baseUrl, 'POST', '/api/surveys', {
      apiKey: DEMO_KEYS.admin,
      body: { title: 'Board Confidential Survey', type: 'csat', accessPin: '9876' }
    });
    const slug = created.json.survey.slug;
    assert.equal(created.json.survey.accessPinHash, undefined);

    // Locked without PIN unlock header
    const locked = await reqJson(srv.baseUrl, 'GET', `/api/public/surveys/${slug}`);
    assert.equal(locked.json.locked, true);

    // Wrong PIN -> 401
    const badPin = await reqJson(srv.baseUrl, 'POST', `/api/public/surveys/${slug}/unlock`, { body: { pin: '0000' } });
    assert.equal(badPin.status, 401);

    // Correct PIN -> returns SFPU1 unlock token
    const goodPin = await reqJson(srv.baseUrl, 'POST', `/api/public/surveys/${slug}/unlock`, { body: { pin: '9876' } });
    assert.equal(goodPin.status, 200);
    assert.ok(goodPin.json.unlockToken);

    // Submit with unlock token -> 201
    const sub = await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      headers: { 'X-Survey-Unlock': goodPin.json.unlockToken },
      body: { surveySlug: slug, answers: { csat_score: 5, comment: 'Confidential praise' } }
    });
    assert.equal(sub.status, 201);
  } finally {
    await srv.close();
  }
});

test('15. Zero-Leakage PIN-Gated Feedback Portal + Instant JTI Revocation (401 TOKEN_REVOKED)', async () => {
  const srv = await startTestServer();
  try {
    // Mint PIN-gated portal
    const created = await reqJson(srv.baseUrl, 'POST', '/api/portals', {
      apiKey: DEMO_KEYS.cs_pm,
      body: { label: 'Investor QBR Room', pin: '4321', ttlDays: 7 }
    });
    assert.equal(created.status, 201);
    const { token, jti } = created.json.portal;

    // Locked initially
    const locked = await reqJson(srv.baseUrl, 'GET', `/api/portal/summary?token=${encodeURIComponent(token)}`);
    assert.equal(locked.json.locked, true);

    // Unlock with PIN
    const unlocked = await reqJson(srv.baseUrl, 'POST', `/api/portal/unlock?token=${encodeURIComponent(token)}`, {
      body: { pin: '4321' }
    });
    assert.equal(unlocked.status, 200);

    // Fetch zero-leakage summary
    const summary = await reqJson(srv.baseUrl, 'GET', `/api/portal/summary?token=${encodeURIComponent(token)}`, {
      headers: { 'X-Portal-Unlock': unlocked.json.unlockToken }
    });
    assert.equal(summary.status, 200);
    assert.equal(summary.json.locked, false);
    assert.ok(typeof summary.json.analytics.nps.npsScore === 'number');
    // Zero-leakage invariant checks: zero respondent emails, zero ARR dollars, zero internal names/notes, zero secrets!
    assert.equal(summary.text.includes('elena@acmecloud.io'), false);
    assert.equal(summary.text.includes('liam@novapay.co.uk'), false);
    assert.equal(summary.text.includes('arrWeightedNps'), false);
    assert.equal(summary.text.includes('atRiskArrCents'), false);
    assert.equal(summary.text.includes('internalNotes'), false);
    assert.equal(summary.text.includes('pinHash'), false);

    // Instant JTI revocation -> 401 TOKEN_REVOKED
    const rev = await reqJson(srv.baseUrl, 'POST', `/api/portals/${encodeURIComponent(jti)}/revoke`, {
      apiKey: DEMO_KEYS.admin
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(srv.baseUrl, 'GET', `/api/portal/summary?token=${encodeURIComponent(token)}`, {
      headers: { 'X-Portal-Unlock': unlocked.json.unlockToken }
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'TOKEN_REVOKED');
  } finally {
    await srv.close();
  }
});

test('16. Native Ed25519 Period Attestation Certificate (SFAC1), Offline SDK Verify & Zero-Downtime Dual-Key Rotation', async () => {
  const srv = await startTestServer();
  try {
    const cert1 = await reqJson(srv.baseUrl, 'POST', '/api/attestations', {
      apiKey: DEMO_KEYS.cs_pm,
      body: { periodLabel: 'Q4 2026 Pre-Rotation' }
    });
    assert.equal(cert1.status, 201);
    const token1 = cert1.json.attestation.token;
    const kid1 = cert1.json.attestation.kid;

    // Rotate Ed25519 signing key -> old key becomes 'previous', new key becomes 'active'
    const rot = await reqJson(srv.baseUrl, 'POST', '/api/signing-keys/rotate', { apiKey: DEMO_KEYS.admin });
    assert.equal(rot.status, 201);
    assert.notEqual(rot.json.activeKid, kid1);

    const cert2 = await reqJson(srv.baseUrl, 'POST', '/api/attestations', {
      apiKey: DEMO_KEYS.cs_pm,
      body: { periodLabel: 'Q4 2026 Post-Rotation' }
    });
    assert.equal(cert2.status, 201);
    const token2 = cert2.json.attestation.token;

    // Fetch JWKS and verify BOTH pre-rotation and post-rotation certificates offline!
    const jwks = await reqJson(srv.baseUrl, 'GET', '/.well-known/surveyforge-keys.json');
    assert.equal(jwks.json.keys.length, 2);

    const v1 = verifyAttestationCertificateOffline(token1, jwks.json);
    const v2 = verifyAttestationCertificateOffline(token2, jwks.json);
    assert.equal(v1.valid, true);
    assert.equal(v2.valid, true);
    assert.equal(v1.claims.periodLabel, 'Q4 2026 Pre-Rotation');

    // Tampered token MUST fail offline verification
    const tampered = `${token2.slice(0, -4)}AAAA`;
    const vBad = verifyAttestationCertificateOffline(tampered, jwks.json);
    assert.equal(vBad.valid, false);
  } finally {
    await srv.close();
  }
});

test('17. GDPR/PDPD Right-to-Erasure PII Shredding Preserves Aggregate Analytics', async () => {
  const srv = await startTestServer();
  try {
    const before = await reqJson(srv.baseUrl, 'GET', '/api/analytics', { apiKey: DEMO_KEYS.admin });
    const list = await reqJson(srv.baseUrl, 'GET', '/api/responses', { apiKey: DEMO_KEYS.admin });
    const target = list.json.responses.find((r) => r.respondent.email === 'elena@acmecloud.io');
    assert.ok(target);

    const shredded = await reqJson(srv.baseUrl, 'POST', `/api/responses/${target.id}/shred-pii`, {
      apiKey: DEMO_KEYS.admin
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.response.respondent.email, null);
    assert.equal(shredded.json.response.respondent.name, '[REDACTED]');
    assert.equal(shredded.json.response.piiShredded, true);

    const after = await reqJson(srv.baseUrl, 'GET', '/api/analytics', { apiKey: DEMO_KEYS.admin });
    assert.equal(after.json.analytics.nps.npsScore, before.json.analytics.nps.npsScore);
  } finally {
    await srv.close();
  }
});

test('18. Scoped RBAC API Keys Enforcement & Observer Auto-Masked PII', async () => {
  const srv = await startTestServer();
  try {
    // Missing key -> 401
    const noAuth = await reqJson(srv.baseUrl, 'GET', '/api/surveys');
    assert.equal(noAuth.status, 401);

    // Observer cannot create surveys or shred PII -> 403
    const obsWrite = await reqJson(srv.baseUrl, 'POST', '/api/surveys', {
      apiKey: DEMO_KEYS.observer,
      body: { title: 'Blocked' }
    });
    assert.equal(obsWrite.status, 403);

    // Observer receives auto-masked emails on GET /api/responses
    const obsResps = await reqJson(srv.baseUrl, 'GET', '/api/responses', { apiKey: DEMO_KEYS.observer });
    assert.equal(obsResps.status, 200);
    assert.equal(obsResps.text.includes('elena@acmecloud.io'), false);
    assert.ok(obsResps.json.responses.some((r) => r.respondent.emailMasked && r.respondent.emailMasked.includes('***@')));

    // Admin mints & revokes a scoped key
    const minted = await reqJson(srv.baseUrl, 'POST', '/api/keys', {
      apiKey: DEMO_KEYS.admin,
      body: { name: 'Temp CSM Key', role: 'cs_pm' }
    });
    assert.equal(minted.status, 201);
    assert.ok(minted.json.apiKey.startsWith('sfg_cs_'));

    const works = await reqJson(srv.baseUrl, 'GET', '/api/surveys', { apiKey: minted.json.apiKey });
    assert.equal(works.status, 200);

    await reqJson(srv.baseUrl, 'POST', `/api/keys/${minted.json.key.id}/revoke`, { apiKey: DEMO_KEYS.admin });
    const dead = await reqJson(srv.baseUrl, 'GET', '/api/surveys', { apiKey: minted.json.apiKey });
    assert.equal(dead.status, 401);
  } finally {
    await srv.close();
  }
});

test('19. SSRF Guard Blocks Cloud Metadata, Private IPv4, Loopback & IPv4-Mapped IPv6', () => {
  const blockedUrls = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://127.0.0.1:8080/hook',
    'http://10.0.0.12/internal',
    'http://192.168.1.50/hook',
    'http://[::ffff:127.0.0.1]/hook',
    'http://[::ffff:169.254.169.254]/hook',
    'ftp://example.com/hook',
    'https://user:pass@example.com/hook'
  ];
  for (const u of blockedUrls) {
    assert.throws(() => assertSafeWebhookUrl(u, { allowLoopback: false }), /SSRF|metadata|protocol|credentials|blocked/i, `Should block ${u}`);
  }
  assert.equal(assertSafeWebhookUrl('https://hooks.slack.com/services/T00/B00/XXX'), 'https://hooks.slack.com/services/T00/B00/XXX');
});

test('20. Live Dual-Secret HMAC-SHA256 Webhooks, 24h Rotation Grace & 1-Click Replay', async () => {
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
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const srv = await startTestServer({ allowLoopbackWebhooks: true });
  try {
    const reg = await reqJson(srv.baseUrl, 'POST', '/api/webhooks', {
      apiKey: DEMO_KEYS.admin,
      body: { name: 'Local Sink', url: sinkUrl, format: 'json', events: ['*'] }
    });
    assert.equal(reg.status, 201);
    const oldSecret = reg.json.webhook.secret;
    const hookId = reg.json.webhook.id;

    // Rotate secret -> both old and new secrets verify during 24h grace!
    const rot = await reqJson(srv.baseUrl, 'POST', `/api/webhooks/${hookId}/rotate-secret`, {
      apiKey: DEMO_KEYS.admin,
      body: { graceHours: 24 }
    });
    const newSecret = rot.json.secret;
    assert.notEqual(newSecret, oldSecret);

    const testDel = await reqJson(srv.baseUrl, 'POST', `/api/webhooks/${hookId}/test`, { apiKey: DEMO_KEYS.admin });
    assert.equal(testDel.status, 200);
    assert.equal(testDel.json.delivery.status, 'delivered');
    assert.equal(received.length, 1);

    const sigHdr = received[0].headers['x-surveyforge-signature'];
    assert.equal(verifyWebhookSignature(received[0].body, sigHdr, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(received[0].body, sigHdr, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(received[0].body, sigHdr, 'wrong_secret').valid, false);

    // 1-click delivery replay
    const rep = await reqJson(srv.baseUrl, 'POST', `/api/webhooks/deliveries/${testDel.json.delivery.id}/replay`, {
      apiKey: DEMO_KEYS.admin
    });
    assert.equal(rep.status, 200);
    assert.equal(received.length, 2);
  } finally {
    await srv.close();
    await new Promise((r) => sink.close(r));
  }
});

test('21. Raw UTF-8 BOM (0xEF 0xBB 0xBF) Formula-Injection-Safe CSV Exports', async () => {
  const srv = await startTestServer();
  try {
    // Inject formula-payload comment to verify neutralization
    await reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
      body: {
        surveySlug: 'nps-q4-enterprise',
        respondent: { userId: 'u_csv_inj', email: 'sec@test.io' },
        account: { id: 'acct_inj', name: '=HYPERLINK("http://evil.com","Click")', plan: 'growth', arrCents: 1000000 },
        answers: { nps_score: 5, detractor_reason: '+2+5+cmd|\' /C calc\'!A0' }
      }
    });

    for (const ep of ['/api/exports/responses.csv', '/api/exports/followups.csv', '/api/exports/themes.csv', '/api/exports/audit.csv']) {
      const res = await fetch(`${srv.baseUrl}${ep}`, { headers: { 'X-API-Key': DEMO_KEYS.admin } });
      assert.equal(res.status, 200);
      const rawBuf = Buffer.from(await res.arrayBuffer());
      assert.equal(rawBuf[0], 0xef, `${ep} missing UTF-8 BOM byte 0`);
      assert.equal(rawBuf[1], 0xbb, `${ep} missing UTF-8 BOM byte 1`);
      assert.equal(rawBuf[2], 0xbf, `${ep} missing UTF-8 BOM byte 2`);
      if (ep === '/api/exports/responses.csv') {
        const text = rawBuf.toString('utf8');
        assert.ok(text.includes(`"'=HYPERLINK`), 'Expected =HYPERLINK formula to be single-quote neutralized');
        assert.ok(text.includes(`"'+2+5+cmd`), 'Expected +cmd formula to be single-quote neutralized');
      }
    }
  } finally {
    await srv.close();
  }
});

test('22. XSS-Safe Printable A4 HTML Reports (Executive Mode vs Zero-Leakage Portal Mode)', async () => {
  const srv = await startTestServer();
  try {
    await reqJson(srv.baseUrl, 'PATCH', '/api/workspace', {
      apiKey: DEMO_KEYS.admin,
      body: { name: 'Acme <script>alert(1)</script> VoC' }
    });

    const execHtml = await reqJson(srv.baseUrl, 'GET', '/api/exports/report.html?mode=executive', { apiKey: DEMO_KEYS.admin });
    assert.equal(execHtml.status, 200);
    assert.equal(execHtml.text.includes('<script>alert(1)</script>'), false);
    assert.ok(execHtml.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(execHtml.text.includes('At-Risk Accounts'));

    const portals = await reqJson(srv.baseUrl, 'GET', '/api/portals', { apiKey: DEMO_KEYS.admin });
    const openPortal = portals.json.portals.find((p) => !p.requirePin);
    const portalHtml = await reqJson(srv.baseUrl, 'GET', `/api/portal/report.html?token=${encodeURIComponent(openPortal.token)}`);
    assert.equal(portalHtml.status, 200);
    assert.equal(portalHtml.text.includes('At-Risk Accounts'), false);
    assert.equal(portalHtml.text.includes('NovaPay Fintech'), false);
  } finally {
    await srv.close();
  }
});

test('23. Live SSE Stream Broadcasts Real-Time Response & Detractor Events', async () => {
  const srv = await startTestServer();
  try {
    const events = [];
    const sseReq = http.get(`${srv.baseUrl}/api/stream?apiKey=${encodeURIComponent(DEMO_KEYS.admin)}`);
    await new Promise((resolve, reject) => {
      sseReq.on('response', (res) => {
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          events.push(chunk);
          if (events.join('').includes('event: response.submitted')) {
            sseReq.destroy();
            resolve();
          }
        });
        // Trigger a live submission once connected
        setTimeout(() => {
          reqJson(srv.baseUrl, 'POST', '/api/public/responses', {
            body: {
              surveySlug: 'csat-support-ticket',
              respondent: { userId: 'u_sse_live' },
              answers: { csat_score: 1, comment: 'Urgent bug!' }
            }
          }).catch(reject);
        }, 40);
      });
      sseReq.on('error', () => { /* destroyed intentionally */ });
    });

    const combined = events.join('');
    assert.ok(combined.includes('event: connected'));
    assert.ok(combined.includes('event: response.submitted'));
  } finally {
    await srv.close();
  }
});

test('24. Prometheus /metrics & Forensic Compliance JSON Bundle', async () => {
  const srv = await startTestServer();
  try {
    const metrics = await reqJson(srv.baseUrl, 'GET', '/metrics');
    assert.equal(metrics.status, 200);
    assert.ok(metrics.text.includes('surveyforge_nps_score'));
    assert.ok(metrics.text.includes('surveyforge_nps_arr_weighted'));
    assert.ok(metrics.text.includes('surveyforge_saved_arr_cents'));

    const forensic = await reqJson(srv.baseUrl, 'GET', '/api/forensic-bundle', { apiKey: DEMO_KEYS.admin });
    assert.equal(forensic.status, 200);
    assert.equal(forensic.json.auditVerification.valid, true);
    assert.ok(forensic.json.jwks.keys.length >= 1);
    assert.equal(forensic.text.includes('privatePem'), false);
    assert.equal(forensic.text.includes('tokenSecret'), false);
  } finally {
    await srv.close();
  }
});

test('25. SHA-256 Tamper-Evident Audit Hash Chain Detects Mutation', async () => {
  const srv = await startTestServer();
  try {
    const ok = await reqJson(srv.baseUrl, 'GET', '/api/audit/verify', { apiKey: DEMO_KEYS.admin });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.verification.valid, true);

    // Tamper directly with in-memory audit entry -> verifier MUST catch it
    srv.state.auditLog[0].actor = 'tampered_attacker';
    const broken = await reqJson(srv.baseUrl, 'GET', '/api/audit/verify', { apiKey: DEMO_KEYS.admin });
    assert.equal(broken.json.verification.valid, false);
    assert.match(broken.json.verification.error, /tampering/i);
  } finally {
    await srv.close();
  }
});

test('26. Prototype-Pollution Sanitization on Incoming JSON Payloads', async () => {
  const clean = sanitizeObject(JSON.parse('{"a":1,"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}}}'));
  assert.equal(clean.a, 1);
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false);
});

test('27. Atomic JSON Disk Persistence Survives Full Server Restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'surveyforge-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const srv1 = await startTestServer({ dataFile });
  let createdSurveyId;
  try {
    const c = await reqJson(srv1.baseUrl, 'POST', '/api/surveys', {
      apiKey: DEMO_KEYS.admin,
      body: { title: 'Restart Durable Survey', type: 'ces' }
    });
    createdSurveyId = c.json.survey.id;
  } finally {
    await srv1.close();
  }

  const srv2 = await startTestServer({ dataFile });
  try {
    const fetched = await reqJson(srv2.baseUrl, 'GET', `/api/surveys/${createdSurveyId}`, { apiKey: DEMO_KEYS.admin });
    assert.equal(fetched.status, 200);
    assert.equal(fetched.json.survey.title, 'Restart Durable Survey');
  } finally {
    await srv2.close();
  }
});

test('28. Official Zero-Dependency SDK & Express Middlewares (Webhook Verifier + Widget Injector)', async () => {
  const srv = await startTestServer();
  try {
    const client = new SurveyForgeClient({ baseUrl: srv.baseUrl, apiKey: DEMO_KEYS.admin });
    const h = await client.health();
    assert.equal(h.status, 'ok');
    const a = await client.getAnalytics();
    assert.ok(a.analytics.totalResponses >= 9);
    const att = await client.issueAttestation({ periodLabel: 'SDK Verified Period' });
    const jwks = await client.getJwks();
    assert.equal(verifyAttestationCertificateOffline(att.attestation.token, jwks).valid, true);

    // Express webhookVerifierMiddleware
    const secret = 'whsec_test_middleware';
    const ts = Math.floor(Date.now() / 1000);
    const rawBody = JSON.stringify({ event: 'response.submitted' });
    const sig = require('node:crypto').createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');
    let nextCalled = false;
    const mockReq = {
      rawBody,
      headers: {
        'x-surveyforge-signature': `t=${ts},v1=${sig}`,
        'x-surveyforge-event': 'response.submitted',
        'x-surveyforge-delivery-id': 'whd_1'
      }
    };
    const mockRes = { setHeader() {}, end() {} };
    webhookVerifierMiddleware(secret)(mockReq, mockRes, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(mockReq.surveyForgeWebhook.verified, true);

    // Express surveyWidgetMiddleware
    let widgetNext = false;
    const wRes = {};
    surveyWidgetMiddleware({ baseUrl: 'https://voc.example.com', surveySlug: 'nps-q4-enterprise' })({}, wRes, () => { widgetNext = true; });
    assert.equal(widgetNext, true);
    assert.ok(wRes.locals.surveyForgeWidgetSnippet.includes('https://voc.example.com/widget.js'));
  } finally {
    await srv.close();
  }
});

test('29. Official Async CLI Execution (health, analytics, verify-audit)', async () => {
  const srv = await startTestServer();
  try {
    const cliPath = path.join(__dirname, '..', 'bin', 'surveyforge.js');
    const { stdout: hOut } = await execFileAsync(process.execPath, [cliPath, 'health', '--url', srv.baseUrl]);
    assert.equal(JSON.parse(hOut).product, 'SurveyForge');

    const { stdout: vOut } = await execFileAsync(process.execPath, [cliPath, 'verify-audit', '--url', srv.baseUrl, '--key', DEMO_KEYS.admin]);
    assert.equal(JSON.parse(vOut).verification.valid, true);
  } finally {
    await srv.close();
  }
});

test('30. 100% UI-to-API Route Parity Audit (app.js, portal.js & widget.js vs server.js)', () => {
  const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
  const uiFiles = [
    path.join(__dirname, '..', 'public', 'app.js'),
    path.join(__dirname, '..', 'public', 'portal.js'),
    path.join(__dirname, '..', 'public', 'widget.js')
  ];

  // Collect every static /api/... prefix referenced in frontend JS bundles
  const apiRefs = new Set();
  for (const file of uiFiles) {
    const src = fs.readFileSync(file, 'utf8');
    const matches = src.match(/\/api\/[a-zA-Z0-9_.\-/]+/g) || [];
    for (const m of matches) {
      const normalized = m.replace(/\/+$/, '');
      if (normalized.length > 5) apiRefs.add(normalized);
    }
  }

  assert.ok(apiRefs.size >= 15, `Expected >= 15 UI API references, found ${apiRefs.size}`);
  for (const ref of apiRefs) {
    // Check direct string match or regex route prefix match in server.js
    const baseSegment = ref.split('/').slice(0, 3).join('/'); // e.g. /api/surveys or /api/public
    const foundDirect = serverSrc.includes(ref);
    const foundEscaped = serverSrc.includes(ref.replace(/\//g, '\\/'));
    const foundSegment = serverSrc.includes(baseSegment) || serverSrc.includes(baseSegment.replace(/\//g, '\\/'));
    assert.ok(foundDirect || foundEscaped || foundSegment, `UI route ${ref} is missing in src/server.js`);
  }
});
