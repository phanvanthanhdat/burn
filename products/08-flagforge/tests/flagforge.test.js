import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  computeBucket,
  evaluateFlag,
  isSafeRegexPattern,
  murmurHash3_32
} from '../src/evaluator.js';
import { analyzeExperiment, compareVariantToControl, detectSampleRatioMismatch } from '../src/experiments.js';
import { validateWebhookUrl } from '../src/security.js';
import { createFlagForgeServer } from '../src/server.js';
import { createFlagMiddleware, FlagForgeClient, verifyWebhookSignature } from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'flagforge.js');

function tempDataFile(prefix = 'ff-test') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `${prefix}-`));
  return { dir, file: path.join(dir, 'state.json') };
}

async function startTestServer(opts = {}) {
  const tmp = opts.dataFile ? null : tempDataFile();
  const dataFile = opts.dataFile || tmp.file;
  const adminApiKey = opts.adminApiKey || 'ff_admin_test_secret_999';
  const app = createFlagForgeServer({
    adminApiKey,
    dataFile,
    sseHeartbeatMs: 0,
    allowPrivateWebhooks: opts.allowPrivateWebhooks ?? false,
    seedDemo: opts.seedDemo !== false
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const api = async (urlPath, { method = 'GET', body = null, key = adminApiKey, raw = false, headers = {} } = {}) => {
    const res = await fetch(`${baseUrl}${urlPath}`, {
      method,
      headers: {
        'content-type': 'application/json',
        ...(key ? { 'x-api-key': key } : {}),
        ...headers
      },
      body: body ? JSON.stringify(body) : undefined
    });
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');
    let json = null;
    if (!raw) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    return { status: res.status, headers: res.headers, json, text, buf };
  };

  const cleanup = async () => {
    await app.close();
    if (tmp && fs.existsSync(tmp.dir)) {
      fs.rmSync(tmp.dir, { recursive: true, force: true });
    }
  };

  return { app, baseUrl, adminApiKey, dataFile, api, cleanup };
}

// 1. MurmurHash3 Canonical Vectors & Uniform Sticky Bucketing
test('1. MurmurHash3_x86_32 matches canonical vectors and produces uniform sticky buckets', () => {
  assert.equal(murmurHash3_32('', 0), 0x00000000);
  assert.equal(murmurHash3_32('hello', 0), 0x248bfa47);
  assert.equal(murmurHash3_32('The quick brown fox jumps over the lazy dog', 0), 0x2e4ff723);

  // Sticky determinism
  const b1 = computeBucket('ai-copilot', 'user-12345', 'salt-v1');
  const b2 = computeBucket('ai-copilot', 'user-12345', 'salt-v1');
  assert.equal(b1, b2);
  assert.ok(b1 >= 0 && b1 < 10000);

  // Statistical uniformity across 10,000 simulated users on a 50% split
  let onCount = 0;
  for (let i = 0; i < 10000; i++) {
    if (computeBucket('rollout-uniformity-test', `user-${i}`, 'uniform-salt') < 5000) {
      onCount += 1;
    }
  }
  assert.ok(onCount >= 4750 && onCount <= 5250, `Expected ~5000 +/-250, got ${onCount}`);
});

// 2. Targeting Rules AST, Nested Dot-Paths, SemVer, Segments & ReDoS Safety
test('2. Targeting Rules AST evaluates nested attributes, SemVer, segments, and blocks unsafe ReDoS regex', () => {
  assert.equal(isSafeRegexPattern('^user-[0-9]+$'), true);
  assert.equal(isSafeRegexPattern('(a+)+$'), false);
  assert.equal(isSafeRegexPattern('a'.repeat(250)), false);

  const segmentsMap = new Map([
    [
      'vip-eu',
      {
        key: 'vip-eu',
        includedKeys: ['user-vip'],
        excludedKeys: ['user-banned'],
        rules: [{ clauses: [{ attribute: 'geo.region', op: 'in', values: ['EU', 'UK'] }] }]
      }
    ]
  ]);

  const flag = {
    key: 'smart-billing',
    type: 'string',
    offVariation: 'v1',
    variations: [
      { key: 'v1', value: 'legacy' },
      { key: 'v2', value: 'modern' },
      { key: 'vip', value: 'concierge' }
    ],
    environments: {
      production: {
        enabled: true,
        offVariation: 'v1',
        rules: [
          {
            id: 'r-vip',
            clauses: [{ op: 'segment_match', values: ['vip-eu'] }],
            variationKey: 'vip'
          },
          {
            id: 'r-semver',
            clauses: [
              { attribute: 'device.appVersion', op: 'semver_gte', values: ['2.5.0'] },
              { attribute: 'org.seats', op: 'gte', values: [100] }
            ],
            variationKey: 'v2'
          },
          {
            id: 'r-redos',
            clauses: [{ attribute: 'email', op: 'regex', values: ['(a+)+$'] }],
            variationKey: 'v2'
          }
        ],
        fallthrough: { variationKey: 'v1' }
      }
    }
  };

  // Segment included user
  const resVip = evaluateFlag(flag, { environment: 'production', context: { key: 'user-vip' }, segmentsMap });
  assert.equal(resVip.value, 'concierge');
  assert.equal(resVip.reason.ruleId, 'r-vip');

  // Segment excluded user overrides rule match
  const resBanned = evaluateFlag(flag, {
    environment: 'production',
    context: { key: 'user-banned', attributes: { geo: { region: 'EU' } } },
    segmentsMap
  });
  assert.equal(resBanned.value, 'legacy');

  // Nested SemVer + numeric rule match
  const resModern = evaluateFlag(flag, {
    environment: 'production',
    context: { key: 'user-88', attributes: { device: { appVersion: '2.10.1' }, org: { seats: 250 } } },
    segmentsMap
  });
  assert.equal(resModern.value, 'modern');
  assert.equal(resModern.reason.ruleId, 'r-semver');

  // ReDoS unsafe regex is safely rejected (does not hang or match)
  const resRedos = evaluateFlag(flag, {
    environment: 'production',
    context: { key: 'user-99', attributes: { email: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa!' } },
    segmentsMap
  });
  assert.equal(resRedos.value, 'legacy');
  assert.equal(resRedos.reason.kind, 'FALLTHROUGH');
});

// 3. Prerequisite Flag Chains & Cycle Detection
test('3. Prerequisite chains gate child flags and cleanly detect circular dependency cycles', () => {
  const flagA = {
    key: 'flag-a',
    type: 'boolean',
    offVariation: 'off',
    variations: [{ key: 'on', value: true }, { key: 'off', value: false }],
    environments: {
      production: {
        enabled: true,
        prerequisites: [{ flagKey: 'flag-b', variationKey: 'on' }],
        fallthrough: { variationKey: 'on' }
      }
    }
  };
  const flagB = {
    key: 'flag-b',
    type: 'boolean',
    offVariation: 'off',
    variations: [{ key: 'on', value: true }, { key: 'off', value: false }],
    environments: {
      production: {
        enabled: true,
        prerequisites: [{ flagKey: 'flag-a', variationKey: 'on' }],
        fallthrough: { variationKey: 'on' }
      }
    }
  };
  const cycleMap = new Map([['flag-a', flagA], ['flag-b', flagB]]);
  const cycleRes = evaluateFlag(flagA, { environment: 'production', context: { key: 'u1' }, flagsMap: cycleMap });
  assert.equal(cycleRes.value, false);
  assert.equal(cycleRes.reason.kind, 'ERROR');
  assert.equal(cycleRes.reason.errorKind, 'PREREQUISITE_CYCLE_DETECTED');

  // Non-cyclic prerequisite passes only when parent matches
  flagB.environments.production.prerequisites = [];
  flagB.environments.production.enabled = false;
  const blockedRes = evaluateFlag(flagA, { environment: 'production', context: { key: 'u1' }, flagsMap: cycleMap });
  assert.equal(blockedRes.value, false);
  assert.equal(blockedRes.reason.kind, 'PREREQUISITE_FAILED');

  flagB.environments.production.enabled = true;
  const passRes = evaluateFlag(flagA, { environment: 'production', context: { key: 'u1' }, flagsMap: cycleMap });
  assert.equal(passRes.value, true);
  assert.equal(passRes.reason.kind, 'FALLTHROUGH');
});

// 4. Progressive Canary Ramp Schedules & Time Windows
test('4. Scheduled activation windows and progressive canary ramps evaluate accurately by clock', () => {
  const flag = {
    key: 'scheduled-launch',
    type: 'boolean',
    offVariation: 'off',
    variations: [{ key: 'on', value: true }, { key: 'off', value: false }],
    environments: {
      production: {
        enabled: true,
        schedule: {
          enableAt: '2026-12-10T00:00:00Z',
          disableAt: '2026-12-20T00:00:00Z',
          ramps: [
            { at: '2026-12-10T00:00:00Z', variationKey: 'off' },
            { at: '2026-12-12T00:00:00Z', variationKey: 'on' }
          ]
        },
        fallthrough: { variationKey: 'off' }
      }
    }
  };

  const before = evaluateFlag(flag, { environment: 'production', context: { key: 'u1' }, nowMs: Date.parse('2026-12-09T12:00:00Z') });
  assert.equal(before.value, false);
  assert.equal(before.reason.detail, 'SCHEDULE_NOT_STARTED');

  const stage1 = evaluateFlag(flag, { environment: 'production', context: { key: 'u1' }, nowMs: Date.parse('2026-12-11T00:00:00Z') });
  assert.equal(stage1.value, false);
  assert.equal(stage1.reason.kind, 'SCHEDULE_RAMP');

  const stage2 = evaluateFlag(flag, { environment: 'production', context: { key: 'u1' }, nowMs: Date.parse('2026-12-13T00:00:00Z') });
  assert.equal(stage2.value, true);
  assert.equal(stage2.reason.kind, 'SCHEDULE_RAMP');

  const expired = evaluateFlag(flag, { environment: 'production', context: { key: 'u1' }, nowMs: Date.parse('2026-12-21T00:00:00Z') });
  assert.equal(expired.value, false);
  assert.equal(expired.reason.detail, 'SCHEDULE_EXPIRED');
});

// 5. A/B Experimentation Statistics Engine (Z-test, Chi-Squared, CI, p-value & SRM)
test('5. Frequentist A/B stats engine computes Z-test, Chi-Squared, p-value, CI, and flags Sample Ratio Mismatch', () => {
  // Strong statistically significant lift: control 10% (50/500), treatment 18% (90/500)
  const win = compareVariantToControl({ exposures: 500, conversions: 50 }, { exposures: 500, conversions: 90 });
  assert.equal(win.verdict, 'SIGNIFICANT_WIN');
  assert.equal(win.significant, true);
  assert.ok(win.pValue < 0.001, `Expected p < 0.001, got ${win.pValue}`);
  assert.ok(win.zScore > 3.5);
  assert.ok(win.chiSquared > 12);
  assert.ok(win.confidenceInterval[0] > 0 && win.confidenceInterval[1] > win.confidenceInterval[0]);

  // Insufficient sample guard
  const small = compareVariantToControl({ exposures: 10, conversions: 1 }, { exposures: 10, conversions: 8 }, { minSampleSize: 30 });
  assert.equal(small.verdict, 'INSUFFICIENT_SAMPLE');
  assert.equal(small.significant, false);

  // SRM check: balanced split passes, skewed 700 vs 300 split triggers SRM alert
  const okSrm = detectSampleRatioMismatch({ control: 492, treatment: 508 }, { control: 5000, treatment: 5000 });
  assert.equal(okSrm.detected, false);

  const badSrm = detectSampleRatioMismatch({ control: 700, treatment: 300 }, { control: 5000, treatment: 5000 });
  assert.equal(badSrm.detected, true);
  assert.ok(badSrm.pValue < 0.001);

  // Full analyzeExperiment blocks recommendedWinner when SRM is detected
  const exp = {
    id: 'exp-srm',
    name: 'Skewed Test',
    flagKey: 'f1',
    environment: 'production',
    metricKey: 'buy',
    controlVariation: 'control',
    variations: ['control', 'treatment'],
    expectedWeights: { control: 5000, treatment: 5000 },
    confidenceLevel: 0.95,
    minSampleSize: 30,
    status: 'RUNNING'
  };
  const exposures = [];
  const conversions = [];
  for (let i = 0; i < 300; i++) {
    exposures.push({ contextKey: `c-${i}`, variationKey: 'control' });
    if (i < 30) conversions.push({ contextKey: `c-${i}`, variationKey: 'control', metricKey: 'buy', value: 1 });
  }
  for (let i = 0; i < 100; i++) {
    exposures.push({ contextKey: `t-${i}`, variationKey: 'treatment' });
    if (i < 45) conversions.push({ contextKey: `t-${i}`, variationKey: 'treatment', metricKey: 'buy', value: 1 });
  }
  const analysis = analyzeExperiment(exp, exposures, conversions);
  assert.equal(analysis.srm.detected, true);
  assert.equal(analysis.recommendedWinner, null);
  assert.equal(analysis.winnerBlockedBySrm, true);
});

// 6. Per-Flag Canary Kill-Switch & Global Emergency Environment Kill-Switch
test('6. Per-flag and global environment kill-switches override targets/rules immediately without affecting other envs', async () => {
  const ctx = await startTestServer();
  try {
    // Seeded user-qa-01 gets ai-copilot-sidebar = true in production
    const before = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      body: { flagKey: 'ai-copilot-sidebar', environment: 'production', context: { key: 'user-qa-01' } }
    });
    assert.equal(before.status, 200);
    assert.equal(before.json.value, true);

    // Engage per-flag kill-switch
    const killRes = await ctx.api('/api/v1/flags/ai-copilot-sidebar/killswitch', {
      method: 'POST',
      body: { environment: 'production', active: true, reason: 'Spike in 5xx errors' }
    });
    assert.equal(killRes.status, 200);

    const killed = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      body: { flagKey: 'ai-copilot-sidebar', environment: 'production', context: { key: 'user-qa-01' } }
    });
    assert.equal(killed.json.value, false);
    assert.equal(killed.json.reason.kind, 'KILL_SWITCH');
    assert.equal(killed.json.reason.scope, 'FLAG');

    // Staging stays unaffected
    const stagingEval = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      body: { flagKey: 'ai-copilot-sidebar', environment: 'staging', context: { key: 'user-qa-01' } }
    });
    assert.equal(stagingEval.json.value, true);

    // Restore flag kill-switch, then engage Global Environment Kill-Switch
    await ctx.api('/api/v1/flags/ai-copilot-sidebar/killswitch', {
      method: 'POST',
      body: { environment: 'production', active: false }
    });
    const globalKill = await ctx.api('/api/v1/environments/production/killswitch', {
      method: 'POST',
      body: { active: true, reason: 'Black Friday DB incident' }
    });
    assert.equal(globalKill.status, 200);

    const afterGlobal = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      body: { flagKey: 'ai-copilot-sidebar', environment: 'production', context: { key: 'user-qa-01' } }
    });
    assert.equal(afterGlobal.json.value, false);
    assert.equal(afterGlobal.json.reason.kind, 'KILL_SWITCH');
    assert.equal(afterGlobal.json.reason.scope, 'ENVIRONMENT');
  } finally {
    await ctx.cleanup();
  }
});

// 7. Scoped SDK Keys RBAC (ff_sdk_ vs ff_pub_) & Zero Server-Flag Leakage
test('7. Scoped SDK keys enforce environment isolation, block admin writes, prevent server-flag leaks to ff_pub_, and honor revocation', async () => {
  const ctx = await startTestServer();
  try {
    // Mint production server key and production client public key
    const srvKeyRes = await ctx.api('/api/v1/sdk-keys', {
      method: 'POST',
      body: { name: 'Prod Server', type: 'server', environment: 'production' }
    });
    const pubKeyRes = await ctx.api('/api/v1/sdk-keys', {
      method: 'POST',
      body: { name: 'Prod Browser', type: 'client', environment: 'production' }
    });
    assert.equal(srvKeyRes.status, 201);
    assert.equal(pubKeyRes.status, 201);
    const srvKey = srvKeyRes.json.sdkKey.plaintextKey;
    const pubKey = pubKeyRes.json.sdkKey.plaintextKey;
    assert.ok(srvKey.startsWith('ff_sdk_'));
    assert.ok(pubKey.startsWith('ff_pub_'));

    // Server SDK key CANNOT access admin mutations (403)
    const adminAttempt = await ctx.api('/api/v1/flags', { method: 'GET', key: srvKey });
    assert.equal(adminAttempt.status, 403);

    // Server SDK key CANNOT evaluate staging when scoped to production (403)
    const crossEnv = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      key: srvKey,
      body: { flagKey: 'ai-copilot-sidebar', environment: 'staging', context: { key: 'u1' } }
    });
    assert.equal(crossEnv.status, 403);

    // Server SDK CAN evaluate server-only JSON flag billing-engine-v2-config
    const srvBilling = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      key: srvKey,
      body: { flagKey: 'billing-engine-v2-config', environment: 'production', context: { key: 'u1', attributes: { org: { seats: 600 } } } }
    });
    assert.equal(srvBilling.status, 200);
    assert.equal(srvBilling.json.value.provider, 'stripe-v2');

    // Client public key (ff_pub_) CANNOT see server-only flag via evaluate OR snapshot!
    const pubBilling = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      key: pubKey,
      body: { flagKey: 'billing-engine-v2-config', environment: 'production', context: { key: 'u1' } }
    });
    assert.equal(pubBilling.status, 404);

    const pubSnap = await ctx.api('/api/v1/sdk/snapshot?environment=production', { key: pubKey });
    assert.equal(pubSnap.status, 200);
    assert.equal(pubSnap.json.flags.some((f) => f.key === 'billing-engine-v2-config'), false);
    assert.equal(pubSnap.json.flags.some((f) => f.key === 'ai-copilot-sidebar'), true);
    assert.equal(pubSnap.json.segments.length, 0);

    // Revoking key immediately blocks further calls (401)
    await ctx.api(`/api/v1/sdk-keys/${srvKeyRes.json.sdkKey.id}/revoke`, { method: 'POST' });
    const afterRevoke = await ctx.api('/api/v1/sdk/snapshot?environment=production', { key: srvKey });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await ctx.cleanup();
  }
});

// 8. Real-Time SSE Streaming Push & Local-First Sub-ms Node.js SDK
test('8. Official Node.js SDK evaluates locally in sub-ms, honors ETag 304, and receives live SSE kill-switch pushes', async () => {
  const ctx = await startTestServer();
  const keyRes = await ctx.api('/api/v1/sdk-keys', {
    method: 'POST',
    body: { name: 'SDK Live Stream Test', type: 'server', environment: 'production' }
  });
  const sdkKey = keyRes.json.sdkKey.plaintextKey;

  const client = new FlagForgeClient({
    baseUrl: ctx.baseUrl,
    sdkKey,
    environment: 'production',
    streaming: true
  });

  try {
    const streamConnected = new Promise((resolve) => client.once('stream.connected', resolve));
    await client.init();
    await streamConnected;

    // ETag 304 verification when unchanged
    const secondRefresh = await client.refreshSnapshot();
    assert.equal(secondRefresh.updated, false);

    // Local sub-ms evaluation speed benchmark (100 local evals)
    const t0 = performance.now();
    let val = false;
    for (let i = 0; i < 100; i++) {
      val = client.variation('ai-copilot-sidebar', { key: 'user-qa-01' }, false);
    }
    const elapsedMs = performance.now() - t0;
    assert.equal(val, true);
    assert.ok(elapsedMs < 100, `Expected 100 local evals in <100ms, took ${elapsedMs.toFixed(2)}ms`);

    // Listen for SSE update, then trigger server-side kill-switch
    const updatePromise = new Promise((resolve) => {
      client.on('update', (ev) => {
        if (ev.event === 'flag.killed' && ev.flagKey === 'ai-copilot-sidebar') resolve(ev);
      });
    });

    await ctx.api('/api/v1/flags/ai-copilot-sidebar/killswitch', {
      method: 'POST',
      body: { environment: 'production', active: true, reason: 'Live SSE kill test' }
    });

    const sseEvent = await Promise.race([
      updatePromise,
      new Promise((_, reject) => setTimeout(() => reject(new Error('SSE kill-switch push timed out')), 3000))
    ]);
    assert.equal(sseEvent.flagKey, 'ai-copilot-sidebar');

    // Local SDK immediately reflects killed state with zero extra HTTP calls!
    const afterKill = client.evaluate('ai-copilot-sidebar', { key: 'user-qa-01' }, false);
    assert.equal(afterKill.value, false);
    assert.equal(afterKill.reason.kind, 'KILL_SWITCH');
  } finally {
    await client.close();
    await ctx.cleanup();
  }
});

// 9. End-to-End A/B Experiment Telemetry via SDK + 1-Click Winner Promotion
test('9. A/B Experiment ingests SDK batched exposures/conversions and promotes statistical winner to 100% rollout', async () => {
  const ctx = await startTestServer();
  const client = new FlagForgeClient({
    baseUrl: ctx.baseUrl,
    sdkKey: ctx.adminApiKey,
    environment: 'production',
    streaming: false
  });

  try {
    await client.init();

    // Create a fresh 2-variant flag and attach a new experiment
    await ctx.api('/api/v1/flags', {
      method: 'POST',
      body: {
        key: 'pricing-cta-copy',
        name: 'Pricing CTA Copy Test',
        type: 'string',
        variations: [
          { key: 'start_free', name: 'Start Free', value: 'Start Free Trial' },
          { key: 'get_demo', name: 'Get Demo', value: 'Book Instant Demo' }
        ],
        offVariation: 'start_free',
        environments: {
          production: {
            enabled: true,
            fallthrough: {
              rollout: {
                bucketBy: 'key',
                variations: [
                  { variationKey: 'start_free', weight: 5000 },
                  { variationKey: 'get_demo', weight: 5000 }
                ]
              }
            }
          }
        }
      }
    });

    const expRes = await ctx.api('/api/v1/experiments', {
      method: 'POST',
      body: {
        name: 'CTA Copy Lift Experiment',
        flagKey: 'pricing-cta-copy',
        environment: 'production',
        metricKey: 'trial_started',
        controlVariation: 'start_free',
        variations: ['start_free', 'get_demo'],
        minSampleSize: 30
      }
    });
    assert.equal(expRes.status, 201);
    const expId = expRes.json.experiment.id;

    // Simulate 160 balanced exposures (80 per variant) + strong conversion lift for get_demo
    for (let i = 0; i < 80; i++) {
      client.trackExposure('pricing-cta-copy', `ctrl-${i}`, 'start_free', expId);
      if (i < 10) client.trackConversion('trial_started', `ctrl-${i}`, { experimentId: expId, variationKey: 'start_free', value: 49 });

      client.trackExposure('pricing-cta-copy', `trt-${i}`, 'get_demo', expId);
      if (i < 32) client.trackConversion('trial_started', `trt-${i}`, { experimentId: expId, variationKey: 'get_demo', value: 49 });
    }
    const flushed = await client.flushEvents();
    assert.equal(flushed.exposuresRecorded, 160);
    assert.equal(flushed.conversionsRecorded, 42);

    const statsRes = await ctx.api(`/api/v1/experiments/${expId}`);
    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.json.experiment.analysis.srm.detected, false);
    assert.equal(statsRes.json.experiment.analysis.recommendedWinner, 'get_demo');

    // 1-Click Promote Winner
    const promoRes = await ctx.api(`/api/v1/experiments/${expId}/promote`, { method: 'POST', body: {} });
    assert.equal(promoRes.status, 200);
    assert.equal(promoRes.json.experiment.status, 'CONCLUDED');
    assert.equal(promoRes.json.experiment.winnerVariation, 'get_demo');

    // Target flag now serves 'Book Instant Demo' to 100% of users!
    const evalAny = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      body: { flagKey: 'pricing-cta-copy', environment: 'production', context: { key: 'brand-new-visitor-777' } }
    });
    assert.equal(evalAny.json.value, 'Book Instant Demo');
  } finally {
    await client.close();
    await ctx.cleanup();
  }
});

// 10. Express / Node HTTP Middleware Integration
test('10. createFlagMiddleware attaches req.flags helpers per request context', async () => {
  const ctx = await startTestServer();
  const client = new FlagForgeClient({
    baseUrl: ctx.baseUrl,
    sdkKey: ctx.adminApiKey,
    environment: 'production',
    streaming: false
  });
  try {
    await client.init();
    const middleware = createFlagMiddleware(client);
    const fakeReq = { headers: { 'x-user-id': 'user-qa-01', 'x-user-plan': 'enterprise' }, socket: { remoteAddress: '127.0.0.1' } };
    let nextCalled = false;
    middleware(fakeReq, {}, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(fakeReq.flags.variation('ai-copilot-sidebar', false), true);
    const allFlags = fakeReq.flags.all();
    assert.ok(Object.keys(allFlags).length >= 5);
  } finally {
    await client.close();
    await ctx.cleanup();
  }
});

// 11. SSRF Protection Guard & Live HMAC-SHA256 Signed Webhook Delivery
test('11. SSRF guard blocks metadata/private IPs and live HMAC-SHA256 webhooks verify timing-safely', async () => {
  // Direct SSRF guard checks
  assert.equal(validateWebhookUrl('http://169.254.169.254/latest/meta-data/').ok, false);
  assert.equal(validateWebhookUrl('http://127.0.0.1:9000/internal').ok, false);
  assert.equal(validateWebhookUrl('http://10.0.0.5/hook').ok, false);
  assert.equal(validateWebhookUrl('http://[::1]/hook').ok, false);
  assert.equal(validateWebhookUrl('https://hooks.slack.com/services/T00/B00/XXX').ok, true);

  // Server rejects private webhook when allowPrivateWebhooks is false (default)
  const strictCtx = await startTestServer({ allowPrivateWebhooks: false });
  try {
    const blocked = await strictCtx.api('/api/v1/webhooks', {
      method: 'POST',
      body: { name: 'SSRF Attempt', url: 'http://169.254.169.254/latest/meta-data/' }
    });
    assert.equal(blocked.status, 400);
    assert.match(blocked.json.error, /SSRF Guard Blocked/i);
  } finally {
    await strictCtx.cleanup();
  }

  // Live local signed webhook delivery test with allowPrivateWebhooks: true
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

  const liveCtx = await startTestServer({ allowPrivateWebhooks: true });
  try {
    const whRes = await liveCtx.api('/api/v1/webhooks', {
      method: 'POST',
      body: { name: 'Local Sink', url: `http://127.0.0.1:${sinkPort}/events`, events: ['*'] }
    });
    assert.equal(whRes.status, 201);
    const whSecret = whRes.json.webhook.secret;

    const pingRes = await liveCtx.api(`/api/v1/webhooks/${whRes.json.webhook.id}/test`, { method: 'POST' });
    assert.equal(pingRes.status, 200);
    assert.equal(pingRes.json.delivery.ok, true);
    assert.equal(received.length, 1);

    const msg = received[0];
    const sigCheck = verifyWebhookSignature({
      secret: whSecret,
      signature: msg.headers['x-flagforge-signature'],
      timestamp: msg.headers['x-flagforge-timestamp'],
      rawBody: msg.rawBody
    });
    assert.equal(sigCheck.valid, true);

    // Tampered body fails verification
    const tamperCheck = verifyWebhookSignature({
      secret: whSecret,
      signature: msg.headers['x-flagforge-signature'],
      timestamp: msg.headers['x-flagforge-timestamp'],
      rawBody: msg.rawBody + ' '
    });
    assert.equal(tamperCheck.valid, false);
  } finally {
    await liveCtx.cleanup();
    await new Promise((resolve) => sink.close(resolve));
  }
});

// 12. Flag Revision History & 1-Click Point-in-Time Rollback
test('12. Flag mutations preserve immutable revisions and rollback restores prior configuration', async () => {
  const ctx = await startTestServer();
  try {
    await ctx.api('/api/v1/flags', {
      method: 'POST',
      body: {
        key: 'search-ranking',
        name: 'Search Ranking v1',
        type: 'string',
        variations: [{ key: 'bm25', value: 'bm25' }, { key: 'hybrid', value: 'hybrid-vector' }],
        offVariation: 'bm25',
        environments: { production: { enabled: true, fallthrough: { variationKey: 'bm25' } } }
      }
    });

    // Update to v2 (hybrid)
    await ctx.api('/api/v1/flags/search-ranking/environments/production', {
      method: 'PUT',
      body: { fallthrough: { variationKey: 'hybrid' }, comment: 'Switch to hybrid' }
    });

    const evalV2 = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      body: { flagKey: 'search-ranking', environment: 'production', context: { key: 'u1' } }
    });
    assert.equal(evalV2.json.value, 'hybrid-vector');

    // Rollback to v1
    const rb = await ctx.api('/api/v1/flags/search-ranking/rollback', { method: 'POST', body: { version: 1 } });
    assert.equal(rb.status, 200);
    assert.equal(rb.json.flag.version, 3);

    const evalAfterRb = await ctx.api('/api/v1/evaluate', {
      method: 'POST',
      body: { flagKey: 'search-ranking', environment: 'production', context: { key: 'u1' } }
    });
    assert.equal(evalAfterRb.json.value, 'bm25');
  } finally {
    await ctx.cleanup();
  }
});

// 13. Stale Flag Hygiene Detector
test('13. Stale flag detector identifies untouched and 100%-static temporary cleanup candidates', async () => {
  const ctx = await startTestServer();
  try {
    const res = await ctx.api('/api/v1/flags-stale?environment=production&days=30');
    assert.equal(res.status, 200);
    const legacy = res.json.staleFlags.find((s) => s.flagKey === 'legacy-holiday-banner-2025');
    assert.ok(legacy, 'Expected legacy-holiday-banner-2025 to be flagged as stale');
    assert.ok(legacy.ageDays >= 40);
    assert.equal(res.json.staleFlags.some((s) => s.flagKey === 'ai-copilot-sidebar'), false);
  } finally {
    await ctx.cleanup();
  }
});

// 14. Tamper-Evident SHA-256 Audit Ledger & Tamper Detection
test('14. SHA-256 hash-chained audit ledger verifies intact chain and pinpoints mid-chain tampering', async () => {
  const ctx = await startTestServer();
  try {
    await ctx.api('/api/v1/flags/ai-copilot-sidebar/toggle', { method: 'POST', body: { environment: 'staging', enabled: false } });
    const okVerify = await ctx.api('/api/v1/audit/verify');
    assert.equal(okVerify.status, 200);
    assert.equal(okVerify.json.valid, true);
    assert.ok(okVerify.json.totalEntries >= 2);

    // Tamper with entry #1 in store
    ctx.app.store.state.auditChain[0].actor = 'malicious-actor';
    const failVerify = await ctx.api('/api/v1/audit/verify');
    assert.equal(failVerify.status, 200);
    assert.equal(failVerify.json.valid, false);
    assert.equal(failVerify.json.brokenAtSeq, 1);
  } finally {
    await ctx.cleanup();
  }
});

// 15. Commercial Exports: Formula-Safe UTF-8 BOM CSV, XSS-Safe A4 HTML, Prometheus /metrics, Forensic Bundle
test('15. Exports produce UTF-8 BOM formula-safe CSV, XSS-escaped A4 HTML, Prometheus metrics, and Forensic Bundle', async () => {
  const ctx = await startTestServer();
  try {
    // Create flag containing Excel formula injection & XSS payload in name
    await ctx.api('/api/v1/flags', {
      method: 'POST',
      body: {
        key: 'security-escape-flag',
        name: '=HYPERLINK("http://evil") <script>alert(1)</script>',
        type: 'boolean'
      }
    });

    // CSV: check raw UTF-8 BOM bytes EF BB BF and formula neutralization
    const csvRes = await ctx.api('/api/v1/exports/flags.csv?environment=production', { raw: true });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.ok(csvRes.text.includes("'=HYPERLINK"), 'Formula cell must be neutralized with leading single quote');

    // Printable A4 HTML: check XSS escaping
    const htmlRes = await ctx.api('/api/v1/exports/governance.html?environment=production', { raw: true });
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert(1)</script>'), false);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    // Prometheus /metrics
    const metricsRes = await ctx.api('/metrics', { raw: true });
    assert.equal(metricsRes.status, 200);
    assert.ok(metricsRes.text.includes('flagforge_flags_total'));
    assert.ok(metricsRes.text.includes('flagforge_evaluations_total'));
    assert.ok(metricsRes.text.includes('flagforge_killswitches_active'));

    // Forensic Bundle JSON
    const forensicRes = await ctx.api('/api/v1/exports/forensic.json');
    assert.equal(forensicRes.status, 200);
    assert.equal(forensicRes.json.auditVerification.valid, true);
    assert.ok(Array.isArray(forensicRes.json.flags));
    assert.ok(Array.isArray(forensicRes.json.auditChain));
  } finally {
    await ctx.cleanup();
  }
});

// 16. Atomic Disk Persistence Reload & Official CLI Execution
test('16. Atomic disk persistence survives server restart and official CLI executes commands cleanly', async () => {
  const tmp = tempDataFile('ff-persist');
  const ctx1 = await startTestServer({ dataFile: tmp.file });
  try {
    await ctx1.api('/api/v1/flags', {
      method: 'POST',
      body: { key: 'persisted-canary', name: 'Persisted Canary Flag', type: 'boolean', environments: { production: { enabled: true, fallthrough: { variationKey: 'on' } } } }
    });
  } finally {
    await ctx1.cleanup();
  }

  // Boot a second server against the exact same file
  const ctx2 = await startTestServer({ dataFile: tmp.file });
  try {
    const loaded = await ctx2.api('/api/v1/flags/persisted-canary');
    assert.equal(loaded.status, 200);
    assert.equal(loaded.json.flag.name, 'Persisted Canary Flag');

    // Run Official CLI commands against live server
    const cliEnv = { ...process.env, FLAGFORGE_URL: ctx2.baseUrl, FLAGFORGE_API_KEY: ctx2.adminApiKey };
    const statusOut = await execFileAsync(process.execPath, [CLI_PATH, 'status'], { env: cliEnv });
    const parsedStatus = JSON.parse(statusOut.stdout);
    assert.equal(parsedStatus.status, 'ok');
    assert.equal(parsedStatus.product, 'FlagForge');

    const evalOut = await execFileAsync(process.execPath, [CLI_PATH, 'eval', 'persisted-canary', '--user', 'cli-tester'], { env: cliEnv });
    const parsedEval = JSON.parse(evalOut.stdout);
    assert.equal(parsedEval.value, true);
    assert.equal(parsedEval.flagKey, 'persisted-canary');
  } finally {
    await ctx2.cleanup();
    if (fs.existsSync(tmp.dir)) fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});
