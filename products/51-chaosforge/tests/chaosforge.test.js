'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const execFileAsync = promisify(execFile);

const { createChaosForgeServer, STRICT_CSP, PRINT_DOC_CSP } = require('../src/server');
const { ChaosStore } = require('../src/store');
const {
  ChaosForgeClient,
  verifyChaosCertificate,
  verifyGameDayCert,
  verifyAbortCert,
  verifyWaiverCert,
  verifyPostureCert,
  requireResilienceCompliance,
  chaosForgeWebhookMiddleware,
} = require('../sdk/index');

const ROOT_DIR = path.join(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'bin', 'chaosforge.js');

async function rawFetch(baseUrl, pathname, options = {}) {
  const res = await fetch(`${baseUrl}${pathname}`, options);
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, buf, text, json };
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 15000,
    });
    return { exitCode: 0, stdout, stderr };
  } catch (err) {
    return {
      exitCode: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    };
  }
}

function createMockExpressRes() {
  const state = { statusCode: 200, body: null, ended: false };
  const res = {
    status(code) {
      state.statusCode = code;
      return res;
    },
    json(payload) {
      state.body = payload;
      state.ended = true;
      return res;
    },
  };
  return { res, state };
}

let serverInst;
let baseUrl;
let keys;
let demoPortal;
let adminClient;
let sreClient;
let secClient;
let engClient;
let audClient;
let obsClient;

test.before(async () => {
  serverInst = createChaosForgeServer({
    port: 0,
    seedDemo: true,
    allowLocalTestWebhooks: false,
  });
  const started = await serverInst.start(0);
  baseUrl = started.url;
  keys = serverInst.seedResult.keys;
  demoPortal = serverInst.seedResult.demoPortal;

  adminClient = new ChaosForgeClient({ baseUrl, apiKey: keys.admin });
  sreClient = new ChaosForgeClient({ baseUrl, apiKey: keys.sre_lead });
  secClient = new ChaosForgeClient({ baseUrl, apiKey: keys.security_lead });
  engClient = new ChaosForgeClient({ baseUrl, apiKey: keys.chaos_engineer });
  audClient = new ChaosForgeClient({ baseUrl, apiKey: keys.auditor });
  obsClient = new ChaosForgeClient({ baseUrl, apiKey: keys.observer });
});

test.after(async () => {
  if (serverInst) {
    await serverInst.close();
  }
});

test('01. Health, JWKS public Ed25519 key & demo workspace seeding', async () => {
  const health = await adminClient.health();
  assert.equal(health.ok, true);
  assert.equal(health.service, 'chaosforge');
  assert.equal(health.globalKillSwitchActive, false);

  const jwks = await adminClient.getJwks();
  assert.ok(Array.isArray(jwks.keys));
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].kty, 'OKP');
  assert.equal(jwks.keys[0].crv, 'Ed25519');
  assert.equal(jwks.keys[0].alg, 'EdDSA');

  const overview = await adminClient.getOverview();
  assert.equal(overview.metrics.totalServices, 4);
  assert.equal(overview.metrics.totalGameDays, 3);
  assert.equal(overview.metrics.completedGameDaysCount, 1);
  assert.equal(overview.metrics.abortedGameDaysCount, 1);
  assert.equal(overview.auditChain.valid, true);
});

test('02. RBAC role enforcement & unauthorized access rejection', async () => {
  const noAuth = await rawFetch(baseUrl, '/api/v1/overview');
  assert.equal(noAuth.status, 401);
  assert.equal(noAuth.json.code, 'UNAUTHORIZED');

  const badAuth = await rawFetch(baseUrl, '/api/v1/overview', {
    headers: { 'x-api-key': 'cf_adm_invalidkey123' },
  });
  assert.equal(badAuth.status, 401);
  assert.equal(badAuth.json.code, 'INVALID_API_KEY');

  await assert.rejects(
    () => obsClient.registerService({ name: 'Blocked Service', slug: 'blocked-svc' }),
    (err) => err.status === 403 && err.code === 'FORBIDDEN'
  );

  await assert.rejects(
    () => engClient.listVaultDocuments(),
    (err) => err.status === 403 && err.code === 'FORBIDDEN'
  );

  await assert.rejects(
    () => sreClient.rotateSigningKey(),
    (err) => err.status === 403 && err.code === 'FORBIDDEN'
  );
});

test('03. Scoped API key (allowedServiceSlugs) enforces strict service isolation', async () => {
  const created = await adminClient.createApiKey({
    name: 'Payments Scoped Engineer',
    role: 'chaos_engineer',
    email: 'payments-eng@aegispay.io',
    allowedServiceSlugs: ['payments-ledger'],
  });
  assert.ok(created.rawKey.startsWith('cf_eng_'));

  const scopedClient = new ChaosForgeClient({ baseUrl, apiKey: created.rawKey });
  const svcs = await scopedClient.listServices();
  assert.equal(svcs.services.length, 1);
  assert.equal(svcs.services[0].slug, 'payments-ledger');

  const brOk = await scopedClient.getBlastRadius('payments-ledger');
  assert.equal(brOk.targetServiceSlug, 'payments-ledger');

  await assert.rejects(
    () => scopedClient.getBlastRadius('checkout-gateway'),
    (err) => err.status === 403 && err.code === 'SERVICE_SCOPE_FORBIDDEN'
  );

  await assert.rejects(
    () =>
      scopedClient.createGameDay({
        serviceSlug: 'checkout-gateway',
        title: 'Unauthorized Cross-Service GameDay',
        faultType: 'latency_injection',
      }),
    (err) => err.status === 403 && err.code === 'SERVICE_SCOPE_FORBIDDEN'
  );
});

test('04. Service registration, cyclic dependency graph & cycle-safe BFS transitive blast-radius calculation', async () => {
  await engClient.registerService({
    name: 'Mobile Wallet Edge',
    slug: 'mobile-wallet-edge',
    tier: 'tier-1',
    environment: 'production',
    ownerTeam: 'Mobile Edge',
    dependsOn: ['checkout-gateway'],
    rtoTargetMinutes: 15,
    rpoTargetMinutes: 5,
  });

  // Introduce a deliberate cycle in staging to verify BFS terminates cleanly without infinite loop
  await engClient.registerService({
    name: 'Cycle Node Alpha',
    slug: 'cycle-alpha',
    tier: 'tier-2',
    environment: 'staging',
    dependsOn: ['cycle-beta'],
  });
  await engClient.registerService({
    name: 'Cycle Node Beta',
    slug: 'cycle-beta',
    tier: 'tier-2',
    environment: 'staging',
    dependsOn: ['cycle-alpha'],
  });

  const brLedger = await sreClient.getBlastRadius('payments-ledger');
  assert.ok(brLedger.directlyImpacted.includes('checkout-gateway'));
  assert.ok(brLedger.directlyImpacted.includes('fraud-scorer'));
  assert.ok(brLedger.transitivelyImpacted.includes('mobile-wallet-edge'));
  assert.equal(brLedger.tier0ImpactedCount, 2);
  assert.equal(brLedger.riskLevel, 'CRITICAL');

  const brCycle = await sreClient.getBlastRadius('cycle-alpha');
  assert.deepEqual(brCycle.impactedSlugs.sort(), ['cycle-alpha', 'cycle-beta']);
  assert.equal(brCycle.cycleSafeVisited, 2);
});

test('05. Fault scenario creation, GameDay scheduling & deterministic planSha256 fingerprinting', async () => {
  const scnRes = await engClient.createScenario({
    name: 'DNS Resolver Timeout Drill',
    code: 'DNS_TIMEOUT_STAGING',
    faultType: 'dns_timeout',
    targetTier: 'tier-2',
    defaultParameters: { upstreamDns: '10.96.0.10', timeoutMs: 2500 },
  });
  assert.equal(scnRes.scenario.faultType, 'dns_timeout');

  const gdRes = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    scenarioId: scnRes.scenario.id,
    title: 'Staging DNS Timeout Validation',
    injectedPct: 20,
  });
  assert.equal(gdRes.gameDay.status, 'scheduled');
  assert.equal(gdRes.gameDay.requiresDualControlWaiver, false);
  assert.match(gdRes.gameDay.planSha256, /^[a-f0-9]{64}$/);
});

test('06. Pre-Flight Safety Gate blocks high-risk Tier-0 GameDay without waiver and missing rollback runbook', async () => {
  const noRunbook = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    title: 'Missing Runbook Guardrail Check',
    faultType: 'cpu_stress',
    injectedPct: 10,
    rollbackRunbook: '',
  });
  const pfNoRunbook = await engClient.evaluatePreFlight(noRunbook.gameDay.id);
  assert.equal(pfNoRunbook.decision, 'BLOCKED');
  assert.ok(pfNoRunbook.reasons.includes('MISSING_ROLLBACK_RUNBOOK'));

  await assert.rejects(
    () => sreClient.startGameDay(noRunbook.gameDay.id),
    (err) => err.status === 409 && err.code === 'GAMEDAY_SAFETY_GATE_BLOCKED'
  );

  // Seeded GD #3 is Tier-0 production payments-ledger with pending (unapproved) waiver
  const gds = await sreClient.listGameDays({ serviceSlug: 'payments-ledger', status: 'scheduled' });
  assert.ok(gds.gameDays.length >= 1);
  const tier0Gd = gds.gameDays[0];
  const pfTier0 = await sreClient.evaluatePreFlight(tier0Gd.id);
  assert.equal(pfTier0.decision, 'BLOCKED');
  assert.ok(pfTier0.reasons.includes('DUAL_CONTROL_WAIVER_REQUIRED'));
});

test('07. Operational Change Freeze Window isolates environments & Admin Break-Glass override works', async () => {
  const now = Date.now();
  await sreClient.createFreezeWindow({
    name: 'Production Settlement Blackout',
    environment: 'production',
    startsAt: new Date(now - 60_000).toISOString(),
    endsAt: new Date(now + 3600_000).toISOString(),
    reason: 'End-of-day SEPA batch window',
  });

  // Staging GameDay should NOT be blocked by production freeze window
  const stagingGd = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    title: 'Staging Packet Loss During Prod Freeze',
    faultType: 'packet_loss',
    injectedPct: 15,
    rollbackRunbook: '1. Stop netem qdisc on sandbox pod. 2. Confirm 0% packet loss.',
  });
  const pfStaging = await sreClient.evaluatePreFlight(stagingGd.gameDay.id);
  assert.equal(pfStaging.decision, 'PASS');

  // Production GameDay MUST see ACTIVE_FREEZE_WINDOW
  const prodGd = await engClient.createGameDay({
    serviceSlug: 'fraud-scorer',
    title: 'Prod CPU Stress During Freeze',
    faultType: 'cpu_stress',
    injectedPct: 10,
    rollbackRunbook: '1. Kill stress-ng container. 2. Confirm CPU below 40%.',
  });
  const pfProd = await sreClient.evaluatePreFlight(prodGd.gameDay.id);
  assert.equal(pfProd.decision, 'BLOCKED');
  assert.ok(pfProd.reasons.includes('ACTIVE_FREEZE_WINDOW'));

  // Non-admin cannot break-glass
  await assert.rejects(
    () =>
      sreClient.startGameDay(prodGd.gameDay.id, {
        breakGlassOverride: true,
        breakGlassJustification: 'SRE attempting unauthorized break-glass bypass',
      }),
    (err) => err.status === 409 && err.code === 'GAMEDAY_SAFETY_GATE_BLOCKED'
  );

  // Admin break-glass with >= 10 char justification succeeds
  const started = await adminClient.startGameDay(prodGd.gameDay.id, {
    breakGlassOverride: true,
    breakGlassJustification: 'Approved regulator-mandated emergency failover drill',
  });
  assert.equal(started.gameDay.status, 'running');
  assert.equal(started.gameDay.breakGlassOverride, true);

  // Clean up by completing it
  await sreClient.completeGameDay(prodGd.gameDay.id, {
    mttdSeconds: 20,
    mttrSeconds: 65,
    steadyStateRecovered: true,
    rollbackVerified: true,
  });

  // Deactivate the active freeze window so subsequent prod tests can exercise clean waiver paths
  for (const fw of serverInst.store.state.freezeWindows) {
    fw.active = false;
  }
});

test('08. Dual-Control SoD Blast-Radius Waiver blocks self-approval (409) & seals CFWA1 on distinct approval', async () => {
  const gds = await sreClient.listGameDays({ serviceSlug: 'payments-ledger', status: 'scheduled' });
  const gd3 = gds.gameDays[0];

  // Create fresh waiver requested by sre_lead so we can test sre_lead self-approval block
  const wavRes = await sreClient.requestWaiver({
    gameDayId: gd3.id,
    justification: 'Tier-0 Patroni synchronous standby promotion verification with dual control.',
    ttlHours: 24,
  });
  const waiverId = wavRes.waiver.id;
  assert.equal(wavRes.waiver.status, 'pending');

  // Self-approval MUST fail with 409 SELF_APPROVAL_FORBIDDEN
  await assert.rejects(
    () =>
      sreClient.decideWaiver(waiverId, {
        decision: 'approved',
        decisionNotes: 'Attempting self-approval',
      }),
    (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
  );

  // Independent security_lead approval succeeds and issues CFWA1
  const decided = await secClient.decideWaiver(waiverId, {
    decision: 'approved',
    decisionNotes: 'Independent Security Lead DORA Art. 26 sign-off.',
  });
  assert.equal(decided.waiver.status, 'approved');
  assert.ok(decided.certificate);
  assert.equal(decided.certificate.typ, 'CFWA1');

  const jwks = await adminClient.getJwks();
  const offline = verifyWaiverCert(decided.certificate.token, jwks);
  assert.equal(offline.valid, true);
  assert.equal(offline.certType, 'CFWA1');
  assert.equal(offline.payload.planSha256, gd3.planSha256);

  // Pre-flight gate for gd3 now passes
  const pf = await sreClient.evaluatePreFlight(gd3.id);
  assert.equal(pf.decision, 'PASS');
  assert.equal(pf.approvedWaiverId, waiverId);
});

test('09. Standard GameDay lifecycle issues offline-verifiable Ed25519 CFGD1 certificate', async () => {
  const gdRes = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    title: 'Sandbox Steady-State Verification',
    faultType: 'latency_injection',
    injectedPct: 20,
    rollbackRunbook: '1. Remove tc netem delay. 2. Confirm latency < 100ms.',
    guardrails: { maxErrorRatePct: 2.0, maxP99LatencyMs: 600, minAvailabilityPct: 99.5 },
  });
  const gdId = gdRes.gameDay.id;

  const started = await sreClient.startGameDay(gdId);
  assert.equal(started.gameDay.status, 'running');

  const sample = await engClient.ingestTelemetry(gdId, {
    phase: 'injection',
    errorRatePct: 0.25,
    p99LatencyMs: 280,
    availabilityPct: 99.95,
    note: 'Within guardrails',
  });
  assert.equal(sample.autoAborted, false);

  const completed = await sreClient.completeGameDay(gdId, {
    mttdSeconds: 22,
    mttrSeconds: 85,
    steadyStateRecovered: true,
    rollbackVerified: true,
    summary: 'Sandbox simulator validated cleanly.',
  });
  assert.equal(completed.gameDay.status, 'completed');
  assert.equal(completed.certificate.typ, 'CFGD1');

  const jwks = await adminClient.getJwks();
  const offline = verifyGameDayCert(completed.certificate.token, jwks);
  assert.equal(offline.valid, true);
  assert.equal(offline.certType, 'CFGD1');
  assert.equal(offline.payload.serviceSlug, 'sandbox-simulator');
  assert.equal(offline.payload.mttrSeconds, 85);
});

test('10. Real-time telemetry guardrail breach auto-aborts GameDay, seals CFAB1 & opens high finding', async () => {
  const gdRes = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    title: 'Guardrail Auto-Abort Breach Test',
    faultType: 'dependency_blackhole',
    injectedPct: 25,
    rollbackRunbook: '1. Re-enable egress firewall rules. 2. Verify steady-state.',
    guardrails: { maxErrorRatePct: 1.5, maxP99LatencyMs: 500, minAvailabilityPct: 99.5 },
  });
  const gdId = gdRes.gameDay.id;
  await sreClient.startGameDay(gdId);

  const breach = await engClient.ingestTelemetry(gdId, {
    phase: 'injection',
    errorRatePct: 5.2,
    p99LatencyMs: 1250,
    availabilityPct: 96.4,
    note: 'Triggered intentional breach',
  });
  assert.equal(breach.autoAborted, true);
  assert.deepEqual(breach.breachedGuardrails.sort(), [
    'AVAILABILITY_BREACH',
    'ERROR_RATE_BREACH',
    'P99_LATENCY_BREACH',
  ]);
  assert.equal(breach.gameDay.status, 'aborted');
  assert.equal(breach.gameDay.abortTrigger, 'AUTO_GUARDRAIL_BREACH');
  assert.equal(breach.certificate.typ, 'CFAB1');
  assert.equal(breach.actionItem.severity, 'high');
  assert.equal(breach.actionItem.status, 'open');

  const jwks = await adminClient.getJwks();
  const verified = verifyAbortCert(breach.certificate.token, jwks);
  assert.equal(verified.valid, true);
  assert.equal(verified.payload.abortTrigger, 'AUTO_GUARDRAIL_BREACH');
});

test('11. Manual operator GameDay abort seals CFAB1 with MANUAL_KILL_SWITCH trigger', async () => {
  const gdRes = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    title: 'Manual Abort Kill-Switch Drill',
    faultType: 'pod_kill',
    injectedPct: 15,
    rollbackRunbook: '1. Pause chaos-mesh. 2. Confirm ReplicaSet ready.',
  });
  await sreClient.startGameDay(gdRes.gameDay.id);

  const aborted = await secClient.abortGameDay(gdRes.gameDay.id, {
    reason: 'Operator observed unexpected downstream alert',
  });
  assert.equal(aborted.gameDay.status, 'aborted');
  assert.equal(aborted.gameDay.abortTrigger, 'MANUAL_KILL_SWITCH');
  assert.equal(aborted.certificate.typ, 'CFAB1');
});

test('12. Global Panic Kill-Switch aborts all running GameDays, blocks break-glass launch & releases cleanly', async () => {
  const gdRunning = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    title: 'Running GameDay Killed By Panic Switch',
    faultType: 'cpu_stress',
    injectedPct: 10,
    rollbackRunbook: '1. Stop stress-ng. 2. Verify CPU normal.',
  });
  await sreClient.startGameDay(gdRunning.gameDay.id);

  const gdScheduled = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    title: 'Blocked By Panic Switch',
    faultType: 'latency_injection',
    injectedPct: 10,
    rollbackRunbook: '1. Remove netem. 2. Verify latency normal.',
  });

  const engaged = await secClient.toggleKillSwitch({
    action: 'activate',
    reason: 'SEV-1 upstream network incident in eu-central-1',
  });
  assert.equal(engaged.globalKillSwitchActive, true);
  assert.ok(engaged.abortedGameDays.some((g) => g.id === gdRunning.gameDay.id));
  assert.ok(engaged.certificates.every((c) => c.typ === 'CFAB1'));

  // Even admin break-glass MUST NOT override Global Kill-Switch
  await assert.rejects(
    () =>
      adminClient.startGameDay(gdScheduled.gameDay.id, {
        breakGlassOverride: true,
        breakGlassJustification: 'Admin trying to override global kill switch',
      }),
    (err) =>
      err.status === 409 &&
      err.code === 'GAMEDAY_SAFETY_GATE_BLOCKED' &&
      err.body.gate.reasons.includes('GLOBAL_KILL_SWITCH_ACTIVE')
  );

  // Release kill switch
  const released = await sreClient.toggleKillSwitch({
    action: 'release',
    reason: 'SEV-1 incident resolved and verified stable',
  });
  assert.equal(released.globalKillSwitchActive, false);

  // Now scheduled GameDay passes pre-flight
  const pfAfter = await sreClient.evaluatePreFlight(gdScheduled.gameDay.id);
  assert.equal(pfAfter.decision, 'PASS');
});

test('13. Action Item lifecycle blocks and then unblocks Resilience Gate on resolution', async () => {
  const gateBefore = await sreClient.evaluateResilienceGate({ serviceSlug: 'payments-ledger' });
  assert.equal(gateBefore.decision, 'PASS');

  const created = await secClient.createActionItem({
    serviceSlug: 'payments-ledger',
    severity: 'critical',
    title: 'Replication lag exceeded 3s threshold during DR test',
    description: 'Upgrade WAL sender bandwidth between AZs.',
  });
  assert.equal(created.actionItem.status, 'open');

  const gateBlocked = await sreClient.evaluateResilienceGate({ serviceSlug: 'payments-ledger' });
  assert.equal(gateBlocked.decision, 'BLOCKED');
  assert.ok(gateBlocked.reasons.includes('OPEN_CRITICAL_RESILIENCE_FINDINGS'));

  const resolved = await sreClient.resolveActionItem(created.actionItem.id, {
    remediationNotes: 'Upgraded cross-AZ replication link to 10Gbps and re-verified lag < 50ms.',
  });
  assert.equal(resolved.actionItem.status, 'resolved');

  const gateAfter = await sreClient.evaluateResilienceGate({ serviceSlug: 'payments-ledger' });
  assert.equal(gateAfter.decision, 'PASS');
});

test('14. CI/CD Resilience Compliance Gate enforces HTTP 409 on blocked services', async () => {
  // checkout-gateway only has an auto-aborted GameDay + open high finding
  const evalCheckout = await sreClient.evaluateResilienceGate({
    serviceSlug: 'checkout-gateway',
  });
  assert.equal(evalCheckout.decision, 'BLOCKED');
  assert.ok(evalCheckout.reasons.includes('MISSING_OR_STALE_GAMEDAY_EVIDENCE'));
  assert.ok(evalCheckout.reasons.includes('OPEN_CRITICAL_RESILIENCE_FINDINGS'));

  await assert.rejects(
    () =>
      sreClient.evaluateResilienceGate({
        serviceSlug: 'checkout-gateway',
        enforce: true,
      }),
    (err) => err.status === 409 && err.code === 'RESILIENCE_GATE_BLOCKED'
  );
});

test('15. Continuous Resilience Radar Sweep deduplicates alerts via 24h cooldown & certifies CFPS1 posture', async () => {
  const sweep1 = await sreClient.runSweep({});
  assert.ok(sweep1.newAlerts.length >= 1);
  assert.equal(sweep1.suppressedCount, 0);

  const sweep2 = await sreClient.runSweep({});
  assert.equal(sweep2.newAlerts.length, 0);
  assert.ok(sweep2.suppressedCount >= 1);

  const posture = await secClient.certifyPosture();
  assert.equal(posture.certificate.typ, 'CFPS1');
  assert.ok(Array.isArray(posture.readiness.doraControlsStatus));
  assert.equal(posture.readiness.doraControlsStatus.length, 6);

  const jwks = await adminClient.getJwks();
  const offline = verifyPostureCert(posture.certificate.token, jwks);
  assert.equal(offline.valid, true);
  assert.equal(offline.certType, 'CFPS1');
});

test('16. Zero-downtime dual-key Ed25519 JWKS rotation preserves verification of older certificates', async () => {
  const certsBefore = await adminClient.listCertificates({ typ: 'CFGD1' });
  assert.ok(certsBefore.certificates.length >= 1);
  const olderCert = certsBefore.certificates[0];

  const rotated = await adminClient.rotateSigningKey();
  assert.ok(rotated.activeKid);
  assert.ok(rotated.previousKid);
  assert.notEqual(rotated.activeKid, rotated.previousKid);
  assert.equal(rotated.jwks.keys.length, 2);

  // Older certificate verifies offline AND online against rotated dual-key JWKS
  const offlineOld = verifyGameDayCert(olderCert.token, rotated.jwks);
  assert.equal(offlineOld.valid, true);
  assert.equal(offlineOld.kid, rotated.previousKid);

  const onlineOld = await adminClient.verifyCertificate({
    token: olderCert.token,
    expectedTyp: 'CFGD1',
  });
  assert.equal(onlineOld.valid, true);

  // New posture certificate signs with activeKid
  const fresh = await adminClient.certifyPosture();
  assert.equal(fresh.certificate.kid, rotated.activeKid);
  const offlineNew = verifyPostureCert(fresh.certificate.token, rotated.jwks);
  assert.equal(offlineNew.valid, true);
});

test('17. AES-256-GCM AAD-bound Vault encrypts, rotates KEK cleanly & detects ciphertext/AAD tampering', async () => {
  const secretText = 'CONFIDENTIAL TLPT FAILOVER RUNBOOK — EU-CENTRAL-1A KEYS & TOPOLOGY';
  const stored = await adminClient.storeVaultDocument({
    title: 'TLPT Vault Evidence',
    docType: 'tlpt_evidence',
    scopeRef: 'payments-ledger',
    content: secretText,
  });
  const docId = stored.document.id;
  const oldKeyId = stored.document.keyId;

  const dec1 = await audClient.decryptVaultDocument(docId);
  assert.equal(dec1.document.content, secretText);

  const rot = await adminClient.rotateVaultKey();
  assert.notEqual(rot.activeKeyId, oldKeyId);
  assert.ok(rot.reencryptedCount >= 2);

  const dec2 = await audClient.decryptVaultDocument(docId);
  assert.equal(dec2.document.content, secretText);
  assert.equal(dec2.document.keyId, rot.activeKeyId);

  // Tamper AAD scopeRef in-place to prove authenticated encryption catches metadata forgery
  const storedRec = serverInst.store.state.vaultDocuments.find((d) => d.id === docId);
  const originalScope = storedRec.scopeRef;
  storedRec.scopeRef = 'checkout-gateway';

  await assert.rejects(
    () => audClient.decryptVaultDocument(docId),
    (err) => err.status === 422 && err.code === 'VAULT_TAMPER_DETECTED'
  );

  // Restore valid scopeRef
  storedRec.scopeRef = originalScope;
});

test('18. Zero-Leakage Salted-Scrypt PIN Auditor Portal enforces PIN and strict service scoping', async () => {
  const badPin = await rawFetch(baseUrl, '/api/v1/portal/unlock', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: demoPortal.token, pin: '000000' }),
  });
  assert.equal(badPin.status, 401);
  assert.equal(badPin.json.code, 'INVALID_PORTAL_PIN');

  const okUnlock = await rawFetch(baseUrl, '/api/v1/portal/unlock', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: demoPortal.token, pin: demoPortal.pin }),
  });
  assert.equal(okUnlock.status, 200);
  assert.equal(okUnlock.json.unlocked, true);
  assert.equal(okUnlock.json.data.serviceSlug, 'payments-ledger');
  assert.ok(okUnlock.json.data.gameDays.every((g) => g.serviceSlug === 'payments-ledger'));

  // Cross-service GameDay report request MUST fail with 403 PORTAL_SCOPE_VIOLATION
  const checkoutGds = await sreClient.listGameDays({ serviceSlug: 'checkout-gateway' });
  const crossId = checkoutGds.gameDays[0].id;

  const crossReport = await rawFetch(
    baseUrl,
    `/api/v1/portal/report.html?token=${encodeURIComponent(demoPortal.token)}&pin=${encodeURIComponent(demoPortal.pin)}&gameDayId=${encodeURIComponent(crossId)}`
  );
  assert.equal(crossReport.status, 403);
  assert.equal(crossReport.json.code, 'PORTAL_SCOPE_VIOLATION');
});

test('19. Auditor Portal observation submission & printable A4 report download', async () => {
  const obsRes = await rawFetch(baseUrl, '/api/v1/portal/observations', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-portal-token': demoPortal.token,
      'x-portal-pin': demoPortal.pin,
    },
    body: JSON.stringify({
      severity: 'info',
      note: 'Independent auditor verified DORA Art. 26 failover MTTD=38s and Ed25519 CFGD1 seal.',
    }),
  });
  assert.equal(obsRes.status, 201);
  assert.equal(obsRes.json.observation.serviceSlug, 'payments-ledger');

  const reportRes = await rawFetch(
    baseUrl,
    `/api/v1/portal/report.html?token=${encodeURIComponent(demoPortal.token)}&pin=${encodeURIComponent(demoPortal.pin)}`
  );
  assert.equal(reportRes.status, 200);
  assert.equal(reportRes.headers.get('content-security-policy'), PRINT_DOC_CSP);
  assert.ok(reportRes.text.includes('CHAOSFORGE RESILIENCE GAMEDAY EVIDENCE REPORT'));
  assert.ok(reportRes.text.includes('CFGD1'));
});

test('20. Instant Portal JTI Revocation immediately invalidates previously valid token (403)', async () => {
  const created = await secClient.createPortal({
    serviceSlug: 'payments-ledger',
    auditorEmail: 'temp.auditor@big4.eu',
    label: 'Short-Lived DORA Audit Session',
    pin: '778899',
  });

  const beforeRevoke = await rawFetch(baseUrl, '/api/v1/portal/view', {
    headers: { 'x-portal-token': created.token, 'x-portal-pin': '778899' },
  });
  assert.equal(beforeRevoke.status, 200);

  await secClient.revokePortal(created.portal.id, { reason: 'Audit engagement closed' });

  const afterRevoke = await rawFetch(baseUrl, '/api/v1/portal/view', {
    headers: { 'x-portal-token': created.token, 'x-portal-pin': '778899' },
  });
  assert.equal(afterRevoke.status, 403);
  assert.equal(afterRevoke.json.code, 'TOKEN_REVOKED');
});

test('21. 1-Line Shadow-DOM Widget JS & public widget-data CORS payload', async () => {
  const widgetJs = await rawFetch(baseUrl, '/widget.js');
  assert.equal(widgetJs.status, 200);
  assert.equal(widgetJs.headers.get('access-control-allow-origin'), '*');
  assert.ok(widgetJs.text.includes('attachShadow'));

  const widgetData = await rawFetch(baseUrl, '/api/v1/public/widget-data');
  assert.equal(widgetData.status, 200);
  assert.equal(widgetData.headers.get('access-control-allow-origin'), '*');
  assert.equal(typeof widgetData.json.readinessScore, 'number');
  assert.equal(widgetData.json.auditChainValid, true);
});

test('22. SSRF Hardening blocks private IPs, metadata, IPv4-mapped IPv6 hex, numeric IPs & credentials', async () => {
  const cases = [
    ['http://127.0.0.1:9999/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://10.0.0.5/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
    ['http://[fd00:ec2::254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
    ['https://user:pass@hooks.example.com/cf', 'SSRF_CREDENTIALS_BLOCKED'],
  ];

  for (const [url, expectedCode] of cases) {
    await assert.rejects(
      () => adminClient.registerWebhook({ name: 'Bad Hook', url }),
      (err) => err.status === 400 && err.code === expectedCode,
      `Expected ${url} to fail with ${expectedCode}`
    );
  }
});

test('23. Dual-Secret HMAC-SHA256 Webhook delivery, secret rotation & chaosForgeWebhookMiddleware verification', async () => {
  const received = [];
  const sinkServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });

  await new Promise((resolve) => sinkServer.listen(0, '127.0.0.1', resolve));
  const sinkPort = sinkServer.address().port;

  const localInst = createChaosForgeServer({
    port: 0,
    seedDemo: true,
    allowLocalTestWebhooks: true,
  });
  const localStarted = await localInst.start(0);
  const localAdmin = new ChaosForgeClient({
    baseUrl: localStarted.url,
    apiKey: localInst.seedResult.keys.admin,
  });

  try {
    const reg = await localAdmin.registerWebhook({
      name: 'Local Test Sink',
      url: `http://127.0.0.1:${sinkPort}/cf-webhook`,
      events: ['*'],
    });
    const secret1 = reg.webhook.secret;
    assert.equal(reg.webhook.createdBy, 'admin@aegispay.io');

    const rot = await localAdmin.rotateWebhookSecret(reg.webhook.id);
    const secret2 = rot.secret;
    assert.equal(rot.previousSecret, secret1);
    assert.notEqual(secret2, secret1);

    const testRes = await localAdmin.testWebhook(reg.webhook.id, { payload: { probe: 'dual-sig' } });
    assert.equal(testRes.delivery.status, 'delivered');
    assert.equal(testRes.delivery.dualSigned, true);
    assert.equal(received.length, 1);

    const delivery = received[0];
    assert.ok(delivery.headers['x-chaosforge-signature']);
    assert.ok(delivery.headers['x-chaosforge-signature-prev']);

    // Verify with new primary secret
    let nextCalled = false;
    const mwNew = chaosForgeWebhookMiddleware({ secret: secret2 });
    const req1 = { headers: delivery.headers, rawBody: delivery.rawBody };
    const { res: res1 } = createMockExpressRes();
    mwNew(req1, res1, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(req1.chaosWebhook.matchedKey, 'primary');

    // Verify zero-downtime consumer still holding previousSecret
    let prevCalled = false;
    const mwPrev = chaosForgeWebhookMiddleware({ secret: 'wrong-secret', previousSecret: secret1 });
    const req2 = { headers: delivery.headers, rawBody: delivery.rawBody };
    const { res: res2 } = createMockExpressRes();
    mwPrev(req2, res2, () => {
      prevCalled = true;
    });
    assert.equal(prevCalled, true);
    assert.equal(req2.chaosWebhook.matchedKey, 'previous');

    // Reject wrong secret
    const mwBad = chaosForgeWebhookMiddleware({ secret: 'completely-wrong-secret' });
    const { res: resBad, state: stateBad } = createMockExpressRes();
    mwBad({ headers: delivery.headers, rawBody: delivery.rawBody }, resBad, () => {});
    assert.equal(stateBad.statusCode, 401);
    assert.equal(stateBad.body.code, 'WEBHOOK_SIGNATURE_INVALID');
  } finally {
    await localInst.close();
    await new Promise((resolve) => sinkServer.close(resolve));
  }
});

test('24. Formula-Safe UTF-8 BOM CSV exports verify raw wire bytes [0xEF,0xBB,0xBF], SDK BOM & formula neutralization', async () => {
  await engClient.createActionItem({
    serviceSlug: 'sandbox-simulator',
    severity: 'low',
    title: '=CMD|\' /C calc\'!A0',
    description: '+SUM(1,2) formula injection test',
  });

  const rawFindings = await rawFetch(baseUrl, '/api/v1/exports/findings.csv', {
    headers: { 'x-api-key': keys.admin },
  });
  assert.equal(rawFindings.status, 200);
  assert.deepEqual([...rawFindings.buf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
  assert.ok(rawFindings.text.includes(`"'=CMD|' /C calc'!A0"`));
  assert.ok(rawFindings.text.includes(`"'+SUM(1,2) formula injection test"`));

  // Verify SDK preserves leading UTF-8 BOM character (\uFEFF) across all 4 CSV exports
  for (const kind of ['gamedays', 'services', 'findings', 'audit']) {
    const csv = await adminClient.exportCsv(kind);
    assert.equal(csv.charCodeAt(0), 0xfeff, `SDK CSV export '${kind}' must preserve UTF-8 BOM`);
  }
});

test('25. Declarative ResilienceGameDay YAML Runbook export includes planSha256, guardrails & DORA controls', async () => {
  const gds = await sreClient.listGameDays({ serviceSlug: 'payments-ledger' });
  const gd1 = gds.gameDays.find((g) => g.status === 'completed');
  const yaml = await sreClient.getRunbookYaml(gd1.id);
  assert.ok(yaml.includes('apiVersion: chaosforge.io/v1'));
  assert.ok(yaml.includes('kind: ResilienceGameDay'));
  assert.ok(yaml.includes(gd1.planSha256));
  assert.ok(yaml.includes('DORA-ART26-TLPT'));
  assert.ok(yaml.includes('/api/v1/kill-switch'));
});

test('26. Printable A4 GameDay & Executive Resilience Pack HTML escape XSS and render Ed25519 seals', async () => {
  const xssTitle = 'XSS Test <script>alert("pwn")</script>';
  const gdXss = await engClient.createGameDay({
    serviceSlug: 'sandbox-simulator',
    title: xssTitle,
    faultType: 'latency_injection',
    injectedPct: 10,
    rollbackRunbook: '1. Clean rollback <img src=x onerror=alert(1)>.',
  });

  const gdHtml = await adminClient.getGameDayReportHtml(gdXss.gameDay.id);
  assert.ok(!gdHtml.includes('<script>alert("pwn")</script>'));
  assert.ok(gdHtml.includes('&lt;script&gt;alert(&quot;pwn&quot;)&lt;/script&gt;'));
  assert.ok(!gdHtml.includes('<img src=x onerror=alert(1)>'));

  const packHtml = await adminClient.getResiliencePackHtml();
  assert.ok(packHtml.includes('EXECUTIVE DORA / SOC2 RESILIENCE'));
  assert.ok(packHtml.includes('DORA-ART24'));
  assert.ok(!packHtml.includes('<script>alert("pwn")</script>'));
});

test('27. Tamper-Evident SHA-256 Audit Chain passes intact and detects mutation immediately', async () => {
  const intact = await adminClient.verifyAuditChain();
  assert.equal(intact.valid, true);
  assert.ok(intact.total >= 10);

  // Temporarily mutate an audit entry in memory and verify detection
  const entry = serverInst.store.state.auditLog[0];
  const origAction = entry.action;
  entry.action = 'TAMPERED_ACTION';

  const broken = await adminClient.verifyAuditChain();
  assert.equal(broken.valid, false);
  assert.equal(broken.brokenAt, 0);

  // Restore
  entry.action = origAction;
  const restored = await adminClient.verifyAuditChain();
  assert.equal(restored.valid, true);
});

test('28. Prototype pollution keys and malformed JSON payloads are safely rejected/sanitized', async () => {
  const badJson = await rawFetch(baseUrl, '/api/v1/services', {
    method: 'POST',
    headers: { 'x-api-key': keys.admin, 'Content-Type': 'application/json' },
    body: '{"name": "broken"',
  });
  assert.equal(badJson.status, 400);
  assert.equal(badJson.json.code, 'INVALID_JSON');

  const polluted = await rawFetch(baseUrl, '/api/v1/scenarios', {
    method: 'POST',
    headers: { 'x-api-key': keys.admin, 'Content-Type': 'application/json' },
    body: '{"name":"Safe Scenario","faultType":"cpu_stress","__proto__":{"polluted":true},"defaultParameters":{"constructor":{"prototype":{"evil":1}},"cores":2}}',
  });
  assert.equal(polluted.status, 201);
  assert.equal(({}).polluted, undefined);
  assert.equal(({}).evil, undefined);
  assert.equal(polluted.json.scenario.defaultParameters.cores, 2);
});

test('29. Live SSE Event Stream broadcasts real-time ChaosForge events', async () => {
  const controller = new AbortController();
  const res = await fetch(`${baseUrl}/api/v1/events/stream`, {
    headers: { 'x-api-key': keys.admin },
    signal: controller.signal,
  });
  assert.equal(res.status, 200);
  assert.ok((res.headers.get('content-type') || '').includes('text/event-stream'));

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  // Read initial 'connected' event
  const first = await reader.read();
  buffer += decoder.decode(first.value, { stream: true });
  assert.ok(buffer.includes('event: connected'));

  // Trigger a live event
  await adminClient.registerService({
    name: 'SSE Broadcast Service',
    slug: 'sse-broadcast-svc',
    tier: 'tier-2',
    environment: 'staging',
  });

  const second = await reader.read();
  buffer += decoder.decode(second.value, { stream: true });
  assert.ok(buffer.includes('event: service.registered'));
  assert.ok(buffer.includes('sse-broadcast-svc'));

  controller.abort();
});

test('30. Express requireResilienceCompliance middleware passes compliant service and blocks non-compliant with HTTP 451', async () => {
  const mw = requireResilienceCompliance(sreClient, { requireZeroCriticalFindings: true });

  // Compliant service -> calls next()
  let passedNext = false;
  const reqPass = { headers: { 'x-service-slug': 'payments-ledger' } };
  const { res: resPass } = createMockExpressRes();
  await mw(reqPass, resPass, () => {
    passedNext = true;
  });
  assert.equal(passedNext, true);
  assert.equal(reqPass.chaosCompliance.decision, 'PASS');

  // Non-compliant service -> HTTP 451
  let blockedNext = false;
  const reqBlock = { headers: { 'x-service-slug': 'checkout-gateway' } };
  const { res: resBlock, state: stateBlock } = createMockExpressRes();
  await mw(reqBlock, resBlock, () => {
    blockedNext = true;
  });
  assert.equal(blockedNext, false);
  assert.equal(stateBlock.statusCode, 451);
  assert.equal(stateBlock.body.code, 'RESILIENCE_COMPLIANCE_BLOCKED');
});

test('31. Official Async CLI (bin/chaosforge.js) enforces exit 0 / exit 2 across gates, runbooks & verify-cert', async () => {
  // resilience-gate PASS -> exit 0
  const passRes = await runCli([
    'resilience-gate',
    '--url',
    baseUrl,
    '--key',
    keys.sre_lead,
    '--service',
    'payments-ledger',
  ]);
  assert.equal(passRes.exitCode, 0);
  assert.equal(JSON.parse(passRes.stdout).decision, 'PASS');

  // resilience-gate BLOCKED -> exit 2
  const blockRes = await runCli([
    'resilience-gate',
    '--url',
    baseUrl,
    '--key',
    keys.sre_lead,
    '--service',
    'checkout-gateway',
  ]);
  assert.equal(blockRes.exitCode, 2);
  assert.equal(JSON.parse(blockRes.stdout).decision, 'BLOCKED');

  // verify-cert VALID -> exit 0
  const certs = await adminClient.listCertificates({ typ: 'CFGD1' });
  const validCert = certs.certificates[0];
  const verifyOk = await runCli([
    'verify-cert',
    '--token',
    validCert.token,
    '--jwks',
    `${baseUrl}/.well-known/jwks.json`,
    '--type',
    'CFGD1',
  ]);
  assert.equal(verifyOk.exitCode, 0);
  assert.equal(JSON.parse(verifyOk.stdout).valid, true);

  // verify-cert INVALID (wrong expected type) -> exit 2
  const verifyBad = await runCli([
    'verify-cert',
    '--token',
    validCert.token,
    '--jwks',
    `${baseUrl}/.well-known/jwks.json`,
    '--type',
    'CFAB1',
  ]);
  assert.equal(verifyBad.exitCode, 2);
  assert.equal(JSON.parse(verifyBad.stdout).valid, false);

  // export-runbook -> exit 0
  const gds = await sreClient.listGameDays({ serviceSlug: 'payments-ledger' });
  const runbookRes = await runCli([
    'export-runbook',
    '--url',
    baseUrl,
    '--key',
    keys.sre_lead,
    '--id',
    gds.gameDays[0].id,
  ]);
  assert.equal(runbookRes.exitCode, 0);
  assert.ok(runbookRes.stdout.includes('kind: ResilienceGameDay'));

  // status -> exit 0
  const statusRes = await runCli(['status', '--url', baseUrl, '--key', keys.admin]);
  assert.equal(statusRes.exitCode, 0);
  assert.equal(JSON.parse(statusRes.stdout).health.ok, true);
});

test('32. Atomic ChaosStore disk persistence round-trip preserves state and intact SHA-256 audit chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'chaosforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  try {
    const inst = createChaosForgeServer({ port: 0, dataFile, seedDemo: true });
    assert.ok(fs.existsSync(dataFile));
    const origCount = inst.store.state.auditLog.length;

    const reloaded = new ChaosStore(dataFile);
    assert.equal(reloaded.state.services.length, 4);
    assert.equal(reloaded.state.gameDays.length, 3);
    assert.equal(reloaded.state.auditLog.length, origCount);
    assert.equal(reloaded.verifyAuditChain().valid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('33. Official SDK offline verifiers reject tampered tokens and mismatched certificate types', async () => {
  const certs = await adminClient.listCertificates({ typ: 'CFGD1' });
  const token = certs.certificates[0].token;
  const jwks = await adminClient.getJwks();

  const ok = verifyChaosCertificate(token, jwks, { expectedType: 'CFGD1' });
  assert.equal(ok.valid, true);

  const wrongType = verifyAbortCert(token, jwks);
  assert.equal(wrongType.valid, false);
  assert.equal(wrongType.code, 'CERT_TYPE_MISMATCH');

  const parts = token.split('.');
  const tamperedSig = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA`;
  const badSig = verifyChaosCertificate(tamperedSig, jwks);
  assert.equal(badSig.valid, false);
  assert.equal(badSig.code, 'INVALID_SIGNATURE');
});

test('34. Strict CSP hygiene (zero inline scripts/handlers/styles) & 100% UI-to-API route parity', async () => {
  const indexRes = await rawFetch(baseUrl, '/');
  assert.equal(indexRes.status, 200);
  assert.equal(indexRes.headers.get('content-security-policy'), STRICT_CSP);

  const portalRes = await rawFetch(baseUrl, '/portal');
  assert.equal(portalRes.status, 200);
  assert.equal(portalRes.headers.get('content-security-policy'), STRICT_CSP);

  const cssRes = await rawFetch(baseUrl, '/styles.css');
  assert.equal(cssRes.status, 200);

  const appJsRes = await rawFetch(baseUrl, '/app.js');
  assert.equal(appJsRes.status, 200);

  const portalJsRes = await rawFetch(baseUrl, '/portal.js');
  assert.equal(portalJsRes.status, 200);

  // Enforce strict CSP hygiene across HTML files (zero inline script bodies, zero on* handlers, zero style="...")
  for (const [label, html] of [
    ['index.html', indexRes.text],
    ['portal.html', portalRes.text],
  ]) {
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), `${label} must not contain inline <script>`);
    assert.ok(!/\son[a-z]+\s*=/i.test(html), `${label} must not contain inline on* event handlers`);
    assert.ok(!/\sstyle\s*=/i.test(html), `${label} must not contain inline style="..." attributes`);
  }

  // Enforce zero inline handlers or innerHTML in app.js / portal.js
  for (const [label, js] of [
    ['app.js', appJsRes.text],
    ['portal.js', portalJsRes.text],
  ]) {
    assert.ok(!/\.innerHTML\s*=/.test(js), `${label} must not use innerHTML`);
    assert.ok(!/\sonclick\s*=/.test(js), `${label} must not inject inline onclick handlers`);
  }

  // Verify every static /api/v1/... path referenced by app.js, portal.js, and widget.js exists in src/server.js
  const serverSource = fs.readFileSync(path.join(ROOT_DIR, 'src', 'server.js'), 'utf8');
  const widgetJsRes = await rawFetch(baseUrl, '/widget.js');
  const combinedUi = `${appJsRes.text}\n${portalJsRes.text}\n${widgetJsRes.text}`;
  const staticApiMatches = combinedUi.match(/['"](\/api\/v1\/[a-z0-9/_.-]+)['"]/gi) || [];
  assert.ok(staticApiMatches.length >= 15);
  for (const literal of staticApiMatches) {
    const route = literal.slice(1, -1);
    assert.ok(
      serverSource.includes(route),
      `UI route "${route}" must exist in src/server.js`
    );
  }
});
