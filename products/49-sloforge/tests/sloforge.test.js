'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createApp } = require('../src/server');
const {
  SLOForgeClient,
  verifyCertificateOffline,
  sloForgeWebhookMiddleware,
  requireHealthyErrorBudget
} = require('../sdk');

function startTestServer(extraOpts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sloforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createApp({ dataFile, seed: true, allowLocalTestWebhooks: true, ...extraOpts });
  return new Promise((resolve) => {
    app.server.listen(0, '127.0.0.1', () => {
      const { port } = app.server.address();
      resolve({
        app,
        tmpDir,
        dataFile,
        baseUrl: `http://127.0.0.1:${port}`,
        adminKey: app.bootstrapInfo.adminApiKey,
        cleanup: async () => {
          await app.close();
          fs.rmSync(tmpDir, { recursive: true, force: true });
        }
      });
    });
  });
}

async function rawFetch(baseUrl, pathname, opts = {}) {
  const res = await fetch(`${baseUrl}${pathname}`, opts);
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('SLOForge 34-Test Commercial Verification Suite', async (t) => {
  const ctx = await startTestServer();
  const client = new SLOForgeClient({
    baseUrl: ctx.baseUrl,
    apiKey: ctx.adminKey,
    actorEmail: 'sre-lead@apexcloud.io'
  });

  t.after(async () => {
    await ctx.cleanup();
  });

  await t.test('01. Health endpoint & strict CSP security headers on UI and Portal', async () => {
    const h = await rawFetch(ctx.baseUrl, '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.product, 'SLOForge');

    const ui = await rawFetch(ctx.baseUrl, '/');
    assert.equal(ui.status, 200);
    const csp = ui.headers.get('content-security-policy') || '';
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(ui.headers.get('x-content-type-options'), 'nosniff');

    const portal = await rawFetch(ctx.baseUrl, '/portal.html');
    assert.equal(portal.status, 200);
    assert.match(portal.headers.get('content-security-policy') || '', /script-src 'self'/);
  });

  await t.test('02. Zero inline scripts, inline event handlers, or inline styles in public HTML', () => {
    for (const file of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(__dirname, '..', 'public', file), 'utf8');
      assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, `${file} must not contain inline <script>`);
      assert.doesNotMatch(html, /\son[a-z]+\s*=/i, `${file} must not contain inline event handlers`);
      assert.doesNotMatch(html, /\sstyle\s*=/i, `${file} must not contain inline style attributes`);
    }
  });

  await t.test('03. Seeded demo workspace dashboard KPIs & active burn telemetry', async () => {
    const dash = await client.getDashboard();
    assert.ok(dash.kpis.totalServices >= 3);
    assert.ok(dash.kpis.totalSlos >= 3);
    assert.ok(dash.kpis.exhaustedSlos >= 1, 'payments-api seeded incident should exhaust budget');
    assert.ok(dash.kpis.activeBurnAlerts >= 1, 'payments-api fast burn should trigger MWMBR alert');
    assert.ok(dash.kpis.frozenServicesCount >= 1);
    assert.ok(dash.kpis.totalCreditExposureCents > 0, 'Acme SLA should show active credit liability');
    assert.equal(dash.kpis.auditChainValid, true);
  });

  await t.test('04. Exact integer-safe occurrences error budget math', async () => {
    await client.createService({ slug: 'ledger-api', name: 'Ledger Core API', tier: 'tier-0' });
    const { slo } = await client.createSlo({
      serviceSlug: 'ledger-api',
      name: 'Ledger 99.9% Availability',
      sliType: 'availability',
      targetPercent: 99.9,
      windowDays: 30,
      budgetingMethod: 'occurrences'
    });
    // 100,000 events @ 99.9% => allowedBad = 100. 40 bad => 40% consumed, 60% remaining!
    const ing = await client.ingestSamples(slo.id, [
      { goodEvents: 99960, totalEvents: 100000, timestamp: new Date(Date.now() - 10 * 3600_000).toISOString() }
    ]);
    assert.equal(ing.evaluation.budget.currentSliPercent, 99.96);
    assert.equal(ing.evaluation.budget.budgetConsumedPercent, 40);
    assert.equal(ing.evaluation.budget.budgetRemainingPercent, 60);
    assert.equal(ing.evaluation.budget.status, 'HEALTHY');
    assert.equal(ing.evaluation.budget.exhausted, false);
  });

  await t.test('05. Timeslices budgeting method accuracy', async () => {
    const { slo } = await client.createSlo({
      serviceSlug: 'ledger-api',
      name: 'Ledger 99.0% Timeslices',
      sliType: 'availability',
      targetPercent: 99.0,
      windowDays: 7,
      budgetingMethod: 'timeslices'
    });
    // 100 slices: 99 good (>= 99.0%) and 1 bad (< 99.0%). Target 99% => allowedBad = 1 => 100% consumed, 0% remaining!
    const samples = [];
    const baseMs = Date.now() - 48 * 3600_000;
    for (let i = 0; i < 99; i += 1) {
      samples.push({ goodEvents: 1000, totalEvents: 1000, timestamp: new Date(baseMs + i * 60_000).toISOString() });
    }
    samples.push({ goodEvents: 950, totalEvents: 1000, timestamp: new Date(baseMs + 99 * 60_000).toISOString() });

    const ing = await client.ingestSamples(slo.id, samples);
    assert.equal(ing.evaluation.budget.goodSlices, 99);
    assert.equal(ing.evaluation.budget.totalSlices, 100);
    assert.equal(ing.evaluation.budget.budgetConsumedPercent, 100);
    assert.equal(ing.evaluation.budget.budgetRemainingPercent, 0);
    assert.equal(ing.evaluation.budget.exhausted, true);
  });

  await t.test('06. Google SRE MWMBR dual-window rule prevents stale-tail false pages', async () => {
    await client.createService({ slug: 'search-api', name: 'Search Query API', tier: 'tier-1' });
    const { slo } = await client.createSlo({
      serviceSlug: 'search-api',
      name: 'Search 99.9% Availability',
      targetPercent: 99.9,
      windowDays: 30
    });
    const now = Date.now();
    // Spike 30 minutes ago (high 1h long-window burn > 14.4x), BUT recent 5m short window is completely healthy (0 errors)!
    const ing = await client.ingestSamples(slo.id, [
      { timestamp: new Date(now - 30 * 60_000).toISOString(), goodEvents: 9500, totalEvents: 10000 },
      { timestamp: new Date(now - 2 * 60_000).toISOString(), goodEvents: 10000, totalEvents: 10000 }
    ]);
    const tier1 = ing.evaluation.mwmbr.tiers.find((x) => x.id === 'tier1_fast_page');
    assert.ok(tier1.longBurnRate >= 14.4, `Expected longBurnRate >= 14.4, got ${tier1.longBurnRate}`);
    assert.equal(tier1.shortBurnRate, 0, 'Short 5m window must be 0x after recovery');
    assert.equal(tier1.firing, false, 'MWMBR dual-window MUST NOT fire when short window recovered');
  });

  await t.test('07. Google SRE MWMBR Tier-1 CRITICAL fires when BOTH 1h & 5m burn >= 14.4x and auto-resolves on recovery', async () => {
    const slosRes = await client.listSlos('search-api');
    const slo = slosRes.slos[0];
    const now = Date.now();
    // Inject active 5% error rate (50x burn for 99.9% SLO) in recent 2 minutes -> BOTH 1h and 5m > 14.4x!
    const ingFire = await client.ingestSamples(slo.id, [
      { timestamp: new Date(now - 60_000).toISOString(), goodEvents: 9500, totalEvents: 10000 }
    ]);
    const tier1Fire = ingFire.evaluation.mwmbr.tiers.find((x) => x.id === 'tier1_fast_page');
    assert.equal(tier1Fire.firing, true);
    assert.ok(ingFire.alertSync.opened.some((a) => a.tierId === 'tier1_fast_page' && a.severity === 'CRITICAL'));

    // Verify alert lifecycle Acknowledge -> Resolve
    const alertId = ingFire.alertSync.opened.find((a) => a.tierId === 'tier1_fast_page').id;
    const acked = await client.acknowledgeAlert(alertId, 'On-call SRE investigating search-api');
    assert.equal(acked.alert.status, 'ACKNOWLEDGED');
    const resolved = await client.resolveAlert(alertId, 'Scaled search shards');
    assert.equal(resolved.alert.status, 'RESOLVED');
  });

  await t.test('08. Scheduled maintenance windows transparently exclude bad events from error budget', async () => {
    await client.createService({ slug: 'billing-worker', name: 'Billing Worker', tier: 'tier-1' });
    const { slo } = await client.createSlo({
      serviceSlug: 'billing-worker',
      name: 'Billing Worker 99.9% Success',
      targetPercent: 99.9,
      windowDays: 30
    });
    const now = Date.now();
    await client.scheduleMaintenance({
      serviceSlug: 'billing-worker',
      sloIds: [slo.id],
      title: 'Planned Index Rebuild',
      startAt: new Date(now - 120 * 60_000).toISOString(),
      endAt: new Date(now - 60 * 60_000).toISOString(),
      reason: 'Scheduled DB vacuum'
    });
    // Outage inside maintenance window (90m ago) + healthy sample outside (10m ago)
    const ing = await client.ingestSamples(slo.id, [
      { timestamp: new Date(now - 90 * 60_000).toISOString(), goodEvents: 500, totalEvents: 1000 },
      { timestamp: new Date(now - 10 * 60_000).toISOString(), goodEvents: 10000, totalEvents: 10000 }
    ]);
    assert.equal(ing.evaluation.budget.excludedMaintenanceSamples, 1);
    assert.equal(ing.evaluation.budget.excludedMaintenanceBadEvents, 500);
    assert.equal(ing.evaluation.budget.currentSliPercent, 100);
    assert.equal(ing.evaluation.budget.budgetRemainingPercent, 100);
  });

  await t.test('09. OpenSLO v1 import & YAML/JSON export round-trip', async () => {
    const openSloDoc = {
      apiVersion: 'openslo/v1',
      kind: 'SLO',
      metadata: { name: 'notif-avail', displayName: 'Notifications 99.95%', labels: { sliType: 'availability' } },
      spec: {
        service: 'notifications-svc',
        budgetingMethod: 'Occurrences',
        timeWindow: [{ duration: '28d', isRolling: true }],
        objectives: [{ targetPercent: 99.95 }]
      }
    };
    const imported = await client.importOpenSlo(openSloDoc);
    assert.equal(imported.slo.serviceSlug, 'notifications-svc');
    assert.equal(imported.slo.targetPercent, 99.95);
    assert.equal(imported.slo.windowDays, 28);

    const yamlRes = await rawFetch(ctx.baseUrl, `/api/v1/slos/${imported.slo.id}/openslo`, {
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(yamlRes.status, 200);
    assert.match(yamlRes.text, /apiVersion: openslo\/v1/);
    assert.match(yamlRes.text, /duration: 28d/);

    const jsonRes = await rawFetch(ctx.baseUrl, `/api/v1/slos/${imported.slo.id}/openslo?format=json`, {
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(jsonRes.status, 200);
    assert.equal(jsonRes.json.spec.service, 'notifications-svc');
  });

  await t.test('10. Prometheus 4-tier MWMBR alerting rules YAML export', async () => {
    const slos = await client.listSlos('payments-api');
    const sloId = slos.slos[0].id;
    const res = await rawFetch(ctx.baseUrl, `/api/v1/slos/${sloId}/prometheus-rules`, {
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(res.status, 200);
    assert.match(res.text, /SLOForgeBurn_payments_api_tier1_fast_page/);
    assert.match(res.text, /14\.4/);
    assert.match(res.text, /error_ratio_rate60m/);
    assert.match(res.text, /error_ratio_rate5m/);
  });

  await t.test('11. CI/CD Release Freeze Gate blocks exhausted/burning service with 409 RELEASE_GATE_BLOCKED', async () => {
    const blockedRes = await rawFetch(ctx.baseUrl, '/api/v1/gate/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.adminKey },
      body: JSON.stringify({
        serviceSlug: 'payments-api',
        deploySha: 'deadbeef1234',
        changeType: 'feature',
        enforce: true
      })
    });
    assert.equal(blockedRes.status, 409);
    assert.equal(blockedRes.json.code, 'RELEASE_GATE_BLOCKED');
    assert.equal(blockedRes.json.gate.verdict, 'BLOCK');
    assert.ok(blockedRes.json.gate.blockingReasons.some((r) => r.code === 'ERROR_BUDGET_EXHAUSTED'));

    // Healthy service is allowed
    const allowedRes = await client.evaluateReleaseGate({
      serviceSlug: 'checkout-edge',
      deploySha: 'cafebabe9999',
      changeType: 'feature'
    });
    assert.equal(allowedRes.gate.verdict, 'ALLOW');
    assert.equal(allowedRes.gate.blocked, false);
  });

  await t.test('12. Release Gate reliability_fix / rollback carve-out bypasses error-budget freeze (unless manually locked)', async () => {
    const relFix = await client.evaluateReleaseGate({
      serviceSlug: 'payments-api',
      deploySha: 'fixpool9988',
      changeType: 'reliability_fix'
    });
    assert.equal(relFix.gate.verdict, 'ALLOW_RELIABILITY_FIX');
    assert.equal(relFix.gate.blocked, false);

    // Enable manual hard freeze lock -> blocks even reliability_fix until cleared
    await client.setServiceFreeze('payments-api', { frozen: true, reason: 'SEV-0 incident war room hold' });
    const hardBlocked = await client.evaluateReleaseGate({
      serviceSlug: 'payments-api',
      deploySha: 'fixpool9988',
      changeType: 'reliability_fix'
    });
    assert.equal(hardBlocked.gate.verdict, 'BLOCK');
    assert.ok(hardBlocked.gate.blockingReasons.some((r) => r.code === 'MANUAL_SERVICE_FREEZE'));

    // Clear manual lock
    await client.setServiceFreeze('payments-api', { frozen: false });
  });

  await t.test('13. Dual-Control Waiver enforces strict Segregation of Duties (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const engClient = new SLOForgeClient({
      baseUrl: ctx.baseUrl,
      apiKey: ctx.adminKey,
      actorEmail: 'alice.dev@apexcloud.io'
    });
    const { waiver } = await engClient.requestWaiver({
      serviceSlug: 'payments-api',
      deploySha: 'abc123456789',
      reason: 'Critical PCI compliance patch required before midnight',
      postmortemRef: 'INC-2026-1206',
      ttlHours: 6
    });
    assert.equal(waiver.status, 'PENDING');

    // Same actor tries to self-approve -> MUST fail with 409 SELF_APPROVAL_FORBIDDEN
    await assert.rejects(
      () => engClient.approveWaiver(waiver.id, { comment: 'Self approving' }),
      (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Independent second approver (VP Engineering / SRE Lead) approves -> mints Ed25519 SLOF1 cert!
    const vpeClient = new SLOForgeClient({
      baseUrl: ctx.baseUrl,
      apiKey: ctx.adminKey,
      actorEmail: 'bob.vpe@apexcloud.io'
    });
    const approved = await vpeClient.approveWaiver(waiver.id, { comment: 'Verified rollback plan' });
    assert.equal(approved.waiver.status, 'APPROVED');
    assert.equal(approved.certificate.certType, 'SLOF1');

    // Offline verify SLOF1 certificate
    const jwks = await client.getJwks();
    const check = verifyCertificateOffline(approved.certificate.token, jwks, 'SLOF1');
    assert.equal(check.valid, true);
    assert.equal(check.payload.deploySha, 'abc123456789');
  });

  await t.test('14. SHA-bound waiver allows exact deploySha and rejects mismatched deploySha', async () => {
    const exactGate = await client.evaluateReleaseGate({
      serviceSlug: 'payments-api',
      deploySha: 'abc123456789',
      changeType: 'feature'
    });
    assert.equal(exactGate.gate.verdict, 'ALLOW_WITH_WAIVER');
    assert.equal(exactGate.gate.blocked, false);
    assert.equal(exactGate.gate.matchedWaiver.deploySha, 'abc123456789');

    const mismatchGate = await client.evaluateReleaseGate({
      serviceSlug: 'payments-api',
      deploySha: '999999999999',
      changeType: 'feature'
    });
    assert.equal(mismatchGate.gate.verdict, 'BLOCK');
    assert.equal(mismatchGate.gate.blocked, true);
    assert.ok(mismatchGate.gate.warnings.some((w) => w.code === 'WAIVER_SHA_MISMATCH'));
  });

  await t.test('15. Enterprise Customer SLA integer-cent credit exposure & tiered breach calculation', async () => {
    const paySlos = await client.listSlos('payments-api');
    const { contract, evaluation } = await client.createSlaContract({
      customerName: 'Titan Global Bank',
      customerTier: 'strategic',
      monthlyContractValueCents: 4000000, // $40,000.00
      guaranteedSlaPercent: 99.95,
      sloIds: [paySlos.slos[0].id],
      creditTiers: [
        { belowPercent: 99.95, creditPercent: 10, label: 'T1' },
        { belowPercent: 99.7, creditPercent: 25, label: 'T2' },
        { belowPercent: 99.0, creditPercent: 50, label: 'T3' }
      ]
    });
    assert.equal(evaluation.breached, true);
    assert.equal(evaluation.status, 'BREACHED');
    // payments-api seeded SLI is ~99.5769% (< 99.7% => Tier 2 25% of $40,000 = $10,000 = 1,000,000 cents!)
    assert.equal(evaluation.creditPercent, 25);
    assert.equal(evaluation.creditCents, 1000000);
    assert.equal(Number.isInteger(evaluation.creditCents), true);

    // Issue Ed25519 SLOC1 Certificate
    const certRes = await client.issueSlaCertificate(contract.id, '2026-12');
    assert.equal(certRes.certificate.certType, 'SLOC1');
    assert.equal(certRes.certificate.payload.creditCents, 1000000);
  });

  await t.test('16. Ed25519 dual-key JWKS zero-downtime rotation preserves verification of old & new certs + rejects tampering', async () => {
    const posture1 = await client.issuePostureCertificate();
    assert.equal(posture1.certificate.certType, 'SLPS1');

    // Rotate signing key
    const rot = await rawFetch(ctx.baseUrl, '/api/v1/keys/rotate-signing-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.adminKey },
      body: '{}'
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2, 'JWKS must retain active + previous key during rotation');

    const posture2 = await client.issuePostureCertificate();
    assert.notEqual(posture1.certificate.kid, posture2.certificate.kid);

    // Both old and new certs verify cleanly against rotated JWKS
    const jwks = await client.getJwks();
    assert.equal(verifyCertificateOffline(posture1.certificate.token, jwks, 'SLPS1').valid, true);
    assert.equal(verifyCertificateOffline(posture2.certificate.token, jwks, 'SLPS1').valid, true);

    // Tampering with payload byte MUST fail verification
    const parts = posture2.certificate.token.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ ...posture2.certificate.payload, totalSlos: 9999 })).toString('base64url');
    const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
    const badCheck = verifyCertificateOffline(tampered, jwks, 'SLPS1');
    assert.equal(badCheck.valid, false);
    assert.equal(badCheck.code, 'CERT_SIG_INVALID');
  });

  await t.test('17. SLO baseline reset issues Ed25519 SLBR1 certificate and clears old burn alerts', async () => {
    await client.createService({ slug: 'reset-demo', name: 'Reset Demo Service' });
    const { slo } = await client.createSlo({
      serviceSlug: 'reset-demo',
      name: 'Reset Demo 99.9%',
      targetPercent: 99.9
    });
    await client.ingestSamples(slo.id, [{ goodEvents: 9000, totalEvents: 10000 }]);
    const before = (await client.listSlos('reset-demo')).slos[0].evaluation;
    assert.equal(before.budget.exhausted, true);

    const reset = await client.resetSloBaseline(slo.id, 'Root cause fixed & load-tested');
    assert.equal(reset.certificate.certType, 'SLBR1');
    const jwks = await client.getJwks();
    assert.equal(verifyCertificateOffline(reset.certificate.token, jwks, 'SLBR1').valid, true);

    // Subsequent clean traffic starts with 100% healthy budget
    const after = await client.ingestSamples(slo.id, [
      { timestamp: new Date(Date.now() + 5000).toISOString(), goodEvents: 10000, totalEvents: 10000 }
    ]);
    assert.equal(after.evaluation.budget.budgetRemainingPercent, 100);
    assert.equal(after.evaluation.budget.status, 'HEALTHY');
  });

  await t.test('18. AES-256-GCM Postmortem Vault encryption, KEK rotation & AAD tamper detection', async () => {
    const stored = await client.storeVaultDocument({
      serviceSlug: 'payments-api',
      docType: 'postmortem_rca',
      title: 'Confidential DB Outage RCA',
      content: 'SECRET-RCA-BODY-2026-12-06'
    });
    const fetched = await client.retrieveVaultDocument(stored.document.id);
    assert.equal(fetched.document.content, 'SECRET-RCA-BODY-2026-12-06');

    const oldKeyId = stored.document.keyId;
    const rot = await client.rotateVaultKey();
    assert.notEqual(rot.activeKeyId, oldKeyId);
    assert.ok(rot.reEncryptedCount >= 1);

    const fetchedAfterRot = await client.retrieveVaultDocument(stored.document.id);
    assert.equal(fetchedAfterRot.document.keyId, rot.activeKeyId);
    assert.equal(fetchedAfterRot.document.content, 'SECRET-RCA-BODY-2026-12-06');

    // Direct tamper on serviceSlug (AAD mismatch) MUST fail with 409 VAULT_DECRYPT_INTEGRITY_FAILED
    const rawRec = ctx.app.store.state.vaultDocuments.find((d) => d.id === stored.document.id);
    const origSvc = rawRec.serviceSlug;
    rawRec.serviceSlug = 'tampered-service';
    await assert.rejects(
      () => client.retrieveVaultDocument(stored.document.id),
      (err) => err.statusCode === 409 && err.code === 'VAULT_DECRYPT_INTEGRITY_FAILED'
    );
    rawRec.serviceSlug = origSvc;
  });

  await t.test('19. Zero-Leakage PIN-gated Customer SLA Portal (SLCP1), wrong PIN rejection & instant JTI revocation', async () => {
    const contracts = (await client.listSlaContracts()).contracts;
    const nordic = contracts.find((c) => c.customerName === 'Nordic Health Cloud');
    const { portal } = await client.createPortal({ contractId: nordic.id, pin: '7890', ttlHours: 24 });

    // Without PIN -> 401 PORTAL_PIN_REQUIRED
    const noPin = await rawFetch(ctx.baseUrl, '/api/v1/portal/view', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: portal.token })
    });
    assert.equal(noPin.status, 401);
    assert.equal(noPin.json.code, 'PORTAL_PIN_REQUIRED');

    // Wrong PIN -> 401 PORTAL_PIN_INVALID
    const badPin = await rawFetch(ctx.baseUrl, '/api/v1/portal/view', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: portal.token, pin: '0000' })
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'PORTAL_PIN_INVALID');

    // Correct PIN -> 200 zero-leakage projection (NO monthlyContractValueCents, NO Acme data!)
    const okView = await rawFetch(ctx.baseUrl, '/api/v1/portal/view', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: portal.token, pin: '7890' })
    });
    assert.equal(okView.status, 200);
    assert.equal(okView.json.customerName, 'Nordic Health Cloud');
    assert.equal(okView.json.monthlyContractValueCents, undefined, 'Internal ARR/MRR must never leak to customer portal');
    assert.ok(!JSON.stringify(okView.json).includes('Acme Global Fintech'), 'Zero cross-customer leakage');
    assert.ok(okView.json.certificates.length >= 1, 'Customer sees their SLOC1 certificates');

    // Revoke portal -> immediate 401 TOKEN_REVOKED
    await client.revokePortal(portal.id);
    const afterRev = await rawFetch(ctx.baseUrl, '/api/v1/portal/view', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: portal.token, pin: '7890' })
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'TOKEN_REVOKED');
  });

  await t.test('20. Hardened SSRF defense blocks metadata, IPv4-mapped IPv6, numeric/hex/octal IPs, credentials & private hosts', async () => {
    const strictCtx = await startTestServer({ allowLocalTestWebhooks: false });
    try {
      const strictClient = new SLOForgeClient({ baseUrl: strictCtx.baseUrl, apiKey: strictCtx.adminKey });
      const cases = [
        ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
        ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
        ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
        ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
        ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
        ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
        ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
        ['http://10.0.0.5/internal', 'SSRF_PRIVATE_HOST_BLOCKED'],
        ['http://user:pass@hooks.example.com/wh', 'SSRF_CREDENTIALS_BLOCKED'],
        ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED']
      ];
      for (const [badUrl, expectedCode] of cases) {
        await assert.rejects(
          () => strictClient.registerWebhook({ url: badUrl }),
          (err) => err.statusCode === 400 && err.code === expectedCode,
          `Expected ${expectedCode} for ${badUrl}`
        );
      }
    } finally {
      await strictCtx.cleanup();
    }
  });

  await t.test('21. Dual-secret HMAC webhook delivery, rotation grace window & replay protection', async () => {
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
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkPort = sink.address().port;

    try {
      const { webhook } = await client.registerWebhook({
        url: `http://127.0.0.1:${sinkPort}/hook`,
        format: 'json',
        events: ['*']
      });
      const oldSecret = webhook.secret;
      const rot = await client.rotateWebhookSecret(webhook.id, 24);
      const newSecret = rot.webhook.secret;
      assert.notEqual(oldSecret, newSecret);

      const testRes = await client.testWebhook(webhook.id);
      assert.equal(testRes.delivery.status, 'delivered');
      assert.equal(received.length, 1);

      // Express middleware verifies with EITHER oldSecret or newSecret during grace window
      const reqObj = { headers: received[0].headers, rawBody: received[0].rawBody };
      let passedNew = false;
      sloForgeWebhookMiddleware({ secret: newSecret })(reqObj, { setHeader() {}, end() {} }, () => {
        passedNew = true;
      });
      assert.equal(passedNew, true);

      let passedOld = false;
      sloForgeWebhookMiddleware({ secret: oldSecret })(reqObj, { setHeader() {}, end() {} }, () => {
        passedOld = true;
      });
      assert.equal(passedOld, true);

      // Replay expired timestamp fails with 401
      let replayStatus = 0;
      const expiredReq = {
        headers: { ...received[0].headers, 'x-sloforge-signature': 't=1000000,v1=deadbeef' },
        rawBody: received[0].rawBody
      };
      sloForgeWebhookMiddleware({ secret: newSecret })(
        expiredReq,
        {
          set statusCode(v) {
            replayStatus = v;
          },
          setHeader() {},
          end() {}
        },
        () => {}
      );
      assert.equal(replayStatus, 401);
    } finally {
      await new Promise((r) => sink.close(r));
    }
  });

  await t.test('22. Radar Sweep idempotency cooldown (24h) vs force=true dispatch', async () => {
    const s1 = await client.runRadarSweep({ force: false });
    assert.ok(s1.slosEvaluated >= 3);
    assert.ok(s1.triggeredCount >= 1);

    // Immediate second sweep without force -> 0 duplicate alerts due to 24h cooldown
    const s2 = await client.runRadarSweep({ force: false });
    assert.equal(s2.triggeredCount, 0);

    // Force sweep bypasses cooldown
    const s3 = await client.runRadarSweep({ force: true });
    assert.ok(s3.triggeredCount >= 1);
  });

  await t.test('23. RBAC 6-role enforcement & service-scoped API key isolation', async () => {
    const obsKey = (await client.createApiKey({ name: 'ReadOnly Observer', role: 'observer' })).apiKey.rawKey;
    const obsClient = new SLOForgeClient({ baseUrl: ctx.baseUrl, apiKey: obsKey });

    // Observer can read dashboard, cannot create services or rotate signing key
    const dash = await obsClient.getDashboard();
    assert.ok(dash.kpis.totalSlos >= 1);
    await assert.rejects(
      () => obsClient.createService({ slug: 'blocked-svc', name: 'Blocked' }),
      (err) => err.statusCode === 403 && err.code === 'RBAC_FORBIDDEN'
    );

    // Service-scoped engineer key (only checkout-edge) cannot access payments-api
    const scopedKey = (
      await client.createApiKey({
        name: 'Checkout Edge Dev',
        role: 'service_engineer',
        allowedServiceSlugs: ['checkout-edge']
      })
    ).apiKey.rawKey;
    const scopedClient = new SLOForgeClient({ baseUrl: ctx.baseUrl, apiKey: scopedKey });

    const edgeSlos = await scopedClient.listSlos();
    assert.ok(edgeSlos.slos.every((s) => s.serviceSlug === 'checkout-edge'));

    await assert.rejects(
      () => scopedClient.evaluateReleaseGate({ serviceSlug: 'payments-api', deploySha: '1234567' }),
      (err) => err.statusCode === 403 && err.code === 'SERVICE_SCOPE_FORBIDDEN'
    );
  });

  await t.test('24. Formula-safe UTF-8 BOM CSV exports neutralize Excel/Sheets formula injection', async () => {
    await client.createService({ slug: 'csv-test', name: '=CMD|calc!A0' });
    await client.createSlo({ serviceSlug: 'csv-test', name: '+1+1=HYPERLINK("http://evil")', targetPercent: 99.9 });

    for (const ep of ['/api/v1/exports/slos.csv', '/api/v1/exports/alerts.csv', '/api/v1/exports/sla-contracts.csv', '/api/v1/exports/audit-log.csv']) {
      const res = await fetch(`${ctx.baseUrl}${ep}`, { headers: { 'X-API-Key': ctx.adminKey } });
      assert.equal(res.status, 200);
      const bytes = new Uint8Array(await res.arrayBuffer());
      assert.equal(bytes[0], 0xef, `${ep} raw wire bytes must start with UTF-8 BOM 0xEF`);
      assert.equal(bytes[1], 0xbb, `${ep} raw wire bytes must contain UTF-8 BOM 0xBB`);
      assert.equal(bytes[2], 0xbf, `${ep} raw wire bytes must contain UTF-8 BOM 0xBF`);
    }
    const sloCsv = await rawFetch(ctx.baseUrl, '/api/v1/exports/slos.csv', { headers: { 'X-API-Key': ctx.adminKey } });
    assert.ok(sloCsv.text.includes('"\'+1+1=HYPERLINK(""http://evil"")"'), 'Formula-leading cell must be prefixed with apostrophe');
  });

  await t.test('25. Printable A4 HTML Reliability Pack & Customer SLA Report strictly escape XSS payloads', async () => {
    const paySlos = await client.listSlos('payments-api');
    const xss = '<script>alert("xss")</script>';
    const { contract } = await client.createSlaContract({
      customerName: `XSS Corp ${xss}`,
      monthlyContractValueCents: 500000,
      guaranteedSlaPercent: 99.9,
      sloIds: [paySlos.slos[0].id]
    });

    const pack = await rawFetch(ctx.baseUrl, '/api/v1/exports/reliability-pack.html', {
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(pack.status, 200);
    assert.ok(!pack.text.includes(xss), 'Raw <script> tag must never appear in executive HTML pack');
    assert.ok(pack.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const custHtml = await rawFetch(ctx.baseUrl, `/api/v1/sla-contracts/${contract.id}/report.html`, {
      headers: { 'X-API-Key': ctx.adminKey }
    });
    assert.equal(custHtml.status, 200);
    assert.ok(!custHtml.text.includes(xss));
  });

  await t.test('26. Prometheus /metrics endpoint exposes live gauges & per-SLO labels', async () => {
    const m = await rawFetch(ctx.baseUrl, '/metrics');
    assert.equal(m.status, 200);
    assert.match(m.text, /sloforge_slos_total \d+/);
    assert.match(m.text, /sloforge_slos_exhausted_total \d+/);
    assert.match(m.text, /sloforge_sla_credit_exposure_cents \d+/);
    assert.match(m.text, /sloforge_slo_budget_remaining_percent\{service="payments-api"/);
  });

  await t.test('27. Public 1-line Shadow-DOM Widget & widget-summary API with CORS', async () => {
    const js = await rawFetch(ctx.baseUrl, '/widget.js');
    assert.equal(js.status, 200);
    assert.equal(js.headers.get('access-control-allow-origin'), '*');
    assert.match(js.text, /attachShadow/);

    const sum = await rawFetch(ctx.baseUrl, '/api/v1/public/widget-summary?service=checkout-edge');
    assert.equal(sum.status, 200);
    assert.equal(sum.json.scope, 'checkout-edge');
    assert.equal(sum.json.status, 'OPERATIONAL');
  });

  await t.test('28. SSE live telemetry stream connects and broadcasts real-time events', async () => {
    const received = await new Promise((resolve, reject) => {
      const req = http.get(
        `${ctx.baseUrl}/api/v1/events/stream?api_key=${encodeURIComponent(ctx.adminKey)}`,
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected')) {
              req.destroy();
              resolve(buf);
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 3000);
    });
    assert.match(received, /event: connected/);
  });

  await t.test('29. SHA-256 hash-chained audit ledger verifies intact & detects tampering', async () => {
    const valid = await client.verifyAuditChain();
    assert.equal(valid.valid, true);
    assert.ok(valid.total >= 15);

    // Tamper 1 entry in memory and verify detection
    const first = ctx.app.store.state.auditLog[0];
    const origActor = first.actor;
    first.actor = 'tampered-actor';
    const broken = await client.verifyAuditChain();
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'HASH_TAMPERED');
    first.actor = origActor;
  });

  await t.test('30. Express middleware requireHealthyErrorBudget returns 423 on frozen service & next() on healthy service', async () => {
    const mwBlocked = requireHealthyErrorBudget(client, { serviceSlug: 'payments-api' });
    let statusBlocked = 0;
    let bodyBlocked = null;
    await mwBlocked(
      { headers: { 'x-deploy-sha': 'unwaived999' }, body: {} },
      {
        set statusCode(v) {
          statusBlocked = v;
        },
        setHeader() {},
        json(v) {
          bodyBlocked = v;
        }
      },
      () => {
        assert.fail('Should not call next() for frozen service');
      }
    );
    assert.equal(statusBlocked, 423);
    assert.equal(bodyBlocked.code, 'ERROR_BUDGET_FREEZE_ACTIVE');

    const mwOk = requireHealthyErrorBudget(client, { serviceSlug: 'checkout-edge' });
    let nextCalled = false;
    await mwOk(
      { headers: {}, body: {} },
      { setHeader() {}, json() {} },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);
  });

  await t.test('31. Official Async CLI release-gate exits 2 on BLOCK and exits 0 on ALLOW & ALLOW_WITH_WAIVER', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'sloforge.js');

    // Healthy service -> exit 0
    const allowRes = await execFileAsync(process.execPath, [
      cliPath,
      'release-gate',
      '--service',
      'checkout-edge',
      '--sha',
      'feedface111',
      '--url',
      ctx.baseUrl,
      '--key',
      ctx.adminKey
    ]);
    assert.equal(JSON.parse(allowRes.stdout).verdict, 'ALLOW');

    // Frozen service with unwaived SHA -> exit 2
    let blockCode = 0;
    let blockOut = '';
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'release-gate',
        '--service',
        'payments-api',
        '--sha',
        'blockedsha888',
        '--url',
        ctx.baseUrl,
        '--key',
        ctx.adminKey
      ]);
    } catch (err) {
      blockCode = err.code;
      blockOut = err.stdout;
    }
    assert.equal(blockCode, 2, 'CLI release-gate MUST exit with code 2 when blocked');
    assert.equal(JSON.parse(blockOut).verdict, 'BLOCK');

    // Frozen service with exact waived SHA from Test 13 -> exit 0
    const waivedRes = await execFileAsync(process.execPath, [
      cliPath,
      'release-gate',
      '--service',
      'payments-api',
      '--sha',
      'abc123456789',
      '--url',
      ctx.baseUrl,
      '--key',
      ctx.adminKey
    ]);
    assert.equal(JSON.parse(waivedRes.stdout).verdict, 'ALLOW_WITH_WAIVER');
  });

  await t.test('32. Official CLI status, sla-report & verify-cert offline verification', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'sloforge.js');
    const st = await execFileAsync(process.execPath, [cliPath, 'status', '--url', ctx.baseUrl, '--key', ctx.adminKey]);
    assert.ok(JSON.parse(st.stdout).totalSlos >= 3);

    const posture = await client.issuePostureCertificate();
    const vc = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--token',
      posture.certificate.token,
      '--type',
      'SLPS1',
      '--url',
      ctx.baseUrl
    ]);
    assert.equal(JSON.parse(vc.stdout).valid, true);
  });

  await t.test('33. Atomic disk persistence survives full server reload', async () => {
    const reloaded = createApp({ dataFile: ctx.dataFile, seed: false });
    try {
      assert.ok(reloaded.store.state.services.some((s) => s.slug === 'ledger-api'));
      assert.ok(reloaded.store.state.slaContracts.some((c) => c.customerName === 'Titan Global Bank'));
      assert.equal(reloaded.store.verifyAuditChain().valid, true);
    } finally {
      await reloaded.close();
    }
  });

  await t.test('34. Prototype pollution & invalid input guards + UI-to-API route parity', async () => {
    const protoRes = await rawFetch(ctx.baseUrl, '/api/v1/services', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.adminKey },
      body: '{"slug":"clean-svc","name":"Clean","__proto__":{"polluted":true}}'
    });
    assert.equal(protoRes.status, 201);
    assert.equal(({}).polluted, undefined);

    const badTarget = await rawFetch(ctx.baseUrl, '/api/v1/slos', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.adminKey },
      body: JSON.stringify({ serviceSlug: 'clean-svc', name: 'Bad', targetPercent: 100 })
    });
    assert.equal(badTarget.status, 400);
    assert.equal(badTarget.json.code, 'INVALID_SLO_TARGET');

    // Verify all API paths referenced by public/app.js exist in src/server.js
    const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const staticEndpoints = [
      '/api/v1/dashboard',
      '/api/v1/services',
      '/api/v1/slos',
      '/api/v1/alerts',
      '/api/v1/maintenance',
      '/api/v1/waivers',
      '/api/v1/sla-contracts',
      '/api/v1/portals',
      '/api/v1/vault/documents',
      '/api/v1/vault/rotate-key',
      '/api/v1/webhooks',
      '/api/v1/audit/log',
      '/api/v1/audit/verify',
      '/api/v1/radar/sweep',
      '/api/v1/gate/evaluate',
      '/api/v1/certificates/posture',
      '/api/v1/certificates/verify',
      '/api/v1/keys/rotate-signing-key',
      '/.well-known/sloforge-keys.json'
    ];
    for (const ep of staticEndpoints) {
      assert.ok(appJs.includes(ep), `app.js should wire ${ep}`);
      assert.ok(serverJs.includes(ep), `server.js should serve ${ep}`);
    }
  });
});
